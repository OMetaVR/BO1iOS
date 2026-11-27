// Demonware server: crypto primitives against published vectors.
#include "testing.h"
#include "dish/dw.h"
#include "dish/util.h"
#include <vector>
#include <cstring>
#include <string>

using namespace dish;

static std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
static void unhex(const char *h, uint8_t *out) {
    for (size_t i = 0; h[2 * i]; i++) {
        auto v = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
        out[i] = (uint8_t)(v(h[2 * i]) << 4 | v(h[2 * i + 1]));
    }
}

TEST(tiger192_vectors) {
    // Anderson & Biham reference values (original Tiger, 0x01 padding), as byte strings in output order
    uint8_t h[24];
    dw::tiger192((const uint8_t *)"", 0, h);
    CHECK(hex(h, 24) == std::string("3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3"));
    dw::tiger192((const uint8_t *)"abc", 3, h);
    CHECK(hex(h, 24) == std::string("2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93"));
    dw::tiger192((const uint8_t *)"Tiger", 5, h);
    CHECK(hex(h, 24) == std::string("dd00230799f5009fec6debc838bb6a27df2b9d6f110c7937"));
    // padding boundaries (one and two final blocks), against BGamerT5's C# TigerHash on bytes i * 7 + 3. Lengths 55 and 119
    // (len % 64 == 55) follow the reference tiger.c / libtomcrypt rule instead: the 0x01 byte ends at offset 56, so the length still
    // fits in that block; the C# code adds a block there.
    static const struct { size_t n; const char *h; } kRef[] = {
        {55, "2ae5eb75db2294bd37d8e2798a00c5a2430147fbca00b3a6"}, {56, "787d51f16db225a32bb17948e97d8a9615c85391414a9dfd"},
        {63, "58364aed75d24d3974969dd9a08bc13fd26bc76bf98ded04"}, {64, "00f22da9e9ebc3d20abee11dc3863b7e7dd37ef072fab06c"},
        {65, "3a4802fb73832726b70bb121f6d72cfca7bca10921e6d2a7"}, {119, "37ac3c71a26b52286b4d764395dee8aa7f7ab62b1c5cd99c"},
        {120, "8bcf79e76a4e7fb6a26b07413cce221687b9d2a468362951"}, {130, "89507c18097a735ac7d66cbb6c80eb862303e53eb20b0784"}};
    uint8_t d[130];
    for (size_t i = 0; i < sizeof d; i++) d[i] = (uint8_t)(i * 7 + 3);
    for (const auto &r : kRef) {
        dw::tiger192(d, r.n, h);
        CHECK(hex(h, 24) == std::string(r.h));
    }
}

TEST(des3_cbc_vectors) {
    uint8_t key[24], iv[8], buf[24];
    unhex("0123456789abcdef23456789abcdef01456789abcdef0123", key);
    unhex("1234567890abcdef", iv);
    memcpy(buf, "The quick brown fox jump", 24);
    dw::des3_cbc_encrypt(key, iv, buf, 24);
    CHECK(hex(buf, 24) == std::string("5ba523a59a5109710da06400f058192a743dc4df1c592655"));   // openssl enc -des-ede3-cbc -nopad
    dw::des3_cbc_decrypt(key, iv, buf, 24);
    CHECK(memcmp(buf, "The quick brown fox jump", 24) == 0);
    // single DES as 3DES with K1 = K2 = K3 (FIPS 81 / Stallings example 133457799BBCDFF1 / 0123456789ABCDEF -> 85E813540F0AB405)
    unhex("133457799bbcdff1133457799bbcdff1133457799bbcdff1", key);
    memset(iv, 0, 8);
    unhex("0123456789abcdef", buf);
    dw::des3_cbc_encrypt(key, iv, buf, 8);
    CHECK(hex(buf, 8) == std::string("85e813540f0ab405"));
}


// ---- the server through the guest-facing Winsock calls: sign-in, lobby connect and one encrypted service request
namespace {
using Bytes = std::vector<uint8_t>;
struct Bits {   // client-side bdBitBuffer writer (least significant bit first, optional 5-bit type tags)
    Bytes b;
    size_t pos = 0;
    void put(int n, const uint8_t *in) {
        for (int i = 0; i < n; i++, pos++) {
            if ((pos >> 3) >= b.size()) b.push_back(0);
            if ((in[i >> 3] >> (i & 7)) & 1) b[pos >> 3] |= (uint8_t)(1 << (pos & 7));
        }
    }
    void u32(uint32_t v, bool tagged) { uint8_t t = 8; if (tagged) put(5, &t); put(32, (const uint8_t *)&v); }
};
uint32_t le_u32(const Bytes &b) { return b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24; }
uint32_t g_wsock_buf;
uint32_t tcp_to_dw() {
    uint32_t s = t::hle("ws2_32.dll", "socket", {2, 1, 6}).eax();
    uint32_t sa = t::galloc(16);
    wr16(sa, 2);
    wr16(sa + 2, 0x020C);   // htons(3074): bytes 0C 02
    wr32(sa + 4, dw::kVirtualIp);
    CHECK_EQ(t::hle("ws2_32.dll", "connect", {s, sa, 16}).eax(), 0u);
    return s;
}
void send_msg(uint32_t s, const Bytes &m) {
    memcpy(guest_base + g_wsock_buf, m.data(), m.size());
    CHECK_EQ(t::hle("ws2_32.dll", "send", {s, g_wsock_buf, (uint32_t)m.size(), 0}).eax(), (uint32_t)m.size());
}
Bytes recv_msg(uint32_t s) {   // one length-prefixed message
    int32_t n = (int32_t)t::hle("ws2_32.dll", "recv", {s, g_wsock_buf, 65536, 0}).eax();
    CHECK(n >= 4);
    if (n < 4) return {};
    Bytes m(guest_base + g_wsock_buf, guest_base + g_wsock_buf + n);
    CHECK_EQ(le_u32(m), (uint32_t)n - 4);
    return m;
}
uint32_t le_u32_at(const Bytes &b, size_t o) { return b[o] | b[o + 1] << 8 | b[o + 2] << 16 | (uint32_t)b[o + 3] << 24; }
}  // namespace

TEST(sign_in_lobby_and_server_time) {
    t::setup_runtime("dw");
    g_wsock_buf = t::galloc(65536);
    CHECK_EQ(t::hle("ws2_32.dll", "WSAStartup", {0x202, t::galloc(400)}).eax(), 0u);
    CHECK_EQ(t::hle("ws2_32.dll", "gethostbyname", {t::gstr("example.com")}).eax(), 0u);
    uint32_t he = t::hle("ws2_32.dll", "gethostbyname", {t::gstr("cod7-steam-auth.live.demonware.net")}).eax();
    CHECK(he != 0);
    CHECK_EQ(rd32(rd32(rd32(he + 12))), dw::kVirtualIp);

    // sign-in: the client blob carries the key the reply ticket is encrypted with
    uint8_t client_key[24];
    for (int i = 0; i < 24; i++) client_key[i] = (uint8_t)(0x31 + i);
    Bytes blob(88, 0);   // the game's sign-in blob (the encrypted app ticket's included data): key, then the name
    memcpy(blob.data(), client_key, 24);
    memcpy(&blob[24], "Tester", 6);
    const uint64_t steam_id = dw::kLocalSteamId;
    Bits req;
    uint8_t zero = 0;
    req.put(1, &zero);
    req.u32(0x1234, true);
    req.u32(42700, true);
    req.u32(88, true);
    req.put(88 * 8, blob.data());
    Bytes m = {0, 0, 0, 0, 0, 28};
    m.insert(m.end(), req.b.begin(), req.b.end());
    uint32_t n = (uint32_t)m.size() - 4;
    memcpy(m.data(), &n, 4);
    uint32_t s = tcp_to_dw();
    send_msg(s, m);
    Bytes r = recv_msg(s);
    CHECK_EQ(r[4], 0u);
    CHECK_EQ(r[5], 29u);
    // reply bits (no type tags): 1 flag bit, status 700, seed, 128-byte encrypted game ticket, 128-byte LSG ticket
    Bytes bits(r.begin() + 6, r.end());
    auto get = [&](size_t bit, int nbits) {
        Bytes out((size_t)(nbits + 7) / 8, 0);
        for (int i = 0; i < nbits; i++, bit++)
            if ((bits[bit >> 3] >> (bit & 7)) & 1) out[i >> 3] |= (uint8_t)(1 << (i & 7));
        return out;
    };
    CHECK_EQ(le_u32(get(1, 32)), 700u);
    const uint32_t seed = le_u32(get(33, 32));
    Bytes gt = get(65, 128 * 8), lsg = get(65 + 128 * 8, 128 * 8);
    uint8_t iv[8];
    dw::dw_iv(seed, iv);
    dw::des3_cbc_decrypt(client_key, iv, gt.data(), gt.size());
    CHECK(gt[0] == 0xDE && gt[1] == 0xAD && gt[2] == 0xBD && gt[3] == 0xEF);
    CHECK(memcmp(&gt[97], lsg.data(), 24) == 0);   // the session key, in both tickets
    CHECK(memcmp(&lsg[24], &steam_id, 8) == 0);

    // lobby connection: present the LSG ticket, then an encrypted bdTitleUtilities::getServerTime (task 6)
    uint32_t l = tcp_to_dw();
    Bits lc;
    lc.put(1, &zero);
    lc.u32(42700, true);
    lc.u32(0, true);
    lc.put(128 * 8, lsg.data());
    m = {0, 0, 0, 0, 0, 7};
    m.insert(m.end(), lc.b.begin(), lc.b.end());
    n = (uint32_t)m.size() - 4;
    memcpy(m.data(), &n, 4);
    send_msg(l, m);
    CHECK_EQ(t::hle("ws2_32.dll", "ioctlsocket", {l, 0x8004667Eu, t::galloc(4)}).eax(), 0u);
    Bytes plain = {0xEF, 0xBE, 0xAD, 0xDE, 12, 3, 6, 0};   // signature, service 12, typed u8 task 6, padding
    const uint32_t cseed = 0x11223344u;
    dw::dw_iv(cseed, iv);
    dw::des3_cbc_encrypt(lsg.data(), iv, plain.data(), plain.size());
    m = {0, 0, 0, 0, 1, 0x44, 0x33, 0x22, 0x11};
    m.insert(m.end(), plain.begin(), plain.end());
    n = (uint32_t)m.size() - 4;
    memcpy(m.data(), &n, 4);
    send_msg(l, m);
    r = recv_msg(l);
    CHECK_EQ(r[4], 1u);
    Bytes dec(r.begin() + 9, r.end());
    dw::dw_iv(le_u32_at(r, 5), iv);
    dw::des3_cbc_decrypt(lsg.data(), iv, dec.data(), dec.size());
    CHECK_EQ(le_u32(dec), 0xDEADBEEFu);
    CHECK_EQ(dec[4], 1u);                       // BD_LSG_SERVICE_TASK_REPLY
    CHECK_EQ(dec[5], 10u);                      // u64 transaction id
    CHECK(dec[14] == 8 && le_u32_at(dec, 15) == 0);   // error 0
    CHECK(dec[19] == 3 && dec[20] == 6);        // task 6
    CHECK(dec[31] == 8 && le_u32_at(dec, 32) > 1600000000u);   // server time
}
