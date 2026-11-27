// In-process Demonware server (see dish/dw.h and docs/demonware.md). The wire format and the replies follow the community's
// Demonware emulators for this title (BGamerT5's bgT5lms was the reference): length-prefixed messages, an unencrypted sign-in
// exchange that hands the client a session key inside a 3DES-encrypted ticket, then 3DES-encrypted LSG service requests.
#include "dish/config.h"
#include "dish/dw.h"
#include "dish/log.h"
#include <cstdio>
#include <sys/stat.h>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <random>
#include <string>
#include <vector>

namespace dish::dw {
namespace {

using Bytes = std::vector<uint8_t>;

std::string hex(const uint8_t *p, size_t n, size_t max = 64) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n && i < max; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    if (n > max) s += "...";
    return s;
}
uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
void put32(Bytes &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i))); }
void put64(Bytes &b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i))); }
uint32_t random32() {
    static std::mt19937 rng{std::random_device{}()};
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    uint32_t v;
    do v = rng(); while ((v & 0xFF) == 0 || (v >> 24) == 0);
    return v;
}

// ---- bdBitBuffer: bits are packed least significant first; with data types on, every value is preceded by a 5-bit type tag
enum : uint8_t { T_BOOL = 1, T_U8 = 3, T_I32 = 7, T_U32 = 8, T_I64 = 9, T_U64 = 10, T_FLOAT = 13, T_STRING = 16, T_BLOB = 19 };

struct BitReader {
    const uint8_t *p;
    size_t nbits, pos = 0;
    bool types = true;
    BitReader(const Bytes &b) : p(b.data()), nbits(b.size() * 8) {}
    bool bits(int n, uint8_t *out) {
        if (pos + (size_t)n > nbits) return false;
        memset(out, 0, (size_t)(n + 7) / 8);
        for (int i = 0; i < n; i++, pos++)
            if ((p[pos >> 3] >> (pos & 7)) & 1) out[i >> 3] |= (uint8_t)(1 << (i & 7));
        return true;
    }
    bool tag(uint8_t want) {
        if (!types) return true;
        uint8_t t = 0;
        return bits(5, &t) && t == want;
    }
    bool boolean(bool &v) { uint8_t b = 0; if (!tag(T_BOOL) || !bits(1, &b)) return false; v = b != 0; return true; }
    bool u32(uint32_t &v) { uint8_t b[4]; if (!tag(T_U32) || !bits(32, b)) return false; v = le32(b); return true; }
    bool raw(size_t n, Bytes &out) { out.resize(n); return n == 0 || bits((int)(n * 8), out.data()); }
};
struct BitWriter {
    Bytes b;
    size_t pos = 0;
    bool types = true;
    void bits(int n, const uint8_t *in) {
        for (int i = 0; i < n; i++, pos++) {
            if ((pos >> 3) >= b.size()) b.push_back(0);
            if ((in[i >> 3] >> (i & 7)) & 1) b[pos >> 3] |= (uint8_t)(1 << (pos & 7));
        }
    }
    void tag(uint8_t t) { if (types) bits(5, &t); }
    void boolean(bool v) { uint8_t x = v; tag(T_BOOL); bits(1, &x); }
    void u32(uint32_t v) { uint8_t x[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)}; tag(T_U32); bits(32, x); }
    void raw(const Bytes &d) { if (!d.empty()) bits((int)(d.size() * 8), d.data()); }
};

// ---- bdByteBuffer: each value is preceded by a 1-byte type tag
struct ByteReader {
    const Bytes &b;
    size_t pos = 0;
    bool ok = true;
    explicit ByteReader(const Bytes &d) : b(d) {}
    bool tag(uint8_t want) {
        if (pos >= b.size() || b[pos] != want) { ok = false; return false; }
        pos++;
        return true;
    }
    uint8_t u8() { if (!tag(T_U8) || pos + 1 > b.size()) { ok = false; return 0; } return b[pos++]; }
    uint32_t u32() { if (!tag(T_U32) || pos + 4 > b.size()) { ok = false; return 0; } uint32_t v = le32(&b[pos]); pos += 4; return v; }
    uint64_t u64() {
        if (!tag(T_U64) || pos + 8 > b.size()) { ok = false; return 0; }
        uint64_t v = le32(&b[pos]) | (uint64_t)le32(&b[pos + 4]) << 32;
        pos += 8;
        return v;
    }
    std::string str() {
        if (!tag(T_STRING)) return {};
        std::string s;
        while (pos < b.size() && b[pos]) s += (char)b[pos++];
        if (pos < b.size()) pos++; else ok = false;
        return s;
    }
    Bytes blob() {
        if (!tag(T_BLOB)) return {};
        uint32_t n = u32();
        if (!ok || pos + n > b.size()) { ok = false; return {}; }
        Bytes r(b.begin() + (long)pos, b.begin() + (long)(pos + n));
        pos += n;
        return r;
    }
};
struct ByteWriter {
    Bytes b;
    void u8(uint8_t v) { b.push_back(T_U8); b.push_back(v); }
    void boolean(bool v) { b.push_back(T_BOOL); b.push_back(v); }
    void u32(uint32_t v) { b.push_back(T_U32); put32(b, v); }
    void i32(int32_t v) { b.push_back(T_I32); put32(b, (uint32_t)v); }
    void u64(uint64_t v) { b.push_back(T_U64); put64(b, v); }
    void f32(float v) { uint32_t x; memcpy(&x, &v, 4); b.push_back(T_FLOAT); put32(b, x); }
    void str(const std::string &s) { b.push_back(T_STRING); b.insert(b.end(), s.begin(), s.end()); b.push_back(0); }
    void blob(const Bytes &d) { b.push_back(T_BLOB); u32((uint32_t)d.size()); b.insert(b.end(), d.begin(), d.end()); }
};

// message types (first byte after the encryption flag)
enum : uint8_t {
    MSG_LSG_TASK_REPLY = 1,
    SVC_MESSAGING = 6,
    SVC_LOBBY_CONNECT = 7,
    SVC_PROFILES = 8,
    SVC_STORAGE = 10,
    SVC_TITLE_UTILITIES = 12,   // encrypted; unencrypted 12 is a dedicated-server sign-in
    SVC_BANDWIDTH_TEST = 18,
    MSG_BANDWIDTH_TEST = 5,
    SVC_COUNTERS = 23,
    SVC_MATCHMAKING = 21,
    SVC_DML = 27,
    SVC_AUTH_STEAM = 28,        // unencrypted; encrypted 28 is bdGroups
    MSG_AUTH_STEAM_REPLY = 29,
    SVC_EVENTLOG = 67,
};

class Server final : public Session {
public:
    explicit Server(uint16_t port) : port_(port) {}

    void client_send(const uint8_t *p, size_t n) override {
        std::lock_guard<std::mutex> lk(mu_);
        LOGD(LC_HLE, "dw[%u]: recv %zu bytes: %s", port_, n, hex(p, n, 400).c_str());
        in_.insert(in_.end(), p, p + n);
        // the lobby connection opens with an 8-byte hello (u32 200, u32 0xFFFF) before the first message
        if (!started_ && in_.size() >= 8 && le32(in_.data()) == 200 && le32(&in_[4]) == 0xFFFF) {
            in_.erase(in_.begin(), in_.begin() + 8);
            LOGD(LC_HLE, "dw[%u]: connection hello", port_);
        }
        if (!started_ && in_.size() >= 4 && in_.size() < 8 && le32(in_.data()) == 200) return;   // wait for the rest of a hello
        if (in_.size() >= 4) started_ = true;
        while (in_.size() >= 4) {
            const uint32_t len = le32(in_.data());
            if (len == 0) {   // keep-alive: echo an empty message
                in_.erase(in_.begin(), in_.begin() + 4);
                out_.insert(out_.end(), 4, 0);
                continue;
            }
            if (len > (1u << 20)) {
                LOGW(LC_HLE, "dw[%u]: bad message length %u, dropping the stream", port_, len);
                in_.clear();
                break;
            }
            if (in_.size() < 4 + (size_t)len) break;
            Bytes msg(in_.begin() + 4, in_.begin() + 4 + len);
            in_.erase(in_.begin(), in_.begin() + 4 + len);
            handle(msg);
        }
    }
    size_t available() override {
        std::lock_guard<std::mutex> lk(mu_);
        return out_.size();
    }
    size_t read(uint8_t *p, size_t n) override {
        std::lock_guard<std::mutex> lk(mu_);
        n = std::min(n, out_.size());
        std::copy(out_.begin(), out_.begin() + (long)n, p);
        out_.erase(out_.begin(), out_.begin() + (long)n);
        return n;
    }

private:
    void handle(const Bytes &msg) {
        if (msg.empty()) return;
        const bool crypt = msg[0] == 1;
        Bytes data;
        uint8_t type;
        if (!crypt) {
            if (msg.size() < 2) return;
            type = msg[1];
            data.assign(msg.begin() + 2, msg.end());
        } else {
            if (msg.size() < 5 + 8) return;
            uint8_t iv[8];
            dw_iv(le32(&msg[1]), iv);
            Bytes dec(msg.begin() + 5, msg.end());
            dec.resize(dec.size() & ~(size_t)7);
            des3_cbc_decrypt(key_, iv, dec.data(), dec.size());
            // u32 (checksum, not verified), type, payload (zero padded to the 3DES block size)
            if (dec.size() < 5) return;
            type = dec[4];
            data.assign(dec.begin() + 5, dec.end());
        }
        LOGI(LC_HLE, "dw[%u]: <- %s type %u, %zu bytes: %s", port_, crypt ? "enc" : "plain", type, data.size(), hex(data.data(), data.size(), 48).c_str());
        if (!crypt && type == SVC_AUTH_STEAM) return auth_steam(data);
        if (type == SVC_LOBBY_CONNECT) return lobby_connect(data);
        if (crypt) return service(type, data);
        LOGW(LC_HLE, "dw[%u]: unhandled unencrypted message type %u", port_, type);
    }

    void send_plain(uint8_t type, const Bytes &d) {
        Bytes m;
        put32(m, (uint32_t)d.size() + 2);
        m.push_back(0);
        m.push_back(type);
        m.insert(m.end(), d.begin(), d.end());
        out_.insert(out_.end(), m.begin(), m.end());
        LOGI(LC_HLE, "dw[%u]: -> plain type %u, %zu bytes", port_, type, d.size());
    }
    void send_encrypted(uint8_t type, const Bytes &payload) {
        Bytes p;
        put32(p, 0xDEADBEEFu);
        p.push_back(type);
        p.insert(p.end(), payload.begin(), payload.end());
        p.resize((p.size() + 7) & ~(size_t)7, 0);
        const uint32_t seed = random32();
        uint8_t iv[8];
        dw_iv(seed, iv);
        des3_cbc_encrypt(key_, iv, p.data(), p.size());
        Bytes m;
        put32(m, (uint32_t)p.size() + 5);
        m.push_back(1);
        put32(m, seed);
        m.insert(m.end(), p.begin(), p.end());
        out_.insert(out_.end(), m.begin(), m.end());
    }
    // LSG service task reply: transaction id, error code, then (on success) the task id, the number of results in this reply, the
    // total number of results and the results
    void task_reply(uint64_t txn, uint8_t task, uint32_t n, const Bytes &results) {
        ByteWriter w;
        w.u64(txn);
        w.u32(0);
        w.u8(task);
        w.u32(n);
        w.u32(n);
        w.b.insert(w.b.end(), results.begin(), results.end());
        send_encrypted(MSG_LSG_TASK_REPLY, w.b);
        LOGI(LC_HLE, "dw[%u]: -> task %u reply, %u result(s), %zu bytes", port_, task, n, results.size());
    }
    void task_error(uint32_t error) {
        ByteWriter w;
        w.u64(0x8000000000000001ULL);
        w.u32(error);
        send_encrypted(MSG_LSG_TASK_REPLY, w.b);
        LOGI(LC_HLE, "dw[%u]: -> task error %u", port_, error);
    }

    // Steam sign-in. The request carries the encrypted app ticket, whose included data is the client's sign-in blob: the 24-byte key
    // the reply ticket is encrypted with, then the nickname (64 bytes). (Real Demonware decrypts the Steam ticket to get at it; our
    // Steam layer hands the data over unencrypted.) The reply holds two tickets: the game ticket (encrypted with the client key) with
    // the LSG session key in it, and the LSG ticket the client presents to the lobby server, which carries the same key.
    void auth_steam(const Bytes &data) {
        BitReader r(data);
        bool flag = false;
        uint32_t rnd = 0, game_id = 0, n = 0;
        Bytes blob;
        r.types = false;
        r.boolean(flag);
        r.types = true;
        if (!r.u32(rnd) || !r.u32(game_id) || !r.u32(n) || n > 4096 || !r.raw(n, blob)) {
            LOGW(LC_HLE, "dw[%u]: malformed Steam sign-in request", port_);
            return;
        }
        if (blob.size() < 24 + 1) {
            LOGW(LC_HLE, "dw[%u]: sign-in ticket too short (%zu bytes)", port_, blob.size());
            return;
        }
        uint8_t client_key[24];
        memcpy(client_key, blob.data(), 24);
        const uint64_t steam_id = kLocalSteamId;
        std::string nick(reinterpret_cast<const char *>(&blob[24]), strnlen(reinterpret_cast<const char *>(&blob[24]), std::min<size_t>(64, blob.size() - 24)));
        LOGI(LC_HLE, "dw[%u]: Steam sign-in: title %u, %u-byte ticket, name '%s'", port_, game_id, n, nick.c_str());
        for (int i = 0; i < 24; i++) session_key_[i] = (uint8_t)random32();
        // game ticket
        Bytes gt = {0xDE, 0xAD, 0xBD, 0xEF, 0 /* license */};
        put32(gt, game_id);
        gt.insert(gt.end(), 16, 0x0A);
        put64(gt, steam_id);
        Bytes name(64, 0);
        memcpy(name.data(), nick.data(), std::min<size_t>(nick.size(), 63));
        gt.insert(gt.end(), name.begin(), name.end());
        gt.insert(gt.end(), session_key_, session_key_ + 24);
        gt.insert(gt.end(), 7, 0x0A);   // 128 bytes
        const uint32_t seed = random32();
        uint8_t iv[8];
        dw_iv(seed, iv);
        des3_cbc_encrypt(client_key, iv, gt.data(), gt.size());
        // LSG ticket: key, user id (Steam ID), numeric user id, name
        Bytes lsg(128, 0);
        memcpy(lsg.data(), session_key_, 24);
        for (int i = 0; i < 8; i++) lsg[24 + i] = (uint8_t)(steam_id >> (8 * i));
        lsg[32] = 1;
        memcpy(&lsg[36], nick.data(), std::min<size_t>(nick.size(), 63));
        BitWriter w;
        w.types = false;
        w.boolean(false);
        w.u32(700);   // BD_NO_ERROR
        w.u32(seed);
        w.raw(gt);
        w.raw(lsg);
        send_plain(MSG_AUTH_STEAM_REPLY, w.b);
        LOGI(LC_HLE, "dw[%u]: signed in '%s' (Steam ID %016llx)", port_, nick.c_str(), (unsigned long long)steam_id);
    }

    // First message on the lobby connection: the LSG ticket from sign-in; its first 24 bytes are this connection's session key.
    void lobby_connect(const Bytes &data) {
        BitReader r(data);
        bool flag = false;
        uint32_t title = 0, x = 0;
        Bytes ticket;
        r.types = false;
        r.boolean(flag);
        r.types = true;
        if (!r.u32(title) || !r.u32(x) || !r.raw(128, ticket)) {
            LOGW(LC_HLE, "dw[%u]: malformed LSG connect", port_);
            return;
        }
        memcpy(key_, ticket.data(), 24);
        LOGI(LC_HLE, "dw[%u]: LSG connected (title %u)", port_, title);
    }

    void service(uint8_t svc, const Bytes &data) {
        ByteReader r(data);
        if (svc == SVC_BANDWIDTH_TEST && data.size() > 1 && data[1] != 0) {   // bandwidth test results: nothing to answer
            LOGD(LC_HLE, "dw[%u]: bandwidth test report (ignored)", port_);
            return;
        }
        if (svc == SVC_BANDWIDTH_TEST) {   // bandwidth test request: answer with test parameters (message type 5)
            static const uint8_t kParams[51] = {0x2d, 0xb3, 0xa2, 0x4f, 0x1a, 0x36, 0xd0, 0xd2, 0x00, 0x00, 0x04, 0x00, 0x00,
                                                0xee, 0x02, 0x00, 0x00, 0xf4, 0x01, 0x00, 0x00, 0xd0, 0x07, 0x00, 0x00, 0x10,
                                                0x27, 0x00, 0x00, 0x88, 0x13, 0x00, 0x00, 0xf4, 0x01, 0x00, 0x00, 0x02, 0x0c,
                                                0xd1, 0xaa, 0x7a, 0xb1, 0x31, 0xb1, 0xaa, 0x6b, 0x83, 0x51, 0x00, 0x00};
            send_encrypted(MSG_BANDWIDTH_TEST, Bytes(kParams, kParams + sizeof kParams));
            LOGI(LC_HLE, "dw[%u]: -> bandwidth test parameters", port_);
            return;
        }
        const uint8_t task = r.u8();
        if (svc == SVC_TITLE_UTILITIES && task == 6) {   // getServerTime
            ByteWriter w;
            w.u32((uint32_t)std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
            return task_reply(0x8000000000000000ULL, task, 1, w.b);
        }
        if (svc == SVC_STORAGE) return storage(task, r);
        if (svc == SVC_COUNTERS && task == 2) {   // getCounterTotals(counter ids): every counter reads as the maximum
            ByteWriter w;
            uint32_t n = 0;
            while (r.ok && r.pos < r.b.size() && r.b[r.pos] == T_U32) {
                w.u32(r.u32());
                ByteWriter v;
                v.b.push_back(T_I64);
                put64(v.b, 0x7FFFFFFFFFFFFFFFULL);
                w.b.insert(w.b.end(), v.b.begin(), v.b.end());
                n++;
            }
            return task_reply(0x8000000000000002ULL, task, n, w.b);
        }
        LOGW(LC_HLE, "dw[%u]: unhandled service %u task %u", port_, svc, task);
        task_error(2);
    }

    // ---- bdStorage: publisher files are read from <save>/demonware/publisher (the user provides them, like the game files), user
    // files live in <save>/demonware/user/<owner id>/
    static std::string dw_dir() { return config().save_dir + "/demonware"; }
    static bool safe_name(const std::string &n) {
        return !n.empty() && n.size() < 128 && n.find('/') == std::string::npos && n.find('\\') == std::string::npos && n != "." && n != "..";
    }
    static bool read_file(const std::string &path, Bytes &out) {
        FILE *f = fopen(path.c_str(), "rb");
        if (!f) return false;
        out.clear();
        uint8_t buf[65536];
        size_t n;
        while ((n = fread(buf, 1, sizeof buf, f)) > 0) out.insert(out.end(), buf, buf + n);
        fclose(f);
        return true;
    }
    static bool write_file(const std::string &dir, const std::string &name, const Bytes &d) {
        for (size_t i = dir.find('/', 1); ; i = dir.find('/', i + 1)) {
            mkdir(dir.substr(0, i).c_str(), 0755);
            if (i == std::string::npos) break;
        }
        const std::string tmp = dir + "/." + name + ".tmp", path = dir + "/" + name;
        FILE *f = fopen(tmp.c_str(), "wb");
        if (!f) return false;
        const bool ok = fwrite(d.data(), 1, d.size(), f) == d.size();
        if (fclose(f) != 0 || !ok) { remove(tmp.c_str()); return false; }
        return rename(tmp.c_str(), path.c_str()) == 0;
    }
    std::string user_dir(uint64_t owner) const {
        char id[24];
        snprintf(id, sizeof id, "%016llx", (unsigned long long)(owner ? owner : kLocalSteamId));
        return dw_dir() + "/user/" + id;
    }
    void storage(uint8_t task, ByteReader &r) {
        constexpr uint32_t BD_NO_FILE = 1000;
        if (task == 7) {   // getPublisherFile(name)
            const std::string name = r.str();
            Bytes d;
            bool ok = false;
            if (safe_name(name)) {
                ok = read_file(dw_dir() + "/publisher/" + name, d);
                if (!ok && !config().game_root.empty()) {
                    ok = read_file(config().game_root + "/NoDVD/BGamerT5/data/" + name, d)
                         || read_file(config().game_root + "/demonware/publisher/" + name, d);
                }
            }
            if (!ok) {
                LOGW(LC_HLE, "dw[%u]: publisher file '%s' not found (put it in %s/publisher)", port_, name.c_str(), dw_dir().c_str());
                return task_error(BD_NO_FILE);
            }
            ByteWriter w;
            w.blob(d);
            LOGI(LC_HLE, "dw[%u]: publisher file '%s' (%zu bytes)", port_, name.c_str(), d.size());
            return task_reply(0x8000000000000001ULL, 7, 1, w.b);
        }
        if (task == 3) {   // getUserFile(name, owner)
            const std::string name = r.str();
            const uint64_t owner = r.u64();
            Bytes d;
            if (!safe_name(name) || !read_file(user_dir(owner) + "/" + name, d)) {
                LOGI(LC_HLE, "dw[%u]: user file '%s' of %016llx: none yet", port_, name.c_str(), (unsigned long long)owner);
                return task_error(BD_NO_FILE);
            }
            ByteWriter w;
            w.blob(d);
            LOGI(LC_HLE, "dw[%u]: user file '%s' (%zu bytes)", port_, name.c_str(), d.size());
            return task_reply(0x8000000000000001ULL, 7, 1, w.b);
        }
        if (task == 1) {   // uploadFile(name, bool, data, [owner])
            const std::string name = r.str();
            const bool b = r.b.size() > r.pos && r.b[r.pos] == T_BOOL ? (r.pos += 2, true) : false;
            (void)b;
            const Bytes d = r.blob();
            const uint64_t owner = r.ok && r.pos < r.b.size() && r.b[r.pos] == T_U64 ? r.u64() : 0;
            if (!safe_name(name) || !r.ok || !write_file(user_dir(owner), name, d)) {
                LOGW(LC_HLE, "dw[%u]: upload of '%s' failed", port_, name.c_str());
                return task_error(2);
            }
            LOGI(LC_HLE, "dw[%u]: stored user file '%s' (%zu bytes)", port_, name.c_str(), d.size());
            return task_reply(0x8000000000000001ULL, 1, 0, {});
        }
        LOGW(LC_HLE, "dw[%u]: unhandled storage task %u", port_, task);
        task_error(2);
    }

    std::mutex mu_;
    uint16_t port_;
    Bytes in_;
    std::deque<uint8_t> out_;
    uint8_t key_[24] = {};
    uint8_t session_key_[24] = {};
    bool started_ = false;
};

}  // namespace

bool is_dw_host(const std::string &name) {
    static const std::string suffix = ".demonware.net";
    std::string n;
    for (char c : name) n += (char)tolower((unsigned char)c);
    return n.size() > suffix.size() && n.compare(n.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::shared_ptr<Session> connect(uint16_t port) { return std::make_shared<Server>(port); }

}  // namespace dish::dw
