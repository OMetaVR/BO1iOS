// Crypto primitives of the Demonware protocol: Tiger-192 (the original 1996 padding, 0x01) for initial vectors and 3DES-EDE-CBC for
// tickets and encrypted LSG messages. Small and table-driven; the amounts of data are a few kilobytes per session.
#include "dish/dw.h"
#include <cstring>

namespace dish::dw {
namespace {

#include "dw_tiger_sboxes.inc"

struct Tiger {
    uint64_t a = 0x0123456789ABCDEFULL, b = 0xFEDCBA9876543210ULL, c = 0xF096A5B4C3B2E187ULL;

    void round(uint64_t &ra, uint64_t &rb, uint64_t &rc, uint64_t x, uint64_t mul) {
        rc ^= x;
        const uint64_t v = rc;
        ra -= kTigerT[v & 0xFF] ^ kTigerT[256 + ((v >> 16) & 0xFF)] ^ kTigerT[512 + ((v >> 32) & 0xFF)] ^ kTigerT[768 + ((v >> 48) & 0xFF)];
        rb += kTigerT[768 + ((v >> 8) & 0xFF)] ^ kTigerT[512 + ((v >> 24) & 0xFF)] ^ kTigerT[256 + ((v >> 40) & 0xFF)] ^ kTigerT[(v >> 56) & 0xFF];
        rb *= mul;
    }
    void pass(uint64_t &ra, uint64_t &rb, uint64_t &rc, const uint64_t *x, uint64_t mul) {
        round(ra, rb, rc, x[0], mul);
        round(rb, rc, ra, x[1], mul);
        round(rc, ra, rb, x[2], mul);
        round(ra, rb, rc, x[3], mul);
        round(rb, rc, ra, x[4], mul);
        round(rc, ra, rb, x[5], mul);
        round(ra, rb, rc, x[6], mul);
        round(rb, rc, ra, x[7], mul);
    }
    static void schedule(uint64_t *x) {
        x[0] -= x[7] ^ 0xA5A5A5A5A5A5A5A5ULL;
        x[1] ^= x[0];
        x[2] += x[1];
        x[3] -= x[2] ^ (~x[1] << 19);
        x[4] ^= x[3];
        x[5] += x[4];
        x[6] -= x[5] ^ (~x[4] >> 23);
        x[7] ^= x[6];
        x[0] += x[7];
        x[1] -= x[0] ^ (~x[7] << 19);
        x[2] ^= x[1];
        x[3] += x[2];
        x[4] -= x[3] ^ (~x[2] >> 23);
        x[5] ^= x[4];
        x[6] += x[5];
        x[7] -= x[6] ^ 0x0123456789ABCDEFULL;
    }
    void block(const uint8_t *p) {
        uint64_t x[8];
        for (int i = 0; i < 8; i++) {
            x[i] = 0;
            for (int k = 7; k >= 0; k--) x[i] = (x[i] << 8) | p[8 * i + k];
        }
        uint64_t sa = a, sb = b, sc = c;
        pass(a, b, c, x, 5);
        schedule(x);
        pass(c, a, b, x, 7);
        schedule(x);
        pass(b, c, a, x, 9);
        a ^= sa;
        b -= sb;
        c += sc;
    }
};

// ---- DES (FIPS 46-3), bit numbering as in the standard: bit 1 is the most significant bit of the input
const uint8_t kIP[64] = {58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
                         57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7};
const uint8_t kFP[64] = {40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
                         36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25};
const uint8_t kE[48] = {32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,  8,  9,  10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
                        16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1};
const uint8_t kP[32] = {16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25};
const uint8_t kPC1[56] = {57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18, 10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36,
                          63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22, 14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4};
const uint8_t kPC2[48] = {14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,  26, 8,  16, 7,  27, 20, 13, 2,
                          41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32};
const uint8_t kShifts[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};
const uint8_t kS[8][64] = {
    {14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13},
    {15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9},
    {10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12},
    {7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14},
    {2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3},
    {12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13},
    {4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12},
    {13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11}};

uint64_t permute(uint64_t in, const uint8_t *table, int n, int in_bits) {
    uint64_t out = 0;
    for (int i = 0; i < n; i++) out = (out << 1) | ((in >> (in_bits - table[i])) & 1);
    return out;
}

struct Des {
    uint64_t k[16];   // 48-bit round keys
    explicit Des(const uint8_t key[8]) {
        uint64_t kk = 0;
        for (int i = 0; i < 8; i++) kk = (kk << 8) | key[i];
        const uint64_t cd = permute(kk, kPC1, 56, 64);
        uint32_t c = (uint32_t)(cd >> 28) & 0xFFFFFFF, d = (uint32_t)cd & 0xFFFFFFF;
        for (int r = 0; r < 16; r++) {
            for (int s = 0; s < kShifts[r]; s++) {
                c = ((c << 1) | (c >> 27)) & 0xFFFFFFF;
                d = ((d << 1) | (d >> 27)) & 0xFFFFFFF;
            }
            k[r] = permute(((uint64_t)c << 28) | d, kPC2, 48, 56);
        }
    }
    static uint32_t f(uint32_t r, uint64_t key) {
        const uint64_t x = permute(r, kE, 48, 32) ^ key;
        uint32_t out = 0;
        for (int i = 0; i < 8; i++) {
            const uint32_t six = (uint32_t)(x >> (42 - 6 * i)) & 0x3F;
            const uint32_t row = ((six >> 4) & 2) | (six & 1), col = (six >> 1) & 0xF;
            out = (out << 4) | kS[i][row * 16 + col];
        }
        return (uint32_t)permute(out, kP, 32, 32);
    }
    uint64_t crypt(uint64_t in, bool decrypt) const {
        const uint64_t ip = permute(in, kIP, 64, 64);
        uint32_t l = (uint32_t)(ip >> 32), r = (uint32_t)ip;
        for (int i = 0; i < 16; i++) {
            const uint32_t t = r;
            r = l ^ f(r, k[decrypt ? 15 - i : i]);
            l = t;
        }
        return permute(((uint64_t)r << 32) | l, kFP, 64, 64);
    }
};

uint64_t load_be(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
void store_be(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

}  // namespace

void tiger192(const uint8_t *data, size_t n, uint8_t out[24]) {
    Tiger t;
    size_t i = 0;
    for (; i + 64 <= n; i += 64) t.block(data + i);
    uint8_t last[128] = {};
    const size_t rem = n - i;
    memcpy(last, data + i, rem);
    last[rem] = 0x01;
    const size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    const uint64_t bits = (uint64_t)n * 8;
    for (int k = 0; k < 8; k++) last[total - 8 + k] = (uint8_t)(bits >> (8 * k));
    t.block(last);
    if (total == 128) t.block(last + 64);
    const uint64_t r[3] = {t.a, t.b, t.c};
    for (int w = 0; w < 3; w++)
        for (int k = 0; k < 8; k++) out[8 * w + k] = (uint8_t)(r[w] >> (8 * k));
}

void dw_iv(uint32_t seed, uint8_t iv[8]) {
    const uint8_t s[4] = {(uint8_t)seed, (uint8_t)(seed >> 8), (uint8_t)(seed >> 16), (uint8_t)(seed >> 24)};
    uint8_t h[24];
    tiger192(s, 4, h);
    memcpy(iv, h, 8);
}

void des3_cbc_encrypt(const uint8_t key[24], const uint8_t iv[8], uint8_t *buf, size_t n) {
    const Des k1(key), k2(key + 8), k3(key + 16);
    uint64_t chain = load_be(iv);
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint64_t v = load_be(buf + i) ^ chain;
        v = k3.crypt(k2.crypt(k1.crypt(v, false), true), false);
        store_be(buf + i, v);
        chain = v;
    }
}

void des3_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], uint8_t *buf, size_t n) {
    const Des k1(key), k2(key + 8), k3(key + 16);
    uint64_t chain = load_be(iv);
    for (size_t i = 0; i + 8 <= n; i += 8) {
        const uint64_t c = load_be(buf + i);
        const uint64_t v = k1.crypt(k2.crypt(k3.crypt(c, true), false), true) ^ chain;
        store_be(buf + i, v);
        chain = c;
    }
}

}  // namespace dish::dw
