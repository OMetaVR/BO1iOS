// In-process Demonware (DW) server: the online backend Black Ops talks to for sign-in, the lobby (LSG) connection and the services
// solo Zombies needs (title utilities, storage, profiles, ...). The game's own libbd client code runs unchanged; the runtime's
// Winsock layer (hle/net.cpp) resolves the Demonware host names to a virtual address and routes TCP connections to it here, so no
// real socket is ever opened. Protocol reference: docs/demonware.md.
#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace dish::dw {

// ---- crypto (hle/dw_crypto.cpp): the primitives libbd uses (libtomcrypt 3DES-CBC and the original Tiger-192)
void tiger192(const uint8_t *data, size_t n, uint8_t out[24]);
// libbd's initial vector for a message: the first 8 bytes of Tiger-192 over the 32-bit little-endian seed sent with it
void dw_iv(uint32_t seed, uint8_t iv[8]);
// 3DES-EDE in CBC mode with a 24-byte key (K1, K2, K3); n must be a multiple of 8
void des3_cbc_encrypt(const uint8_t key[24], const uint8_t iv[8], uint8_t *buf, size_t n);
void des3_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], uint8_t *buf, size_t n);

// ---- server (hle/dw_server.cpp)
// The virtual IPv4 address (network byte order as stored in sockaddr_in / hostent) Demonware host names resolve to.
constexpr uint32_t kVirtualIp = 0x01574A0Au;   // 10.74.87.1
// The local account's SteamID (Universe 1 Public, Type 1 Individual, Instance 1, AccountID 1), reported by the Steam layer too.
constexpr uint64_t kLocalSteamId = 0x0110000100000001ULL;
bool is_dw_host(const std::string &name);

// One TCP connection from the game. send() feeds client bytes in; the replies become readable through read().
class Session {
public:
    virtual ~Session() = default;
    virtual void client_send(const uint8_t *p, size_t n) = 0;
    virtual size_t available() = 0;
    virtual size_t read(uint8_t *p, size_t n) = 0;
};
std::shared_ptr<Session> connect(uint16_t port);

}  // namespace dish::dw
