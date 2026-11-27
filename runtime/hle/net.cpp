// wsock32 / ws2_32: a virtual network. The game's only peer is Demonware (sign-in, lobby and storage for the online-gated menus, which
// on PC include solo Zombies): its host names resolve to dw::kVirtualIp and TCP connections there are served in-process by the
// Demonware emulation (hle/dw_server.cpp). Nothing touches the host's network: every other name fails to resolve, connections to
// other addresses are refused, and UDP sockets accept and drop what is sent (no NAT probing, no peers).
#include "dish/dw.h"
#include "dish/heap.h"
#include "dish/hle.h"
#include "dish/log.h"
#include "dish/thread.h"
#include "dish/util.h"
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace dish {
namespace {

constexpr int32_t SOCKET_ERROR_ = -1;
constexpr uint32_t INVALID_SOCKET_ = 0xFFFFFFFFu;
constexpr uint32_t WSAEINVAL = 10022, WSAEWOULDBLOCK = 10035, WSAENOTSOCK = 10038, WSAEAFNOSUPPORT = 10047,
                   WSAENOTCONN = 10057, WSAECONNREFUSED = 10061, WSAHOST_NOT_FOUND = 11001;
constexpr uint32_t FIONBIO = 0x8004667Eu, FIONREAD = 0x4004667Fu;
constexpr int32_t SOCK_STREAM = 1, SOCK_DGRAM = 2;

struct VSock {
    int32_t type = SOCK_STREAM;
    bool nonblocking = false;
    uint16_t local_port = 0;   // host order
    uint32_t peer_ip = 0;      // as stored in sockaddr_in (network order)
    uint16_t peer_port = 0;    // host order
    std::shared_ptr<dw::Session> dw;
};

std::mutex g_mu;
std::condition_variable g_cv;   // a session got data (another guest thread sent a request)
std::map<uint32_t, std::shared_ptr<VSock>> g_socks;
uint32_t g_next = 0x100;
uint16_t g_next_port = 49152;

std::shared_ptr<VSock> find(uint32_t s) {
    std::lock_guard<std::mutex> lk(g_mu);
    auto it = g_socks.find(s);
    return it == g_socks.end() ? nullptr : it->second;
}
int32_t fail(uint32_t err) { set_last_error(err); return SOCKET_ERROR_; }
std::string ip_str(uint32_t ip) {
    char b[32];
    snprintf(b, sizeof b, "%u.%u.%u.%u", ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
    return b;
}
uint16_t be16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }

bool readable(const VSock &v) { return v.dw && v.dw->available() > 0; }
bool writable(const VSock &v) { return v.type == SOCK_DGRAM || v.dw != nullptr; }

uint32_t ws_WSAStartup(uint32_t ver, uint32_t data) {
    memset(guest_base + data, 0, 400);
    wr16(data, (uint16_t)ver);
    wr16(data + 2, 0x0202);
    write_astr(data + 4, 257, "BO1iOS virtual network (Demonware emulation)");
    write_astr(data + 261, 129, "Running");
    return 0;
}
int32_t ws_WSACleanup() { return 0; }
uint32_t ws_WSAGetLastError() { return get_last_error(); }
void ws_WSASetLastError(uint32_t e) { set_last_error(e); }

uint32_t ws_socket(int32_t af, int32_t type, int32_t) {
    if (af != 2 || (type != SOCK_STREAM && type != SOCK_DGRAM)) { set_last_error(WSAEAFNOSUPPORT); return INVALID_SOCKET_; }
    auto v = std::make_shared<VSock>();
    v->type = type;
    std::lock_guard<std::mutex> lk(g_mu);
    const uint32_t s = g_next;
    g_next += 4;
    g_socks[s] = v;
    LOGD(LC_HLE, "net: socket %s -> %x", type == SOCK_STREAM ? "tcp" : "udp", s);
    return s;
}
int32_t ws_closesocket(uint32_t s) {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_socks.erase(s) ? 0 : fail(WSAENOTSOCK);
}
int32_t ws_bind(uint32_t s, uint32_t addr, int32_t len) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (len < 16) return fail(WSAEINVAL);
    uint16_t port = be16(rd16(addr + 2));
    std::lock_guard<std::mutex> lk(g_mu);
    v->local_port = port ? port : g_next_port++;
    return 0;
}
int32_t ws_getsockname(uint32_t s, uint32_t addr, uint32_t plen) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (!addr || !plen || (int32_t)rd32(plen) < 16) return fail(WSAEINVAL);
    memset(guest_base + addr, 0, 16);
    wr16(addr, 2);
    wr16(addr + 2, be16(v->local_port));
    wr32(addr + 4, v->dw ? 0x0100007Fu : 0);   // connected sockets report a loopback-like local address
    wr32(plen, 16);
    return 0;
}
int32_t ws_ioctlsocket(uint32_t s, uint32_t cmd, uint32_t argp) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (cmd == FIONBIO) { v->nonblocking = argp && rd32(argp) != 0; return 0; }
    if (cmd == FIONREAD) { if (argp) wr32(argp, v->dw ? (uint32_t)v->dw->available() : 0); return 0; }
    return fail(WSAEINVAL);
}
int32_t ws_setsockopt(uint32_t s, int32_t, int32_t, uint32_t, int32_t) { return find(s) ? 0 : fail(WSAENOTSOCK); }
int32_t ws_getsockopt(uint32_t s, int32_t, int32_t, uint32_t val, uint32_t plen) {
    if (!find(s)) return fail(WSAENOTSOCK);
    if (val && plen && rd32(plen) >= 4) { wr32(val, 0); wr32(plen, 4); }   // SO_ERROR and friends: 0
    return 0;
}

int32_t ws_connect(uint32_t s, uint32_t addr, int32_t len) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (len < 16 || rd16(addr) != 2) return fail(WSAEAFNOSUPPORT);
    const uint16_t port = be16(rd16(addr + 2));
    const uint32_t ip = rd32(addr + 4);
    if (v->type != SOCK_STREAM) {   // connected UDP: remember the peer, datagrams are dropped anyway
        v->peer_ip = ip;
        v->peer_port = port;
        return 0;
    }
    if (ip != dw::kVirtualIp) {
        LOGI(LC_HLE, "net: connect %s:%u refused (no network)", ip_str(ip).c_str(), port);
        return fail(WSAECONNREFUSED);
    }
    v->peer_ip = ip;
    v->peer_port = port;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (!v->local_port) v->local_port = g_next_port++;
    }
    v->dw = dw::connect(port);
    LOGI(LC_HLE, "net: connect %x -> Demonware :%u", s, port);
    return 0;   // established immediately (also for non-blocking sockets: select reports it writable)
}
int32_t ws_listen(uint32_t s, int32_t) { return find(s) ? fail(WSAEINVAL) : fail(WSAENOTSOCK); }
uint32_t ws_accept(uint32_t s, uint32_t, uint32_t) { set_last_error(find(s) ? WSAEINVAL : WSAENOTSOCK); return INVALID_SOCKET_; }

int32_t ws_send(uint32_t s, uint32_t buf, int32_t len, int32_t) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (!v->dw) return fail(WSAENOTCONN);
    if (len <= 0) return 0;
    v->dw->client_send(guest_base + buf, (size_t)len);
    g_cv.notify_all();
    return len;
}
int32_t ws_recv(uint32_t s, uint32_t buf, int32_t len, int32_t) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (!v->dw) return fail(WSAENOTCONN);
    if (len <= 0) return 0;
    if (!v->dw->available()) {
        if (v->nonblocking) return fail(WSAEWOULDBLOCK);
        // blocking: replies are produced synchronously by send, so only another thread could still add data; wait a little
        std::unique_lock<std::mutex> lk(g_mu);
        g_cv.wait_for(lk, std::chrono::seconds(5), [&] { return v->dw->available() > 0; });
        if (!v->dw->available()) return fail(WSAEWOULDBLOCK);
    }
    return (int32_t)v->dw->read(guest_base + buf, (size_t)len);
}
int32_t ws_sendto(uint32_t s, uint32_t buf, int32_t len, int32_t flags, uint32_t to, int32_t) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    if (v->type == SOCK_STREAM) return ws_send(s, buf, len, flags);
    static bool logged = false;
    if (!logged && to) { logged = true; LOGI(LC_HLE, "net: UDP datagrams are dropped (first to %s:%u)", ip_str(rd32(to + 4)).c_str(), be16(rd16(to + 2))); }
    return len;
}
int32_t ws_recvfrom(uint32_t s, uint32_t, int32_t, int32_t, uint32_t, uint32_t) {
    auto v = find(s);
    if (!v) return fail(WSAENOTSOCK);
    return fail(WSAEWOULDBLOCK);   // no datagram ever arrives
}

// fd_set: u_int fd_count; SOCKET fd_array[64]
int32_t ws_select(int32_t, uint32_t rd, uint32_t wrs, uint32_t ex, uint32_t timeout) {
    using clock = std::chrono::steady_clock;
    int64_t wait_us = timeout ? (int64_t)(int32_t)rd32(timeout) * 1000000 + (int32_t)rd32(timeout + 4) : 100000;
    const auto deadline = clock::now() + std::chrono::microseconds(wait_us > 0 ? wait_us : 0);
    auto scan = [&](uint32_t set, bool want_read, bool commit) {
        if (!set) return 0;
        const uint32_t n = std::min<uint32_t>(rd32(set), 64);
        uint32_t keep = 0;
        for (uint32_t i = 0; i < n; i++) {
            const uint32_t s = rd32(set + 4 + 4 * i);
            auto v = find(s);
            const bool ready = v && (want_read ? readable(*v) : writable(*v));
            if (ready && commit) wr32(set + 4 + 4 * keep, s);
            keep += ready;
        }
        if (commit) wr32(set, keep);
        return (int)keep;
    };
    for (;;) {
        const int n = scan(rd, true, false) + scan(wrs, false, false);
        if (n > 0 || clock::now() >= deadline) {
            const int r = scan(rd, true, true) + scan(wrs, false, true);
            if (ex) wr32(ex, 0);
            return r;
        }
        std::unique_lock<std::mutex> lk(g_mu);
        g_cv.wait_until(lk, std::min(deadline, clock::now() + std::chrono::milliseconds(10)));
    }
}
int32_t ws_WSAFDIsSet(uint32_t s, uint32_t set) {
    if (!set) return 0;
    const uint32_t n = std::min<uint32_t>(rd32(set), 64);
    for (uint32_t i = 0; i < n; i++)
        if (rd32(set + 4 + 4 * i) == s) return 1;
    return 0;
}

int32_t ws_gethostname(uint32_t buf, int32_t len) {
    if (len < 12) { set_last_error(10014); return SOCKET_ERROR_; }
    write_astr(buf, (size_t)len, "BLACKOPS-PC");
    return 0;
}
// hostent { char *h_name; char **h_aliases; short h_addrtype; short h_length; char **h_addr_list; }, one per name (Winsock keeps it
// per thread until the next call; the game copies the address out right away)
uint32_t ws_gethostbyname(uint32_t pname) {
    const std::string name = pname ? read_astr(pname) : std::string();
    if (!dw::is_dw_host(name)) {
        LOGI(LC_HLE, "net: gethostbyname(%s): not found (no network)", name.c_str());
        set_last_error(WSAHOST_NOT_FOUND);
        return 0;
    }
    static std::map<std::string, uint32_t> cache;
    std::lock_guard<std::mutex> lk(g_mu);
    uint32_t &he = cache[name];
    if (!he) {
        const uint32_t n = (uint32_t)name.size() + 1;
        he = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, 16 + 8 + 8 + 4 + ((n + 3) & ~3u));
        const uint32_t aliases = he + 16, addrs = he + 24, addr = he + 32, str = he + 36;
        memcpy(guest_base + str, name.c_str(), n);
        wr32(he, str);
        wr32(he + 4, aliases);
        wr16(he + 8, 2);
        wr16(he + 10, 4);
        wr32(he + 12, addrs);
        wr32(addrs, addr);
        wr32(addr, dw::kVirtualIp);
        LOGI(LC_HLE, "net: gethostbyname(%s) -> %s (Demonware emulation)", name.c_str(), ip_str(dw::kVirtualIp).c_str());
    }
    return he;
}
uint32_t ws_gethostbyaddr(uint32_t, int32_t, int32_t) { set_last_error(WSAHOST_NOT_FOUND); return 0; }

uint32_t ws_htons(uint32_t v) { return be16((uint16_t)v); }
uint32_t ws_htonl(uint32_t v) { return __builtin_bswap32(v); }
uint32_t ws_inet_addr(uint32_t s) {
    unsigned a, b, c, d;
    char tail;
    std::string str = read_astr(s);
    if (sscanf(str.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return 0xFFFFFFFFu;
    return a | (b << 8) | (c << 16) | (d << 24);
}
uint32_t ws_inet_ntoa(uint32_t ip) {   // in_addr by value; the result buffer is per thread in Winsock
    static thread_local uint32_t buf = 0;
    if (!buf) buf = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, 16);
    write_astr(buf, 16, ip_str(ip));
    return buf;
}

}  // namespace

#define WS(name, fn)                     \
    HLE("wsock32.dll", name, Stdcall, fn); \
    HLE("ws2_32.dll", name, Stdcall, fn);
WS("WSAStartup", ws_WSAStartup)
WS("WSACleanup", ws_WSACleanup)
WS("WSAGetLastError", ws_WSAGetLastError)
WS("WSASetLastError", ws_WSASetLastError)
WS("socket", ws_socket)
WS("closesocket", ws_closesocket)
WS("bind", ws_bind)
WS("ioctlsocket", ws_ioctlsocket)
WS("setsockopt", ws_setsockopt)
WS("getsockopt", ws_getsockopt)
WS("getsockname", ws_getsockname)
WS("connect", ws_connect)
WS("listen", ws_listen)
WS("accept", ws_accept)
WS("send", ws_send)
WS("sendto", ws_sendto)
WS("recv", ws_recv)
WS("recvfrom", ws_recvfrom)
WS("select", ws_select)
WS("gethostname", ws_gethostname)
WS("gethostbyname", ws_gethostbyname)
WS("gethostbyaddr", ws_gethostbyaddr)
WS("htons", ws_htons)
WS("ntohs", ws_htons)
WS("htonl", ws_htonl)
WS("ntohl", ws_htonl)
WS("inet_addr", ws_inet_addr)
WS("inet_ntoa", ws_inet_ntoa)
WS("__WSAFDIsSet", ws_WSAFDIsSet)
#undef WS

}  // namespace dish
