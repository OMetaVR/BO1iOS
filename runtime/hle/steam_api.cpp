// steam_api.dll for a device without a Steam client. The game's files are the user's own, verified by SHA-256 at load (the BYO
// requirement); this layer only lets the Steam build run where no Steam client can exist. There is one local account (BLoggedOn
// true, a fixed individual SteamID, the persona name "Player") so the game's Demonware sign-in can run against the in-process
// Demonware emulation (hle/dw_server.cpp): RequestEncryptedAppTicket completes through its call result on the next
// SteamAPI_RunCallbacks and GetEncryptedAppTicket returns the data the game asked to include. Installed DLC is reported from the
// zone files present. There are no achievements, friends or overlay, and broadcast callbacks are never posted. Steam Cloud is a
// local folder (see cloud_method).
//
// The interfaces are guest objects whose vtables lead to host methods that report "nothing" (false, 0, empty strings, invalid IDs
// and API call handles). Vtable layouts and stack argument sizes come from the interface versions the game was built against
// (steam_ifaces.inc, generated from Open Steamworks headers and checked against the game's call sites): a wrong argument size would
// unbalance the guest stack, so every slot is described exactly.
#include "dish/call.h"
#include "dish/config.h"
#include "dish/dw.h"
#include "dish/heap.h"
#include "dish/hle.h"
#include "dish/log.h"
#include "dish/thunk.h"
#include "dish/util.h"
#include <atomic>
#include <vector>
#include <unordered_map>
#include <sys/stat.h>
#include <string>
#include <dirent.h>
#include <algorithm>
#include <cstring>
#include <mutex>

namespace dish {
namespace {

enum class SteamRet : uint8_t { Void, U32, U64, Float, Str, Ptr, Struct8 };
struct SteamMethod { const char *name; uint16_t arg_bytes; SteamRet ret; };
struct SteamIface { const char *name; const char *version; const SteamMethod *methods; size_t n; };
#include "steam_ifaces.inc"
constexpr size_t kIfaces = sizeof k_steam_ifaces / sizeof k_steam_ifaces[0];
constexpr uint32_t kGameAppId = 42700;

uint32_t g_objects[kIfaces];
uint32_t g_empty_str;
uint32_t g_player_str;
std::once_flag g_once;
std::atomic<uint8_t> g_logged[kIfaces][64];

// Asynchronous calls (SteamAPICall_t): the result is posted on the next SteamAPI_RunCallbacks to the CCallResult registered for the
// handle. The only one so far is the encrypted app ticket the Demonware sign-in asks for (hle/dw_server.cpp).
struct PendingCall { uint64_t handle; std::vector<uint8_t> result; };
std::mutex g_call_mu;
std::vector<PendingCall> g_calls;
std::unordered_map<uint64_t, uint32_t> g_call_results;   // handle -> CCallbackBase *
uint64_t g_next_call = 0x100;
std::vector<uint8_t> g_ticket_data;   // what the game asked RequestEncryptedAppTicket to include

uint64_t post_call(std::vector<uint8_t> result) {
    std::lock_guard<std::mutex> lk(g_call_mu);
    const uint64_t h = g_next_call++;
    g_calls.push_back({h, std::move(result)});
    return h;
}

bool has_dlc_file(const char *rel) {
    if (config().game_root.empty()) return false;
    struct stat st;
    std::string p = config().game_root + "/" + rel;
    return stat(p.c_str(), &st) == 0;
}

uint32_t check_dlc_installed(uint32_t appid) {
    bool ok = false;
    switch (appid) {
        case 42716: case 42717: ok = has_dlc_file("zone/English/en_zombie_cosmodrome.ff") || has_dlc_file("zone/common/zombie_cosmodrome.ff"); break;
        case 42718: case 42719: ok = has_dlc_file("zone/English/en_zombie_coast.ff") || has_dlc_file("zone/common/zombie_coast.ff"); break;
        case 42722: case 42723: ok = has_dlc_file("zone/English/en_zombie_temple.ff") || has_dlc_file("zone/common/zombie_temple.ff"); break;
        case 42724: case 42725: ok = has_dlc_file("zone/English/en_zombie_moon.ff") || has_dlc_file("zone/common/zombie_moon.ff"); break;
        default: break;
    }
    LOGI(LC_HLE, "Steam (offline) ISteamApps::BIsDlcInstalled(%u) -> %d", appid, ok ? 1 : 0);
    return ok ? 1u : 0u;
}

// ---- Steam Cloud (ISteamRemoteStorage) on a local folder: Dishonored keeps its saves (DishonoredN.sav, DisAutoSave0/1.sav,
// PROFILE.SAV ...) in Steam Cloud, so without this nothing is ever saved. Files live in <save_dir>/SteamCloud, the same names Steam
// uses in userdata/<id>/205100/remote/ (a player can copy their own PC saves in). Plain local storage: no account is involved.
std::mutex g_cloud_mu;
std::string cloud_dir() {
    std::string d = config().save_dir + "/SteamCloud";
    mkdir(d.c_str(), 0755);
    return d;
}
// guest file name -> host path; only plain names (Steam Cloud names have no directories here)
bool cloud_path(uint32_t gname, std::string *out) {
    if (!gname) return false;
    std::string n = (const char *)(guest_base + gname);
    if (n.empty() || n.size() > 255 || n.find('/') != std::string::npos || n.find('\\') != std::string::npos || n == "." || n == "..") return false;
    *out = cloud_dir() + "/" + n;
    return true;
}
std::vector<std::pair<std::string, uint32_t>> cloud_list() {
    std::vector<std::pair<std::string, uint32_t>> v;
    if (DIR *d = opendir(cloud_dir().c_str())) {
        while (dirent *e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            struct stat st;
            if (stat((cloud_dir() + "/" + e->d_name).c_str(), &st) == 0 && S_ISREG(st.st_mode)) v.push_back({e->d_name, (uint32_t)st.st_size});
        }
        closedir(d);
    }
    std::sort(v.begin(), v.end());
    return v;
}
// Returns true when the method is handled; r/hi receive the result.
bool cloud_method(const char *name, uint32_t esp, uint32_t *r, uint32_t *hi) {
    std::lock_guard<std::mutex> lk(g_cloud_mu);
    auto arg = [&](int i) { return rd32(esp + 4 + 4 * i); };
    std::string path;
    struct stat st;
    if (strstr(name, "File") && strcmp(name, "GetFileCount") && strcmp(name, "GetFileNameAndSize") && arg(0))
        LOGD(LC_HLE, "Steam Cloud: %s(%s)", name, (const char *)(guest_base + arg(0)));
    if (!strcmp(name, "FileWrite")) {   // (name, data, size) -> bool
        int32_t n = (int32_t)arg(2);
        bool ok = false;
        if (cloud_path(arg(0), &path) && n >= 0) {
            std::string tmp = path + ".tmp";
            if (FILE *f = fopen(tmp.c_str(), "wb")) {
                ok = n == 0 || fwrite(guest_base + arg(1), 1, (size_t)n, f) == (size_t)n;
                ok = fclose(f) == 0 && ok;
                ok = ok && rename(tmp.c_str(), path.c_str()) == 0;
                if (!ok) remove(tmp.c_str());
            }
        }
        LOGI(LC_HLE, "Steam Cloud: write %s (%d bytes)%s", (const char *)(guest_base + arg(0)), n, ok ? "" : " FAILED");
        *r = ok;
    } else if (!strcmp(name, "FileRead")) {   // (name, data, size) -> bytes read
        int32_t n = (int32_t)arg(2), got = 0;
        if (cloud_path(arg(0), &path) && n > 0)
            if (FILE *f = fopen(path.c_str(), "rb")) { got = (int32_t)fread(guest_base + arg(1), 1, (size_t)n, f); fclose(f); }
        *r = (uint32_t)got;
    } else if (!strcmp(name, "FileDelete") || !strcmp(name, "FileForget")) {
        bool ok = cloud_path(arg(0), &path) && (name[4] == 'F' || remove(path.c_str()) == 0);
        if (name[4] == 'D') LOGI(LC_HLE, "Steam Cloud: delete %s%s", (const char *)(guest_base + arg(0)), ok ? "" : " (not found)");
        *r = ok;
    } else if (!strcmp(name, "FileExists") || !strcmp(name, "FilePersisted")) {
        *r = cloud_path(arg(0), &path) && stat(path.c_str(), &st) == 0;
    } else if (!strcmp(name, "GetFileSize")) {
        *r = cloud_path(arg(0), &path) && stat(path.c_str(), &st) == 0 ? (uint32_t)st.st_size : 0;
    } else if (!strcmp(name, "GetFileTimestamp")) {   // int64 seconds since 1970
        uint64_t t = cloud_path(arg(0), &path) && stat(path.c_str(), &st) == 0 ? (uint64_t)st.st_mtime : 0;
        *r = (uint32_t)t; *hi = (uint32_t)(t >> 32);
    } else if (!strcmp(name, "GetFileCount")) {
        *r = (uint32_t)cloud_list().size();
    } else if (!strcmp(name, "GetFileNameAndSize")) {   // (index, int32 *size) -> const char *
        static std::unordered_map<std::string, uint32_t> names;   // guest copies of the names (stay valid, as Steam's do)
        auto v = cloud_list();
        uint32_t i = arg(0);
        if (i >= v.size()) { if (arg(1)) wr32(arg(1), 0); *r = g_empty_str; return true; }
        uint32_t &g = names[v[i].first];
        if (!g) {
            g = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, (uint32_t)v[i].first.size() + 1);
            if (g) memcpy(guest_base + g, v[i].first.c_str(), v[i].first.size() + 1);
        }
        if (arg(1)) wr32(arg(1), v[i].second);
        *r = g ? g : g_empty_str;
    } else if (!strcmp(name, "GetQuota")) {   // (int32 *total, int32 *available) -> bool
        uint64_t used = 0;
        for (auto &e : cloud_list()) used += e.second;
        const uint32_t total = 1u << 30;
        if (arg(0)) wr32(arg(0), total);
        if (arg(1)) wr32(arg(1), used < total ? total - (uint32_t)used : 0);
        *r = 1;
    } else if (!strcmp(name, "IsCloudEnabledForAccount") || !strcmp(name, "IsCloudEnabledForApp")) {
        *r = 1;
    } else if (!strcmp(name, "SetSyncPlatforms")) {
        *r = 1;
    } else if (!strcmp(name, "GetSyncPlatforms")) {
        *r = 0xFFFFFFFFu;   // k_ERemoteStoragePlatformAll
    } else {
        return false;
    }
    return true;
}

GuestRet steam_method(uint32_t esp, uint32_t, uint32_t, uint32_t) {
    const uint32_t aux = thunk_aux();
    const SteamIface &it = k_steam_ifaces[aux >> 8];
    const SteamMethod &m = it.methods[aux & 0xFF];
    if ((aux & 0xFF) < 64 && !g_logged[aux >> 8][aux & 0xFF].exchange(1))
        LOGI(LC_HLE, "Steam (offline) %s::%s", it.version, m.name);
    uint32_t r = 0, hi = 0;
    if (!strcmp(it.name, "RemoteStorage") && cloud_method(m.name, esp, &r, &hi)) return guest_ret(r, hi, m.arg_bytes);
    if (!strcmp(it.name, "User") && !strcmp(m.name, "GetUserDataFolder")) {
        // (char *buffer, int size) -> bool. The save code gives up when Steam has no per-user data folder (before it ever writes to
        // Steam Cloud); answer with a writable folder in the save directory (a folder, not an account).
        const std::string guest = config().guest_user_dir + "\\AppData\\Local\\SteamUserData\\42700\\local";
        const std::string host = config().save_dir + "/AppData/Local/SteamUserData/42700/local";
        for (size_t i = host.find('/', 1); ; i = host.find('/', i + 1)) {
            mkdir(host.substr(0, i).c_str(), 0755);
            if (i == std::string::npos) break;
        }
        uint32_t buf = rd32(esp + 4), size = rd32(esp + 8);
        if (buf && size > guest.size()) { memcpy(guest_base + buf, guest.c_str(), guest.size() + 1); r = 1; }
        return guest_ret(r, 0, m.arg_bytes);
    }
    if (!strcmp(it.name, "User") && !strcmp(m.name, "RequestEncryptedAppTicket")) {
        // (void *pDataToInclude, int cbDataToInclude) -> SteamAPICall_t; EncryptedAppTicketResponse_t { EResult m_eResult = OK }.
        // The ticket is the included data itself: the in-process Demonware server reads it as is (no Steam encryption to undo).
        const uint32_t p = rd32(esp + 4), n = std::min<uint32_t>(rd32(esp + 8), 4096);
        {
            std::lock_guard<std::mutex> lk(g_call_mu);
            g_ticket_data.assign(guest_base + p, guest_base + p + (p ? n : 0));
        }
        const uint64_t h = post_call({1, 0, 0, 0});
        LOGI(LC_HLE, "Steam: RequestEncryptedAppTicket(%u bytes) -> call %llx", n, (unsigned long long)h);
        return guest_ret((uint32_t)h, (uint32_t)(h >> 32), m.arg_bytes);
    }
    if (!strcmp(it.name, "User") && !strcmp(m.name, "GetEncryptedAppTicket")) {   // (void *pTicket, int cbMaxTicket, uint32 *pcbTicket) -> bool
        const uint32_t buf = rd32(esp + 4), max = rd32(esp + 8), pcb = rd32(esp + 12);
        std::lock_guard<std::mutex> lk(g_call_mu);
        if (g_ticket_data.empty() || !buf || max < g_ticket_data.size()) return guest_ret(0, 0, m.arg_bytes);
        memcpy(guest_base + buf, g_ticket_data.data(), g_ticket_data.size());
        if (pcb) wr32(pcb, (uint32_t)g_ticket_data.size());
        return guest_ret(1, 0, m.arg_bytes);
    }
    switch (m.ret) {
        case SteamRet::Void: case SteamRet::U64: case SteamRet::Ptr: break;
        case SteamRet::U32:
            if (!strcmp(it.name, "Utils") && !strcmp(m.name, "GetAppID")) r = kGameAppId;
            else if (!strcmp(it.name, "User") && !strcmp(m.name, "BLoggedOn")) r = 1;
            else if (!strcmp(it.name, "Apps") && !strcmp(m.name, "BIsSubscribed")) r = 1;
            else if (!strcmp(it.name, "Apps") && !strcmp(m.name, "BIsDlcInstalled")) r = check_dlc_installed(rd32(esp + 4));
            break;
        case SteamRet::Float: guest_thread->st0_ret = 0.0; break;
        case SteamRet::Str:
            if (!strcmp(it.name, "Friends") && !strcmp(m.name, "GetPersonaName")) r = g_player_str;
            else r = g_empty_str;
            break;
        case SteamRet::Struct8: {   // CSteamID / CGameID through the hidden result pointer (first stack argument)
            r = rd32(esp + 4);
            if (r) {
                if (!strcmp(it.name, "User") && !strcmp(m.name, "GetSteamID")) {
                    wr32(r, (uint32_t)dw::kLocalSteamId);
                    wr32(r + 4, (uint32_t)(dw::kLocalSteamId >> 32));
                } else {
                    wr32(r, 0);
                    wr32(r + 4, 0);
                }
            }
            break;
        }
    }
    return guest_ret(r, hi, m.arg_bytes);
}

void build_objects() {
    g_empty_str = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, 4);
    g_player_str = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, 16);
    if (g_player_str) memcpy(guest_base + g_player_str, "Player", 7);
    for (size_t i = 0; i < kIfaces; i++) {
        const SteamIface &it = k_steam_ifaces[i];
        uint32_t obj = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, 16 + 4 * (uint32_t)it.n);
        uint32_t vt = obj + 16;
        wr32(obj, vt);
        for (size_t s = 0; s < it.n; s++)
            wr32(vt + 4 * (uint32_t)s, thunk_addr(thunk_alloc(steam_method, TF_NEEDS_AUX, (uint32_t)(i << 8 | s), "steam_api.dll", it.methods[s].name)));
        g_objects[i] = obj;
    }
}
uint32_t iface(const char *name) {
    std::call_once(g_once, build_objects);
    for (size_t i = 0; i < kIfaces; i++)
        if (!strcmp(k_steam_ifaces[i].name, name)) return g_objects[i];
    return 0;
}

uint32_t steam_Init() {
    static bool logged = false;
    if (!logged) { logged = true; LOGI(LC_HLE, "SteamAPI_Init: no Steam client; offline Steam layer (local account for the Demonware emulation; no achievements or overlay)"); }
    return 1;   // bool true
}
void steam_Shutdown() {}
// Deliver the results of completed asynchronous calls to their CCallResult: vtable slot 0 is Run(void *pvParam, bool bIOFailure,
// SteamAPICall_t) (MSVC lays out the two Run overloads in reverse declaration order), thiscall, 16 bytes of arguments.
void steam_RunCallbacks() {
    std::vector<std::pair<uint32_t, PendingCall>> due;
    {
        std::lock_guard<std::mutex> lk(g_call_mu);
        for (auto c = g_calls.begin(); c != g_calls.end();) {
            auto r = g_call_results.find(c->handle);
            if (r == g_call_results.end()) { ++c; continue; }
            due.emplace_back(r->second, std::move(*c));
            g_call_results.erase(r);
            c = g_calls.erase(c);
        }
    }
    for (auto &d : due) {
        const uint32_t cb = d.first, param = heap_alloc(heap_process(), HEAP_ZERO_MEMORY, (uint32_t)d.second.result.size() + 4);
        memcpy(guest_base + param, d.second.result.data(), d.second.result.size());
        const uint64_t h = d.second.handle;
        guest_invoke(rd32(rd32(cb)), Conv::Thiscall, cb, param, 0u, (uint32_t)h, (uint32_t)(h >> 32));
        heap_free(heap_process(), 0, param);
    }
}
// Callback objects (broadcast callbacks) stay registered with nobody: none is ever posted.
void steam_RegisterCallback(uint32_t, uint32_t) {}
void steam_UnregisterCallback(uint32_t) {}
void steam_RegisterCallResult(uint32_t cb, uint64_t h) {   // (CCallbackBase *, SteamAPICall_t) on the stack: 4 + 8 bytes, cdecl
    std::lock_guard<std::mutex> lk(g_call_mu);
    g_call_results[h] = cb;
}
void steam_UnregisterCallResult(uint32_t cb, uint64_t h) {
    std::lock_guard<std::mutex> lk(g_call_mu);
    auto r = g_call_results.find(h);
    if (r != g_call_results.end() && r->second == cb) g_call_results.erase(r);
}
uint32_t steam_RestartAppIfNecessary(uint32_t) { return 0; }
uint32_t steam_GameServer_Init(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) { return 0; }
void steam_GameServer_RunCallbacks() {}
void steam_GameServer_Shutdown() {}
uint32_t steam_GameServer() { return 0; }                 // no game server interface (the game checks it)
uint32_t steam_MasterServerUpdater() { return 0; }
uint32_t steam_Apps() { return iface("Apps"); }
uint32_t steam_Friends() { return iface("Friends"); }
uint32_t steam_Matchmaking() { return iface("Matchmaking"); }
uint32_t steam_MatchmakingServers() { return iface("MatchmakingServers"); }
uint32_t steam_Networking() { return iface("Networking"); }
uint32_t steam_RemoteStorage() { return iface("RemoteStorage"); }
uint32_t steam_User() { return iface("User"); }
uint32_t steam_UserStats() { return iface("UserStats"); }
uint32_t steam_Utils() { return iface("Utils"); }

}  // namespace

HLE("steam_api.dll", "SteamAPI_Init", Cdecl, steam_Init);
HLE("steam_api.dll", "SteamAPI_Shutdown", Cdecl, steam_Shutdown);
HLE("steam_api.dll", "SteamAPI_RunCallbacks", Cdecl, steam_RunCallbacks);
HLE("steam_api.dll", "SteamAPI_RegisterCallback", Cdecl, steam_RegisterCallback);
HLE("steam_api.dll", "SteamAPI_UnregisterCallback", Cdecl, steam_UnregisterCallback);
HLE("steam_api.dll", "SteamAPI_RegisterCallResult", Cdecl, steam_RegisterCallResult);
HLE("steam_api.dll", "SteamAPI_UnregisterCallResult", Cdecl, steam_UnregisterCallResult);
HLE("steam_api.dll", "SteamAPI_RestartAppIfNecessary", Cdecl, steam_RestartAppIfNecessary);
HLE("steam_api.dll", "SteamGameServer_Init", Cdecl, steam_GameServer_Init);
HLE("steam_api.dll", "SteamGameServer_RunCallbacks", Cdecl, steam_GameServer_RunCallbacks);
HLE("steam_api.dll", "SteamGameServer_Shutdown", Cdecl, steam_GameServer_Shutdown);
HLE("steam_api.dll", "SteamGameServer", Cdecl, steam_GameServer);
HLE("steam_api.dll", "SteamMasterServerUpdater", Cdecl, steam_MasterServerUpdater);
HLE("steam_api.dll", "SteamApps", Cdecl, steam_Apps);
HLE("steam_api.dll", "SteamFriends", Cdecl, steam_Friends);
HLE("steam_api.dll", "SteamMatchmaking", Cdecl, steam_Matchmaking);
HLE("steam_api.dll", "SteamMatchmakingServers", Cdecl, steam_MatchmakingServers);
HLE("steam_api.dll", "SteamNetworking", Cdecl, steam_Networking);
HLE("steam_api.dll", "SteamRemoteStorage", Cdecl, steam_RemoteStorage);
HLE("steam_api.dll", "SteamUser", Cdecl, steam_User);
HLE("steam_api.dll", "SteamUserStats", Cdecl, steam_UserStats);
HLE("steam_api.dll", "SteamUtils", Cdecl, steam_Utils);

}  // namespace dish
