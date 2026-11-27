// Small DLLs: ole32, oleaut32, shell32, user32 (non-window parts), winmm, wsock32, xinput1_3, d3d9 (stubs), dinput8, dsound,
// iphlpapi, powrprof. Anything not implemented here is bound to an auto-generated stub (see binding.cpp).
#include "dish/heap.h"
#include "dish/hle.h"
#include "dish/platform.h"
#include "dish/thread.h"
#include "dish/util.h"
#include "dish/vfs.h"
#include <cstring>
#include <random>
#include <vector>

namespace dish {
namespace {

constexpr uint32_t S_OK_ = 0, E_FAIL_ = 0x80004005u, REGDB_E_CLASSNOTREG = 0x80040154u;

// ---- ole32
uint32_t ole_CoInitialize(uint32_t) { return S_OK_; }
uint32_t ole_CoInitializeEx(uint32_t, uint32_t) { return S_OK_; }
void ole_CoUninitialize() {}
uint32_t ole_CoCreateGuid(uint32_t out) {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    uint64_t a = rng(), b = rng();
    memcpy(guest_base + out, &a, 8);
    memcpy(guest_base + out + 8, &b, 8);
    wr8(out + 7, (rd8(out + 7) & 0x0F) | 0x40);
    wr8(out + 8, (rd8(out + 8) & 0x3F) | 0x80);
    return S_OK_;
}
uint32_t ole_CoCreateInstance(uint32_t clsid, uint32_t, uint32_t, uint32_t iid, uint32_t ppv) {
    if (clsid && iid && ppv) {
        uint32_t obj = 0, hr = 0;
        if (dsound_co_create(clsid, iid, &obj, &hr)) { wr32(ppv, obj); return hr; }
    }
    if (ppv) wr32(ppv, 0);
    LOGD(LC_HLE, "CoCreateInstance(%08x-...) -> REGDB_E_CLASSNOTREG", clsid ? rd32(clsid) : 0);
    return REGDB_E_CLASSNOTREG;
}
uint32_t ole_StringFromGUID2(uint32_t g, uint32_t buf, int32_t cch) {
    if (cch < 39) return 0;
    char tmp[40];
    snprintf(tmp, sizeof tmp, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", rd32(g), rd16(g + 4), rd16(g + 6), rd8(g + 8), rd8(g + 9),
             rd8(g + 10), rd8(g + 11), rd8(g + 12), rd8(g + 13), rd8(g + 14), rd8(g + 15));
    write_wstr(buf, (size_t)cch, utf8_to_utf16(tmp));
    return 39;
}
uint32_t ole_CLSIDFromString(uint32_t lpsz, uint32_t pclsid) {
    if (!lpsz || !pclsid) return 0x80070057u;   // E_INVALIDARG
    std::string s = read_wstr_utf8(lpsz);
    unsigned d1, d2, d3, b[8];
    if (sscanf(s.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &d1, &d2, &d3,
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11) {
        return 0x800401F3u;   // CO_E_CLASSSTRING
    }
    wr32(pclsid, d1);
    wr16(pclsid + 4, (uint16_t)d2);
    wr16(pclsid + 6, (uint16_t)d3);
    for (int i = 0; i < 8; i++) wr8(pclsid + 8 + i, (uint8_t)b[i]);
    return S_OK_;
}
uint32_t ole_CoTaskMemAlloc(uint32_t cb) { return heap_alloc(heap_process(), 0, cb ? cb : 1); }
void ole_CoTaskMemFree(uint32_t pv) { if (pv) heap_free(heap_process(), 0, pv); }

// ---- oleaut32
uint32_t oa_SysAllocStringLen(uint32_t s, uint32_t len) {
    uint32_t p = heap_alloc(heap_process(), 0, 4 + len * 2 + 2);
    if (!p) return 0;
    wr32(p, len * 2);
    if (s) memcpy(guest_base + p + 4, guest_base + s, len * 2);
    else memset(guest_base + p + 4, 0, len * 2);
    wr16(p + 4 + len * 2, 0);
    return p + 4;
}
uint32_t oa_SysAllocString(uint32_t s) { return s ? oa_SysAllocStringLen(s, (uint32_t)gwcslen(s)) : 0; }
void oa_SysFreeString(uint32_t b) { if (b) heap_free(heap_process(), 0, b - 4); }
uint32_t oa_SysStringLen(uint32_t b) { return b ? rd32(b - 4) / 2 : 0; }

// ---- shell32
uint32_t shell_folder(uint32_t csidl, uint32_t buf, bool wide) {
    std::string p = vfs_known_folder((int)csidl);
    if (p.empty()) return E_FAIL_;
    if (csidl & 0x8000) { uint32_t e; vfs_mkdir(p, &e); }
    if (wide) write_wstr(buf, 260, utf8_to_utf16(p));
    else write_astr(buf, 260, p);
    return S_OK_;
}
uint32_t sh_SHGetFolderPathW(uint32_t, uint32_t csidl, uint32_t, uint32_t, uint32_t buf) { return shell_folder(csidl, buf, true); }
uint32_t sh_SHGetFolderPathA(uint32_t, uint32_t csidl, uint32_t, uint32_t, uint32_t buf) { return shell_folder(csidl, buf, false); }
uint32_t sh_SHGetSpecialFolderPathW(uint32_t, uint32_t buf, uint32_t csidl, uint32_t) { return shell_folder(csidl, buf, true) == S_OK_; }
uint32_t sh_CommandLineToArgvW(uint32_t cmd, uint32_t pargc) {
    std::u16string s = read_wstr(cmd);
    std::vector<std::u16string> args;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == u' ' || s[i] == u'\t')) i++;
        if (i >= s.size()) break;
        std::u16string a;
        bool q = false;
        while (i < s.size() && (q || (s[i] != u' ' && s[i] != u'\t'))) {
            size_t bs = 0;
            while (i < s.size() && s[i] == u'\\') { bs++; i++; }
            if (i < s.size() && s[i] == u'"') {
                a.append(bs / 2, u'\\');
                if (bs % 2) a.push_back(u'"');
                else q = !q;
                i++;
            } else {
                a.append(bs, u'\\');
                if (i < s.size() && (q || (s[i] != u' ' && s[i] != u'\t'))) a.push_back(s[i++]);
            }
        }
        args.push_back(a);
    }
    size_t total = args.size() * 4 + 4;
    for (auto &a : args) total += (a.size() + 1) * 2;
    uint32_t base = heap_alloc(heap_process(), 0, (uint32_t)total);
    uint32_t dst = base + (uint32_t)args.size() * 4 + 4;
    for (size_t k = 0; k < args.size(); k++) {
        wr32(base + (uint32_t)k * 4, dst);
        write_wstr(dst, args[k].size() + 1, args[k]);
        dst += (uint32_t)(args[k].size() + 1) * 2;
    }
    wr32(base + (uint32_t)args.size() * 4, 0);
    wr32(pargc, (uint32_t)args.size());
    return base;
}
uint32_t sh_ShellExecuteW(uint32_t, uint32_t op, uint32_t file, uint32_t, uint32_t, uint32_t) {
    LOGI(LC_HLE, "ShellExecuteW(%s, %s) ignored", op ? read_wstr_utf8(op).c_str() : "", file ? read_wstr_utf8(file).c_str() : "");
    return 33;
}
uint32_t sh_ShellExecuteA(uint32_t, uint32_t op, uint32_t file, uint32_t, uint32_t, uint32_t) {
    LOGI(LC_HLE, "ShellExecuteA(%s, %s) ignored", op ? read_astr_utf8(op).c_str() : "", file ? read_astr_utf8(file).c_str() : "");
    return 33;
}

// ---- winmm waveOut/waveIn/mixer: report no device
uint32_t mm_waveOutOpen(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) { return 4; }   // MMSYSERR_NODRIVER
uint32_t mm_waveOutGetNumDevs() { return 0; }
uint32_t mm_waveInGetNumDevs() { return 0; }
uint32_t mm_mixerGetNumDevs() { return 0; }
uint32_t mm_mixerOpen(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) { return 2; }   // MMSYSERR_BADDEVICEID
uint32_t mm_mixerClose(uint32_t) { return 0; }
uint32_t mm_mixer3(uint32_t, uint32_t, uint32_t) { return 2; }

// ---- psapi
uint32_t ps_GetProcessMemoryInfo(uint32_t, uint32_t p, uint32_t cb) {
    if (!p || cb < 40) return 0;
    memset(guest_base + p, 0, cb);
    wr32(p + 0, cb);
    wr32(p + 8, 256u << 20);    // PeakWorkingSetSize
    wr32(p + 12, 256u << 20);   // WorkingSetSize
    wr32(p + 32, 256u << 20);   // PagefileUsage
    wr32(p + 36, 256u << 20);   // PeakPagefileUsage
    return 1;
}

// ---- d3dx9_43 (fallback stubs; log if ever called at runtime)
uint32_t d3dx_CompileShader(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t fn, uint32_t prof, uint32_t, uint32_t out, uint32_t err, uint32_t ct) {
    LOGW(LC_HLE, "D3DXCompileShader(%s, %s) -> E_FAIL", fn ? read_astr(fn).c_str() : "?", prof ? read_astr(prof).c_str() : "?");
    if (out) wr32(out, 0);
    if (err) wr32(err, 0);
    if (ct) wr32(ct, 0);
    return E_FAIL_;
}
uint32_t d3dx_SaveSurfaceToFileA(uint32_t path, uint32_t, uint32_t, uint32_t, uint32_t) {
    LOGW(LC_HLE, "D3DXSaveSurfaceToFileA(%s) -> E_FAIL", path ? read_astr(path).c_str() : "?");
    return E_FAIL_;
}
uint32_t d3dx_CreateBuffer(uint32_t, uint32_t out) {
    LOGW(LC_HLE, "D3DXCreateBuffer -> E_FAIL");
    if (out) wr32(out, 0);
    return E_FAIL_;
}
uint32_t d3dx_GetShaderConstantTable(uint32_t, uint32_t out) {
    LOGW(LC_HLE, "D3DXGetShaderConstantTable -> E_FAIL");
    if (out) wr32(out, 0);
    return E_FAIL_;
}
uint32_t d3dx_GetShaderSemantics(uint32_t, uint32_t, uint32_t pcnt) {
    LOGW(LC_HLE, "D3DXGetShaderInput/OutputSemantics -> E_FAIL");
    if (pcnt) wr32(pcnt, 0);
    return E_FAIL_;
}

uint32_t ip_GetAdaptersInfo(uint32_t, uint32_t) { return 232; }   // ERROR_NO_DATA
uint32_t pp_CallNtPowerInformation(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) { return 0xC00000BBu; }

}  // namespace

HLE("ole32.dll", "CoInitialize", Stdcall, ole_CoInitialize);
HLE("ole32.dll", "CoInitializeEx", Stdcall, ole_CoInitializeEx);
HLE("ole32.dll", "CoUninitialize", Stdcall, ole_CoUninitialize);
HLE("ole32.dll", "CoCreateGuid", Stdcall, ole_CoCreateGuid);
HLE("ole32.dll", "CoCreateInstance", Stdcall, ole_CoCreateInstance);
HLE("ole32.dll", "StringFromGUID2", Stdcall, ole_StringFromGUID2);
HLE("ole32.dll", "CLSIDFromString", Stdcall, ole_CLSIDFromString);
HLE("ole32.dll", "CoTaskMemAlloc", Stdcall, ole_CoTaskMemAlloc);
HLE("ole32.dll", "CoTaskMemFree", Stdcall, ole_CoTaskMemFree);
HLE("oleaut32.dll", "SysAllocString", Stdcall, oa_SysAllocString);
HLE("oleaut32.dll", "SysAllocStringLen", Stdcall, oa_SysAllocStringLen);
HLE("oleaut32.dll", "SysFreeString", Stdcall, oa_SysFreeString);
HLE("oleaut32.dll", "SysStringLen", Stdcall, oa_SysStringLen);
HLE("shell32.dll", "SHGetFolderPathW", Stdcall, sh_SHGetFolderPathW);
HLE("shell32.dll", "SHGetFolderPathA", Stdcall, sh_SHGetFolderPathA);
HLE("shell32.dll", "SHGetSpecialFolderPathW", Stdcall, sh_SHGetSpecialFolderPathW);
HLE("shell32.dll", "CommandLineToArgvW", Stdcall, sh_CommandLineToArgvW);
HLE("shell32.dll", "ShellExecuteW", Stdcall, sh_ShellExecuteW);
HLE("shell32.dll", "ShellExecuteA", Stdcall, sh_ShellExecuteA);
HLE("winmm.dll", "waveOutOpen", Stdcall, mm_waveOutOpen);
HLE("winmm.dll", "waveOutGetNumDevs", Stdcall, mm_waveOutGetNumDevs);
HLE("winmm.dll", "waveInGetNumDevs", Stdcall, mm_waveInGetNumDevs);
HLE("winmm.dll", "mixerGetNumDevs", Stdcall, mm_mixerGetNumDevs);
HLE("winmm.dll", "mixerOpen", Stdcall, mm_mixerOpen);
HLE("winmm.dll", "mixerClose", Stdcall, mm_mixerClose);
HLE("winmm.dll", "mixerGetDevCapsA", Stdcall, mm_mixer3);
HLE("winmm.dll", "mixerGetLineInfoA", Stdcall, mm_mixer3);
HLE("winmm.dll", "mixerGetLineControlsA", Stdcall, mm_mixer3);
HLE("winmm.dll", "mixerGetControlDetailsA", Stdcall, mm_mixer3);
HLE("winmm.dll", "mixerSetControlDetails", Stdcall, mm_mixer3);
HLE("psapi.dll", "GetProcessMemoryInfo", Stdcall, ps_GetProcessMemoryInfo);
HLE("d3dx9_43.dll", "D3DXCompileShader", Stdcall, d3dx_CompileShader);
HLE("d3dx9_43.dll", "D3DXSaveSurfaceToFileA", Stdcall, d3dx_SaveSurfaceToFileA);
HLE("d3dx9_43.dll", "D3DXCreateBuffer", Stdcall, d3dx_CreateBuffer);
HLE("d3dx9_43.dll", "D3DXGetShaderConstantTable", Stdcall, d3dx_GetShaderConstantTable);
HLE("d3dx9_43.dll", "D3DXGetShaderInputSemantics", Stdcall, d3dx_GetShaderSemantics);
HLE("d3dx9_43.dll", "D3DXGetShaderOutputSemantics", Stdcall, d3dx_GetShaderSemantics);
HLE("iphlpapi.dll", "GetAdaptersInfo", Stdcall, ip_GetAdaptersInfo);
HLE("powrprof.dll", "CallNtPowerInformation", Stdcall, pp_CallNtPowerInformation);

}  // namespace dish
