// offset_dumper.cpp — FiveM external offset dumper / verifier / header generator (x64 only)
// usage:
//   offset_dumper.exe                        -> dump offsets (build_offsets.json + offsets.hpp + dumper.log)
//   offset_dumper.exe --replay 0x1FBD4F0     -> force ReplayInterface, then dump
//   offset_dumper.exe verify <file>          -> re-validate an existing json
//   offset_dumper.exe header <file>          -> regenerate offsets.hpp from an existing json
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <vector>
#include <string>
#include <utility>
#include <algorithm>
#include <unordered_set>
#include <initializer_list>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

static HANDLE   g_h = nullptr;
static uint64_t g_base = 0;
static uint32_t g_size = 0;
static DWORD    g_pid = 0;
static FILE* g_log = nullptr;

static void Log(const char* fmt, ...)
{
    char b[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    printf("%s\n", b);
    if (g_log) { fprintf(g_log, "%s\n", b); fflush(g_log); }
}

// ---------------------------------------------------------------- memory
template <class T> static bool Rd(uint64_t a, T& out)
{
    SIZE_T got = 0;
    return ReadProcessMemory(g_h, (LPCVOID)a, &out, sizeof(T), &got) && got == sizeof(T);
}
template <class T> static T Rd(uint64_t a) { T v{}; Rd(a, v); return v; }
static bool RdBuf(uint64_t a, void* buf, size_t n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(g_h, (LPCVOID)a, buf, n, &got) && got == n;
}

static inline bool IsHeap(uint64_t p) { return p > 0x10000 && p < 0x0000700000000000ULL; }

static bool IsVtInModule(uint64_t p)
{
    if (!IsHeap(p)) return false;
    const uint64_t vt = Rd<uint64_t>(p);
    return vt >= g_base && vt < g_base + g_size;
}

static bool IsVec3Ok(float x, float y, float z)
{
    if (!(x == x && y == y && z == z)) return false;
    const float l = x * x + y * y + z * z;
    return l > 1.f && l < 4.0e8f;
}

static uint64_t Rip(uint64_t at, int opLen)
{
    const int32_t d = Rd<int32_t>(at + opLen);
    if (!d) return 0;
    return (uint64_t)(at + opLen + 4 + (int64_t)d);
}

static bool ParseSig(const char* s, std::vector<std::pair<uint8_t, bool>>& out)
{
    out.clear();
    for (const char* p = s; *p;)
    {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (*p == '?') { out.push_back({ 0, true }); while (*p && *p != ' ') ++p; continue; }
        char* e = nullptr;
        const unsigned long v = strtoul(p, &e, 16);
        if (e == p) return false;
        out.push_back({ (uint8_t)v, false });
        p = e;
    }
    return !out.empty();
}

static uint64_t FindSigN(const char* sigStr, int maxHits, std::vector<uint64_t>& out)
{
    std::vector<std::pair<uint8_t, bool>> sig;
    if (!ParseSig(sigStr, sig)) return 0;

    const size_t n = sig.size();
    const size_t CHUNK = 0x100000;
    std::vector<uint8_t> buf(CHUNK + n);

    for (uint64_t a = g_base; a < g_base + g_size && (int)out.size() < maxHits; a += CHUNK)
    {
        const size_t want = (size_t)std::min<uint64_t>(CHUNK + n, g_base + g_size - a);
        SIZE_T got = 0;
        if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < n) continue;

        for (size_t i = 0; i + n <= got && (int)out.size() < maxHits; ++i)
        {
            size_t k = 0;
            for (; k < n; ++k)
                if (sig[k].second && buf[i + k] != sig[k].first) break;
            if (k == n) out.push_back(a + i);
        }
    }
    return out.empty() ? 0 : out[0];
}

// ---------------------------------------------------------------- process
static DWORD GetPid()
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;

    if (Process32FirstW(snap, &pe))
        do {
            char n[260] = {};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, n, sizeof(n), nullptr, nullptr);
            std::string s(n);
            std::transform(s.begin(), s.end(), s.begin(), ::tolower);
            if (s.find("gameprocess.exe") != std::string::npos ||
                s.find("gtaprocess.exe") != std::string::npos)
            {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));

    CloseHandle(snap);
    return pid;
}

static uint64_t GetMainBase(DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    uint64_t base = 0;
    if (Module32FirstW(snap, &me)) base = (uint64_t)me.modBaseAddr;

    CloseHandle(snap);
    return base;
}

static uint32_t RealSize(uint64_t base)
{
    uint32_t total = 0;
    uint64_t addr = base;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(g_h, (LPCVOID)addr, &mbi, sizeof(mbi)))
    {
        if ((uint64_t)mbi.AllocationBase != base) break;
        if (mbi.Type != MEM_IMAGE) break;
        const uint64_t end = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        total = (uint32_t)(end - base);
        if (total > 0x40000000) break; // 1GB safety cap
        addr = end;
    }
    return total;
}

// ---------------------------------------------------------------- lists
static bool PedInList(uint64_t ped, uint64_t list, int cnt)
{
    if (!ped || !list || cnt <= 0) return false;
    const int n = cnt < 512 ? cnt : 512;
    for (int i = 0; i < n; ++i)
        if (Rd<uint64_t>(list + (uint64_t)i * 0x10) == ped) return true;
    return false;
}

// ---------------------------------------------------------------- predicates
static bool PredWorld(uint64_t g)
{
    const uint64_t w = Rd<uint64_t>(g);
    if (!IsVtInModule(w)) return false;
    const uint64_t p = Rd<uint64_t>(w + 0x8);
    return IsVtInModule(p);
}

static bool g_weakWorld = false;

static bool PredWorldStrong(uint64_t g)
{
    const uint64_t w = Rd<uint64_t>(g);
    if (!IsVtInModule(w)) return false;
    const uint64_t p = Rd<uint64_t>(w + 0x8);
    if (!IsVtInModule(p)) return false;

    float pos[3];
    if (!RdBuf(p + 0x90, pos, sizeof(pos))) return false;
    return IsVec3Ok(pos[0], pos[1], pos[2]);
}

static bool PredWorldAny(uint64_t g) { return g_weakWorld ? PredWorld(g) : PredWorldStrong(g); }

static float g_vp[3];
static int   g_sw = 0, g_sh = 0;

static bool W2SPlausible(uint64_t vp, uint64_t mOff)
{
    if (!vp || !g_sw || !g_sh) return false;

    float m[16];
    if (!RdBuf(vp + mOff, m, sizeof(m))) return false;
    for (float v : m)
        if (!(v == v) || fabsf(v) > 1.0e6f) return false;

    const float x = m[1] * g_vp[0] + m[5] * g_vp[1] + m[9] * g_vp[2] + m[13];
    const float y = m[2] * g_vp[0] + m[6] * g_vp[1] + m[10] * g_vp[2] + m[14];
    const float z = m[3] * g_vp[0] + m[7] * g_vp[1] + m[11] * g_vp[2] + m[15];
    if (z <= 0.1f) return false;

    const float iz = 1.f / z;
    const float sx = g_sw * 0.5f + (x * iz) * g_sw * 0.5f;
    const float sy = g_sh * 0.5f - (y * iz) * g_sh * 0.5f;

    return fabsf(sx - g_sw * 0.5f) < g_sw * 0.35f &&
        fabsf(sy - g_sh * 0.5f) < g_sh * 0.35f;
}

static bool PredVpGlobal(uint64_t g)
{
    const uint64_t vp = Rd<uint64_t>(g);
    if (!IsVtInModule(vp)) return false;

    const uint64_t pre[] = { 0x24CULL, 0x250ULL, 0x2E0ULL, 0x2F0ULL, 0x260ULL };
    for (uint64_t mo : pre)
        if (W2SPlausible(vp, mo)) return true;

    for (uint64_t mo = 0x100; mo <= 0x3000; mo += 4)
        if (W2SPlausible(vp, mo)) return true;

    return false;
}

static bool CameraValid(uint64_t g, uint64_t localPed)
{
    if (!g || !localPed) return false;

    const uint64_t dir = Rd<uint64_t>(g);
    if (!IsVtInModule(dir)) return false;

    float lp[3];
    if (!RdBuf(localPed + 0x90, lp, sizeof(lp))) return false;
    if (!IsVec3Ok(lp[0], lp[1], lp[2])) return false;

    const uint64_t offs[] = { 0x2C0ULL, 0x3C0ULL };
    for (uint64_t off : offs)
    {
        const uint64_t cam = Rd<uint64_t>(dir + off);
        if (!IsVtInModule(cam)) continue;

        float c[3];
        if (!RdBuf(cam + 0x60, c, sizeof(c))) continue;
        if (!IsVec3Ok(c[0], c[1], c[2])) continue;

        const float dx = c[0] - lp[0], dy = c[1] - lp[1], dz = c[2] - lp[2];
        if (sqrtf(dx * dx + dy * dy + dz * dz) < 150.f) return true;
    }
    return false;
}

// ---------------------------------------------------------------- scanners
static uint64_t ScanGlobals(bool (*pred)(uint64_t))
{
    const size_t CHUNK = 0x100000;
    std::vector<uint8_t> buf(CHUNK + 8);

    for (uint64_t a = g_base; a < g_base + g_size; a += CHUNK)
    {
        const size_t want = (size_t)std::min<uint64_t>(CHUNK + 8, g_base + g_size - a);
        SIZE_T got = 0;
        if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;

        for (size_t i = 0; i + 8 <= got; i += 8)
        {
            uint64_t v = 0;
            memcpy(&v, buf.data() + i, 8);
            if (!IsHeap(v)) continue;
            if (pred(a + i)) return a + i;
        }
    }
    return 0;
}

// writable regions only: far fewer false positives than a whole-image scan
static uint64_t ScanWritable(bool (*pred)(uint64_t))
{
    uint64_t addr = g_base;
    MEMORY_BASIC_INFORMATION mbi{};
    const size_t CH = 0x100000;
    std::vector<uint8_t> buf(CH + 8);

    while (VirtualQueryEx(g_h, (LPCVOID)addr, &mbi, sizeof(mbi)))
    {
        const uint64_t rbase = (uint64_t)mbi.BaseAddress;
        const uint64_t rend = rbase + (uint64_t)mbi.RegionSize;
        addr = rend;
        if (rbase >= g_base + g_size) break;
        if ((uint64_t)mbi.AllocationBase != g_base) continue;
        if (mbi.State != MEM_COMMIT) continue;

        const DWORD okp = PAGE_READWRITE | PAGE_WRITECOPY |
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (!(mbi.Protect & okp)) continue;

        const uint64_t lim = rend < g_base + g_size ? rend : g_base + g_size;
        for (uint64_t a = rbase; a < lim; a += CH)
        {
            const size_t want = (size_t)std::min<uint64_t>(CH + 8, lim - a);
            SIZE_T got = 0;
            if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;

            for (size_t i = 0; i + 8 <= got; i += 8)
            {
                uint64_t v = 0;
                memcpy(&v, buf.data() + i, 8);
                if (!IsHeap(v)) continue;
                if (pred(a + i)) return a + i;
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------- ped list
struct PedList { uint64_t ifc = 0, arr = 0; int cnt = 0; uint32_t ifcOff = 0, listOff = 0; };

static bool ValidPedList(uint64_t arr, int cnt, int minHits)
{
    if (!IsHeap(arr) || cnt <= 0 || cnt > 512) return false;
    const int n = cnt < 32 ? cnt : 32;
    int hits = 0;
    for (int i = 0; i < n; ++i)
        if (IsVtInModule(Rd<uint64_t>(arr + (uint64_t)i * 0x10)))
            if (++hits >= minHits) return true;
    return false;
}

static bool ProbePedList(uint64_t ifc, PedList& out)
{
    if (!IsHeap(ifc)) return false;

    int bestHits = 0;
    uint64_t bestArr = 0;
    int bestCnt = 0;
    uint32_t bestOff = 0;

    for (uint32_t o = 0x80; o <= 0x220; o += 8)
    {
        // layout A: array pointer at +o, count right after it
        const uint64_t arr = Rd<uint64_t>(ifc + o);
        for (int cs = 8; cs <= 0xC; cs += 4)
        {
            const int cnt = Rd<int>(ifc + o + cs);
            if (!ValidPedList(arr, cnt, 1)) continue;

            int hits = 0;
            for (int i = 0; i < cnt && i < 32; ++i)
                if (IsVtInModule(Rd<uint64_t>(arr + (uint64_t)i * 0x10)))
                    if (++hits >= 3) break;

            if (hits > bestHits) { bestHits = hits; bestArr = arr; bestCnt = cnt; bestOff = o; }
        }

        // layout B: inline array, count at +0x1000 / +0x1004
        for (int cs = 0; cs <= 4; cs += 4)
        {
            const int cnt = Rd<int>(ifc + o + 0x1000 + cs);
            if (!ValidPedList(ifc + o, cnt, 1)) continue;

            int hits = 0;
            for (int i = 0; i < cnt && i < 32; ++i)
                if (IsVtInModule(Rd<uint64_t>(ifc + o + (uint64_t)i * 0x10)))
                    if (++hits >= 3) break;

            if (hits > bestHits) { bestHits = hits; bestArr = ifc + o; bestCnt = cnt; bestOff = o; }
        }
    }

    if (bestHits < 1) return false;

    out.ifc = ifc;
    out.arr = bestArr;
    out.cnt = bestCnt;
    out.listOff = bestOff;
    out.ifcOff = (uint32_t)(ifc - g_base);
    return true;
}

// ---------------------------------------------------------------- replay
static uint32_t g_childOff = 0x18;  // CPedInterface offset inside ReplayInterface
static uint32_t g_listOff = 0x100;  // ped array offset inside CPedInterface (learned)

static bool PredReplayStrict(uint64_t g, uint32_t* childOff, uint32_t* listOff)
{
    const uint64_t r = Rd<uint64_t>(g);
    if (!IsVtInModule(r)) return false;

    const uint32_t kids[] = { 0x18, 0x10, 0x20, 0x28 };
    for (uint32_t k : kids)
    {
        const uint64_t ifc = Rd<uint64_t>(r + k);
        if (!IsHeap(ifc)) continue;

        for (uint32_t o = 0x80; o <= 0x220; o += 8)
        {
            const uint64_t arr = Rd<uint64_t>(ifc + o);
            for (int cs = 8; cs <= 0xC; cs += 4)
                if (ValidPedList(arr, Rd<int>(ifc + o + cs), 2))
                {
                    if (childOff) *childOff = k;
                    if (listOff)  *listOff = o;
                    return true;
                }
            for (int cs = 0; cs <= 4; cs += 4)
                if (ValidPedList(ifc + o, Rd<int>(ifc + o + 0x1000 + cs), 2))
                {
                    if (childOff) *childOff = k;
                    if (listOff)  *listOff = o;
                    return true;
                }
        }
    }
    return false;
}

static bool PredReplay(uint64_t g) { return PredReplayStrict(g, nullptr, nullptr); }

static bool PredReplayScan(uint64_t addr)
{
    return PredReplayStrict(addr, &g_childOff, &g_listOff);
}

static uint64_t ResolveReplayOnce()
{
    std::vector<uint64_t> hits;
    FindSigN("48 8D 0D ? ? ? ? 48 8B D7 E8", 16, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && PredReplayStrict(g, &g_childOff, &g_listOff))
        {
            Log("[+] ReplayInterface = +0x%X (sig) child=+0x%X list=+0x%X",
                (unsigned)(g - g_base), g_childOff, g_listOff);
            return g;
        }
    }

    const uint64_t g = ScanWritable(PredReplayScan);
    if (g)
        Log("[+] ReplayInterface = +0x%X (scan) child=+0x%X list=+0x%X",
            (unsigned)(g - g_base), g_childOff, g_listOff);
    return g;
}

// strong path: the ped list must contain the local ped
static bool TryReplayForPed(uint64_t g, uint64_t localPed, PedList& out)
{
    const uint64_t r = Rd<uint64_t>(g);
    if (!IsVtInModule(r)) return false;

    const uint32_t kids[] = { 0x18, 0x10, 0x20, 0x28 };
    for (uint32_t k : kids)
    {
        const uint64_t ifc = Rd<uint64_t>(r + k);
        if (!IsHeap(ifc)) continue;

        for (uint32_t o = 0x80; o <= 0x220; o += 8)
        {
            const uint64_t arr = Rd<uint64_t>(ifc + o);
            for (int cs = 8; cs <= 0xC; cs += 4)
            {
                const int cnt = Rd<int>(ifc + o + cs);
                if (!IsHeap(arr) || cnt <= 0 || cnt > 512) continue;
                if (!PedInList(localPed, arr, cnt)) continue;

                out.ifc = ifc; out.arr = arr; out.cnt = cnt;
                out.ifcOff = (uint32_t)(ifc - g_base); out.listOff = o;
                g_childOff = k; g_listOff = o;
                return true;
            }
            for (int cs = 0; cs <= 4; cs += 4)
            {
                const int cnt = Rd<int>(ifc + o + 0x1000 + cs);
                if (cnt <= 0 || cnt > 512) continue;
                if (!PedInList(localPed, ifc + o, cnt)) continue;

                out.ifc = ifc; out.arr = ifc + o; out.cnt = cnt;
                out.ifcOff = (uint32_t)(ifc - g_base); out.listOff = o;
                g_childOff = k; g_listOff = o;
                return true;
            }
        }
    }
    return false;
}

static uint64_t FindReplayForPed(uint64_t localPed, PedList& out)
{
    std::vector<uint64_t> hits;
    FindSigN("48 8D 0D ? ? ? ? 48 8B D7 E8", 16, hits);
    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g) continue;
        if (TryReplayForPed(g, localPed, out))
        {
            Log("[+] ReplayInterface = +0x%X (sig, localPed in list)", (unsigned)(g - g_base));
            return g;
        }
    }

    uint64_t addr = g_base;
    MEMORY_BASIC_INFORMATION mbi{};
    const size_t CH = 0x100000;
    std::vector<uint8_t> buf(CH + 8);

    while (VirtualQueryEx(g_h, (LPCVOID)addr, &mbi, sizeof(mbi)))
    {
        const uint64_t rbase = (uint64_t)mbi.BaseAddress;
        const uint64_t rend = rbase + (uint64_t)mbi.RegionSize;
        addr = rend;
        if (rbase >= g_base + g_size) break;
        if ((uint64_t)mbi.AllocationBase != g_base) continue;
        if (mbi.State != MEM_COMMIT) continue;

        const DWORD okp = PAGE_READWRITE | PAGE_WRITECOPY |
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (!(mbi.Protect & okp)) continue;

        const uint64_t lim = rend < g_base + g_size ? rend : g_base + g_size;
        for (uint64_t a = rbase; a < lim; a += CH)
        {
            const size_t want = (size_t)std::min<uint64_t>(CH + 8, lim - a);
            SIZE_T got = 0;
            if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;

            for (size_t i = 0; i + 8 <= got; i += 8)
            {
                uint64_t g = 0;
                memcpy(&g, buf.data() + i, 8);
                if (!IsHeap(g)) continue;
                if (TryReplayForPed(g, localPed, out))
                {
                    Log("[+] ReplayInterface = +0x%X (scan, localPed in list)",
                        (unsigned)((a + i) - g_base));
                    return a + i;
                }
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------- world
static uint64_t ResolveWorldStrong()
{
    std::vector<uint64_t> hits;
    FindSigN("48 8B 05 ? ? ? ? 48 8B 48 08 48 85 C9 74 07", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && PredWorldAny(g))
        {
            Log("[+] World = +0x%X (sig)", (unsigned)(g - g_base));
            return g;
        }
    }

    const uint64_t g = ScanWritable(PredWorldAny);
    if (g) Log("[+] World = +0x%X (scan)", (unsigned)(g - g_base));
    return g;
}

// ---------------------------------------------------------------- field resolvers
static uint64_t ResolvePedPos(uint64_t list, int cnt)
{
    std::vector<uint64_t> peds;
    for (int i = 0; i < cnt && peds.size() < 8; ++i)
    {
        const uint64_t p = Rd<uint64_t>(list + (uint64_t)i * 0x10);
        if (IsHeap(p)) peds.push_back(p);
    }
    if (peds.size() < 2) return 0;

    uint32_t bestOff = 0;
    int bestHits = 0;

    for (uint32_t off = 0x20; off <= 0x400; off += 8)
    {
        float a[3];
        if (!RdBuf(peds[0] + off, a, sizeof(a))) continue;
        if (!IsVec3Ok(a[0], a[1], a[2])) continue;
        if (fabsf(a[0]) < 50.f && fabsf(a[1]) < 50.f) continue;

        int hits = 1;
        for (size_t k = 1; k < peds.size() && k < 6; ++k)
        {
            float b[3];
            if (!RdBuf(peds[k] + off, b, sizeof(b))) continue;
            if (!IsVec3Ok(b[0], b[1], b[2])) continue;

            const float dx = b[0] - a[0], dy = b[1] - a[1], dz = b[2] - a[2];
            if (sqrtf(dx * dx + dy * dy + dz * dz) < 1500.f) ++hits;
        }

        if (hits < 2 || hits <= bestHits) continue;
        bestHits = hits;
        bestOff = off;
    }

    if (!bestOff) return 0;
    Log("[+] PedPos = +0x%X (%d ped)", bestOff, bestHits);
    return bestOff;
}

static uint64_t ResolveViewPort(const float* probe, int sw, int sh, uint64_t& outVm)
{
    memcpy(g_vp, probe, sizeof(g_vp));
    g_sw = sw;
    g_sh = sh;

    std::vector<uint64_t> hits;
    FindSigN("48 8B 15 ? ? ? ? 48 8D 2D ? ? ? ? 48 8B CD", 6, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g) continue;

        const uint64_t vp = Rd<uint64_t>(g);
        if (!IsVtInModule(vp)) continue;

        for (uint64_t mo = 0x100; mo <= 0x3000; mo += 4)
            if (W2SPlausible(vp, mo))
            {
                outVm = mo;
                Log("[+] ViewPort = +0x%X VM = +0x%X (sig)", (unsigned)(g - g_base), (unsigned)mo);
                return g;
            }
    }

    const uint64_t g = ScanGlobals(PredVpGlobal);
    if (!g) return 0;

    const uint64_t vp = Rd<uint64_t>(g);
    for (uint64_t mo = 0x100; mo <= 0x3000; mo += 4)
        if (W2SPlausible(vp, mo))
        {
            outVm = mo;
            Log("[+] ViewPort = +0x%X VM = +0x%X (scan)", (unsigned)(g - g_base), (unsigned)mo);
            return g;
        }
    return 0;
}

static uint64_t ResolveCamera(uint64_t localPed)
{
    std::vector<uint64_t> hits;
    FindSigN("48 8B 05 ? ? ? ? 48 8B 98 ? ? ? ? EB", 6, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && CameraValid(g, localPed))
        {
            Log("[+] Camera = +0x%X (sig)", (unsigned)(g - g_base));
            return g;
        }
    }

    for (uint64_t g = g_base; g < g_base + g_size; g += 8)
        if (CameraValid(g, localPed))
        {
            Log("[+] Camera = +0x%X (scan)", (unsigned)(g - g_base));
            return g;
        }

    return 0;
}

static uint64_t ResolveBlipList()
{
    std::vector<uint64_t> hits;
    FindSigN("4C 8D 05 ? ? ? ? 0F B7 C1", 6, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g) continue;

        int vt = 0, wp = 0;
        for (int i = 0; i < 2000; ++i)
        {
            const uint64_t b = Rd<uint64_t>(g + (uint64_t)i * 8);
            if (!IsVtInModule(b)) continue;
            ++vt;
            if (Rd<int>(b + 0x48) == 4 && Rd<int>(b + 0x40) == 8) ++wp;
        }

        if (vt >= 5)
        {
            Log("[+] BlipList = +0x%X (blips=%d waypointHits=%d)", (unsigned)(g - g_base), vt, wp);
            return g;
        }
    }
    return 0;
}

static void ResolveAiming(uint64_t list, int cnt, uint64_t& aiming, uint64_t& aimingAt)
{
    std::vector<uint64_t> hits;
    FindSigN("80 3D ? ? ? ? 00 74 ? 48 8B 05", 6, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g1 = Rip(a, 2);
        const uint64_t g2 = Rip(a + 9, 3);
        if (!g1 || !g2) continue;

        const uint8_t b = Rd<uint8_t>(g1);
        if (b > 1) continue;

        const uint64_t at = Rd<uint64_t>(g2);
        Log("[+] bIsPlayerAiming = +0x%X (val=%d) | PlayerAimingAt = +0x%X (%s)",
            (unsigned)(g1 - g_base), b, (unsigned)(g2 - g_base),
            PedInList(at, list, cnt) ? "ped in list" : "no ped now - aim at someone and rerun");

        aiming = g1;
        aimingAt = g2;
        return;
    }
    Log("[-] aiming sig not found");
}

static void ResolveHandleBullet(uint64_t& handleBullet, uint64_t& cave)
{
    std::vector<uint64_t> hits;
    FindSigN("F3 41 0F 10 19 F3 41 0F 10 41 04 F3 41 0F 10 51 08", 6, hits);

    for (uint64_t a : hits)
    {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(g_h, (LPCVOID)a, &mbi, sizeof(mbi))) continue;

        const DWORD ex = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (!(mbi.Protect & ex)) continue;

        Log("[+] HandleBullet = +0x%X (prot=0x%X)", (unsigned)(a - g_base), mbi.Protect);
        handleBullet = a;
        break;
    }
    if (!handleBullet) Log("[-] HandleBullet sig not found");

    for (uint64_t o = 0x200; o < 0x600; ++o)
    {
        bool zero = true;
        for (uint64_t k = 0; k < 0x40; ++k)
            if (Rd<uint8_t>(g_base + o + k) != 0) { zero = false; break; }

        if (zero)
        {
            cave = o;
            Log("[+] cave = +0x%X (0x40 zero bytes)", (unsigned)o);
            break;
        }
    }
}

static void ResolveStruct(uint64_t ped, uint64_t& pedHealth, uint64_t& maxHealth,
    uint64_t& armor, uint64_t& playerInfo, uint64_t& frag)
{
    // health / maxhealth — health carries the +100 bias, max sits right after
    int bestHp = -1;
    for (uint32_t off = 0x240; off <= 0x340; off += 4)
    {
        const float h = Rd<float>(ped + off);
        const float m = Rd<float>(ped + off + 4);
        if (!(h >= 100.f && h < 3000.f)) continue;
        if (!(m > 1.f && m < 5000.f)) continue;
        if (m < h - 1.f) continue;

        int score = 0;
        if (fabsf(h - m) < 0.5f)    score += 4;
        if (fabsf(h - 200.f) < 60.f) score += 3;
        if (fabsf(m - 200.f) < 60.f) score += 2;

        if (score > bestHp) { bestHp = score; pedHealth = off; maxHealth = off + 4; }
    }
    if (pedHealth)
        Log("[+] health/max = +0x%X/+0x%X (%.1f / %.1f)", (unsigned)pedHealth, (unsigned)maxHealth,
            Rd<float>(ped + pedHealth), Rd<float>(ped + maxHealth));

    // armor — float and int agree, 1..100
    int bestArmor = -1;
    for (uint32_t off = 0x1400; off <= 0x1600; off += 4)
    {
        const float a = Rd<float>(ped + off);
        const int   ai = Rd<int>(ped + off);
        if (!(a > 0.f && a <= 100.f)) continue;
        if (ai < 0 || ai > 100) continue;
        if (fabsf(a - (float)ai) > 0.01f) continue;

        if (ai > bestArmor) { bestArmor = ai; armor = off; }
    }
    if (armor) Log("[+] armor = +0x%X (%.1f)", (unsigned)armor, Rd<float>(ped + armor));

    // PlayerInfo — heap ptr with vtable and a sane net id
    for (uint32_t off = 0x1000; off <= 0x1200; off += 8)
    {
        const uint64_t p = Rd<uint64_t>(ped + off);
        if (!IsVtInModule(p)) continue;

        const int id = Rd<int>(p + 0xE8);
        if (id > 0 && id < 1024)
        {
            playerInfo = off;
            Log("[+] PlayerInfo = +0x%X (netId=%d)", (unsigned)off, id);
            break;
        }
    }

    // FragInsNmGTA — ptr -> +0x68 -> +0x178 -> heap (crSkeletonData)
    for (uint32_t off = 0x1000; off <= 0x1600; off += 8)
    {
        const uint64_t p = Rd<uint64_t>(ped + off);
        if (!IsHeap(p)) continue;
        const uint64_t q = Rd<uint64_t>(p + 0x68);
        if (!IsHeap(q)) continue;
        const uint64_t r = Rd<uint64_t>(q + 0x178);
        if (!IsHeap(r)) continue;

        frag = off;
        Log("[+] FragInsNmGTA = +0x%X", (unsigned)off);
        break;
    }

    if (!pedHealth)  pedHealth = 0x280;
    if (!maxHealth)  maxHealth = 0x284;
    if (!armor)      armor = 0x150C;
    if (!playerInfo) playerInfo = 0x10A8;
    if (!frag)       frag = 0x1430;
}

// ---------------------------------------------------------------- build fingerprint
static uint64_t Fnv1a(const void* data, size_t n, uint64_t h = 0xcbf29ce484222325ULL)
{
    const uint8_t* p = (const uint8_t*)data;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}

// PE header + first .text page + image size -> stable per build
static uint64_t HashBuild()
{
    uint8_t hdr[0x400] = {};
    if (!RdBuf(g_base, hdr, sizeof(hdr))) return 0;

    uint64_t h = Fnv1a(hdr, sizeof(hdr));

    const uint32_t lfanew = *(const uint32_t*)(hdr + 0x3C);
    if (lfanew && lfanew < 0x400)
    {
        h = Fnv1a(hdr + lfanew + 0x08, 4, h); // TimeDateStamp
        h = Fnv1a(hdr + lfanew + 0x40, 4, h); // CheckSum
    }

    uint8_t text[0x1000] = {};
    if (RdBuf(g_base + 0x1000, text, sizeof(text))) h = Fnv1a(text, sizeof(text), h);
    h = Fnv1a(&g_size, sizeof(g_size), h);
    return h;
}

// ---------------------------------------------------------------- json
static void WriteJson(const std::vector<std::pair<const char*, uint64_t>>& kv, const char* path)
{
    FILE* f = nullptr;
    fopen_s(&f, path, "w");
    if (!f) { Log("[-] cannot write %s", path); return; }

    fprintf(f, "{\n");
    bool first = true;
    for (const auto& p : kv)
    {
        if (!p.second) continue;
        fprintf(f, "%s  \"%s\": \"0x%llX\"", first ? "" : ",\n", p.first, (unsigned long long)p.second);
        first = false;
    }
    fprintf(f, "\n}\n");
    fclose(f);
    Log("[+] wrote %s", path);
}

static uint64_t ReadJsonValue(const std::string& all, const char* key)
{
    const std::string k = std::string("\"") + key + "\"";
    size_t p = all.find(k);
    if (p == std::string::npos) return 0;

    p = all.find(':', p);
    if (p == std::string::npos) return 0;
    ++p;

    while (p < all.size() && (all[p] == ' ' || all[p] == '"')) ++p;
    return (uint64_t)_strtoui64(all.c_str() + p, nullptr, 0);
}

// ---------------------------------------------------------------- header generator
struct HdrMap { const char* key; const char* ns; const char* name; };

static const HdrMap kMap[] = {
    { "World",           "globals",  "World" },
    { "ReplayInterface", "globals",  "ReplayInterface" },
    { "ViewPort",        "globals",  "ViewPort" },
    { "Camera",          "globals",  "Camera" },
    { "BlipList",        "globals",  "BlipList" },
    { "PlayerAimingAt",  "globals",  "PlayerAimingAt" },
    { "bIsPlayerAiming", "globals",  "bIsPlayerAiming" },
    { "HandleBullet",    "globals",  "HandleBullet" },
    { "ViewMatrix",      "viewport", "ViewMatrix" },
    { "PedInterfaceOff", "iface",    "PedInterface" },
    { "PedListOff",      "iface",    "PedList" },
    { "PedMaxOff",       "iface",    "PedListMax" },
    { "PedPos",          "ped",      "Position" },
    { "PedHealth",       "ped",      "Health" },
    { "MaxHealth",       "ped",      "MaxHealth" },
    { "Armor",           "ped",      "Armor" },
    { "PlayerInfo",      "ped",      "PlayerInfo" },
    { "FragInsNmGTA",    "ped",      "FragInsNmGTA" },
};

static uint64_t HdrValue(const std::vector<std::pair<const char*, uint64_t>>& kv, const char* key)
{
    for (const auto& p : kv)
        if (strcmp(p.first, key) == 0) return p.second;
    return 0;
}

static bool ReadWholeFile(const char* path, std::string& out)
{
    FILE* f = nullptr;
    fopen_s(&f, path, "rb");
    if (!f) return false;

    char b[4096];
    size_t n = 0;
    while ((n = fread(b, 1, sizeof(b), f)) > 0) out.append(b, n);
    fclose(f);
    return !out.empty();
}

static void WriteNetEnum(FILE* f, uint64_t list, int cnt, uint32_t piOff)
{
    fprintf(f, "    namespace net\n    {\n");
    fprintf(f, "        // netIds sampled in this dump session - dynamic, re-dump per session\n");
    fprintf(f, "        enum class NetId : std::uint32_t\n        {\n");

    int emitted = 0;
    std::unordered_set<int> seen;
    const int n = cnt > 0 ? (cnt < 512 ? cnt : 512) : 0;

    for (int i = 0; i < n; ++i)
    {
        const uint64_t ped = Rd<uint64_t>(list + (uint64_t)i * 0x10);
        if (!IsVtInModule(ped)) continue;

        const uint64_t pi = Rd<uint64_t>(ped + piOff);
        if (!IsHeap(pi)) continue;

        const int id = Rd<int>(pi + 0xE8);
        if (id <= 0 || id > 0xFFFF) continue;
        if (!seen.insert(id).second) continue;

        char name[32] = {};
        RdBuf(pi + 0x20, name, sizeof(name) - 1);
        for (char& c : name)
            if (c && (c < 0x20 || c > 0x7E || c == '/' || c == '*')) c = '_';
        if (!name[0]) strcpy_s(name, "unknown");

        fprintf(f, "            Player_%d = %d,   // %s\n", ++emitted, id, name);
    }

    if (!emitted) fprintf(f, "            None = 0,   // no peds with PlayerInfo on this run\n");
    fprintf(f, "        };\n    }\n\n");
}

static void WriteHeader(const std::vector<std::pair<const char*, uint64_t>>& kv, const char* path,
    uint64_t list, int cnt, uint32_t piOff)
{
    FILE* f = nullptr;
    fopen_s(&f, path, "w");
    if (!f) { Log("[-] cannot write %s", path); return; }

    SYSTEMTIME st{};
    GetLocalTime(&st);
    const uint64_t hash = HdrValue(kv, "BuildHash");

    fprintf(f, "#pragma once\n");
    fprintf(f, "// ---------------------------------------------------------------------------\n");
    fprintf(f, "// generated by offset_dumper  %04u-%02u-%02u %02u:%02u:%02u\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    fprintf(f, "// target : FiveM_GTAProcess.exe  pid=%lu  imagebase=0x%llX  size=0x%X\n",
        g_pid, (unsigned long long)g_base, g_size);
    fprintf(f, "// globals: module RVAs  ->  read with  *(T*)(base + value)\n");
    fprintf(f, "// ped list: stride 0x10, entry 0 is the ped pointer; iface offsets chain from ReplayInterface\n");
    fprintf(f, "// TODO   : not resolved on this run (kept at 0x0 so the SDK still compiles)\n");
    fprintf(f, "// ---------------------------------------------------------------------------\n\n");
    fprintf(f, "#include <cstdint>\n#include <cstddef>\n\n");
    fprintf(f, "namespace fivem\n{\n");

    fprintf(f, "    // ---- build fingerprint ---------------------------------------------\n");
    fprintf(f, "    // stale check: if (HashBuild(base, size) != kBuildHash) -> re-dump\n");
    fprintf(f, "    inline constexpr std::uint64_t kBuildHash = 0x%016llXULL;\n\n",
        (unsigned long long)hash);

    fprintf(f, "    inline std::uint64_t fnv1a(const std::uint8_t* p, std::size_t n, std::uint64_t h)\n");
    fprintf(f, "    {\n");
    fprintf(f, "        for (std::size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }\n");
    fprintf(f, "        return h;\n");
    fprintf(f, "    }\n\n");

    fprintf(f, "    inline std::uint64_t HashBuild(std::uintptr_t base, std::uint32_t size)\n");
    fprintf(f, "    {\n");
    fprintf(f, "        const auto* b = reinterpret_cast<const std::uint8_t*>(base);\n");
    fprintf(f, "        std::uint64_t h = 0xcbf29ce484222325ULL;\n");
    fprintf(f, "        h = fnv1a(b, 0x400, h);\n");
    fprintf(f, "        const std::uint32_t lfanew = *reinterpret_cast<const std::uint32_t*>(b + 0x3C);\n");
    fprintf(f, "        if (lfanew && lfanew < 0x400)\n");
    fprintf(f, "        {\n");
    fprintf(f, "            h = fnv1a(b + lfanew + 0x08, 4, h);\n");
    fprintf(f, "            h = fnv1a(b + lfanew + 0x40, 4, h);\n");
    fprintf(f, "        }\n");
    fprintf(f, "        h = fnv1a(b + 0x1000, 0x1000, h);\n");
    fprintf(f, "        h = fnv1a(reinterpret_cast<const std::uint8_t*>(&size), sizeof(size), h);\n");
    fprintf(f, "        return h;\n");
    fprintf(f, "    }\n\n");

    const char* order[] = { "globals", "viewport", "iface", "ped" };
    for (const char* ns : order)
    {
        fprintf(f, "    namespace %s\n    {\n", ns);
        for (const auto& m : kMap)
        {
            if (strcmp(m.ns, ns) != 0) continue;
            const uint64_t v = HdrValue(kv, m.key);
            if (v)
                fprintf(f, "        inline constexpr std::uintptr_t %-16s = 0x%llX;\n",
                    m.name, (unsigned long long)v);
            else
                fprintf(f, "        inline constexpr std::uintptr_t %-16s = 0x0; // TODO\n", m.name);
        }
        fprintf(f, "    }\n\n");
    }

    WriteNetEnum(f, list, cnt, piOff);

    fprintf(f, "} // namespace fivem\n");
    fclose(f);
    Log("[+] wrote %s (build hash 0x%016llX)", path, (unsigned long long)hash);
}

static int ConvertToHeader(const char* jsonPath)
{
    std::string all;
    if (!ReadWholeFile(jsonPath, all)) { Log("[-] cannot read %s", jsonPath); return 2; }

    std::vector<std::pair<const char*, uint64_t>> kv;
    for (const auto& m : kMap) kv.push_back({ m.key, ReadJsonValue(all, m.key) });
    kv.push_back({ "BuildHash", ReadJsonValue(all, "BuildHash") });

    const uint32_t piOff = (uint32_t)ReadJsonValue(all, "PlayerInfo");
    WriteHeader(kv, "offsets.hpp", 0, 0, piOff);
    Log("[i] header generated from %s (net enum needs a live dump)", jsonPath);
    return 0;
}

// ---------------------------------------------------------------- verify
static int Verify(const char* path)
{
    std::string all;
    if (!ReadWholeFile(path, all)) { Log("[-] cannot open %s", path); return 2; }
    if (all.size() < 10) { Log("[-] %s looks empty", path); return 2; }

    int pass = 0, fail = 0;
    auto rep = [&](const char* name, bool ok)
        {
            ok ? ++pass : ++fail;
            Log("%s %-20s", ok ? "[PASS]" : "[FAIL]", name);
        };

    const uint64_t storedHash = ReadJsonValue(all, "BuildHash");
    const uint64_t curHash = HashBuild();
    rep("BuildHash", !storedHash || storedHash == curHash);
    if (storedHash && storedHash != curHash)
        Log("[!] stored 0x%016llX vs current 0x%016llX - offsets are from another build",
            (unsigned long long)storedHash, (unsigned long long)curHash);

    const uint64_t replayG = ReadJsonValue(all, "ReplayInterface");
    rep("ReplayInterface", replayG && PredReplay(g_base + replayG));

    PedList pl{};
    bool listOk = false;
    if (replayG)
    {
        const uint64_t childOff = ReadJsonValue(all, "PedInterfaceOff");
        const uint64_t listOff = ReadJsonValue(all, "PedListOff");
        if (childOff)
        {
            pl.ifc = Rd<uint64_t>(g_base + replayG + childOff);
            listOk = ProbePedList(pl.ifc, pl) && (!listOff || pl.listOff == (uint32_t)listOff);
            if (!listOk) Log("[-] ped list probe failed");
        }
    }
    rep("PedList", listOk);

    const uint64_t worldG = ReadJsonValue(all, "World");
    bool worldOk = false;
    if (worldG && PredWorld(g_base + worldG))
        worldOk = IsVtInModule(Rd<uint64_t>(Rd<uint64_t>(g_base + worldG) + 8));
    rep("World", worldOk);

    const uint64_t localPed = worldOk ? Rd<uint64_t>(Rd<uint64_t>(g_base + worldG) + 8) : 0;
    rep("LocalPedInList", listOk && localPed && PedInList(localPed, pl.arr, pl.cnt));

    const uint64_t vpG = ReadJsonValue(all, "ViewPort");
    const uint64_t vm = ReadJsonValue(all, "ViewMatrix");
    bool vpOk = false;
    if (vpG && localPed && vm)
    {
        float lp[3];
        if (RdBuf(localPed + 0x90, lp, sizeof(lp)))
        {
            memcpy(g_vp, lp, sizeof(g_vp));
            g_sw = GetSystemMetrics(SM_CXSCREEN);
            g_sh = GetSystemMetrics(SM_CYSCREEN);
            vpOk = W2SPlausible(Rd<uint64_t>(g_base + vpG), vm);
        }
    }
    rep("ViewPort+ViewMatrix", vpOk);

    const uint64_t camG = ReadJsonValue(all, "Camera");
    rep("Camera", camG && CameraValid(g_base + camG, localPed));

    const uint64_t blipG = ReadJsonValue(all, "BlipList");
    rep("BlipList", blipG && IsVtInModule(Rd<uint64_t>(g_base + blipG)));

    const uint64_t hbG = ReadJsonValue(all, "HandleBullet");
    rep("HandleBullet", hbG && Rd<uint8_t>(g_base + hbG) == 0xF3);

    const uint64_t ppG = ReadJsonValue(all, "PedPos");
    bool posOk = false;
    if (ppG && localPed)
    {
        float p[3];
        posOk = RdBuf(localPed + ppG, p, sizeof(p)) && IsVec3Ok(p[0], p[1], p[2]);
    }
    rep("PedPos", posOk);

    Log("\nRESULT: %d pass / %d fail", pass, fail);
    return fail ? 1 : 0;
}

// ---------------------------------------------------------------- main
int main(int argc, char** argv)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE tok = nullptr;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    const bool elevated = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) &&
        GetTokenInformation(tok, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    if (tok) CloseHandle(tok);

    if (!elevated)
    {
        char self[MAX_PATH] = {};
        GetModuleFileNameA(nullptr, self, MAX_PATH);
        Log("[!] not elevated -> relaunching as admin");
        if ((INT_PTR)ShellExecuteA(nullptr, "runas", self, GetCommandLineA(), nullptr, SW_SHOWNORMAL) > 32)
            return 0;
    }

    bool isVerify = false;
    bool isHeader = false;
    const char* verifyPath = nullptr;
    const char* headerPath = nullptr;
    uint64_t replayOverride = 0;

    for (int i = 1; i < argc; ++i)
    {
        if (_stricmp(argv[i], "verify") == 0 && i + 1 < argc) { isVerify = true; verifyPath = argv[i + 1]; ++i; }
        else if (_stricmp(argv[i], "header") == 0 && i + 1 < argc) { isHeader = true; headerPath = argv[i + 1]; ++i; }
        else if (_stricmp(argv[i], "--replay") == 0 && i + 1 < argc) { replayOverride = (uint64_t)_strtoui64(argv[i + 1], nullptr, 0); ++i; }
        else { Log("usage: offset_dumper.exe [--replay 0xADDR] [verify <file>] [header <file>]"); return 2; }
    }

    const DWORD pid = GetPid();
    if (!pid)
    {
        Log("[-] FiveM_GTAProcess not found - be in a server and spawned");
        system("pause");
        return 2;
    }
    g_pid = pid;

    g_h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!g_h)
    {
        Log("[-] OpenProcess failed (run as admin)");
        system("pause");
        return 2;
    }

    g_base = GetMainBase(pid);
    g_size = g_base ? RealSize(g_base) : 0;
    Log("[i] pid=%lu base=0x%llX size=0x%X", pid, (unsigned long long)g_base, g_size);

    if (!g_base || g_size < 0x1000000)
    {
        Log("[-] bad base/size");
        system("pause");
        return 2;
    }

    fopen_s(&g_log, "dumper.log", "w");
    if (isHeader) return ConvertToHeader(headerPath);
    if (isVerify) return Verify(verifyPath);

    // ---- phase 1: world + local ped
    uint64_t worldG = 0, localPed = 0;
    for (int attempt = 0; attempt < 60; ++attempt)
    {
        if (attempt == 20 && !g_weakWorld) { g_weakWorld = true; Log("[i] relaxing world predicate"); }
        if (!worldG) worldG = ResolveWorldStrong();
        if (worldG)
        {
            localPed = Rd<uint64_t>(Rd<uint64_t>(worldG) + 8);
            if (localPed && IsVtInModule(localPed)) break;
            worldG = 0;
            localPed = 0;
        }
        Log("[i] waiting for world / local ped %d/60 (spawn in a server)", attempt + 1);
        Sleep(1000);
    }
    if (!worldG || !localPed)
    {
        Log("[-] world / local ped not found - abort");
        if (g_log) fclose(g_log);
        system("pause");
        return 1;
    }
    Log("[i] localPed = 0x%llX", (unsigned long long)localPed);

    // ---- phase 2: replay interface, validated by localPed membership
    PedList pl{};
    uint64_t replayG = 0;

    if (replayOverride)
    {
        const uint64_t rg = g_base + replayOverride;
        if (TryReplayForPed(rg, localPed, pl)) replayG = rg;
        else Log("[!] CLI replay did not contain localPed - scanning anyway");
    }

    for (int attempt = 0; !replayG && attempt < 45; ++attempt)
    {
        replayG = FindReplayForPed(localPed, pl);
        if (replayG) break;

        if (attempt == 20)
        {
            Log("[i] membership match empty - also trying heuristic probe");
            const uint64_t rg = ResolveReplayOnce();
            if (rg)
                for (uint32_t k : { 0x18u, 0x10u, 0x20u, 0x28u })
                    if (ProbePedList(Rd<uint64_t>(rg + k), pl)) { g_childOff = k; replayG = rg; break; }
            if (replayG) break;
        }
        Log("[i] replay interface not matched %d/45", attempt + 1);
        Sleep(1000);
    }
    if (!replayG || !pl.arr || pl.cnt <= 0)
    {
        Log("[-] ReplayInterface not found - abort");
        if (g_log) fclose(g_log);
        system("pause");
        return 1;
    }
    Log("[+] ReplayInterface = +0x%X child=+0x%X list=+0x%X cnt=%d",
        (unsigned)(replayG - g_base), g_childOff, pl.listOff, pl.cnt);

    // ---- phase 3: ped position
    uint64_t pedPos = 0x90;
    float lp[3];
    if (!RdBuf(localPed + 0x90, lp, sizeof(lp)) || !IsVec3Ok(lp[0], lp[1], lp[2]))
    {
        const uint64_t r = ResolvePedPos(pl.arr, pl.cnt);
        if (r) pedPos = r;
        RdBuf(localPed + pedPos, lp, sizeof(lp));
    }

    // ---- phase 4: remaining globals
    uint64_t viewMatrix = 0;
    const uint64_t vpG = ResolveViewPort(lp, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), viewMatrix);
    const uint64_t camG = ResolveCamera(localPed);
    const uint64_t blipG = ResolveBlipList();

    uint64_t aimingG = 0, aimingAtG = 0, handleBullet = 0, cave = 0;
    ResolveAiming(pl.arr, pl.cnt, aimingG, aimingAtG);
    ResolveHandleBullet(handleBullet, cave);

    uint64_t pedHealth = 0, maxHealth = 0, armor = 0, playerInfo = 0, frag = 0;
    ResolveStruct(localPed, pedHealth, maxHealth, armor, playerInfo, frag);

    // ---- phase 5: output
    const std::vector<std::pair<const char*, uint64_t>> kv = {
        { "BuildHash",       HashBuild() },
        { "World",           worldG ? worldG - g_base : 0 },
        { "ReplayInterface", replayG - g_base },
        { "ViewPort",        vpG ? vpG - g_base : 0 },
        { "Camera",          camG ? camG - g_base : 0 },
        { "HandleBullet",    handleBullet ? handleBullet - g_base : 0 },
        { "BlipList",        blipG ? blipG - g_base : 0 },
        { "PlayerAimingAt",  aimingAtG ? aimingAtG - g_base : 0 },
        { "bIsPlayerAiming", aimingG ? aimingG - g_base : 0 },
        { "ViewMatrix",      viewMatrix },
        { "PedPos",          pedPos },
        { "PedHealth",       pedHealth },
        { "MaxHealth",       maxHealth },
        { "Armor",           armor },
        { "PlayerInfo",      playerInfo },
        { "FragInsNmGTA",    frag },
        { "PedInterfaceOff", pl.ifcOff },
        { "PedListOff",      pl.listOff },
        { "PedMaxOff",       pl.listOff + 8 },
    };
    WriteJson(kv, "build_offsets.json");
    WriteHeader(kv, "offsets.hpp", pl.arr, pl.cnt, (uint32_t)playerInfo);

    Log("\n--- summary ---");
    for (const auto& p : kv)
        if (p.second) Log("%-18s +0x%X", p.first, (unsigned)p.second);

    Log("\nnow run:  offset_dumper.exe verify build_offsets.json");
    Log("header:   offsets.hpp");
    if (g_log) fclose(g_log);
    system("pause");
    return 0;
}
