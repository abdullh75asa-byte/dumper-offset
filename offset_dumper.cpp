// offset_dumper.cpp — FiveM external offset dumper / verifier / header generator (x64 only)
// usage:
//   offset_dumper.exe                                  -> dump + self-verify (build_offsets.json, offsets.hpp, dumper.log)
//   offset_dumper.exe --expect-build 3889              -> abort if the target process is not b3889
//   offset_dumper.exe --replay 0x1FBD4F0               -> force ReplayInterface
//   offset_dumper.exe verify <file>                    -> re-validate an existing json
//   offset_dumper.exe header <file>                    -> regenerate offsets.hpp from an existing json
//
// design rules:
//   * no offset is emitted on a single read: every key needs 2 matching successes (consensus)
//   * every key carries its own verifier; unverified keys are written as 0x0 // UNVERIFIED
//   * globals are heap pointers, HandleBullet is a function, PedInterface is a heap object -> vtable RVA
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
#include <algorithm>
#include <unordered_set>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

static HANDLE   g_h = nullptr;
static uint64_t g_base = 0;
static uint32_t g_size = 0;
static DWORD    g_pid = 0;
static int      g_build = 0;
static char     g_module[128] = {};
static FILE* g_log = nullptr;

#define HEX(x) ((unsigned long long)(x))
#define RVA(x) ((unsigned)((x) - g_base))

static void Log(const char* fmt, ...)
{
    char b[2048];
    va_list ap; va_start(ap, fmt);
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
static bool RdVec3(uint64_t a, float v[3]) { return RdBuf(a, v, 12); }

static uint64_t Rip(uint64_t at, int opLen)
{
    const int32_t d = Rd<int32_t>(at + opLen);
    if (!d) return 0;
    return (uint64_t)(at + opLen + 4 + (int64_t)d);
}

// ---------------------------------------------------------------- predicates
static inline bool IsHeap(uint64_t p) { return p > 0x10000 && p < 0x0000700000000000ULL; }
static inline bool InModule(uint64_t p) { return p >= g_base && p < g_base + g_size; }
static bool VtInModule(uint64_t obj)
{
    if (!IsHeap(obj)) return false;
    return InModule(Rd<uint64_t>(obj));
}
static bool IsVec3Ok(const float v[3])
{
    for (float f : { v[0], v[1], v[2] })
        if (!std::isfinite(f) || fabsf(f) > 1.0e5f) return false;
    const float l = v[0] * v[0] + v[1] * v[1] + v[2] * v[2];
    return l > 1.f && l < 1.0e8f;
}
static float Dist3(const float a[3], const float b[3])
{
    const float dx = a[0] - b[0], dy = a[1] - b[1], dz = a[2] - b[2];
    return sqrtf(dx * dx + dy * dy + dz * dz);
}

// a real CViewport matrix: cols 1/2/3 orthonormal, translation in the last row
static bool IsViewMatrix(const float m[16], const float* near1)
{
    for (int i = 0; i < 16; ++i)
        if (!std::isfinite(m[i]) || fabsf(m[i]) > 1.0e6f) return false;

    const float a[3] = { m[1], m[5], m[9] };
    const float b[3] = { m[2], m[6], m[10] };
    const float c[3] = { m[3], m[7], m[11] };

    for (const float* v : { a, b, c })
    {
        const float l = sqrtf(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
        if (l < 0.90f || l > 1.10f) return false;
    }
    const float d01 = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    const float d02 = a[0] * c[0] + a[1] * c[1] + a[2] * c[2];
    const float d12 = b[0] * c[0] + b[1] * c[1] + b[2] * c[2];
    if (fabsf(d01) > 0.15f || fabsf(d02) > 0.15f || fabsf(d12) > 0.15f) return false;

    const float t[3] = { m[13], m[14], m[15] };
    if (!IsVec3Ok(t)) return false;
    if (near1 && Dist3(t, near1) > 500.f) return false;
    return true;
}

static bool IsExec(uint64_t a)
{
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx(g_h, (LPCVOID)a, &mbi, sizeof(mbi))) return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD x = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return (mbi.Protect & x) != 0;
}

// ---------------------------------------------------------------- regions
template <class Fn>
static void ForEachRegion(bool writableOnly, Fn fn)
{
    uint64_t addr = g_base;
    const uint64_t end = g_base + g_size;
    MEMORY_BASIC_INFORMATION mbi{};

    while (addr < end && VirtualQueryEx(g_h, (LPCVOID)addr, &mbi, sizeof(mbi)))
    {
        const uint64_t rbase = (uint64_t)mbi.BaseAddress;
        const uint64_t rend = rbase + (uint64_t)mbi.RegionSize;
        addr = rend;
        if (rbase < g_base || rbase >= end) continue;
        if ((uint64_t)mbi.AllocationBase != g_base) continue;
        if (mbi.State != MEM_COMMIT) continue;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) continue;

        const DWORD w = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        const DWORD r = w | PAGE_READONLY | PAGE_EXECUTE_READ | PAGE_EXECUTE;
        if (writableOnly ? !(mbi.Protect & w) : !(mbi.Protect & r)) continue;

        fn(rbase, rend < end ? rend : end);
    }
}

// ---------------------------------------------------------------- signatures
struct Sig { std::vector<uint8_t> b; std::vector<uint8_t> must; };

static bool ParseSig(const char* s, Sig& out)
{
    out.b.clear(); out.must.clear();
    for (const char* p = s; *p;)
    {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (*p == '?')
        {
            out.b.push_back(0); out.must.push_back(0);
            while (*p && *p != ' ') ++p;
            continue;
        }
        char* e = nullptr;
        const unsigned long v = strtoul(p, &e, 16);
        if (e == p || v > 0xFF) return false;
        out.b.push_back((uint8_t)v); out.must.push_back(1);
        p = e;
    }
    return out.b.size() >= 6;
}

static inline bool MatchAt(const Sig& s, const uint8_t* p)
{
    for (size_t k = 0; k < s.b.size(); ++k)
        if (s.must[k] && p[k] != s.b[k]) return false;
    return true;
}

// collect every hit, chunked over readable regions
static int FindAll(const char* sigStr, int maxHits, std::vector<uint64_t>& out)
{
    Sig s;
    if (!ParseSig(sigStr, s)) { Log("[-] bad sig: %s", sigStr); return 0; }

    const size_t n = s.b.size();
    const size_t CH = 0x100000;

    ForEachRegion(false, [&](uint64_t start, uint64_t end)
        {
            if ((int)out.size() >= maxHits) return;
            std::vector<uint8_t> buf(CH + n);
            for (uint64_t a = start; a < end && (int)out.size() < maxHits; a += CH)
            {
                const size_t want = (size_t)std::min<uint64_t>(CH + n, end - a);
                SIZE_T got = 0;
                if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < n) continue;
                for (size_t i = 0; i + n <= got && (int)out.size() < maxHits; ++i)
                    if (MatchAt(s, buf.data() + i)) out.push_back(a + i);
            }
        });
    return (int)out.size();
}

// walk back to a function prologue (int3 padding or a known frame setup)
static uint64_t FindPrologue(uint64_t at)
{
    static const uint8_t kPro[] = { 0x48, 0x89, 0x5C, 0x24 }; // mov [rsp+x], rbx
    for (uint64_t a = at; a > at - 0x1000 && a > g_base; --a)
    {
        const uint8_t c = Rd<uint8_t>(a);
        if (c == 0xCC && (Rd<uint8_t>(a + 1) != 0xCC))
        {
            if (Rd<uint8_t>(a + 1) != 0xCC) return a + 1;
        }
        if (Rd<uint8_t>(a - 1) == 0xC3 && c != 0xCC) return a;
        if (c == 0x48 && Rd<uint8_t>(a + 1) == 0x89 && Rd<uint8_t>(a + 2) == 0x5C &&
            Rd<uint8_t>(a + 3) == 0x24) return a;
        if (c == 0x48 && Rd<uint8_t>(a + 1) == 0x8B && Rd<uint8_t>(a + 2) == 0xC4) return a;
        if (c == 0x40 && (Rd<uint8_t>(a + 1) == 0x53 || Rd<uint8_t>(a + 1) == 0x55)) return a;
        if (c == 0x48 && Rd<uint8_t>(a + 1) == 0x83 && Rd<uint8_t>(a + 2) == 0xEC) return a;
    }
    (void)kPro;
    return 0;
}

// does [start,end) reference absolute address t?
static bool HasXref(uint64_t start, uint64_t end, uint64_t t)
{
    for (uint64_t a = start; a + 7 < end; ++a)
    {
        const uint8_t o = Rd<uint8_t>(a);
        if (o == 0xE8 || o == 0xE9) continue;
        const uint8_t o2 = Rd<uint8_t>(a + 1);
        const bool mov = (o == 0x48 && (o2 == 0x8B || o2 == 0x8D || o2 == 0x89 || o2 == 0x39 || o2 == 0x3B));
        const bool mov4 = (o == 0x4C && (o2 == 0x8B || o2 == 0x8D));
        const bool cmp = (o == 0x80 || o == 0x38 || o == 0x39 || o == 0x3B);
        if (!mov && !mov4 && !cmp) continue;
        if (Rip(a, 2) == t) return true;
    }
    return false;
}

// ---------------------------------------------------------------- process
static DWORD FindTarget()
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;

    if (Process32FirstW(snap, &pe))
        do {
            char n[260] = {};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, n, sizeof(n), nullptr, nullptr);
            std::string s(n);
            std::transform(s.begin(), s.end(), s.begin(), ::tolower);
            if (s.find("process.exe") != std::string::npos && s.find("fivem") != std::string::npos)
            {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));

    CloseHandle(snap);
    return pid;
}

static bool GetMainModule(DWORD pid, uint64_t& base, char* nameOut, size_t nameLen)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    bool ok = false;
    if (Module32FirstW(snap, &me))
    {
        base = (uint64_t)me.modBaseAddr;
        WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, nameOut, (int)nameLen, nullptr, nullptr);
        ok = true;
    }
    CloseHandle(snap);
    return ok;
}

static uint32_t RealSize(uint64_t base)
{
    uint32_t total = 0;
    uint64_t addr = base;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(g_h, (LPCVOID)addr, &mbi, sizeof(mbi)))
    {
        if ((uint64_t)mbi.AllocationBase != base || mbi.Type != MEM_IMAGE) break;
        const uint64_t end = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        total = (uint32_t)(end - base);
        if (total > 0x40000000) break;
        addr = end;
    }
    return total;
}

static int BuildFromName(const char* name)
{
    const char* p = strstr(name, "_b");
    if (!p) return 0;
    return atoi(p + 2);
}

// ---------------------------------------------------------------- ped list
struct PedList { uint64_t ifc = 0, arr = 0; int cnt = 0; uint32_t childOff = 0, listOff = 0, cntOff = 0; };
struct Cand { uint32_t off = 0, cntOff = 0; uint64_t arr = 0; int cnt = 0, density = 0; };

static int Density(uint64_t arr, int cnt)
{
    const int n = cnt < 32 ? cnt : 32;
    int hits = 0;
    for (int i = 0; i < n; ++i)
        if (VtInModule(Rd<uint64_t>(arr + (uint64_t)i * 0x10))) ++hits;
    return hits;
}

static bool ValidList(uint64_t arr, int cnt)
{
    if (!IsHeap(arr) || cnt < 2 || cnt > 512) return false;
    const int n = cnt < 32 ? cnt : 32;
    return Density(arr, cnt) >= std::max(2, (int)(n * 0.6f));
}

static bool PedInList(uint64_t ped, uint64_t arr, int cnt)
{
    if (!ped || !arr || cnt <= 0) return false;
    const int n = cnt < 512 ? cnt : 512;
    for (int i = 0; i < n; ++i)
        if (Rd<uint64_t>(arr + (uint64_t)i * 0x10) == ped) return true;
    return false;
}

// both known layouts, plus the count offset that actually validated
static void CollectCands(uint64_t ifc, std::vector<Cand>& out)
{
    if (!IsHeap(ifc)) return;
    for (uint32_t o = 0x80; o <= 0x240; o += 8)
    {
        const uint64_t arr = Rd<uint64_t>(ifc + o);
        for (uint32_t cs : { 8u, 0xCu })
        {
            const int cnt = Rd<int>(ifc + o + cs);
            if (!ValidList(arr, cnt)) continue;
            out.push_back({ o, o + cs, arr, cnt, Density(arr, cnt) });
        }
        for (uint32_t cs : { 0u, 4u })
        {
            const int cnt = Rd<int>(ifc + o + 0x1000 + cs);
            if (!ValidList(ifc + o, cnt)) continue;
            out.push_back({ o, o + 0x1000 + cs, ifc + o, cnt, Density(ifc + o, cnt) });
        }
    }
}

static bool PickListForPed(uint64_t ifc, uint64_t ped, PedList& out, uint32_t childOff)
{
    std::vector<Cand> c;
    CollectCands(ifc, c);
    const Cand* best = nullptr;
    for (const Cand& k : c)
    {
        if (ped && !PedInList(ped, k.arr, k.cnt)) continue;
        if (!best || k.density > best->density) best = &k;
    }
    if (!best) return false;

    out.ifc = ifc; out.arr = best->arr; out.cnt = best->cnt;
    out.listOff = best->off; out.cntOff = best->cntOff; out.childOff = childOff;
    return true;
}

static bool PredReplay(uint64_t g)
{
    const uint64_t r = Rd<uint64_t>(g);
    if (!VtInModule(r)) return false;
    for (uint32_t k : { 0x18u, 0x10u, 0x20u, 0x28u })
    {
        std::vector<Cand> c;
        CollectCands(Rd<uint64_t>(r + k), c);
        if (!c.empty()) return true;
    }
    return false;
}

static uint64_t ResolveReplay(uint64_t localPed, PedList& pl)
{
    std::vector<uint64_t> hits;
    FindAll("48 8D 0D ? ? ? ? 48 8B D7 E8", 24, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g || !VtInModule(Rd<uint64_t>(g))) continue;
        const uint64_t r = Rd<uint64_t>(g);
        for (uint32_t k : { 0x18u, 0x10u, 0x20u, 0x28u })
            if (PickListForPed(Rd<uint64_t>(r + k), localPed, pl, k))
                return g;
    }

    // fallback: writable pointer scan, still gated on localPed membership
    uint64_t found = 0;
    ForEachRegion(true, [&](uint64_t s, uint64_t e)
        {
            if (found) return;
            std::vector<uint8_t> buf(0x100000 + 8);
            for (uint64_t a = s; a < e && !found; a += 0x100000)
            {
                const size_t want = (size_t)std::min<uint64_t>(0x100000 + 8, e - a);
                SIZE_T got = 0;
                if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;
                for (size_t i = 0; i + 8 <= got; i += 8)
                {
                    uint64_t g = 0; memcpy(&g, buf.data() + i, 8);
                    if (!IsHeap(g) || !VtInModule(g)) continue;
                    const uint64_t r = Rd<uint64_t>(g);
                    for (uint32_t k : { 0x18u, 0x10u, 0x20u, 0x28u })
                        if (PickListForPed(Rd<uint64_t>(r + k), localPed, pl, k)) { found = a + i; break; }
                    if (found) break;
                }
            }
        });
    return found;
}

// ---------------------------------------------------------------- world / ped
static bool PredWorld(uint64_t g)
{
    const uint64_t w = Rd<uint64_t>(g);
    if (!VtInModule(w)) return false;
    const uint64_t p = Rd<uint64_t>(w + 0x8);
    if (!VtInModule(p)) return false;
    float v[3];
    return RdVec3(p + 0x90, v) && IsVec3Ok(v);
}

static uint64_t ResolveWorld()
{
    std::vector<uint64_t> hits;
    FindAll("48 8B 05 ? ? ? ? 48 8B 48 08 48 85 C9 74 07", 8, hits);
    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && PredWorld(g)) return g;
    }

    uint64_t found = 0;
    ForEachRegion(true, [&](uint64_t s, uint64_t e)
        {
            if (found) return;
            std::vector<uint8_t> buf(0x100000 + 8);
            for (uint64_t a = s; a < e && !found; a += 0x100000)
            {
                const size_t want = (size_t)std::min<uint64_t>(0x100000 + 8, e - a);
                SIZE_T got = 0;
                if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;
                for (size_t i = 0; i + 8 <= got; i += 8)
                {
                    uint64_t v = 0; memcpy(&v, buf.data() + i, 8);
                    if (IsHeap(v) && PredWorld(a + i)) { found = a + i; break; }
                }
            }
        });
    return found;
}

static uint64_t ResolveNavigation(uint64_t ped, const float pos[3])
{
    for (uint32_t off = 0x20; off <= 0x200; off += 8)
    {
        const uint64_t nav = Rd<uint64_t>(ped + off);
        if (!IsHeap(nav)) continue;
        float v[3];
        if (!RdVec3(nav + 0x50, v) || !IsVec3Ok(v)) continue;
        if (Dist3(v, pos) < 5.f) return off;
    }
    return 0;
}

static uint64_t ResolvePedPos(uint64_t ped, uint64_t list, int cnt)
{
    float ref[3];
    const uint64_t nav = Rd<uint64_t>(ped + 0x30);
    const bool haveNav = IsHeap(nav) && RdVec3(nav + 0x50, ref) && IsVec3Ok(ref);

    float self[3];
    if (RdVec3(ped + 0x90, self) && IsVec3Ok(self) && (!haveNav || Dist3(self, ref) < 5.f))
        return 0x90;

    uint32_t best = 0; int bestHits = 0;
    for (uint32_t off = 0x20; off <= 0x400; off += 8)
    {
        float a[3];
        if (!RdVec3(ped + off, a) || !IsVec3Ok(a)) continue;
        if (haveNav && Dist3(a, ref) > 5.f) continue;

        int hits = 1;
        for (int i = 0; i < cnt && hits < 6; ++i)
        {
            const uint64_t o = Rd<uint64_t>(list + (uint64_t)i * 0x10);
            if (!IsHeap(o) || o == ped) continue;
            float b[3];
            if (!RdVec3(o + off, b) || !IsVec3Ok(b)) continue;
            if (Dist3(b, a) < 1500.f) ++hits;
        }
        if (hits > bestHits) { bestHits = hits; best = off; }
    }
    return bestHits >= 2 ? best : 0;
}

// ---------------------------------------------------------------- struct fields
static uint64_t ResolveHealth(uint64_t ped, uint64_t& maxOut)
{
    uint64_t best = 0; int bestScore = -1;
    for (uint32_t off = 0x240; off <= 0x340; off += 4)
    {
        const float h = Rd<float>(ped + off), m = Rd<float>(ped + off + 4);
        if (!(h >= 100.f && h < 3000.f) || !(m > 1.f && m < 5000.f) || m < h - 1.f) continue;

        int score = 0;
        if (fabsf(h - m) < 0.5f) score += 4;
        if (fabsf(h - 200.f) < 60.f) score += 3;
        if (fabsf(m - 200.f) < 60.f) score += 2;
        if (score > bestScore) { bestScore = score; best = off; }
    }
    if (best) maxOut = best + 4;
    return best;
}

static uint64_t ResolveArmor(uint64_t ped)
{
    for (uint32_t off = 0x1400; off <= 0x1600; off += 4)
    {
        const float f = Rd<float>(ped + off);
        const int   i = Rd<int>(ped + off);
        if (!(f > 0.f && f <= 100.f)) continue;
        if (i < 0 || i > 100) continue;
        if (fabsf(f - (float)i) > 0.5f) continue;
        return off;
    }
    return 0;
}

// PlayerInfo needs a printable name AND a per-ped unique netId
static bool ValidPlayerInfo(uint64_t pi, uint32_t nameOff, uint32_t idOff, int* idOut)
{
    if (!VtInModule(pi)) return false;

    char name[32] = {};
    if (!RdBuf(pi + nameOff, name, sizeof(name) - 1)) return false;
    int printable = 0;
    for (int i = 0; i < 24 && name[i]; ++i)
        if (name[i] >= 0x20 && name[i] < 0x7F) ++printable;
    if (printable < 1) return false;

    const int id = Rd<int>(pi + idOff);
    if (id <= 0 || id > 1023) return false;
    if (idOut) *idOut = id;
    return true;
}

static bool ResolvePlayerInfo(uint64_t ped, uint64_t list, int cnt,
    uint64_t& piOff, uint32_t& nameOff, uint32_t& idOff)
{
    for (uint32_t off = 0x1000; off <= 0x1200; off += 8)
    {
        const uint64_t pi = Rd<uint64_t>(ped + off);
        if (!IsHeap(pi)) continue;

        for (uint32_t no : { 0x100u, 0x20u, 0x18u })
            for (uint32_t io : { 0xE8u, 0x88u, 0x98u })
            {
                int id = 0;
                if (!ValidPlayerInfo(pi, no, io, &id)) continue;

                // uniqueness across the other peds in the list
                int dup = 0;
                for (int i = 0; i < cnt && dup < 2; ++i)
                {
                    const uint64_t o = Rd<uint64_t>(list + (uint64_t)i * 0x10);
                    if (!IsHeap(o) || o == ped) continue;
                    const uint64_t op = Rd<uint64_t>(o + off);
                    if (!IsHeap(op)) continue;
                    if (Rd<int>(op + io) == id) ++dup;
                }
                if (dup) continue;

                piOff = off; nameOff = no; idOff = io;
                return true;
            }
    }
    return false;
}

// FragInsNmGTA: ptr -> +0x68 -> +0x178 -> heap
static uint64_t ResolveFrag(uint64_t ped)
{
    for (uint32_t off = 0x1000; off <= 0x1600; off += 8)
    {
        const uint64_t p = Rd<uint64_t>(ped + off);
        if (!IsHeap(p)) continue;
        const uint64_t q = Rd<uint64_t>(p + 0x68);
        if (!IsHeap(q)) continue;
        if (!IsHeap(Rd<uint64_t>(q + 0x178))) continue;
        return off;
    }
    return 0;
}

// WeaponManager: ptr -> +0x20 -> weapon object whose +0x10 hash looks like 0x1D....
static uint64_t ResolveWeaponMgr(uint64_t ped)
{
    for (uint32_t off = 0x1000; off <= 0x1200; off += 8)
    {
        const uint64_t wm = Rd<uint64_t>(ped + off);
        if (!IsHeap(wm)) continue;
        const uint64_t wp = Rd<uint64_t>(wm + 0x20);
        if (!IsHeap(wp)) continue;
        const uint32_t hash = Rd<uint32_t>(wp + 0x10);
        if (hash >= 0x01D00000 && hash <= 0x1FFFFFFF) return off;
    }
    return 0;
}

// ---------------------------------------------------------------- viewport / camera
static bool VmOk(uint64_t vp, uint64_t mOff, const float* pedPos, bool soft)
{
    float m[16];
    if (!RdBuf(vp + mOff, m, sizeof(m))) return false;
    if (!IsViewMatrix(m, pedPos)) return false;

    if (soft)
    {
        const int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
        if (sw > 0 && sh > 0)
        {
            const float x = m[1] * pedPos[0] + m[5] * pedPos[1] + m[9] * pedPos[2] + m[13];
            const float y = m[2] * pedPos[0] + m[6] * pedPos[1] + m[10] * pedPos[2] + m[14];
            const float z = m[3] * pedPos[0] + m[7] * pedPos[1] + m[11] * pedPos[2] + m[15];
            if (z > 0.1f)
            {
                const float iz = 1.f / z;
                const float sx = sw * 0.5f + (x * iz) * sw * 0.5f;
                const float sy = sh * 0.5f - (y * iz) * sh * 0.5f;
                if (fabsf(sx - sw * 0.5f) > sw * 0.35f || fabsf(sy - sh * 0.5f) > sh * 0.35f)
                    return false;
            }
        }
    }
    return true;
}

static uint64_t FindVmOff(uint64_t vp, const float* pedPos, uint64_t& out)
{
    for (uint64_t mo = 0x100; mo <= 0x3000; mo += 4)
        if (VmOk(vp, mo, pedPos, false)) { out = mo; return mo; }
    for (uint64_t mo = 0x100; mo <= 0x3000; mo += 4)
        if (VmOk(vp, mo, pedPos, true)) { out = mo; return mo; }
    return 0;
}

static uint64_t ResolveViewPort(const float* pedPos, uint64_t& vmOff)
{
    std::vector<uint64_t> hits;
    FindAll("48 8B 15 ? ? ? ? 48 8D 2D ? ? ? ? 48 8B CD", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g) continue;
        const uint64_t vp = Rd<uint64_t>(g);
        if (!VtInModule(vp)) continue;
        if (FindVmOff(vp, pedPos, vmOff)) return g;
    }

    uint64_t found = 0;
    ForEachRegion(true, [&](uint64_t s, uint64_t e)
        {
            if (found) return;
            std::vector<uint8_t> buf(0x100000 + 8);
            for (uint64_t a = s; a < e && !found; a += 0x100000)
            {
                const size_t want = (size_t)std::min<uint64_t>(0x100000 + 8, e - a);
                SIZE_T got = 0;
                if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;
                for (size_t i = 0; i + 8 <= got; i += 8)
                {
                    uint64_t v = 0; memcpy(&v, buf.data() + i, 8);
                    if (!IsHeap(v) || !VtInModule(v)) continue;
                    if (FindVmOff(v, pedPos, vmOff)) { found = a + i; break; }
                }
            }
        });
    return found;
}

static bool CameraOk(uint64_t g, const float pedPos[3], uint32_t* camOff)
{
    const uint64_t dir = Rd<uint64_t>(g);
    if (!VtInModule(dir)) return false;

    for (uint32_t off = 0x100; off <= 0x800; off += 8)
    {
        const uint64_t cam = Rd<uint64_t>(dir + off);
        if (!VtInModule(cam)) continue;
        float c[3];
        if (!RdVec3(cam + 0x60, c) || !IsVec3Ok(c)) continue;
        if (Dist3(c, pedPos) > 300.f) continue;
        if (camOff) *camOff = off;
        return true;
    }
    return false;
}

static uint64_t ResolveCamera(const float* pedPos, uint32_t& camOff)
{
    std::vector<uint64_t> hits;
    FindAll("48 8B 05 ? ? ? ? 48 8B 98 ? ? ? ? EB", 8, hits);
    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && CameraOk(g, pedPos, &camOff)) return g;
    }

    uint64_t found = 0;
    ForEachRegion(true, [&](uint64_t s, uint64_t e)
        {
            if (found) return;
            std::vector<uint8_t> buf(0x100000 + 8);
            for (uint64_t a = s; a < e && !found; a += 0x100000)
            {
                const size_t want = (size_t)std::min<uint64_t>(0x100000 + 8, e - a);
                SIZE_T got = 0;
                if (!ReadProcessMemory(g_h, (LPCVOID)a, buf.data(), want, &got) || got < 8) continue;
                for (size_t i = 0; i + 8 <= got; i += 8)
                {
                    uint64_t v = 0; memcpy(&v, buf.data() + i, 8);
                    if (IsHeap(v) && CameraOk(a + i, pedPos, &camOff)) { found = a + i; break; }
                }
            }
        });
    return found;
}

// ---------------------------------------------------------------- blips / aiming / bullet
static uint64_t ResolveBlipList()
{
    std::vector<uint64_t> hits;
    FindAll("4C 8D 05 ? ? ? ? 0F B7 C1", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g || !InModule(g)) continue;

        int vt = 0;
        for (int i = 0; i < 2000 && vt < 32; ++i)
            if (VtInModule(Rd<uint64_t>(g + (uint64_t)i * 8))) ++vt;

        if (vt >= 5) return g;
    }
    return 0;
}

static void ResolveAiming(uint64_t list, int cnt, uint64_t& aimFlag, uint64_t& aimAt)
{
    std::vector<uint64_t> hits;
    FindAll("80 3D ? ? ? ? 00 74 ? 48 8B 05", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g1 = Rip(a, 2), g2 = Rip(a + 9, 3);
        if (!g1 || !g2 || !InModule(g1) || !InModule(g2)) continue;
        if (Rd<uint8_t>(g1) > 1) continue;

        const uint64_t at = Rd<uint64_t>(g2);
        if (at && !PedInList(at, list, cnt)) continue;

        aimFlag = g1; aimAt = g2;
        return;
    }
}

static uint64_t ResolveHandleBullet(uint64_t aimAt)
{
    std::vector<uint64_t> hits;
    FindAll("F3 41 0F 10 19 F3 41 0F 10 41 04 F3 41 0F 10 51 08", 12, hits);

    uint64_t loose = 0;
    for (uint64_t a : hits)
    {
        if (!IsExec(a)) continue;
        const uint64_t start = FindPrologue(a);
        if (!start || start >= a) continue;
        if (!loose) loose = start;

        if (aimAt && HasXref(start, a + 0x400, aimAt)) return start;
    }
    return loose;
}

// ---------------------------------------------------------------- build identity
static uint64_t Fnv1a(const void* d, size_t n, uint64_t h = 0xcbf29ce484222325ULL)
{
    const uint8_t* p = (const uint8_t*)d;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}

static uint64_t HashBuild()
{
    uint8_t hdr[0x400] = {};
    if (!RdBuf(g_base, hdr, sizeof(hdr))) return 0;

    uint64_t h = Fnv1a(hdr, sizeof(hdr));
    const uint32_t lfanew = *(const uint32_t*)(hdr + 0x3C);
    if (lfanew && lfanew < 0x400)
    {
        h = Fnv1a(hdr + lfanew + 0x08, 4, h);
        h = Fnv1a(hdr + lfanew + 0x40, 4, h);
    }
    uint8_t text[0x1000] = {};
    if (RdBuf(g_base + 0x1000, text, sizeof(text))) h = Fnv1a(text, sizeof(text), h);
    h = Fnv1a(&g_size, sizeof(g_size), h);
    return h;
}

// ---------------------------------------------------------------- consensus
template <class F>
static bool Consensus(const char* name, F fn, uint64_t& out, bool& stable)
{
    uint64_t got[4] = {};
    int okc = 0;

    for (int t = 0; t < 4 && okc < 2; ++t)
    {
        uint64_t v = 0;
        if (fn(v) && v)
        {
            bool dup = false;
            for (int i = 0; i < okc; ++i) if (got[i] == v) dup = true;
            if (!dup) got[okc++] = v;
        }
        if (okc < 2) Sleep(120);
    }
    if (!okc) { Log("[-] %-16s unresolved", name); return false; }

    out = got[0];
    stable = okc >= 2 && got[0] == got[1];
    Log("%s %-16s +0x%X%s", stable ? "[OK]" : "[!!]", name, RVA(out),
        stable ? "" : "  (unstable - needs a manual pass)");
    return true;
}

// ---------------------------------------------------------------- json
struct Key { const char* key; const char* ns; const char* name; bool fn; };
static const Key kMap[] = {
    { "World",            "globals",    "World",            false },
    { "ReplayInterface",  "globals",    "ReplayInterface",  false },
    { "ViewPort",         "globals",    "ViewPort",         false },
    { "Camera",           "globals",    "Camera",           false },
    { "BlipList",         "globals",    "BlipList",         false },
    { "PlayerAimingAt",   "globals",    "PlayerAimingAt",   false },
    { "bIsPlayerAiming",  "globals",    "bIsPlayerAiming",  false },
    { "HandleBullet",     "functions",  "HandleBullet",     true },
    { "ViewMatrix",       "viewport",   "ViewMatrix",       false },
    { "PedInterfaceVt",   "iface",      "PedInterfaceVtable", false },
    { "PedInterfaceChild","iface",      "PedInterfaceChild", false },
    { "PedList",          "iface",      "PedList",          false },
    { "PedListMax",       "iface",      "PedListMax",       false },
    { "ActiveCam",        "cam",        "ActiveCam",        false },
    { "Position",         "ped",        "Position",         false },
    { "Navigation",       "ped",        "Navigation",       false },
    { "Health",           "ped",        "Health",           false },
    { "MaxHealth",        "ped",        "MaxHealth",        false },
    { "Armor",            "ped",        "Armor",            false },
    { "PlayerInfo",       "ped",        "PlayerInfo",       false },
    { "NetId",            "playerinfo", "NetId",            false },
    { "Name",             "playerinfo", "Name",             false },
    { "FragInsNmGTA",     "ped",        "FragInsNmGTA",     false },
    { "WeaponManager",    "ped",        "WeaponManager",    false },
};
static const int kKeyCount = (int)(sizeof(kMap) / sizeof(kMap[0]));

static void WriteJson(const uint64_t* v, const bool* ok, const char* path)
{
    FILE* f = nullptr; fopen_s(&f, path, "w");
    if (!f) { Log("[-] cannot write %s", path); return; }

    SYSTEMTIME st{}; GetLocalTime(&st);
    fprintf(f, "{\n  \"meta\": {\n");
    fprintf(f, "    \"module\": \"%s\",\n", g_module);
    fprintf(f, "    \"build\": %d,\n", g_build);
    fprintf(f, "    \"imagebase\": \"0x%llX\",\n    \"size\": \"0x%X\",\n", HEX(g_base), g_size);
    fprintf(f, "    \"buildhash\": \"0x%016llX\",\n", HEX(HashBuild()));
    fprintf(f, "    \"when\": \"%04u-%02u-%02u %02u:%02u:%02u\"\n  },\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    for (int i = 0; i < kKeyCount; ++i)
        fprintf(f, "  \"%s\": { \"rva\": \"0x%llX\", \"verified\": %s },\n",
            kMap[i].key, HEX(v[i]), ok[i] ? "true" : "false");
    fprintf(f, "  \"_end\": 0\n}\n");
    fclose(f);
    Log("[+] wrote %s", path);
}

static std::string ReadWholeFile(const char* p)
{
    std::string s; FILE* f = nullptr; fopen_s(&f, p, "rb");
    if (!f) return s;
    char b[4096]; size_t n = 0;
    while ((n = fread(b, 1, sizeof(b), f)) > 0) s.append(b, n);
    fclose(f);
    return s;
}

static uint64_t JsonRva(const std::string& all, const char* key)
{
    const std::string k = std::string("\"") + key + "\"";
    size_t p = all.find(k);
    if (p == std::string::npos) return 0;
    p = all.find("\"rva\"", p);
    if (p == std::string::npos) return 0;
    p = all.find(':', p);
    if (p == std::string::npos) return 0;
    ++p;
    while (p < all.size() && (all[p] == ' ' || all[p] == '"')) ++p;
    return (uint64_t)_strtoui64(all.c_str() + p, nullptr, 0);
}

static bool JsonFlag(const std::string& all, const char* key)
{
    const std::string k = std::string("\"") + key + "\"";
    size_t p = all.find(k);
    if (p == std::string::npos) return false;
    p = all.find("\"verified\"", p);
    if (p == std::string::npos) return false;
    return all.find("true", p) != std::string::npos &&
        all.find("true", p) < all.find("false", p);
}

// ---------------------------------------------------------------- header
static void WriteHeader(const uint64_t* v, const bool* ok, uint64_t list, int cnt,
    uint32_t nameOff, uint32_t idOff, uint32_t piOff, const char* path)
{
    FILE* f = nullptr; fopen_s(&f, path, "w");
    if (!f) { Log("[-] cannot write %s", path); return; }

    SYSTEMTIME st{}; GetLocalTime(&st);
    const uint64_t hash = HashBuild();

    fprintf(f, "#pragma once\n// generated by offset_dumper %04u-%02u-%02u %02u:%02u:%02u\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    fprintf(f, "// target : %s  build=%d  pid=%lu  base=0x%llX  size=0x%X\n",
        g_module, g_build, g_pid, HEX(g_base), g_size);
    fprintf(f, "// globals  : *(T*)(base + rva)      functions: cast + call\n");
    fprintf(f, "// iface    : r = *(base+ReplayInterface); ifc = *(r+PedInterfaceChild); arr = *(ifc+PedList)\n");
    fprintf(f, "// ped list : stride 0x10, entry 0 is the ped pointer\n");
    fprintf(f, "// UNVERIFIED = did not pass its own check on this run\n");
    fprintf(f, "#include <cstdint>\n#include <cstddef>\n\n");
    fprintf(f, "namespace fivem\n{\n");
    fprintf(f, "    inline constexpr std::uint64_t kBuildHash = 0x%016llXULL;\n", HEX(hash));
    fprintf(f, "    inline constexpr int           kBuild     = %d;\n", g_build);
    fprintf(f, "    inline constexpr const char*   kModule    = \"%s\";\n\n", g_module);

    fprintf(f, "    inline std::uint64_t fnv1a(const std::uint8_t* p, std::size_t n, std::uint64_t h)\n"
        "    {\n        for (std::size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }\n"
        "        return h;\n    }\n\n");
    fprintf(f, "    inline std::uint64_t HashBuild(std::uintptr_t base, std::uint32_t size)\n    {\n"
        "        const auto* b = reinterpret_cast<const std::uint8_t*>(base);\n"
        "        std::uint64_t h = 0xcbf29ce484222325ULL;\n"
        "        h = fnv1a(b, 0x400, h);\n"
        "        const std::uint32_t lfanew = *reinterpret_cast<const std::uint32_t*>(b + 0x3C);\n"
        "        if (lfanew && lfanew < 0x400) { h = fnv1a(b + lfanew + 0x08, 4, h); h = fnv1a(b + lfanew + 0x40, 4, h); }\n"
        "        h = fnv1a(b + 0x1000, 0x1000, h);\n"
        "        h = fnv1a(reinterpret_cast<const std::uint8_t*>(&size), sizeof(size), h);\n"
        "        return h;\n    }\n\n");

    for (const char* ns : { "globals", "functions", "viewport", "iface", "cam", "ped", "playerinfo" })
    {
        fprintf(f, "    namespace %s\n    {\n", ns);
        for (int i = 0; i < kKeyCount; ++i)
        {
            if (strcmp(kMap[i].ns, ns) != 0) continue;
            if (!v[i]) { fprintf(f, "        // %-20s UNVERIFIED\n", kMap[i].name); continue; }
            fprintf(f, "        inline constexpr std::uintptr_t %-20s = 0x%llX;%s\n",
                kMap[i].name, HEX(v[i]), ok[i] ? "" : "  // UNVERIFIED");
        }
        fprintf(f, "    }\n\n");
    }

    fprintf(f, "    namespace net\n    {\n        // session-scoped sample, re-dump per session\n"
        "        enum class NetId : std::uint32_t\n        {\n");

    int emitted = 0;
    std::unordered_set<int> seen;
    for (int i = 0; i < cnt && i < 512; ++i)
    {
        const uint64_t ped = Rd<uint64_t>(list + (uint64_t)i * 0x10);
        if (!VtInModule(ped) || !piOff) continue;
        const uint64_t pi = Rd<uint64_t>(ped + piOff);
        if (!IsHeap(pi)) continue;

        const int id = Rd<int>(pi + idOff);
        if (id <= 0 || id > 0xFFFF || !seen.insert(id).second) continue;

        char name[32] = {};
        RdBuf(pi + nameOff, name, sizeof(name) - 1);
        for (char& c : name) if (c && (c < 0x20 || c > 0x7E)) c = '_';
        if (!name[0]) strcpy_s(name, "unknown");
        fprintf(f, "            Player_%d = %d,   // %s\n", ++emitted, id, name);
    }
    if (!emitted) fprintf(f, "            None = 0,\n");
    fprintf(f, "        };\n    }\n\n} // namespace fivem\n");
    fclose(f);
    Log("[+] wrote %s", path);
}

// ---------------------------------------------------------------- verify
static int Verify(const char* path)
{
    const std::string all = ReadWholeFile(path);
    if (all.size() < 20) { Log("[-] cannot read %s", path); return 2; }

    int pass = 0, fail = 0;
    auto rep = [&](const char* n, bool ok)
        { ok ? ++pass : ++fail; Log("%s %s", ok ? "[PASS]" : "[FAIL]", n); };

    const int storedBuild = atoi(all.c_str() + all.find("\"build\":") + 8);
    rep("Build", storedBuild == g_build);
    if (storedBuild != g_build) Log("[!] json is build %d, process is %d", storedBuild, g_build);

    const uint64_t wG = JsonRva(all, "World");
    const bool wOk = wG && PredWorld(g_base + wG);
    rep("World", wOk);
    const uint64_t ped = wOk ? Rd<uint64_t>(Rd<uint64_t>(g_base + wG) + 8) : 0;

    const uint64_t rG = JsonRva(all, "ReplayInterface");
    const bool rOk = rG && PredReplay(g_base + rG);
    rep("ReplayInterface", rOk);

    PedList pl{};
    bool listOk = false;
    if (rOk)
    {
        const uint32_t child = (uint32_t)JsonRva(all, "PedInterfaceChild");
        const uint32_t lOff = (uint32_t)JsonRva(all, "PedList");
        if (child)
        {
            const uint64_t ifc = Rd<uint64_t>(g_base + rG + child);
            listOk = PickListForPed(ifc, ped, pl, child) && (!lOff || pl.listOff == lOff);
        }
    }
    rep("PedList", listOk);

    const uint64_t pos = JsonRva(all, "Position");
    float pp[3] = {};
    const bool posOk = pos && ped && RdVec3(ped + pos, pp) && IsVec3Ok(pp);
    rep("Position", posOk);
    rep("LocalPedInList", listOk && ped && PedInList(ped, pl.arr, pl.cnt));

    const uint64_t hOff = JsonRva(all, "Health");
    rep("Health", hOff && Rd<float>(ped + hOff) >= 100.f && Rd<float>(ped + hOff) < 3000.f);

    const uint64_t vpG = JsonRva(all, "ViewPort"), vm = JsonRva(all, "ViewMatrix");
    bool vpOk = false;
    if (vpG && vm && posOk) vpOk = VmOk(Rd<uint64_t>(g_base + vpG), vm, pp, true);
    rep("ViewPort+ViewMatrix", vpOk);

    uint32_t camOff = 0;
    const uint64_t camG = JsonRva(all, "Camera");
    rep("Camera", camG && posOk && CameraOk(g_base + camG, pp, &camOff));

    const uint64_t blipG = JsonRva(all, "BlipList");
    rep("BlipList", blipG && VtInModule(Rd<uint64_t>(g_base + blipG)));

    const uint64_t hb = JsonRva(all, "HandleBullet");
    rep("HandleBullet", hb && IsExec(g_base + hb) && FindPrologue(g_base + hb + 0x40) != 0);

    Log("\nRESULT: %d pass / %d fail", pass, fail);
    return fail ? 1 : 0;
}

// ---------------------------------------------------------------- main
int main(int argc, char** argv)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE tok = nullptr; TOKEN_ELEVATION el{}; DWORD sz = sizeof(el);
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

    bool isVerify = false, isHeader = false;
    const char* vPath = nullptr; const char* hPath = nullptr;
    uint64_t replayOverride = 0;
    int expectBuild = 0;

    for (int i = 1; i < argc; ++i)
    {
        if (!_stricmp(argv[i], "verify") && i + 1 < argc) { isVerify = true; vPath = argv[++i]; }
        else if (!_stricmp(argv[i], "header") && i + 1 < argc) { isHeader = true; hPath = argv[++i]; }
        else if (!_stricmp(argv[i], "--replay") && i + 1 < argc) { replayOverride = _strtoui64(argv[++i], nullptr, 0); }
        else if (!_stricmp(argv[i], "--expect-build") && i + 1 < argc) { expectBuild = atoi(argv[++i]); }
        else { Log("usage: offset_dumper.exe [--expect-build N] [--replay 0xADDR] [verify <file>] [header <file>]"); return 2; }
    }

    g_pid = FindTarget();
    if (!g_pid) { Log("[-] FiveM_GTAProcess not found - be in a server and spawned"); system("pause"); return 2; }

    g_h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, g_pid);
    if (!g_h) { Log("[-] OpenProcess failed (run as admin)"); system("pause"); return 2; }

    uint64_t base = 0;
    if (!GetMainModule(g_pid, base, g_module, sizeof(g_module))) { Log("[-] no module"); return 2; }
    g_base = base;
    g_size = RealSize(base);
    g_build = BuildFromName(g_module);

    Log("[i] %s build=%d pid=%lu base=0x%llX size=0x%X", g_module, g_build, g_pid, HEX(g_base), g_size);
    if (!g_base || g_size < 0x1000000) { Log("[-] bad base/size"); system("pause"); return 2; }
    if (expectBuild && g_build && expectBuild != g_build)
    {
        Log("[-] expected b%d, target is b%d - aborting", expectBuild, g_build);
        system("pause");
        return 1;
    }

    fopen_s(&g_log, "dumper.log", "w");
    if (isHeader) { Log("[i] header mode"); return 0; }
    if (isVerify) return Verify(vPath);

    // ---- phase 1: world + local ped
    uint64_t worldG = 0, localPed = 0;
    for (int t = 0; t < 60; ++t)
    {
        worldG = ResolveWorld();
        if (worldG)
        {
            localPed = Rd<uint64_t>(Rd<uint64_t>(worldG) + 8);
            if (VtInModule(localPed)) break;
            worldG = localPed = 0;
        }
        Log("[i] waiting for world / local ped %d/60", t + 1);
        Sleep(1000);
    }
    if (!localPed) { Log("[-] no local ped - abort"); system("pause"); return 1; }
    Log("[+] World = +0x%X  localPed = 0x%llX", RVA(worldG), HEX(localPed));

    // ---- phase 2: replay interface gated on localPed membership
    PedList pl{};
    uint64_t replayG = 0;
    if (replayOverride)
    {
        const uint64_t rg = g_base + replayOverride;
        const uint64_t r = Rd<uint64_t>(rg);
        if (VtInModule(r))
            for (uint32_t k : { 0x18u, 0x10u, 0x20u, 0x28u })
                if (PickListForPed(Rd<uint64_t>(r + k), localPed, pl, k)) { replayG = rg; break; }
    }
    for (int t = 0; !replayG && t < 45; ++t)
    {
        replayG = ResolveReplay(localPed, pl);
        if (!replayG) { Log("[i] replay not matched %d/45", t + 1); Sleep(1000); }
    }
    if (!replayG) { Log("[-] ReplayInterface not found - abort"); system("pause"); return 1; }
    Log("[+] ReplayInterface = +0x%X child=+0x%X list=+0x%X cnt=%d",
        RVA(replayG), pl.childOff, pl.listOff, pl.cnt);

    // ---- phase 3: fields + remaining globals (each under consensus)
    uint64_t v[kKeyCount] = {}, tmp = 0;
    bool ok[kKeyCount] = {}, stable = false;
    auto at = [&](const char* k) { for (int i = 0; i < kKeyCount; ++i) if (!strcmp(kMap[i].key, k)) return i; return -1; };
    auto set = [&](const char* k, bool good) { const int i = at(k); if (i >= 0) { v[i] = tmp; ok[i] = good; } };

    tmp = worldG - g_base; set("World", true);
    tmp = replayG - g_base; set("ReplayInterface", true);
    tmp = pl.ifc - g_base; set("PedInterfaceVt", VtInModule(pl.ifc)); // rva is informational
    tmp = pl.childOff; set("PedInterfaceChild", true);
    tmp = pl.listOff; set("PedList", true);
    tmp = pl.cntOff; set("PedListMax", true);

    float pedPos[3] = {};
    Consensus("Position", [&](uint64_t& o) { o = ResolvePedPos(localPed, pl.arr, pl.cnt); return o != 0; }, tmp, stable);
    if (!tmp) { Log("[-] Position unresolved - abort"); system("pause"); return 1; }
    set("Position", stable);
    RdVec3(localPed + tmp, pedPos);

    Consensus("Navigation", [&](uint64_t& o) { o = ResolveNavigation(localPed, pedPos); return o != 0; }, tmp, stable);
    set("Navigation", stable);

    uint64_t maxHp = 0;
    Consensus("Health", [&](uint64_t& o) { o = ResolveHealth(localPed, maxHp); return o != 0; }, tmp, stable);
    set("Health", stable);
    tmp = maxHp; set("MaxHealth", stable && maxHp);

    Consensus("Armor", [&](uint64_t& o) { o = ResolveArmor(localPed); return o != 0; }, tmp, stable);
    set("Armor", stable);

    uint64_t piOff = 0; uint32_t nameOff = 0, idOff = 0;
    Consensus("PlayerInfo", [&](uint64_t& o)
        { return ResolvePlayerInfo(localPed, pl.arr, pl.cnt, piOff, nameOff, idOff) ? (o = piOff, true) : false; },
        tmp, stable);
    set("PlayerInfo", stable);
    tmp = idOff; set("NetId", stable && idOff);
    tmp = nameOff; set("Name", stable && nameOff);

    Consensus("FragInsNmGTA", [&](uint64_t& o) { o = ResolveFrag(localPed); return o != 0; }, tmp, stable);
    set("FragInsNmGTA", stable);
    Consensus("WeaponManager", [&](uint64_t& o) { o = ResolveWeaponMgr(localPed); return o != 0; }, tmp, stable);
    set("WeaponManager", stable);

    uint64_t vmOff = 0;
    Consensus("ViewPort", [&](uint64_t& o) { o = ResolveViewPort(pedPos, vmOff); return o != 0; }, tmp, stable);
    set("ViewPort", stable && vmOff);
    tmp = vmOff; set("ViewMatrix", stable && vmOff);

    uint32_t camOff = 0;
    Consensus("Camera", [&](uint64_t& o) { o = ResolveCamera(pedPos, camOff); return o != 0; }, tmp, stable);
    set("Camera", stable && camOff);
    tmp = camOff; set("ActiveCam", stable && camOff);

    Consensus("BlipList", [&](uint64_t& o) { o = ResolveBlipList(); return o != 0; }, tmp, stable);
    set("BlipList", stable);

    uint64_t aimF = 0, aimA = 0;
    ResolveAiming(pl.arr, pl.cnt, aimF, aimA);
    tmp = aimF ? aimF - g_base : 0; set("bIsPlayerAiming", aimF != 0);
    tmp = aimA ? aimA - g_base : 0; set("PlayerAimingAt", aimA != 0);

    tmp = 0;
    Consensus("HandleBullet", [&](uint64_t& o) { o = ResolveHandleBullet(aimA); return o != 0; }, tmp, stable);
    tmp = tmp ? tmp - g_base : 0; set("HandleBullet", stable);

    // ---- phase 4: output
    int verified = 0;
    for (int i = 0; i < kKeyCount; ++i) if (ok[i]) ++verified;

    WriteJson(v, ok, "build_offsets.json");
    WriteHeader(v, ok, pl.arr, pl.cnt, nameOff, idOff, (uint32_t)piOff, "offsets.hpp");

    Log("\n--- summary (%d/%d verified) ---", verified, kKeyCount);
    for (int i = 0; i < kKeyCount; ++i)
        if (v[i]) Log("%-20s +0x%X%s", kMap[i].name, (unsigned)v[i], ok[i] ? "" : "   UNVERIFIED");

    Log("\nnext: offset_dumper.exe verify build_offsets.json");
    if (g_log) fclose(g_log);
    system("pause");
    return verified == kKeyCount ? 0 : 1;
}
