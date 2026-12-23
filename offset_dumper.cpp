// offset_dumper.cpp — FiveM offset dumper / verifier (x64 only)
// usage:
//   offset_dumper.exe                  -> dump offsets (writes build_offsets.json + dumper.log)
//   offset_dumper.exe verify <file>    -> re-validate an existing json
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

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

static HANDLE   g_h = nullptr;
static uint64_t g_base = 0;
static uint32_t g_size = 0;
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
            if (s.find("fivem") == 0 && (s.find("gameprocess.exe") != std::string::npos ||
                s.find("gtaprocess.exe") != std::string::npos))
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
        if (mbi.Type != MEM_IMAGE || (uint64_t)mbi.AllocationBase != base) break;
        const uint64_t end = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        total = (uint32_t)(end - base);
        if (total > 0x8000000) break;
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

static bool PredReplay(uint64_t g)
{
    const uint64_t r = Rd<uint64_t>(g);
    if (!IsHeap(r)) return false;
    const uint64_t ifc = Rd<uint64_t>(r + 0x18);
    return IsHeap(ifc);
}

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

// ---------------------------------------------------------------- generic scan
static uint64_t ScanGlobals(bool (*pred)(uint64_t), uint64_t center, uint64_t radius)
{
    uint64_t lo = g_base, hi = g_base + g_size;
    if (center && radius)
    {
        lo = center > radius ? center - radius : g_base;
        hi = center + radius;
        if (lo < g_base) lo = g_base;
        if (hi > g_base + g_size) hi = g_base + g_size;
    }
    lo &= ~7ULL;
    hi &= ~7ULL;

    const size_t CHUNK = 0x100000;
    std::vector<uint8_t> buf(CHUNK + 8);

    for (uint64_t a = lo; a < hi; a += CHUNK)
    {
        const size_t want = (size_t)std::min<uint64_t>(CHUNK + 8, hi - a);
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

// ---------------------------------------------------------------- resolvers
static uint64_t ResolveReplay()
{
    std::vector<uint64_t> hits;
    FindSigN("48 8D 0D ? ? ? ? 48 8B D7 E8", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (g && PredReplay(g))
        {
            Log("[+] ReplayInterface = +0x%X (sig)", (unsigned)(g - g_base));
            return g;
        }
    }

    const uint64_t g = ScanGlobals(PredReplay, 0, 0);
    if (g) Log("[+] ReplayInterface = +0x%X (scan)", (unsigned)(g - g_base));
    return g;
}

struct PedList { uint64_t ifc = 0, arr = 0; int cnt = 0; uint32_t ifcOff = 0, listOff = 0; };

static bool ProbePedList(uint64_t ifc, PedList& out)
{
    if (!IsHeap(ifc)) return false;

    uint64_t bestArr = 0;
    int bestCnt = 0;
    uint32_t bestOff = 0;
    int bestHits = -1;

    for (int pass = 0; pass < 2; ++pass)
    {
        for (uint32_t o = 0x80; o <= 0x220; o += 8)
        {
            const uint64_t arr = Rd<uint64_t>(ifc + o);
            const int cnt = Rd<int>(ifc + o + 8);
            if (!IsHeap(arr) || cnt <= 0 || cnt > 1500) continue;

            int hits = 0;
            for (int i = 0; i < cnt && i < 64; ++i)
                if (IsVtInModule(Rd<uint64_t>(arr + (uint64_t)i * 0x10)))
                    if (++hits >= 2) break;

            if (pass == 0 && hits < 2) continue;
            if (hits > bestHits) { bestHits = hits; bestArr = arr; bestCnt = cnt; bestOff = o; }
        }
        if (bestArr) break;
    }
    if (!bestArr) return false;

    out.arr = bestArr;
    out.cnt = bestCnt;
    out.listOff = bestOff;
    return true;
}

static uint64_t ResolveWorld(uint64_t list, int cnt)
{
    std::vector<uint64_t> hits;
    FindSigN("48 8B 05 ? ? ? ? 48 8B 48 08 48 85 C9 74 07", 8, hits);

    for (uint64_t a : hits)
    {
        const uint64_t g = Rip(a, 3);
        if (!g || !PredWorld(g)) continue;
        if (!PedInList(Rd<uint64_t>(Rd<uint64_t>(g) + 8), list, cnt)) continue;
        Log("[+] World = +0x%X (sig)", (unsigned)(g - g_base));
        return g;
    }

    const size_t CHUNK = 0x100000;
    std::vector<uint8_t> buf(CHUNK);

    for (uint64_t base = g_base; base < g_base + g_size; base += CHUNK)
    {
        const size_t want = (size_t)std::min<uint64_t>(CHUNK, g_base + g_size - base);
        SIZE_T got = 0;
        if (!ReadProcessMemory(g_h, (LPCVOID)base, buf.data(), want, &got) || got < 8) continue;

        for (size_t i = 0; i + 8 <= got; i += 8)
        {
            uint64_t v = 0;
            memcpy(&v, buf.data() + i, 8);
            if (!IsHeap(v)) continue;

            const uint64_t a = base + i;
            if (!PredWorld(a)) continue;
            if (!PedInList(Rd<uint64_t>(Rd<uint64_t>(a) + 8), list, cnt)) continue;

            Log("[+] World = +0x%X (scan)", (unsigned)(a - g_base));
            return a;
        }
    }
    return 0;
}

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

    const uint64_t g = ScanGlobals(PredVpGlobal, 0, 0);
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
    // health / maxhealth — health carries the +100 offset, max sits right after
    for (uint32_t off = 0x240; off <= 0x340; off += 4)
    {
        const float h = Rd<float>(ped + off);
        const float m = Rd<float>(ped + off + 4);
        if (!(h >= 100.f && h < 3000.f)) continue;
        if (!(m > 1.f && m < 5000.f)) continue;
        if (m < h - 1.f) continue;

        Log("[?] health candidate +0x%X (%.1f / %.1f)%s", off, h, m,
            fabsf(h - m) < 0.5f ? "  <= full hp" : "");
    }

    // armor — small float/int in the 0..100 band
    for (uint32_t off = 0x1400; off <= 0x1600; off += 4)
    {
        const float a = Rd<float>(ped + off);
        const int   ai = Rd<int>(ped + off);
        if (a > 0.f && a <= 100.f && ai >= 0 && ai <= 100)
            Log("[?] armor candidate +0x%X (float %.1f / int %d)", off, a, ai);
    }

    // PlayerInfo — heap ptr with a vtable whose +0xE8 is a sane net id
    for (uint32_t off = 0x1000; off <= 0x1200; off += 8)
    {
        const uint64_t p = Rd<uint64_t>(ped + off);
        if (!IsVtInModule(p)) continue;

        const int id = Rd<int>(p + 0xE8);
        if (id > 0 && id < 1024) Log("[?] PlayerInfo candidate +0x%X (netId=%d)", off, id);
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

        Log("[?] FragInsNmGTA candidate +0x%X", off);
    }

    pedHealth = 0x280;
    maxHealth = 0x284;
    armor = 0x150C;
    playerInfo = 0x10A8;
    frag = 0x1430;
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

// ---------------------------------------------------------------- verify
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

static int Verify(const char* path)
{
    FILE* f = nullptr;
    fopen_s(&f, path, "rb");
    if (!f) { Log("[-] cannot open %s", path); return 2; }

    std::string all;
    char b[4096];
    size_t n = 0;
    while ((n = fread(b, 1, sizeof(b), f)) > 0) all.append(b, n);
    fclose(f);

    if (all.size() < 10) { Log("[-] %s looks empty", path); return 2; }

    int pass = 0, fail = 0;
    auto rep = [&](const char* name, bool ok)
        {
            ok ? ++pass : ++fail;
            Log("%s %-20s", ok ? "[PASS]" : "[FAIL]", name);
        };

    const uint64_t replayG = ReadJsonValue(all, "ReplayInterface");
    rep("ReplayInterface", replayG && PredReplay(g_base + replayG));

    PedList pl{};
    bool listOk = false;
    if (replayG)
    {
        pl.ifc = Rd<uint64_t>(g_base + replayG + 0x18);
        listOk = ProbePedList(pl.ifc, pl);
        if (!listOk) Log("[-] ped list probe failed");
    }
    rep("PedList", listOk);

    const uint64_t worldG = ReadJsonValue(all, "World");
    bool worldOk = false;
    if (worldG && PredWorld(g_base + worldG))
        worldOk = PedInList(Rd<uint64_t>(Rd<uint64_t>(g_base + worldG) + 8), pl.arr, pl.cnt);
    rep("World", worldOk);

    const uint64_t localPed = worldOk ? Rd<uint64_t>(Rd<uint64_t>(g_base + worldG) + 8) : 0;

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

    if (argc > 1 && _stricmp(argv[1], "verify") != 0)
    {
        Log("usage: offset_dumper.exe [verify <file>]");
        return 2;
    }

    const DWORD pid = GetPid();
    if (!pid)
    {
        Log("[-] FiveM_GTAProcess not found - be in a server and spawned");
        system("pause");
        return 2;
    }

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

    if (argc >= 3) return Verify(argv[2]);

    const uint64_t replayG = ResolveReplay();
    if (!replayG)
    {
        Log("[-] ReplayInterface not found - abort");
        system("pause");
        return 1;
    }

    PedList pl{};
    pl.ifc = Rd<uint64_t>(g_base + replayG + 0x18);
    if (!ProbePedList(pl.ifc, pl))
    {
        Log("[-] ped list not found - abort (are you spawned?)");
        system("pause");
        return 1;
    }
    Log("[+] pedList ifc+0x%X list+0x%X cnt=%d", pl.ifcOff, pl.listOff, pl.cnt);

    const uint64_t worldG = ResolveWorld(pl.arr, pl.cnt);
    if (!worldG)
    {
        Log("[-] World not found - abort");
        system("pause");
        return 1;
    }

    const uint64_t localPed = Rd<uint64_t>(Rd<uint64_t>(g_base + worldG) + 8);
    Log("[i] localPed = 0x%llX", (unsigned long long)localPed);

    uint64_t pedPos = 0x90;
    float lp[3];
    if (!RdBuf(localPed + 0x90, lp, sizeof(lp)) || !IsVec3Ok(lp[0], lp[1], lp[2]))
    {
        const uint64_t r = ResolvePedPos(pl.arr, pl.cnt);
        if (r) pedPos = r;
        RdBuf(localPed + pedPos, lp, sizeof(lp));
    }

    uint64_t viewMatrix = 0;
    const uint64_t vpG = ResolveViewPort(lp, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), viewMatrix);
    const uint64_t camG = ResolveCamera(localPed);
    const uint64_t blipG = ResolveBlipList();

    uint64_t aimingG = 0, aimingAtG = 0, handleBullet = 0, cave = 0;
    ResolveAiming(pl.arr, pl.cnt, aimingG, aimingAtG);
    ResolveHandleBullet(handleBullet, cave);

    uint64_t pedHealth = 0, maxHealth = 0, armor = 0, playerInfo = 0, frag = 0;
    ResolveStruct(localPed, pedHealth, maxHealth, armor, playerInfo, frag);

    const std::vector<std::pair<const char*, uint64_t>> kv = {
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

    Log("\n--- summary ---");
    for (const auto& p : kv)
        if (p.second) Log("%-18s +0x%X", p.first, (unsigned)p.second);

    Log("\nnow run:  offset_dumper.exe verify build_offsets.json");
    if (g_log) fclose(g_log);
    system("pause");
    return 0;
}