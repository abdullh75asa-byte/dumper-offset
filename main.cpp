// offset_dumper — أداة دامب/تحقق/توليد هيدر لأوفسات فايف (x64 فقط)
//   offset_dumper.exe                       دامب + تحقق تلقائي
//   offset_dumper.exe --expect-build 3889   يرفض بيلد مختلف
//   offset_dumper.exe --strict              يطلب تحقق كل المفاتيح
//   offset_dumper.exe probe 0xADDR          تشخيص بنية ReplayInterface
//   offset_dumper.exe verify <file>         إعادة فحص JSON موجود
//   offset_dumper.exe header <file>         توليد هيدر من JSON موجود
#define WIN32_LEAN_AND_MEAN
#include "core.h"
#include "resolve.h"
#include <shellapi.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

int main(int argc, char** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE tok = nullptr; TOKEN_ELEVATION el{}; DWORD sz = sizeof(el);
    const bool elevated = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) &&
        GetTokenInformation(tok, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    if (tok) CloseHandle(tok);

    if (!elevated)
    {
        char self[MAX_PATH] = {};
        GetModuleFileNameA(nullptr, self, MAX_PATH);
        Log("[!] غير مرتفع - إعادة تشغيل كمسؤول");
        if ((INT_PTR)ShellExecuteA(nullptr, "runas", self, GetCommandLineA(), nullptr, SW_SHOWNORMAL) > 32)
            return 0;
    }

    bool isVerify = false, isHeader = false, strict = false;
    const char* vPath = nullptr; const char* hPath = nullptr;
    int expectBuild = 0;
    uint64_t probeRva = 0;

    for (int i = 1; i < argc; ++i)
    {
        if (!_stricmp(argv[i], "verify") && i + 1 < argc) { isVerify = true; vPath = argv[++i]; }
        else if (!_stricmp(argv[i], "header") && i + 1 < argc) { isHeader = true; hPath = argv[++i]; }
        else if (!_stricmp(argv[i], "probe") && i + 1 < argc) { probeRva = _strtoui64(argv[++i], nullptr, 0); }
        else if (!_stricmp(argv[i], "--strict")) strict = true;
        else if (!_stricmp(argv[i], "--expect-build") && i + 1 < argc) expectBuild = atoi(argv[++i]);
        else { Log("usage: offset_dumper [--strict] [--expect-build N] [probe 0xADDR] [verify <f>] [header <f>]"); return 2; }
    }

    if (!Attach()) { system("pause"); return 2; }
    if (expectBuild && G.build && expectBuild != G.build)
    {
        Log("[-] المطلوب b%d والعملية b%d", expectBuild, G.build);
        system("pause");
        return 1;
    }

    fopen_s(&G.log, "dumper.log", "w");
    if (isHeader) return RunHeader(hPath);
    if (isVerify) return RunVerify(vPath);
    if (probeRva) return RunProbe(probeRva);

    const int rc = RunDump(strict, 0);
    if (G.log) fclose(G.log);
    system("pause");
    return rc;
}
