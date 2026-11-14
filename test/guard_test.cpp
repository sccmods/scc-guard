// Offline test of Conviction.Guard. Built as Conviction_game.exe next to scripts\ (Guard + ModA/B/C.asi).
//   Conviction_game.exe            runs every case as a child process and checks scripts\.guard\
//   Conviction_game.exe <case>     one case: patches | own | patch | stack
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

using HookFn = void (*)(DWORD, int);
using PutFn = void (*)(DWORD, const BYTE*, DWORD);
using VoidFn = void (*)();
using CallFn = void (*)(void (*)());

#pragma optimize("", off)
extern "C" __declspec(noinline) int F1(int x) { return x * 3 + 1 + x / 7; }
extern "C" __declspec(noinline) int F2(int x) { return x * 5 + 2 + x / 9; }
extern "C" __declspec(noinline) int F3(int x) { return x * 7 + 3 + x / 11; }
extern "C" __declspec(noinline) int F4(int x) { return x * 9 + 4 + x / 13; }
extern "C" __declspec(noinline) void Fault() { *reinterpret_cast<volatile int*>(32) = 1; }
#pragma optimize("", on)
DWORD g_vt[4] = {1, 2, 3, 4};

char g_root[MAX_PATH];
bool g_hostFilter;

LONG WINAPI HostFilter(EXCEPTION_POINTERS*) {
    printf("  host filter ran after Guard's\n");
    fflush(stdout);
    ExitProcess(3);
}

HMODULE Load(const char* name) {
    char p[MAX_PATH];
    snprintf(p, sizeof(p), "%s\\scripts\\%s", g_root, name);
    HMODULE h = LoadLibraryA(p);
    if (!h) printf("  can't load %s (%lu)\n", p, GetLastError());
    return h;
}

DWORD Fn(void* f) {
    BYTE* p = static_cast<BYTE*>(f);
    if (p[0] == 0xE9) p += 5 + *reinterpret_cast<int*>(p + 1);  // incremental-link thunk
    return reinterpret_cast<DWORD>(p);
}

int RunCase(const char* c) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (!Load("Conviction.Guard.asi")) return 2;
    SetUnhandledExceptionFilter(HostFilter);  // the game's own filter: must queue behind Guard's
    HMODULE a = Load("ModA.asi"), b = Load("ModB.asi"), m = Load("ModC.asi");
    if (!a || !b || !m) return 2;
    auto hook = [](HMODULE h) { return reinterpret_cast<HookFn>(GetProcAddress(h, "Hook")); };
    auto slot = [](HMODULE h) { return reinterpret_cast<HookFn>(GetProcAddress(h, "Slot")); };
    DWORD f1 = Fn(F1), f2 = Fn(F2), f3 = Fn(F3), f4 = Fn(F4);
    if (!strcmp(c, "patches")) {
        hook(a)(f1, 0);
        hook(b)(f1, 1);  // chains onto A
        hook(a)(f2, 0);
        hook(m)(f2, 0);  // replaces A
        slot(a)(reinterpret_cast<DWORD>(&g_vt[1]), 0);
        slot(b)(reinterpret_cast<DWORD>(&g_vt[1]), 1);  // chains onto A
        BYTE orig[5];
        memcpy(orig, reinterpret_cast<void*>(f3), 5);
        hook(a)(f3, 0);
        reinterpret_cast<PutFn>(GetProcAddress(a, "Put"))(f3, orig, 5);  // A undoes its patch
        hook(b)(f3, 0);                                                   // not a clash
        Sleep(2500);
        return 0;
    }
    if (!strcmp(c, "own")) reinterpret_cast<VoidFn>(GetProcAddress(m, "Boom"))();
    if (!strcmp(c, "patch")) {
        static const BYTE ud2[2] = {0x0F, 0x0B};
        reinterpret_cast<PutFn>(GetProcAddress(m, "Put"))(f4, ud2, 2);
        F4(1);
    }
    if (!strcmp(c, "stack")) reinterpret_cast<CallFn>(GetProcAddress(b, "Call"))(Fault);
    return 1;
}

int g_fail;

void Expect(const char* file, const char* text, bool want = true) {
    char p[MAX_PATH], buf[16384] = {};
    snprintf(p, sizeof(p), "%s\\scripts\\.guard\\%s", g_root, file);
    if (FILE* f = fopen(p, "rb")) {
        fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
    }
    bool has = strstr(buf, text) != nullptr;
    printf("  %s %s %s \"%s\"\n", has == want ? "ok  " : "FAIL", file, want ? "has" : "lacks", text);
    if (has != want) {
        ++g_fail;
        printf("----\n%s\n----\n", buf);
    }
}

DWORD Child(const char* c) {
    char cmd[MAX_PATH * 2], exe[MAX_PATH];
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, c);
    STARTUPINFOA si = {sizeof(si)};
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) return 99;
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("%s: exit %lu\n", c, code);
    return code;
}

int main(int argc, char** argv) {
    GetModuleFileNameA(nullptr, g_root, MAX_PATH);
    *strrchr(g_root, '\\') = '\0';
    if (argc > 1) return RunCase(argv[1]);

    Child("patches");
    Expect("Patches.txt", "Chain=ModA|ModB|Conviction_game.exe+");
    Expect("Patches.txt", "Clash=ModA|ModC|Conviction_game.exe+");
    Expect("Patches.txt", "Patch=ModC|Conviction_game.exe+");
    char slot[96];
    snprintf(slot, sizeof(slot), "Chain=ModA|ModB|Conviction_game.exe+0x%lX|4",
             reinterpret_cast<DWORD>(&g_vt[1]) - reinterpret_cast<DWORD>(GetModuleHandleA(nullptr)));
    Expect("Patches.txt", slot);  // pointer slot: all 4 bytes, one write
    Expect("Patches.txt", "Clash=ModA|ModB", false);  // F3: A had undone its patch
    Expect("Patches.txt", "|ModA+", false);           // nobody patched a mod

    Child("own");
    Expect("Crash.txt", "Mod=ModC\r\nWhy=own");
    Expect("Crash.txt", "Code=C0000005");
    Child("patch");
    Expect("Crash.txt", "Mod=ModC\r\nWhy=patch");
    Expect("Crash.txt", "Code=C000001D");
    Expect("Crash.prev.txt", "Why=own");
    Child("stack");
    Expect("Crash.txt", "Mod=ModB\r\nWhy=stack");
    Expect("Crash.txt", "Fault=Conviction_game.exe+");
    printf(g_fail ? "%d FAILED\n" : "all passed\n", g_fail);
    return g_fail ? 1 : 0;
}
