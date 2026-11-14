// A fake mod for guard_test: patches the fake game the way real mods do (VirtualProtect, write, restore).
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static volatile DWORD g_prev = 1;  // the hook target this mod chains to (0 = none)

extern "C" __declspec(noinline) int Stub(int x) { return x + 1; }

static void Write(DWORD at, const void* b, DWORD n) {
    DWORD old;
    VirtualProtect(reinterpret_cast<void*>(at), n, PAGE_EXECUTE_READWRITE, &old);
    memcpy(reinterpret_cast<void*>(at), b, n);
    VirtualProtect(reinterpret_cast<void*>(at), n, old, &old);
}

// jmp rel32 at `at` to Stub; with chain, keeps the jump target that was there.
extern "C" __declspec(dllexport) void Hook(DWORD at, int chain) {
    auto p = reinterpret_cast<const BYTE*>(at);
    if (chain && p[0] == 0xE9) g_prev = at + 5 + *reinterpret_cast<const DWORD*>(p + 1);
    BYTE b[5] = {0xE9};
    DWORD rel = reinterpret_cast<DWORD>(&Stub) - (at + 5);
    memcpy(b + 1, &rel, 4);
    Write(at, b, 5);
}

// Pointer slot at `at` -> Stub; with chain, keeps the old pointer.
extern "C" __declspec(dllexport) void Slot(DWORD at, int chain) {
    if (chain) g_prev = *reinterpret_cast<const DWORD*>(at);
    DWORD v = reinterpret_cast<DWORD>(&Stub);
    Write(at, &v, 4);
}

// Puts bytes back.
extern "C" __declspec(dllexport) void Put(DWORD at, const BYTE* b, DWORD n) { Write(at, b, n); }

extern "C" __declspec(dllexport) void Boom() { *reinterpret_cast<volatile int*>(16) = 1; }

extern "C" __declspec(dllexport) void Call(void (*f)()) {
    f();
    g_prev = 2;  // keeps this frame's return address in our code
}

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }
