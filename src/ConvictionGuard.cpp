// Conviction.Guard - crash reports and a ledger of the code every mod changes, for SCC Mod Manager.
//
// Loads before every other mod ("Conviction.G" sorts first) and changes nothing in the game.
//
// Patch ledger: kernel32!VirtualProtect is hot-patched. When a .asi makes code or data of another
// module writable, the bytes are copied; when that mod calls VirtualProtect on them again (the
// restore), or after a second, the copy is compared with memory. Every changed byte gets an owner.
// A mod changing bytes another mod owns is a clash, unless it kept a pointer to the first mod's hook
// target in its own data (it chains onto that hook). Writes to pages that were already writable
// (no VirtualProtect) are not seen.
//   scripts\.guard\Patches.txt   Patch= / Clash= / Chain= lines, rewritten while the game runs
//
// Crashes: our filter sits on top of the unhandled-exception chain (SetUnhandledExceptionFilter is
// hot-patched so the game's own filter goes behind ours). A thread made at start writes the report,
// so a stack overflow still gets one.
//   scripts\.guard\Crash.txt     what crashed and which mod (its own code, code it patched, or the
//                                nearest mod on the crashed thread's stack)
//   scripts\.guard\Crash.dmp     minidump (CrashDumps=1)
// A new start moves the last pair to Crash.prev.*.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <share.h>
#define SCC_LOG_LOCK
#include "scc.h"

using scc::g_log;
using scc::g_logLock;
using scc::Log;

namespace {

char g_dir[MAX_PATH];    // scripts
char g_out[MAX_PATH];    // scripts\.guard
HMODULE g_self;
bool g_dumps = true;
char g_started[32];

// ---------------------------------------------------------------------------------------------
// Modules
// ---------------------------------------------------------------------------------------------
struct Module {
    DWORD base, size;
    DWORD codeLo, codeHi;  // first / last+1 executable section byte
    bool asi;
    char name[64];         // file name; a .asi without its extension
};
constexpr int MAX_MODS = 255;  // index 0 = none
Module g_mods[MAX_MODS + 1];
volatile LONG g_modCount = 1;
SRWLOCK g_modLock = SRWLOCK_INIT;

const IMAGE_NT_HEADERS32* Nt(DWORD base) {
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE ? nt : nullptr;
}

// Image base an address belongs to (0 if not in an image).
DWORD ImageOf(DWORD at) {
    MEMORY_BASIC_INFORMATION mi;
    if (!VirtualQuery(reinterpret_cast<void*>(at), &mi, sizeof(mi)) || mi.Type != MEM_IMAGE) return 0;
    return reinterpret_cast<DWORD>(mi.AllocationBase);
}

int FindMod(DWORD base) {
    int n = g_modCount;
    for (int i = 1; i < n; ++i)
        if (g_mods[i].base == base) return i;
    return 0;
}

// Table index of the module at base, added on first sight. Never call with a lock of ours held:
// GetModuleFileName takes the loader lock, and a thread inside DllMain may be waiting for ours.
int ModIndex(DWORD base) {
    if (!base) return 0;
    AcquireSRWLockShared(&g_modLock);
    int i = FindMod(base);
    ReleaseSRWLockShared(&g_modLock);
    if (i) return i;
    Module m = {};
    m.base = base;
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(reinterpret_cast<HMODULE>(base), path, MAX_PATH);
    const char* name = n ? strrchr(path, '\\') : nullptr;
    name = name ? name + 1 : (n ? path : "?");
    size_t len = strlen(name);
    m.asi = len > 4 && _stricmp(name + len - 4, ".asi") == 0;
    if (m.asi) len -= 4;
    if (len >= sizeof(m.name)) len = sizeof(m.name) - 1;
    memcpy(m.name, name, len);
    __try {
        if (auto nt = Nt(base)) {
            m.size = nt->OptionalHeader.SizeOfImage;
            auto s = IMAGE_FIRST_SECTION(nt);
            for (int k = 0; k < nt->FileHeader.NumberOfSections; ++k, ++s) {
                if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
                DWORD lo = base + s->VirtualAddress, hi = lo + s->Misc.VirtualSize;
                if (!m.codeLo || lo < m.codeLo) m.codeLo = lo;
                if (hi > m.codeHi) m.codeHi = hi;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    AcquireSRWLockExclusive(&g_modLock);
    i = FindMod(base);
    if (!i && g_modCount <= MAX_MODS) {
        i = g_modCount;
        g_mods[i] = m;
        InterlockedIncrement(&g_modCount);
    }
    ReleaseSRWLockExclusive(&g_modLock);
    return i;
}

// Lock-free lookup for the crash path (entries are never changed once added).
int ModAt(DWORD at) {
    int n = g_modCount;
    for (int i = 1; i < n; ++i)
        if (at - g_mods[i].base < g_mods[i].size) return i;
    return 0;
}

// Every loaded module, so the crash path never needs the loader.
void RefreshModules() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32 me = {sizeof(me)};
    for (BOOL ok = Module32First(snap, &me); ok; ok = Module32Next(snap, &me))
        ModIndex(reinterpret_cast<DWORD>(me.modBaseAddr));
    CloseHandle(snap);
}

// ---------------------------------------------------------------------------------------------
// Ledger: owner of every changed byte
// ---------------------------------------------------------------------------------------------
CRITICAL_SECTION g_lock;

struct Slot {
    DWORD at;      // 0 = empty, 1 = removed
    BYTE owner, target, orig, pad;
};
constexpr DWORD SLOTS = 1 << 16;
Slot* g_slots;
DWORD g_used;
bool g_full;

DWORD Hash(DWORD a) { return (a * 2654435761u) >> 16; }

Slot* Lookup(DWORD at) {
    for (DWORD h = Hash(at), n = 0; n < SLOTS; ++n, h = (h + 1) & (SLOTS - 1)) {
        Slot& s = g_slots[h];
        if (s.at == at) return &s;
        if (s.at == 0) return nullptr;
    }
    return nullptr;
}

Slot* Insert(DWORD at) {
    if (g_used >= SLOTS * 3 / 4) {
        if (!g_full) Log("Ledger full: later changes are not tracked");
        g_full = true;
        return nullptr;
    }
    for (DWORD h = Hash(at);; h = (h + 1) & (SLOTS - 1)) {
        Slot& s = g_slots[h];
        if (s.at <= 1) {
            if (s.at == 0) ++g_used;
            s.at = at;
            return &s;
        }
    }
}

// A mod changed bytes another mod owned.
struct Clash {
    BYTE first, second, target;
    bool chained;
    DWORD at, len;
    DWORD cand[6];  // the first mod's hook targets found in the bytes it had there
    int nc;
};
constexpr int MAX_CLASHES = 256;
Clash g_clashes[MAX_CLASHES];
int g_clashCount;

// A writable window a mod opened with VirtualProtect, and its bytes at that moment.
struct Open {
    BYTE owner, target;
    DWORD at, len, tick;
    BYTE* snap;
};
constexpr int MAX_OPEN = 64;
constexpr DWORD MAX_WINDOW = 1 << 16;
Open g_open[MAX_OPEN];
int g_openCount;
bool g_dirty;

bool ReadMem(DWORD at, void* out, DWORD n) {
    __try {
        memcpy(out, reinterpret_cast<const void*>(at), n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Byte at `at` before the owner of `o` wrote: the copy inside its window, memory outside it.
bool PreByte(const Open& o, DWORD at, BYTE* b) {
    if (at - o.at < o.len) {
        *b = o.snap[at - o.at];
        return true;
    }
    return ReadMem(at, b, 1);
}

bool PreDword(const Open& o, DWORD at, DWORD* v) {
    BYTE b[4];
    for (int i = 0; i < 4; ++i)
        if (!PreByte(o, at + i, &b[i])) return false;
    memcpy(v, b, 4);
    return true;
}

// Addresses inside mod `first` that the bytes around `at` pointed or jumped to before `o` wrote.
void Candidates(Clash& c, const Open& o, DWORD at) {
    const Module& a = g_mods[c.first];
    auto add = [&](DWORD v) {
        if (v - a.base >= a.size || c.nc >= 6) return;
        for (int i = 0; i < c.nc; ++i)
            if (c.cand[i] == v) return;
        c.cand[c.nc++] = v;
    };
    for (DWORD p = at - 4; p != at + 1; ++p) {
        DWORD v;
        BYTE op;
        if (PreDword(o, p, &v)) add(v);                                                   // pointer / vtable slot
        if (PreByte(o, p, &op) && (op == 0xE8 || op == 0xE9) && PreDword(o, p + 1, &v))  // call / jmp rel32
            add(p + 5 + v);
    }
}

void NoteClash(BYTE first, const Open& o, DWORD at) {
    if (g_clashCount) {
        Clash& l = g_clashes[g_clashCount - 1];
        if (l.first == first && l.second == o.owner && at - (l.at + l.len) <= 4) {  // small unchanged gaps
            l.len = at - l.at + 1;
            return;
        }
    }
    if (g_clashCount >= MAX_CLASHES) return;
    Clash& c = g_clashes[g_clashCount++];
    c = {};
    c.first = first;
    c.second = o.owner;
    c.target = o.target;
    c.at = at;
    c.len = 1;
    Candidates(c, o, at);
}

// Gives the bytes of one write to its owner (a clash if another mod owned them). If they all
// read as the game had them again, the patch was undone and nobody owns them.
void Claim(const Open& o, DWORD lo, DWORD hi, const BYTE* now) {
    bool undone = true;
    for (DWORD at = lo; at < hi; ++at) {
        BYTE was = o.snap[at - o.at];
        Slot* s = Lookup(at);
        if (s && s->owner != o.owner) NoteClash(s->owner, o, at);
        if (!s) {
            if (!(s = Insert(at))) continue;
            s->orig = was;
            s->target = o.target;
        }
        s->owner = o.owner;
        undone &= now[at - lo] == s->orig;
    }
    if (undone)
        for (DWORD at = lo; at < hi; ++at)
            if (Slot* s = Lookup(at)) s->at = 1;
    g_dirty = true;
}

// Compares the window with its copy. A small window (a jump, a pointer) is one write; in a big one
// each run of changed bytes is (runs closer than 4 bytes join). Lock held.
void Settle(Open& o) {
    BYTE* now = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, o.len));
    if (!now) return;
    if (ReadMem(o.at, now, o.len)) {
        DWORD first = o.len, last = 0;
        for (DWORD i = 0; i < o.len; ++i)
            if (now[i] != o.snap[i]) {
                if (first == o.len) first = i;
                last = i;
            }
        if (first == o.len) {
        } else if (o.len <= 16) {
            Claim(o, o.at, o.at + o.len, now);
        } else {
            for (DWORD i = first; i <= last;) {
                DWORD j = i, end = i + 1;
                while (j <= last && j < end + 4) {
                    if (now[j] != o.snap[j]) end = j + 1;
                    ++j;
                }
                Claim(o, o.at + i, o.at + end, now + i);
                for (i = end; i <= last && now[i] == o.snap[i]; ++i) {
                }
            }
        }
        memcpy(o.snap, now, o.len);
    }
    HeapFree(GetProcessHeap(), 0, now);
}

void Close(int i) {
    Settle(g_open[i]);
    HeapFree(GetProcessHeap(), 0, g_open[i].snap);
    g_open[i] = g_open[--g_openCount];
}

bool Overlaps(const Open& o, DWORD at, DWORD len) { return at < o.at + o.len && o.at < at + len; }

using VirtualProtectFn = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
VirtualProtectFn g_realVP;

bool Writable(DWORD prot) {
    return (prot & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

__declspec(noinline) BOOL WINAPI Hook_VirtualProtect(LPVOID addr, SIZE_T size, DWORD prot, PDWORD old) {
    DWORD caller = ImageOf(reinterpret_cast<DWORD>(_ReturnAddress()));
    DWORD at = reinterpret_cast<DWORD>(addr);
    int owner = caller && caller != reinterpret_cast<DWORD>(g_self) ? ModIndex(caller) : 0;
    if (!owner || !g_mods[owner].asi || size == 0) return g_realVP(addr, size, prot, old);

    DWORD tbase = ImageOf(at);
    int target = tbase && tbase != caller ? ModIndex(tbase) : 0;
    DWORD len = static_cast<DWORD>(size);
    EnterCriticalSection(&g_lock);
    // The writes inside earlier windows over these bytes are done: settle them first.
    for (int i = g_openCount - 1; i >= 0; --i)
        if (Overlaps(g_open[i], at, len) && (g_open[i].owner == owner || (target && Writable(prot)))) Close(i);
    BOOL ok = g_realVP(addr, size, prot, old);
    DWORD err = GetLastError();
    if (ok && target && Writable(prot) && len <= MAX_WINDOW && g_openCount < MAX_OPEN) {
        if (BYTE* snap = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, len))) {
            if (ReadMem(at, snap, len)) {
                g_open[g_openCount++] = {static_cast<BYTE>(owner), static_cast<BYTE>(target), at, len, GetTickCount(), snap};
            } else {
                HeapFree(GetProcessHeap(), 0, snap);
            }
        }
    }
    LeaveCriticalSection(&g_lock);
    SetLastError(err);
    return ok;
}

// A pointer the second mod keeps to the first one's hook target: it chains, the first still runs.
bool Keeps(const Module& m, DWORD v) {
    __try {
        auto nt = Nt(m.base);
        if (!nt) return false;
        auto s = IMAGE_FIRST_SECTION(nt);
        for (int k = 0; k < nt->FileHeader.NumberOfSections; ++k, ++s) {
            if (!(s->Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            auto p = reinterpret_cast<const DWORD*>(m.base + s->VirtualAddress);
            for (DWORD n = s->Misc.VirtualSize / 4; n--; ++p)
                if (*p == v) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

// ---------------------------------------------------------------------------------------------
// Patches.txt
// ---------------------------------------------------------------------------------------------
struct Buf {
    char* p;
    size_t n, cap;
    void Add(const char* fmt, ...) {
        if (n + 256 > cap) {
            size_t c = cap ? cap * 2 : 1 << 16;
            char* q = static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, c));
            if (!q) return;
            if (p) {
                memcpy(q, p, n);
                HeapFree(GetProcessHeap(), 0, p);
            }
            p = q;
            cap = c;
        }
        va_list ap;
        va_start(ap, fmt);
        int w = _vsnprintf(p + n, cap - n - 1, fmt, ap);
        va_end(ap);
        if (w > 0) n += w;
    }
    void Free() {
        if (p) HeapFree(GetProcessHeap(), 0, p);
        p = nullptr;
    }
};

// Writes path through a temp file, so a reader never sees half a file.
void WriteFileAtomic(const char* name, const Buf& b) {
    char path[MAX_PATH], tmp[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\%s", g_out, name);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w;
    WriteFile(h, b.p, static_cast<DWORD>(b.n), &w, nullptr);
    CloseHandle(h);
    MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING);
}

int CmpDword(const void* a, const void* b) {
    DWORD x = *static_cast<const DWORD*>(a), y = *static_cast<const DWORD*>(b);
    return x < y ? -1 : x > y;
}

const char* Loc(char* out, size_t n, int mod, DWORD at) {
    if (mod) snprintf(out, n, "%s+0x%lX", g_mods[mod].name, at - g_mods[mod].base);
    else snprintf(out, n, "0x%08lX", at);
    return out;
}

void WritePatches() {
    EnterCriticalSection(&g_lock);
    DWORD tick = GetTickCount();
    for (int i = g_openCount - 1; i >= 0; --i) {
        if (tick - g_open[i].tick < 500) continue;
        Settle(g_open[i]);                                  // writes made without a restore call
        if (tick - g_open[i].tick > 30000) Close(i);
    }
    for (int i = 0; i < g_clashCount; ++i) {
        Clash& c = g_clashes[i];
        for (int k = 0; k < c.nc && !c.chained; ++k)
            if (Keeps(g_mods[c.second], c.cand[k])) {
                c.chained = true;
                g_dirty = true;
            }
    }
    if (!g_dirty) {
        LeaveCriticalSection(&g_lock);
        return;
    }
    g_dirty = false;
    DWORD n = 0;
    DWORD* list = static_cast<DWORD*>(HeapAlloc(GetProcessHeap(), 0, g_used * sizeof(DWORD) + 4));
    if (list)
        for (DWORD i = 0; i < SLOTS; ++i)
            if (g_slots[i].at > 1) list[n++] = g_slots[i].at;
    if (list) qsort(list, n, sizeof(DWORD), CmpDword);
    Buf b = {};
    b.Add("; Conviction.Guard: game code each mod changed (Patch), and the same bytes changed by two mods:\r\n"
          "; Clash = the second one replaced the first one's change, Chain = it hooked in front of it.\r\n"
          "Pid=%lu\r\nStarted=%s\r\n", GetCurrentProcessId(), g_started);
    char loc[96];
    for (DWORD i = 0; i < n;) {
        const Slot* s = Lookup(list[i]);
        DWORD j = i + 1;
        while (j < n && list[j] == list[j - 1] + 1) {
            const Slot* t = Lookup(list[j]);
            if (t->owner != s->owner || t->target != s->target) break;
            ++j;
        }
        b.Add("Patch=%s|%s|%lu\r\n", g_mods[s->owner].name, Loc(loc, sizeof(loc), s->target, list[i]), j - i);
        i = j;
    }
    for (int i = 0; i < g_clashCount; ++i) {
        const Clash& c = g_clashes[i];
        b.Add("%s=%s|%s|%s|%lu\r\n", c.chained ? "Chain" : "Clash", g_mods[c.first].name, g_mods[c.second].name,
              Loc(loc, sizeof(loc), c.target, c.at), c.len);
    }
    LeaveCriticalSection(&g_lock);
    if (list) HeapFree(GetProcessHeap(), 0, list);
    WriteFileAtomic("Patches.txt", b);
    b.Free();
}

// ---------------------------------------------------------------------------------------------
// Crashes
// ---------------------------------------------------------------------------------------------
using FilterFn = LPTOP_LEVEL_EXCEPTION_FILTER;
using SetFilterFn = FilterFn(WINAPI*)(FilterFn);
SetFilterFn g_realSetFilter;
FilterFn volatile g_next;  // the filter the game (or anyone else) set: called after ours
HANDLE g_crashGo, g_crashDone;
EXCEPTION_POINTERS* g_ep;
DWORD g_crashThread, g_stackLo, g_stackHi;

using MiniDumpFn = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, int, void*, void*, void*);
MiniDumpFn g_miniDump;

struct MiniDumpExceptionInformation {
    DWORD ThreadId;
    EXCEPTION_POINTERS* ExceptionPointers;
    BOOL ClientPointers;
};

const char* CodeName(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION: return "access violation";
    case EXCEPTION_STACK_OVERFLOW: return "stack overflow";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "illegal instruction";
    case EXCEPTION_PRIV_INSTRUCTION: return "privileged instruction";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "integer divide by zero";
    case EXCEPTION_BREAKPOINT: return "breakpoint";
    case EXCEPTION_IN_PAGE_ERROR: return "in-page error";
    case 0xC0000409: return "stack buffer overrun";
    case 0xE06D7363: return "C++ exception";
    default: return "exception";
    }
}

// The mod that owns any of the bytes of the instruction at eip, if one does.
int PatchOwnerAt(DWORD eip) {
    bool locked = false;
    for (int i = 0; i < 100 && !(locked = TryEnterCriticalSection(&g_lock) != 0); ++i) Sleep(10);
    int owner = 0;
    for (DWORD k = 0; k < 8 && !owner; ++k)
        if (const Slot* s = Lookup(eip + k)) owner = s->owner;
    if (locked) LeaveCriticalSection(&g_lock);
    return owner;
}

void WriteCrash() {
    const EXCEPTION_RECORD* er = g_ep->ExceptionRecord;
    const CONTEXT* cx = g_ep->ContextRecord;
    DWORD eip = reinterpret_cast<DWORD>(er->ExceptionAddress);
    int fm = ModAt(eip);
    if (!fm) fm = ModIndex(ImageOf(eip));
    char loc[96];
    Loc(loc, sizeof(loc), fm, eip);

    // Mods with code on the crashed thread's stack, nearest first.
    int stack[8], ns = 0;
    DWORD lo = cx->Esp > g_stackLo ? cx->Esp : g_stackLo;
    DWORD hi = g_stackHi && g_stackHi - lo < (1u << 20) ? g_stackHi : lo + (256u << 10);
    for (DWORD p = lo & ~3u; p + 4 <= hi && ns < 8; p += 4) {
        DWORD v;
        if (!ReadMem(p, &v, 4)) break;
        int m = ModAt(v);
        if (!m || !g_mods[m].asi || m == FindMod(reinterpret_cast<DWORD>(g_self))) continue;
        if (v < g_mods[m].codeLo || v >= g_mods[m].codeHi) continue;
        bool seen = false;
        for (int k = 0; k < ns; ++k) seen |= stack[k] == m;
        if (!seen) stack[ns++] = m;
    }

    int culprit = 0;
    const char* why = "";
    if (fm && g_mods[fm].asi) {
        culprit = fm;
        why = "own";      // in the mod's own code
    } else if (int po = PatchOwnerAt(eip)) {
        culprit = po;
        why = "patch";    // in game code the mod changed
    } else if (ns) {
        culprit = stack[0];
        why = "stack";    // the mod was running further up the crashed thread
    }

    SYSTEMTIME t;
    GetLocalTime(&t);
    Buf b = {};
    b.Add("; Conviction.Guard crash report\r\n");
    b.Add("Time=%04d-%02d-%02d %02d:%02d:%02d\r\n", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    b.Add("Pid=%lu\r\n", GetCurrentProcessId());
    b.Add("Code=%08lX\r\n", er->ExceptionCode);
    b.Add("Fault=%s\r\n", loc);
    b.Add("Mod=%s\r\nWhy=%s\r\n", culprit ? g_mods[culprit].name : "", why);
    b.Add("Stack=");
    for (int k = 0; k < ns; ++k) b.Add("%s%s", k ? "," : "", g_mods[stack[k]].name);
    b.Add("\r\n\r\n%s at %s", CodeName(er->ExceptionCode), loc);
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2) {
        ULONG_PTR kind = er->ExceptionInformation[0];
        b.Add(", %s 0x%08lX", kind == 1 ? "writing" : kind == 8 ? "executing" : "reading",
              static_cast<DWORD>(er->ExceptionInformation[1]));
    }
    b.Add("\r\nEAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX ESI=%08lX EDI=%08lX\r\nEBP=%08lX ESP=%08lX EIP=%08lX\r\n",
          cx->Eax, cx->Ebx, cx->Ecx, cx->Edx, cx->Esi, cx->Edi, cx->Ebp, cx->Esp, cx->Eip);
    b.Add("\r\nCall stack guesses (return addresses in code):\r\n");
    int shown = 0;
    for (DWORD p = lo & ~3u; p + 4 <= hi && shown < 40; p += 4) {
        DWORD v;
        if (!ReadMem(p, &v, 4)) break;
        int m = ModAt(v);
        if (!m || v < g_mods[m].codeLo || v >= g_mods[m].codeHi) continue;
        char at[96];
        b.Add("  %s\r\n", Loc(at, sizeof(at), m, v));
        ++shown;
    }
    b.Add("\r\nLoaded mods:\r\n");
    for (int i = 1; i < g_modCount; ++i)
        if (g_mods[i].asi) b.Add("  %s  %08lX-%08lX\r\n", g_mods[i].name, g_mods[i].base, g_mods[i].base + g_mods[i].size);
    WriteFileAtomic("Crash.txt", b);
    b.Free();

    if (g_dumps && g_miniDump) {
        char path[MAX_PATH];
        snprintf(path, sizeof(path), "%s\\Crash.dmp", g_out);
        HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            MiniDumpExceptionInformation mei = {g_crashThread, g_ep, FALSE};
            const int kind = 0x00000040 | 0x00001000;  // MiniDumpWithIndirectlyReferencedMemory | WithThreadInfo
            g_miniDump(GetCurrentProcess(), GetCurrentProcessId(), h, kind, &mei, nullptr, nullptr);
            CloseHandle(h);
        }
    }
    WritePatches();
    Log("Crash: %08lX at %s, mod %s (%s)", er->ExceptionCode, loc, culprit ? g_mods[culprit].name : "-", why);
}

DWORD WINAPI CrashThread(LPVOID) {
    WaitForSingleObject(g_crashGo, INFINITE);
    __try {
        WriteCrash();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    SetEvent(g_crashDone);
    return 0;
}

LONG WINAPI Filter(EXCEPTION_POINTERS* ep) {
    static volatile LONG once = 0;
    if (InterlockedExchange(&once, 1) == 0) {
        NT_TIB* tib = reinterpret_cast<NT_TIB*>(NtCurrentTeb());
        g_stackLo = reinterpret_cast<DWORD>(tib->StackLimit);
        g_stackHi = reinterpret_cast<DWORD>(tib->StackBase);
        g_ep = ep;
        g_crashThread = GetCurrentThreadId();
        SetEvent(g_crashGo);
        WaitForSingleObject(g_crashDone, 20000);
    }
    FilterFn next = g_next;
    return next ? next(ep) : EXCEPTION_CONTINUE_SEARCH;
}

// Later SetUnhandledExceptionFilter calls queue behind ours instead of replacing it.
FilterFn WINAPI Hook_SetFilter(FilterFn f) {
    if (f == Filter) return g_realSetFilter(f);
    return reinterpret_cast<FilterFn>(InterlockedExchangePointer(reinterpret_cast<void* volatile*>(&g_next), f));
}

// ---------------------------------------------------------------------------------------------
// Hot patch: `mov edi, edi` -> short jump back into the 5 padding bytes, which jump to the hook.
// Follows jmp [imp] stubs (kernel32 -> KernelBase) to the real function first.
// ---------------------------------------------------------------------------------------------
BYTE* Resolve(BYTE* p) {
    for (int hop = 0; hop < 4 && p; ++hop) {
        if (p[0] == 0xFF && p[1] == 0x25) {
            p = **reinterpret_cast<BYTE***>(p + 2);
        } else if (p[0] == 0x8B && p[1] == 0xFF && p[2] == 0x55 && p[3] == 0x8B && p[4] == 0xEC && p[5] == 0x5D &&
                   p[6] == 0xFF && p[7] == 0x25) {
            p = **reinterpret_cast<BYTE***>(p + 8);  // mov edi,edi / push ebp / mov ebp,esp / pop ebp / jmp [imp]
        } else {
            break;
        }
    }
    return p;
}

bool HotPatch(const char* name, void* hook, void** real) {
    BYTE* p = reinterpret_cast<BYTE*>(GetProcAddress(GetModuleHandleA("kernel32.dll"), name));
    if (!p) return false;
    p = Resolve(p);
    bool pad = true;
    for (int i = 1; i <= 5; ++i) pad &= p[-i] == 0xCC || p[-i] == 0x90;
    if (p[0] != 0x8B || p[1] != 0xFF || !pad) {
        Log("%s can't be hot-patched (bytes %02X %02X, padding %s)", name, p[0], p[1], pad ? "ok" : "no");
        return false;
    }
    DWORD old;
    scc::PatchLock lock;
    if (!VirtualProtect(p - 5, 7, PAGE_EXECUTE_READWRITE, &old)) return false;
    *real = p + 2;
    p[-5] = 0xE9;
    *reinterpret_cast<DWORD*>(p - 4) = reinterpret_cast<DWORD>(hook) - reinterpret_cast<DWORD>(p);
    *reinterpret_cast<volatile WORD*>(p) = 0xF9EB;  // jmp short -7
    VirtualProtect(p - 5, 7, old, &old);
    FlushInstructionCache(GetCurrentProcess(), p - 5, 7);
    return true;
}

DWORD WINAPI Worker(LPVOID) {
    char path[MAX_PATH];
    if (g_dumps && GetSystemDirectoryA(path, MAX_PATH)) {
        strcat_s(path, "\\dbghelp.dll");
        if (HMODULE h = LoadLibraryA(path)) g_miniDump = reinterpret_cast<MiniDumpFn>(GetProcAddress(h, "MiniDumpWriteDump"));
    }
    for (DWORD n = 0;; ++n) {
        if (n % 5 == 0) RefreshModules();
        if (g_slots) WritePatches();
        Sleep(1000);
    }
}

void Rotate(const char* name, const char* prev) {
    char a[MAX_PATH], b[MAX_PATH];
    snprintf(a, sizeof(a), "%s\\%s", g_out, name);
    snprintf(b, sizeof(b), "%s\\%s", g_out, prev);
    if (GetFileAttributesA(a) != INVALID_FILE_ATTRIBUTES) MoveFileExA(a, b, MOVEFILE_REPLACE_EXISTING);
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(module);
    if (!scc::IsGameProcess()) return TRUE;
    g_self = module;
    GetModuleFileNameA(module, g_dir, MAX_PATH);
    if (char* s = strrchr(g_dir, '\\')) *s = '\0';
    char ini[MAX_PATH];
    snprintf(ini, sizeof(ini), "%s\\Conviction.Guard.ini", g_dir);
    g_dumps = GetPrivateProfileIntA("Guard", "CrashDumps", 1, ini) != 0;
    InitializeCriticalSection(&g_logLock);
    if (GetPrivateProfileIntA("Guard", "Log", 1, ini)) g_log = scc::OpenLog(g_dir, "Conviction.Guard");
    Log("Conviction.Guard 1 loaded: CrashDumps=%d", g_dumps);

    snprintf(g_out, sizeof(g_out), "%s\\.guard", g_dir);
    CreateDirectoryA(g_out, nullptr);
    Rotate("Crash.txt", "Crash.prev.txt");
    Rotate("Crash.dmp", "Crash.prev.dmp");
    char p[MAX_PATH];
    snprintf(p, sizeof(p), "%s\\Patches.txt", g_out);
    DeleteFileA(p);
    SYSTEMTIME t;
    GetLocalTime(&t);
    snprintf(g_started, sizeof(g_started), "%04d-%02d-%02d %02d:%02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour,
             t.wMinute, t.wSecond);

    InitializeCriticalSection(&g_lock);
    ModIndex(reinterpret_cast<DWORD>(module));
    g_crashGo = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    g_crashDone = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    if (g_crashGo && g_crashDone) {
        if (HANDLE h = CreateThread(nullptr, 64 << 10, CrashThread, nullptr, 0, nullptr)) CloseHandle(h);
        g_next = SetUnhandledExceptionFilter(Filter);
        if (HotPatch("SetUnhandledExceptionFilter", reinterpret_cast<void*>(&Hook_SetFilter),
                     reinterpret_cast<void**>(&g_realSetFilter)))
            Log("Crash filter installed (stays on top)");
        else
            Log("Crash filter installed (the game may replace it)");
    }

    g_slots = static_cast<Slot*>(VirtualAlloc(nullptr, SLOTS * sizeof(Slot), MEM_COMMIT, PAGE_READWRITE));
    // HotPatch sets g_realVP before the jump goes live (another thread may call it at once).
    if (g_slots && HotPatch("VirtualProtect", reinterpret_cast<void*>(&Hook_VirtualProtect),
                            reinterpret_cast<void**>(&g_realVP))) {
        Log("Patch ledger on");
    } else {
        Log("Patch ledger off");
    }
    if (HANDLE h = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr)) CloseHandle(h);
    return TRUE;
}
