# Conviction.Guard

Crash reports and mod clash checks for SCC Mod Manager. Loads before every other mod and changes nothing in the game.

- `scripts\.guard\Patches.txt`: every byte of game code a mod changed (`Patch=`), and bytes two mods both changed (`Clash=` the second replaced the first, `Chain=` it hooked in front of it).
- `scripts\.guard\Crash.txt` and `Crash.dmp`: what crashed, and the mod whose code crashed, whose patched code crashed, or that was nearest on the crashed thread's stack. The previous pair moves to `Crash.prev.*` on the next start.

How: kernel32 `VirtualProtect` is hot-patched. When a mod makes another module writable, the bytes are copied and compared again when it restores the protection. Writes to memory that was already writable are not seen. `SetUnhandledExceptionFilter` is hot-patched so the game's own filter runs after this one.
