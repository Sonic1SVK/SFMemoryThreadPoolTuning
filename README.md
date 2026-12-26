# SFMemoryThreadPoolTuning

Runtime SFSE plugin for **Starfield 1.16.244.0** (x64) that removes hardcoded memory-pool and
tasklet-worker bottlenecks in `Starfield.exe` **without modifying the executable on disk**.
All patches are applied in-memory via exact AOB (array-of-bytes) scanning followed by an in-place,
same-length immediate/branch write protected by `VirtualProtect`.

See **[ANALYSIS.md](ANALYSIS.md)** for the complete reverse-engineering report (RTTI-resolved
classes, exact VAs/RVAs, AOB signatures, disassembly, safety analysis, and compatibility notes).

## Patches

| ID | Target | Stock | Default tuned | Config key |
|---|---|---|---|---|
| P1 | `ScrapHeap::ScrapHeap` max heap size (`0x1422C8964`) | 64 MiB (`0x04000000`) | 1024 MiB (512 MiB with Memory Fixes) | `uScrapHeapMaxMB`, `uMemoryFixesSafeScrapHeapMB` |
| P2 | `BSTaskletManager` worker count (`0x1428F700C`) | 6 threads (fixed) | 6 (capped, unchanged) | `uTaskletWorkers` |
| P3 | `"File Heap"` cap (`0x14186F11E`) | 16 MiB (`0x01000000`) | 256 MiB | `uFileHeapMaxMB` |
| P4 | `BSSystemFileStreamer` staging reserve (`0x1428DA9EF`) | 1024 MiB (`0x40000000`) | 2047 MiB | `uStreamerBufferMB` |
| P5 | Tasklet affinity gate (`0x1428F71F0`) | `je` (BSS flag = 0) | unconditional `jmp` skip | `bForceSkipAffinity` |

Because P1 changes the `maxSize` argument to `BSScrapHeapBase::Initialize` (`0x1422D2000`), both the
`VirtualAlloc(MEM_RESERVE)` size and the heap's internal size cap (+0x98) scale together; physical
pages are still committed on demand in 4 MiB chunks. P2 is capped at 6 workers: the handle table at `0x14852CE40` has room for six entries before the
thread parameters at `0x14852CE70`.

## Compatibility (Starfield Memory Fixes #14925 & Gate To Stars #14902)

Designed to coexist with other SFSE engine plugins, in particular:

* **[Starfield Memory Fixes (Nexus #14925, checker90)](https://www.nexusmods.com/starfield/mods/14925)**
  — periodic working-set trimmer (`SetProcessWorkingSetSize`, typically every 5 s, threshold ~25 %
  of total RAM on 16 GB+ systems). It does not generally patch engine instructions, but a large
  virtual reservation combined with aggressive working-set trimming can cause trim/reservation
  thrashing. When detected, this plugin lowers P1 from 1024 MiB to
  `uMemoryFixesSafeScrapHeapMB` (default **512 MiB**) so the reservation stays balanced.
* **[Gate To Stars / engine & INI tweaks (Nexus #14902)](https://www.nexusmods.com/starfield/mods/14902)**
  and other engine plugins (e.g. Starfield Engine Fixes) that use `iNumHWThreads`,
  `bUseBackgroundLoad`, `uMaxPrimaryJobThreads`, `uMaxSecondaryJobThreads` in
  `StarfieldCustom.ini` / `Starfield.ini`, or patch memory/thread code. These INI values are
  **detected and logged, never overwritten**.

Safeguards implemented in `src/`:

1. **Non-destructive AOB verification & conflict detection** before every write:
   * The AOB must match **exactly once** in `.text` (ambiguous matches are skipped).
   * Exact expected original bytes are verified at the patch offset; `VirtualProtect` is applied
     only after inspection, and the bytes are re-verified inside the write window (TOCTOU guard).
   * Detour/trampoline stubs are recognized: `0xE9` near rel32 jmp, `0xFF 0x25` RIP-relative jmp,
     `0xEB` short jmp, `48 B8 <imm64> FF E0` (mov rax/jmp rax), plus upstream hooks in the
     14 bytes preceding the site.
   * If another plugin has already hooked or changed **any** of the 5 sites, **only that patch is
     skipped** — no crash, no overwrite of foreign code — and a clear `[COMPAT]` line is written
     with the patch name, VA, hook type and existing bytes. Detour trampolines are never
     overwritten even if `bRespectExistingHooks=0`.
2. **Runtime detection at `SFSEPlugin_Load` and `kPostLoad`**:
   * Loaded modules (`CreateToolhelp32Snapshot`) + `Data\SFSE\Plugins\` files are checked for
     `*MemoryFixes*.dll` / `.ini` (mod #14925) and engine/GTS-style plugin DLL markers.
   * `StarfieldCustom.ini` and `Starfield.ini` are scanned in the game directory,
     `%USERPROFILE%\Documents\My Games\Starfield`, and the plugin directory for
     `iNumHWThreads`, `bUseBackgroundLoad`, `uMaxPrimaryJobThreads`, `uMaxSecondaryJobThreads`;
     effective values and per-file origins are logged.
   * On SFSE `kPostLoad`, detection runs again and patched sites are **read-only re-verified**;
     if a later plugin overwrote or reverted one of our patches, `[COMPAT]` reports it without
     re-patching (respecting the later hook).
3. **`[Compatibility]` INI controls**:
   * `bRespectExistingHooks=1` — skip patches whose site has foreign bytes/hooks.
   * `bDetectMemoryFixes=1` — enable #14925 detection and safe ScrapHeap cap.
   * `uMemoryFixesSafeScrapHeapMB=512` — effective P1 cap when Memory Fixes is detected
     (standalone stays at `uScrapHeapMaxMB=1024`).

Example log lines:
```
[COMPAT] Starfield Memory Fixes (Nexus #14925, checker90) DETECTED: loadedModule=1 (...\MemoryFixes.dll) ; pluginFile=1 (...)
[COMPAT] Memory Fixes (#14925) active: capping P1 ScrapHeap reservation to 512MB ...
[COMPAT] StarfieldCustom.ini / Starfield.ini effective overrides: iNumHWThreads=8 bUseBackgroundLoad=1 ...
[COMPAT] P2 TaskletWorkerCount: SKIPPED at 0x1428F700C — foreign hook detected (0xE9 near rel32 jmp) ; existing bytes [...] ; refusing to overwrite foreign code
[COMPAT] kPostLoad: re-verifying patched sites (read-only, no re-patching)
```

## Install

1. Build with xmake on Windows (MSVC x64, C++23) or download the CI artifact.
2. Copy to `<Starfield>/Data/SFSE/Plugins/`:
   * `SFMemoryThreadPoolTuning.dll`
   * `SFMemoryThreadPoolTuning.ini` (template in `dist/SFSE/Plugins/`)
3. Requires SFSE 2.x (address-independent signature-scanning plugin, no address library needed).
4. Check `SFMemoryThreadPoolTuning.log` in `Documents\My Games\Starfield\SFSE\Logs` for `[COMPAT]`, applied, and skipped patches.

## Build

```powershell
xmake f -p windows -a x64 -m release -y
xmake -y
# output: build/windows/x64/release/SFMemoryThreadPoolTuning.dll
```

No external libraries or submodules: the plugin implements the minimal SFSE 2.x `SFSEPlugin_Load`
/ `SFSEPlugin_Version` ABI directly and uses only `kernel32.dll` + the C++23 standard library.

## Compatibility & safety

* Verified against `Starfield.exe` SHA-256
  `7e9adb1414a8e1b325e5e1f097b9b17b78deb7eebeda37a333351a43a60f9d28` (1.16.244.0).
* Every AOB was checked to occur exactly once in the binary; if a game update changes any pattern,
  that patch is skipped and logged — no blind offset writes.
* On failure to load or patch, the plugin returns `true` so it never prevents the game from starting.
* Original `.text` protection is restored and `FlushInstructionCache` is called after every write.

## Memory statistics

`[MEM]` lines show RAM, peak RAM, commit and used address space, with the change since plugin load.
That change includes the game's own growth, so it is not a saving. To measure what the patches do,
play the same save with `bEnablePatches=0` and then `=1`, and compare the two logs.
