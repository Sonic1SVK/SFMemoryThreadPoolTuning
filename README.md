# SFMemoryThreadPoolTuning

A lightweight C++23 **SFSE** runtime plugin for **Starfield (`1.16.244.0`)** that raises hardcoded Creation Engine 2 internal memory allocator reservations and prevents unnecessary worker thread CPU affinity pinning—reducing allocator fragmentation, pagefile thrashing, and RAM spikes in heavy modlists (such as [Gate To Stars (#14762)](https://www.nexusmods.com/starfield/mods/14762)).

## What It Fixes
1. **`ScrapHeap` Reservation (`P1`):** Raised from hardcoded `64 MiB` to `1024 MiB` (`512 MiB` when coexisting with *Starfield Memory Fixes* #14925).
2. **`Fault Handler / File Heap` Reservation (`P3`):** Conservative startup reserve (`16 MiB` to `256 MiB`; underlying heap initializes early before SFSE PostLoad).
3. **`BSSystemFileStreamer` Staging Buffer (`P4`):** Raised from hardcoded `1024 MiB` to `2047 MiB` (both reservation and end-pointer arithmetic patched safely within signed 32-bit limits).
4. **Tasklet Worker Affinity (`P5`):** Ensures `SetThreadAffinityMask` pinning is skipped so the Windows OS scheduler can freely schedule tasklet workers across P-cores / CCDs.

## Real-World Benchmark (New Atlantis, Heavy Modlist / Gate To Stars)
Tested on **Starfield `1.16.244.0`** with 50+ SFSE plugins and full 2K/4K texture packs in New Atlantis:
- **Process Working Set (Task Manager):** Dropped from **~30+ GB** down to **~11.2 – 13.4 GB** (`11,239 MB` in Task Manager; total system RAM dropped from `~33.5 GB` to `23.6 GB`).
- **Frame Rate & Stability:** Smooth, stutter-free **45 FPS** in New Atlantis with significantly lower pagefile pressure.

## Compatibility
- **SFSE `0.2.21+`** (Starfield `1.16.244.0`, address-independent AOB signature scanning).
- [Starfield Memory Fixes (#14925)](https://www.nexusmods.com/starfield/mods/14925) **by checker90:** Fully compatible. Automatically detected at startup; caps ScrapHeap to 512 MiB (`uMemoryFixesSafeScrapHeapMB`) so virtual reservations stay balanced with periodic working-set trimming.
- [Starfield High Priority Launcher (#14902)](https://www.nexusmods.com/starfield/mods/14902) **by checker90 & other SFSE Engine Plugins:** Non-destructive AOB verification checks original bytes and skips any site already hooked by another plugin (`bRespectExistingHooks=1`).
- [STQC - Starfield Texture Quality Control (#19051)](https://www.nexusmods.com/starfield/mods/19051) **by alexhcx:** Fully compatible. No hook overlap with P1–P5 and no shared heap/thread-pool state; detected and logged under `[COMPAT]` with no automatic adjustment needed.

## Installation (MO2 / Vortex)
1. Download **`SFMemoryThreadPoolTuning.zip`** from [GitHub Releases](https://github.comSonic1SVK/SFMemoryThreadPoolTuning/releases) (or Nexus Mods).
2. Install via **Mod Organizer 2** or **Vortex** and enable the mod.
3. Launch the game via **`sfse_loader.exe`**.
4. Check `Documents\My Games\Starfield\SFSE\Logs\SFMemoryThreadPoolTuning.log` to verify applied patches and live `[MEM]` statistics.

## Credits & License
- Reverse-engineered and authored by **Sonic1SVK** (with AI-assisted static analysis and binary safety auditing).
- Released under the **MIT License**.




