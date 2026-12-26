# Starfield.exe (Creation Engine 2) — Memory Manager & CPU Thread Pool Reverse Engineering

**Target:** `Starfield.exe` (PE32+ / x86-64, Starfield **1.16.244.0**, "Release Final")
**SHA-256:** `7e9adb1414a8e1b325e5e1f097b9b17b78deb7eebeda37a333351a43a60f9d28`
**ImageBase:** `0x140000000` · **Size:** 102,476,200 bytes
**Analysis copy:** `/tmp/opencode/sf/Starfield.exe` (original on disk untouched; `.orig` backup verified)
**Tools:** `pefile`, `rabin2`/`radare2`, `objdump` (full `.text` → `text.asm`, indexed by VA), `capstone`, custom RTTI parser.

> All addresses below are **VA** (`ImageBase + RVA`) in the 1.16.244.0 executable. Where an AOB pattern is
> given it was verified to occur **exactly once** in the entire file. File offsets are `VA - 0x140000A00`
> for `.text` (`VirtualAddress 0x1000`, `PointerToRawData 0x600`).

---

## 0. Method: how the stripped binary was mapped back to classes

`Starfield.exe` has no public symbols, but MSVC RTTI is intact in `.rdata`:

* Type descriptors (`TypeDescriptor`) start with `vfptr = 0x144A324C8`, `spare = 0`, then the mangled
  class name (`.?AV<Class>@@`) at `+0x10`. **28,626** descriptors were recovered.
* Complete Object Locators (COL) use the newer MSVC x64 layout `sig=1, offset, cdOffset, pTypeDescriptor(RVA),
  pClassDescriptor(RVA), pSelf(RVA)`; `pSelf` equals the COL's own RVA.
* A vtable is located 8 bytes after an 8-byte VA pointing to its COL (`*(vtable-8) == COL VA`).

This resolves exact vtables and therefore the exact constructors / member functions:

| RTTI class | TypeDescriptor VA | COL VA | vtable VA | First methods (VA) |
|---|---|---|---|---|
| `ScrapHeap` | `0x145C94A10` | `0x1452C9E10` | `0x144D58CD8` | `0x1422CB450`, `0x1422CB410`, `0x1422D3650`, `0x1422CB980`, `0x1422D34B0`, `0x1422D34C0` |
| `BSTaskletManager` | `0x145D05248` | `0x1453403F8` | `0x144DA8AD0` | `0x1428F6F30` (ctor/vtable setup), `0x1402B56D0` |
| `BSTaskJobber` | `0x145CB6158` | `0x14533EEF0` | `0x144DA8348` | `0x1428E9AE0`, `0x14533EF18`, `0x1428E9AB0` |
| `BSTaskThread` | `0x1459F2718` | `0x1452E2170` | `0x144D6B8A0` | `0x1424232F0`, `0x143663148`, `0x1402B56D0`, `0x1424237A0`, `0x142423580` |
| `TAllocatorAddressSpace<IMemoryHeap>` | — | — | `0x144D593D0` | set by `0x1422D2000` |
| `HeapAllocator` | — | — | `0x144D59340` | set by `0x1422D2000` |
| `BSThread` | — | — | `0x144D591A0` | `BSSystemFileStreamer::Streamer` base |
| `BSSystemFileStreamer::Streamer` | — | — | `0x144DA7F50` | `0x1428DA8C0` |
| `BSPageFile::FileWriter<SystemFileStorageWrite>` | — | — | `0x144DA8858` | `0x1428EF800` |

Important imports (IAT VAs, resolved via `rabin2 -ii`):

| API | IAT VA | API | IAT VA |
|---|---|---|---|
| `VirtualAlloc` | `0x143A40210` | `CreateThread` | `0x143A40220` |
| `VirtualFree` | `0x143A40208` | `SetThreadAffinityMask` | `0x143A40248` |
| `CreateSemaphoreExW` | `0x143A3F1F8` | `SetThreadPriority` | `0x143A3F1F0` |
| `SetThreadDescription` | `0x143A3F310` | `GetLogicalProcessorInformation` | `0x143A3F3B8` |
| `GetSystemInfo` | `0x143A402F8` | `InitializeCriticalSectionAndSpinCount` | `0x143A3F2C8` |

`VirtualProtect`, `HeapCreate` and `SetProcessWorkingSetSize` are **not** imported by `Starfield.exe`;
the engine performs all pool management through `VirtualAlloc`/`VirtualFree` and the CRT heap wrappers
(`0x14374DC99` → `HeapFree`, `0x14374DCA5` → `HeapAlloc`). The plugin must therefore supply its own
`VirtualProtect` (from `kernel32.dll`) to patch `.text`.

---

## 1. Memory Manager / ScrapHeap

### 1.1 Core heap initializer: `BSScrapHeapBase::Initialize` @ `0x1422D2000`

Called by **6** sites; it is the single choke point that converts a requested maximum size into a
`VirtualAlloc(MEM_RESERVE, PAGE_READWRITE)` region.

Register convention (derived from the body and all 6 callers):

```
rcx = this (heap object)
rdx = maxSize (hard cap)
r8  = initialCommitSize (clamped up to granularity)
r9  = minimumCommitFloor / threshold
[esp+0x28] = name (ASCII, e.g. "ScrapHeap", "Default Heap")
[esp+0x30] = granularity (alignment, usually 0x10000)
[esp+0x38..0x48] = 3 boolean flags
```

Key disassembly (`0x1422D2000`):

```asm
1422d2014: mov    0x58(%rsp),%r10               ; granularity
1422d2028: cmp    %r10,%r8                       ; initialCommit vs granularity
1422d203f: cmova  %r8,%rax
1422d2043: mov    %r10,0xa0(%rsi)                ; +0xA0 = granularity
1422d204f: lea    -0x1(%rdx),%rcx                ; maxSize - 1
1422d2053: add    %rax,%rcx                      ; + aligned initialCommit
1422d205d: dec    %rax
1422d2067: not    %rax
1422d2071: and    %rax,%rcx                      ; align_up(maxSize + initialCommit, granularity)
1422d207a: mov    %rcx,0x98(%rsi)                ; +0x98 = usable size cap
1422d2081: lea    -0x1(%r10),%rax
1422d2085: lea    -0x1(%r9),%rcx
1422d2090: add    %r10,%rcx
1422d2097: not    %rax
1422d209e: and    %rax,%rcx                      ; align_up(threshold + granularity, granularity)
1422d20a1: mov    %rcx,0xa8(%rsi)                ; +0xA8 = no-decommit floor
1422d20b2: mov    0xa0(%rsi),%rax
1422d20bd: mov    0x98(%rsi),%rdx                ; reserved size
1422d20c7: mov    $0x2000,%r8d                   ; MEM_RESERVE
1422d20cd: cmova  %rbx,%rax
1422d20e3: call   *0x176e127(%rip)             ; VirtualAlloc(0, size, MEM_RESERVE, PAGE_READWRITE)
1422d20f0: mov    %rax,0x88(%rsi)                ; +0x88 = region base
1422d20fe: mov    %rcx,0x90(%rsi)                ; +0x90 = reserved end
1422d2114: call   *0x176e0f6(%rip)             ; VirtualAlloc(base, ..., MEM_COMMIT, PAGE_READWRITE)
1422d2126: mov    %rax,0xb0(%rsi)                ; +0xB0 = commit watermark
1422d212d: mov    %rax,0xb8(%rsi)                ; +0xB8 = commit end
1422d2149: mov    %rax,(%rsi)                    ; vtable = HeapAllocator (0x144D59340)
```

**Root cause of "fixed-size pools":** both the *reserved address space* and the *usable size cap*
(+0x98) are derived directly from `rdx` at construction time. Once `0x90(%rsi)` (reserved end) is
reached, the bucket allocators fail and never grow the reservation. Patchable by increasing the
`rdx` immediate in the constructor, without changing any structure layout.

### 1.2 All 6 heap constructors (hardcoded size table)

| # | Call site (VA / RVA) | Caller / heap name | `maxSize` (rdx) | `initialCommit` (r8) | `threshold` (r9) | granularity |
|---|---|---|---|---|---|---|
| 1 | `0x1422C8977` / `0x22C8977` | `ScrapHeap::ScrapHeap` (`"ScrapHeap"`, `0x144D58D60`) | **`0x04000000` (64 MB)** | `0x20000` (128 KB) | `0x10000` | `0x10000` |
| 2 | `0x14186EEC2` / `0x186EEC2` | MemoryManager `"Default Heap"` (`0x144CB0E30`) | `0x400000000` (16 GB) | `0x10000` | `0xC0000000` (3 GB) | `0x10000` |
| 3 | `0x14186EF8A` / `0x186EF8A` | `"Fault Handler Heap"` (`0x144CB0E58`) | `0x400000000` (16 GB) | `0x10000` | `0x01800000` (24 MB) | `0x10000` |
| 4 | `0x14186F144` / `0x186F144` | `"File Heap"` (`0x144CB0E40`) | **`0x01000000` (16 MB)** | `0x10000` | `0x200000` (2 MB) | `0x10000` |
| 5 | `0x142350153` / `0x2350153` | `"Streaming"` (`0x145FC0108`) | **`0x20000000` (512 MB)** | `0x200000` (2 MB) | `0x40000` | `0x40000` |
| 6 | `0x1428E6765` / `0x28E6765` | `"BSCompression heap"` (`0x144DA8058`) | variable (`rcx` arg) | `0x40` | `1` | `0x4000` |

The `ScrapHeap` constructor (`0x1422C8910`, object size `0x2D90`) is the primary suspect:

```asm
1422c8910: mov    %rsp,%r11
1422c8927: mov    %rcx,%rsi
1422c892a: mov    $0x2d90,%edi
...
1422c894e: movq   $0x10000,0x28(%rsp)
1422c8957: lea    0x2a90402(%rip),%rax        # 0x144d58d60  "ScrapHeap"
1422c895e: mov    %rax,0x20(%rsp)
1422c8963: mov    $0x4000000,%edx             ; 64 MB HARD CAP  <-- PATCH P1
1422c8968: mov    $0x10000,%r9d
1422c896e: mov    $0x20000,%r8d               ; 128 KB initial commit
1422c8974: mov    %rdi,%rcx
1422c8977: call   0x1422d2000                 ; BSScrapHeapBase::Initialize
1422c897c: lea    0x2a90355(%rip),%rax        # 0x144d58cd8  ScrapHeap vtable
1422c8983: mov    %rax,(%rdi)
```

**AOB P1** (46 bytes, unique, RVA `0x22C894E` / VA `0x1422C894E`; `BA` opcode at +`0x15`, 4-byte immediate at +`0x16` = VA `0x1422C8964`):
```
48 C7 44 24 28 00 00 01 00 48 8D 05 02 04 A9 02
48 89 44 24 20 BA 00 00 00 04 41 B9 00 00 01 00
41 B8 00 00 02 00 48 8B CF E8 84 96 00 00
```
Patch `BA 00 00 00 04` → `BA 00 00 00 40` (1 GB) or another power-of-two cap. Because
`0x1422D2000` derives the `VirtualAlloc` reserve from `rdx`, this single 4-byte patch enlarges both
the reserved VA region and the effective heap cap consistently.

### 1.3 ScrapHeap bucket allocator & growth limits

* `0x1422D07E0` — `ScrapHeap::Free` / decommit: uses `0x400000` (4 MB) commit chunks
  (`1422d0812: add $0x400000,%rax`, `1422d083c: mov $0x400000,%edx`,
  `1422d0856: jmp VirtualFree` with `0x4000 = MEM_DECOMMIT`).
* `0x1422D0A50` — `ScrapHeap::Allocate` bucket lookup. Bucket sizes are `0x800 << class`
  for classes 0..11 (`1422d0889: mov $0x800,%edx; shl %cl,%rdx`, `cmp $0xc,%rdi`), i.e. up to 16 MB.
  On a fresh bucket it calls `VirtualAlloc` with `0x1000 = MEM_COMMIT` for `0x400000` (4 MB)
  (`1422d094f`, `1422d0974`, `1422d09b3`, `1422d09c7`); failure returns `NULL`.
  The guard `1422d0987: mov 0xb0(%rcx),%rcx; cmp 0x90(%rsi),%rcx; jae 0x1422d0a29` is exactly the
  "reservation exhausted, cannot grow" condition eliminated by P1.
* `0x1422D3D00` — another `VirtualAlloc(MEM_RESERVE|MEM_COMMIT)` path for large ScrapHeap blocks
  (`0x200000` requested by `"Fault Handler Heap"` at `0x14186EF05`).
* `0x1422C7AD0` — `MemoryManager::Allocate` (virtual dispatch over all registered heaps,
  `0x145FB5968` = default/fallback heap). OOM path calls `0x1422C8200` and the
  `"Memory Error" / "Not enough memory to run application."` dialog
  (strings `0x144D58238`, `0x144D58248`; source path
  `E:\BuildAgent\work\fee57674ddcb42c9\Genesis\BSCore\MemoryManager.cpp` at `0x144D581F0`,
  `MemoryManager::Reallocate` at `0x144D5E8B0`).

### 1.4 Other fixed allocations worth knowing

| VA / RVA | Code | Meaning |
|---|---|---|
| `0x1428DA9EE` / `0x28DA9EE` | `mov $0x40000000,%edx; xor %ecx,%ecx; mov $0x2000,%r8d; call [VirtualAlloc]` | `BSSystemFileStreamer::Streamer` (`0x1428DA8C0`, vtable `0x144DA7F50`) reserves a **fixed 1 GB** staging buffer (`+0x2C1C0/+0x2C1C8/+0x2C1D0`). **AOB P4** below. |
| `0x1428EF844` / `0x28EF844` | `movq $0x40000000,0x30(%rcx)` | `BSPageFile::FileWriter<SystemFileStorageWrite>` (`0x1428EF800`, vtable `0x144DA8858`): **1 GB** page file cap, `0x40000` (256 KB) chunks, `"ZIP "` tag at `+0x4C` |
| `0x14186F11D` / `0x186F11D` | `mov $0x1000000,%edx` | `"File Heap"` **16 MB** cap. **AOB P3** below. |
| `0x1428D9899` / `0x28D9899` | selector of `0x80000000` / `0xC0000000` / `0x40000000` | file-open mode dependent size class (2 GB / 3 GB / 1 GB) in `BSPageFile` code |
| `0x1402027FB`, `0x140264188` | `movq $0x10000000,...` | **Not** memory pool caps — animation/death stat registration defaults (`0x1428CBA80` hashes stat names with CRC32) |

**Note on `0x200000000` (8 GB):** no `mov`/`cmp` immediate equal to `0x200000000` exists in `.text`;
occurrences of that byte pattern in `.rdata`/`.text` are FP/double bit patterns or high halves of
64-bit quantities. The real hardcoded pool limits in this build are 64 MB / 16 MB / 512 MB / 1 GB / 16 GB.

---

## 2. CPU Thread Pool / Job Scheduling

### 2.1 CPU topology detection

* `0x142EF30B0` — calls `GetSystemInfo` (`0x143A402F8`) then loops
  `GetLogicalProcessorInformation` (`0x143A3F3B8`) over `SYSTEM_LOGICAL_PROCESSOR_INFORMATION`
  (`RelationProcessorCore = 0`), counting cores in `ebx`, divides logical count (`r15d`) by core
  count, stores results at `+0x18` and `+0x24` of the topology object, then uses CPUID leaves 0/1/
  0x80000001 for feature/SMT detection.
* `0x14033D900` — second `GetLogicalProcessorInformation` consumer (buffer size `0x1000` cap at
  `14033d962: cmp $0x1000,%rdi`), part of the same CPU/config subsystem.

### 2.2 `BSTaskletManager` worker pool — **hardcoded 6 threads**

`BSTaskletManager` vtable `0x144DA8AD0` → first method `0x1428F6F30` (ctor setting vtable at
`0x144DA8AD0`) and the initializer at **`0x1428F6F80`**:

```asm
1428f6f80: mov    %rsp,%rax
1428f6f93: xor    %ebp,%ebp                      ; ebp = 0
1428f6fa3: movl   $0x1f0002,0x28(%rsp)           ; CREATE_SUSPENDED(4) | stack 0x1F0000?
1428f6fb4: lea    0x1(%rbp),%r8d                ; initialCount = 1
1428f6fc7: call   *0x114822b(%rip)             ; CreateSemaphoreExW
1428f6fcd: mov    $0x3e8,%edx                   ; spin count 1000
1428f7017: call   *0x11482ab(%rip)             ; InitializeCriticalSectionAndSpinCount
1428f7020: movl   $0x1f0002,0x28(%rsp)
1428f7030: mov    $0x7fffffff,%r8d             ; maxCount = INT32_MAX
1428f7036: call   *0x11481bc(%rip)             ; CreateSemaphoreExW
1428f7005: movq   $0x6,0x5c35e28(%rip)        # 0x14852ce38  ; HARDCODED 6 WORKERS <-- PATCH P2
...
1428f719f: jbe    0x1428f727f                   ; flags from cmp [0x14852ce38], 0
1428f71b0: mov    %ebx,%edi                     ; ebx = thread index 0..5
1428f71b2: lea    0x60(%rsi),%rax               ; rsi = 0x14852ce10; param = &dwords[ebx]
1428f71b9: lea    0x560(%rip),%r8              # 0x1428f7720  ; thread proc
1428f71cd: movl   $0x4,0x20(%rsp)              ; CREATE_SUSPENDED
1428f71d5: call   *0x1149045(%rip)             ; CreateThread
1428f71db: mov    %rax,0x30(%rsi,%rdi,8)        ; handle table [0x14852ce40 + 8*ebx]
1428f71e9: cmp    %bpl,0x357e5d6(%rip)        # 0x145e757c6  ; affinity-enable flag
1428f71f0: je     0x1428f7205                   ; 0 (BSS default) => skip affinity <-- PATCH P5
1428f71f2: mov    %ebx,%ecx
1428f71f4: mov    $0x1,%edx
1428f71f9: shl    %cl,%rdx                      ; mask = 1 << threadIndex
1428f71ff: call   *0x1149043(%rip)             ; SetThreadAffinityMask
1428f7208: lea    0x24b1841(%rip),%r8          # 0x144da8a50  "Tasklet Manager Thread %d"
1428f720f: mov    $0x80,%edx                   ; THREAD_PRIORITY_ABOVE_NORMAL? (0x80)
1428f7219: call   0x14030b3a0                   ; resume thread / priority helper
1428f724a: call   *0x1148110(%rip)             ; MultiByteToWideChar
1428f725b: call   *0x11480af(%rip)             ; SetThreadDescription
1428f726b: cmp    0x5c35bc7(%rip),%ebx        # 0x14852ce38  ; loop while ebx < workerCount
1428f7277: jb     0x1428f71b0
1428f72b2: lea    0x437(%rip),%r8             # 0x1428f76f0  ; manager thread proc
1428f72c1: call   *0x1148f59(%rip)             ; CreateThread (single manager thread)
```

**Global layout around `0x14852CE10`** (all in `.data` BSS, zero-initialized at load):

| Address | Role |
|---|---|
| `0x14852CE10` | `BSTaskletManager` vtable pointer (`0x144DA8AD0`) |
| `0x14852CE20` | semaphore handle #1 |
| `0x14852CE30` | manager thread handle |
| **`0x14852CE38`** | **worker count = 6** (immediate at `0x1428F700C`) |
| `0x14852CE3C` | created/live worker counter |
| `0x14852CE40 .. 0x14852CE90` | 13 × 8-byte worker handle slots (only 6 used by default) |
| `0x14852CE70 .. 0x14852CEB8` | 18 × 4-byte per-thread index parameters |
| `0x14852CEC0 .. 0x14852D0A0` | 15 × 32-byte per-thread scratch slots (zeroed by `vmovdqu` loop) |

Because 13 handle slots / 15 scratch slots exist, the worker count can safely be raised up to
**10–12** (recommendation: `min(10, hardware_concurrency)` to avoid oversubscription).

**AOB P2** (25 bytes, unique, RVA `0x28F6FFE` / VA `0x1428F6FFE`; 4-byte imm32 at +`0x0E`, VA `0x1428F700C`):
```
48 89 2D 2B 5E C3 05 48 C7 05 28 5E C3 05 06 00 00 00 40 88 2D 71 5E C3 05
```
Patch `06 00 00 00` → `<workerCount> 00 00 00` (e.g. `0A 00 00 00` = 10 workers).

**AOB P5** (28 bytes, unique, RVA `0x28F71E9` / VA `0x1428F71E9`; 2-byte branch at +`0x07`, VA `0x1428F71F0`):
```
40 38 2D D6 E5 57 03 74 13 8B CB BA 01 00 00 00 48 D3 E2 48 8B C8 FF 15 43 90 14 01
```
`74 13` (`je` skip affinity) → `EB 13` (`jmp` skip affinity unconditionally). The global byte at
`RVA 0x5E757C6` is zero by default (BSS), so affinity pinning to cores 0..5 is normally *disabled*;
P5 is a defensive patch in case the flag is set by a config/mod (pinning 10+ threads to `1<<i`
would fail for `i >= coreCount`).

### 2.3 Complete `CreateThread` inventory (15 indirect call sites)

| VA / RVA | Thread role / description |
|---|---|
| `0x1422CF2E6` / `0x22CF2E6` | `BSLogWriteThread` (`SetThreadDescription` @ `0x1422CF358`, name `0x144D759B8`) |
| `0x1428F71D5` / `0x28F71D5` | **Tasklet Manager worker ×6** (`"Tasklet Manager Thread %d"`) |
| `0x1428F72C1` / `0x28F72C1` | Tasklet Manager control thread |
| `0x142CD892C` / `0x22CD892C` | dedicated worker with affinity (`SetThreadAffinityMask` @ `0x142CD89A3`, priority @ `0x142CD895B`) |
| `0x142D072DE` / `0x22D072DE` | dedicated worker with affinity @ `0x142D07355` |
| `0x142D214C4` / `0x22D214C4` | initializes **10** × `0x50`-byte objects from `0x142D93DA0(0x320)` (`movl $0xa,0x150(%rbx)` @ `0x142D21416`), affinity @ `0x142D21540` |
| `0x142D84784` / `0x22D84784` | worker, sets priority `0x10000` (`THREAD_PRIORITY_LOWEST`?) & affinity @ `0x142D847D3` |
| `0x142D9F734` / `0x22D9F734` | worker, priority/affinity @ `0x142D9F778` |
| `0x142E8377F` / `0x22E8377F` | worker (stack `0x20000`) |
| `0x142EDFF40` / `0x22EDFF40` | worker, priority `2`/`-1`/`-2` + affinity @ `0x142EDFF9F` |
| `0x1434CBFD0` / `0x34CBFD0` | worker (stack `0x10000`) |
| `0x143512F92` / `0x3512F92` | AMD FSR Interpolation Thread (`0x143C39460`) |
| `0x143513D33` / `0x3513D33` | AMD FSR Presenter Thread (`0x143C391D8`) |
| `0x1435151B3` / `0x35151B3` | AMD FSR Interpolation Thread |
| `0x14359EC4A` / `0x359EC4A` | worker with affinity @ `0x14359EE04` |

Summary: the Creation Engine 2 tasklet scheduler is **not** a generic work-stealing thread pool that
scales with core count — it creates a fixed **6 tasklet workers + 1 manager thread** regardless of
`GetLogicalProcessorInformation` results. On 12/16/24-core CPUs this caps parallel tasklet throughput
at 6 threads.

---

## 3. Additional memory/thread AOBs (for the runtime patcher)

| ID | Target | RVA | Length | Patch offset | Original | Suggested |
|---|---|---|---|---|---|---|
| **P1** | ScrapHeap 64 MB → configurable | `0x22C894E` | 46 | `0x16` | `00 00 00 04` (after `BA`) | `<maxSize:u32>` e.g. `0x40000000` (1 GB) |
| **P2** | Tasklet workers 6 → configurable | `0x28F6FFE` | 25 | `0x0E` | `06 00 00 00` | `<workers:u32>` e.g. `0A 00 00 00` |
| **P3** | "File Heap" 16 MB → 256 MB | `0x186F10C` | 61 | `0x12` | `00 00 00 01` (after `BA`) | `00 00 00 10` |
| **P4** | Streamer staging 1 GB → 2 GB | `0x28DA9E5` | 32 | `0x0A` | `00 00 00 40` (after `BA`) | `00 00 00 80` |
| **P5** | Force-skip tasklet affinity | `0x28F71E9` | 28 | `0x07` | `74 13` | `EB 13` |

Full AOB byte strings:

* **P1** `48 C7 44 24 28 00 00 01 00 48 8D 05 02 04 A9 02 48 89 44 24 20 BA 00 00 00 04 41 B9 00 00 01 00 41 B8 00 00 02 00 48 8B CF E8 84 96 00 00`
* **P2** `48 89 2D 2B 5E C3 05 48 C7 05 28 5E C3 05 06 00 00 00 40 88 2D 71 5E C3 05`
* **P3** `C6 44 24 40 01 48 8D 05 28 1D 44 03 C6 44 24 38 01 BA 00 00 00 01 C6 44 24 30 01 41 B9 00 00 20 00 48 C7 44 24 28 00 00 01 00 41 B8 00 00 01 00 48 8B CE 48 89 44 24 20 E8 B7 2E A6 00`
* **P4** `40 84 ED 0F 84 BE 02 00 00 BA 00 00 00 40 33 C9 44 8D 49 04 41 B8 00 20 00 00 FF 15 0B 58 16 01`
* **P5** `40 38 2D D6 E5 57 03 74 13 8B CB BA 01 00 00 00 48 D3 E2 48 8B C8 FF 15 43 90 14 01`

All patches are **in-place immediate/branch replacements of identical length** — no code relocation,
no trampoline, no hook needed, no change to `Starfield.exe` on disk. `VirtualProtect` changes the
`.text` page protection to `PAGE_EXECUTE_READWRITE`, writes the bytes, and restores the original
protection with `FlushInstructionCache`.

### Safety notes

* P1 increases a `VirtualAlloc` reservation from 64 MB to 1 GB; on x64 this is harmless VA-wise.
  Commit still happens in 4 MB chunks on demand (`0x1422D0A50`), so physical RAM use grows only
  when the game actually allocates more.
* P2 must not exceed **12** (13 handle slots exist at `0x14852CE40..`; 15 scratch slots at
  `0x14852CEC0..`). Default is `min(10, std::thread::hardware_concurrency())`, min 6.
* P3 grows the "File Heap" which uses `VirtualAlloc` + `HeapAlloc`; safely bounded to 256 MB.
* P4 doubles the file-streamer staging buffer reservation (commit on demand); can be disabled in INI.
* P5 is optional; default config enables it only as a safety guard.
* All patches are gated on an exact AOB match; if a future game update changes the code, that patch
  is skipped and logged rather than writing to a wrong offset.

---

## 4. Compatibility with other SFSE engine plugins

### 4.1 Starfield Memory Fixes (Nexus #14925, checker90)

Version 1.1.5 targets game 1.16.244 / SFSE 0.2.21. It monitors Starfield's working set, pagefile
usage and available physical RAM on a background thread (roughly every 5 s) and calls
`SetProcessWorkingSetSize(process, -1, -1)` when available RAM drops below a threshold (default
25 % of total RAM, active on ≥16 GB systems). It is a **behavioral** rather than instruction-level
interference: it does not normally detour the 5 engine instructions patched above, but aggressive
periodic trimming combined with an enlarged `VirtualAlloc(MEM_RESERVE)` (P1/P3/P4) can result in
reservation/trim churn.

Runtime detection (`src/compat.cpp`) checks both loaded modules
(`CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)`) and `Data\SFSE\Plugins\*MemoryFixes*.dll/.ini`.
When detected and `bDetectMemoryFixes=1`, P1's ScrapHeap cap is lowered from `uScrapHeapMaxMB`
(1024 MB) to `min(uScrapHeapMaxMB, uMemoryFixesSafeScrapHeapMB)` (**512 MB** by default) so the
virtual reservation stays balanced with working-set trimming. All `[COMPAT]` decisions are logged.

### 4.2 Gate To Stars / engine & INI tweaks (Nexus #14902) and similar plugins

Gate To Stars and related engine-tweak packages may set `[General] iNumHWThreads`,
`[General] uMaxPrimaryJobThreads` / `uMaxSecondaryJobThreads`, `[BackgroundLoad] bUseBackgroundLoad`,
or ship SFSE plugins that hotpatch memory/thread instructions. This plugin:

* Scans `Starfield.ini` / `StarfieldCustom.ini` in the game directory,
  `%USERPROFILE%\Documents\My Games\Starfield`, and `Data\SFSE\Plugins\`, logging both per-file and
  effective values of `iNumHWThreads`, `bUseBackgroundLoad`, `uMaxPrimaryJobThreads`,
  `uMaxSecondaryJobThreads` — **never writing to those INI files**.
* Detects co-installed `*EngineFixes*` / `*GateToStars*` / `*GTS*` plugin DLLs and logs them.
* Never modifies the engine's thread-count INI handling; P2 only replaces the hardcoded `6` in
  `BSTaskletManager::Initialize` (`0x1428F700C`). If another plugin has already patched that site,
  P2 is skipped cleanly.

### 4.3 Conflict-safe patch pipeline (`src/pattern.cpp`, `src/patches.cpp`)

For each of P1–P5, in order:

1. `Pattern::parse(aob)` and `count_text(pattern) == 1`: refuse ambiguous or missing AOBs.
2. `patch::inspect(target, expectedOriginal, ourReplacement)` performs a **read-only** check via
   `VirtualQuery` + exact byte comparison:
   * `Clean` → original bytes intact, proceed;
   * `AlreadyPatched` → our own bytes already present (idempotent, no double write);
   * `ForeignHook` → `0xE9` near rel32 jmp, `0xFF 0x25` RIP-relative jmp, `0xEB` short jmp,
     `48 B8 <imm64> FF E0` (SafetyHook-style 64-bit detour), or an upstream detour in the
     14 bytes before the site → **skip only this patch** and log `[COMPAT]` with hook type and bytes;
   * `UnknownBytes` → foreign modification without a recognizable trampoline; with
     `bRespectExistingHooks=true` skip and log `[COMPAT]`; with `false`, force-write only after
     confirming no detour trampoline is present.
3. `patch::apply` re-acquires `PAGE_EXECUTE_READWRITE`, **re-verifies** the exact original bytes
   (TOCTOU guard), writes only same-length bytes, restores the previous protection, and calls
   `FlushInstructionCache`.
4. At SFSE `kPostLoad`, `verify_patches` re-runs detection and **read-only** verification of our
   applied sites, logging `[COMPAT]` if a later-loaded plugin reverted or overwrote any patch —
   without re-patching over the later plugin's hook.

This guarantees that even if Memory Fixes (#14925), Gate To Stars (#14902), Starfield Engine Fixes,
or any other SFSE plugin hooks `0x1422C8964`, `0x1428F700C`, `0x14186F11E`, `0x1428DA9EF` or
`0x1428F71F0`, the game will not crash from a clobbered detour and only genuinely free sites are tuned.
