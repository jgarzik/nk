# Runtime Library (`rtl`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`rtl` provides the pure data structures, string/path/wildcard routines, bitmaps, range lists, resource-descriptor encoders, compression codecs, status-to-DOS mappings, and kernel RTL heaps shared across drivers and executive subsystems. Nearly all algorithmic logic lives in `lib/rtl/` and is fuzz/property-tested on the host.

- **Pure logic (`lib/rtl/`):** `string.rs`, `unicode.rs`, `fatname.rs`, `wildcard.rs`, `avl.rs`, `splay.rs`, `prefix.rs`, `bitmap.rs`, `range.rs`, `resource.rs`, `compress.rs`, `crc.rs`, `doserror.rs`, `once.rs`.
- **Kernel glue (`kernel/rtl/`):** thin FFI/pointer wrappers over `lib/rtl/`, plus `heap.rs`, `persist.rs`, `crt.rs`, `feature.rs`.

---

## Key Design Decisions & Invariants

- **Host-tested tree `Store` abstraction (`lib/rtl/{avl,splay,prefix}.rs`):** AVL generic tables, splay trees, and prefix tables are implemented against a generic `Store` trait so host unit tests run randomized differential sequences against Rust `BTreeSet`, while the kernel plugs in raw driver-allocated `RTL_BALANCED_LINKS` / `RTL_SPLAY_LINKS` nodes. The full AVL enumeration and lookup suite (`kernel/rtl/avl.rs`) relies on the caller for external serialization (matching Windows).
- **Stack-allocated NFA wildcard matcher (`lib/rtl/wildcard.rs`):** `FsRtlIsNameInExpression` / `RtlIsNameInExpression` use a bounded 4 KiB stack-allocated NFA state machine rather than recursive backtracking or heap allocation — it is immune to exponential blowup on adversarial `*?*?*` patterns and never raises out-of-memory.
- **Byte-granular bitmaps (`lib/rtl/bitmap.rs`):** `RTL_BITMAP` mutators touch *only* the exact bytes/words containing the target bit run (never rewriting adjacent words), preserving Windows' guarantee that independent locks can guard disjoint ranges of a single bitmap. Hint wrapping and copy rules follow the pinned kernel.
- **Strings, case folding & FAT names (`lib/rtl/{unicode,fatname}.rs`, `lib/nls/`):** Case-insensitive comparisons use Windows' exact upcase table (Windows-1252 / OEM-437 single-byte codepages; no DBCS multi-byte branches). `FsRtlIsFatDbcsLegal` handles both bare filenames and backslash-delimited paths. Wide/narrow CRT helpers (`_wcsupr`, `_snprintf_s`, etc.) live in `kernel/rtl/crt.rs` and arch variadic thunks.
- **Flat range lists (`lib/rtl/range.rs`):** Instead of Windows' private merged-range containers, NK stores a single sorted chain (`MergedHead` is always null) that enumerates in identical order and reports identical flags while avoiding allocation on delete. Preserves Windows' undocumented `RtlAddRange` flag `0x10` (refcounted `UserData` pool block used by `acpi.sys` for interrupts).
- **Pure-Rust streaming compression (`lib/rtl/compress.rs`, `kernel/rtl/compress.rs`):** Implements **LZNT1**, **XPRESS LZ77**, and **XPRESS Huffman** (compress, decompress, and fragment decompress) with zero external crates, backing NTFS compression and `wimmount.sys`. The `*_io` codecs stream directly over `nk_pod::{ByteSource, ByteSink}` (`ForeignSlice`/`ForeignSliceMut` at the kernel export edge) with zero kernel staging heap allocations and fallible `try_reserve_exact` Huffman compression workspace (enforced by workspace-root `clippy.toml` forbidding infallible `with_capacity`). Atom-table exports (`kernel/rtl/atom.rs`) release push locks and stage <=255-char names on the stack before writing caller pointers.
- **Kernel RTL heaps (`kernel/rtl/heap.rs`):** Provides region-backed `RtlCreateHeap`/`RtlAllocateHeap`/`RtlFreeHeap`/`RtlDestroyHeap` (including per-session Win32k heaps keyed by `(session_id, base)`).
- **Status mapping & state separation:** `lib/rtl/doserror_table.rs` is generated directly from the pinned `ntoskrnl.exe` by `tools/doserror.py` (`RtlNtStatusToDosError` skips TEB last-status storage for system threads, which have no TEB). `RtlGetPersistedStateLocation` (`kernel/rtl/persist.rs`) reads `Control\StateSeparation\RedirectionMap` and caches negative lookups.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| `RtlFindRange` with alignment 0 | Refused cleanly with an error instead of dividing by zero as Windows does. |
| DBCS / multi-byte OEM codepages | Single-byte OEM-437 / Windows-1252 only; DBCS branches never trigger. |
| `RTL_RANGE_LIST` merged containers | Flat sorted list (`MergedHead` always null); delete never fails with out-of-memory. |
| Feature configuration (`kernel/rtl/feature.rs`) | Absent service: every feature reports unconfigured and change notifications never fire ([absent.md](absent.md)). |

---

## Pointers

- Pure logic: `lib/rtl/`
- Kernel wrappers & heaps: `kernel/rtl/` (`avl.rs`, `bitmap.rs`, `compress.rs`, `crt.rs`, `heap.rs`, `persist.rs`, `range.rs`, `resource.rs`, `string.rs`)
