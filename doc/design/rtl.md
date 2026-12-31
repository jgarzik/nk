# Runtime library (`rtl`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`rtl` provides the pure data structures, string/path/wildcard routines,
bitmaps, range lists, resource-descriptor encoders, compression codecs,
status-to-DOS mappings, and kernel RTL heaps shared across drivers and
executive subsystems. Algorithmic logic lives in `lib/rtl/` (unit- and
property-tested on the host); thin FFI/handle wrappers and state-separation
glue live in `kernel/rtl/`.

## Design decisions and invariants

- **Host-tested tree `Store` abstraction:** AVL generic tables, splay trees,
  and prefix tables run against a generic `Store` trait so host tests run
  differential sequences against Rust `BTreeSet` while the kernel plugs in
  driver-allocated `RTL_BALANCED_LINKS` / `RTL_SPLAY_LINKS` nodes (serialized
  externally by the caller, matching Windows).
- **Stack-allocated NFA wildcard matcher:** `FsRtlIsNameInExpression` /
  `RtlIsNameInExpression` use a bounded 4 KiB stack-allocated NFA instead of
  recursive backtracking or heap allocation — immune to exponential blowup on
  `*?*?*` patterns and never raising OOM.
- **Byte-granular bitmaps:** `RTL_BITMAP` and `RTL_BITMAP_EX` mutators touch
  only the exact bytes or words containing the target run, preserving Windows'
  guarantee that independent locks can guard disjoint ranges of one bitmap.
  `RtlSetBitEx` and `RtlClearBitEx` write a whole 64-bit word, as Windows does.
- **Strings, case folding, and FAT names:** Case-insensitive comparisons use
  Windows' exact upcase table (single-byte Windows-1252 / OEM-437).
  `FsRtlIsFatDbcsLegal` handles both bare filenames and backslash-delimited
  paths.
- **Flat range lists:** NK stores a single sorted chain (`MergedHead` is
  always null) instead of Windows' merged-range containers, enumerating
  identically while avoiding allocation on delete and preserving `RtlAddRange`
  flag `0x10` (refcounted `UserData` used by `acpi.sys`).
- **Pure-Rust streaming compression:** Implements LZNT1, XPRESS LZ77, and
  XPRESS Huffman with zero external crates, backing NTFS compression and
  `wimmount.sys`. Codecs stream directly over `ByteSource`/`ByteSink`
  (`ForeignSlice` at the export edge) with zero kernel staging buffers and
  fallible workspace reservation. Atom-table exports drop push locks and stage
  <=255-char names on the stack before writing caller pointers.
- **Total untrusted parsers:** Format strings, `sscanf` scanning, message
  tables, and version/GUID parsers in `lib/rtl/` run under
  `#![forbid(unsafe_code)]` with all five totality lints denied and
  deterministic truncation/corruption host sweeps.
- **Kernel RTL heaps:** Supports pool-backed (16-byte-aligned) and
  region-backed heaps (owned globally or per-session) with handle-magic
  validation and pure span bookkeeping in `lib/rtl/heap.rs`.
- **Status mapping and state separation:** The NTSTATUS-to-Win32 table is
  made by `tools/doserror.py` from what Windows' `ntdll.dll` answers for every
  status code (`oracle/user/doserror.txt`); the kernel's routine skips the
  TEB's last status for system threads. `RtlGetPersistedStateLocation`
  reads `Control\StateSeparation\RedirectionMap` and caches negative lookups.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| `RtlFindRange` with alignment 0 | Fails cleanly with an error instead of dividing by zero as Windows does. |
| DBCS / multi-byte OEM codepages | Single-byte OEM-437 / Windows-1252 only; DBCS branches never trigger. |
| `RTL_RANGE_LIST` merged containers | Flat sorted list (`MergedHead` always null); delete never fails with OOM. |
| Feature configuration | Absent service: every feature reports unconfigured and change notifications never fire ([absent.md](absent.md)). |
