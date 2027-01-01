#!/usr/bin/env python3
"""Unsafe-code structural gate and boundary enforcer for NK (`doc/BOUNDARIES.md`).

Enforces mechanical invariants in `make gate-fast`:
  1. Zero-locked structural invariants (`ZERO_PROD_INVARIANTS`,
     `ZERO_SELFTEST_INVARIANTS`): every forbidden pattern (missing `# Invariants`,
     `"per the contract"` in safe fns, mode lowering, `.body()`, ignored `User*`
     params, interior calls to `.exp` exports, raw pool/frame/map/handle/ob_ref/
     thread/process/resource/pushlock ops) is locked unconditionally at `0`.
  2. Monotonic zero-stale boundary allowlists (`tools/unsafe_ratchet.toml`),
     with fail-closed base-branch monotonicity checking (`--base`).
  3. Categorized trusted-base file manifest (`tools/unsafe_tcb.txt`): every
     production file in `kernel/` (excluding selftest/testhooks) and `lib/`
     containing `unsafe` or inline assembly must appear with a valid category
     (`arch-hw`, `export-boundary`, `syscall-boundary`, `mm-alloc`, `sync-seh`,
     `abi-view`, `foreign-abi`); stale or unlisted entries fail, and `--base`
     forbids adding non-`export-boundary` TCB files.
  4. Every zero-unsafe leaf `.rs` file in `kernel/` and `lib/` carries
     `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]` (directly or
     inherited from a crate root / parent module without `allow(unsafe_code)`).
  5. Zero `cfg(target_arch)` / `cfg_attr(...target_arch...)` / `cfg!(target_arch...)`
     outside `kernel/arch/` and `kernel/selftest/`.
  6. Zero transient review/audit ID tags in `kernel/`, `lib/`, and `tools/`.
  7. Statement-scoped `transmute` check: `transmute` / `transmute_copy` into
     function pointers (including multi-line rustfmt breaks and type aliases)
     is forbidden outside `kernel/kcore/seh.rs`, selftest, and the shrinking
     `transmute_allowlist`.
  8. Widened S1-shape check: non-`unsafe` functions of any visibility (including
     safe `extern "C"` functions) taking raw-pointer parameters used inside
     `unsafe` blocks (direct deref or forwarding), or casting `usize`/`u64`
     parameters to pointers, must appear in the shrinking `s1_allowlist`.
  9. Atomics discipline (`doc/LOCKING.md` Atomics Rule): every production
     `Atomic*` field or static declaration carries an `// ATOMIC(...):` tag,
     `protocol(<Heading>)` headings exist in `doc/LOCKING.md`, `abi` is
     restricted to ABI paths/exports, zero write-only private static atomics,
     and every `Ordering::SeqCst` names its partner or full-barrier ABI contract.
 10. Role-typed I/O views confinement: raw `(*ptr).<Field>` dereferences of
     unambiguous `IRP`, `IO_STACK_LOCATION`, `DEVICE_OBJECT`, and
     `DEVOBJ_EXTENSION` fields inside `kernel/io/` are confined to the view
     modules (`kernel/io/irp.rs`, `kernel/io/device.rs`) and the shrinking
     `io_raw_deref_allowlist`.
 11. Syscall adapter boundary & totality: every non-`usermode_only` service in
     `register_services!` (`kernel/syscall/mod.rs`) routes to
     `crate::<subsys>::syscalls::<fn>`, and every `kernel/<subsys>/syscalls.rs`
     denies `unsafe_code` and all 5 totality lints (`unwrap_used`,
     `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`)
     without overriding them with `allow`/`expect`.
 12. `User*` syscall-wrapper confinement: production code outside
     `kernel/syscall/` and `kernel/<subsys>/syscalls.rs` may not name any
     `UserIn*`/`UserOut*`/`UserMsgOut`/`UserSelfDelimited`/`UserCounted*`/
     `UserContinueArg`/`KernelOnlyPtr`/`capture::Unsupported` wrapper type.
 13. `capture::ddi` confinement: raw DDI / `METHOD_NEITHER` capture helpers in
     `syscall::capture::ddi` are confined to `ddi_capture_allowlist` in
     `tools/unsafe_ratchet.toml` (zero stale entries, monotonic vs `--base`).
 14. `memory::user` confinement: direct `memory::user::*` usage in production
     `kernel/` is confined to `kernel/memory/user.rs`, `kernel/syscall/`, and
     `memory_user_allowlist` in `tools/unsafe_ratchet.toml` (zero stale
     entries, monotonic vs `--base`).
 15. `UserHalf` confinement: `syscall::capture::UserHalf` usage in production
     `kernel/` is confined to `kernel/syscall/` and `user_half_allowlist` in
     `tools/unsafe_ratchet.toml` (zero stale entries, monotonic vs `--base`).
 16. `Requestor` fabrication confinement: `Requestor::kernel()` and
     `Requestor::from_mode()` outside `kernel/syscall/` and `extern "C"` WDK
     export bodies are confined to `requestor_fabrication_allowlist` in
     `tools/unsafe_ratchet.toml` (zero stale entries, monotonic vs `--base`),
     and no `pub`/`pub(crate)`/`pub(super)` safe function may wrap or return
     a `Requestor` (`Fn*(&Requestor)` / `-> Requestor`).
 17. Hardware volatile & inline-asm confinement: raw `read_volatile` /
     `write_volatile` in production `kernel/` and `lib/` is confined to
     `kernel/memory/io.rs` and the monotonic zero-stale `volatile_allowlist`
     in `tools/unsafe_ratchet.toml`; `asm!` / `global_asm!` is forbidden
     everywhere outside `kernel/arch/` (excluding selftest/testhooks).
 18. WDK export adapter boundary: every non-`var`, non-`svc` function target in
     `kernel/export/defs/*.exp` must route to `<subsys>::exports::<Fn>` (or
     `arch::`, `export::`, `syscall::`), zero `.exp`-exported `extern` function
     definitions may live in production interior files, and the
     `export-boundary` TCB category is confined to `exports` / `kernel/export/`.
"""

from __future__ import annotations

import argparse
import collections
import pathlib
import re
import subprocess
import sys
import tomllib

ZERO_PROD_INVARIANTS = (
    "missing_invariants",
    "per_the_contract_safe",
    "mode_lowering",
    "dot_body",
    "ignored_user_params",
    "interior_export_calls",
    "raw_ob_ref_deref",
    "raw_pool_alloc",
    "raw_frame_alloc",
    "raw_thread_current",
    "raw_process_current",
    "raw_kernel_map",
    "raw_handle_open",
    "raw_resource_pushlock",
)

ZERO_SELFTEST_INVARIANTS = ("dot_body",)

ALLOWLIST_KEYS = (
    "s1_allowlist",
    "transmute_allowlist",
    "io_raw_deref_allowlist",
    "ddi_capture_allowlist",
    "memory_user_allowlist",
    "user_half_allowlist",
    "requestor_fabrication_allowlist",
    "volatile_allowlist",
)

TCB_CATEGORIES = frozenset(
    {
        "arch-hw",
        "export-boundary",
        "syscall-boundary",
        "mm-alloc",
        "sync-seh",
        "abi-view",
        "foreign-abi",
    }
)
EXPORT_BOUNDARY_FILE_RE = re.compile(r"^kernel/[^/]+/exports(?:/[^/]+)?\.rs$")
EXPORT_DEF_ENTRY_RE = re.compile(
    r"^\s*(?:arch\([^)]+\)\s+)?(?:impl|partial)\s+(?P<kind>\S+)\s+(?P<sym>\S+)\s*=>\s*(?P<rhs>\S+)"
)
EXPORT_ALLOWED_TARGET_RE = re.compile(
    r"^(?:[a-z0-9_]+::exports::[A-Za-z0-9_]+|(?:arch|export|syscall)::[A-Za-z0-9_:]+)$"
)
TCB_LINE_RE = re.compile(r"^(?P<path>\S+)\s+#\s+(?P<cat>[a-z-]+)$")

# Files gated behind `#[cfg(feature = "selftest")]` at their `mod` declaration.
SELFTEST_ONLY_FILES = frozenset(
    {
        "kernel/test.rs",
        "kernel/arch/x86_64/seh_test.rs",
        "kernel/arch/aarch64/seh_test.rs",
    }
)
SELFTEST_ONLY_PREFIXES = ("kernel/selftest/", "kernel/testhooks/")

DENY_OR_FORBID_RE = re.compile(
    r"#!\[(?:(?:deny|forbid)\(unsafe_code\)|cfg_attr\((?:[^()]|\([^()]*\))*,\s*(?:deny|forbid)\(unsafe_code\)\))\]"
)
ALLOW_UNSAFE_RE = re.compile(r"#!?\[allow\(unsafe_code\)\]")
UNSAFE_TOKEN_RE = re.compile(r"(?:\bunsafe\b|\b(?:global_asm|asm)!)")
UNSAFE_CODE_RE = re.compile(
    r"(?:\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)|\b(?:global_asm|asm)!)"
)
EXT_SUBMOD_RE = re.compile(
    r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[a-zA-Z0-9_]+\s*;"
)
FN_HEAD_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*)"
    r"(?P<vis>pub(?:\([^)]*\))?\s+)?"
    r"(?P<qual>(?:const\s+)?(?:async\s+)?)"
    r"(?P<unsafe>unsafe\s+)?"
    r"(?P<extern>extern\s+\"[^\"]+\"\s+)?"
    r"fn\s+(?P<name>[a-zA-Z0-9_]+)"
)
RAW_PTR_TYPE_RE = re.compile(r"\*(?:const|mut)\b|\bNonNull\b|\bPVOID\b")
CFG_TARGET_ARCH_RE = re.compile(
    r"#\[cfg(?:_attr)?\([^]]*\btarget_arch\b|\bcfg!\s*\([^)]*\btarget_arch\b",
    re.DOTALL,
)
VOLATILE_OP_RE = re.compile(
    r"\.(?:read|write)_volatile\s*\(|\b(?:read|write)_volatile\s*\("
)
ASM_MACRO_RE = re.compile(r"\b(?:global_asm|asm)!")
ARCH_SET_IRQL_RE = re.compile(r"\bset_irql\s*\(")
ARCH_SET_IRQL_ALLOWED_FILES = frozenset({"kernel/debug/mod.rs"})

REGISTER_SERVICE_RE = re.compile(
    r"\b(?P<kind>typed|safe|usermode_only)\s+\w+\s*,\s*(?P<nt>Nt[A-Za-z0-9_]+)\s*=>\s*(?P<target>[A-Za-z0-9_:]+)"
)
SYSCALL_ADAPTER_TARGET_RE = re.compile(
    r"^crate::(?P<subsys>[a-z0-9_]+)::syscalls::[a-z0-9_]+$"
)
INNER_DENY_ATTR_RE = re.compile(r"#!\[(?:deny|forbid)\(([^]]*)\)\]", re.DOTALL)
ALLOW_OR_EXPECT_ATTR_RE = re.compile(r"#!?\[(?:allow|expect)\(([^]]*)\)\]", re.DOTALL)
SYSCALL_REQUIRED_LINTS = (
    "unsafe_code",
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::indexing_slicing",
    "clippy::arithmetic_side_effects",
)
USER_WRAPPER_RE = re.compile(
    r"\b(?:UserIn|UserOut|UserInOut|UserInBuf|UserOutBuf|UserInOutBuf|"
    r"UserMsgOut|UserSelfDelimited|UserCounted|UserCountedInOut|"
    r"UserContinueArg|KernelOnlyPtr)\b"
    r"|(?:syscall::)?capture::Unsupported\b"
    r"|\buse\s+[^;]*\bcapture::\{[^}]*\bUnsupported\b"
)
DDI_CAPTURE_RE = re.compile(
    r"(?:\bcapture::ddi\b"
    r"|\bcapture::\{(?:\{[^{}]*\}|[^{}])*\bddi\b)"
)
MEMORY_USER_RE = re.compile(
    r"(?:\bmemory::user(?:::|\b)"
    r"|\bmemory::\{(?:\{[^{}]*\}|[^{}])*\buser\b)"
)
MEMORY_USER_LOCAL_RE = re.compile(r"\b(?:super|self)::user(?:::|\b)")
USER_HALF_RE = re.compile(r"\bUserHalf\b")
REQUESTOR_FABRICATION_RE = re.compile(r"\bRequestor::(?:kernel|from_mode)\s*\(")
REQUESTOR_FORGE_FN_RE = re.compile(
    r"\bpub(?:\s*\(\s*(?:crate|super)\s*\))?\s+fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)[^{;]*?"
    r"(?:Fn(?:Once|Mut)?\s*\([^)]*&\s*(?:(?:[A-Za-z0-9_]+::)*)?Requestor\b|->[^{;]*\bRequestor\b)",
    re.DOTALL,
)
REQUESTOR_FORGE_ANY_PUB_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)[^{;]*?"
    r"(?:Fn(?:Once|Mut)?\s*\([^)]*&\s*(?:(?:[A-Za-z0-9_]+::)*)?Requestor\b|->[^{;]*\bRequestor\b)",
    re.DOTALL,
)
RAW_REGION_CALL_RE = re.compile(r"\b(?:enter|leave)_(?:critical|guarded)_region\s*\(")
RAW_REGION_ALLOWED_FILES = frozenset(
    {
        "kernel/kcore/mutex.rs",
        "kernel/kcore/apc.rs",
        "kernel/fsrtl/acquire.rs",
    }
)
RAW_POOL_FREE_RE = re.compile(
    r"(?:\bpool::free\b"
    r"|\bpool::\{(?:\{[^{}]*\}|[^{}])*\bfree\b)"
)
RAW_POOL_ALLOC_RE = re.compile(
    r"(?:\bpool::(?:alloc|alloc_zeroed|alloc_with_tag|alloc_contiguous|free_checked)\b"
    r"|\bpool::\{(?:\{[^{}]*\}|[^{}])*\b(?:alloc|alloc_zeroed|alloc_with_tag|alloc_contiguous|free_checked)\b"
    r"|\bpool::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bpool::\*"
    r"|\bpool\s+as\b)"
)
RAW_POOL_FREE_ALLOWED_FILES = frozenset(
    {
        "kernel/memory/exports/pool_ddi.rs",
        "kernel/memory/pool.rs",
        "kernel/rt.rs",
    }
)
RAW_FRAME_ALLOC_RE = re.compile(
    r"(?:\bmemory::(?:alloc_frames|alloc_frames_within|free_frames)\b"
    r"|\bmemory::\{(?:\{[^{}]*\}|[^{}])*\b(?:alloc_frames|alloc_frames_within|free_frames)\b"
    r"|\bmemory::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bcrate::memory::\*"
    r"|\bcrate::memory\s+as\b)"
)
RAW_THREAD_CURRENT_RE = re.compile(
    r"(?:\bthread::current\b"
    r"|\bthread::\{(?:\{[^{}]*\}|[^{}])*\bcurrent\b"
    r"|\bkcore::thread::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bkcore::thread::\*"
    r"|\bkcore::thread\s+as\b)"
)
RAW_PROCESS_CURRENT_RE = re.compile(
    r"(?:\bprocess::(?:current_ptr|current_thread_process)\b"
    r"|\bprocess::\{(?:\{[^{}]*\}|[^{}])*\b(?:current_ptr|current_thread_process)\b"
    r"|\bprocess::process::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bprocess::process::\*"
    r"|\bprocess::process\s+as\b)"
)
RAW_KERNEL_MAP_RE = re.compile(
    r"(?:\bmap::(?:alloc_va|alloc_va_aligned|free_va|map|unmap)\b"
    r"|\bmap::\{(?:\{[^{}]*\}|[^{}])*\b(?:alloc_va|alloc_va_aligned|free_va|map|unmap)\b"
    r"|\bmemory::map::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bmemory::map::\*"
    r"|\bmemory::map\s+as\b)"
)
RAW_HANDLE_OPEN_RE = re.compile(
    r"(?:\bhandle::(?:open|open_with|open_with_reason|open_in_reason|open_in_at)\b"
    r"|\bhandle::\{(?:\{[^{}]*\}|[^{}])*\b(?:open|open_with|open_with_reason|open_in_reason|open_in_at)\b"
    r"|\bobject::handle::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bobject::handle::\*"
    r"|\bobject::handle\s+as\b)"
)
RAW_RESOURCE_PUSHLOCK_RE = re.compile(
    r"(?:\bresource::(?:acquire|release_for_thread)\b"
    r"|\bresource::\{(?:\{[^{}]*\}|[^{}])*\b(?:acquire|release_for_thread)\b"
    r"|\bpushlock::(?:acquire_exclusive|release_any)\b"
    r"|\bpushlock::\{(?:\{[^{}]*\}|[^{}])*\b(?:acquire_exclusive|release_any)\b"
    r"|\bexecutive::(?:resource|pushlock)::\{(?:\{[^{}]*\}|[^{}])*\bself\s+as\b"
    r"|\bexecutive::(?:resource|pushlock)::\*"
    r"|\bexecutive::(?:resource|pushlock)\s+as\b)"
)
RAW_OB_REF_DEREF_RE = re.compile(
    r"(?:\bobject::(?:reference|dereference)\s*\("
    r"|\bobject::(?:reference|dereference)\b(?=\s*(?:;|as\b))"
    r"|\bobject::\{[^{}]*\b(?:reference|dereference)\b)"
)
INTERIOR_SVC_THUNK_RE = re.compile(
    r"(?:\bsyscall::(?:zw|nt|zw_export|nt_export)\b"
    r"|\bsyscall::\{(?:\{[^{}]*\}|[^{}])*\b(?:zw|nt|zw_export|nt_export)\b)"
)
MODE_ESCAPE_RE = re.compile(
    r"(?:\.(?:raw_mode|handle_mode)\s*\("
    r"|\bfn\s+(?:raw_mode|handle_mode)\b"
    r"|\bcapture::(?:mode|is_user|handle_mode)\s*\()"
)
HANDLE_MODE_TYPE_RE = re.compile(
    r"(?:\blib::object::handles::(?:Mode\b|\{(?:\{[^{}]*\}|[^{}])*\bMode\b)"
    r"|\bMode::(?:Kernel|User)\b)"
)
TRANSMUTE_RE = re.compile(r"\btransmute(?:_copy)?\b")
NON_FN_TRANSMUTE_RE = re.compile(
    r"\btransmute\s*::\s*<\s*(?:GUID\s*,\s*\[\s*u8\s*;\s*16\s*\]"
    r"|Option<[^>]+>\s*,\s*\*(?:const|mut)\s+c_void)\s*>"
)
IMPL_FOR_TYPE_RE = re.compile(
    r"(?m)^[ \t]*impl(?:<[^>{]*>)?\s+(?P<ty>[A-Z][A-Za-z0-9_]*)\b"
)
UNSAFE_CTOR_RE = re.compile(
    r"\b(?:const\s+)?unsafe\s+fn\s+(?:new|from_raw[a-zA-Z0-9_]*)\b"
)
TYPE_DEF_RE = re.compile(
    r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+(?P<name>[A-Z][A-Za-z0-9_]*)\b"
)
PUB_NAMED_FIELD_RE = re.compile(
    r"(?:^|[,;\n])\s*pub(?:\([^)]*\))?\s+[a-zA-Z_][a-zA-Z0-9_]*\s*:"
)
PUB_TUPLE_FIELD_RE = re.compile(r"\bpub(?:\([^)]*\))?\s+(?!struct\b|enum\b|fn\b)")
MODE_LOWERING_RE = re.compile(
    r"(?:\.(?:raw_mode|handle_mode)\s*\(\s*\)"
    r"|\bMode::Kernel\b"
    r"|\b[a-zA-Z_]*mode[a-zA-Z0-9_]*\s*:\s*i8\b)"
)
IGNORED_USER_PARAM_RE = re.compile(
    r"\b_[a-zA-Z0-9_]+\s*:\s*(?:[a-zA-Z0-9_]+::)*(?:User[A-Za-z0-9_]*|Unsupported)\b"
)
_ATOMIC_TYPE_PAT = (
    r"(?:\[\s*)*(?:(?:core::sync::atomic|atomic)::)?Atomic"
    r"(?:Bool|U8|I8|U16|I16|U32|I32|U64|I64|Usize|Isize|Ptr)\b(?!\s*::)"
)
ATOMIC_DECL_RE = re.compile(
    rf"(?m)^[ \t]*(?:(?P<vis>pub(?:\([^)]*\))?)\s+)?"
    rf"(?:(?P<static>static)\s+(?P<sname>[a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*{_ATOMIC_TYPE_PAT}"
    rf"|(?P<fname>[a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*{_ATOMIC_TYPE_PAT}"
    rf"|struct\s+(?P<tname>[A-Z][a-zA-Z0-9_]*)\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?{_ATOMIC_TYPE_PAT})"
)
ATOMIC_TAG_RE = re.compile(
    r"//\s*ATOMIC\("
    r"(?P<cls>abi|lock|stat|protocol\((?P<proto>[^()]+)\))"
    r"\)\s*:\s*(?P<reason>\S.*)$"
)
ATOMIC_ABI_ALLOWED_FILES = frozenset(
    {
        "kernel/hal/dispatch.rs",
        "kernel/debug/variables.rs",
        "kernel/power/mod.rs",
    }
)
USE_STMT_RE = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\b[^;]*;")
SEQCST_RE = re.compile(r"\bSeqCst\b")
SEQCST_PARTNER_RE = re.compile(
    r"//.*\b(?:pairs with|full-barrier ABI|Dekker|barrier contract)\b",
    re.IGNORECASE,
)
MD_HEADING_RE = re.compile(r"(?m)^#{1,6}\s+(.+?)\s*$")
PER_CONTRACT_RE = re.compile(r"per the contract", re.IGNORECASE)
EXPORT_CALL_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]+)\s*\(")
EXPORT_CALL_SKIP_PREFIX_RE = re.compile(r"(?:\.|(?:^|\s)(?:fn|struct|enum))\s*$")
REVIEW_ID_TAG_RE = re.compile(
    r"\b(?:ARCH|SEC|IO|SVC|KE|OB|MM|PS|PSSE|TM|CM|ETW|ALPC|FSCC|FSRTL|EXRTL|"
    r"PNP|PO|UB|ATOM|SEH|WHEA|PROTO|TOOL|ABI|PROC|SELFTEST|SYS|LIB|EXP|CC|"
    r"HAL|LDR|MEM|SYNC|TEST|BOOT|RUST|PORT)-[0-9]+\b"
)

IO_VIEW_MODULES = frozenset({"kernel/io/irp.rs", "kernel/io/device.rs"})
IO_VIEW_ONLY_FIELDS = (
    "ActiveThreadCount",
    "AlignmentRequirement",
    "AllocationFlags",
    "ApcEnvironment",
    "AttachedDevice",
    "AttachedTo",
    "AuxiliaryBuffer",
    "Cancel",
    "CancelIrql",
    "CancelRoutine",
    "Characteristics",
    "CompletionRoutine",
    "Control",
    "CurrentLocation",
    "CurrentStackLocation",
    "DependencyNode",
    "DeviceExtension",
    "DeviceLock",
    "DeviceNode",
    "DeviceObjectExtension",
    "DeviceQueue",
    "DeviceType",
    "Dope",
    "Dpc",
    "DriverContext",
    "FileObject",
    "InterruptContext",
    "InterruptCount",
    "IrpExtension",
    "MdlAddress",
    "MinorFunction",
    "NextDevice",
    "OriginalFileObject",
    "Overlay",
    "PendingReturned",
    "PowerFlags",
    "Queue",
    "RequestorMode",
    "SectorSize",
    "SecurityDescriptor",
    "StackCount",
    "StackSize",
    "StartIoCount",
    "StartIoFlags",
    "StartIoKey",
    "SystemBuffer",
    "Thread",
    "ThreadListEntry",
    "Timer",
    "UserBuffer",
    "UserEvent",
    "UserIosb",
)
IO_RAW_DEREF_RE = re.compile(
    r"\(\*[^)\n;{}]+\)\.\s*(?:" + "|".join(IO_VIEW_ONLY_FIELDS) + r")\b"
)

# Lexer regex finding the start of any Rust comment, raw/normal string, or char literal.
_LEX_START_RE = re.compile(
    r"//|/\*|(?:b|c)?r(#*)\"|(?:b|c)?\"|b?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'"
)


def is_selftest_file(rel_str: str) -> bool:
    """Return True if `rel_str` is compiled only under `feature = \"selftest\"`."""
    return rel_str in SELFTEST_ONLY_FILES or rel_str.startswith(SELFTEST_ONLY_PREFIXES)


def _blank_keep_newlines(s: str) -> str:
    if "\n" not in s:
        return " " * len(s)
    return "".join("\n" if ch == "\n" else " " for ch in s)


def _scan_rust(src: str, *, blank_strings: bool) -> str:
    """Linear-time Rust lexer handling `//`, nested `/* */`, raw strings, strings, and char literals."""
    out: list[str] = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _LEX_START_RE.search(src, pos)
        if m is None:
            out.append(src[pos:])
            break
        start = m.start()
        if start > pos:
            out.append(src[pos:start])
        tok = m.group(0)
        if tok == "//":
            end = src.find("\n", m.end())
            if end == -1:
                out.append(" " * (n - start))
                pos = n
            else:
                out.append(" " * (end - start))
                pos = end
        elif tok == "/*":
            depth = 1
            i = m.end()
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(_blank_keep_newlines(src[start:i]))
            pos = i
        elif tok.endswith("'"):
            # Char or byte literal (`'"'`, `'\u{FFFD}'`, `b'x'`).
            out.append(_blank_keep_newlines(tok) if blank_strings else tok)
            pos = m.end()
        elif m.group(1) is not None:
            # Raw string: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`.
            hashes = m.group(1)
            closing = '"' + hashes
            end_idx = src.find(closing, m.end())
            end = n if end_idx == -1 else end_idx + len(closing)
            seg = src[start:end]
            if blank_strings:
                # Preserve outer quotes as empty `""` so `extern "C"` still matches `extern ""`?
                # No — `extern "C"` is not a raw string; blank interior while keeping newlines.
                out.append(_blank_keep_newlines(seg))
            else:
                out.append(seg)
            pos = end
        else:
            # Normal / byte / C string literal (`"..."`).
            i = m.end()
            while i < n:
                ch = src[i]
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == '"':
                    i += 1
                    break
                else:
                    i += 1
            seg = src[start:i]
            if blank_strings:
                # Keep `extern "C"` / `extern "system"` ABI quotes recognizable as `""`.
                prefix_len = m.end() - start - 1
                inner = seg[prefix_len + 1 : -1] if seg.endswith('"') else seg[prefix_len + 1 :]
                out.append(" " * prefix_len + '"' + _blank_keep_newlines(inner) + '"')
            else:
                out.append(seg)
            pos = i
    return "".join(out)


def strip_comments(src: str) -> str:
    """Remove Rust line and nested block comments while preserving strings, char literals, and newlines."""
    return _scan_rust(src, blank_strings=False)


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments, strings, raw strings, and char literals with spaces (keeping newlines)."""
    return _scan_rust(src, blank_strings=True)


def match_delim(s: str, pos: int, open_c: str, close_c: str) -> int:
    """Return index of matching closing delimiter for `s[pos] == open_c`, or -1."""
    depth = 0
    i = pos
    n = len(s)
    skip_arrow = open_c == "<" and close_c == ">"
    while i < n:
        if skip_arrow and s[i] == "-" and i + 1 < n and s[i + 1] == ">":
            i += 2
            continue
        ch = s[i]
        if ch == open_c:
            depth += 1
        elif ch == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _scan_to_item_end(code: str, start: int) -> tuple[int, int]:
    """Scan from `start` to the first top-level `{` or `;`, ignoring `()[]<>` and `->`."""
    paren = 0
    bracket = 0
    angle = 0
    i = start
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == "-" and i + 1 < n and code[i + 1] == ">":
            i += 2
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        elif paren == 0 and bracket == 0 and angle == 0:
            if ch == "{":
                return i, -1
            if ch == ";":
                return -1, i
        i += 1
    return -1, -1


def find_cfg_test_spans(raw: str, code: str) -> list[tuple[int, int]]:
    """Return `(start, end)` spans of `#[cfg(feature = \"selftest\")]` / `#[cfg(test)]` items."""
    no_comments = strip_comments(raw)
    cfg_re = re.compile(r'#\[cfg\(\s*(?:feature\s*=\s*"selftest"|test)\s*\)\]')
    spans: list[tuple[int, int]] = []
    for m in cfg_re.finditer(no_comments):
        i = m.end()
        while i < len(no_comments):
            while i < len(no_comments) and no_comments[i].isspace():
                i += 1
            if i < len(no_comments) and no_comments[i : i + 2] == "#[":
                end_attr = match_delim(no_comments, i + 1, "[", "]")
                if end_attr == -1:
                    break
                i = end_attr + 1
            else:
                break
        brace, semi = _scan_to_item_end(code, i)
        if brace != -1:
            end = match_delim(code, brace, "{", "}")
            if end == -1:
                end = len(code) - 1
        elif semi != -1:
            end = semi
        else:
            continue
        spans.append((m.start(), end + 1))
    return spans


def mask_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace `spans` in `text` with spaces while preserving line numbers."""
    if not spans:
        return text
    chars = list(text)
    for start, end in spans:
        for k in range(start, min(end, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def mask_cfg_test_items(raw: str, code: str) -> str:
    """Replace `#[cfg(feature = \"selftest\")]` / `#[cfg(test)]` items with spaces."""
    return mask_spans(code, find_cfg_test_spans(raw, code))


def split_params(args: str) -> list[tuple[str, str]]:
    """Split a function parameter list into `(param_name, param_type)` pairs."""
    res: list[tuple[str, str]] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(args)
    while i < n:
        ch = args[i]
        if ch == "-" and i + 1 < n and args[i + 1] == ">":
            cur.append("->")
            i += 2
            continue
        if ch in "(<[{":
            depth += 1
        elif ch in ")>]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            cur = []
            if ":" in part:
                lhs, ty = part.split(":", 1)
                toks = lhs.strip().split()
                if toks:
                    name = toks[-1].lstrip("&")
                    if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", name):
                        res.append((name, ty.strip()))
            i += 1
            continue
        cur.append(ch)
        i += 1
    part = "".join(cur).strip()
    if ":" in part:
        lhs, ty = part.split(":", 1)
        toks = lhs.strip().split()
        if toks:
            name = toks[-1].lstrip("&")
            if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", name):
                res.append((name, ty.strip()))
    return res


def extract_unsafe_blocks(body: str) -> list[str]:
    """Return all top-level `unsafe { ... }` blocks inside `body`."""
    blocks: list[str] = []
    pos = 0
    for m in re.finditer(r"\bunsafe\s*\{", body):
        if m.start() < pos:
            continue
        brace = body.find("{", m.start())
        end = match_delim(body, brace, "{", "}")
        if end != -1:
            blocks.append(body[brace : end + 1])
            pos = end + 1
    return blocks


EXTERN_BLOCK_RE = re.compile(r"\b(?:unsafe\s+)?extern\s+\"[^\"]+\"\s*\{")


def mask_extern_abi_signatures(code: str, fn_defs: list) -> str:
    """Mask `extern \"C\"` fn signatures (not bodies) and `extern \"C\" { ... }` blocks.

    Used for `mode_lowering` so Windows DDI exports (which must accept raw
    `KPROCESSOR_MODE: i8` on the C ABI) are excluded while interior functions,
    struct fields, `Mode::Kernel`, and `.raw_mode()`/`.handle_mode()` inside
    any body remain counted.
    """
    spans: list[tuple[int, int]] = []
    for m, _args, brace, _body_end in fn_defs:
        if m.group("extern"):
            spans.append((m.start(), brace))
    for m in EXTERN_BLOCK_RE.finditer(code):
        brace = m.end() - 1
        end = match_delim(code, brace, "{", "}")
        if end != -1:
            spans.append((m.start(), end + 1))
    return mask_spans(code, spans)


def iter_fn_defs(code: str):
    """Yield `(match, args_str, body_start, body_end)` for every fn definition in `code`."""
    for m in FN_HEAD_RE.finditer(code):
        idx = m.end()
        while idx < len(code) and code[idx].isspace():
            idx += 1
        if idx < len(code) and code[idx] == "<":
            idx = match_delim(code, idx, "<", ">")
            if idx == -1:
                continue
            idx += 1
        while idx < len(code) and code[idx].isspace():
            idx += 1
        if idx >= len(code) or code[idx] != "(":
            continue
        arg_end = match_delim(code, idx, "(", ")")
        if arg_end == -1:
            continue
        args = code[idx + 1 : arg_end]
        brace, _semi = _scan_to_item_end(code, arg_end + 1)
        if brace == -1:
            continue
        body_end = match_delim(code, brace, "{", "}")
        if body_end == -1:
            continue
        yield m, args, brace, body_end


def _leading_doc_lines(raw_lines: list[str], def_lineno: int) -> list[str]:
    """Collect `///` doc lines directly above `def_lineno`, skipping multi-line `#[...]` attributes."""
    doc_lines: list[str] = []
    k = def_lineno - 1
    attr_depth = 0
    while k >= 0:
        s = raw_lines[k].strip()
        if attr_depth > 0:
            attr_depth += s.count("]") - s.count("[")
            if attr_depth <= 0:
                attr_depth = 0
            k -= 1
            continue
        if s == "":
            k -= 1
            continue
        if s.startswith("///"):
            doc_lines.append(s)
            k -= 1
            continue
        if s.startswith("#["):
            k -= 1
            continue
        if s.endswith("]"):
            # End of a multi-line attribute (e.g. `#[derive(\n...\n)]`).
            attr_depth = s.count("]") - s.count("[")
            k -= 1
            continue
        break
    return doc_lines


def count_missing_invariants(raw: str, code: str) -> int:
    """Count types with `(const) unsafe fn new`/`from_raw*` lacking `# Invariants` or with `pub` fields."""
    unsafe_ctor_types: set[str] = set()
    for m in IMPL_FOR_TYPE_RE.finditer(code):
        brace, _ = _scan_to_item_end(code, m.end())
        if brace == -1:
            continue
        end = match_delim(code, brace, "{", "}")
        if end == -1:
            continue
        if UNSAFE_CTOR_RE.search(code[brace : end + 1]):
            unsafe_ctor_types.add(m.group("ty"))
    if not unsafe_ctor_types:
        return 0

    raw_lines = raw.splitlines()
    missing = 0
    for m in TYPE_DEF_RE.finditer(code):
        name = m.group("name")
        if name not in unsafe_ctor_types:
            continue
        lineno = code[: m.start()].count("\n")
        doc_lines = _leading_doc_lines(raw_lines, lineno)
        has_invariants = any("# Invariants" in d for d in doc_lines)

        # Skip generics `<...>` before locating struct/enum body (`{` or `(`).
        idx = m.end()
        while idx < len(code) and code[idx].isspace():
            idx += 1
        if idx < len(code) and code[idx] == "<":
            g_end = match_delim(code, idx, "<", ">")
            if g_end != -1:
                idx = g_end + 1
        has_pub_field = False
        while idx < len(code) and code[idx].isspace():
            idx += 1
        if idx < len(code) and code[idx] == "(":
            # Tuple struct: `struct Foo<T>(pub T) where ...;`
            end = match_delim(code, idx, "(", ")")
            if end != -1 and PUB_TUPLE_FIELD_RE.search(code[idx + 1 : end]):
                has_pub_field = True
        else:
            brace, _semi = _scan_to_item_end(code, idx)
            if brace != -1:
                end = match_delim(code, brace, "{", "}")
                if end != -1 and PUB_NAMED_FIELD_RE.search(code[brace + 1 : end]):
                    has_pub_field = True
        if not has_invariants or has_pub_field:
            missing += 1
    return missing


def subsystem_of(rel_path: pathlib.Path) -> str:
    """Return subsystem bucket under `kernel/` (e.g. `mm`, `ke`, or `root`)."""
    parts = rel_path.parts
    if len(parts) >= 3 and parts[0] == "kernel":
        return parts[1]
    return "root"


def load_exported_fn_names(repo: pathlib.Path) -> set[str]:
    """Load PascalCase NT export target names from `kernel/export/defs/*.exp`.

    Excludes `syscall::zw_export::*` and `syscall::nt_export::*`, which are
    already strictly forbidden outside `kernel/export/` and selftest by
    `check_no_interior_svc_thunks`.
    """
    names: set[str] = set()
    defs_dir = repo / "kernel" / "export" / "defs"
    if not defs_dir.exists():
        return names
    for path in sorted(defs_dir.glob("*.exp")):
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=>" not in line:
                continue
            rhs = line.split("=>", 1)[1].strip()
            if rhs.startswith(("syscall::zw_export::", "syscall::nt_export::")):
                continue
            fn_name = rhs.split("::")[-1]
            if fn_name and fn_name[0].isupper():
                names.add(fn_name)
    return names


def count_interior_export_calls(code: str, exported_names: set[str]) -> int:
    """Count calls to exported `extern \"C\"` functions in masked production code."""
    if not exported_names:
        return 0
    total = 0
    for m in EXPORT_CALL_RE.finditer(code):
        if m.group(1) not in exported_names:
            continue
        pre = code[max(0, m.start() - 16) : m.start()]
        if EXPORT_CALL_SKIP_PREFIX_RE.search(pre):
            continue
        total += 1
    return total


def measure_metrics(
    repo: pathlib.Path,
) -> tuple[dict[str, dict[str, int]], dict[str, int]]:
    """Measure zero-locked structural invariants per subsystem and selftest."""
    prod_counts: dict[str, collections.Counter[str]] = collections.defaultdict(
        collections.Counter
    )
    selftest_counts: collections.Counter[str] = collections.Counter()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return {}, {k: 0 for k in ZERO_SELFTEST_INVARIANTS}
    exported_names = load_exported_fn_names(repo)

    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        sub = subsystem_of(rel)
        raw = path.read_text(encoding="utf-8")
        full_code = strip_comments_and_strings(raw)

        if is_selftest_file(rel_str):
            selftest_counts["dot_body"] += len(re.findall(r"\.body\(\)", full_code))
            continue

        spans = find_cfg_test_spans(raw, full_code)
        code = mask_spans(full_code, spans)
        prod_raw = mask_spans(raw, spans)

        c = prod_counts[sub]
        fn_defs = list(iter_fn_defs(code))
        c["missing_invariants"] += count_missing_invariants(prod_raw, code)
        c["mode_lowering"] += len(
            MODE_LOWERING_RE.findall(mask_extern_abi_signatures(code, fn_defs))
        )
        c["dot_body"] += len(re.findall(r"\.body\(\)", code))
        c["ignored_user_params"] += len(IGNORED_USER_PARAM_RE.findall(code))
        if not rel_str.startswith("kernel/export/"):
            c["interior_export_calls"] += count_interior_export_calls(
                code, exported_names
            )
        if not rel_str.startswith("kernel/object/"):
            c["raw_ob_ref_deref"] += len(RAW_OB_REF_DEREF_RE.findall(code))
            c["raw_handle_open"] += len(RAW_HANDLE_OPEN_RE.findall(code))
        if rel_str not in RAW_POOL_FREE_ALLOWED_FILES:
            c["raw_pool_alloc"] += len(RAW_POOL_ALLOC_RE.findall(code))
        if not rel_str.startswith("kernel/memory/"):
            c["raw_frame_alloc"] += len(RAW_FRAME_ALLOC_RE.findall(code))
            c["raw_kernel_map"] += len(RAW_KERNEL_MAP_RE.findall(code))
        if not rel_str.startswith("kernel/kcore/"):
            c["raw_thread_current"] += len(RAW_THREAD_CURRENT_RE.findall(code))
        if not rel_str.startswith("kernel/process/"):
            c["raw_process_current"] += len(RAW_PROCESS_CURRENT_RE.findall(code))
        if not rel_str.startswith("kernel/executive/"):
            c["raw_resource_pushlock"] += len(RAW_RESOURCE_PUSHLOCK_RE.findall(code))

        for idx_fn, (m, _args, brace, body_end) in enumerate(fn_defs):
            is_unsafe = bool(m.group("unsafe"))
            if is_unsafe:
                continue
            # Mask strictly nested inner functions so each `per the contract`
            # is attributed once, to its innermost enclosing function.
            nested = [
                (im.start() - brace, ib_end + 1 - brace)
                for j, (im, _ia, _ib, ib_end) in enumerate(fn_defs)
                if j != idx_fn and brace < im.start() and ib_end < body_end
            ]
            raw_body = mask_spans(prod_raw[brace : body_end + 1], nested)
            ptc = len(PER_CONTRACT_RE.findall(raw_body))
            if ptc:
                c["per_the_contract_safe"] += ptc

    prod_out = {
        sub: {m: prod_counts[sub][m] for m in ZERO_PROD_INVARIANTS}
        for sub in sorted(prod_counts)
    }
    st_out = {m: selftest_counts[m] for m in ZERO_SELFTEST_INVARIANTS}
    return prod_out, st_out


def check_zero_invariants(
    prod_measured: dict[str, dict[str, int]],
    selftest_measured: dict[str, int],
) -> list[str]:
    """Assert every zero-locked structural invariant is strictly 0."""
    errors: list[str] = []
    for sub, m in sorted(prod_measured.items()):
        for k in ZERO_PROD_INVARIANTS:
            cur = m.get(k, 0)
            if cur > 0:
                errors.append(
                    f"invariant: kernel/{sub} `{k}` must be 0 (found {cur})"
                )
    for k in ZERO_SELFTEST_INVARIANTS:
        cur = selftest_measured.get(k, 0)
        if cur > 0:
            errors.append(f"invariant: selftest `{k}` must be 0 (found {cur})")
    return errors


def check_ratchet_schema(ratchet: dict) -> list[str]:
    """Fail closed if `tools/unsafe_ratchet.toml` misses required allowlist keys."""
    errors: list[str] = []
    expected = set(ALLOWLIST_KEYS)
    for key in ALLOWLIST_KEYS:
        if key not in ratchet:
            errors.append(
                f"ratchet: missing `{key}` in tools/unsafe_ratchet.toml"
            )
        elif not isinstance(ratchet[key], list):
            errors.append(
                f"ratchet: `{key}` in tools/unsafe_ratchet.toml must be a list"
            )
    for extra in sorted(set(ratchet) - expected):
        errors.append(
            f"ratchet: unexpected key `{extra}` in tools/unsafe_ratchet.toml "
            "(only boundary allowlists belong here)"
        )
    return errors


def is_export_boundary_file(rel_str: str) -> bool:
    """Return True if `rel_str` is a dedicated WDK export adapter module."""
    return bool(EXPORT_BOUNDARY_FILE_RE.match(rel_str))


def check_ratchet_vs_base(
    head_ratchet: dict,
    base_ratchet: dict,
    head_tcb: dict[str, str] | set[str] | None = None,
    base_tcb: set[str] | None = None,
) -> list[str]:
    """Ensure no boundary allowlist grew and no non-export TCB file was added vs `base`."""
    errors: list[str] = []
    for list_key in ALLOWLIST_KEYS:
        if list_key in head_ratchet and list_key in base_ratchet:
            added = set(head_ratchet[list_key]) - set(base_ratchet[list_key])
            for item in sorted(added):
                errors.append(
                    f"ratchet-base: `{list_key}` added `{item}` over base"
                )
    if head_tcb is not None and base_tcb is not None:
        head_paths = set(head_tcb.keys()) if isinstance(head_tcb, dict) else set(head_tcb)
        head_cats = head_tcb if isinstance(head_tcb, dict) else {}
        for item in sorted(head_paths - base_tcb):
            if is_export_boundary_file(item) and head_cats.get(item) == "export-boundary":
                continue
            errors.append(f"ratchet-base: `unsafe_tcb.txt` added `{item}` over base")
    return errors


def _git_show(repo: pathlib.Path, ref: str, rel: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{rel}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def parent_covers_deny(repo: pathlib.Path, rel: pathlib.Path) -> bool:
    """Return True if an enclosing crate root or parent module denies unsafe_code."""
    parts = rel.parts
    mod_name = rel.stem
    mod_decl_re = re.compile(
        rf"(?P<attrs>(?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+{re.escape(mod_name)}\s*;"
    )

    def _parent_denies(parent_file: pathlib.Path) -> bool:
        if not parent_file.exists() or parent_file == repo / rel:
            return False
        pcode = strip_comments(parent_file.read_text(encoding="utf-8"))
        m = mod_decl_re.search(pcode)
        attrs = m.group("attrs") if m else ""
        if re.search(r"#\[(?:deny|forbid)\(unsafe_code\)\]", attrs):
            return True
        if DENY_OR_FORBID_RE.search(pcode) and not re.search(
            r"#\[allow\(unsafe_code\)\]", attrs
        ):
            return True
        return False

    if len(parts) >= 3 and parts[0] == "lib":
        for root in ("lib.rs", "mod.rs"):
            if _parent_denies(repo / "lib" / parts[1] / root):
                return True
    if parts[0] == "kernel" and len(parts) >= 3:
        parent_dir = (repo / rel).parent
        for cand in (parent_dir.with_suffix(".rs"), parent_dir / "mod.rs"):
            if _parent_denies(cand):
                return True
    return False


def file_forbids_unsafe(repo: pathlib.Path, rel: pathlib.Path, code: str) -> bool:
    """Return True if `rel` cannot contain unsafe code due to deny/forbid."""
    if DENY_OR_FORBID_RE.search(code) and not ALLOW_UNSAFE_RE.search(code):
        return True
    if parent_covers_deny(repo, rel) and not ALLOW_UNSAFE_RE.search(code):
        return True
    return False


def find_tcb_files(repo: pathlib.Path) -> set[str]:
    """Return production `.rs` files in `kernel/` (non-selftest) and `lib/` with `unsafe`/asm."""
    found: set[str] = set()
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo)
            rel_str = rel.as_posix()
            if is_selftest_file(rel_str):
                continue
            raw = path.read_text(encoding="utf-8")
            no_comments = strip_comments(raw)
            if file_forbids_unsafe(repo, rel, no_comments):
                continue
            code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
            if UNSAFE_CODE_RE.search(code):
                found.add(rel_str)
    return found


def load_tcb_manifest_entries(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse categorized `tools/unsafe_tcb.txt` lines (`<path>  # <category>`)."""
    entries: dict[str, str] = {}
    errors: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = TCB_LINE_RE.match(line)
        if not m:
            errors.append(
                f"tcb-manifest: line {lineno} `{line}` must have format "
                "`<path>  # <category>`"
            )
            continue
        path = m.group("path")
        cat = m.group("cat")
        if cat not in TCB_CATEGORIES:
            errors.append(
                f"tcb-manifest: line {lineno} `{path}` has unknown category `{cat}` "
                f"(valid: {', '.join(sorted(TCB_CATEGORIES))})"
            )
            continue
        if path in entries:
            errors.append(f"tcb-manifest: duplicate entry `{path}` on line {lineno}")
            continue
        entries[path] = cat
    return entries, errors


def load_tcb_manifest_text(text: str) -> set[str]:
    """Load file paths from `tools/unsafe_tcb.txt` (accepting categorized or legacy plain lines)."""
    entries: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        path = line.split("#", 1)[0].strip()
        if path:
            entries.add(path)
    return entries


def load_tcb_manifest(tcb_path: pathlib.Path) -> set[str]:
    """Load file paths from `tools/unsafe_tcb.txt` (ignoring blank lines and `#` comments)."""
    return load_tcb_manifest_text(tcb_path.read_text(encoding="utf-8"))


def check_tcb_manifest(repo: pathlib.Path, tcb_path: pathlib.Path) -> list[str]:
    """Require exact match and valid categories between `tools/unsafe_tcb.txt` and production unsafe files."""
    manifest_map, errors = load_tcb_manifest_entries(tcb_path.read_text(encoding="utf-8"))
    manifest = set(manifest_map)
    actual = find_tcb_files(repo)
    for extra in sorted(actual - manifest):
        errors.append(
            f"tcb-manifest: `{extra}` contains `unsafe` or inline assembly but is "
            "not listed in tools/unsafe_tcb.txt"
        )
    for stale in sorted(manifest - actual):
        errors.append(
            f"tcb-manifest: stale entry `{stale}` in tools/unsafe_tcb.txt "
            "(remove it to lock in the improvement)"
        )
    for path, cat in sorted(manifest_map.items()):
        is_exp = is_export_boundary_file(path) or path.startswith("kernel/export/")
        if cat == "export-boundary" and not is_exp:
            errors.append(
                f"tcb-manifest: `{path}` is tagged `export-boundary` outside `exports`/`kernel/export/`"
            )
        elif is_exp and cat != "export-boundary":
            errors.append(
                f"tcb-manifest: `{path}` is an export boundary file and must be tagged `export-boundary` (got `{cat}`)"
            )
    return errors


def check_zero_unsafe_deny(repo: pathlib.Path) -> list[str]:
    """Require `#![deny(unsafe_code)]` / `#![forbid(unsafe_code)]` on zero-unsafe leaf files."""
    errors: list[str] = []
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo)
            txt = path.read_text(encoding="utf-8")
            no_comments = strip_comments(txt)
            if DENY_OR_FORBID_RE.search(no_comments):
                continue
            code = strip_comments_and_strings(txt)
            if UNSAFE_TOKEN_RE.search(code):
                continue
            if parent_covers_deny(repo, rel):
                continue
            if EXT_SUBMOD_RE.search(code):
                continue
            errors.append(
                f"deny-unsafe: `{rel.as_posix()}` has zero `unsafe` but lacks "
                "`#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]`"
            )
    return errors


def check_review_id_tags(repo: pathlib.Path) -> list[str]:
    """Forbid transient review/audit ID tags in `kernel/`, `lib/`, and `tools/`."""
    errors: list[str] = []
    for root_name in ("kernel", "lib", "tools"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix not in (".rs", ".py", ".toml", ".sh"):
                continue
            if path.name in ("unsafe_ratchet.toml", "unsafe_tcb.txt"):
                continue
            rel = path.relative_to(repo).as_posix()
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1
            ):
                m = REVIEW_ID_TAG_RE.search(line)
                if m:
                    errors.append(
                        f"review-id-tag: `{rel}:{lineno}` contains review/audit tag `{m.group(0)}` "
                        "(state the invariant in prose instead)"
                    )
    return errors


def check_syscall_adapter_boundary(repo: pathlib.Path) -> list[str]:
    """Enforce that every non-`usermode_only` service in `register_services!`
    targets `crate::<subsys>::syscalls::<fn>`, and that every
    `kernel/<subsys>/syscalls.rs` denies `unsafe_code` and all 5 totality lints
    without overriding them via `allow`/`expect`."""
    errors: list[str] = []
    syscall_mod = repo / "kernel" / "syscall" / "mod.rs"
    adapter_files: set[pathlib.Path] = set()
    if syscall_mod.exists():
        code = strip_comments_and_strings(syscall_mod.read_text(encoding="utf-8"))
        for m in REGISTER_SERVICE_RE.finditer(code):
            kind = m.group("kind")
            nt_name = m.group("nt")
            target = m.group("target")
            if kind == "usermode_only":
                continue
            tm = SYSCALL_ADAPTER_TARGET_RE.match(target)
            if not tm:
                lineno = code[: m.start()].count("\n") + 1
                errors.append(
                    f"syscall-adapter-boundary: `kernel/syscall/mod.rs:{lineno}` routes "
                    f"`{nt_name}` to `{target}` instead of `crate::<subsys>::syscalls::<fn>`"
                )
                continue
            subsys = tm.group("subsys")
            adapter_path = repo / "kernel" / subsys / "syscalls.rs"
            if not adapter_path.exists():
                errors.append(
                    f"syscall-adapter-boundary: missing adapter file "
                    f"`kernel/{subsys}/syscalls.rs` referenced by `{nt_name}`"
                )
            else:
                adapter_files.add(adapter_path)

    kernel_dir = repo / "kernel"
    if kernel_dir.exists():
        for p in sorted(kernel_dir.glob("*/syscalls.rs")):
            adapter_files.add(p)

    for path in sorted(adapter_files):
        rel_str = path.relative_to(repo).as_posix()
        code = strip_comments_and_strings(path.read_text(encoding="utf-8"))
        denied: set[str] = set()
        for m in INNER_DENY_ATTR_RE.finditer(code):
            for tok in m.group(1).split(","):
                tok = tok.strip()
                if tok:
                    denied.add(tok)
        for lint in SYSCALL_REQUIRED_LINTS:
            if lint not in denied:
                errors.append(
                    f"syscall-adapter-lints: `{rel_str}` must deny `{lint}` at module level"
                )
        for m in ALLOW_OR_EXPECT_ATTR_RE.finditer(code):
            body = m.group(1)
            for lint in SYSCALL_REQUIRED_LINTS:
                if re.search(rf"(?:^|[\s,(]){re.escape(lint)}(?:$|[\s,)=])", body):
                    lineno = code[: m.start()].count("\n") + 1
                    errors.append(
                        f"syscall-adapter-lints: `{rel_str}:{lineno}` must not override "
                        f"`{lint}` with allow/expect"
                    )
    return errors


def check_export_adapter_boundary(repo: pathlib.Path) -> list[str]:
    """Enforce that every non-`var`, non-`svc` function export in
    `kernel/export/defs/*.exp` targets `<subsys>::exports::<Fn>` (or `arch::`,
    `export::`, `syscall::`), and that zero `.exp`-exported `extern` function
    definitions exist in production interior files."""
    errors: list[str] = []
    defs_dir = repo / "kernel" / "export" / "defs"
    exported_fn_names: set[str] = set()
    if defs_dir.exists():
        for path in sorted(defs_dir.glob("*.exp")):
            rel_str = path.relative_to(repo).as_posix()
            for lineno, raw_line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                m = EXPORT_DEF_ENTRY_RE.match(raw_line)
                if not m:
                    continue
                kind = m.group("kind")
                sym = m.group("sym")
                rhs = m.group("rhs")
                if kind in ("var", "svc"):
                    continue
                exported_fn_names.add(sym)
                exported_fn_names.add(rhs.split("::")[-1])
                if not EXPORT_ALLOWED_TARGET_RE.match(rhs):
                    errors.append(
                        f"export-adapter-boundary: `{rel_str}:{lineno}` routes "
                        f"`{sym}` to `{rhs}` instead of `<subsys>::exports::<Fn>`"
                    )

    kernel_dir = repo / "kernel"
    if kernel_dir.exists() and exported_fn_names:
        for path in sorted(kernel_dir.rglob("*.rs")):
            rel_str = path.relative_to(repo).as_posix()
            if (
                is_selftest_file(rel_str)
                or is_export_boundary_file(rel_str)
                or rel_str.startswith(
                    ("kernel/arch/", "kernel/export/", "kernel/syscall/")
                )
            ):
                continue
            raw = path.read_text(encoding="utf-8")
            code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
            for m, _args, _brace, _end in iter_fn_defs(code):
                if m.group("extern") and m.group("name") in exported_fn_names:
                    lineno = code[: m.start()].count("\n") + 1
                    errors.append(
                        f"export-adapter-boundary: `{rel_str}:{lineno}` defines "
                        f"exported ABI fn `{m.group('name')}` outside `exports.rs`/`exports/`"
                    )
    return errors


def check_user_wrapper_confinement(repo: pathlib.Path) -> list[str]:
    """Confine `User*` / `KernelOnlyPtr` / `capture::Unsupported` syscall wrapper
    types to `kernel/syscall/` and `kernel/<subsys>/syscalls.rs` (excluding selftest)."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        if len(rel.parts) == 3 and rel.parts[2] == "syscalls.rs":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in USER_WRAPPER_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"user-wrapper-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/syscall/` and `kernel/<subsys>/syscalls.rs`"
            )
    return errors


def find_ddi_capture_files(repo: pathlib.Path) -> set[str]:
    """Return production `kernel/` files outside `kernel/syscall/` referencing `capture::ddi`."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        if is_export_boundary_file(rel_str):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        if DDI_CAPTURE_RE.search(code):
            found.add(rel_str)
    return found


def check_ddi_capture_confinement(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine `syscall::capture::ddi` usage in production `kernel/` to
    `ddi_capture_allowlist` in `tools/unsafe_ratchet.toml` (zero stale entries)."""
    errors: list[str] = []
    allow = set(ratchet.get("ddi_capture_allowlist", []))
    found = find_ddi_capture_files(repo)
    for item in sorted(found - allow):
        errors.append(
            f"ddi-capture-confinement: `{item}` references `capture::ddi` "
            "outside `ddi_capture_allowlist`"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"ddi-capture-confinement: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`ddi_capture_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def find_memory_user_files(repo: pathlib.Path) -> set[str]:
    """Return production `kernel/` files outside `kernel/syscall/` and
    `kernel/memory/user.rs` referencing `memory::user` (or `super::user`/`self::user`
    inside `kernel/memory/`)."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        if rel_str == "kernel/memory/user.rs":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        if MEMORY_USER_RE.search(code):
            found.add(rel_str)
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "memory" and MEMORY_USER_LOCAL_RE.search(code):
            found.add(rel_str)
    return found


def check_memory_user_confinement(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine direct `memory::user` usage in production `kernel/` to
    `kernel/memory/user.rs`, `kernel/syscall/`, and `memory_user_allowlist`
    in `tools/unsafe_ratchet.toml` (zero stale entries)."""
    errors: list[str] = []
    allow = set(ratchet.get("memory_user_allowlist", []))
    found = find_memory_user_files(repo)
    for item in sorted(found - allow):
        errors.append(
            f"memory-user-confinement: `{item}` references `memory::user` "
            "outside `kernel/syscall/`, `kernel/memory/user.rs`, and `memory_user_allowlist`"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"memory-user-confinement: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`memory_user_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def find_user_half_files(repo: pathlib.Path) -> set[str]:
    """Return production `kernel/` files outside `kernel/syscall/` referencing `UserHalf`."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        if USER_HALF_RE.search(code):
            found.add(rel_str)
    return found


def check_user_half_confinement(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine `syscall::capture::UserHalf` usage in production `kernel/` to
    `kernel/syscall/` and `user_half_allowlist` in `tools/unsafe_ratchet.toml`."""
    errors: list[str] = []
    allow = set(ratchet.get("user_half_allowlist", []))
    found = find_user_half_files(repo)
    for item in sorted(found - allow):
        errors.append(
            f"user-half-confinement: `{item}` references `UserHalf` "
            "outside `kernel/syscall/` and `user_half_allowlist`"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"user-half-confinement: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`user_half_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def find_requestor_fabrication_files(repo: pathlib.Path) -> set[str]:
    """Return production `kernel/` files outside `kernel/syscall/` that call
    `Requestor::kernel()` or `Requestor::from_mode()` outside `extern \"C\"` bodies."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        extern_spans = [
            (body_start, body_end + 1)
            for m, _args, body_start, body_end in iter_fn_defs(code)
            if m.group("extern") is not None
        ]
        interior = mask_spans(code, extern_spans)
        if REQUESTOR_FABRICATION_RE.search(interior):
            found.add(rel_str)
    return found


def check_requestor_fabrication_confinement(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine non-`extern` `Requestor::kernel()` / `Requestor::from_mode()`
    to `requestor_fabrication_allowlist` (zero stale entries), and forbid safe
    `pub`/`pub(crate)`/`pub(super)` `Requestor` forge wrappers (`Fn*(&Requestor)`
    or `-> Requestor`) outside `kernel/syscall/`."""
    errors: list[str] = []
    allow = set(ratchet.get("requestor_fabrication_allowlist", []))
    found = find_requestor_fabrication_files(repo)
    for item in sorted(found - allow):
        errors.append(
            f"requestor-fabrication-confinement: `{item}` calls `Requestor::kernel()` or "
            "`Requestor::from_mode()` outside an `extern` export and `requestor_fabrication_allowlist`"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"requestor-fabrication-confinement: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`requestor_fabrication_allowlist` (remove it to lock in the improvement)"
        )
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] == "syscall":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        rx = REQUESTOR_FORGE_FN_RE if rel_str in allow else REQUESTOR_FORGE_ANY_PUB_RE
        for m in rx.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"requestor-forge-gadget: `{rel_str}:{lineno}` exposes safe `pub` function "
                f"`{m.group('name')}` that wraps or returns `Requestor` outside `kernel/syscall/`"
            )
    return errors


def check_no_interior_svc_thunks(repo: pathlib.Path) -> list[str]:
    """Forbid production kernel code outside `kernel/syscall/` and `kernel/export/`
    from referencing `syscall::zw::`, `syscall::nt::`, `syscall::zw_export::`, or `syscall::nt_export::`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] in ("syscall", "export"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in INTERIOR_SVC_THUNK_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"interior-svc-thunk: `{rel_str}:{lineno}` references `{m.group(0)}` "
                "in production code (call the interior `&Requestor` entry point instead)"
            )
    return errors


def check_no_mode_escape_hatches(repo: pathlib.Path) -> list[str]:
    """Forbid deleted mode-lowering escape hatches and `lib::object::handles::Mode` outside `object/handle.rs`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel_str = path.relative_to(repo).as_posix()
        code = strip_comments_and_strings(path.read_text(encoding="utf-8"))
        for m in MODE_ESCAPE_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"mode-escape: `{rel_str}:{lineno}` uses forbidden mode escape `{m.group(0)}` "
                "(pass `&Requestor<'_>` or `PreviousMode` directly)"
            )
        if rel_str != "kernel/object/handle.rs":
            for m in HANDLE_MODE_TYPE_RE.finditer(code):
                lineno = code[: m.start()].count("\n") + 1
                errors.append(
                    f"mode-escape: `{rel_str}:{lineno}` references `{m.group(0)}` outside "
                    "`kernel/object/handle.rs` (pass `&Requestor<'_>` instead)"
                )
    return errors


def find_volatile_files(repo: pathlib.Path) -> set[str]:
    """Return production `kernel/` and `lib/` files outside `kernel/memory/io.rs`
    using raw `read_volatile` or `write_volatile`."""
    found: set[str] = set()
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel_str = path.relative_to(repo).as_posix()
            if is_selftest_file(rel_str) or rel_str == "kernel/memory/io.rs":
                continue
            raw = path.read_text(encoding="utf-8")
            code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
            if VOLATILE_OP_RE.search(code):
                found.add(rel_str)
    return found


def check_volatile_confinement(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine raw `read_volatile`/`write_volatile` to `kernel/memory/io.rs`
    and the monotonic zero-stale `volatile_allowlist`."""
    errors: list[str] = []
    allowed = set(ratchet.get("volatile_allowlist", []))
    actual = find_volatile_files(repo)
    for rel_str in sorted(actual - allowed):
        errors.append(
            f"volatile-confinement: `{rel_str}` uses raw `read_volatile`/`write_volatile` "
            "(use `Mmio`/`MmioRegion`/`KuserShared` instead)"
        )
    for stale in sorted(allowed - actual):
        errors.append(
            f"volatile-confinement: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`volatile_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def check_asm_confinement(repo: pathlib.Path) -> list[str]:
    """Forbid `asm!` / `global_asm!` in production `kernel/` and `lib/` outside `kernel/arch/`."""
    errors: list[str] = []
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo)
            rel_str = rel.as_posix()
            if is_selftest_file(rel_str):
                continue
            if len(rel.parts) >= 2 and rel.parts[0] == "kernel" and rel.parts[1] == "arch":
                continue
            raw = path.read_text(encoding="utf-8")
            code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
            for m in ASM_MACRO_RE.finditer(code):
                lineno = code[: m.start()].count("\n") + 1
                errors.append(
                    f"asm-confinement: `{rel_str}:{lineno}` uses `{m.group(0)}` "
                    "outside `kernel/arch/`"
                )
    return errors


def check_cfg_target_arch(repo: pathlib.Path) -> list[str]:
    """Forbid `cfg(target_arch)` / `cfg_attr` / `cfg!` in `kernel/` outside `arch/` and `selftest/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        if len(rel.parts) >= 2 and rel.parts[1] in ("arch", "selftest"):
            continue
        no_comments = strip_comments(path.read_text(encoding="utf-8"))
        for m in CFG_TARGET_ARCH_RE.finditer(no_comments):
            lineno = no_comments[: m.start()].count("\n") + 1
            errors.append(
                f"arch-cfg: `{rel.as_posix()}:{lineno}` uses `cfg(target_arch)` "
                "outside `kernel/arch/`"
            )
    return errors


def check_ob_ref_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `object::reference(...)` / `object::dereference(...)` calls to `kernel/object/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/object/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_OB_REF_DEREF_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"ob-ref-confinement: `{rel_str}:{lineno}` calls `{m.group(0).strip()}` "
                "outside `kernel/object/` (use RAII `ObRef` / `ObRef::new*` / `ObRef::adopt*` instead)"
            )
    return errors


def check_pool_free_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `pool::free(...)` calls to `kernel/memory/pool.rs` and `kernel/rt.rs`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str in RAW_POOL_FREE_ALLOWED_FILES:
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_POOL_FREE_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"pool-free-confinement: `{rel_str}:{lineno}` calls `pool::free(...)` "
                "(use `PoolBox`/`PoolBlock`/`PoolVec` instead)"
            )
    return errors


def check_pool_alloc_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `pool::{alloc,alloc_zeroed,alloc_with_tag,free_checked}` to `kernel/memory/pool.rs` and `kernel/rt.rs`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str in RAW_POOL_FREE_ALLOWED_FILES:
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_POOL_ALLOC_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"pool-alloc-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/memory/pool.rs` and `kernel/rt.rs` "
                "(use RAII `PoolBox`/`PoolBlock`/`PoolVec` instead)"
            )
    return errors


def check_frame_alloc_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `memory::{alloc_frames,alloc_frames_within,free_frames}` to `kernel/memory/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/memory/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_FRAME_ALLOC_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"frame-alloc-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/memory/` (use RAII `OwnedFrame`/`OwnedFrames` instead)"
            )
    return errors


def check_thread_current_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `kcore::thread::current()` calls to `kernel/kcore/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/kcore/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_THREAD_CURRENT_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"thread-current-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/kcore/` (use `CurrentThread`, `with_running_thread`, "
                "or `current_id` instead)"
            )
    return errors


def check_process_current_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `process::{current_ptr,current_thread_process}()` calls to `kernel/process/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/process/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_PROCESS_CURRENT_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"process-current-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/process/` (use `CurrentProcess`, `with_active_address_space`, "
                "`active_address_space_ref`, or `active_address_space_id` instead)"
            )
    return errors


def check_kernel_map_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `memory::map::{alloc_va,alloc_va_aligned,free_va,map,unmap}` to `kernel/memory/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/memory/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_KERNEL_MAP_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"kernel-map-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/memory/` (use RAII `KernelMapping` instead)"
            )
    return errors


def check_handle_open_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw-body `object::handle::{open,open_with,open_with_reason,open_in_reason,open_in_at}` to `kernel/object/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/object/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_HANDLE_OPEN_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"handle-open-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/object/` (use `KernelHandle::open` or `ObRef::open_handle_with_reason` instead)"
            )
    return errors


def check_resource_pushlock_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `executive::{resource,pushlock}` acquire/release helpers to `kernel/executive/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str.startswith("kernel/executive/"):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in RAW_RESOURCE_PUSHLOCK_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"resource-pushlock-confinement: `{rel_str}:{lineno}` references `{m.group(0).strip()}` "
                "outside `kernel/executive/` (use `ResourceGuard` or `PushLockExclusiveGuard` instead)"
            )
    return errors


def check_region_guard_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `{enter,leave}_{critical,guarded}_region` calls to `kcore`, `fsrtl/acquire.rs` SEH-undo callbacks, and `extern \"C\"` WDK export edges."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str) or rel_str in RAW_REGION_ALLOWED_FILES:
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        # Mask out `extern "..." fn` bodies (WDK export edges may return with a region held).
        extern_spans = [
            (body_start, body_end + 1)
            for m, _args, body_start, body_end in iter_fn_defs(code)
            if m.group("extern") is not None
        ]
        interior = mask_spans(code, extern_spans)
        for m in RAW_REGION_CALL_RE.finditer(interior):
            lineno = interior[: m.start()].count("\n") + 1
            errors.append(
                f"region-guard-confinement: `{rel_str}:{lineno}` calls `{m.group(0).strip()}` "
                "in interior code (use `CriticalRegionGuard::enter()` or `GuardedRegionGuard::enter()` instead)"
            )
    return errors


def check_arch_set_irql_confinement(repo: pathlib.Path) -> list[str]:
    """Confine raw `arch::set_irql` calls to `kernel/arch/`, `kernel/kcore/`, and fatal bugcheck (`kernel/debug/mod.rs`)."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        if len(rel.parts) >= 2 and rel.parts[1] in ("arch", "kcore"):
            continue
        if rel_str in ARCH_SET_IRQL_ALLOWED_FILES:
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in ARCH_SET_IRQL_RE.finditer(code):
            lineno = code[: m.start()].count("\n") + 1
            errors.append(
                f"set-irql-confinement: `{rel_str}:{lineno}` calls `set_irql(...)` "
                "outside `kernel/kcore/` (use `kcore::irql::raise_to` or `kcore::irql::at` instead)"
            )
    return errors


def find_transmute_fn_sites(repo: pathlib.Path) -> set[str]:
    """Find statement-scoped `transmute` calls outside `ke/seh.rs` and selftest."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if rel_str == "kernel/kcore/seh.rs" or is_selftest_file(rel_str):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        fn_spans = [
            (m.group("name"), brace, body_end)
            for m, _args, brace, body_end in iter_fn_defs(code)
        ]
        for m in TRANSMUTE_RE.finditer(code):
            start = m.start()
            bdepth = 0
            while start > 0:
                ch = code[start - 1]
                if ch in ")]":
                    bdepth += 1
                elif ch in "([":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0 and ch in ";{}":
                    break
                start -= 1
            end = m.end()
            bdepth = 0
            while end < len(code):
                ch = code[end]
                if ch in "([":
                    bdepth += 1
                elif ch in ")]":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0 and ch in ";{}":
                    break
                end += 1
            stmt = code[start:end]
            if NON_FN_TRANSMUTE_RE.search(stmt):
                continue
            # Attribute to the innermost enclosing function span.
            enclosing = [
                (body_end - brace, name)
                for name, brace, body_end in fn_spans
                if brace <= m.start() <= body_end
            ]
            fn_name = min(enclosing)[1] if enclosing else "<module>"
            found.add(f"{rel_str}::{fn_name}")
    return found


def find_io_raw_deref_files(repo: pathlib.Path) -> set[str]:
    """Find `kernel/io/` files outside the view modules that directly deref IRP/StackLoc/Device fields."""
    found: set[str] = set()
    io_dir = repo / "kernel" / "io"
    if not io_dir.exists():
        return found
    for path in sorted(io_dir.rglob("*.rs")):
        rel_str = path.relative_to(repo).as_posix()
        if rel_str in IO_VIEW_MODULES or is_selftest_file(rel_str):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        if IO_RAW_DEREF_RE.search(code):
            found.add(rel_str)
    return found


def check_io_raw_derefs(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Confine raw IRP/StackLoc/Device field derefs in `kernel/io/` to `irp.rs` and `device.rs`."""
    errors: list[str] = []
    allow = set(ratchet.get("io_raw_deref_allowlist", []))
    found = find_io_raw_deref_files(repo)
    for item in sorted(found - allow):
        errors.append(
            f"io-view: `{item}` directly dereferences raw IRP/StackLoc/Device fields "
            "(use role-typed views `DrvIrp`, `StackLoc`, `DevPtr`)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"io-view: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`io_raw_deref_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def check_transmute_extern_fn(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Forbid new fn-pointer/alias transmutes outside `ke/seh.rs`, selftest, and allowlist."""
    errors: list[str] = []
    allow = set(ratchet.get("transmute_allowlist", []))
    found = find_transmute_fn_sites(repo)
    for item in sorted(found - allow):
        errors.append(
            f"driver-fn: `{item}` uses `transmute` outside `kernel/kcore/seh.rs` "
            "(use `DriverFn` / `seh::call`)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"driver-fn: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`transmute_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def find_s1_candidates(repo: pathlib.Path) -> set[str]:
    """Find non-`unsafe` functions (any visibility, including `extern`) dereferencing/forwarding raw pointers or casting `usize` params to pointers."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if is_selftest_file(rel_str):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m, args, brace, body_end in iter_fn_defs(code):
            if m.group("unsafe"):
                continue
            fn_name = m.group("name")
            body = code[brace : body_end + 1]
            ublocks = extract_unsafe_blocks(body)
            if not ublocks:
                continue
            ubody = "\n".join(ublocks)
            for name, ty in split_params(args):
                if name == "_":
                    continue
                if RAW_PTR_TYPE_RE.search(ty):
                    cleaned = re.sub(
                        rf"\b{re.escape(name)}\s*\.\s*(?:addr|is_null)\s*\(\s*\)",
                        "",
                        ubody,
                    )
                    cleaned = re.sub(rf"\b{re.escape(name)}\s+as\s+usize\b", "", cleaned)
                    if re.search(rf"\b{re.escape(name)}\b", cleaned):
                        found.add(f"{rel_str}::{fn_name}")
                        break
                elif re.match(r"^(?:usize|u64)$", ty):
                    if re.search(
                        rf"(?:with_exposed_provenance|without_provenance)[^;]*\b{re.escape(name)}\b"
                        rf"|\b{re.escape(name)}\s+as\s+\*(?:const|mut)\b",
                        body,
                        re.DOTALL,
                    ):
                        found.add(f"{rel_str}::{fn_name}")
                        break
    return found


def check_s1_shape(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Enforce zero new S1-shape functions and zero stale allowlist entries."""
    errors: list[str] = []
    allow = set(ratchet.get("s1_allowlist", []))
    found = find_s1_candidates(repo)
    for item in sorted(found - allow):
        errors.append(
            f"s1-shape: `{item}` is a safe fn that uses a raw pointer or "
            "integer-as-pointer parameter in `unsafe` (mark `unsafe fn` or convert to a safe owner)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"s1-shape: stale entry `{stale}` in tools/unsafe_ratchet.toml `s1_allowlist` "
            "(remove it to lock in the improvement)"
        )
    return errors


def _leading_header_lines(raw_lines: list[str], def_lineno: int) -> list[str]:
    """Collect contiguous comment (`//`, `///`) and `#[...]` attribute lines directly above `def_lineno`."""
    header: list[str] = []
    k = def_lineno - 1
    attr_depth = 0
    while k >= 0:
        s = raw_lines[k].strip()
        if attr_depth > 0:
            header.append(s)
            attr_depth += s.count("]") - s.count("[")
            if attr_depth <= 0:
                attr_depth = 0
            k -= 1
            continue
        if s.startswith("//"):
            header.append(s)
            k -= 1
            continue
        if s.startswith("#["):
            header.append(s)
            k -= 1
            continue
        if s.endswith("]"):
            header.append(s)
            attr_depth = s.count("]") - s.count("[")
            k -= 1
            continue
        break
    return header


def _find_atomic_tag(raw_lines: list[str], def_lineno: int) -> re.Match[str] | None:
    """Return the `// ATOMIC(...):` tag match in the contiguous header directly above `def_lineno`."""
    for line in _leading_header_lines(raw_lines, def_lineno):
        m = ATOMIC_TAG_RE.search(line)
        if m is not None:
            return m
    return None


def _locking_headings(repo: pathlib.Path) -> set[str] | None:
    """Return the set of Markdown headings in `doc/LOCKING.md`, or `None` if missing."""
    locking_md = repo / "doc" / "LOCKING.md"
    if not locking_md.exists():
        return None
    return {m.group(1).strip() for m in MD_HEADING_RE.finditer(locking_md.read_text(encoding="utf-8"))}


def _mask_use_stmts(code: str) -> str:
    """Replace `use ...;` statements with spaces while preserving line numbers."""
    spans = [(m.start(), m.end()) for m in USE_STMT_RE.finditer(code)]
    return mask_spans(code, spans)


def _is_write_only_static(code: str, name: str, decl_pos: int) -> bool:
    """Return True if every non-declaration use of `name` in `code` is a write-only statement."""
    store_re = re.compile(
        rf"^(?:let\s+_\s*=\s*)?{re.escape(name)}\s*(?:\[[^\]]*\]\s*)?\.\s*store\s*\(.*\)\s*[;,]?\s*$",
        re.DOTALL,
    )
    discarded_rmw_re = re.compile(
        rf"^(?:let\s+_\s*=\s*)?{re.escape(name)}\s*(?:\[[^\]]*\]\s*)?\.\s*"
        r"(?:swap|fetch_add|fetch_sub|fetch_or|fetch_and|fetch_xor|fetch_max|fetch_min)\s*\(.*\)\s*;\s*$",
        re.DOTALL,
    )
    name_re = re.compile(rf"\b{re.escape(name)}\b")
    n = len(code)
    for u in name_re.finditer(code):
        if u.start() == decl_pos:
            continue
        # Scan backward to statement/arm start, respecting balanced delimiters.
        start = u.start()
        depth = 0
        while start > 0:
            ch = code[start - 1]
            if ch in ")]}":
                depth += 1
            elif ch in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0:
                if ch in ";,":
                    break
                if ch == ">" and start >= 2 and code[start - 2] == "=":
                    break
            start -= 1
        # Scan forward to statement/arm end, respecting balanced delimiters.
        end = u.end()
        depth = 0
        while end < n:
            ch = code[end]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and ch in ";,":
                end += 1
                break
            end += 1
        stmt = code[start:end].strip()
        if not (store_re.match(stmt) or discarded_rmw_re.match(stmt)):
            return False
    return True


def check_atomics(repo: pathlib.Path) -> list[str]:
    """Enforce `doc/LOCKING.md` Atomics Rule: tags, protocol headings, ABI scope, zero write-only statics, and SeqCst partner comments."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors

    headings = _locking_headings(repo)

    for path in sorted(kernel_dir.rglob("*.rs")):
        rel_str = path.relative_to(repo).as_posix()
        if is_selftest_file(rel_str):
            continue
        raw = path.read_text(encoding="utf-8")
        full_code = strip_comments_and_strings(raw)
        spans = find_cfg_test_spans(raw, full_code)
        code = mask_spans(full_code, spans)
        prod_raw = mask_spans(raw, spans)
        raw_lines = prod_raw.splitlines()

        for m in ATOMIC_DECL_RE.finditer(code):
            ln0 = code[: m.start()].count("\n")
            lineno = ln0 + 1
            name = m.group("sname") or m.group("fname") or m.group("tname")
            is_static = bool(m.group("static"))
            is_pub = m.group("vis") == "pub"
            header = _leading_header_lines(raw_lines, ln0)
            tag = _find_atomic_tag(raw_lines, ln0)
            if tag is None:
                errors.append(
                    f"atomic-tag: `{rel_str}:{lineno}` declaration `{name}` lacks an "
                    "`// ATOMIC(abi|lock|protocol(<Heading>)|stat): <reason>` tag"
                )
            else:
                cls = tag.group("cls")
                if cls == "abi":
                    is_no_mangle = any(
                        re.match(r"^#\[\s*(?:unsafe\s*\(\s*)?no_mangle\s*\)?\s*\]", h)
                        for h in header
                    )
                    if not (
                        rel_str.startswith("kernel/arch/")
                        or rel_str in ATOMIC_ABI_ALLOWED_FILES
                        or (is_static and (is_pub or is_no_mangle))
                    ):
                        errors.append(
                            f"atomic-abi: `{rel_str}:{lineno}` `{name}` uses `ATOMIC(abi)` "
                            "outside allowed ABI paths/exports"
                        )
                elif tag.group("proto") is not None:
                    proto_heading = tag.group("proto").strip()
                    if headings is None:
                        errors.append(
                            f"atomic-protocol: `{rel_str}:{lineno}` `{name}` references "
                            f"`protocol({proto_heading})` but `doc/LOCKING.md` is missing"
                        )
                    elif proto_heading not in headings:
                        errors.append(
                            f"atomic-protocol: `{rel_str}:{lineno}` `{name}` references unknown "
                            f"`doc/LOCKING.md` heading `{proto_heading}`"
                        )
            if is_static and not bool(m.group("vis")):
                if _is_write_only_static(code, name, m.start("sname")):
                    errors.append(
                        f"atomic-write-only: `{rel_str}:{lineno}` private static `{name}` "
                        "is never read in production code (delete or gate behind selftest)"
                    )

        code_no_use = _mask_use_stmts(code)
        for sm in SEQCST_RE.finditer(code_no_use):
            ln0 = code_no_use[: sm.start()].count("\n")
            lo = max(0, ln0 - 6)
            window = raw_lines[lo : ln0 + 1]
            if not any(SEQCST_PARTNER_RE.search(line) for line in window):
                errors.append(
                    f"atomic-seqcst: `{rel_str}:{ln0 + 1}` `SeqCst` lacks a nearby "
                    "comment naming its partner (`pairs with ...` or `full-barrier ABI`)"
                )

    return errors


def infer_tcb_category(rel_str: str) -> str:
    """Default TCB category for a production file containing `unsafe` or asm."""
    if is_export_boundary_file(rel_str) or rel_str.startswith("kernel/export/"):
        return "export-boundary"
    if rel_str.startswith("kernel/syscall/"):
        return "syscall-boundary"
    if rel_str.startswith("kernel/arch/") or rel_str in (
        "kernel/main.rs",
        "kernel/memory/io.rs",
        "kernel/hal/acpi.rs",
        "kernel/hal/dma.rs",
        "kernel/hal/interrupt.rs",
        "kernel/hal/pci.rs",
        "kernel/hal/platform.rs",
        "kernel/hal/pm.rs",
        "kernel/hal/target.rs",
    ):
        return "arch-hw"
    if rel_str in (
        "kernel/foreign.rs",
        "kernel/io/irp.rs",
        "kernel/io/device.rs",
        "kernel/object/object.rs",
        "lib/object/descriptors.rs",
        "lib/pod/lib.rs",
    ):
        return "abi-view"
    if rel_str.startswith("kernel/memory/") or rel_str in (
        "kernel/rt.rs",
        "kernel/rtl/heap.rs",
        "kernel/executive/lookaside.rs",
        "lib/memory/heap.rs",
    ):
        return "mm-alloc"
    if rel_str in (
        "lib/kcore/mod.rs",
        "kernel/executive/pushlock.rs",
        "kernel/executive/resource.rs",
        "kernel/executive/rundown.rs",
        "kernel/executive/slist.rs",
        "kernel/executive/spinlock.rs",
        "kernel/rtl/once.rs",
        "kernel/rtl/resource.rs",
    ) or (
        rel_str.startswith("kernel/kcore/")
        and rel_str not in ("kernel/kcore/entropy.rs", "kernel/kcore/mod.rs")
    ):
        return "sync-seh"
    return "foreign-abi"


def format_tcb_manifest(
    tcb_files: set[str],
    existing_categories: dict[str, str] | None = None,
) -> str:
    """Render categorized `tools/unsafe_tcb.txt` from current measurements."""
    existing = existing_categories or {}
    lines = [
        "# Categorized trusted-base manifest for `tools/unsafe_audit_gate.py` (doc/BOUNDARIES.md Rule 10).",
        "# Every production `.rs` file in `kernel/` (non-selftest) and `lib/` containing",
        "# `unsafe` or inline assembly must appear here with its category:",
        "#   arch-hw | export-boundary | syscall-boundary | mm-alloc | sync-seh | abi-view | foreign-abi",
        "",
    ]
    for path in sorted(tcb_files):
        cat = existing.get(path) or infer_tcb_category(path)
        lines.append(f"{path}  # {cat}")
    lines.append("")
    return "\n".join(lines)


def format_ratchet_toml(
    s1_items: set[str],
    transmute_items: set[str],
    io_raw_deref_items: set[str] | None = None,
    ddi_capture_items: set[str] | None = None,
    memory_user_items: set[str] | None = None,
    user_half_items: set[str] | None = None,
    requestor_fabrication_items: set[str] | None = None,
    volatile_items: set[str] | None = None,
) -> str:
    """Render boundary allowlists in `tools/unsafe_ratchet.toml` (monotonic, zero-stale)."""
    lines = [
        "# Monotonic zero-stale boundary allowlists for `tools/unsafe_audit_gate.py` (doc/BOUNDARIES.md).",
        "# Zero-locked structural invariants are enforced unconditionally in the gate script.",
        "# Regenerate only to shrink allowlists (`python3 tools/unsafe_audit_gate.py --write-ratchet`).",
        "",
    ]
    for key, items in (
        ("s1_allowlist", s1_items),
        ("transmute_allowlist", transmute_items),
        ("io_raw_deref_allowlist", io_raw_deref_items),
        ("ddi_capture_allowlist", ddi_capture_items),
        ("memory_user_allowlist", memory_user_items),
        ("user_half_allowlist", user_half_items),
        ("requestor_fabrication_allowlist", requestor_fabrication_items),
        ("volatile_allowlist", volatile_items),
    ):
        lines.append(f"{key} = [")
        for item in sorted(items or ()):
            lines.append(f'    "{item}",')
        lines.append("]")
        lines.append("")
    return "\n".join(lines)


def run_all_checks(
    repo: pathlib.Path,
    ratchet_path: pathlib.Path,
    tcb_path: pathlib.Path | None = None,
    base_ref: str | None = None,
) -> tuple[list[str], list[str]]:
    """Run all unsafe-audit checks against `repo`."""
    ratchet = tomllib.loads(ratchet_path.read_text(encoding="utf-8"))
    prod_measured, selftest_measured = measure_metrics(repo)
    errors: list[str] = []
    notes: list[str] = []

    errors.extend(check_ratchet_schema(ratchet))
    errors.extend(check_zero_invariants(prod_measured, selftest_measured))
    tcb_file = tcb_path or (repo / "tools" / "unsafe_tcb.txt")
    head_tcb: dict[str, str] | None = None
    if tcb_file.exists():
        head_tcb, _fmt_errs = load_tcb_manifest_entries(
            tcb_file.read_text(encoding="utf-8")
        )
        errors.extend(check_tcb_manifest(repo, tcb_file))
    else:
        errors.append(f"tcb-manifest: missing `{tcb_file.as_posix()}`")
    if base_ref:
        base_toml_txt = _git_show(repo, base_ref, "tools/unsafe_ratchet.toml")
        if base_toml_txt is None:
            errors.append(
                f"ratchet-base: could not read `tools/unsafe_ratchet.toml` at `{base_ref}`"
            )
        else:
            base_ratchet = tomllib.loads(base_toml_txt)
            base_tcb_txt = _git_show(repo, base_ref, "tools/unsafe_tcb.txt")
            base_tcb = (
                load_tcb_manifest_text(base_tcb_txt)
                if base_tcb_txt is not None
                else None
            )
            errors.extend(
                check_ratchet_vs_base(ratchet, base_ratchet, head_tcb, base_tcb)
            )
    errors.extend(check_zero_unsafe_deny(repo))
    errors.extend(check_cfg_target_arch(repo))
    errors.extend(check_volatile_confinement(repo, ratchet))
    errors.extend(check_asm_confinement(repo))
    errors.extend(check_arch_set_irql_confinement(repo))
    errors.extend(check_region_guard_confinement(repo))
    errors.extend(check_pool_free_confinement(repo))
    errors.extend(check_pool_alloc_confinement(repo))
    errors.extend(check_frame_alloc_confinement(repo))
    errors.extend(check_thread_current_confinement(repo))
    errors.extend(check_process_current_confinement(repo))
    errors.extend(check_kernel_map_confinement(repo))
    errors.extend(check_handle_open_confinement(repo))
    errors.extend(check_resource_pushlock_confinement(repo))
    errors.extend(check_ob_ref_confinement(repo))
    errors.extend(check_syscall_adapter_boundary(repo))
    errors.extend(check_export_adapter_boundary(repo))
    errors.extend(check_user_wrapper_confinement(repo))
    errors.extend(check_ddi_capture_confinement(repo, ratchet))
    errors.extend(check_memory_user_confinement(repo, ratchet))
    errors.extend(check_user_half_confinement(repo, ratchet))
    errors.extend(check_requestor_fabrication_confinement(repo, ratchet))
    errors.extend(check_no_interior_svc_thunks(repo))
    errors.extend(check_no_mode_escape_hatches(repo))
    errors.extend(check_review_id_tags(repo))
    errors.extend(check_transmute_extern_fn(repo, ratchet))
    errors.extend(check_io_raw_derefs(repo, ratchet))
    errors.extend(check_s1_shape(repo, ratchet))
    errors.extend(check_atomics(repo))
    return errors, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root (defaults to parent of tools/)",
    )
    parser.add_argument(
        "--ratchet",
        type=pathlib.Path,
        default=None,
        help="Path to unsafe_ratchet.toml",
    )
    parser.add_argument(
        "--tcb",
        type=pathlib.Path,
        default=None,
        help="Path to unsafe_tcb.txt",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Optional git ref; fail if any ceiling or allowlist grew over base",
    )
    parser.add_argument(
        "--print-ratchet",
        action="store_true",
        help="Print current metrics as TOML to stdout and exit",
    )
    parser.add_argument(
        "--write-ratchet",
        action="store_true",
        help="Overwrite tools/unsafe_ratchet.toml with current exact metrics",
    )
    parser.add_argument(
        "--print-tcb",
        action="store_true",
        help="Print current TCB file manifest to stdout and exit",
    )
    parser.add_argument(
        "--write-tcb",
        action="store_true",
        help="Overwrite tools/unsafe_tcb.txt with current TCB manifest",
    )
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    ratchet_path = args.ratchet or (repo / "tools" / "unsafe_ratchet.toml")
    tcb_path = args.tcb or (repo / "tools" / "unsafe_tcb.txt")

    if args.print_tcb or args.write_tcb:
        existing_cats: dict[str, str] = {}
        if tcb_path.exists():
            existing_cats, _ = load_tcb_manifest_entries(
                tcb_path.read_text(encoding="utf-8")
            )
        rendered = format_tcb_manifest(find_tcb_files(repo), existing_cats)
        if args.write_tcb:
            tcb_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        if not (args.print_ratchet or args.write_ratchet):
            return 0

    if args.print_ratchet or args.write_ratchet:
        s1_items = find_s1_candidates(repo)
        transmute_items = find_transmute_fn_sites(repo)
        io_raw_deref_items = find_io_raw_deref_files(repo)
        ddi_capture_items = find_ddi_capture_files(repo)
        memory_user_items = find_memory_user_files(repo)
        user_half_items = find_user_half_files(repo)
        requestor_fabrication_items = find_requestor_fabrication_files(repo)
        volatile_items = find_volatile_files(repo)
        rendered = format_ratchet_toml(
            s1_items,
            transmute_items,
            io_raw_deref_items,
            ddi_capture_items,
            memory_user_items,
            user_half_items,
            requestor_fabrication_items,
            volatile_items,
        )
        if args.write_ratchet:
            ratchet_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    errors, notes = run_all_checks(repo, ratchet_path, tcb_path, base_ref=args.base)
    for note in notes:
        print(note)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"unsafe-audit-gate: FAILED ({len(errors)} violation(s))",
            file=sys.stderr,
        )
        return 1
    print("unsafe-audit-gate: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
