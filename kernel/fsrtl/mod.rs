//! The file-system runtime library: what the kernel does for file
//! systems. Here, the header at the front of each stream's control
//! block (`FSRTL_ADVANCED_FCB_HEADER`).
//!
//! The header is the file system's memory, set up by code compiled into
//! the driver; NK reads and writes it through raw pointers, under the
//! lock the header itself carries.

#![allow(non_snake_case)]

pub(crate) mod acquire;
pub(crate) mod context;
pub(crate) mod device;
pub(crate) mod ecp;
pub(crate) mod eof;
pub(crate) mod exports;
pub(crate) mod fastio;
pub(crate) mod lock;
pub(crate) mod mcb;
pub(crate) mod notify;
pub(crate) mod oplock;
pub(crate) mod overflow;
pub(crate) mod tunnel;
pub(crate) mod volume;

use crate::lib::fsrtl::tunnel::Limits;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Whether a short name's extension of more than three characters ends
/// in `~` (`RtlGenerate8dot3Name`): Windows' `FsRtlSafeExtensions`, true
/// unless the registry's `Win95TruncatedExtensions` says otherwise.
// ATOMIC(stat): FsRtlSafeExtensions configuration flag
static SAFE_EXTENSIONS: AtomicBool = AtomicBool::new(true);

/// The key Windows reads the file systems' compatibility values from.
const FILE_SYSTEM: &str = "Machine\\System\\CurrentControlSet\\Control\\FileSystem";

/// Read what the runtime library's behaviour depends on from the
/// registry, as `FsRtlInitSystem` does: `Win95TruncatedExtensions`,
/// whose first four bytes, whatever the value's type, turn safe
/// extensions off when they are not zero.
pub(crate) fn init() {
    if value("Win95TruncatedExtensions").is_some_and(|v| v != 0) {
        SAFE_EXTENSIONS.store(false, Ordering::Relaxed);
    }
    if let Some(entries) = value("MaximumTunnelEntries") {
        TUNNEL_ENTRIES.store(entries, Ordering::Relaxed);
    }
    if let Some(age) = value("MaximumTunnelEntryAgeInSeconds") {
        TUNNEL_AGE.store(age, Ordering::Relaxed);
    }
}

/// The first four bytes of a value of the file systems' key, whatever
/// its type, as Windows reads them.
fn value(name: &str) -> Option<u32> {
    let (_, data) = crate::registry::read(FILE_SYSTEM, name).ok()?;
    Some(u32::from_le_bytes(*data.first_chunk::<4>()?))
}

/// How many entries a tunnel cache keeps (Windows' `TunnelMaxEntries`,
/// 256 unless the registry says otherwise).
// ATOMIC(stat): TunnelMaxEntries configuration knob
static TUNNEL_ENTRIES: AtomicU32 = AtomicU32::new(256);
/// How many seconds an entry is kept (15 unless the registry says
/// otherwise).
// ATOMIC(stat): TunnelMaxAge configuration knob
static TUNNEL_AGE: AtomicU32 = AtomicU32::new(15);

/// The tunnel caches' limits.
pub(crate) fn limits() -> Limits {
    Limits::from_registry(
        TUNNEL_AGE.load(Ordering::Relaxed),
        TUNNEL_ENTRIES.load(Ordering::Relaxed),
    )
}

/// [`SAFE_EXTENSIONS`].
pub(crate) fn safe_extensions() -> bool {
    SAFE_EXTENSIONS.load(Ordering::Relaxed)
}

use crate::executive::pushlock;
use crate::kcore::mutex;

/// The pool tag of the block a nesting-level request writes back to.
const TAG_NESTING: u32 = u32::from_le_bytes(*b"FsNe");
use nk_ntabi::fsrtl::*;

/// Free an executive pool block previously allocated by `pool::alloc*`,
/// bugchecking on double-free or corruption.
///
/// # Safety
/// `block` came from `crate::memory::pool::alloc*` and is no longer referenced.
pub(super) unsafe fn free_pool(block: *mut u8) {
    // SAFETY: caller transfers sole ownership of a live executive pool block.
    crate::memory::pool::PoolBlock::free_or_bugcheck(unsafe {
        crate::memory::pool::PoolBlock::adopt(block)
    });
}

/// Which lock a stream header's `FilterContexts` uses, captured on acquisition
/// so release always matches even if a driver mutates header fields.
enum ContextLock<'a> {
    PushLock {
        _guard: pushlock::PushLockExclusiveGuard<'a>,
    },
    FastMutex {
        _guard: mutex::FastMutexGuard,
    },
}

/// RAII guard for an `FSRTL_ADVANCED_FCB_HEADER`'s `FilterContexts` lock.
#[must_use]
pub(super) struct ContextLockGuard<'a> {
    _lock: ContextLock<'a>,
}

impl<'a> ContextLockGuard<'a> {
    /// Take the lock that guards `header`'s `FilterContexts`: its push lock
    /// inside a critical region for V1+ headers, or the file system's fast
    /// mutex for V0 headers.
    ///
    /// # Safety
    /// `header` is an initialized advanced FCB header outliving `'a`, at or
    /// below `APC_LEVEL`.
    pub(super) unsafe fn acquire(header: *mut FSRTL_ADVANCED_FCB_HEADER) -> Self {
        // SAFETY: `header` is an initialized advanced FCB header at `<= APC_LEVEL`.
        let version = fcb_header_version(unsafe { (*header).Common.ReservedAndVersion });
        if version >= FSRTL_FCB_HEADER_V1 {
            let pl = header
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(FSRTL_ADVANCED_FCB_HEADER, PushLock))
                .cast::<nk_ntabi::ex::EX_PUSH_LOCK>();
            // SAFETY: `pl` is `header.PushLock` and outlives `'a`.
            let guard = pushlock::PushLockExclusiveGuard::acquire(unsafe { &*pl });
            Self {
                _lock: ContextLock::PushLock { _guard: guard },
            }
        } else {
            // SAFETY: `header` is an initialized V0 advanced FCB header with a live `FastMutex`.
            let fm = unsafe { (*header).FastMutex };
            // SAFETY: `fm` is the initialized `FAST_MUTEX` of `header` at `<= APC_LEVEL`.
            let guard = unsafe { mutex::FastMutexGuard::acquire(fm) };
            Self {
                _lock: ContextLock::FastMutex { _guard: guard },
            }
        }
    }
}

/// The control code `FsRtlGetVirtualDiskNestingLevel` asks a disk with
/// (storage family, function 0x464). A virtual disk answers how deep it
/// is nested; any other disk refuses it.
const IOCTL_STORAGE_GET_NESTING: u32 = 0x002D_1190;

/// Read `PEB->Ldr->InLoadOrderModuleList` from a user-mode PEB address `peb`.
pub(crate) fn loader_list_from_peb(peb: usize) -> *mut nk_ntabi::ke::LIST_ENTRY {
    if peb == 0 {
        return core::ptr::null_mut();
    }
    // `PEB.Ldr` is at offset +0x18; `PEB_LDR_DATA.InLoadOrderModuleList` is at +0x10.
    let Some(ldr_va) = peb.checked_add(0x18) else {
        return core::ptr::null_mut();
    };
    let Ok(ldr) = crate::syscall::capture::UserHalf::new()
        .user_in::<usize>(ldr_va)
        .read()
    else {
        return core::ptr::null_mut();
    };
    if ldr == 0 {
        return core::ptr::null_mut();
    }
    let Some(list_va) = ldr.checked_add(0x10) else {
        return core::ptr::null_mut();
    };
    if !crate::memory::is_user_range(list_va, core::mem::size_of::<nk_ntabi::ke::LIST_ENTRY>()) {
        return core::ptr::null_mut();
    }
    core::ptr::with_exposed_provenance_mut::<nk_ntabi::ke::LIST_ENTRY>(list_va)
}

#[cfg(feature = "selftest")]
/// Returns whether `mup.sys` has registered its UNC callback table.
pub(crate) fn mup_calls_registered() -> bool {
    crate::testhooks::mup_calls_registered()
}

/// Pool tag for UNC provider handles (`FsRtlRegisterUncProviderEx2`).
const TAG_UNC_REG: u32 = u32::from_le_bytes(*b"FsUn");

struct UncReg {
    dev: Option<crate::object::object::ObRef<nk_ntabi::io::DEVICE_OBJECT>>,
    path: alloc::vec::Vec<u16>,
}
