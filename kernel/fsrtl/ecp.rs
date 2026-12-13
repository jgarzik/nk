//! Extra Create Parameter (ECP) lists and entries (`FsRtl*ExtraCreateParameter*`).
//!
//! Each ECP context returned to a driver sits immediately after an internal
//! 16-byte-aligned [`EcpHeader`] within one pool allocation. An [`ECP_LIST`]
//! chains entries through [`EcpHeader::list_entry`].

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::memory::pool;
pub(super) use core::ffi::c_void;
pub(super) use core::mem::offset_of;
pub(super) use nk_ntabi::ex::GUID;
pub(super) use nk_ntabi::fsrtl::ECP_LIST;
pub(super) use nk_ntabi::ke::LIST_ENTRY;
pub(super) use nk_ntabi::status::*;

pub(super) const TAG_ECP: u32 = u32::from_le_bytes(*b"FsEp");
pub(super) const ECP_LIST_SIGNATURE: u32 = u32::from_le_bytes(*b"LpcE");
pub(super) const ECP_HEADER_SIGNATURE: u32 = u32::from_le_bytes(*b"HpcE");

pub(super) const ECP_FLAG_ACKNOWLEDGED: u32 = 0x1;
pub(super) const ECP_FLAG_USER_MODE: u32 = 0x2;
pub(super) const ECP_FLAG_INSERTED: u32 = 0x4;
/// Caller-allocated (e.g. stack-backed) ECP initialized via
/// `FsRtlInitializeExtraCreateParameter`; must not be passed to `pool::free`.
pub(super) const ECP_FLAG_CALLER_OWNED: u32 = 0x8000_0000;

/// `IRP_CREATE_OPERATION` in `IRP.Flags`.
pub(super) const IRP_CREATE_OPERATION: u32 = 0x80;

/// `FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL`.
pub(super) const FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL: u32 = 0x2;

/// `PFSRTL_EXTRA_CREATE_PARAMETER_CLEANUP_CALLBACK`.
pub(crate) type EcpCleanupCallback = unsafe extern "C" fn(*mut c_void, *const GUID);

/// Internal header (`0x48` bytes, matching Win10 `ntoskrnl.exe` `ECP_HEADER`
/// layout) placed directly before every ECP context buffer.
#[repr(C)]
pub(crate) struct EcpHeader {
    pub(super) signature: u32,
    pub(super) _pad0: u32,
    pub(super) list_entry: LIST_ENTRY,
    pub(super) ecp_type: GUID,
    pub(super) cleanup: Option<EcpCleanupCallback>,
    pub(super) flags: u32,
    pub(super) size: u32,
    pub(super) list_allocated_from: *mut c_void,
    pub(super) reserved: *mut c_void,
}

const _: () = assert!(size_of::<EcpHeader>() == 0x48);
const _: () = assert!(offset_of!(EcpHeader, list_entry) == 0x08);
const _: () = assert!(offset_of!(EcpHeader, ecp_type) == 0x18);
const _: () = assert!(offset_of!(EcpHeader, cleanup) == 0x28);
const _: () = assert!(offset_of!(EcpHeader, flags) == 0x30);
const _: () = assert!(offset_of!(EcpHeader, size) == 0x34);
const _: () = assert!(offset_of!(EcpHeader, list_allocated_from) == 0x38);

/// Convert a driver-visible ECP context pointer back to its [`EcpHeader`],
/// verifying `ECP_HEADER_SIGNATURE`.
///
/// # Safety
/// `ctx` is a non-null ECP context pointer allocated or initialized by FsRtl.
pub(super) unsafe fn header_of(ctx: *const c_void) -> *mut EcpHeader {
    let hdr = ctx
        .cast::<u8>()
        .wrapping_sub(size_of::<EcpHeader>())
        .cast::<EcpHeader>()
        .cast_mut();
    // SAFETY: `ctx` is an FsRtl-allocated ECP context immediately preceded by `EcpHeader`.
    let sig = unsafe { (*hdr).signature };
    if sig != ECP_HEADER_SIGNATURE {
        crate::debug::bugcheck(format_args!(
            "fsrtl::ecp: invalid EcpHeader signature {sig:#x} for context {ctx:p}"
        ));
    }
    hdr
}

/// Validate `ECP_LIST_SIGNATURE` on an `ECP_LIST`.
pub(super) fn validate_ecp_list(sig: u32, addr: usize) {
    if sig != ECP_LIST_SIGNATURE {
        crate::debug::bugcheck(format_args!(
            "fsrtl::ecp: invalid ECP_LIST signature {sig:#x} at {addr:#x}"
        ));
    }
}

/// Convert an [`EcpHeader`] to its driver-visible ECP context pointer.
macro_rules! context_of {
    ($hdr:expr) => {{
        let hdr: *mut EcpHeader = $hdr;
        hdr.cast::<u8>()
            .wrapping_add(size_of::<EcpHeader>())
            .cast::<c_void>()
    }};
}
pub(super) use context_of;

/// Convert a `LIST_ENTRY` pointer back to its owning [`EcpHeader`].
macro_rules! header_from_link {
    ($link:expr) => {{
        let link: *mut LIST_ENTRY = $link;
        link.cast::<u8>()
            .wrapping_sub(offset_of!(EcpHeader, list_entry))
            .cast::<EcpHeader>()
    }};
}
pub(super) use header_from_link;

pub(super) fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.Data1 == b.Data1 && a.Data2 == b.Data2 && a.Data3 == b.Data3 && a.Data4 == b.Data4
}

/// Allocate and initialize an ECP entry (header + context buffer) from pool.
pub(super) fn alloc_ecp(
    guid: GUID,
    size_of_context: u32,
    cleanup_callback: Option<EcpCleanupCallback>,
    pool_tag: u32,
) -> Result<*mut c_void, NTSTATUS> {
    let Some(total) = size_of::<EcpHeader>().checked_add(size_of_context as usize) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let tag = if pool_tag == 0 { TAG_ECP } else { pool_tag };
    let raw = pool::PoolBlock::try_alloc_zeroed(total, tag)?
        .into_raw()
        .cast::<EcpHeader>();
    // SAFETY: `raw` is a freshly allocated, aligned pool block sized for `EcpHeader` + context.
    unsafe {
        raw.write(EcpHeader {
            signature: ECP_HEADER_SIGNATURE,
            _pad0: 0,
            list_entry: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            ecp_type: guid,
            cleanup: cleanup_callback,
            flags: 0,
            size: size_of_context,
            list_allocated_from: core::ptr::null_mut(),
            reserved: core::ptr::null_mut(),
        })
    };
    Ok(context_of!(raw))
}

/// Invoke the cleanup callback (if any) and release an uninserted ECP entry.
///
/// # Safety
/// `ecp_context` is null or a live ECP context not currently inserted in any list.
pub(super) unsafe fn free_ecp(ecp_context: *mut c_void) {
    if ecp_context.is_null() {
        return;
    }
    struct EcpFreeGuard {
        hdr: *mut EcpHeader,
        caller_owned: bool,
    }
    impl Drop for EcpFreeGuard {
        fn drop(&mut self) {
            // SAFETY: `self.hdr` is owned exclusively here; poison signature before free.
            unsafe { (*self.hdr).signature = 0 };
            if !self.caller_owned {
                // SAFETY: `self.hdr` was allocated from executive pool and is exclusively owned.
                unsafe { super::free_pool(self.hdr.cast()) };
            }
        }
    }
    // SAFETY: `ecp_context` is a non-null FsRtl-initialized ECP context.
    let hdr = unsafe { header_of(ecp_context) };
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let flags = unsafe { (*hdr).flags };
    let caller_owned = (flags & ECP_FLAG_CALLER_OWNED) != 0;
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let cleanup = unsafe { (*hdr).cleanup };
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let guid = unsafe { (*hdr).ecp_type };
    seh::drop_on_unwind(EcpFreeGuard { hdr, caller_owned }, |_| {
        if let Some(cb) = cleanup {
            // SAFETY: driver-supplied ECP cleanup callback routed through SEH.
            unsafe {
                seh::call(
                    cb as *const () as usize,
                    [ecp_context.addr(), (&raw const guid).addr(), 0, 0],
                    &Guard::Nothing,
                );
            }
        }
    });
}

/// Find an ECP entry matching `target` inside a live `ECP_LIST`.
pub(crate) fn find_ecp(ecp_list: &ECP_LIST, target: &GUID) -> Option<(*mut c_void, u32)> {
    validate_ecp_list(ecp_list.Signature, (&raw const *ecp_list).addr());
    let head = (&raw const ecp_list.EcpList).cast_mut();
    let mut cur = ecp_list.EcpList.Flink;
    while !cur.is_null() && cur != head {
        let hdr = header_from_link!(cur);
        // SAFETY: `hdr` is a live `EcpHeader` linked in `ecp_list`.
        let entry_type = unsafe { (*hdr).ecp_type };
        if guid_eq(&entry_type, target) {
            // SAFETY: `hdr` is a live `EcpHeader` linked in `ecp_list`.
            let sz = unsafe { (*hdr).size };
            return Some((context_of!(hdr), sz));
        }
        // SAFETY: `cur` is a live `LIST_ENTRY` node in `ecp_list`.
        cur = unsafe { (*cur).Flink };
    }
    None
}
