//! WDK driver DDI exports extracted from `kernel/fsrtl/ecp.rs`.

#![allow(non_snake_case)]

use super::super::ecp::*;
use crate::executive::lookaside;
use crate::kcore::seh::{self};
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::ex::GUID;
use nk_ntabi::fsrtl::ECP_LIST;
use nk_ntabi::io::IRP;
use nk_ntabi::ke::LIST_ENTRY;

/// [`FsRtlAllocateExtraCreateParameterList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameterlist).
///
/// # Safety
/// `ecp_list` is writable.
pub(crate) unsafe extern "C" fn FsRtlAllocateExtraCreateParameterList(
    flags: u32,
    ecp_list: *mut *mut ECP_LIST,
) -> NTSTATUS {
    if ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(block) = pool::PoolBlock::try_alloc_zeroed(size_of::<ECP_LIST>(), TAG_ECP) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.into_raw().cast::<ECP_LIST>();
    let head = raw
        .cast::<u8>()
        .wrapping_add(offset_of!(ECP_LIST, EcpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `raw` is a freshly allocated, aligned `ECP_LIST` pool block.
    unsafe {
        raw.write(ECP_LIST {
            Signature: ECP_LIST_SIGNATURE,
            Flags: flags,
            EcpList: LIST_ENTRY {
                Flink: head,
                Blink: head,
            },
        })
    };
    // SAFETY: `ecp_list` is a non-null caller-supplied writable output pointer.
    unsafe { ecp_list.write_unaligned(raw) };
    STATUS_SUCCESS
}

/// [`FsRtlFreeExtraCreateParameterList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfreeextracreateparameterlist).
///
/// # Safety
/// `ecp_list` came from [`FsRtlAllocateExtraCreateParameterList`] and is no
/// longer shared.
pub(crate) unsafe extern "C" fn FsRtlFreeExtraCreateParameterList(ecp_list: *mut ECP_LIST) {
    if ecp_list.is_null() {
        return;
    }
    // SAFETY: `ecp_list` is a non-null readable `ECP_LIST`; validate list signature before walking.
    validate_ecp_list(unsafe { (*ecp_list).Signature }, ecp_list.addr());
    struct EcpListFreeGuard(*mut ECP_LIST);
    impl Drop for EcpListFreeGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from `pool::alloc_zeroed` and is exclusively owned here.
            unsafe { (*self.0).Signature = 0 };
            // SAFETY: `self.0` came from `pool::alloc_zeroed` and has no remaining references.
            unsafe { super::super::free_pool(self.0.cast()) };
        }
    }
    seh::drop_on_unwind(EcpListFreeGuard(ecp_list), |_| {
        let head = ecp_list
            .cast::<u8>()
            .wrapping_add(offset_of!(ECP_LIST, EcpList))
            .cast::<LIST_ENTRY>();
        // SAFETY: `ecp_list` is exclusively owned during teardown.
        let mut cur = unsafe { (*head).Flink };
        while !cur.is_null() && cur != head {
            // SAFETY: `cur` is a live `EcpHeader::list_entry` node in `ecp_list`.
            let next = unsafe { (*cur).Flink };
            let hdr = header_from_link!(cur);
            // SAFETY: `hdr` is exclusively owned while tearing down `ecp_list`.
            unsafe { (*hdr).flags &= !ECP_FLAG_INSERTED };
            // SAFETY: `hdr` is detached from `ecp_list` and ready to be freed.
            unsafe { free_ecp(context_of!(hdr)) };
            cur = next;
        }
    });
}

/// [`FsRtlAllocateExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameter).
///
/// # Safety
/// `ecp_type` is readable; `ecp_context` is writable.
pub(crate) unsafe extern "C" fn FsRtlAllocateExtraCreateParameter(
    ecp_type: *const GUID,
    size_of_context: u32,
    _flags: u32,
    cleanup_callback: Option<EcpCleanupCallback>,
    pool_tag: u32,
    ecp_context: *mut *mut c_void,
) -> NTSTATUS {
    if ecp_type.is_null() || ecp_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Note: `_flags` holds allocation hints (`FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA`
    // = 0x1, `..._NONPAGED_POOL` = 0x2), never user-mode origin.
    // SAFETY: `ecp_type` is a non-null readable `GUID` supplied by the caller.
    let guid = unsafe { ecp_type.read_unaligned() };
    match alloc_ecp(guid, size_of_context, cleanup_callback, pool_tag) {
        Ok(ctx) => {
            // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context.write_unaligned(ctx) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `FsRtlInitializeExtraCreateParameterList`: initialize caller-allocated
/// `ECP_LIST` storage, which the public symbols describe.
///
/// # Safety
/// `ecp_list` is null or writable `ECP_LIST` storage.
pub(crate) unsafe extern "C" fn FsRtlInitializeExtraCreateParameterList(
    ecp_list: *mut ECP_LIST,
) -> NTSTATUS {
    if ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let head = ecp_list
        .cast::<u8>()
        .wrapping_add(offset_of!(ECP_LIST, EcpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `ecp_list` is non-null writable `ECP_LIST` storage supplied by the caller.
    unsafe {
        ecp_list.write(ECP_LIST {
            Signature: ECP_LIST_SIGNATURE,
            Flags: 0,
            EcpList: LIST_ENTRY {
                Flink: head,
                Blink: head,
            },
        })
    };
    STATUS_SUCCESS
}

/// `FsRtlInitializeExtraCreateParameter`: initialize a caller-allocated
/// `0x48`-byte `ECP_HEADER` immediately preceding a caller's ECP context.
/// No header or public symbol describes it; `clfs.sys` hands one in, and
/// its size and fields are not measured (`doc/BUGS.md`).
///
/// # Safety
/// `ecp` points to writable `0x48`-byte `EcpHeader` storage; `ecp_type` is readable.
pub(crate) unsafe extern "C" fn FsRtlInitializeExtraCreateParameter(
    ecp: *mut EcpHeader,
    flags: u32,
    cleanup_callback: Option<EcpCleanupCallback>,
    size_of_context: u32,
    ecp_type: *const GUID,
    list_allocated_from: *mut c_void,
) {
    if ecp.is_null() || ecp_type.is_null() {
        return;
    }
    // SAFETY: `ecp_type` is a non-null readable `GUID` supplied by the caller.
    let guid = unsafe { ecp_type.read_unaligned() };
    // SAFETY: `ecp` points to writable `EcpHeader` storage supplied by the caller.
    unsafe {
        ecp.write(EcpHeader {
            signature: ECP_HEADER_SIGNATURE,
            _pad0: 0,
            list_entry: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            ecp_type: guid,
            cleanup: cleanup_callback,
            flags: flags | ECP_FLAG_CALLER_OWNED,
            size: size_of_context,
            list_allocated_from,
            reserved: core::ptr::null_mut(),
        })
    };
}

/// [`FsRtlFreeExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfreeextracreateparameter).
///
/// # Safety
/// `ecp_context` came from [`FsRtlAllocateExtraCreateParameter`] (or
/// lookaside) and is not currently inserted in any list.
pub(crate) unsafe extern "C" fn FsRtlFreeExtraCreateParameter(ecp_context: *mut c_void) {
    // SAFETY: `ecp_context` satisfies the DDI contract for `free_ecp`.
    unsafe { free_ecp(ecp_context) };
}

/// [`FsRtlInsertExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertextracreateparameter).
///
/// # Safety
/// `ecp_list` and `ecp_context` are live ECP structures.
pub(crate) unsafe extern "C" fn FsRtlInsertExtraCreateParameter(
    ecp_list: *mut ECP_LIST,
    ecp_context: *mut c_void,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `ecp_list` is a non-null live `ECP_LIST`.
    validate_ecp_list(unsafe { (*ecp_list).Signature }, ecp_list.addr());
    // SAFETY: `ecp_context` is a non-null live ECP context.
    let hdr = unsafe { header_of(ecp_context) };
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    if unsafe { (*hdr).flags } & ECP_FLAG_INSERTED != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let target = unsafe { (*hdr).ecp_type };
    let head = ecp_list
        .cast::<u8>()
        .wrapping_add(offset_of!(ECP_LIST, EcpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `ecp_list` is a validated `ECP_LIST`.
    let mut cur = unsafe { (*head).Flink };
    while cur != head {
        let existing = header_from_link!(cur);
        // SAFETY: `existing` is a live `EcpHeader` linked in `ecp_list`.
        let existing_type = unsafe { (*existing).ecp_type };
        if guid_eq(&existing_type, &target) {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: `cur` is a live `LIST_ENTRY` node in `ecp_list`.
        cur = unsafe { (*cur).Flink };
    }
    let entry = hdr
        .cast::<u8>()
        .wrapping_add(offset_of!(EcpHeader, list_entry))
        .cast::<LIST_ENTRY>();
    // SAFETY: `ecp_list` is a validated `ECP_LIST`.
    let tail = unsafe { (*head).Blink };
    // SAFETY: `entry` points to `hdr.list_entry` in an uninserted `EcpHeader`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: head,
            Blink: tail,
        })
    };
    // SAFETY: `tail` is the current last node (or sentinel) of `ecp_list`.
    unsafe { (*tail).Flink = entry };
    // SAFETY: `head` is `ecp_list.EcpList`.
    unsafe { (*head).Blink = entry };
    // SAFETY: `hdr` is now inserted into `ecp_list`.
    unsafe { (*hdr).flags |= ECP_FLAG_INSERTED };
    STATUS_SUCCESS
}

/// [`FsRtlFindExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfindextracreateparameter).
///
/// # Safety
/// `ecp_list` and `ecp_type` are readable; non-null output pointers are
/// writable.
pub(crate) unsafe extern "C" fn FsRtlFindExtraCreateParameter(
    ecp_list: *const ECP_LIST,
    ecp_type: *const GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `ecp_list` is a non-null readable `ECP_LIST`.
    let list_ref = unsafe { &*ecp_list };
    if !ecp_context.is_null() {
        // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context.write_unaligned(core::ptr::null_mut()) };
    }
    if !ecp_context_size.is_null() {
        // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context_size.write_unaligned(0) };
    }
    // SAFETY: `ecp_type` is a non-null readable `GUID` supplied by the caller.
    let target = unsafe { ecp_type.read_unaligned() };
    if let Some((ctx, sz)) = find_ecp(list_ref, &target) {
        if !ecp_context.is_null() {
            // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context.write_unaligned(ctx) };
        }
        if !ecp_context_size.is_null() {
            // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context_size.write_unaligned(sz) };
        }
        return STATUS_SUCCESS;
    }
    STATUS_NOT_FOUND
}

/// [`FsRtlRemoveExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveextracreateparameter).
///
/// # Safety
/// `ecp_list` is writable; `ecp_type` is readable; non-null output pointers
/// are writable.
pub(crate) unsafe extern "C" fn FsRtlRemoveExtraCreateParameter(
    ecp_list: *mut ECP_LIST,
    ecp_type: *const GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `ecp_list` is a non-null writable `ECP_LIST`.
    validate_ecp_list(unsafe { (*ecp_list).Signature }, ecp_list.addr());
    if !ecp_context.is_null() {
        // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context.write_unaligned(core::ptr::null_mut()) };
    }
    if !ecp_context_size.is_null() {
        // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context_size.write_unaligned(0) };
    }
    // SAFETY: `ecp_type` is a non-null readable `GUID` supplied by the caller.
    let target = unsafe { ecp_type.read_unaligned() };
    let head = ecp_list
        .cast::<u8>()
        .wrapping_add(offset_of!(ECP_LIST, EcpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `ecp_list` is a validated `ECP_LIST`.
    let mut cur = unsafe { (*head).Flink };
    while !cur.is_null() && cur != head {
        let hdr = header_from_link!(cur);
        // SAFETY: `hdr` is a live `EcpHeader` linked in `ecp_list`.
        let entry_type = unsafe { (*hdr).ecp_type };
        if guid_eq(&entry_type, &target) {
            // SAFETY: `cur` is a live `LIST_ENTRY` node in `ecp_list`.
            let prev = unsafe { (*cur).Blink };
            // SAFETY: `cur` is a live `LIST_ENTRY` node in `ecp_list`.
            let next = unsafe { (*cur).Flink };
            // SAFETY: `prev` is the predecessor node (or sentinel) in `ecp_list`.
            unsafe { (*prev).Flink = next };
            // SAFETY: `next` is the successor node (or sentinel) in `ecp_list`.
            unsafe { (*next).Blink = prev };
            // SAFETY: `cur` is now unlinked from `ecp_list`.
            unsafe {
                cur.write(LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                })
            };
            // SAFETY: `hdr` is the unlinked `EcpHeader`.
            unsafe { (*hdr).flags &= !ECP_FLAG_INSERTED };
            if !ecp_context.is_null() {
                // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
                unsafe { ecp_context.write_unaligned(context_of!(hdr)) };
            }
            if !ecp_context_size.is_null() {
                // SAFETY: `hdr` is the unlinked `EcpHeader`.
                let sz = unsafe { (*hdr).size };
                // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
                unsafe { ecp_context_size.write_unaligned(sz) };
            }
            return STATUS_SUCCESS;
        }
        // SAFETY: `cur` is a live `LIST_ENTRY` node in `ecp_list`.
        cur = unsafe { (*cur).Flink };
    }
    STATUS_NOT_FOUND
}

/// [`FsRtlGetNextExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextextracreateparameter).
///
/// # Safety
/// `ecp_list` is readable; `current` is null or an ECP in `ecp_list`;
/// non-null output pointers are writable.
pub(crate) unsafe extern "C" fn FsRtlGetNextExtraCreateParameter(
    ecp_list: *const ECP_LIST,
    current: *const c_void,
    ecp_type: *mut GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `ecp_list` is a non-null readable `ECP_LIST`.
    validate_ecp_list(unsafe { (*ecp_list).Signature }, ecp_list.addr());
    let head = ecp_list
        .cast::<u8>()
        .wrapping_add(offset_of!(ECP_LIST, EcpList))
        .cast::<LIST_ENTRY>()
        .cast_mut();
    let next = if current.is_null() {
        // SAFETY: `ecp_list` is a validated `ECP_LIST`.
        unsafe { (*head).Flink }
    } else {
        // SAFETY: `current` is a non-null ECP context belonging to `ecp_list`.
        let cur_hdr = unsafe { header_of(current) };
        // SAFETY: `cur_hdr` is a live `EcpHeader` linked in `ecp_list`.
        unsafe { (*cur_hdr).list_entry.Flink }
    };
    if next.is_null() || next == head {
        if !ecp_context.is_null() {
            // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context.write_unaligned(core::ptr::null_mut()) };
        }
        if !ecp_context_size.is_null() {
            // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context_size.write_unaligned(0) };
        }
        return STATUS_NOT_FOUND;
    }
    let hdr = header_from_link!(next);
    if !ecp_type.is_null() {
        // SAFETY: `hdr` is a live `EcpHeader` linked in `ecp_list`.
        let ty = unsafe { (*hdr).ecp_type };
        // SAFETY: `ecp_type` is a non-null caller-supplied writable `GUID` pointer.
        unsafe { ecp_type.write_unaligned(ty) };
    }
    if !ecp_context.is_null() {
        // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context.write_unaligned(context_of!(hdr)) };
    }
    if !ecp_context_size.is_null() {
        // SAFETY: `hdr` is a live `EcpHeader` linked in `ecp_list`.
        let sz = unsafe { (*hdr).size };
        // SAFETY: `ecp_context_size` is a non-null caller-supplied writable output pointer.
        unsafe { ecp_context_size.write_unaligned(sz) };
    }
    STATUS_SUCCESS
}

/// [`FsRtlAcknowledgeEcp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlacknowledgeecp).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub(crate) unsafe extern "C" fn FsRtlAcknowledgeEcp(ecp_context: *mut c_void) {
    if !ecp_context.is_null() {
        // SAFETY: `ecp_context` is a non-null live ECP context.
        let hdr = unsafe { header_of(ecp_context) };
        // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
        unsafe { (*hdr).flags |= ECP_FLAG_ACKNOWLEDGED };
    }
}

/// [`FsRtlIsEcpAcknowledged`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisecpacknowledged).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub(crate) unsafe extern "C" fn FsRtlIsEcpAcknowledged(ecp_context: *const c_void) -> u8 {
    if ecp_context.is_null() {
        return 0;
    }
    // SAFETY: `ecp_context` is a non-null live ECP context.
    let hdr = unsafe { header_of(ecp_context) };
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let flags = unsafe { (*hdr).flags };
    u8::from(flags & ECP_FLAG_ACKNOWLEDGED != 0)
}

/// [`FsRtlIsEcpFromUserMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisecpfromusermode).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub(crate) unsafe extern "C" fn FsRtlIsEcpFromUserMode(ecp_context: *const c_void) -> u8 {
    if ecp_context.is_null() {
        return 0;
    }
    // SAFETY: `ecp_context` is a non-null live ECP context.
    let hdr = unsafe { header_of(ecp_context) };
    // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
    let flags = unsafe { (*hdr).flags };
    u8::from(flags & ECP_FLAG_USER_MODE != 0)
}

/// [`FsRtlPrepareToReuseEcp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpreparetoreuseecp).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub(crate) unsafe extern "C" fn FsRtlPrepareToReuseEcp(ecp_context: *mut c_void) {
    if !ecp_context.is_null() {
        // SAFETY: `ecp_context` is a non-null live ECP context.
        let hdr = unsafe { header_of(ecp_context) };
        // SAFETY: `hdr` is the validated `EcpHeader` of `ecp_context`.
        unsafe { (*hdr).flags &= !ECP_FLAG_ACKNOWLEDGED };
    }
}

/// [`FsRtlSetEcpListIntoIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlsetecplistintoirp):
/// attach `ecp_list` to a create IRP (`IRP.UserBuffer`, matching
/// [`super::super::device::FsRtlGetEcpListFromIrp`]).
///
/// # Safety
/// `irp` is a live IRP; `ecp_list` is null or a live `ECP_LIST`.
pub(crate) unsafe extern "C" fn FsRtlSetEcpListIntoIrp(
    irp: *mut IRP,
    ecp_list: *mut ECP_LIST,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp` is a non-null live `IRP`.
    if unsafe { (*irp).Flags } & IRP_CREATE_OPERATION == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp` is a live create `IRP` whose `UserBuffer` stores its `ECP_LIST`.
    unsafe { (*irp).UserBuffer = ecp_list.cast() };
    STATUS_SUCCESS
}

/// [`FsRtlInitExtraCreateParameterLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitextracreateparameterlookasidelist).
///
/// # Safety
/// `lookaside` points to caller-owned `PAGED_LOOKASIDE_LIST` or
/// `NPAGED_LOOKASIDE_LIST` storage.
pub(crate) unsafe extern "C" fn FsRtlInitExtraCreateParameterLookasideList(
    lookaside_ptr: *mut c_void,
    flags: u32,
    size: usize,
    tag: u32,
) {
    if lookaside_ptr.is_null() {
        return;
    }
    let total = size.saturating_add(size_of::<EcpHeader>());
    const _: () = assert!(offset_of!(nk_ntabi::ex::NPAGED_LOOKASIDE_LIST, L) == 0);
    const _: () = assert!(offset_of!(nk_ntabi::ex::PAGED_LOOKASIDE_LIST, L) == 0);
    let list = lookaside_ptr.cast::<nk_ntabi::ex::GENERAL_LOOKASIDE>();
    if flags & FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL != 0 {
        // SAFETY: `lookaside_ptr` points to caller-owned `NPAGED_LOOKASIDE_LIST` storage whose `L` field is at offset 0.
        unsafe {
            lookaside::initialize(
                list,
                None,
                None,
                crate::lib::executive::lookaside::npaged(0, total, tag),
            );
        }
    } else {
        // SAFETY: `lookaside_ptr` points to caller-owned `PAGED_LOOKASIDE_LIST` storage whose `L` field is at offset 0.
        unsafe {
            lookaside::initialize(
                list,
                None,
                None,
                crate::lib::executive::lookaside::paged(0, total, tag),
            );
        }
    }
}

/// [`FsRtlDeleteExtraCreateParameterLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldeleteextracreateparameterlookasidelist).
/// `_flags` is ignored because paged and non-paged lookaside lists share the
/// same `GENERAL_LOOKASIDE` teardown.
///
/// # Safety
/// `lookaside` was initialized by
/// [`FsRtlInitExtraCreateParameterLookasideList`].
pub(crate) unsafe extern "C" fn FsRtlDeleteExtraCreateParameterLookasideList(
    lookaside_ptr: *mut c_void,
    _flags: u32,
) {
    if lookaside_ptr.is_null() {
        return;
    }
    let list = lookaside_ptr.cast::<nk_ntabi::ex::GENERAL_LOOKASIDE>();
    // SAFETY: `lookaside_ptr` was initialized as a paged or non-paged lookaside list whose `L` field is at offset 0.
    unsafe { lookaside::delete(list) };
}

/// [`FsRtlAllocateExtraCreateParameterFromLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameterfromlookasidelist).
///
/// # Safety
/// `ecp_type` is readable; `ecp_context` is writable.
pub(crate) unsafe extern "C" fn FsRtlAllocateExtraCreateParameterFromLookasideList(
    ecp_type: *const GUID,
    size_of_context: u32,
    _flags: u32,
    cleanup_callback: Option<EcpCleanupCallback>,
    _lookaside_ptr: *mut c_void,
    ecp_context: *mut *mut c_void,
) -> NTSTATUS {
    if ecp_type.is_null() || ecp_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `ecp_type` is a non-null readable `GUID` supplied by the caller.
    let guid = unsafe { ecp_type.read_unaligned() };
    // Allocating via pool guarantees safe cleanup in `FsRtlFreeExtraCreateParameter`
    // regardless of lookaside lifetime.
    match alloc_ecp(guid, size_of_context, cleanup_callback, TAG_ECP) {
        Ok(ctx) => {
            // SAFETY: `ecp_context` is a non-null caller-supplied writable output pointer.
            unsafe { ecp_context.write_unaligned(ctx) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}
