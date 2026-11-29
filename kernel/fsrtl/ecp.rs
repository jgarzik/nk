//! Extra Create Parameter (ECP) lists and entries (`FsRtl*ExtraCreateParameter*`).
//!
//! Each ECP context returned to a driver sits immediately after an internal
//! 16-byte-aligned [`EcpHeader`] within one pool allocation. An [`ECP_LIST`]
//! chains entries through [`EcpHeader::list_entry`].

#![allow(non_snake_case)]

use crate::ex::lookaside;
use crate::mm::pool;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::ex::GUID;
use nk_ntabi::fsrtl::ECP_LIST;
use nk_ntabi::io::IRP;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

const TAG_ECP: u32 = u32::from_le_bytes(*b"FsEp");
const ECP_LIST_SIGNATURE: u32 = u32::from_le_bytes(*b"LpcE");
const ECP_HEADER_SIGNATURE: u32 = u32::from_le_bytes(*b"HpcE");

const ECP_FLAG_ACKNOWLEDGED: u32 = 0x1;
const ECP_FLAG_USER_MODE: u32 = 0x2;
const ECP_FLAG_INSERTED: u32 = 0x4;

/// `IRP_CREATE_OPERATION` in `IRP.Flags`.
const IRP_CREATE_OPERATION: u32 = 0x80;

/// `FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL`.
const FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL: u32 = 0x2;

/// `PFSRTL_EXTRA_CREATE_PARAMETER_CLEANUP_CALLBACK`.
pub type EcpCleanupCallback = unsafe extern "C" fn(*mut c_void, *const GUID);

/// Internal header placed directly before every ECP context buffer.
#[repr(C, align(16))]
struct EcpHeader {
    signature: u32,
    flags: u32,
    list_entry: LIST_ENTRY,
    ecp_type: GUID,
    cleanup: Option<EcpCleanupCallback>,
    size: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<EcpHeader>() % 16 == 0);

/// Convert a driver-visible ECP context pointer back to its [`EcpHeader`].
fn header_of(ctx: *const c_void) -> *mut EcpHeader {
    ctx.cast::<u8>()
        .wrapping_sub(size_of::<EcpHeader>())
        .cast::<EcpHeader>()
        .cast_mut()
}

/// Convert an [`EcpHeader`] to its driver-visible ECP context pointer.
fn context_of(hdr: *mut EcpHeader) -> *mut c_void {
    hdr.cast::<u8>().wrapping_add(size_of::<EcpHeader>()).cast()
}

/// Convert a `LIST_ENTRY` pointer back to its owning [`EcpHeader`].
fn header_from_link(link: *mut LIST_ENTRY) -> *mut EcpHeader {
    link.cast::<u8>()
        .wrapping_sub(offset_of!(EcpHeader, list_entry))
        .cast::<EcpHeader>()
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.Data1 == b.Data1 && a.Data2 == b.Data2 && a.Data3 == b.Data3 && a.Data4 == b.Data4
}

/// [`FsRtlAllocateExtraCreateParameterList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameterlist).
///
/// # Safety
/// `ecp_list` is writable.
pub unsafe extern "C" fn FsRtlAllocateExtraCreateParameterList(
    flags: u32,
    ecp_list: *mut *mut ECP_LIST,
) -> NTSTATUS {
    if ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let raw = pool::alloc_zeroed(size_of::<ECP_LIST>(), TAG_ECP).cast::<ECP_LIST>();
    if raw.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: freshly allocated `ECP_LIST`; per contract for `ecp_list`.
    unsafe {
        let head = &raw mut (*raw).EcpList;
        (&raw mut (*raw).Signature).write(ECP_LIST_SIGNATURE);
        (&raw mut (*raw).Flags).write(flags);
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
        ecp_list.write_unaligned(raw);
    }
    STATUS_SUCCESS
}

/// [`FsRtlFreeExtraCreateParameterList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfreeextracreateparameterlist).
///
/// # Safety
/// `ecp_list` came from [`FsRtlAllocateExtraCreateParameterList`] and is no
/// longer shared.
pub unsafe extern "C" fn FsRtlFreeExtraCreateParameterList(ecp_list: *mut ECP_LIST) {
    if ecp_list.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let head = &raw mut (*ecp_list).EcpList;
        let mut cur = (*head).Flink;
        while !cur.is_null() && cur != head {
            let next = (*cur).Flink;
            let hdr = header_from_link(cur);
            (*hdr).flags &= !ECP_FLAG_INSERTED;
            FsRtlFreeExtraCreateParameter(context_of(hdr));
            cur = next;
        }
        let _ = pool::free(ecp_list.cast());
    }
}

/// [`FsRtlAllocateExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameter).
///
/// # Safety
/// `ecp_type` is readable; `ecp_context` is writable.
pub unsafe extern "C" fn FsRtlAllocateExtraCreateParameter(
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
    let Some(total) = size_of::<EcpHeader>().checked_add(size_of_context as usize) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let tag = if pool_tag == 0 { TAG_ECP } else { pool_tag };
    let raw = pool::alloc_zeroed(total, tag).cast::<EcpHeader>();
    if raw.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: freshly allocated block of `total` bytes; per contract.
    // Note: `_flags` holds allocation hints (`FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA`
    // = 0x1, `..._NONPAGED_POOL` = 0x2), never user-mode origin.
    unsafe {
        let guid = ecp_type.read_unaligned();
        raw.write(EcpHeader {
            signature: ECP_HEADER_SIGNATURE,
            flags: 0,
            list_entry: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            ecp_type: guid,
            cleanup: cleanup_callback,
            size: size_of_context,
            _pad: 0,
        });
        ecp_context.write_unaligned(context_of(raw));
    }
    STATUS_SUCCESS
}

/// [`FsRtlFreeExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfreeextracreateparameter).
///
/// # Safety
/// `ecp_context` came from [`FsRtlAllocateExtraCreateParameter`] (or
/// lookaside) and is not currently inserted in any list.
pub unsafe extern "C" fn FsRtlFreeExtraCreateParameter(ecp_context: *mut c_void) {
    if ecp_context.is_null() {
        return;
    }
    let hdr = header_of(ecp_context);
    // SAFETY: per the contract.
    unsafe {
        if let Some(cb) = (*hdr).cleanup {
            let guid = (*hdr).ecp_type;
            cb(ecp_context, &raw const guid);
        }
        let _ = pool::free(hdr.cast());
    }
}

/// [`FsRtlInsertExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinsertextracreateparameter).
///
/// # Safety
/// `ecp_list` and `ecp_context` are live ECP structures.
pub unsafe extern "C" fn FsRtlInsertExtraCreateParameter(
    ecp_list: *mut ECP_LIST,
    ecp_context: *mut c_void,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let hdr = header_of(ecp_context);
    // SAFETY: per the contract.
    unsafe {
        if (*hdr).flags & ECP_FLAG_INSERTED != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let target = (*hdr).ecp_type;
        let head = &raw mut (*ecp_list).EcpList;
        let mut cur = (*head).Flink;
        while cur != head {
            let existing = header_from_link(cur);
            if guid_eq(&(*existing).ecp_type, &target) {
                return STATUS_INVALID_PARAMETER;
            }
            cur = (*cur).Flink;
        }
        let entry = &raw mut (*hdr).list_entry;
        let tail = (*head).Blink;
        (*entry).Flink = head;
        (*entry).Blink = tail;
        (*tail).Flink = entry;
        (*head).Blink = entry;
        (*hdr).flags |= ECP_FLAG_INSERTED;
    }
    STATUS_SUCCESS
}

/// [`FsRtlFindExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlfindextracreateparameter).
///
/// # Safety
/// `ecp_list` and `ecp_type` are readable; non-null output pointers are
/// writable.
pub unsafe extern "C" fn FsRtlFindExtraCreateParameter(
    ecp_list: *const ECP_LIST,
    ecp_type: *const GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        if !ecp_context.is_null() {
            ecp_context.write_unaligned(core::ptr::null_mut());
        }
        if !ecp_context_size.is_null() {
            ecp_context_size.write_unaligned(0);
        }
        let target = ecp_type.read_unaligned();
        let head = (&raw const (*ecp_list).EcpList).cast_mut();
        let mut cur = (*head).Flink;
        while !cur.is_null() && cur != head {
            let hdr = header_from_link(cur);
            if guid_eq(&(*hdr).ecp_type, &target) {
                if !ecp_context.is_null() {
                    ecp_context.write_unaligned(context_of(hdr));
                }
                if !ecp_context_size.is_null() {
                    ecp_context_size.write_unaligned((*hdr).size);
                }
                return STATUS_SUCCESS;
            }
            cur = (*cur).Flink;
        }
    }
    STATUS_NOT_FOUND
}

/// [`FsRtlRemoveExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremoveextracreateparameter).
///
/// # Safety
/// `ecp_list` is writable; `ecp_type` is readable; non-null output pointers
/// are writable.
pub unsafe extern "C" fn FsRtlRemoveExtraCreateParameter(
    ecp_list: *mut ECP_LIST,
    ecp_type: *const GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() || ecp_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        if !ecp_context.is_null() {
            ecp_context.write_unaligned(core::ptr::null_mut());
        }
        if !ecp_context_size.is_null() {
            ecp_context_size.write_unaligned(0);
        }
        let target = ecp_type.read_unaligned();
        let head = &raw mut (*ecp_list).EcpList;
        let mut cur = (*head).Flink;
        while !cur.is_null() && cur != head {
            let hdr = header_from_link(cur);
            if guid_eq(&(*hdr).ecp_type, &target) {
                let prev = (*cur).Blink;
                let next = (*cur).Flink;
                (*prev).Flink = next;
                (*next).Blink = prev;
                (*cur).Flink = core::ptr::null_mut();
                (*cur).Blink = core::ptr::null_mut();
                (*hdr).flags &= !ECP_FLAG_INSERTED;
                if !ecp_context.is_null() {
                    ecp_context.write_unaligned(context_of(hdr));
                }
                if !ecp_context_size.is_null() {
                    ecp_context_size.write_unaligned((*hdr).size);
                }
                return STATUS_SUCCESS;
            }
            cur = (*cur).Flink;
        }
    }
    STATUS_NOT_FOUND
}

/// [`FsRtlGetNextExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextextracreateparameter).
///
/// # Safety
/// `ecp_list` is readable; `current` is null or an ECP in `ecp_list`;
/// non-null output pointers are writable.
pub unsafe extern "C" fn FsRtlGetNextExtraCreateParameter(
    ecp_list: *const ECP_LIST,
    current: *const c_void,
    ecp_type: *mut GUID,
    ecp_context: *mut *mut c_void,
    ecp_context_size: *mut u32,
) -> NTSTATUS {
    if ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        let head = (&raw const (*ecp_list).EcpList).cast_mut();
        let next = if current.is_null() {
            (*head).Flink
        } else {
            (*header_of(current)).list_entry.Flink
        };
        if next.is_null() || next == head {
            if !ecp_context.is_null() {
                ecp_context.write_unaligned(core::ptr::null_mut());
            }
            if !ecp_context_size.is_null() {
                ecp_context_size.write_unaligned(0);
            }
            return STATUS_NOT_FOUND;
        }
        let hdr = header_from_link(next);
        if !ecp_type.is_null() {
            ecp_type.write_unaligned((*hdr).ecp_type);
        }
        if !ecp_context.is_null() {
            ecp_context.write_unaligned(context_of(hdr));
        }
        if !ecp_context_size.is_null() {
            ecp_context_size.write_unaligned((*hdr).size);
        }
    }
    STATUS_SUCCESS
}

/// [`FsRtlAcknowledgeEcp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlacknowledgeecp).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub unsafe extern "C" fn FsRtlAcknowledgeEcp(ecp_context: *mut c_void) {
    if !ecp_context.is_null() {
        // SAFETY: per the contract.
        unsafe { (*header_of(ecp_context)).flags |= ECP_FLAG_ACKNOWLEDGED };
    }
}

/// [`FsRtlIsEcpAcknowledged`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisecpacknowledged).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub unsafe extern "C" fn FsRtlIsEcpAcknowledged(ecp_context: *const c_void) -> u8 {
    if ecp_context.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    u8::from(unsafe { (*header_of(ecp_context)).flags & ECP_FLAG_ACKNOWLEDGED != 0 })
}

/// [`FsRtlIsEcpFromUserMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisecpfromusermode).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub unsafe extern "C" fn FsRtlIsEcpFromUserMode(ecp_context: *const c_void) -> u8 {
    if ecp_context.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    u8::from(unsafe { (*header_of(ecp_context)).flags & ECP_FLAG_USER_MODE != 0 })
}

/// [`FsRtlPrepareToReuseEcp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpreparetoreuseecp).
///
/// # Safety
/// `ecp_context` is a live ECP context.
pub unsafe extern "C" fn FsRtlPrepareToReuseEcp(ecp_context: *mut c_void) {
    if !ecp_context.is_null() {
        // SAFETY: per the contract.
        unsafe { (*header_of(ecp_context)).flags &= !ECP_FLAG_ACKNOWLEDGED };
    }
}

/// [`FsRtlSetEcpListIntoIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlsetecplistintoirp):
/// attach `ecp_list` to a create IRP (`IRP.UserBuffer`, matching
/// [`super::device::FsRtlGetEcpListFromIrp`]).
///
/// # Safety
/// `irp` is a live IRP; `ecp_list` is null or a live `ECP_LIST`.
pub unsafe extern "C" fn FsRtlSetEcpListIntoIrp(
    irp: *mut IRP,
    ecp_list: *mut ECP_LIST,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        if (*irp).Flags & IRP_CREATE_OPERATION == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        (*irp).UserBuffer = ecp_list.cast();
    }
    STATUS_SUCCESS
}

/// [`FsRtlInitExtraCreateParameterLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitextracreateparameterlookasidelist).
///
/// # Safety
/// `lookaside` points to caller-owned `PAGED_LOOKASIDE_LIST` or
/// `NPAGED_LOOKASIDE_LIST` storage.
pub unsafe extern "C" fn FsRtlInitExtraCreateParameterLookasideList(
    lookaside_ptr: *mut c_void,
    flags: u32,
    size: usize,
    tag: u32,
) {
    if lookaside_ptr.is_null() {
        return;
    }
    let total = size.saturating_add(size_of::<EcpHeader>());
    // SAFETY: per the contract.
    unsafe {
        if flags & FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL != 0 {
            lookaside::ExInitializeNPagedLookasideList(
                lookaside_ptr.cast(),
                None,
                None,
                0,
                total,
                tag,
                0,
            );
        } else {
            lookaside::ExInitializePagedLookasideList(
                lookaside_ptr.cast(),
                None,
                None,
                0,
                total,
                tag,
                0,
            );
        }
    }
}

/// [`FsRtlDeleteExtraCreateParameterLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldeleteextracreateparameterlookasidelist).
///
/// # Safety
/// `lookaside` was initialized by
/// [`FsRtlInitExtraCreateParameterLookasideList`].
pub unsafe extern "C" fn FsRtlDeleteExtraCreateParameterLookasideList(
    lookaside_ptr: *mut c_void,
    flags: u32,
) {
    if lookaside_ptr.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        if flags & FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL != 0 {
            lookaside::ExDeleteNPagedLookasideList(lookaside_ptr.cast());
        } else {
            lookaside::ExDeletePagedLookasideList(lookaside_ptr.cast());
        }
    }
}

/// [`FsRtlAllocateExtraCreateParameterFromLookasideList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlallocateextracreateparameterfromlookasidelist).
///
/// # Safety
/// `ecp_type` is readable; `ecp_context` is writable.
pub unsafe extern "C" fn FsRtlAllocateExtraCreateParameterFromLookasideList(
    ecp_type: *const GUID,
    size_of_context: u32,
    flags: u32,
    cleanup_callback: Option<EcpCleanupCallback>,
    _lookaside_ptr: *mut c_void,
    ecp_context: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract; allocating via pool guarantees safe cleanup
    // in `FsRtlFreeExtraCreateParameter` regardless of lookaside lifetime.
    unsafe {
        FsRtlAllocateExtraCreateParameter(
            ecp_type,
            size_of_context,
            flags,
            cleanup_callback,
            TAG_ECP,
            ecp_context,
        )
    }
}
