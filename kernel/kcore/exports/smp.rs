//! WDK driver DDI exports extracted from `kernel/kcore/smp.rs`.

#![allow(non_snake_case)]

use super::super::smp::*;
use crate::arch;
use crate::executive::callback;
use crate::lib::kcore::topology::{self, MultiRecord};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::ke::{
    KE_PROCESSOR_ADD_COMPLETE_NOTIFY, KE_PROCESSOR_ADD_FAILURE_NOTIFY,
    KE_PROCESSOR_ADD_START_NOTIFY, KE_PROCESSOR_CHANGE_ADD_EXISTING, PROCESSOR_CALLBACK_FUNCTION,
    PROCESSOR_NUMBER,
};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// [`KeQueryActiveProcessors`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessors):
/// the bitmask of currently active processors in group 0.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryActiveProcessors() -> usize {
    crate::rt::usize_from_u64(online_group(0))
}

/// [`KeQueryActiveProcessorCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcount):
/// the processors running in group 0, and, if asked, their mask. With
/// no mask asked for, Windows counts every group's processors.
///
/// # Safety
/// `mask` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryActiveProcessorCount(mask: *mut u64) -> u32 {
    if mask.is_null() {
        return active_processor_count(ALL_PROCESSOR_GROUPS);
    }
    let g0 = online_group(0);
    // SAFETY: per the contract.
    unsafe { mask.write_unaligned(g0) };
    g0.count_ones()
}

/// [`KeGetCurrentProcessorNumberEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentprocessornumberex):
/// the index of the processor running the caller, and its group and
/// number if asked for.
///
/// # Safety
/// `number` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeGetCurrentProcessorNumberEx(
    number: *mut PROCESSOR_NUMBER,
) -> u32 {
    let index = super::super::pcr::current_processor();
    if !number.is_null() {
        let info = super::super::pcr::current_group_info();
        // SAFETY: per the contract.
        unsafe {
            number.write_unaligned(PROCESSOR_NUMBER {
                Group: u16::from(info.group),
                Number: info.group_index,
                Reserved: 0,
            });
        }
    }
    index
}

/// [`KeGetProcessorIndexFromNumber`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessorindexfromnumber).
///
/// # Safety
/// `number` is readable.
#[allow(non_snake_case)]
#[deprecated(
    note = "NT export shim; interior code must call `kcore::smp::processor_index_from_number`"
)]
pub(crate) unsafe extern "C" fn KeGetProcessorIndexFromNumber(
    number: *const PROCESSOR_NUMBER,
) -> u32 {
    // SAFETY: per the contract.
    processor_index_from_number(unsafe { number.read_unaligned() })
}

/// [`KeGetProcessorNumberFromIndex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessornumberfromindex).
///
/// # Safety
/// `number` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeGetProcessorNumberFromIndex(
    index: u32,
    number: *mut PROCESSOR_NUMBER,
) -> NTSTATUS {
    if !is_online(index as usize) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((group, in_group)) = topology().number_from_index(index) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    unsafe {
        number.write_unaligned(PROCESSOR_NUMBER {
            Group: group,
            Number: in_group,
            Reserved: 0,
        });
    }
    STATUS_SUCCESS
}

/// [`KeQueryMaximumProcessorCountEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumprocessorcountex):
/// the most processors a group can have, which is what it has: none is
/// added while the system runs.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryMaximumProcessorCountEx(group: u16) -> u32 {
    topology().max_count_in_group(group)
}

/// [`KeQueryNodeMaximumProcessorCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodemaximumprocessorcount):
/// maximum processors in NUMA node `node_number` (`rdbss.sys`). Each active
/// processor group is its own NUMA node (matching Windows 10).
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryNodeMaximumProcessorCount(node_number: u16) -> u16 {
    u16::from(topology().group_size(node_number))
}

/// [`KeQueryActiveGroupCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactivegroupcount):
/// number of processor groups with at least one active processor.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryActiveGroupCount() -> u16 {
    active_group_count()
}

/// [`KeQueryMaximumGroupCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumgroupcount):
/// maximum configured processor groups (static after boot).
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryMaximumGroupCount() -> u16 {
    topology().group_count()
}

/// [`KeQueryGroupAffinity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerygroupaffinity):
/// the running processors of a group, as a mask.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryGroupAffinity(group: u16) -> usize {
    crate::rt::usize_from_u64(online_group(group))
}

/// [`KeGetCurrentNodeNumber`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentnodenumber):
/// the NUMA node of the processor running the caller (1:1 with group).
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeGetCurrentNodeNumber() -> u16 {
    super::super::pcr::current_group()
}

/// [`KeQueryNodeActiveAffinity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodeactiveaffinity):
/// the running processors of a NUMA node and how many they are. A node
/// there is not has none.
///
/// # Safety
/// Each of `affinity` and `count` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryNodeActiveAffinity(
    node: u16,
    affinity: *mut GROUP_AFFINITY,
    count: *mut u16,
) {
    let (ga, processors) = topology().node_affinity(node, &online_set());
    if !affinity.is_null() {
        // SAFETY: caller guarantees non-null `affinity` is writable.
        unsafe { affinity.write_unaligned(ga.to_abi()) };
    }
    if !count.is_null() {
        // SAFETY: caller guarantees non-null `count` is writable.
        unsafe { count.write_unaligned(processors) };
    }
}

/// [`KeQueryLogicalProcessorRelationship`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerylogicalprocessorrelationship):
/// the records of a relationship, for one processor or all
/// (`topology::relationships_multi`). `length` is that of the buffer on
/// entry, and what the records take on return; a processor number
/// that names no processor is `STATUS_INVALID_PARAMETER` and leaves it.
///
/// # Safety
/// `number` is null or readable; `length` is readable and writable;
/// `information` is writable for `*length` bytes.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryLogicalProcessorRelationship(
    number: *const PROCESSOR_NUMBER,
    relationship: u32,
    information: *mut u8,
    length: *mut u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `length` is readable and writable.
    let given = unsafe { length.read_unaligned() };
    let processor = if number.is_null() {
        None
    } else {
        // SAFETY: caller guarantees non-null `number` is readable.
        let num = unsafe { number.read_unaligned() };
        let index = processor_index_from_number(num);
        if index == topology::INVALID_INDEX {
            return STATUS_INVALID_PARAMETER;
        }
        Some(index)
    };
    let topo = topology();
    let online = online_set();
    let mut staged = Vec::new();
    let (status, needed) = topology::relationships_multi(
        &topo,
        &online,
        processor,
        relationship,
        given,
        |_at, record| match *record {
            MultiRecord::Processor(entry) => {
                staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(&entry)));
            }
            MultiRecord::NumaNode(entry) => {
                staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(&entry)));
            }
            MultiRecord::Group { header, infos } => {
                staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(&header)));
                staged.extend_from_slice(nk_pod::as_bytes_slice(infos));
            }
        },
    );
    if status == STATUS_SUCCESS && !staged.is_empty() {
        // SAFETY: `topology::relationships_multi` only returns `STATUS_SUCCESS`
        // when `staged.len() == needed <= given`, and caller guarantees
        // `information` is writable for `*length` (`given`) bytes.
        unsafe { core::ptr::copy_nonoverlapping(staged.as_ptr(), information, staged.len()) };
    }
    // SAFETY: caller guarantees `length` is writable.
    unsafe { length.write_unaligned(needed) };
    status
}

/// `KeProcessorGroupAffinity`: the affinity that is the one processor
/// at `index` (undocumented; `GROUP_AFFINITY` layout from `wdm.h` /
/// `ntkrnlmp.pdb`). Windows does not check whether there is such a
/// processor; NK stops the system if there is none.
///
/// # Safety
/// `affinity` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeProcessorGroupAffinity(
    affinity: *mut GROUP_AFFINITY,
    index: u32,
) {
    let Some((group, in_group)) = is_online(index as usize)
        .then(|| topology().number_from_index(index))
        .flatten()
    else {
        crate::debug::bugcheck(format_args!(
            "KeProcessorGroupAffinity for processor {index}, which there is not"
        ));
    };
    // SAFETY: per the contract.
    unsafe {
        affinity.write_unaligned(GROUP_AFFINITY {
            Mask: 1 << in_group,
            Group: group,
            Reserved: [0; 3],
        });
    }
}

/// `KeReportCacheIncoherentDevice`: a device has been found whose DMA
/// does not keep the processors' caches coherent, so buffers must be
/// flushed for devices from now on. NK flushes them wherever the
/// architecture needs it, whether or not this was reported
/// (`KeFlushIoBuffers`), so there is nothing to record.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeReportCacheIncoherentDevice() {}

/// [`KeRegisterProcessorChangeCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterprocessorchangecallback):
/// have `function` told when a processor is added. As on Windows this
/// registers it with the callback object `\Callback\ProcessorAdd`, and
/// what is returned is that registration; null if it could not be made.
/// NK adds no processor while it runs, so the object is never notified.
///
/// With `KE_PROCESSOR_CHANGE_ADD_EXISTING` (per WDK
/// `KeRegisterProcessorChangeCallback` documentation) the routine is called
/// for every existing processor: for each in turn that its addition starts,
/// then for each that it is complete. If the routine refuses one, by
/// setting the status it is
/// given to a failure, those before it are told of the failure, the
/// registration is undone and null is returned.
///
/// # Safety
/// `function` may be called with `context` until it is unregistered.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeRegisterProcessorChangeCallback(
    function: PROCESSOR_CALLBACK_FUNCTION,
    context: *mut c_void,
    flags: u32,
) -> *mut callback::Registration {
    let Some(object) = processor_add_object() else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller guarantees `function` is callable with `context`; `object` stays alive through `register`.
    let registration =
        unsafe { callback::register(&object, function as *const () as usize, context.addr()) };
    drop(object);
    if registration.is_null() || flags & KE_PROCESSOR_CHANGE_ADD_EXISTING == 0 {
        return registration;
    }
    let processors = online_count_u32();
    let mut operation = STATUS_SUCCESS;
    for index in 0..processors {
        operation = STATUS_SUCCESS;
        // SAFETY: caller guarantees `function` may be called with `context`.
        unsafe {
            notify_processor(
                function,
                context,
                index,
                KE_PROCESSOR_ADD_START_NOTIFY,
                STATUS_SUCCESS,
                &mut operation,
            );
        }
        if operation < 0 {
            // SAFETY: `registration` was just returned by `callback::register`.
            unsafe { callback::unregister(registration) };
            let refused = operation;
            for started in 0..index {
                // SAFETY: caller guarantees `function` may be called with `context`.
                unsafe {
                    notify_processor(
                        function,
                        context,
                        started,
                        KE_PROCESSOR_ADD_FAILURE_NOTIFY,
                        refused,
                        &mut operation,
                    );
                }
            }
            return core::ptr::null_mut();
        }
    }
    let status = operation;
    for index in 0..processors {
        // SAFETY: caller guarantees `function` may be called with `context`.
        unsafe {
            notify_processor(
                function,
                context,
                index,
                KE_PROCESSOR_ADD_COMPLETE_NOTIFY,
                status,
                &mut operation,
            );
        }
    }
    registration
}

/// [`KeGetRecommendedSharedDataAlignment`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetrecommendedshareddataalignment):
/// the bytes of a cache line.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeGetRecommendedSharedDataAlignment() -> u32 {
    crate::executive::rundown::CACHE_LINE
}

/// [`KeFlushIoBuffers`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushiobuffers):
/// make the caches and memory agree about the buffer an MDL describes,
/// before or after a device reads or writes it. Nothing on x86-64,
/// whose caches a device's access goes through; on arm64 the buffer's
/// lines are written back and dropped.
///
/// # Safety
/// `mdl` describes a buffer mapped in the address space.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeFlushIoBuffers(
    mdl: *const nk_ntabi::io::MDL,
    _read_operation: u8,
    _dma_operation: u8,
) {
    let start_va_slot = mdl
        .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::MDL, StartVa))
        .cast::<*mut c_void>();
    let byte_offset_slot = mdl
        .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::MDL, ByteOffset))
        .cast::<u32>();
    let byte_count_slot = mdl
        .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::MDL, ByteCount))
        .cast::<u32>();
    // SAFETY: caller guarantees `mdl` is a readable MDL.
    let start_va = unsafe { start_va_slot.read() };
    // SAFETY: caller guarantees `mdl` is a readable MDL.
    let byte_offset = unsafe { byte_offset_slot.read() };
    // SAFETY: caller guarantees `mdl` is a readable MDL.
    let byte_count = unsafe { byte_count_slot.read() };
    let start = start_va.cast::<u8>().wrapping_add(byte_offset as usize);
    arch::sync_dcache(start.addr(), byte_count as usize);
}

/// [`KeFlushWriteBuffer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keflushwritebuffer):
/// have every store this processor has made reach memory before
/// anything after is done.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeFlushWriteBuffer() {
    // SeqCst: full-barrier ABI required by `KeFlushWriteBuffer`.
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// `KeStartDynamicProcessor`: dynamic CPU hot-add (`acpi.sys`). NK uses a
/// static SMP processor topology discovered at boot, so hot-adding processors
/// at runtime honestly reports `STATUS_NOT_SUPPORTED`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeStartDynamicProcessor(
    _context: *mut core::ffi::c_void,
    _hardware_id: u32,
    _group: u16,
    _processor_number: *mut u32,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}
