//! More than one processor.
//!
//! The boot processor starts the others one at a time. Each sets up its
//! own state (the architecture's part), starts its clock, reports that it
//! is running, and becomes its own idle thread (`thread.rs`).

use super::{irql, thread, time};
use crate::executive::callback;
use crate::hal::platform;
use crate::memory::stack::{KernelStack, StackBounds};
use crate::{arch, memory};
use alloc::vec::Vec;
use core::ffi::c_void;
#[cfg(feature = "selftest")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use nk_bootinfo::BootInfo;
use nk_kcore::topology::{self, CpuSet, GroupTopology, MultiRecord};
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::ke::{
    KE_PROCESSOR_ADD_COMPLETE_NOTIFY, KE_PROCESSOR_ADD_FAILURE_NOTIFY,
    KE_PROCESSOR_ADD_START_NOTIFY, KE_PROCESSOR_CHANGE_ADD_EXISTING,
    KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT, MAXIMUM_GROUPS, PROCESSOR_CALLBACK_FUNCTION,
    PROCESSOR_NUMBER,
};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
#[cfg(feature = "selftest")]
use nk_ntabi::status::{STATUS_INFO_LENGTH_MISMATCH, STATUS_UNSUCCESSFUL};

/// Bit `n % 64` in word `n / 64` is set once flat processor `n` is running.
/// The boot processor (0) is online from the start.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): monotonic online-CPU bitmask published on AP startup
static ONLINE: [AtomicU64; MAXIMUM_GROUPS] = {
    let mut words = [const { AtomicU64::new(0) }; MAXIMUM_GROUPS];
    words[0] = AtomicU64::new(1);
    words
};

/// [`KeNumberProcessors`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/kenumberprocessors):
/// exported single-byte count of active processors in group 0.
#[allow(non_upper_case_globals)]
pub(crate) static KeNumberProcessors: crate::debug::variables::Variable<AtomicU8> =
    crate::debug::variables::Variable::new(AtomicU8::new(1));

/// Boot-discovered processor group topology. Falls back to the 1-CPU boot
/// processor topology before `hal::platform::init`.
pub(crate) fn topology() -> GroupTopology {
    platform::try_get().map_or_else(|| GroupTopology::new(1, 64), |p| *p.topology())
}

/// [`KeQueryActiveProcessors`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessors):
/// the bitmask of currently active processors in group 0.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryActiveProcessors() -> usize {
    crate::rt::usize_from_u64(online_group(0))
}

/// How long a processor gets to report in: 100 ns units. Generous; an
/// emulated machine with many processors starts them slowly.
const START_TIMEOUT: u64 = 5 * 10_000_000;

/// The stack each processor started on, handed off to its idle thread in
/// [`super::thread::init_cpu`].
static STACKS: super::SpinLock<Vec<Option<KernelStack>>> =
    super::SpinLock::new(super::Rank::TableLeaf, Vec::new());

/// Record the stack processor `number` starts on, returning its bounds.
pub(crate) fn set_stack(number: usize, stack: KernelStack) -> StackBounds {
    let bounds = stack.bounds();
    let mut stacks = STACKS.lock();
    if stacks.len() <= number {
        stacks.resize_with(number + 1, || None);
    }
    let prev = stacks[number].replace(stack);
    debug_assert!(prev.is_none(), "CPU {number} boot stack set twice");
    bounds
}

/// Take ownership of the stack processor `number` started on for its idle thread.
pub(crate) fn take_stack(number: usize) -> KernelStack {
    STACKS
        .lock()
        .get_mut(number)
        .and_then(Option::take)
        .expect("CPU boot stack already taken or never set")
}

/// The set of all currently running processors across every group.
pub(crate) fn online_set() -> CpuSet {
    let mut words = [0u64; MAXIMUM_GROUPS];
    for (dst, src) in words.iter_mut().zip(&ONLINE) {
        *dst = src.load(Ordering::Acquire);
    }
    CpuSet::from_words(words)
}

/// Bitmask of currently running processors in processor `group` (bits `0..group_size`).
pub(crate) fn online_group(group: u16) -> u64 {
    topology().group_affinity(group, &online_set())
}

pub(crate) fn online_count() -> usize {
    online_set().count() as usize
}

pub(crate) fn online_count_u32() -> u32 {
    online_set().count()
}

/// Number of processor groups with at least one online processor (`1..=MAXIMUM_GROUPS`).
pub(crate) fn active_group_count() -> u16 {
    let topo = topology();
    let online = online_set();
    let mut count = 0u16;
    for g in 0..topo.group_count() {
        if topo.group_affinity(g, &online) != 0 {
            count += 1;
        }
    }
    count.max(1)
}

/// `ALL_PROCESSOR_GROUPS`.
const ALL_PROCESSOR_GROUPS: u16 = topology::ALL_GROUPS;

/// [`KeQueryActiveProcessorCountEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcountex):
/// the processors running in `group`, or across all groups for `ALL_PROCESSOR_GROUPS`.
pub(crate) fn active_processor_count(group: u16) -> u32 {
    topology().active_count_in_group(group, &online_set())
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

pub(crate) fn is_online(number: usize) -> bool {
    let word = number / 64;
    word < MAXIMUM_GROUPS && (ONLINE[word].load(Ordering::Acquire) & (1u64 << (number % 64))) != 0
}

/// Start every processor firmware listed besides this one. Returns how
/// many are running; a processor that cannot be started is an error.
pub(crate) fn start_all(info: &BootInfo) -> Result<usize, &'static str> {
    let cpus = platform::get().cpus().len();
    if cpus <= 1 {
        return Ok(online_count());
    }
    arch::smp_prepare(info)?;
    let mut started_ok = Ok(());
    for number in 1..cpus {
        if !arch::cpu_prepare(number) {
            started_ok = Err("no memory for a processor's state");
            break;
        }
        if let Err(why) = super::dpc::prepare_cpu(number) {
            started_ok = Err(why);
            break;
        }
        let Some(stack) = memory::stack::alloc() else {
            started_ok = Err("no memory for a processor's stack");
            break;
        };
        let bounds = set_stack(number, stack);
        // SAFETY: `smp_prepare` and `cpu_prepare(number)` succeeded and `bounds` is exclusively owned.
        if let Err(why) = unsafe { arch::cpu_start(number, bounds.top) } {
            started_ok = Err(why);
            break;
        }
        let deadline = time::interrupt_time() + START_TIMEOUT;
        while !is_online(number) {
            if time::interrupt_time() > deadline {
                kprintln!("ke: processor {number} did not start");
                started_ok = Err("a processor did not start");
                break;
            }
            core::hint::spin_loop();
        }
        if started_ok.is_err() {
            break;
        }
    }
    // Always tear down the low-memory SMP trampoline before returning, even on
    // partial AP bring-up failure.
    arch::smp_finish();
    started_ok?;
    Ok(online_count())
}

/// Where a started processor arrives once the architecture layer has set
/// up its tables, its PCR and its interrupt controller.
pub(crate) fn ap_main(number: usize) -> ! {
    debug_assert_eq!(super::pcr::current_processor() as usize, number);
    // SAFETY: AP bootstrap completes at `PASSIVE_LEVEL` before entering idle loop.
    unsafe { arch::set_irql(irql::PASSIVE_LEVEL) };
    time::start_cpu();
    // The stack this processor was started on becomes its idle thread's.
    if let Err(why) = thread::init_cpu(take_stack(number)) {
        panic!("processor {number}: {why}");
    }
    if let Some((0, _)) = u32::try_from(number)
        .ok()
        .and_then(|n| topology().number_from_index(n))
    {
        KeNumberProcessors.0.fetch_add(1, Ordering::AcqRel);
    }
    if let Some(word) = ONLINE.get(number / 64) {
        word.fetch_or(1u64 << (number % 64), Ordering::Release);
    }
    // SAFETY: AP bootstrap is complete and no masked-IRQ guard is held.
    unsafe { arch::enable_interrupts() };
    thread::idle_loop()
}

#[cfg(feature = "selftest")]
/// Every processor firmware listed is running, and each takes its own
/// clock interrupts. Returns the number running.
pub(crate) fn self_test() -> Result<usize, &'static str> {
    let cpus = platform::get().cpus().len();
    let topo = topology();
    if online_count() != cpus {
        return Err("not every processor firmware listed is running");
    }
    let g0 = active_processor_count(0);
    if u32::from(KeNumberProcessors.0.load(Ordering::Acquire)) != g0 {
        return Err("KeNumberProcessors does not match group 0 active processor count");
    }
    if active_processor_count(ALL_PROCESSOR_GROUPS) as usize != online_count()
        || active_processor_count(topo.group_count()) != 0
    {
        return Err("active processor counts do not match the configured processor groups");
    }
    for g in 0..topo.group_count() {
        if active_processor_count(g) != u32::from(topo.group_size(g)) {
            return Err("a processor group does not have all its configured processors online");
        }
    }
    let before: Vec<u64> = (0..cpus)
        .map(|n| arch::percpu_of(n).map_or(0, |p| p.ticks()))
        .collect();
    time::stall(250_000);
    for (number, &was) in before.iter().enumerate() {
        let now = arch::percpu_of(number).map_or(0, |p| p.ticks());
        // 16 expected in a quarter second.
        if now - was < 8 {
            return Err("a processor is not taking clock interrupts");
        }
    }
    Ok(cpus)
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
    let index = super::pcr::current_processor();
    if !number.is_null() {
        let info = super::pcr::current_group_info();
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

/// Convert a `PROCESSOR_NUMBER` into a zero-based system processor index (or
/// `topology::INVALID_INDEX` if out of range).
pub(crate) fn processor_index_from_number(number: PROCESSOR_NUMBER) -> u32 {
    let idx = topology().index_from_number(number.Group, number.Number, number.Reserved);
    if idx != topology::INVALID_INDEX && is_online(idx as usize) {
        idx
    } else {
        topology::INVALID_INDEX
    }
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
    super::pcr::current_group()
}

/// Highest active NUMA node number (`active_group_count() - 1`).
pub(crate) fn highest_node_number() -> u16 {
    active_group_count().saturating_sub(1)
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
/// at `index`. Undocumented; as the pinned kernel fills it in. Windows
/// does not look whether there is such a processor; NK stops the
/// system if there is none.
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

/// The name of the callback object processor changes are notified
/// through, which Windows and NK make at start.
const PROCESSOR_ADD: [u16; 22] = {
    let text = b"\\Callback\\ProcessorAdd";
    let mut wide = [0u16; 22];
    let mut i = 0;
    while i < text.len() {
        wide[i] = text[i] as u16;
        i += 1;
    }
    wide
};
/// Open `\Callback\ProcessorAdd`.
fn processor_add_object() -> Option<crate::object::object::ObRef<callback::Callback>> {
    callback::open_by_name(&PROCESSOR_ADD).ok()
}

/// Tell `function` of the processor at `index`: `state` and `status`
/// in the context, and `operation` for it to set.
///
/// # Safety
/// `function` may be called with `context`.
unsafe fn notify_processor(
    function: PROCESSOR_CALLBACK_FUNCTION,
    context: *mut c_void,
    index: u32,
    state: u32,
    status: NTSTATUS,
    operation: &mut NTSTATUS,
) {
    let (group, in_group) = topology().number_from_index(index).unwrap_or((0, 0));
    let mut change = KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT {
        State: state,
        NtNumber: index,
        Status: status,
        ProcNumber: PROCESSOR_NUMBER {
            Group: group,
            Number: in_group,
            Reserved: 0,
        },
    };
    // SAFETY: per the contract; the two pointers are to this frame, for
    // the length of the call. If the routine does not return, NK owes
    // nothing: no lock is held.
    unsafe {
        super::seh::call(
            function as *const () as usize,
            [
                context.addr(),
                (&raw mut change).addr(),
                core::ptr::from_mut(operation).addr(),
                0,
            ],
            &super::seh::Guard::Nothing,
        );
    }
}

/// [`KeRegisterProcessorChangeCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterprocessorchangecallback):
/// have `function` told when a processor is added. As on Windows this
/// registers it with the callback object `\Callback\ProcessorAdd`, and
/// what is returned is that registration; null if it could not be made.
/// NK adds no processor while it runs, so the object is never notified.
///
/// With `KE_PROCESSOR_CHANGE_ADD_EXISTING` the routine is called here
/// for the processors there are, as the pinned kernel calls it: for
/// each in turn that its addition starts, then for each that it is
/// complete. If the routine refuses one, by setting the status it is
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

#[cfg(feature = "selftest")]
/// How often the test's processor-change routine was called, by state.
static NOTES: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
#[cfg(feature = "selftest")]
/// How often it was told something it should not have been.
static WRONG_NOTES: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "selftest")]
/// The status it refuses a processor with.
const REFUSED: NTSTATUS = nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;

#[cfg(feature = "selftest")]
/// The test's processor-change routine: each state's calls come for
/// the processors in order, each named right. Its context is one more
/// than the processor to refuse, or zero.
///
/// # Safety
/// Called as a `PROCESSOR_CALLBACK_FUNCTION`.
unsafe extern "C" fn noted(
    context: *mut c_void,
    change: *mut KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT,
    operation: *mut NTSTATUS,
) {
    // SAFETY: per the contract.
    let change = unsafe { change.read_unaligned() };
    let Some(notes) = NOTES.get(change.State as usize) else {
        WRONG_NOTES.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let nth = notes.fetch_add(1, Ordering::Relaxed);
    let (exp_group, exp_num) = topology().number_from_index(nth).unwrap_or((0, u8::MAX));
    let named = PROCESSOR_NUMBER {
        Group: exp_group,
        Number: exp_num,
        Reserved: 0,
    };
    let status = if change.State == KE_PROCESSOR_ADD_FAILURE_NOTIFY {
        REFUSED
    } else {
        STATUS_SUCCESS
    };
    if change.NtNumber != nth || change.ProcNumber != named || change.Status != status {
        WRONG_NOTES.fetch_add(1, Ordering::Relaxed);
    }
    if change.State == KE_PROCESSOR_ADD_START_NOTIFY && context.addr() == nth as usize + 1 {
        // SAFETY: per the contract.
        unsafe { operation.write_unaligned(REFUSED) };
    }
}

#[cfg(feature = "selftest")]
#[allow(deprecated)]
/// A processor-change routine is registered with
/// `\Callback\ProcessorAdd`; asked to, it is told of each processor
/// there is, start then completion; refusing one undoes it all.
fn processor_change_test(processors: u32) -> Result<(), &'static str> {
    let notes = || {
        let taken = [0, 1, 2].map(|state: usize| NOTES[state].swap(0, Ordering::Relaxed));
        (taken, WRONG_NOTES.swap(0, Ordering::Relaxed))
    };
    let register = |refuse: usize, flags: u32| {
        // SAFETY: the routine takes any context.
        unsafe {
            KeRegisterProcessorChangeCallback(
                noted,
                core::ptr::without_provenance_mut(refuse),
                flags,
            )
        }
    };
    notes();
    // Registered only: told nothing until the object is notified.
    let quiet = register(0, 0);
    if quiet.is_null() || notes() != ([0, 0, 0], 0) {
        return Err("a processor-change routine was not registered, or was called unasked");
    }
    // SAFETY: the registration just made; unregistering takes it off
    // the callback object's list, where it must therefore be.
    unsafe { callback::ExUnregisterCallback(quiet) };

    let told = register(0, KE_PROCESSOR_CHANGE_ADD_EXISTING);
    let seen = notes();
    if !told.is_null() {
        // SAFETY: the registration just made.
        unsafe { callback::ExUnregisterCallback(told) };
    }
    if told.is_null() || seen != ([processors, processors, 0], 0) {
        return Err("the routine was not told of each processor there is, start then completion");
    }

    // The last processor is refused: the ones before it are told.
    let refused = register(processors as usize, KE_PROCESSOR_CHANGE_ADD_EXISTING);
    if !refused.is_null() || notes() != ([processors, 0, processors - 1], 0) {
        return Err("a refused processor did not undo the registration");
    }
    Ok(())
}

#[cfg(feature = "selftest")]
/// `KeQueryLogicalProcessorRelationship` tells the length first, then
/// writes a package and a core for each processor, one NUMA node per group,
/// the group record, and nothing past the length.
fn relationships_test(processors: u32) -> Result<(), &'static str> {
    use nk_ntabi::sysinfo::{
        GROUP_RELATIONSHIP_HEADER, NUMA_NODE_RELATIONSHIP_ENTRY, PROCESSOR_GROUP_INFO,
        PROCESSOR_RELATIONSHIP_ENTRY,
    };
    const ALL: u32 = nk_ntabi::sysinfo::RELATION_ALL;
    const GUARD: u8 = 0xA5;
    let topo = topology();
    let group_count = u32::from(topo.group_count());
    let expected = processors * 0x60 + group_count * 0x30 + 0x20 + group_count * 0x30;
    let mut buffer = alloc::vec![GUARD; expected as usize + 1];
    let information = buffer.as_mut_ptr();
    let mut length = 0u32;
    let null = core::ptr::null();
    // SAFETY: pointers are to locals; `length == 0` queries the required size.
    let status =
        unsafe { KeQueryLogicalProcessorRelationship(null, ALL, information, &raw mut length) };
    if status != STATUS_INFO_LENGTH_MISMATCH || length != expected {
        return Err("the records' length was not told to a caller with no buffer");
    }
    // SAFETY: pointers are to locals and `buffer` has room for `expected` bytes.
    let status =
        unsafe { KeQueryLogicalProcessorRelationship(null, ALL, information, &raw mut length) };
    if status != STATUS_SUCCESS || length != expected {
        return Err("the records were not written into a buffer of their length");
    }
    for processor in 0..processors {
        let (exp_group, exp_num) = topo
            .number_from_index(processor)
            .ok_or("processor missing from topology")?;
        let off = processor as usize * 0x60;
        let package = <PROCESSOR_RELATIONSHIP_ENTRY as nk_pod::FromBytes>::read_from(
            &buffer[off..off + 0x30],
        )
        .ok_or("package relationship record truncated")?;
        let core = <PROCESSOR_RELATIONSHIP_ENTRY as nk_pod::FromBytes>::read_from(
            &buffer[off + 0x30..off + 0x60],
        )
        .ok_or("core relationship record truncated")?;
        let own = 1usize << exp_num;
        if (
            package.Relationship,
            package.Size,
            package.GroupMask.Group,
            package.GroupMask.Mask,
        ) != (3, 0x30, exp_group, own)
            || (
                core.Relationship,
                core.Size,
                core.GroupMask.Group,
                core.GroupMask.Mask,
            ) != (0, 0x30, exp_group, own)
            || (core.GroupCount, core.Flags) != (1, 0)
        {
            return Err("a processor is not a core of its own in a package of its own");
        }
    }
    let nodes_base = processors as usize * 0x60;
    for g in 0..topo.group_count() {
        let off = nodes_base + usize::from(g) * 0x30;
        let node = <NUMA_NODE_RELATIONSHIP_ENTRY as nk_pod::FromBytes>::read_from(
            &buffer[off..off + 0x30],
        )
        .ok_or("NUMA node record truncated")?;
        if (
            node.Relationship,
            node.Size,
            node.NodeNumber,
            node.GroupMask.Group,
        ) != (1, 0x30, u32::from(g), g)
            || node.GroupMask.Mask as u64 != online_group(g)
        {
            return Err("a NUMA node record does not match its processor group");
        }
    }
    let group_base = nodes_base + group_count as usize * 0x30;
    let hdr = <GROUP_RELATIONSHIP_HEADER as nk_pod::FromBytes>::read_from(
        &buffer[group_base..group_base + 0x20],
    )
    .ok_or("group relationship header truncated")?;
    let expected_group_size = 0x20 + group_count * 0x30;
    if (
        hdr.Relationship,
        hdr.Size,
        hdr.MaximumGroupCount,
        hdr.ActiveGroupCount,
    ) != (
        4,
        expected_group_size,
        topo.group_count(),
        topo.group_count(),
    ) {
        return Err("the group relationship header does not match the configured groups");
    }
    for g in 0..topo.group_count() {
        let off = group_base + 0x20 + usize::from(g) * 0x30;
        let info = <PROCESSOR_GROUP_INFO as nk_pod::FromBytes>::read_from(&buffer[off..off + 0x30])
            .ok_or("processor group info entry truncated")?;
        if info.ActiveProcessorCount != topo.group_size(g)
            || info.MaximumProcessorCount != topo.group_size(g)
            || info.ActiveProcessorMask as u64 != online_group(g)
        {
            return Err("a processor group info entry does not match its online processors");
        }
    }
    if buffer[expected as usize..].iter().any(|&b| b != GUARD) {
        return Err("the records were written past their length");
    }
    // One processor: its core alone; a processor there is not.
    let (last_group, last_num) = topo
        .number_from_index(processors - 1)
        .ok_or("last processor missing from topology")?;
    let mut number = PROCESSOR_NUMBER {
        Group: last_group,
        Number: last_num,
        Reserved: 0,
    };
    length = 0x30;
    // SAFETY: pointers are to locals and `buffer` has at least `0x30` bytes.
    let status = unsafe {
        KeQueryLogicalProcessorRelationship(&raw const number, 0, information, &raw mut length)
    };
    let core = <PROCESSOR_RELATIONSHIP_ENTRY as nk_pod::FromBytes>::read_from(&buffer[..0x30])
        .ok_or("single-processor core record truncated")?;
    if status != STATUS_SUCCESS
        || length != 0x30
        || core.GroupMask.Group != last_group
        || core.GroupMask.Mask != 1usize << last_num
    {
        return Err("the core of one processor was not its own record");
    }
    number.Group = topo.group_count();
    number.Number = 0;
    length = 0x1234;
    // SAFETY: pointers are to locals; invalid processor returns before writing `information`.
    let status = unsafe {
        KeQueryLogicalProcessorRelationship(&raw const number, 0, information, &raw mut length)
    };
    if status != STATUS_INVALID_PARAMETER || length != 0x1234 {
        return Err("a processor there is not has relationships");
    }
    // Caches: none is known.
    // SAFETY: pointers are to locals; cache relationship returns `STATUS_UNSUCCESSFUL`.
    let status =
        unsafe { KeQueryLogicalProcessorRelationship(null, 2, information, &raw mut length) };
    if status != STATUS_UNSUCCESSFUL || length != 0 {
        return Err("a relationship with no record did not fail");
    }
    Ok(())
}

#[cfg(feature = "selftest")]
#[allow(deprecated)]
/// The processor queries answer consistently across every active group and
/// NUMA node. Returns the total online processors.
pub(crate) fn queries_test() -> Result<u32, &'static str> {
    let processors = online_count_u32();
    let topo = topology();
    let group_count = topo.group_count();
    let mut number = PROCESSOR_NUMBER {
        Group: 9,
        Number: 9,
        Reserved: 9,
    };
    let mut affinity = GROUP_AFFINITY {
        Mask: 0,
        Group: 9,
        Reserved: [9; 3],
    };
    let mut count = 0u16;
    let old = irql::raise(irql::DISPATCH_LEVEL);
    let here = super::pcr::current_processor();
    let here_info = super::pcr::current_group_info();
    let here_node = KeGetCurrentNodeNumber();
    // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
    let index = unsafe { KeGetCurrentProcessorNumberEx(&raw mut number) };
    // SAFETY: null output pointer is explicitly permitted by `KeGetCurrentProcessorNumberEx`.
    let null = unsafe { KeGetCurrentProcessorNumberEx(core::ptr::null_mut()) };
    irql::lower(old);
    if (index, null) != (here, here)
        || (number.Group, number.Number) != (u16::from(here_info.group), here_info.group_index)
        || here_node != u16::from(here_info.group)
    {
        return Err("KeGetCurrentProcessorNumberEx is not this processor's group and index");
    }
    // SAFETY: `&raw const number` points to a local `PROCESSOR_NUMBER`.
    let idx = unsafe { KeGetProcessorIndexFromNumber(&raw const number) };
    if idx != here {
        return Err("a processor's number did not lead back to its index");
    }
    number.Group = group_count;
    // SAFETY: `&raw const number` points to a local `PROCESSOR_NUMBER`.
    let bad_idx = unsafe { KeGetProcessorIndexFromNumber(&raw const number) };
    if bad_idx != topology::INVALID_INDEX {
        return Err("an out-of-range group has a processor index");
    }
    let (exp_last_group, exp_last_num) = topo
        .number_from_index(processors - 1)
        .ok_or("last processor missing from topology")?;
    // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
    let last_status = unsafe { KeGetProcessorNumberFromIndex(processors - 1, &raw mut number) };
    let last_num = (number.Group, number.Number, number.Reserved);
    // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
    let oob_status = unsafe { KeGetProcessorNumberFromIndex(processors, &raw mut number) };
    if last_status != STATUS_SUCCESS
        || last_num != (exp_last_group, exp_last_num, 0)
        || oob_status != STATUS_INVALID_PARAMETER
    {
        return Err("KeGetProcessorNumberFromIndex did not name the last processor only");
    }
    for g in 0..group_count {
        // SAFETY: `&raw mut affinity` and `&raw mut count` point to locals.
        unsafe { KeQueryNodeActiveAffinity(g, &raw mut affinity, &raw mut count) };
        if (affinity.Mask as u64, affinity.Group, count)
            != (online_group(g), g, u16::from(topo.group_size(g)))
        {
            return Err("a NUMA node does not match its group's running processors");
        }
        if KeQueryMaximumProcessorCountEx(g) != u32::from(topo.group_size(g))
            || active_processor_count(g) != u32::from(topo.group_size(g))
            || KeQueryGroupAffinity(g) as u64 != online_group(g)
        {
            return Err("group processor counts or affinity do not match topology");
        }
    }
    // SAFETY: `&raw mut affinity` points to a local; null count is permitted.
    unsafe { KeQueryNodeActiveAffinity(group_count, &raw mut affinity, core::ptr::null_mut()) };
    if affinity.Mask != 0 {
        return Err("a node there is not has processors");
    }
    if KeQueryMaximumProcessorCountEx(ALL_PROCESSOR_GROUPS) != processors
        || KeQueryMaximumProcessorCountEx(group_count) != 0
        || KeQueryActiveGroupCount() != group_count
        || KeQueryMaximumGroupCount() != group_count
        || highest_node_number() != group_count - 1
        || KeQueryGroupAffinity(group_count) != 0
        || KeGetRecommendedSharedDataAlignment() != 64
    {
        return Err("group counts, highest node, or cache line do not match topology");
    }
    relationships_test(processors)?;
    processor_change_test(processors)?;
    let mut one = GROUP_AFFINITY {
        Mask: 0,
        Group: 9,
        Reserved: [9; 3],
    };
    // SAFETY: a local.
    unsafe { KeProcessorGroupAffinity(&raw mut one, processors - 1) };
    if (one.Mask, one.Group, one.Reserved) != (1usize << exp_last_num, exp_last_group, [0; 3]) {
        return Err("KeProcessorGroupAffinity is not the one processor asked for");
    }
    KeReportCacheIncoherentDevice();
    // A buffer flushed for a device still holds what was written.
    let mut buffer = [0x5Au8; 200];
    #[expect(
        clippy::disallowed_methods,
        reason = "selftest initializes stack C ABI MDL"
    )]
    // SAFETY: a zeroed `MDL` is a valid C ABI struct to fill in.
    let mut mdl = unsafe { core::mem::zeroed::<nk_ntabi::io::MDL>() };
    let page = (&raw mut buffer)
        .cast::<u8>()
        .map_addr(|address| address & !0xFFF);
    mdl.StartVa = page.cast();
    mdl.ByteOffset = u32::try_from((&raw mut buffer).addr() & 0xFFF).unwrap_or(0);
    mdl.ByteCount = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `mdl` describes the live stack `buffer` mapped in the address space.
    unsafe { KeFlushIoBuffers(&raw const mdl, 1, 1) };
    KeFlushWriteBuffer();
    if buffer != [0x5A; 200] {
        return Err("flushing a buffer for a device changed it");
    }
    if KeStartDynamicProcessor(0, core::ptr::null_mut()) != nk_ntabi::status::STATUS_NOT_SUPPORTED {
        return Err("KeStartDynamicProcessor did not return STATUS_NOT_SUPPORTED");
    }
    Ok(processors)
}

/// `KeStartDynamicProcessor`: dynamic CPU hot-add (`acpi.sys`). NK uses a
/// static SMP processor topology discovered at boot, so hot-adding processors
/// at runtime honestly reports `STATUS_NOT_SUPPORTED`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeStartDynamicProcessor(
    _processor_number: u32,
    _proc_number: *mut core::ffi::c_void,
) -> nk_ntabi::status::NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}
