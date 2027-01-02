//! More than one processor.
//!
//! The boot processor starts the others one at a time. Each sets up its
//! own state (the architecture's part), starts its clock, reports that it
//! is running, and becomes its own idle thread (`thread.rs`).

pub(super) use super::{irql, thread, time};
pub(super) use crate::hal::platform;
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::topology::{self, CpuSet, GroupTopology};
pub(super) use crate::memory::stack::{KernelStack, StackBounds};
pub(super) use crate::{arch, memory};
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
pub(super) use nk_ntabi::ke::{
    KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT, MAXIMUM_GROUPS, PROCESSOR_CALLBACK_FUNCTION,
    PROCESSOR_NUMBER,
};
pub(super) use nk_ntabi::status::NTSTATUS;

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
pub(super) const ALL_PROCESSOR_GROUPS: u16 = topology::ALL_GROUPS;

/// [`KeQueryActiveProcessorCountEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcountex):
/// the processors running in `group`, or across all groups for `ALL_PROCESSOR_GROUPS`.
pub(crate) fn active_processor_count(group: u16) -> u32 {
    topology().active_count_in_group(group, &online_set())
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
    // Idle APs stretch up to 100 ms (bounded tickless idle); 350 ms gives
    // >= 3 idle intervals so oversubscribed >64-CPU VMs reliably observe
    // >= 2 ticks while still catching any broken AP clock.
    time::stall(350_000);
    let me = super::pcr::current_processor() as usize;
    for (number, &was) in before.iter().enumerate() {
        let now = arch::percpu_of(number).map_or(0, |p| p.ticks());
        // Busy CPU ticks at ~64 Hz (~16 in 250 ms); idle APs stretch to bounded
        // tickless idle (<= 100 ms, >= 2 ticks in 250 ms; 0 means clock broken).
        let min_ticks = if number == me { 8 } else { 2 };
        if now - was < min_ticks {
            return Err("a processor is not taking clock interrupts");
        }
    }
    Ok(cpus)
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

/// Highest active NUMA node number (`active_group_count() - 1`).
pub(crate) fn highest_node_number() -> u16 {
    active_group_count().saturating_sub(1)
}

/// The name of the callback object processor changes are notified
/// through, which Windows and NK make at start.
/// Boot-time callbacks registered by `executive::callback` so `kcore::smp`
/// handles `KeRegisterProcessorChangeCallback` without importing `executive`.
pub(crate) struct ProcessorAddHooks {
    /// Register `(function, context)` on `\Callback\ProcessorAdd`.
    pub register: unsafe fn(usize, usize) -> *mut c_void,
    /// Unregister an opaque handle returned by `register`.
    pub unregister: unsafe fn(*mut c_void),
}

static PROCESSOR_ADD_HOOKS: crate::lib::kcore::BootOnce<ProcessorAddHooks> =
    crate::lib::kcore::BootOnce::new();

/// Register `\Callback\ProcessorAdd` hooks once during boot.
pub(crate) fn register_processor_add_hooks(hooks: ProcessorAddHooks) {
    PROCESSOR_ADD_HOOKS.init(hooks);
}

/// Register `(function, context)` on `\Callback\ProcessorAdd`.
///
/// # Safety
/// `function` may be called with `context` until unregistered.
pub(super) unsafe fn register_processor_add(function: usize, context: usize) -> *mut c_void {
    let Some(hooks) = PROCESSOR_ADD_HOOKS.try_get() else {
        return core::ptr::null_mut();
    };
    // SAFETY: per the contract.
    unsafe { (hooks.register)(function, context) }
}

/// Unregister a handle returned by [`register_processor_add`].
///
/// # Safety
/// `registration` came from [`register_processor_add`] and is unregistered once.
pub(super) unsafe fn unregister_processor_add(registration: *mut c_void) {
    if let Some(hooks) = PROCESSOR_ADD_HOOKS.try_get() {
        // SAFETY: per the contract.
        unsafe { (hooks.unregister)(registration) };
    }
}

/// Tell `function` of the processor at `index`: `state` and `status`
/// in the context, and `operation` for it to set.
///
/// # Safety
/// `function` may be called with `context`.
pub(super) unsafe fn notify_processor(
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

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;
    use core::sync::atomic::AtomicU32;
    use nk_ntabi::interrupt::GROUP_AFFINITY;
    use nk_ntabi::ke::{
        KE_PROCESSOR_ADD_FAILURE_NOTIFY, KE_PROCESSOR_ADD_START_NOTIFY,
        KE_PROCESSOR_CHANGE_ADD_EXISTING,
    };
    use nk_ntabi::status::{
        STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
    };

    /// How often the test's processor-change routine was called, by state.
    static NOTES: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
    /// How often it was told something it should not have been.
    static WRONG_NOTES: AtomicU32 = AtomicU32::new(0);
    /// The status it refuses a processor with.
    const REFUSED: NTSTATUS = nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;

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
                super::super::exports::KeRegisterProcessorChangeCallback(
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
        unsafe { unregister_processor_add(quiet) };

        let told = register(0, KE_PROCESSOR_CHANGE_ADD_EXISTING);
        let seen = notes();
        if !told.is_null() {
            // SAFETY: the registration just made.
            unsafe { unregister_processor_add(told) };
        }
        if told.is_null() || seen != ([processors, processors, 0], 0) {
            return Err(
                "the routine was not told of each processor there is, start then completion",
            );
        }

        // The last processor is refused: the ones before it are told.
        let refused = register(processors as usize, KE_PROCESSOR_CHANGE_ADD_EXISTING);
        if !refused.is_null() || notes() != ([processors, 0, processors - 1], 0) {
            return Err("a refused processor did not undo the registration");
        }
        Ok(())
    }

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
        let status = unsafe {
            super::super::exports::KeQueryLogicalProcessorRelationship(
                null,
                ALL,
                information,
                &raw mut length,
            )
        };
        if status != STATUS_INFO_LENGTH_MISMATCH || length != expected {
            return Err("the records' length was not told to a caller with no buffer");
        }
        // SAFETY: pointers are to locals and `buffer` has room for `expected` bytes.
        let status = unsafe {
            super::super::exports::KeQueryLogicalProcessorRelationship(
                null,
                ALL,
                information,
                &raw mut length,
            )
        };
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
            let info =
                <PROCESSOR_GROUP_INFO as nk_pod::FromBytes>::read_from(&buffer[off..off + 0x30])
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
            super::super::exports::KeQueryLogicalProcessorRelationship(
                &raw const number,
                0,
                information,
                &raw mut length,
            )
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
            super::super::exports::KeQueryLogicalProcessorRelationship(
                &raw const number,
                0,
                information,
                &raw mut length,
            )
        };
        if status != STATUS_INVALID_PARAMETER || length != 0x1234 {
            return Err("a processor there is not has relationships");
        }
        // Caches: none is known.
        // SAFETY: pointers are to locals; cache relationship returns `STATUS_UNSUCCESSFUL`.
        let status = unsafe {
            super::super::exports::KeQueryLogicalProcessorRelationship(
                null,
                2,
                information,
                &raw mut length,
            )
        };
        if status != STATUS_UNSUCCESSFUL || length != 0 {
            return Err("a relationship with no record did not fail");
        }
        Ok(())
    }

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
        let here = super::super::pcr::current_processor();
        let here_info = super::super::pcr::current_group_info();
        let here_node = super::super::exports::KeGetCurrentNodeNumber();
        // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
        let index =
            unsafe { super::super::exports::KeGetCurrentProcessorNumberEx(&raw mut number) };
        // SAFETY: null output pointer is explicitly permitted by `KeGetCurrentProcessorNumberEx`.
        let null =
            unsafe { super::super::exports::KeGetCurrentProcessorNumberEx(core::ptr::null_mut()) };
        irql::lower(old);
        if (index, null) != (here, here)
            || (number.Group, number.Number) != (u16::from(here_info.group), here_info.group_index)
            || here_node != u16::from(here_info.group)
        {
            return Err("KeGetCurrentProcessorNumberEx is not this processor's group and index");
        }
        // SAFETY: `&raw const number` points to a local `PROCESSOR_NUMBER`.
        let idx =
            unsafe { super::super::exports::KeGetProcessorIndexFromNumber(&raw const number) };
        if idx != here {
            return Err("a processor's number did not lead back to its index");
        }
        number.Group = group_count;
        // SAFETY: `&raw const number` points to a local `PROCESSOR_NUMBER`.
        let bad_idx =
            unsafe { super::super::exports::KeGetProcessorIndexFromNumber(&raw const number) };
        if bad_idx != topology::INVALID_INDEX {
            return Err("an out-of-range group has a processor index");
        }
        let (exp_last_group, exp_last_num) = topo
            .number_from_index(processors - 1)
            .ok_or("last processor missing from topology")?;
        // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
        let last_status = unsafe {
            super::super::exports::KeGetProcessorNumberFromIndex(processors - 1, &raw mut number)
        };
        let last_num = (number.Group, number.Number, number.Reserved);
        // SAFETY: `&raw mut number` points to a local `PROCESSOR_NUMBER`.
        let oob_status = unsafe {
            super::super::exports::KeGetProcessorNumberFromIndex(processors, &raw mut number)
        };
        if last_status != STATUS_SUCCESS
            || last_num != (exp_last_group, exp_last_num, 0)
            || oob_status != STATUS_INVALID_PARAMETER
        {
            return Err("KeGetProcessorNumberFromIndex did not name the last processor only");
        }
        for g in 0..group_count {
            // SAFETY: `&raw mut affinity` and `&raw mut count` point to locals.
            unsafe {
                super::super::exports::KeQueryNodeActiveAffinity(
                    g,
                    &raw mut affinity,
                    &raw mut count,
                )
            };
            if (affinity.Mask as u64, affinity.Group, count)
                != (online_group(g), g, u16::from(topo.group_size(g)))
            {
                return Err("a NUMA node does not match its group's running processors");
            }
            if super::super::exports::KeQueryMaximumProcessorCountEx(g)
                != u32::from(topo.group_size(g))
                || active_processor_count(g) != u32::from(topo.group_size(g))
                || super::super::exports::KeQueryGroupAffinity(g) as u64 != online_group(g)
            {
                return Err("group processor counts or affinity do not match topology");
            }
        }
        // SAFETY: `&raw mut affinity` points to a local; null count is permitted.
        unsafe {
            super::super::exports::KeQueryNodeActiveAffinity(
                group_count,
                &raw mut affinity,
                core::ptr::null_mut(),
            )
        };
        if affinity.Mask != 0 {
            return Err("a node there is not has processors");
        }
        if super::super::exports::KeQueryMaximumProcessorCountEx(ALL_PROCESSOR_GROUPS) != processors
            || super::super::exports::KeQueryMaximumProcessorCountEx(group_count) != 0
            || super::super::exports::KeQueryActiveGroupCount() != group_count
            || super::super::exports::KeQueryMaximumGroupCount() != group_count
            || highest_node_number() != group_count - 1
            || super::super::exports::KeQueryGroupAffinity(group_count) != 0
            || super::super::exports::KeGetRecommendedSharedDataAlignment() != 64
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
        unsafe { super::super::exports::KeProcessorGroupAffinity(&raw mut one, processors - 1) };
        if (one.Mask, one.Group, one.Reserved) != (1usize << exp_last_num, exp_last_group, [0; 3]) {
            return Err("KeProcessorGroupAffinity is not the one processor asked for");
        }
        super::super::exports::KeReportCacheIncoherentDevice();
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
        unsafe { super::super::exports::KeFlushIoBuffers(&raw const mdl, 1, 1) };
        super::super::exports::KeFlushWriteBuffer();
        if buffer != [0x5A; 200] {
            return Err("flushing a buffer for a device changed it");
        }
        if super::super::exports::KeStartDynamicProcessor(
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null_mut(),
        ) != nk_ntabi::status::STATUS_NOT_SUPPORTED
        {
            return Err("KeStartDynamicProcessor did not return STATUS_NOT_SUPPORTED");
        }
        Ok(processors)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::queries_test;
