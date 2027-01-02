//! Safe thread metadata, lifecycle, passive-rank, creation, and idle-loop
//! operations extracted from `kernel/kcore/thread.rs`.

#![deny(unsafe_code)]

use super::*;

impl Thread {
    /// Accumulated CPU counter cycles for this thread, including the live
    /// slice since the last tick/switch if `self` is currently running here.
    pub(crate) fn cycle_time_now(&self, now: u64) -> u64 {
        let mut total = self
            .kernel_cycles
            .load(Ordering::Relaxed)
            .saturating_add(self.user_cycles.load(Ordering::Relaxed));
        if !self.idle && core::ptr::eq(self, current()) {
            let irq = arch::InterruptsOff::new();
            let prev = arch::percpu()
                .dispatcher()
                .local
                .last_switch_counter
                .get(&irq);
            if prev != 0 {
                total = total.saturating_add(now.saturating_sub(prev));
            }
        }
        total
    }

    /// Accumulated kernel-mode execution time (100 ns units).
    pub(crate) fn kernel_time(&self) -> i64 {
        let mut cyc = self.kernel_cycles.load(Ordering::Relaxed);
        if !self.idle && core::ptr::eq(self, current()) {
            let irq = arch::InterruptsOff::new();
            let prev = arch::percpu()
                .dispatcher()
                .local
                .last_switch_counter
                .get(&irq);
            if prev != 0 {
                cyc = cyc.saturating_add(arch::counter().saturating_sub(prev));
            }
        }
        cycles_to_100ns(cyc)
    }

    /// Accumulated user-mode execution time (100 ns units).
    pub(crate) fn user_time(&self) -> i64 {
        cycles_to_100ns(self.user_cycles.load(Ordering::Relaxed))
    }

    /// Borrow `KTHREAD.MiscFlags`.
    #[inline]
    pub(crate) fn misc_flags(&self) -> &AtomicU32 {
        self.atomic_u32(layout::field::MISC_FLAGS)
    }

    /// Borrow `ETHREAD.CrossThreadFlags`.
    #[inline]
    pub(crate) fn cross_thread_flags(&self) -> &AtomicU32 {
        self.atomic_u32(layout::field::CROSS_THREAD_FLAGS)
    }

    /// Read this thread's I/O priority (`CrossThreadFlags.ThreadIoPriority`, `0..=4`).
    #[inline]
    pub(crate) fn io_priority(&self) -> u32 {
        (self.cross_thread_flags().load(Ordering::Acquire) >> layout::THREAD_IO_PRIORITY_SHIFT) & 7
    }

    /// Update this thread's I/O priority (`CrossThreadFlags.ThreadIoPriority`, `0..=4`).
    #[inline]
    pub(crate) fn set_io_priority(&self, priority: u32) {
        let mask = !(7u32 << layout::THREAD_IO_PRIORITY_SHIFT);
        let bits = (priority & 7) << layout::THREAD_IO_PRIORITY_SHIFT;
        self.cross_thread_flags()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some((cur & mask) | bits)
            })
            .ok();
    }

    /// Read this thread's page priority (`CrossThreadFlags.ThreadPagePriority`, `0..=5`).
    #[inline]
    pub(crate) fn page_priority(&self) -> u32 {
        (self.cross_thread_flags().load(Ordering::Acquire) >> layout::THREAD_PAGE_PRIORITY_SHIFT)
            & 7
    }

    /// Update this thread's page priority (`CrossThreadFlags.ThreadPagePriority`, `0..=5`).
    #[inline]
    pub(crate) fn set_page_priority(&self, priority: u32) {
        let mask = !(7u32 << layout::THREAD_PAGE_PRIORITY_SHIFT);
        let bits = (priority & 7) << layout::THREAD_PAGE_PRIORITY_SHIFT;
        self.cross_thread_flags()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some((cur & mask) | bits)
            })
            .ok();
    }

    /// Whether this thread is currently attached to a foreign process's address
    /// space (`KTHREAD.ApcStateIndex != 0`).
    #[inline]
    pub(crate) fn is_attached(&self) -> bool {
        self.atomic_u8(layout::field::APC_STATE_INDEX)
            .load(Ordering::Relaxed)
            != 0
    }

    /// Whether this thread has a pending termination request.
    #[inline]
    pub(crate) fn is_terminating(&self) -> bool {
        self.state_word.has_reason(thread_reason::TERMINATING)
    }

    /// Record this thread's exit status (if still `STATUS_PENDING`).
    #[inline]
    pub(crate) fn set_exit_status(&self, status: nk_ntabi::status::NTSTATUS) {
        self.record_exit_status(status);
    }

    /// Read this thread's recorded exit status (`STATUS_PENDING` if still running).
    #[inline]
    pub(crate) fn exit_status(&self) -> nk_ntabi::status::NTSTATUS {
        self.read_exit_status()
    }

    /// Set `ThreadHideFromDebugger` on this thread.
    #[inline]
    pub(crate) fn set_hide_from_debugger(&self, hide: bool) {
        self.set_hidden(hide);
    }

    /// Read `ThreadHideFromDebugger` on this thread.
    #[inline]
    pub(crate) fn hide_from_debugger(&self) -> bool {
        self.is_hidden()
    }

    /// Read `KTHREAD.Affinity` (`Mask` and `Group`) atomically.
    #[inline]
    pub(crate) fn affinity(&self) -> GroupAffinity {
        self.affinity_seq.read(|| {
            let group = self
                .atomic_u16(layout::field::AFFINITY_GROUP)
                .load(Ordering::Acquire);
            let mask = self
                .atomic_u64(layout::field::AFFINITY)
                .load(Ordering::Acquire);
            GroupAffinity::new(group, mask)
        })
    }

    /// Write `KTHREAD.Affinity` (`Group` and `Mask`) under the tear-free
    /// sequence counter. Callers must hold this thread's `ObjectLock` (or hold
    /// exclusive ownership prior to publication).
    #[inline]
    pub(super) fn set_affinity_fields(&self, ga: GroupAffinity) {
        self.affinity_seq.write(|| {
            self.atomic_u16(layout::field::AFFINITY_GROUP)
                .store(ga.group, Ordering::Release);
            self.atomic_u64(layout::field::AFFINITY)
                .store(ga.mask, Ordering::Release);
        });
    }

    /// Read `KTHREAD.UserAffinity` (`Mask` and `Group`) atomically.
    #[inline]
    pub(crate) fn user_affinity(&self) -> GroupAffinity {
        let mask = self
            .atomic_u64(layout::field::USER_AFFINITY)
            .load(Ordering::Acquire);
        let group = self
            .atomic_u16(layout::field::USER_AFFINITY_GROUP)
            .load(Ordering::Acquire);
        GroupAffinity::new(group, mask)
    }

    /// Write `KTHREAD.UserAffinity` (`Group` and `Mask`).
    #[inline]
    pub(super) fn set_user_affinity_fields(&self, ga: GroupAffinity) {
        self.atomic_u16(layout::field::USER_AFFINITY_GROUP)
            .store(ga.group, Ordering::Release);
        self.atomic_u64(layout::field::USER_AFFINITY)
            .store(ga.mask, Ordering::Release);
    }

    /// Store `KTHREAD.UserIdealProcessor` as a Windows `PROCESSOR_NUMBER`
    /// (`Group: u16` in low 16 bits, `Number: u8` in byte 2, `Reserved: u8 = 0`).
    #[inline]
    pub(super) fn set_user_ideal_processor_number(&self, group: u16, number: u8) {
        let encoded = u32::from(group) | (u32::from(number) << 16);
        self.atomic_u32(layout::field::USER_IDEAL_PROCESSOR)
            .store(encoded, Ordering::Release);
    }

    /// Decode `KTHREAD.UserIdealProcessor` into a flat system processor index.
    #[inline]
    pub(super) fn user_ideal_processor_index(&self) -> u32 {
        let encoded = self
            .atomic_u32(layout::field::USER_IDEAL_PROCESSOR)
            .load(Ordering::Acquire);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PROCESSOR_NUMBER.Group is low 16 bits and Number is byte 2"
        )]
        let (group, num) = (encoded as u16, (encoded >> 16) as u8);
        let idx = super::super::smp::topology().index_from_number(group, num, 0);
        if idx != crate::lib::kcore::topology::INVALID_INDEX {
            idx
        } else {
            0
        }
    }

    /// Update this thread's user/active `GROUP_AFFINITY` (`ThreadGroupInformation`),
    /// migrating immediately if this is the running thread and its current CPU is
    /// no longer allowed.
    pub(crate) fn set_group_affinity(
        &self,
        given: GROUP_AFFINITY,
    ) -> Result<(), nk_ntabi::status::NTSTATUS> {
        let topo = super::super::smp::topology();
        let online = super::super::smp::online_set();
        let Some(clamped) = sched::system_group_affinity(
            GroupAffinity::from_abi(given),
            given.Reserved,
            &topo,
            &online,
        ) else {
            return Err(nk_ntabi::status::STATUS_INVALID_PARAMETER);
        };
        let allowed = topo.expand_group_affinity(clamped);
        let is_self = core::ptr::eq(self, current());
        let old = is_self.then(|| hold_processor("NtSetInformationThread(ThreadGroupInformation)"));
        let updated_active = self.with_object_state(|_| {
            let new_ideal = u32::try_from(sched::ideal_within_set(
                &allowed,
                self.ideal_processor() as usize,
            ))
            .unwrap_or(0);
            let (ideal_g, ideal_n) = topo
                .number_from_index(new_ideal)
                .unwrap_or((clamped.group, 0));
            self.set_user_affinity_fields(clamped);
            self.set_user_ideal_processor_number(ideal_g, ideal_n);
            let sys_active = self.misc_flags().load(Ordering::Acquire)
                & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE
                != 0;
            if !sys_active {
                self.set_affinity_fields(clamped);
                let _ = self.set_ideal_processor(new_ideal);
                true
            } else {
                false
            }
        });
        if let Some(old) = old {
            finish_affinity_change(updated_active.then(|| self.affinity()), old);
        }
        Ok(())
    }

    /// Swap `KTHREAD.IdealProcessor` and return the previous value.
    #[inline]
    pub(crate) fn set_ideal_processor(&self, cpu: u32) -> u32 {
        self.atomic_u32(layout::field::IDEAL_PROCESSOR)
            .swap(cpu, Ordering::AcqRel)
    }

    /// Read `KTHREAD.IdealProcessor`.
    #[inline]
    pub(crate) fn ideal_processor(&self) -> u32 {
        self.atomic_u32(layout::field::IDEAL_PROCESSOR)
            .load(Ordering::Acquire)
    }

    /// Persist `ThreadNameInformation` on this thread without allocating.
    #[inline]
    pub(crate) fn set_name(&self, name: alloc::vec::Vec<u16>) {
        let prev = {
            let mut slot = self.thread_name.lock();
            core::mem::replace(&mut *slot, name)
        };
        drop(prev);
    }

    /// Fallibly clone `ThreadNameInformation` from this thread.
    #[inline]
    pub(crate) fn name(&self) -> Result<alloc::vec::Vec<u16>, nk_ntabi::status::NtError> {
        let slot = self.thread_name.lock();
        let mut out = alloc::vec::Vec::new();
        out.try_reserve_exact(slot.len())
            .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
        out.extend_from_slice(&slot);
        Ok(out)
    }

    pub(in crate::kcore) fn stops(&self) -> &super::super::suspend::Stops {
        &self.stops
    }

    /// Whether this is a thread of the kernel's, not a user process's.
    pub(in crate::kcore) fn is_system_thread(&self) -> bool {
        self.misc_flags().load(Ordering::Relaxed) & layout::MISC_FLAG_SYSTEM_THREAD != 0
    }

    /// Suspend this thread once more. Returns the count before.
    pub(crate) fn suspend(&self) -> Result<u32, nk_ntabi::status::NtError> {
        if self.is_terminating() {
            return Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_THREAD_IS_TERMINATING
            ));
        }
        let before = self.with_object_state(|st| {
            let before = st.suspend_count;
            if before < super::super::suspend::MAXIMUM_SUSPEND_COUNT {
                st.suspend_count = before + 1;
                if before == 0 {
                    self.state_word.set_reason(thread_reason::SUSPEND_PENDING);
                }
            }
            before
        });
        if before == super::super::suspend::MAXIMUM_SUSPEND_COUNT {
            return Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_SUSPEND_COUNT_EXCEEDED
            ));
        }
        if before == 0 {
            super::super::suspend::stop(self);
        }
        Ok(before)
    }

    pub(in crate::kcore) fn suspend_count(&self) -> u32 {
        self.with_object_state(|st| st.suspend_count)
    }

    /// Mark a thread not yet begun as suspended once: it stops before it
    /// first enters user mode.
    #[inline]
    pub(crate) fn mark_suspended(&self) {
        self.set_initial_suspended();
    }

    /// Decrement this thread's suspend count, letting it go on if the count
    /// drops from 1 to 0. Returns the previous suspend count.
    pub(crate) fn resume(&self) -> u32 {
        let prev = self.decrement_suspend_count();
        if prev == 1 {
            super::super::suspend::go(self);
        }
        prev
    }

    /// Publish this thread into `PspCidTable` once its owning process (`CID[0]`),
    /// TEB, and start address are initialized. Idempotent.
    pub(crate) fn publish_cid(this: &object::object::ObRef<Self>) {
        if !this.claim_cid_publish() {
            return;
        }
        let [pid, tid] = this.cid();
        if let Some(hooks) = THREAD_HOOKS.try_get() {
            (hooks.on_publish_cid)(tid, pid, this);
        }
    }

    /// Borrow this thread's unified atomic state word (also serving as its wait
    /// register).
    #[inline]
    pub(crate) fn state_word(&self) -> &ThreadState {
        &self.state_word
    }

    /// Borrow this thread's wait register (alias for [`Self::state_word`]).
    #[inline]
    pub(crate) fn wait_register(&self) -> &ThreadState {
        &self.state_word
    }

    /// Borrow the spin lock guarding this thread's APC queues (`Rank::Apc`).
    #[inline]
    pub(crate) fn apc_lock(&self) -> &SpinLock<ApcLock> {
        &self.apc
    }

    /// The processor this thread currently runs on or is queued for.
    #[inline]
    pub(crate) fn processor(&self) -> usize {
        self.atomic_u32(layout::field::NEXT_PROCESSOR)
            .load(Ordering::Acquire) as usize
    }

    /// Read `KTHREAD.CombinedApcDisable` (`KernelApcDisable | (SpecialApcDisable << 16)`)
    /// atomically from the two `AtomicI16` counters without mixing plain and
    /// atomic accesses.
    #[inline]
    pub(crate) fn combined_apc_disable(&self) -> u32 {
        let kernel = self
            .atomic_i16(layout::field::KERNEL_APC_DISABLE)
            .load(Ordering::Relaxed)
            .cast_unsigned();
        let special = self
            .atomic_i16(layout::field::SPECIAL_APC_DISABLE)
            .load(Ordering::Relaxed)
            .cast_unsigned();
        u32::from(kernel) | (u32::from(special) << 16)
    }

    /// Attach `wf` as this thread's owning worker factory if the thread has
    /// not already exited. Returns `true` on success or `false` if already
    /// bound/exited (dropping `wf` outside `object_state`).
    pub(crate) fn bind_worker_factory(&self, wf: object::object::ObRef) -> bool {
        let mut rejected = None;
        let bound = self.with_object_state(|st| {
            if !st.worker_factory_exited && st.worker_factory.is_none() {
                st.worker_factory = Some(wf);
                true
            } else {
                rejected = Some(wf);
                false
            }
        });
        drop(rejected);
        bound
    }

    /// Mark this thread exited in its worker-factory slot and return the bound
    /// factory reference (if any) so the caller can clean up outside the lock.
    pub(crate) fn take_worker_factory_on_exit(&self) -> Option<object::object::ObRef> {
        self.with_object_state(|st| {
            st.worker_factory_exited = true;
            st.worker_factory.take()
        })
    }

    pub(super) fn claim_cid_publish(&self) -> bool {
        self.with_object_state(|st| !core::mem::replace(&mut st.cid_published, true))
    }

    pub(super) fn set_initial_suspended(&self) {
        self.with_object_state(|st| {
            st.suspend_count = 1;
            self.state_word.set_reason(thread_reason::SUSPEND_PENDING);
        });
    }

    pub(in crate::kcore) fn clear_suspend_count(&self) {
        self.with_object_state(|st| {
            st.suspend_count = 0;
            self.state_word.clear_reason(thread_reason::SUSPEND_PENDING);
        });
    }

    pub(super) fn decrement_suspend_count(&self) -> u32 {
        self.with_object_state(|st| {
            let cur = st.suspend_count;
            if cur > 0 {
                st.suspend_count = cur - 1;
                if cur == 1 {
                    self.state_word.clear_reason(thread_reason::SUSPEND_PENDING);
                }
            }
            cur
        })
    }

    pub(super) fn record_exit_status(&self, status: nk_ntabi::status::NTSTATUS) {
        self.with_object_state(|st| {
            if st.exit_status == nk_ntabi::status::STATUS_PENDING {
                st.exit_status = status;
            }
        });
    }

    pub(super) fn read_exit_status(&self) -> nk_ntabi::status::NTSTATUS {
        self.with_object_state(|st| st.exit_status)
    }

    pub(super) fn set_hidden(&self, hide: bool) {
        self.with_object_state(|st| st.hide_from_debugger = hide);
    }

    pub(super) fn is_hidden(&self) -> bool {
        self.with_object_state(|st| st.hide_from_debugger)
    }

    pub(super) fn claim_start(&self) -> bool {
        self.with_object_state(|st| {
            if st.start_claimed == 0 {
                st.start_claimed = 1;
                true
            } else {
                false
            }
        })
    }

    pub(super) fn claim_discard(&self) -> (bool, bool) {
        self.with_object_state(|st| {
            if st.start_claimed == 0 {
                st.start_claimed = 2;
                let was_published = core::mem::replace(&mut st.cid_published, false);
                (true, was_published)
            } else {
                (false, false)
            }
        })
    }

    pub(super) fn mark_uncounted_tracked(&self) {
        self.with_object_state(|st| st.uncounted_tracked = true);
    }

    pub(super) fn take_uncounted_tracked(&self) -> bool {
        self.with_object_state(|st| core::mem::replace(&mut st.uncounted_tracked, false))
    }
}

/// Create a thread that runs `entry(argument)` at `thread_priority` on
/// the processors in the mask `affinity` (Group 0), and make it ready. With
/// `keep`, the caller gets a reference of its own.
pub(super) fn create_thread(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
    keep: bool,
) -> Result<*mut Thread, &'static str> {
    create_thread_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::new(0, affinity),
        keep,
    )
}

/// Create a thread as [`create_referenced`] does, but do not make it
/// ready or publish its CID yet: it is published and runs once [`Thread::begin`]
/// has started it, or never, if [`Thread::discard`] takes it back. For a creator
/// that has something to do that may fail before the thread may run.
pub(crate) fn create_unstarted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    create_unstarted_unpublished(entry, argument, thread_priority, affinity)
}

/// Create an unstarted thread without publishing it in `PspCidTable` yet;
/// callers that assign a non-System process, TEB, or start address call
/// [`Thread::publish_cid`] after initialization completes.
pub(crate) fn create_unstarted_unpublished(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    create_unstarted_unpublished_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::new(0, affinity),
    )
}

/// Create an unstarted unpublished thread bound to `affinity` in any active
/// processor group.
pub(crate) fn create_unstarted_unpublished_in_group(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: GroupAffinity,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    let self_ref = new_thread_in_group(entry, argument, thread_priority, affinity, true)?;
    let caller_ref = self_ref.clone();
    // Retain the thread's creation self-reference until `bury()` / `discard()`.
    let _ = self_ref.into_typed_raw();
    Ok(caller_ref)
}

/// Read the current thread's intrusive `OpenPacket` stack head.
pub(crate) fn open_packet_head() -> OpenPacketHead {
    let Some(me) = CurrentThread::get() else {
        return OpenPacketHead::NULL;
    };
    let irq = arch::InterruptsOff::new();
    OpenPacketHead(me.thread().open_packet_head.get(&irq))
}

/// Replace the current thread's intrusive `OpenPacket` stack head, returning
/// the previous head.
pub(crate) fn swap_open_packet_head(head: OpenPacketHead) -> OpenPacketHead {
    let Some(me) = CurrentThread::get() else {
        return OpenPacketHead::NULL;
    };
    let irq = arch::InterruptsOff::new();
    OpenPacketHead(me.thread().open_packet_head.replace(&irq, head.0))
}

/// Read the active syscall `KEXCEPTION_FRAME` pointer on the running thread.
#[allow(dead_code)] // x86-64 user-syscall exception frame hook.
pub(crate) fn active_ef() -> u64 {
    let Some(me) = CurrentThread::get() else {
        return 0;
    };
    let irq = arch::InterruptsOff::new();
    me.thread().active_ef.get(&irq)
}

/// Mark that the current syscall replaced the user context (`NtContinue` /
/// `NtRaiseException`) and must return via full `iretq` without overwriting `Rax`.
pub(crate) fn set_force_iret(v: bool) {
    if let Some(me) = CurrentThread::get() {
        let irq = arch::InterruptsOff::new();
        me.thread().force_iret.set(&irq, v);
    }
}

/// Read and clear the `force_iret` flag on the running thread.
pub(crate) fn take_force_iret() -> bool {
    let Some(me) = CurrentThread::get() else {
        return false;
    };
    let irq = arch::InterruptsOff::new();
    me.thread().force_iret.replace(&irq, false)
}

/// Read the running thread's saved user-mode debug registers.
#[allow(dead_code)]
pub(crate) fn debug_regs() -> arch::DebugRegs {
    let Some(me) = CurrentThread::get() else {
        return arch::DebugRegs::empty();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().debug_regs.get(&irq)
}

/// Update the running thread's saved user-mode debug registers.
#[allow(dead_code)]
pub(crate) fn set_debug_regs(regs: arch::DebugRegs) {
    if let Some(me) = CurrentThread::get() {
        let irq = arch::InterruptsOff::new();
        me.thread().debug_regs.set(&irq, regs);
    }
}

/// Read the head of the running thread's active `KeSaveExtendedProcessorState`
/// chain (`XSTATE_SAVE.Prev` linked list).
pub(crate) fn xstate_save_head() -> *mut nk_ntabi::seh::x64::XSTATE_SAVE {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().xstate_save_head.get(&irq)
}

/// Replace the head of the running thread's active `KeSaveExtendedProcessorState`
/// chain and return the previous head.
pub(crate) fn replace_xstate_save_head(
    next: *mut nk_ntabi::seh::x64::XSTATE_SAVE,
) -> *mut nk_ntabi::seh::x64::XSTATE_SAVE {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().xstate_save_head.replace(&irq, next)
}

/// Read the active `KeUserModeCallback` frame pointer on the running thread.
pub(crate) fn callback_frame() -> *mut u8 {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().callback_frame.get(&irq)
}

/// Record a pending `NtCallbackReturn` status on the running thread so the
/// syscall assembly exit transfers to `nk_callback_return` only after all
/// inner Rust frames have returned cleanly.
pub(crate) fn set_pending_callback_return(status: nk_ntabi::status::NTSTATUS) {
    let irq = arch::InterruptsOff::new();
    let encoded = (1u64 << 32) | u64::from(status.cast_unsigned());
    if let Some(me) = CurrentThread::get() {
        me.thread().pending_cb_return.set(&irq, encoded);
    }
}

/// Consume any pending `NtCallbackReturn` status recorded on the running thread.
pub(crate) fn take_pending_callback_return() -> Option<nk_ntabi::status::NTSTATUS> {
    let me = CurrentThread::get()?;
    let irq = arch::InterruptsOff::new();
    let raw = me.thread().pending_cb_return.replace(&irq, 0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "low 32 bits of pending_cb_return hold the encoded NTSTATUS"
    )]
    let status = (raw as u32).cast_signed();
    (raw != 0).then_some(status)
}

/// Record acquisition of passive lock `id` at `rank` on the running thread.
pub(crate) fn passive_ranks_enter(
    id: usize,
    rank: u8,
) -> Option<Result<(), crate::lib::kcore::PassiveViolation>> {
    with_passive_ranks_inner(|h| h.acquire(id, rank))
}

/// Record release of passive lock `id` on the running thread.
pub(crate) fn passive_ranks_leave(id: usize) {
    let _ = with_passive_ranks_inner(|h| h.release(id));
}

/// Whether the running thread currently holds ranked passive lock `id`.
pub(crate) fn passive_ranks_contains(id: usize) -> bool {
    with_passive_ranks_inner(|h| h.contains(id)).unwrap_or(false)
}

/// Highest passive lock rank held by the running thread, or `0` if none.
pub(crate) fn passive_ranks_max_rank() -> u8 {
    with_passive_ranks_inner(|h| h.max_rank()).unwrap_or(0)
}

/// Number of ranked passive locks currently held by the running thread.
pub(crate) fn passive_ranks_depth() -> usize {
    with_passive_ranks_inner(|h| h.depth()).unwrap_or(0)
}

/// The current thread's execution state flags.
pub(crate) fn execution_state() -> u32 {
    let irq = arch::InterruptsOff::new();
    CurrentThread::current().execution_state.get(&irq)
}

/// Swap the current thread's execution state flags
/// (`NtSetThreadExecutionState`), returning the previous flags.
pub(crate) fn swap_execution_state(new_flags: u32) -> u32 {
    let irq = arch::InterruptsOff::new();
    CurrentThread::current()
        .execution_state
        .replace(&irq, new_flags)
}

/// `NtWaitForAlertByThreadId` core: wait on the calling thread's per-thread alert
/// latch (used by `ntdll` SRW locks, condition variables, and `RtlWaitOnAddress`).
pub(crate) fn wait_for_alert_by_thread_id_captured(due: Option<i64>) -> NtResult {
    let me = CurrentThread::get().expect("wait_for_alert_by_thread_id before thread init");
    // Always use `USER_MODE` so process termination (`request_terminate`) wakes
    // a thread sleeping here even when invoked from kernel selftest threads.
    let st = me
        .thread()
        .tid_alert_event()
        .wait_as(due, super::super::PreviousMode::User, false);
    if st == 0 {
        Ok(NtSuccess::ALERTED)
    } else {
        NtSuccess::from_status(st as nk_ntabi::status::NTSTATUS)
    }
}

/// Create a thread and forget it: it frees itself when it ends. The
/// pointer returned is for identification only.
pub(crate) fn create(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<*mut Thread, &'static str> {
    create_thread(entry, argument, thread_priority, affinity, false)
}

/// Create a thread as [`create`] does, one [`count`] does not count: an
/// executive worker thread, which the work queues make when work waits
/// and end when it has long been idle (`ex::work`).
pub(crate) fn create_uncounted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<*mut Thread, &'static str> {
    let thread = create_uncounted_unstarted(entry, argument, thread_priority, affinity)?;
    Thread::begin(&thread);
    Ok(thread.as_ptr())
}

/// As [`create_uncounted`], but not yet published or made ready: the caller
/// records the thread in its pool state and then calls [`Thread::begin`], so
/// the thread cannot run or be observed in `PspCidTable` before its pool counts it.
pub(crate) fn create_uncounted_unstarted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    let self_ref = new_thread(entry, argument, thread_priority, affinity, false)?;
    let caller_ref = self_ref.clone();
    // Retain the thread's creation self-reference until `bury()` / `discard()`.
    let _ = self_ref.into_typed_raw();
    Ok(caller_ref)
}

/// Lock-free atomic snapshot of `(idling, running_priority)` for processor
/// `number`, packed into one [`PeekU16`] written under that CPU's `Rank::Ready`
/// lock.
pub(super) fn cpu_ready_state(number: usize) -> (bool, u8) {
    arch::percpu_of(number).map_or((false, u8::MAX), |p| {
        unpack_running_state(p.dispatcher().running_state.peek_acquire())
    })
}

/// Lock-free effective `(idling, effective_priority)` for fallback placement
/// after [`try_claim_idle_cpu`] found no unclaimed idle CPU: combines
/// `running_state` with `ready_mask` so an already-claimed idle CPU whose
/// reschedule IPI has not yet switched out of idle reports the priority of
/// its queued work instead of `(true, 0)`, preventing wake bursts from
/// stacking onto a single freshly-claimed CPU.
pub(super) fn cpu_effective_state(number: usize) -> (bool, u8) {
    arch::percpu_of(number).map_or((false, u8::MAX), |p| {
        let disp = p.dispatcher();
        let (is_idle, running_prio) = unpack_running_state(disp.running_state.peek_acquire());
        let mask = disp.ready_mask.load(Ordering::Acquire);
        if mask != 0 {
            let queued_max = u8::try_from(31 - mask.leading_zeros()).unwrap_or(31);
            (false, running_prio.max(queued_max))
        } else {
            (is_idle, running_prio)
        }
    })
}

/// Whether processor `number` is running its idle thread.
pub(super) fn idling(number: usize) -> bool {
    cpu_ready_state(number).0
}

/// Wake one idle processor among `allowed`, other than this one, so
/// that it looks for work to take.
pub(super) fn wake_an_idle(allowed: GroupAffinity) {
    let me = pcr::current_processor() as usize;
    let allowed_set = super::super::smp::topology()
        .expand_group_affinity(allowed)
        .without(me);
    let target = try_claim_idle_cpu(&allowed_set, usize::MAX)
        .or_else(|| sched::idle_to_wake_set(&allowed_set, me, idling));
    if let Some(number) = target
        && let Some(there) = arch::percpu_of(number)
    {
        // The request outlives the interrupt: if that processor is
        // between looking for work and halting, it looks again.
        there
            .dispatcher()
            .switch_wanted
            .store(true, Ordering::Release);
        arch::ipi_send(number);
    }
}

/// Give up the processor until a waker makes this thread ready, unless
/// one has already claimed it. Called at `DISPATCH_LEVEL` by a thread
/// whose wait has begun.
pub(crate) fn sleep() {
    dispatch(Leaving::Wait);
}

/// Whether this processor has threads waiting in its deferred-ready list.
#[inline]
pub(in crate::kcore) fn has_deferred_ready(irq: &arch::InterruptsOff) -> bool {
    !arch::percpu()
        .dispatcher()
        .local
        .deferred_head
        .get(irq)
        .is_null()
}

/// Arm this processor's deferred-ready self-interrupt flag under `irq` if not
/// already armed, returning `true` when the caller should issue the
/// `DISPATCH_LEVEL` self-interrupt.
#[inline]
pub(in crate::kcore) fn arm_deferred_notify(irq: &arch::InterruptsOff) -> bool {
    let local = &arch::percpu().dispatcher().local;
    !local.deferred_notified.get(irq) && {
        local.deferred_notified.set(irq, true);
        true
    }
}

/// Check under an existing `InterruptsOff` window whether this processor has
/// deferred-ready threads and is returning to an unguarded `>= DISPATCH_LEVEL`
/// caller outside a DPC; arms `deferred_notified` and returns `true` when the
/// caller should issue `arch::self_interrupt(arch::DPC.0)` after unmasking.
#[inline]
pub(in crate::kcore) fn should_notify_deferred_masked(irq: &arch::InterruptsOff) -> bool {
    let local = &arch::percpu().dispatcher().local;
    !local.deferred_head.get(irq).is_null()
        && !local.deferred_notified.get(irq)
        && !super::super::dpc::running_masked(irq)
        && super::super::percpu::PerCpu::held_depth(irq) == 0
        && super::super::percpu::PerCpu::irql_depth(irq) == 0
        && {
            local.deferred_notified.set(irq, true);
            true
        }
}

/// If this processor has deferred-ready threads and is returning to an
/// unguarded `>= DISPATCH_LEVEL` caller outside a DPC (e.g. a WDK driver that
/// raised `CR8` inline and may lower it inline without calling `KeLowerIrql`),
/// arm one `DISPATCH_LEVEL` self-interrupt so deferred wakes flush as soon as
/// `CR8` drops below `DISPATCH_LEVEL`.
#[inline]
pub(in crate::kcore) fn notify_deferred_if_unguarded() {
    let notify = {
        let irq = arch::InterruptsOff::new();
        should_notify_deferred_masked(&irq)
    };
    if notify {
        arch::self_interrupt(arch::DPC.0);
    }
}

/// Whether this processor has been asked to reconsider what it runs.
pub(crate) fn switch_wanted() -> bool {
    arch::percpu()
        .dispatcher()
        .switch_wanted
        .load(Ordering::Acquire)
}

/// Reconsider what this processor runs. Called at `DISPATCH_LEVEL`, from
/// the end of an interrupt, with no lock held.
pub(crate) fn preempt() {
    arch::percpu()
        .dispatcher()
        .switch_wanted
        .store(false, Ordering::Release);
    dispatch(Leaving::Preempt);
}

impl Thread {
    /// Consume any pending cross-CPU quantum refill request on this thread's
    /// owner CPU (with interrupts masked). Returns `true` if refilled.
    #[inline]
    pub(super) fn consume_quantum_reset(&self, irq: &arch::InterruptsOff) -> bool {
        if self.state_word.take_quantum_reset() {
            self.quantum.set(irq, QUANTUM_100NS);
            true
        } else {
            false
        }
    }
}

/// What a processor does when it has nothing else to do: run whatever
/// becomes ready, and otherwise wait for an interrupt.
pub(crate) fn idle_loop() -> ! {
    let dispatcher = arch::percpu().dispatcher();
    loop {
        // Cleared before looking: a request that arrives while this
        // processor looks, or after, is still there when it has looked.
        dispatcher.switch_wanted.store(false, Ordering::Release);
        yield_now();
        // An interrupt between deciding to halt and halting would be
        // slept through, so decide with interrupts off — but never spin
        // on `ready.lock()` with interrupts masked (a remote holder may be
        // preempted into an `IPI_LEVEL` broadcast waiting on this CPU).
        let mask = arch::interrupts_off();
        if let Some(ready) = dispatcher.ready.try_lock() {
            let has_deferred = {
                let irq = arch::InterruptsOff::new();
                has_deferred_ready(&irq)
            };
            let halt = ready.queues.highest().is_none()
                && !dispatcher.switch_wanted.load(Ordering::Acquire)
                && !has_deferred;
            if halt {
                mark_cpu_idle(pcr::current_processor() as usize);
            }
            drop(ready);
            if halt {
                super::super::time::enter_idle();
                arch::wait_for_interrupt(mask);
                continue;
            }
        }
        arch::interrupts_restore(mask);
        let has_deferred = {
            let irq = arch::InterruptsOff::new();
            has_deferred_ready(&irq)
        };
        if has_deferred {
            let _d = irql::raise_to(irql::DISPATCH_LEVEL);
            flush_deferred_ready();
        }
    }
}

/// Have processor `number` reconsider what it runs, at the end of a
/// `DISPATCH_LEVEL` interrupt (`DPC`). Sending `DPC` rather than an
/// `IPI_LEVEL` interrupt lets hardware coalesce redundant preemption requests
/// while the target is already at `>= DISPATCH_LEVEL` and prevents priority-
/// churn storms from starving remote `CLOCK_LEVEL` timer interrupts.
pub(super) fn reconsider(number: usize) {
    let Some(there) = arch::percpu_of(number) else {
        return;
    };
    there
        .dispatcher()
        .switch_wanted
        .store(true, Ordering::Release);
    if number == pcr::current_processor() as usize {
        arch::self_interrupt(arch::DPC.0);
    } else {
        arch::interrupt_processor(number, arch::DPC.0);
    }
}
