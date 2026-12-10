//! Process objects (`EPROCESS`): the System process (PID 4) and user-mode
//! processes created via `NtCreateUserProcess` / `NtCreateProcessEx`.
//!
//! Each process block has `EPROCESS`'s Windows 10 22H2 size and field offsets
//! for every kernel-exported field, plus an owned [`AddressSpace`], handle
//! table, primary token (`se::token`), job pointer, exit rundown protection,
//! and session ID. The System process is created before the first thread with
//! the SYSTEM token and lives for the duration of the boot.

#![allow(non_snake_case, non_upper_case_globals)]

use crate::arch;
use crate::kcore::thread;
use crate::memory::space::AddressSpace;
use crate::object::object;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use nk_ntabi::ke::{KAPC_STATE, KAPC_STATE_NOT_ATTACHED, LIST_ENTRY};
use nk_ntabi::process as layout;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use nk_ntabi::thread as thread_layout;

/// `PsInitialSystemProcess` (`ntddk.h`):
/// the System process. Written once, before the first thread and long
/// before the first driver.
// ATOMIC(protocol(Lock-Free Publication and Claims)): exported PsInitialSystemProcess pointer published once at boot
pub(crate) static PsInitialSystemProcess: crate::export::Variable<AtomicPtr<Process>> =
    crate::export::Variable::new(AtomicPtr::new(core::ptr::null_mut()));

/// The next thread id. Process and thread ids come from one sequence
/// of multiples of four, as on Windows; the System process has the
/// first.
// ATOMIC(stat): monotonic PID/TID generator (multiples of 4)
static NEXT_ID: AtomicU64 = AtomicU64::new(layout::SYSTEM_PROCESS_ID + 4);

/// Make the System process, created at `time` (system time).
/// `IoPriorityNormal`.
pub(crate) const IO_PRIORITY_NORMAL: u32 = 2;
/// `MEMORY_PRIORITY_NORMAL`, the page priority of a normal thread.
pub(crate) const MEMORY_PRIORITY_NORMAL: u32 = 5;

/// Mutable per-process configuration queried and updated by
/// `Nt{Query,Set}InformationProcess` and `Ps{Get,Set}ProcessPriorityClass`.
pub(crate) struct ProcessConfig {
    /// `ProcessPriorityClass`: low byte = Foreground (`0`/`1`), high byte = PriorityClass (`1..=6`, default `2`).
    pub priority_class: u16,
    /// `ProcessDefaultHardErrorMode` (class 12).
    pub default_hard_error_mode: u32,
    /// `ProcessBreakOnTermination` (class 29).
    pub break_on_termination: u32,
    /// `ProcessExecuteFlags` (class 34; defaults to DEP enabled + permanent `0x0A`).
    pub execute_flags: u32,
    /// `ProcessConsoleHostProcess` (class 49 / `0x31`).
    pub console_host_process: u64,
    /// `ProcessRaiseUMExceptionOnInvalidHandleClose` (class 71).
    pub raise_on_invalid_handle_close: u32,
    /// `ProcessMitigationPolicy` (class 52): stored flags payload per policy enum.
    pub mitigation_policies: [u64; super::user::MAX_MITIGATION_POLICIES],
}

impl ProcessConfig {
    const fn new(console_host_process: u64) -> Self {
        Self {
            priority_class: 2u16 << 8,
            default_hard_error_mode: 0,
            break_on_termination: 0,
            execute_flags: 0x0A,
            console_host_process,
            raise_on_invalid_handle_close: 0,
            mitigation_policies: [0; super::user::MAX_MITIGATION_POLICIES],
        }
    }
}

/// NK's process object: Windows' `EPROCESS` at offset 0 (wrapped in
/// [`object::Opaque`] so `&Process` never claims immutability over
/// driver-visible prefix bytes) so any `PEPROCESS` pointer drivers hold is
/// directly a `*mut Process`, followed by NK's own process state.
#[repr(C, align(16))]
pub(crate) struct Process {
    object: object::Opaque<[u8; layout::EPROCESS_SIZE]>,
    /// Per-process user address space (`None` only if absent; System owns its
    /// kernel-space descriptor). Immutable after in-place creation.
    space: Option<AddressSpace>,
    /// Per-process user-mode metadata (`BootOnce` written at most once during
    /// user-process setup; dropped automatically by `Process`'s `Drop` glue).
    user: nk_kcore::BootOnce<alloc::boxed::Box<super::user::UserProcessState>>,
    /// Process Win32 callout state (`0` = uninitialized, `1` = in progress,
    /// `2` = initialized). Distinct from `EPROCESS.Win32Process`, which
    /// `win32kfull!NtUserNotifyProcessCreate` may pre-populate with a skeleton
    /// `W32PROCESS` before `CALLOUT_PROCESS(initialize = 1)` runs in-process.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): monotonic Win32k process callout initialization state
    win32_callout_state: core::sync::atomic::AtomicU8,
    /// Monotonic, never-reused process creation sequence number (used by
    /// `OBJ_EXCLUSIVE` ownership checks so PID reuse cannot spoof ownership).
    seq: u64,
    /// Primary Windows processor group assigned at creation (`0` for System;
    /// round-robined across active groups for user processes).
    primary_group: u16,
    /// Atomic `session_id + 1` (`0` = no session, `1` = Session 0, `2` = Session 1, ...),
    /// kept in sync with `EPROCESS.Session` so `PsGetProcessSessionId{,Ex}` are
    /// wait-free, callable at any IRQL, and immune to `Session` reclamation races.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): wait-free mirror of EPROCESS.Session ID
    session_id_plus_one: core::sync::atomic::AtomicU32,
    /// Process exit rundown protection (`PsAcquireProcessExitSynchronization` /
    /// `PsReleaseProcessExitSynchronization`), drained during `mark_process_terminated`
    /// before closing handles or tearing down user mappings.
    exit_rundown: crate::executive::rundown::Rundown,
    /// Mutable per-process flags, priority class, and mitigation policies.
    config: crate::kcore::SpinLock<ProcessConfig>,
}

// SAFETY: `PROCESS_TYPE` is registered through `Kind<Process>` and constructed
// exclusively via `object::create_in_place` at 16-byte alignment with `EPROCESS`
// at offset 0.
unsafe impl object::TypedBody for Process {
    const TYPE: &'static object::ObjectType = &object::PROCESS_TYPE;
}

// SAFETY: every `PROCESS_TYPE` object is initialized in place before OB header
// publication; all driver-visible prefix bytes and `EX_RUNDOWN_REF` live inside
// `Opaque<T>`, and all post-creation Rust fields (`user`, `win32_callout_state`,
// `session_id_plus_one`, `config`) are interior-mutable (`Sync`) while `space`
// and `seq` are immutable. Compiler auto-traits prove `Process: Send + Sync`.
unsafe impl object::SafeBody for Process {}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Process>();
};

impl Process {
    /// Primary processor group assigned to this process (`0..active_group_count`).
    #[inline]
    pub(crate) fn primary_group(&self) -> u16 {
        self.primary_group
    }

    /// Default [`nk_kcore::topology::GroupAffinity`] for threads created in this process.
    #[inline]
    pub(crate) fn primary_group_affinity(&self) -> nk_kcore::topology::GroupAffinity {
        let g = self.primary_group;
        nk_kcore::topology::GroupAffinity::new(g, crate::kcore::smp::online_group(g))
    }

    /// Take an owned [`object::ObRef<Process>`] on this live `Process`.
    #[inline]
    pub(crate) fn to_ref(&self) -> object::ObRef<Process> {
        // SAFETY: `self` is a live `Process` (`SafeBody`).
        unsafe { object::ObRef::new_typed(core::ptr::from_ref(self).cast_mut()) }
    }

    #[inline(always)]
    fn eprocess_base(&self) -> *mut u8 {
        self.object.as_ptr().cast()
    }

    #[inline(always)]
    fn field_ptr<T>(&self, f: nk_ntabi::Field<layout::EPROCESS, T>) -> *mut T {
        f.ptr_mut(self.eprocess_base())
    }

    #[inline(always)]
    fn atomic_u8(
        &self,
        f: nk_ntabi::Field<layout::EPROCESS, core::sync::atomic::AtomicU8>,
    ) -> &core::sync::atomic::AtomicU8 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `EPROCESS` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    #[inline(always)]
    fn atomic_u32(
        &self,
        f: nk_ntabi::Field<layout::EPROCESS, core::sync::atomic::AtomicU32>,
    ) -> &core::sync::atomic::AtomicU32 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `EPROCESS` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    #[inline(always)]
    fn atomic_ptr(
        &self,
        f: nk_ntabi::Field<layout::EPROCESS, AtomicPtr<c_void>>,
    ) -> &AtomicPtr<c_void> {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `EPROCESS` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    #[inline(always)]
    fn atomic_i64(
        &self,
        f: nk_ntabi::Field<layout::EPROCESS, core::sync::atomic::AtomicI64>,
    ) -> &core::sync::atomic::AtomicI64 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `EPROCESS` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    #[inline(always)]
    fn atomic_u64(&self, f: nk_ntabi::Field<layout::EPROCESS, AtomicU64>) -> &AtomicU64 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `EPROCESS` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Monotonic never-reused process sequence number.
    #[inline(always)]
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    /// True if `self` is the Initial System Process.
    #[inline(always)]
    pub(crate) fn is_system(&self) -> bool {
        core::ptr::eq(self, system())
    }

    /// Address of this `Process` body (used as a stable identity key).
    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    /// Access the per-process Win32 callout initialization state (`0`/`1`/`2`).
    #[inline(always)]
    pub(crate) fn win32_callout_state(&self) -> &core::sync::atomic::AtomicU8 {
        &self.win32_callout_state
    }

    /// The process's [`AddressSpace`].
    #[inline(always)]
    pub(crate) fn space(&self) -> Option<&AddressSpace> {
        self.space.as_ref()
    }

    /// The user process's [`super::user::UserProcessState`], if initialized.
    #[inline(always)]
    pub(crate) fn user_state(&self) -> Option<&super::user::UserProcessState> {
        self.user.try_get().map(alloc::boxed::Box::as_ref)
    }

    /// Attach `state` once to a newly created user process.
    pub(crate) fn set_user_state(&self, state: alloc::boxed::Box<super::user::UserProcessState>) {
        self.user.try_init(state).ok();
    }

    /// Typed root page-table capability for this process (`AddressSpace::root_cap`
    /// for user processes, or `arch::kernel_address_space()` for System).
    #[inline]
    pub(crate) fn page_table_root(&self) -> arch::PageTableRoot {
        self.space()
            .map(crate::memory::space::AddressSpace::root_cap)
            .unwrap_or_else(|| {
                arch::kernel_address_space()
                    .expect("Process::page_table_root before kernel_address_space init")
            })
    }

    /// Unique process ID (`EPROCESS.UniqueProcessId`).
    #[inline]
    pub(crate) fn pid(&self) -> u64 {
        // SAFETY: immutable once initialized in place before publication.
        unsafe { self.field_ptr(layout::field::UNIQUE_PROCESS_ID).read() }
    }

    /// Parent process ID (`EPROCESS.InheritedFromUniqueProcessId`).
    #[inline]
    pub(crate) fn parent_pid(&self) -> u64 {
        // SAFETY: written once during process creation before publication.
        unsafe {
            self.field_ptr(layout::field::INHERITED_FROM_UNIQUE_PROCESS_ID)
                .read()
        }
    }

    /// Process creation time (`EPROCESS.CreateTime`).
    #[inline]
    pub(crate) fn create_time(&self) -> i64 {
        // SAFETY: immutable once initialized in place before publication.
        unsafe { self.field_ptr(layout::field::CREATE_TIME).read() }
    }

    /// User-mode PEB virtual address (`EPROCESS.Peb`), or 0 for System.
    #[inline]
    pub(crate) fn peb(&self) -> u64 {
        self.atomic_u64(layout::field::PEB).load(Ordering::Acquire)
    }

    /// User-mode primary image base address (`EPROCESS.SectionBaseAddress`).
    #[inline]
    pub(crate) fn section_base_address(&self) -> u64 {
        self.atomic_u64(layout::field::SECTION_BASE_ADDRESS)
            .load(Ordering::Acquire)
    }

    /// Raw pointer to the 15-byte NUL-padded `EPROCESS.ImageFileName` buffer.
    #[inline]
    pub(crate) fn image_file_name_ptr(&self) -> *const u8 {
        self.field_ptr(layout::field::IMAGE_FILE_NAME).cast()
    }

    /// Copy of the 15-byte NUL-padded `EPROCESS.ImageFileName` buffer.
    #[inline]
    pub(crate) fn image_file_name(&self) -> [u8; layout::IMAGE_FILE_NAME_LEN] {
        // SAFETY: initialized in place before publication and never mutated afterward.
        unsafe { self.field_ptr(layout::field::IMAGE_FILE_NAME).read() }
    }

    /// The process's protection (`EPROCESS.Protection`). Written once
    /// before the process is published, then only read.
    #[inline]
    pub(crate) fn protection(&self) -> nk_ntabi::process::PS_PROTECTION {
        // SAFETY: `PROTECTION` lies inside the `EPROCESS` prefix and is
        // written only before the process is published.
        unsafe { self.field_ptr(layout::field::PROTECTION).read() }
    }

    /// Atomic `KPROCESS.BasePriority` byte.
    #[inline]
    pub(crate) fn base_priority_atomic(&self) -> &core::sync::atomic::AtomicU8 {
        self.atomic_u8(layout::field::BASE_PRIORITY)
    }

    /// Current base priority (`KPROCESS.BasePriority`).
    #[inline]
    pub(crate) fn base_priority(&self) -> u8 {
        self.base_priority_atomic().load(Ordering::Acquire)
    }

    /// Atomic `EPROCESS.ActiveThreads` count.
    #[inline]
    pub(crate) fn active_threads_atomic(&self) -> &core::sync::atomic::AtomicU32 {
        self.atomic_u32(layout::field::ACTIVE_THREADS)
    }

    /// This process's handle table (`EPROCESS.ObjectTable`), if still present.
    #[inline]
    pub(crate) fn object_table(&self) -> Option<&crate::object::handle::HandleTable> {
        // SAFETY: `ObjectTable` is initialized once before publication and only
        // freed in `process::deleted` after all references to `self` are gone.
        let ptr = unsafe {
            self.field_ptr(layout::field::OBJECT_TABLE)
                .read()
                .cast::<crate::object::handle::HandleTable>()
        };
        if ptr.is_null() {
            None
        } else {
            // SAFETY: table outlives every shared `&Process` reference.
            Some(unsafe { &*ptr })
        }
    }

    /// Server silo pointer (`EPROCESS.ServerSilo`), or null for the host silo.
    #[inline]
    pub(crate) fn server_silo(&self) -> *mut c_void {
        self.atomic_ptr(layout::field::SERVER_SILO)
            .load(Ordering::Acquire)
    }

    /// Whether `EPROCESS.Flags` has `BACKGROUND` set.
    #[inline]
    pub(crate) fn is_background(&self) -> bool {
        self.flags_atomic().load(Ordering::Relaxed) & layout::BACKGROUND != 0
    }

    /// Process disk counters pointer (`EPROCESS.DiskCounters`), or null.
    #[inline]
    pub(crate) fn disk_counters(&self) -> *mut c_void {
        // SAFETY: aligned pointer word inside `EPROCESS`.
        unsafe { self.field_ptr(layout::field::DISK_COUNTERS).read() }
    }

    /// Atomic `EPROCESS.ExitStatus` word.
    #[inline]
    pub(crate) fn exit_status_atomic(&self) -> &core::sync::atomic::AtomicU32 {
        self.atomic_u32(layout::field::EXIT_STATUS)
    }

    /// Current process exit status (`STATUS_PENDING` while alive).
    #[inline]
    pub(crate) fn exit_status(&self) -> NTSTATUS {
        self.exit_status_atomic().load(Ordering::Acquire) as NTSTATUS
    }

    /// Whether this process has begun termination (`ExitStatus != STATUS_PENDING`).
    #[inline]
    pub(crate) fn is_terminating(&self) -> bool {
        self.exit_status() != nk_ntabi::status::STATUS_PENDING
    }

    /// Atomic `EPROCESS.ExitTime` word (0 while alive).
    #[inline]
    pub(crate) fn exit_time_atomic(&self) -> &core::sync::atomic::AtomicI64 {
        self.atomic_i64(layout::field::EXIT_TIME)
    }

    /// Process exit time (`0` while alive).
    #[inline]
    pub(crate) fn exit_time(&self) -> i64 {
        self.exit_time_atomic().load(Ordering::Acquire)
    }

    /// Atomic `EPROCESS.Flags` word.
    #[inline]
    pub(crate) fn flags_atomic(&self) -> &core::sync::atomic::AtomicU32 {
        self.atomic_u32(layout::field::FLAGS)
    }

    /// Atomic `EPROCESS.Flags2` word.
    #[inline]
    pub(crate) fn flags2_atomic(&self) -> &core::sync::atomic::AtomicU32 {
        self.atomic_u32(layout::field::FLAGS2)
    }

    /// Default I/O and page priority bits for new threads (`CrossThreadFlags`).
    #[inline]
    pub(crate) fn thread_priorities(&self) -> u32 {
        let io =
            (self.flags_atomic().load(Ordering::Relaxed) >> layout::DEFAULT_IO_PRIORITY_SHIFT) & 7;
        let page = (self.flags2_atomic().load(Ordering::Relaxed)
            >> layout::DEFAULT_PAGE_PRIORITY_SHIFT)
            & 7;
        io << nk_ntabi::thread::THREAD_IO_PRIORITY_SHIFT
            | page << nk_ntabi::thread::THREAD_PAGE_PRIORITY_SHIFT
    }

    /// Atomic `EPROCESS.Token` (`EX_FAST_REF`) slot.
    #[inline]
    fn token_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::TOKEN)
    }

    /// Atomic `EPROCESS.Win32Process` slot.
    #[inline]
    fn win32_process_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::WIN32_PROCESS)
    }

    /// Whether `EPROCESS.Win32Process` is currently non-null.
    #[inline]
    pub(super) fn has_win32_process(&self) -> bool {
        !self.win32_process_slot().load(Ordering::Acquire).is_null()
    }

    /// Atomic `EPROCESS.Job` slot.
    #[inline]
    fn job_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::JOB)
    }

    /// Atomic `EPROCESS.SectionObject` slot.
    #[inline]
    fn section_object_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::SECTION_OBJECT)
    }

    /// Atomic `EPROCESS.Win32WindowStation` slot.
    #[inline]
    fn win32_window_station_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::WIN32_WINDOW_STATION)
    }

    /// Atomic `EPROCESS.Session` slot.
    #[inline]
    pub(super) fn session_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::SESSION)
    }

    /// Atomic `EPROCESS.DxgProcess` slot.
    #[inline]
    fn dxg_process_slot(&self) -> &AtomicPtr<c_void> {
        self.atomic_ptr(layout::field::DXG_PROCESS)
    }

    /// Atomic `EPROCESS.Win32KFilterSet` word.
    #[inline]
    pub(crate) fn win32k_filter_set(&self) -> u32 {
        self.atomic_u32(layout::field::WIN32K_FILTER_SET)
            .load(Ordering::Acquire)
    }

    /// Cached atomic session ID (`None` when not attached to any session).
    #[inline]
    pub(crate) fn session_id_opt(&self) -> Option<u32> {
        self.session_id_plus_one
            .load(Ordering::Acquire)
            .checked_sub(1)
    }

    /// Update the cached atomic session ID alongside `EPROCESS.Session`.
    #[inline]
    pub(crate) fn set_session_id_opt(&self, sid: Option<u32>) {
        let encoded = sid.map_or(0, |s| s.wrapping_add(1));
        self.session_id_plus_one.store(encoded, Ordering::Release);
    }

    /// Atomically load `EPROCESS.Session`.
    #[inline]
    pub(crate) fn load_session_ptr(&self) -> *mut c_void {
        self.session_slot().load(Ordering::Acquire)
    }

    /// Owned reference to this process's primary token (`EPROCESS.Token`).
    pub(crate) fn primary_token(&self) -> Option<object::ObRef<crate::security::token::TokenBody>> {
        let ptr = self
            .token_slot()
            .load(Ordering::Acquire)
            .map_addr(|a| a & !layout::FAST_REF_COUNT_MASK)
            .cast::<crate::security::token::TokenBody>();
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `EPROCESS.Token` is written once at creation and stays alive
        // until `process::deleted` runs at refcount 0.
        Some(unsafe { object::ObRef::new_typed(ptr) })
    }

    /// Safely take a live [`object::ObRef`] on this process's assigned `Job`,
    /// synchronized against concurrent [`Process::take_job`] during process exit.
    pub(crate) fn reference_job(&self) -> Option<object::ObRef<crate::process::job::Job>> {
        let _g = JOB_LINK_LOCK.lock();
        let ptr = self
            .job_slot()
            .load(Ordering::Acquire)
            .cast::<crate::process::job::Job>();
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` is kept alive by `EPROCESS.Job`'s reference under `JOB_LINK_LOCK`.
        unsafe { object::ObRef::try_new_typed(ptr) }
    }

    /// Atomically install `job` into `EPROCESS.Job` if currently unassigned and
    /// not terminating. On failure, returns `Err((status, job))` so the caller
    /// can drop `job` outside any held job lock.
    pub(super) fn try_assign_job(
        &self,
        job: object::ObRef<super::job::Job>,
    ) -> Result<(), (NTSTATUS, object::ObRef<super::job::Job>)> {
        let _g = JOB_LINK_LOCK.lock();
        if self.is_terminating() {
            return Err((nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING, job));
        }
        if self
            .job_slot()
            .compare_exchange(
                core::ptr::null_mut(),
                job.as_ptr().cast(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            let _ = job.into_typed_raw();
            Ok(())
        } else {
            Err((nk_ntabi::status::STATUS_ACCESS_DENIED, job))
        }
    }

    /// Atomically clear `EPROCESS.Job` only if it currently matches `expected`,
    /// returning its owned reference.
    pub(super) fn take_job_if_eq(
        &self,
        expected: &super::job::Job,
    ) -> Option<object::ObRef<super::job::Job>> {
        let _g = JOB_LINK_LOCK.lock();
        let expected_ptr = core::ptr::from_ref(expected).cast_mut();
        self.job_slot()
            .compare_exchange(
                expected_ptr.cast(),
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
            .then(|| {
                // SAFETY: transfers ownership of the reference held by `EPROCESS.Job`.
                unsafe { object::ObRef::adopt_typed(expected_ptr) }
            })
    }

    /// Atomically take and clear `EPROCESS.Job`, returning its owned reference.
    pub(super) fn take_job(&self) -> Option<object::ObRef<super::job::Job>> {
        let _g = JOB_LINK_LOCK.lock();
        let ptr = self
            .job_slot()
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
            .cast::<super::job::Job>();
        if ptr.is_null() {
            None
        } else {
            // SAFETY: transfers ownership of the reference held by `EPROCESS.Job`.
            Some(unsafe { object::ObRef::adopt_typed(ptr) })
        }
    }

    /// Record user-mode `PEB`, `SectionBaseAddress`, and primary image
    /// `SectionObject` during pre-publication user process creation.
    pub(super) fn set_user_image_fields(
        &self,
        peb_va: u64,
        image_base: u64,
        section: object::ObRef<crate::memory::section::Section>,
    ) {
        self.atomic_u64(layout::field::PEB)
            .store(peb_va, Ordering::Release);
        self.atomic_u64(layout::field::SECTION_BASE_ADDRESS)
            .store(image_base, Ordering::Release);
        let prev = self
            .section_object_slot()
            .swap(section.into_typed_raw().cast(), Ordering::AcqRel)
            .cast::<crate::memory::section::Section>();
        if !prev.is_null() {
            // SAFETY: balances the reference previously owned by `EPROCESS.SectionObject`.
            drop(unsafe { object::ObRef::adopt_typed(prev) });
        }
    }

    /// Atomically clear `EPROCESS.SectionObject` and release its section reference, if any.
    pub(super) fn release_section_object(&self) {
        let sec = self
            .section_object_slot()
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
            .cast::<crate::memory::section::Section>();
        if !sec.is_null() {
            // SAFETY: balances the reference owned by `EPROCESS.SectionObject`.
            drop(unsafe { object::ObRef::adopt_typed(sec) });
        }
    }

    /// Signal the `EPROCESS` dispatcher header (notification event semantics)
    /// once the last thread has exited and wake all waiting threads.
    pub(super) fn signal_exit(&self) {
        let header = self
            .eprocess_base()
            .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
        // SAFETY: `EPROCESS` begins with a `DISPATCHER_HEADER` initialized in place.
        let woken = unsafe {
            let lock = crate::kcore::object::ObjectLock::take(header);
            lock.set_signal_state(1);
            lock.satisfy()
        };
        woken.ready();
    }

    /// Drain all active `PsAcquireProcessExitSynchronization` holders.
    pub(crate) fn wait_exit_rundown(&self) {
        self.exit_rundown.drain_exclusive();
    }

    /// Publish this process into `PspCidTable`.
    pub(crate) fn publish_cid(this: &object::ObRef<Self>) {
        super::cid::insert_process(this.pid(), this);
    }
}

crate::define_right!(Process =>
    pub(crate) struct ProcessTerminate = 0x0001;
    pub(crate) struct ProcessCreateThread = 0x0002;
    pub(crate) struct ProcessVmOperation = 0x0008;
    pub(crate) struct ProcessVmRead = 0x0010;
    pub(crate) struct ProcessVmWrite = 0x0020;
    pub(crate) struct ProcessDupHandle = 0x0040;
    pub(crate) struct ProcessCreateProcess = 0x0080;
    pub(crate) struct ProcessSetInformation = 0x0200;
    pub(crate) struct ProcessQueryInformation = 0x0400;
    pub(crate) struct ProcessAssignJob = 0x0100 | 0x0001;
    pub(crate) struct ProcessQueryAny = 0x0400 | 0x1000;
);

/// Monotonic generator for `Process::seq` (1 = System process).
// ATOMIC(stat): monotonic process creation sequence generator
static NEXT_PROCESS_SEQ: AtomicU64 = AtomicU64::new(1);

/// Monotonic sequence number of the current thread's owning process (never
/// reused even if a PID is recycled).
pub(crate) fn current_process_seq() -> u64 {
    CurrentProcess::get().map_or(0, |cp| cp.with(Process::seq))
}

/// `PsGetProcessSecurityPort`: return `process`'s security port pointer
/// (`null` until a security-port setter is needed; `ksecdd.sys`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PsGetProcessSecurityPort(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsIsCurrentThreadPrefetching`: whether the current thread is performing
/// Superfetch/prefetch I/O (`fileinfo.sys`). Prefetcher is disabled -> `0`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PsIsCurrentThreadPrefetching() -> u8 {
    0
}

/// `PsSetCurrentThreadPrefetching`: toggle per-thread prefetching flag
/// (`fileinfo.sys`), returning the previous value (`0`). Flag is ignored while
/// prefetcher is absent.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PsSetCurrentThreadPrefetching(_prefetching: u8) -> u8 {
    0
}

/// `PfFileInfoNotify`: notify the prefetcher of `fileinfo.sys` minifilter
/// registration (`fileinfo.sys`). No-op while prefetcher is absent; parameters
/// are ignored.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PfFileInfoNotify(
    _kind: u32,
    _info: *mut c_void,
    _info_len: u32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// Allocate a new unique process or thread id (multiples of 4, starting at 8).
pub(crate) fn new_id() -> u64 {
    NEXT_ID.fetch_add(4, Ordering::Relaxed)
}

/// Shared pre-publication `EPROCESS` prefix initialization for both the System
/// process ([`init`]) and newly created child processes
/// ([`create_minimal_unpublished`]).
#[allow(clippy::too_many_arguments)]
fn init_eprocess_prefix(
    placed: object::Pinned<'_, Process>,
    dtb: u64,
    token: object::ObRef<crate::security::token::TokenBody>,
    table: Option<EmptyTableGuard>,
    pid: u64,
    parent_pid: u64,
    create_time: u64,
    name: &[u8],
) {
    let p = placed.get();
    let base = p.eprocess_base();
    let table_ptr = match table {
        Some(mut g) => {
            let ptr = g.0;
            g.0 = core::ptr::null_mut();
            ptr
        }
        None => crate::object::handle::kernel_table(),
    };
    let dtb_slot = p.field_ptr(layout::field::DIRECTORY_TABLE_BASE);
    // SAFETY: `placed` points to the freshly allocated, unshared, 16-byte-aligned
    // `Process` at its final pinned OB address before header publication.
    unsafe { dtb_slot.write(dtb) };
    p.token_slot()
        .store(token.into_typed_raw().cast(), Ordering::Relaxed);
    let obj_table_slot = p.field_ptr(layout::field::OBJECT_TABLE);
    // SAFETY: `placed` is exclusively owned during in-place initialization.
    unsafe { obj_table_slot.write(table_ptr.cast()) };
    // SAFETY: `base` points to byte 0 (`DISPATCHER_HEADER.Type`) of the new `Process`.
    unsafe { base.write(layout::PROCESS_OBJECT) };
    // SAFETY: `base` points to the unshared `DISPATCHER_HEADER` of this new `Process`.
    unsafe { crate::kcore::object::init_wait_list(base.cast()) };
    let pid_slot = p.field_ptr(layout::field::UNIQUE_PROCESS_ID);
    // SAFETY: `placed` is exclusively owned during in-place initialization.
    unsafe { pid_slot.write(pid) };
    let parent_pid_slot = p.field_ptr(layout::field::INHERITED_FROM_UNIQUE_PROCESS_ID);
    // SAFETY: `placed` is exclusively owned during in-place initialization.
    unsafe { parent_pid_slot.write(parent_pid) };
    let create_time_slot = p.field_ptr(layout::field::CREATE_TIME);
    // SAFETY: `placed` is exclusively owned during in-place initialization.
    unsafe { create_time_slot.write(create_time as i64) };
    p.base_priority_atomic()
        .store(thread::NORMAL_PRIORITY, Ordering::Relaxed);
    p.exit_status_atomic()
        .store(nk_ntabi::status::STATUS_PENDING as u32, Ordering::Relaxed);
    p.flags2_atomic().store(
        MEMORY_PRIORITY_NORMAL << layout::DEFAULT_PAGE_PRIORITY_SHIFT,
        Ordering::Relaxed,
    );
    p.flags_atomic().store(
        IO_PRIORITY_NORMAL << layout::DEFAULT_IO_PRIORITY_SHIFT,
        Ordering::Relaxed,
    );
    let len = name.len().min(layout::IMAGE_FILE_NAME_LEN - 1);
    let mut buf = [0u8; layout::IMAGE_FILE_NAME_LEN];
    buf[..len].copy_from_slice(&name[..len]);
    let name_slot = p.field_ptr(layout::field::IMAGE_FILE_NAME);
    // SAFETY: `placed` is exclusively owned during in-place initialization.
    unsafe { name_slot.write(buf) };
}

struct EmptyTableGuard(*mut crate::object::handle::HandleTable);
impl Drop for EmptyTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a freshly created empty handle table never
            // attached to any process; `destroy_table` does not touch owner
            // when the table has zero entries.
            unsafe { crate::object::handle::destroy_table(core::ptr::null_mut(), self.0) };
        }
    }
}

pub(crate) fn init(time: u64, winpe: bool) -> Result<(), &'static str> {
    let sys_token = if winpe {
        nk_security::token::Token::system_winpe()
    } else {
        nk_security::token::Token::system()
    };
    let token = crate::security::token::create(sys_token)
        .ok_or("no memory for the System process's token")?;
    let token_raw = token.as_ptr();
    crate::security::token::init()?;
    let seq = NEXT_PROCESS_SEQ.fetch_add(1, Ordering::Relaxed);
    let dtb = arch::kernel_address_space_pa().raw();
    let sys_ref = object::create_in_place(object::InitPinned::infallible(
        Process {
            object: object::Opaque::zeroed(),
            space: Some(crate::memory::space::AddressSpace::for_system()),
            user: nk_kcore::BootOnce::new(),
            win32_callout_state: core::sync::atomic::AtomicU8::new(0),
            seq,
            primary_group: 0,
            session_id_plus_one: core::sync::atomic::AtomicU32::new(0),
            exit_rundown: crate::executive::rundown::Rundown::new(),
            config: crate::kcore::SpinLock::new(
                crate::kcore::Rank::TableLeaf,
                ProcessConfig::new(0),
            ),
        },
        |placed| {
            init_eprocess_prefix(
                placed,
                dtb,
                token,
                None,
                layout::SYSTEM_PROCESS_ID,
                0,
                time,
                b"System",
            );
            Ok(())
        },
    ))
    .ok_or("no memory for the System process")?;
    let process = sys_ref.as_ptr();
    PsInitialSystemProcess.0.store(process, Ordering::Release);
    // SAFETY: `PsInitialSystemProcess` is live; assign its default security descriptor.
    let _ = unsafe { crate::security::assign_default_sd(process.cast(), false) };
    // SAFETY: System primary token is live; assign its default security descriptor.
    let _ = unsafe { crate::security::assign_default_sd(token_raw.cast(), false) };
    super::cid::insert_process(layout::SYSTEM_PROCESS_ID, &sys_ref);
    // System process lives forever; intentionally retain its creation reference.
    let _ = sys_ref.into_typed_raw();
    super::silo::init();
    Ok(())
}

/// Create a minimal non-System process object with its own per-process handle
/// table (`EPROCESS.ObjectTable`), unique PID, copied primary token reference
/// from `parent`, and optional `OBJ_INHERIT` handle duplication, and publish
/// its PID in `PspCidTable`.
#[cfg(feature = "selftest")]
pub(crate) fn create_minimal(
    name: &[u8],
    parent: &Process,
    inherit: bool,
) -> Result<object::ObRef<Process>, NTSTATUS> {
    let held = create_minimal_unpublished(name, parent, inherit, None, None)?;
    Process::publish_cid(&held);
    Ok(held)
}

/// Create a minimal non-System process object without publishing its PID in
/// `PspCidTable` yet; full user-mode callers finish initializing `Session`,
/// `PEB`, and `UserProcessState` before calling [`Process::publish_cid`].
///
/// When `explicit_token` is `Some`, it is installed directly into
/// `EPROCESS.Token` during in-place initialization before header publication;
/// otherwise `parent`'s primary token is duplicated.
pub(crate) fn create_minimal_unpublished(
    name: &[u8],
    parent: &Process,
    inherit: bool,
    explicit_token: Option<object::ObRef<crate::security::token::TokenBody>>,
    sd: Option<&[u8]>,
) -> Result<object::ObRef<Process>, NTSTATUS> {
    let table_guard = EmptyTableGuard(
        crate::object::handle::create_table()
            .ok_or(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)?,
    );
    let space = AddressSpace::new().ok_or(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)?;
    let dtb = space.root();
    let token = match explicit_token {
        Some(tok) => tok,
        None => {
            // Clone parent's primary token into an independent `TokenBody` so
            // session and privilege adjustments on the child never mutate the
            // parent's token.
            let parent_token = parent
                .primary_token()
                .ok_or(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)?;
            parent_token
                .duplicate(nk_security::token::TokenType::Primary, 0, false)
                .ok_or(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)?
        }
    };
    let parent_pid = parent.pid();
    let pid = new_id();
    let now = crate::kcore::time::system_time();
    let seq = NEXT_PROCESS_SEQ.fetch_add(1, Ordering::Relaxed);
    let groups = u64::from(crate::kcore::smp::active_group_count()).max(1);
    let primary_group = u16::try_from(seq.saturating_sub(1) % groups).unwrap_or(0);
    let held = object::create_in_place(object::InitPinned::infallible(
        Process {
            object: object::Opaque::zeroed(),
            space: Some(space),
            user: nk_kcore::BootOnce::new(),
            win32_callout_state: core::sync::atomic::AtomicU8::new(0),
            seq,
            primary_group,
            session_id_plus_one: core::sync::atomic::AtomicU32::new(0),
            exit_rundown: crate::executive::rundown::Rundown::new(),
            config: crate::kcore::SpinLock::new(
                crate::kcore::Rank::TableLeaf,
                ProcessConfig::new(0),
            ),
        },
        |placed| {
            init_eprocess_prefix(
                placed,
                dtb.raw(),
                token,
                Some(table_guard),
                pid,
                parent_pid,
                now,
                name,
            );
            Ok(())
        },
    ))
    .ok_or(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)?;
    // Apply caller-supplied or default security descriptor BEFORE the process
    // is ever published to `PspCidTable` or announced to drivers, failing
    // closed on pool exhaustion so a process is never left with a null SD.
    let sd_ok = match sd {
        Some(bytes) => held.set_security(bytes),
        // SAFETY: `held` is a live unpublished `PROCESS_TYPE` object.
        None => unsafe { crate::security::assign_default_sd(held.as_ptr().cast(), false) },
    };
    if !sd_ok {
        return Err(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
    }
    if inherit {
        crate::object::handle::inherit_handles(parent, &held)?;
    }
    Ok(held)
}

/// `PROCESS_TYPE`'s delete procedure: unregisters the PID, tears down the
/// process's handle table (if still present), drops its primary token
/// reference, destroys its user address space, and detaches from its session.
///
/// # Safety
/// `body` is a `Process` object with no remaining references.
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    let proc_ptr = body.cast::<Process>();
    // SAFETY: caller guarantees `body` is a `Process` with zero remaining references
    // and exclusive access during object deletion.
    let proc_ref = unsafe { &*proc_ptr };
    super::win32::on_process_exit(proc_ref);
    super::job::on_process_exit(proc_ref);
    let pid = proc_ref.pid();
    crate::transaction::on_process_exit(crate::rt::usize_from_u64(pid));
    crate::executive::wnf::on_process_exit(pid);
    crate::tracing::trace::on_process_exit(pid);
    super::cid::remove(pid);
    let table_slot = proc_ref.field_ptr(layout::field::OBJECT_TABLE);
    // SAFETY: exclusive access during deletion; read `EPROCESS.ObjectTable`.
    let table = unsafe { table_slot.read() }.cast::<crate::object::handle::HandleTable>();
    // SAFETY: exclusive access during deletion; clear `EPROCESS.ObjectTable`.
    unsafe { table_slot.write(core::ptr::null_mut()) };
    if !table.is_null() {
        // SAFETY: `table` belongs exclusively to this deleting `Process`.
        unsafe { crate::object::handle::destroy_table(proc_ptr, table) };
    }
    let old_tok = proc_ref
        .token_slot()
        .swap(core::ptr::null_mut(), Ordering::AcqRel)
        .map_addr(|a| a & !layout::FAST_REF_COUNT_MASK)
        .cast::<u8>();
    if !old_tok.is_null() {
        // SAFETY: adopts and drops the primary token reference previously stored in `EPROCESS.Token`.
        drop(unsafe { object::ObRef::adopt(old_tok) });
    }
    proc_ref.release_section_object();
    // Take the session reference before dropping `Process` so `Session::pdpt`
    // is only released *after* `drop_in_place` tears down `AddressSpace`.
    let _session_release = super::session::take_session_on_delete(proc_ref);
    // SAFETY: `proc_ref` is no longer used and `proc_ptr` has zero remaining references.
    unsafe { core::ptr::drop_in_place(proc_ptr) };
}

/// The System process object (raw pointer for ABI boundaries).
pub(crate) fn system() -> *mut Process {
    PsInitialSystemProcess.0.load(Ordering::Acquire)
}

/// Shared reference to the System process, or `None` during early boot before
/// [`init`] publishes `PsInitialSystemProcess`.
#[inline]
pub(crate) fn system_opt() -> Option<&'static Process> {
    let p = system();
    if p.is_null() {
        None
    } else {
        // SAFETY: `PsInitialSystemProcess` is initialized once and lives forever.
        Some(unsafe { &*p })
    }
}

/// Shared reference to the System process (panics if called before [`init`]).
#[inline]
pub(crate) fn system_ref() -> &'static Process {
    system_opt().expect("ps::process::system_ref called before ps::process::init")
}

#[cfg(feature = "selftest")]
/// The System process's primary token, with a reference for the caller
/// to drop (`object::dereference`).
pub(crate) fn reference_primary_token() -> *mut crate::security::token::TokenBody {
    // SAFETY: the System process, which lives for ever.
    unsafe { PsReferencePrimaryToken(system()) }
}

/// Zero-sized capability witnessing that the calling code is executing in
/// thread context (not early boot, DPC, or ISR) and naming the thread's own
/// [`Process`] (`KTHREAD.Process`, i.e. caller identity even while attached to
/// a foreign address space).
///
/// `!Send` and `!Sync` so the capability stays on the calling thread; its
/// methods provide safe access to the caller's own process without repeating
/// raw-pointer contracts at internal call sites. For testing which address
/// space is currently active (`ApcState.Process`), use [`in_address_space`].
#[derive(Clone, Copy)]
pub(crate) struct CurrentProcess(core::marker::PhantomData<*mut ()>);

impl CurrentProcess {
    /// Obtain the capability for the calling thread's own process
    /// (`KTHREAD.Process`), or `None` during early boot, in a DPC, or at ISR
    /// level (`IRQL > DISPATCH_LEVEL`).
    #[inline]
    pub(crate) fn get() -> Option<Self> {
        let _ = thread::CurrentThread::get()?;
        if current_thread_process().is_null() {
            None
        } else {
            Some(Self(core::marker::PhantomData))
        }
    }

    /// Non-null raw pointer to the calling thread's own [`Process`]
    /// (`KTHREAD.Process`).
    #[inline]
    pub(crate) fn ptr(self) -> *mut Process {
        current_thread_process()
    }

    /// Owned reference to the current process's primary token.
    pub(crate) fn primary_token(self) -> Option<object::ObRef<crate::security::token::TokenBody>> {
        self.with(Process::primary_token)
    }

    /// Borrow the current [`Process`] for the duration of `f`.
    #[inline]
    pub(crate) fn with<R>(self, f: impl FnOnce(&Process) -> R) -> R {
        // SAFETY: `self` witnesses a live current process (`SafeBody`).
        f(unsafe { &*self.ptr() })
    }

    /// Take an owned [`object::ObRef<Process>`] on the current process.
    #[inline]
    pub(crate) fn reference(self) -> object::ObRef<Process> {
        self.with(Process::to_ref)
    }

    /// True if `other` is the calling thread's current process.
    #[inline]
    pub(crate) fn ptr_eq(self, other: &Process) -> bool {
        core::ptr::eq(self.ptr(), other)
    }
}

/// Owned reference to `process`'s primary token.
pub(crate) fn primary_token_of(
    process: &object::ObRef<Process>,
) -> Option<object::ObRef<crate::security::token::TokenBody>> {
    process.primary_token()
}

/// Borrow the process whose address space is currently active
/// (`KTHREAD.ApcState.Process`, following any active process attach), or
/// `None` during early boot. Wait-free and valid at any IRQL.
#[inline]
pub(crate) fn with_active_address_space<R>(f: impl FnOnce(&Process) -> R) -> Option<R> {
    let p = current_ptr();
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` is the live active `ApcState.Process` (`SafeBody`).
        Some(f(unsafe { &*p }))
    }
}

/// Take an owned [`object::ObRef<Process>`] on the process whose address space
/// is currently active (`KTHREAD.ApcState.Process`, following any active
/// process attach), or `None` during early boot.
#[inline]
pub(crate) fn active_address_space_ref() -> Option<object::ObRef<Process>> {
    with_active_address_space(Process::to_ref)
}

/// Whether the calling thread is currently running in `process`'s address
/// space (`KTHREAD.ApcState.Process == process`).
#[inline]
pub(crate) fn in_address_space(process: &Process) -> bool {
    core::ptr::eq(current_ptr(), process)
}

/// Pointer-identity key for the process whose address space is currently active
/// (`KTHREAD.ApcState.Process`), or `0` during early boot. Wait-free and valid
/// at any IRQL.
#[inline]
pub(crate) fn active_address_space_id() -> usize {
    current_ptr().addr()
}

/// Typed internal equivalent of `PsGetCurrentProcess` / `IoGetCurrentProcess`:
/// the process whose address space the calling thread is in (`ApcState.Process`).
#[inline]
pub(in crate::process) fn current_ptr() -> *mut Process {
    thread::with_running_thread(|t| {
        // SAFETY: the running thread's block; the field is pointer-aligned
        // and only the thread itself changes it.
        unsafe {
            thread::object_field!(
                core::ptr::from_ref(t).cast_mut(),
                thread_layout::APC_STATE_PROCESS,
                *mut Process
            )
            .read()
        }
    })
    .unwrap_or(core::ptr::null_mut())
}

/// Move the contents (including doubly-linked APC queues) of `KAPC_STATE`
/// `src` into `dst`, leaving `src` empty.
///
/// # Safety
/// Both pointers are valid writable `KAPC_STATE`s and the thread's APC lock
/// is held.
unsafe fn move_apc_state(src: *mut KAPC_STATE, dst: *mut KAPC_STATE) {
    use core::mem::offset_of;
    use core::sync::atomic::AtomicU8;
    let src_lists = src
        .wrapping_byte_add(offset_of!(KAPC_STATE, ApcListHead))
        .cast::<LIST_ENTRY>();
    let dst_lists = dst
        .wrapping_byte_add(offset_of!(KAPC_STATE, ApcListHead))
        .cast::<LIST_ENTRY>();
    for mode in 0..2 {
        let src_head = src_lists.wrapping_add(mode);
        let dst_head = dst_lists.wrapping_add(mode);
        // SAFETY: caller guarantees `src` is a valid `KAPC_STATE` under the thread's APC lock.
        let LIST_ENTRY { Flink, Blink } = unsafe { src_head.read_unaligned() };
        if Flink == src_head {
            // SAFETY: caller guarantees `dst` is a writable `KAPC_STATE` under the APC lock.
            unsafe {
                dst_head.write_unaligned(LIST_ENTRY {
                    Flink: dst_head,
                    Blink: dst_head,
                });
            }
        } else {
            // SAFETY: caller guarantees `dst` is a writable `KAPC_STATE` under the APC lock.
            unsafe { dst_head.write_unaligned(LIST_ENTRY { Flink, Blink }) };
            // SAFETY: `Flink` is the first queued APC entry under the thread's APC lock.
            unsafe { (*Flink).Blink = dst_head };
            // SAFETY: `Blink` is the last queued APC entry under the thread's APC lock.
            unsafe { (*Blink).Flink = dst_head };
        }
        // SAFETY: caller guarantees `src` is a writable `KAPC_STATE` under the APC lock.
        unsafe {
            src_head.write_unaligned(LIST_ENTRY {
                Flink: src_head,
                Blink: src_head,
            });
        }
    }
    let src_proc_slot = src
        .wrapping_byte_add(offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    let dst_proc_slot = dst
        .wrapping_byte_add(offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `src` is a readable `KAPC_STATE`.
    let proc_val = unsafe { src_proc_slot.read_unaligned() };
    // SAFETY: caller guarantees `dst` is a writable `KAPC_STATE`.
    unsafe { dst_proc_slot.write_unaligned(proc_val) };

    let src_in_prog_ptr = src
        .wrapping_byte_add(offset_of!(KAPC_STATE, InProgressFlags))
        .cast::<AtomicU8>();
    let dst_in_prog_ptr = dst
        .wrapping_byte_add(offset_of!(KAPC_STATE, InProgressFlags))
        .cast::<AtomicU8>();
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `src` under the APC lock.
    let src_in_prog = unsafe { &*src_in_prog_ptr };
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `dst` under the APC lock.
    let dst_in_prog = unsafe { &*dst_in_prog_ptr };
    dst_in_prog.store(src_in_prog.load(Ordering::Relaxed), Ordering::Relaxed);
    // Leave `src.Process` non-null until the caller overwrites it (when
    // `src` is `active`) or clears it explicitly (when `src` is detached),
    // so an ISR/KD reading `PsGetCurrentProcess()` never observes null
    // during an attach transition.
    src_in_prog.store(0, Ordering::Relaxed);

    let src_kapc_ptr = src
        .wrapping_byte_add(offset_of!(KAPC_STATE, KernelApcPending))
        .cast::<AtomicU8>();
    let dst_kapc_ptr = dst
        .wrapping_byte_add(offset_of!(KAPC_STATE, KernelApcPending))
        .cast::<AtomicU8>();
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `src` under the APC lock.
    let src_kapc = unsafe { &*src_kapc_ptr };
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `dst` under the APC lock.
    let dst_kapc = unsafe { &*dst_kapc_ptr };
    dst_kapc.store(src_kapc.load(Ordering::Relaxed), Ordering::Relaxed);
    src_kapc.store(0, Ordering::Relaxed);

    let src_uapc_ptr = src
        .wrapping_byte_add(offset_of!(KAPC_STATE, UserApcPendingAll))
        .cast::<AtomicU8>();
    let dst_uapc_ptr = dst
        .wrapping_byte_add(offset_of!(KAPC_STATE, UserApcPendingAll))
        .cast::<AtomicU8>();
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `src` under the APC lock.
    let src_uapc = unsafe { &*src_uapc_ptr };
    // SAFETY: `AtomicU8` has alignment 1 and lies within valid `dst` under the APC lock.
    let dst_uapc = unsafe { &*dst_uapc_ptr };
    dst_uapc.store(src_uapc.load(Ordering::Relaxed), Ordering::Relaxed);
    src_uapc.store(0, Ordering::Relaxed);
}

/// Attach the calling thread to `process`'s address space, saving prior state
/// into `apc_state` (to be restored via [`unstack_detach`]).
///
/// # Safety
/// `process` is a live process object; `apc_state` points to writable
/// `KAPC_STATE` storage that stays pinned until [`unstack_detach`].
unsafe fn stack_attach(process: *mut Process, apc_state: *mut KAPC_STATE) {
    let current = current_ptr();
    if crate::kcore::dpc::running() || process.is_null() {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: invalid attach (parameters {process:p}, \
             {current:p}, 0, {})",
            u8::from(crate::kcore::dpc::running())
        ));
    }
    if process == current {
        let proc_slot = apc_state
            .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
            .cast::<*mut c_void>();
        let sentinel = nk_ntabi::sentinel_ptr(KAPC_STATE_NOT_ATTACHED);
        // SAFETY: caller guarantees `apc_state` points to writable `KAPC_STATE` storage.
        unsafe {
            proc_slot.write_unaligned(sentinel);
        }
        return;
    }
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock so no
    // preemption or concurrent APC insertion observes a half-swapped state.
    let _lock = unsafe { &*me }.apc_lock().lock();
    let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
    let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
    let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
    // SAFETY: `me` is the running thread with its APC lock held.
    let index = unsafe { index_ptr.read() };
    if index == 0 {
        // Top-level attach: save original state inside `KTHREAD.SavedApcState`
        // and mark the caller's `KAPC_STATE.Process` as null.
        // SAFETY: `active` and `saved` are valid `KAPC_STATE`s on `me` under the APC lock.
        unsafe { move_apc_state(active, saved) };
        let proc_slot = apc_state
            .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
            .cast::<*mut c_void>();
        // SAFETY: caller guarantees `apc_state` points to writable `KAPC_STATE` storage.
        unsafe { proc_slot.write_unaligned(core::ptr::null_mut()) };
        // SAFETY: `me` is the running thread with its APC lock held.
        unsafe { index_ptr.write(1) };
    } else {
        // Nested attach: save current attached state in caller's `apc_state`.
        // SAFETY: `active` and `apc_state` are valid `KAPC_STATE`s under the APC lock.
        unsafe { move_apc_state(active, apc_state) };
    }
    // SAFETY: caller guarantees `process` is a live `Process` (`SafeBody`).
    let root = unsafe { &*process }.page_table_root();
    // SAFETY: `root` is a valid page-table root belonging to live `process`.
    unsafe { arch::switch_address_space(root) };
    let active_proc_slot = active
        .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    // SAFETY: `active` is the aligned `KTHREAD.ApcState` of `me` under the APC lock.
    unsafe { active_proc_slot.write(process.cast()) };
}

/// [`KeStackAttachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess):
/// put the calling thread in `process`'s address space, supporting nested
/// attaches. A thread already in `process` is left as it is and `apc_state`
/// receives [`KAPC_STATE_NOT_ATTACHED`] in `Process` with nothing else
/// written. From a DPC routine it stops as on Windows
/// ([`INVALID_PROCESS_ATTACH_ATTEMPT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x5--invalid-process-attach-attempt)).
///
/// # Safety
/// `process` is a live process object; `apc_state` points to room for a
/// `KAPC_STATE`.
#[deprecated(note = "NT export shim; interior code must call `process::with_attached_process`")]
pub(crate) unsafe extern "C" fn KeStackAttachProcess(
    process: *mut Process,
    apc_state: *mut KAPC_STATE,
) {
    // SAFETY: per the contract.
    unsafe { stack_attach(process, apc_state) };
}

/// [`KeIsAttachedProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keisattachedprocess):
/// `TRUE` if the calling thread is currently attached to another process's
/// address space via `KeStackAttachProcess`.
pub(crate) extern "C" fn KeIsAttachedProcess() -> u8 {
    u8::from(thread::with_running_thread(thread::Thread::is_attached).unwrap_or(false))
}

/// Undo a prior [`stack_attach`], restoring the previous address space and APC state.
///
/// # Safety
/// `apc_state` was populated by a matching [`stack_attach`] on the current thread.
unsafe fn unstack_detach(apc_state: *mut KAPC_STATE) {
    let saved_proc_slot = apc_state
        .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `apc_state` was populated by a matching `stack_attach`.
    let saved_proc = unsafe { saved_proc_slot.read_unaligned() };
    if saved_proc.addr() == KAPC_STATE_NOT_ATTACHED {
        return;
    }
    let me = thread::CurrentThread::current().ptr();
    let deliver_apc = {
        // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock.
        let _lock = unsafe { &*me }.apc_lock().lock();
        let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
        // SAFETY: `me` is the running thread with its APC lock held.
        if unsafe { index_ptr.read() } == 0 {
            crate::debug::bugcheck(format_args!(
                "0x00000006 INVALID_PROCESS_DETACH_ATTEMPT: a detach by a thread that is not \
                 attached (saved process {saved_proc:p})"
            ));
        }
        let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
        let kernel_head = active
            .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, ApcListHead))
            .cast::<LIST_ENTRY>();
        let user_head = kernel_head.wrapping_add(1);
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let in_prog = unsafe { &*active }.InProgressFlags.load(Ordering::Relaxed);
        // SAFETY: `kernel_head` is the aligned kernel APC list head under the APC lock.
        let kernel_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `user_head` is the aligned user APC list head under the APC lock.
        let user_flink = unsafe { (*user_head).Flink };
        if in_prog != 0 || kernel_flink != kernel_head || user_flink != user_head {
            crate::debug::bugcheck(format_args!(
                "0x00000006 INVALID_PROCESS_DETACH_ATTEMPT: attached APC state not empty on detach"
            ));
        }
        if saved_proc.is_null() {
            let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
            // SAFETY: `saved` and `active` are valid `KAPC_STATE`s on `me` under the APC lock.
            unsafe { move_apc_state(saved, active) };
            // SAFETY: `me` is the running thread with its APC lock held.
            unsafe { index_ptr.write(0) };
        } else {
            // SAFETY: `apc_state` and `active` are valid `KAPC_STATE`s under the APC lock.
            unsafe { move_apc_state(apc_state, active) };
        }
        // SAFETY: `active` was just restored with the live prior `Process` pointer.
        let restored = unsafe { (*active).Process }.cast::<Process>();
        // SAFETY: `restored` is the live prior `Process` (`SafeBody`).
        let root = unsafe { &*restored }.page_table_root();
        // SAFETY: `root` is the valid page-table root of `restored`.
        unsafe { arch::switch_address_space(root) };
        // SAFETY: `kernel_head` is `active`'s kernel APC list head under the APC lock.
        let restored_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let active_ref = unsafe { &*active };
        let has_kernel_apc = active_ref.KernelApcPending.load(Ordering::Relaxed) != 0
            || restored_flink != kernel_head;
        if has_kernel_apc {
            active_ref.KernelApcPending.store(1, Ordering::Relaxed);
        }
        has_kernel_apc
    };
    if deliver_apc {
        arch::self_interrupt(arch::APC.0);
    }
}

/// [`KeUnstackDetachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keunstackdetachprocess):
/// undo [`KeStackAttachProcess`]. A state marked as an attach that did
/// nothing needs nothing undone. Any other state on an unattached thread
/// stops the system
/// ([`INVALID_PROCESS_DETACH_ATTEMPT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x6--invalid-process-detach-attempt)).
///
/// # Safety
/// `apc_state` is the state a `KeStackAttachProcess` filled in.
#[deprecated(note = "NT export shim; interior code must call `process::with_attached_process`")]
pub(crate) unsafe extern "C" fn KeUnstackDetachProcess(apc_state: *mut KAPC_STATE) {
    // SAFETY: per the contract.
    unsafe { unstack_detach(apc_state) };
}

/// SEH unwind callback for [`with_attached_process`].
///
/// # Safety
/// `ctx` points to the live pinned `KAPC_STATE` on `with_attached_process`'s
/// stack frame.
unsafe fn detach_process_unwind(ctx: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { unstack_detach(ctx.cast()) };
}

/// Scoped witness proving the calling thread is attached to `process`'s
/// address space inside [`with_attached_process`].
///
/// `!Send` and `!Sync` so the witness cannot escape the attached closure.
/// Required by [`crate::syscall::capture::UserHalf::attached`] to access user
/// memory belonging to the attached process while `ApcStateIndex != 0`.
pub(crate) struct Attached<'a> {
    process: &'a Process,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

impl<'a> Attached<'a> {
    /// Borrow the attached [`Process`].
    #[inline]
    pub(crate) fn process(&self) -> &'a Process {
        self.process
    }
}

/// Attach the calling thread to `process`'s address space for the duration of
/// `f`, yielding an [`Attached`] witness and guaranteeing
/// [`unstack_detach`] runs on normal return, early return, or SEH
/// unwind without moving the pinned `KAPC_STATE`.
pub(crate) fn with_attached_process<R>(process: &Process, f: impl FnOnce(&Attached<'_>) -> R) -> R {
    let mut apc_state = core::mem::MaybeUninit::<KAPC_STATE>::zeroed();
    let witness = Attached {
        process,
        _not_send_sync: core::marker::PhantomData,
    };
    // SAFETY: `process` is a live `&Process` for the entire duration of `f`;
    // `apc_state` remains pinned on this stack frame until
    // `unstack_detach` runs on return or SEH unwind.
    unsafe {
        stack_attach(
            core::ptr::from_ref(process).cast_mut(),
            apc_state.as_mut_ptr(),
        )
    };
    // SAFETY: `detach_process_unwind` detaches `apc_state` if SEH unwinds.
    let result = unsafe {
        crate::kcore::seh::with_undo(detach_process_unwind, apc_state.as_mut_ptr().cast(), || {
            f(&witness)
        })
    };
    // SAFETY: balances `stack_attach` above on the normal return path.
    unsafe { unstack_detach(apc_state.as_mut_ptr()) };
    result
}

/// [`KeAttachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keattachprocess):
/// legacy non-stacking process attach. If the thread is already attached,
/// bugchecks with `INVALID_PROCESS_ATTACH_ATTEMPT` (`0x00000005`); if already
/// in `process`, does nothing.
///
/// # Safety
/// `process` is a live process object.
pub(crate) unsafe extern "C" fn KeAttachProcess(process: *mut Process) {
    let current = current_ptr();
    if crate::kcore::dpc::running() || process.is_null() {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: invalid attach (parameters {process:p}, \
             {current:p}, 0, {})",
            u8::from(crate::kcore::dpc::running())
        ));
    }
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock.
    let _lock = unsafe { &*me }.apc_lock().lock();
    let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
    // SAFETY: `me` is the running thread with its APC lock held.
    if unsafe { index_ptr.read() } != 0 {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: already attached (target {process:p}, \
             current {current:p})"
        ));
    }
    if process == current {
        return;
    }
    let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
    let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
    // SAFETY: `active` and `saved` are valid `KAPC_STATE`s on `me` under the APC lock.
    unsafe { move_apc_state(active, saved) };
    // SAFETY: `me` is the running thread with its APC lock held.
    unsafe { index_ptr.write(1) };
    // SAFETY: caller guarantees `process` is a live `Process` (`SafeBody`).
    let root = unsafe { &*process }.page_table_root();
    // SAFETY: `root` is the valid page-table root of live `process`.
    unsafe { arch::switch_address_space(root) };
    let active_proc_slot = active
        .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
    unsafe { active_proc_slot.write(process.cast()) };
}

/// [`KeDetachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kedetachprocess):
/// undo [`KeAttachProcess`]. Unlike [`KeUnstackDetachProcess`], detaching
/// while not attached is a no-op (matching a prior `KeAttachProcess(current)`).
pub(crate) extern "C" fn KeDetachProcess() {
    let me = thread::CurrentThread::current().ptr();
    let deliver_apc = {
        // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock.
        let _lock = unsafe { &*me }.apc_lock().lock();
        let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
        // SAFETY: `me` is the running thread with its APC lock held.
        if unsafe { index_ptr.read() } == 0 {
            return;
        }
        let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
        let kernel_head = active
            .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, ApcListHead))
            .cast::<LIST_ENTRY>();
        let user_head = kernel_head.wrapping_add(1);
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let in_prog = unsafe { &*active }.InProgressFlags.load(Ordering::Relaxed);
        // SAFETY: `kernel_head` is the aligned kernel APC list head under the APC lock.
        let kernel_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `user_head` is the aligned user APC list head under the APC lock.
        let user_flink = unsafe { (*user_head).Flink };
        if in_prog != 0 || kernel_flink != kernel_head || user_flink != user_head {
            crate::debug::bugcheck(format_args!(
                "0x00000006 INVALID_PROCESS_DETACH_ATTEMPT: attached APC state not empty on detach"
            ));
        }
        let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
        // SAFETY: `saved` and `active` are valid `KAPC_STATE`s on `me` under the APC lock.
        unsafe { move_apc_state(saved, active) };
        // SAFETY: `me` is the running thread with its APC lock held.
        unsafe { index_ptr.write(0) };
        // SAFETY: `active` was just restored with the live prior `Process` pointer.
        let restored = unsafe { (*active).Process }.cast::<Process>();
        // SAFETY: `restored` is the live prior `Process` (`SafeBody`).
        let root = unsafe { &*restored }.page_table_root();
        // SAFETY: `root` is the valid page-table root of `restored`.
        unsafe { arch::switch_address_space(root) };
        // SAFETY: `kernel_head` is `active`'s kernel APC list head under the APC lock.
        let restored_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let active_ref = unsafe { &*active };
        let has_kernel_apc = active_ref.KernelApcPending.load(Ordering::Relaxed) != 0
            || restored_flink != kernel_head;
        if has_kernel_apc {
            active_ref.KernelApcPending.store(1, Ordering::Relaxed);
        }
        has_kernel_apc
    };
    if deliver_apc {
        arch::self_interrupt(arch::APC.0);
    }
}

/// [`PsChargeProcessPoolQuota`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pschargeprocesspoolquota):
/// charge `amount` bytes of `pool_type` pool quota to `process`. NK does not
/// enforce per-process pool quotas; the System process is never charged on
/// Windows either.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsChargeProcessPoolQuota(
    process: *mut Process,
    _pool_type: u32,
    _amount: usize,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// [`PsReturnPoolQuota`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreturnpoolquota):
/// return pool quota previously charged via [`PsChargeProcessPoolQuota`].
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsReturnPoolQuota(
    _process: *mut Process,
    _pool_type: u32,
    _amount: usize,
) {
}

/// `PsChargeProcessPagedPoolQuota` (`ntoskrnl.exe` exports it; the
/// kit's headers do not declare it): charge `amount` bytes of paged
/// pool to `process`'s quota. NK currently enforces no per-process paged
/// pool quota limit, so any live process succeeds (matching
/// [`PsChargeProcessPoolQuota`]).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsChargeProcessPagedPoolQuota(
    process: *mut Process,
    _amount: usize,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// `PsReturnProcessPagedPoolQuota` (exported, not in the kit's
/// headers): give back quota [`PsChargeProcessPagedPoolQuota`] charged.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsReturnProcessPagedPoolQuota(
    _process: *mut Process,
    _amount: usize,
) {
}

/// The running thread's client id: its process's id, then its own.
fn current_client_id() -> [*mut c_void; 2] {
    thread::with_running_thread(|t| {
        // SAFETY: the running thread's block; the field is pointer-aligned
        // and written once, when the thread is made.
        unsafe {
            thread::object_field!(
                core::ptr::from_ref(t).cast_mut(),
                thread_layout::CID,
                [*mut c_void; 2]
            )
            .read()
        }
    })
    .unwrap_or([core::ptr::null_mut(); 2])
}

/// Process ID of the calling thread's process (`Cid.UniqueProcess`).
#[inline]
pub(crate) fn current_pid() -> usize {
    current_client_id()[0].addr()
}

/// Thread ID of the calling thread (`Cid.UniqueThread`).
#[inline]
pub(crate) fn current_tid() -> usize {
    current_client_id()[1].addr()
}

/// `PsGetProcessImageFileName` (undocumented): short ASCII image name of a
/// process (`EPROCESS.ImageFileName`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessImageFileName(process: *mut Process) -> *const u8 {
    if process.is_null() {
        return c"System".as_ptr().cast();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.image_file_name_ptr()
}

/// [`PsGetProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessid).
///
/// # Safety
/// `process` is a process object.
#[deprecated(note = "NT export shim; interior code must call `Process::pid()`")]
pub(crate) unsafe extern "C" fn PsGetProcessId(process: *mut Process) -> *mut c_void {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_u64(unsafe { &*process }.pid()).as_raw()
}

/// [`PsGetThreadProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetthreadprocessid):
/// Owning process ID (`ETHREAD.Cid.UniqueProcess`) of `thread`.
pub(crate) fn thread_pid(thread: &thread::Thread) -> usize {
    let slot = core::ptr::from_ref(thread)
        .cast::<u8>()
        .wrapping_add(thread_layout::CID)
        .cast::<usize>();
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `CID.UniqueProcess` is
    // pointer-aligned and written once at creation.
    unsafe { slot.read() }
}

/// [`PsGetThreadProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadprocessid):
/// the id of the process `thread` belongs to, from the thread's client
/// id.
///
/// # Safety
/// `thread` is a thread object.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_pid`")]
pub(crate) unsafe extern "C" fn PsGetThreadProcessId(thread: *mut thread::Thread) -> *mut c_void {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_pid(unsafe { &*thread })).as_raw()
}

/// `PsGetProcessSessionId`: the id of the session `process` is in (`0` when
/// `EPROCESS.Session` is null).
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsGetProcessSessionId(process: *mut Process) -> u32 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.session_id_opt().unwrap_or(0)
}

/// Serializes `EPROCESS.Job` reference acquisition against [`Process::take_job`]
/// so concurrent readers can take an `ObRef` on a process's job without racing
/// with `on_process_exit` dereferencing and freeing it.
static JOB_LINK_LOCK: crate::kcore::spinlock::SpinLock<()> =
    crate::kcore::spinlock::SpinLock::new(crate::kcore::spinlock::Rank::TableLeaf, ());

/// `PsGetThreadSessionId` (exported, not in the kit's headers): the
/// session of the process `thread` belongs to.
///
/// # Safety
/// `thread` is a thread object.
pub(crate) unsafe extern "C" fn PsGetThreadSessionId(thread: *mut thread::Thread) -> u32 {
    // SAFETY: per the contract; `Thread` and its owning `Process` are `SafeBody`s.
    let proc_ptr = thread_process(unsafe { &*thread });
    if proc_ptr.is_null() {
        0
    } else {
        // SAFETY: owning process stays live at least as long as `thread`.
        unsafe { &*proc_ptr }.session_id_opt().unwrap_or(0)
    }
}

/// Session ID of the calling thread's active process (`0` when no session).
pub(crate) fn current_session_id() -> u32 {
    with_active_address_space(|p| p.session_id_opt().unwrap_or(0)).unwrap_or(0)
}

/// `PsGetProcessSessionIdEx`: session ID of `process`, or `0xFFFF_FFFF` (`-1`)
/// for the System process which belongs to no session.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessSessionIdEx(process: *mut Process) -> u32 {
    if process.is_null() {
        return u32::MAX;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.session_id_opt().unwrap_or(u32::MAX)
}

/// `PsGetProcessProtection` (exported, not documented; `SgrmAgent.sys`,
/// `ahcache.sys`, `mssecflt.sys`): the process's `PS_PROTECTION`, read
/// from `EPROCESS.Protection` as the pinned kernel reads it.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessProtection(
    process: *mut Process,
) -> nk_ntabi::process::PS_PROTECTION {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.protection()
}

/// `IoIsProcessAntiMalware` (not exported; slot 2 of the I/O rate
/// control host's interface, which `iorate.sys` calls): whether the
/// process's protection signer is the antimalware signer, whatever the
/// protection type, as the pinned kernel tests it.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn IoIsProcessAntiMalware(process: *mut Process) -> u8 {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let protection = unsafe { &*process }.protection();
    u8::from(protection.signer() == nk_ntabi::process::PS_PROTECTED_SIGNER_ANTIMALWARE)
}

/// `PsGetProcessWin32Process`: read `EPROCESS.Win32Process`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessWin32Process(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_process_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessWin32Process`: set `EPROCESS.Win32Process` (optionally CAS
/// against `old_value` when non-null).
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessWin32Process(
    process: *mut Process,
    new_value: *mut c_void,
    old_value: *mut c_void,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let slot = unsafe { &*process }.win32_process_slot();
    if !old_value.is_null() {
        if slot
            .compare_exchange(old_value, new_value, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
    } else {
        slot.store(new_value, Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `PsGetCurrentProcessWin32Process`: `EPROCESS.Win32Process` of current process.
pub(crate) extern "C" fn PsGetCurrentProcessWin32Process() -> *mut c_void {
    let p = current_ptr();
    if p.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: current process is a live `SafeBody`.
    unsafe { &*p }.win32_process_slot().load(Ordering::Acquire)
}

/// `PsGetProcessWin32WindowStation`: read `EPROCESS.Win32WindowStation`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessWin32WindowStation(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_window_station_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessWindowStation`: set `EPROCESS.Win32WindowStation`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessWindowStation(
    process: *mut Process,
    window_station: *mut c_void,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_window_station_slot()
        .store(window_station, Ordering::Release);
}

/// `PsGetProcessDxgProcess`: read `EPROCESS.DxgProcess`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessDxgProcess(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .dxg_process_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessDxgProcess`: set `EPROCESS.DxgProcess`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessDxgProcess(
    process: *mut Process,
    dxg_process: *mut c_void,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .dxg_process_slot()
        .store(dxg_process, Ordering::Release);
}

/// Read `KTHREAD.Win32Thread` of `thread`.
pub(crate) fn thread_win32_thread(thread: &thread::Thread) -> *mut c_void {
    let slot_ptr = core::ptr::from_ref(thread)
        .cast::<u8>()
        .wrapping_add(nk_ntabi::thread::WIN32_THREAD)
        .cast_mut()
        .cast::<usize>();
    // SAFETY: `thread` is a live `SafeBody` `Thread`; offset `0x1C8` verified against `ntkrnlmp.pdb`.
    let slot = unsafe { AtomicUsize::from_ptr(slot_ptr) };
    slot.load(Ordering::Acquire) as *mut c_void
}

/// `PsGetThreadWin32Thread`: read `KTHREAD.Win32Thread`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(
    note = "NT export shim; interior code must call `process::process::thread_win32_thread`"
)]
pub(crate) unsafe extern "C" fn PsGetThreadWin32Thread(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_win32_thread(unsafe { &*thread })
}

/// `PsSetThreadWin32Thread`: set `KTHREAD.Win32Thread` (with optional CAS).
///
/// # Safety
/// `thread` is a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsSetThreadWin32Thread(
    thread: *mut thread::Thread,
    new_value: *mut c_void,
    old_value: *mut c_void,
) -> NTSTATUS {
    if thread.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slot_ptr = thread
        .cast::<u8>()
        .wrapping_add(nk_ntabi::thread::WIN32_THREAD)
        .cast::<usize>();
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `WIN32_THREAD` is pointer-aligned.
    let slot = unsafe { AtomicUsize::from_ptr(slot_ptr) };
    if !old_value.is_null() {
        if slot
            .compare_exchange(
                old_value.addr(),
                new_value.addr(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
    } else {
        slot.store(new_value.addr(), Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `KTHREAD.Win32Thread` of the calling thread.
pub(crate) fn current_win32_thread() -> *mut c_void {
    let me = crate::kcore::pcr::current_thread().cast::<thread::Thread>();
    if me.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: current thread is a live `SafeBody`.
    thread_win32_thread(unsafe { &*me })
}

/// `PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion`: write the current
/// thread's `Cid.UniqueProcess` (`HANDLE`) to `*out_process_id`, enter a
/// kernel critical region, and return `KTHREAD.Win32Thread`.
///
/// # Safety
/// `out_process_id` may be null or a writable pointer receiving the process ID.
pub(crate) unsafe extern "C" fn PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion(
    out_process_id: *mut *mut c_void,
) -> *mut c_void {
    if !out_process_id.is_null() {
        // SAFETY: per the contract.
        unsafe { out_process_id.write(nk_ntabi::ob::Handle::from_usize(current_pid()).as_raw()) };
    }
    crate::kcore::mutex::enter_critical_region();
    current_win32_thread()
}

/// `PsGetWin32KFilterSet`: Win32k syscall filter set for the current process
/// (0 = unfiltered). Takes no parameters (`gs:0x188 -> ApcState.Process + 0x968`).
pub(crate) extern "C" fn PsGetWin32KFilterSet() -> u32 {
    CurrentProcess::get().map_or(0, |cp| cp.with(Process::win32k_filter_set))
}

pub(crate) extern "C" fn PsIsWin32KFilterEnabled() -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterEnabledForProcess(_process: *mut Process) -> u8 {
    0
}

/// `PsIsProcessCommitRelinquished`: whether `process` has relinquished its
/// commit charge (imported by `dxgmms2.sys`). Always `0` (`FALSE`).
pub(crate) extern "C" fn PsIsProcessCommitRelinquished(_process: *mut Process) -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterAuditEnabled() -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterAuditEnabledForProcess(_process: *mut Process) -> u8 {
    0
}

/// Owning `EPROCESS` of the current thread (not the attached process).
pub(in crate::process) fn current_thread_process() -> *mut Process {
    // SAFETY: current thread is live.
    unsafe { thread_process(&*crate::kcore::pcr::current_thread().cast()) }
}

/// [`PsGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocess).
#[allow(non_snake_case)]
#[deprecated(
    note = "export edge only; use CurrentProcess, with_active_address_space, or active_address_space_id inside NK"
)]
pub(crate) extern "C" fn PsGetCurrentProcess() -> *mut Process {
    current_ptr()
}

/// [`IoGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess).
#[allow(non_snake_case)]
#[deprecated(
    note = "export edge only; use CurrentProcess, with_active_address_space, or active_address_space_id inside NK"
)]
pub(crate) extern "C" fn IoGetCurrentProcess() -> *mut Process {
    current_ptr()
}

/// `PsGetCurrentThreadProcess`.
#[allow(non_snake_case)]
#[deprecated(note = "export edge only; use CurrentProcess inside NK")]
pub(crate) extern "C" fn PsGetCurrentThreadProcess() -> *mut Process {
    current_thread_process()
}

/// `PsGetCurrentThreadProcessId`: PID of the current thread's owning process.
pub(crate) extern "C" fn PsGetCurrentThreadProcessId() -> *mut c_void {
    // SAFETY: current thread is a live `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_pid(unsafe {
        &*crate::kcore::pcr::current_thread().cast::<thread::Thread>()
    }))
    .as_raw()
}

/// Unique thread ID (`ETHREAD.Cid.UniqueThread`) of `thread`.
pub(crate) fn thread_tid(thread: &thread::Thread) -> usize {
    let slot = core::ptr::from_ref(thread)
        .cast::<u8>()
        .wrapping_add(nk_ntabi::thread::CID + size_of::<usize>())
        .cast::<usize>();
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `UniqueThread` is the
    // second pointer-aligned field of `ETHREAD.Cid`.
    unsafe { slot.read() }
}

/// `PsGetThreadId`: unique thread ID of `thread`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_tid`")]
pub(crate) unsafe extern "C" fn PsGetThreadId(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_tid(unsafe { &*thread })).as_raw()
}

/// `PsGetProcessPeb`: `EPROCESS.Peb` (null for System process).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessPeb(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::UserVa::from_u64(unsafe { &*process }.peb()).as_mut_ptr()
}

/// `PsGetProcessSectionBaseAddress`: `EPROCESS.SectionBaseAddress`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessSectionBaseAddress(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::UserVa::from_u64(unsafe { &*process }.section_base_address()).as_mut_ptr()
}

/// `PsGetProcessInheritedFromUniqueProcessId`: parent PID of `process`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessInheritedFromUniqueProcessId(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_u64(unsafe { &*process }.parent_pid()).as_raw()
}

/// `PsAcquireProcessExitSynchronization`: acquire process rundown protection so
/// `process` cannot complete exit teardown while held.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsAcquireProcessExitSynchronization(
    process: *mut Process,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `process` is a live `PROCESS_TYPE` body (`SafeBody`).
    let p = unsafe { &*process };
    if p.is_terminating() {
        return nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING;
    }
    if !p.exit_rundown.try_acquire_raw() {
        return nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING;
    }
    // Pin an object reference until `PsReleaseProcessExitSynchronization`.
    // SAFETY: `process` is a live OB-managed `PROCESS_TYPE` object.
    let _ = unsafe { object::ObRef::new_typed(process) }.into_typed_raw();
    STATUS_SUCCESS
}

/// `PsReleaseProcessExitSynchronization`: release rundown protection acquired
/// by [`PsAcquireProcessExitSynchronization`].
///
/// # Safety
/// `process` matches a prior successful [`PsAcquireProcessExitSynchronization`].
pub(crate) unsafe extern "C" fn PsReleaseProcessExitSynchronization(process: *mut Process) {
    if !process.is_null() {
        // SAFETY: `process` is kept alive by the reference acquired in `PsAcquireProcessExitSynchronization`.
        unsafe { &*process }.exit_rundown.release_raw();
        // SAFETY: adopts and drops the reference pinned in `PsAcquireProcessExitSynchronization`.
        drop(unsafe { object::ObRef::adopt_typed(process) });
    }
}

/// `PsResumeProcess`: resume every suspended thread of `process` (used by
/// `condrv.sys` after creating `conhost.exe` with `THREAD_CREATE_FLAGS_CREATE_SUSPENDED`).
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsResumeProcess(process: *mut Process) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let pid = unsafe { &*process }.pid();
    let threads = super::cid::snapshot_process_threads(pid);
    for th_ref in &threads {
        let _ = th_ref.resume();
    }
    STATUS_SUCCESS
}

/// `PsEnterPriorityRegion`: suppress priority degradation while holding a
/// shared kernel lock (`ExEnterPriorityRegionAndAcquireResourceShared`).
///
/// On Windows, priority regions are distinct from APC critical regions and do
/// NOT modify `KTHREAD.KernelApcDisable`: `win32kbase.sys` pairs
/// `ExEnterPriorityRegionAndAcquireResourceShared` with
/// `ExReleaseResourceAndLeaveCriticalRegion` followed by
/// `PsLeavePriorityRegion`.
pub(crate) extern "C" fn PsEnterPriorityRegion() {}

/// `PsLeavePriorityRegion`: leave a priority region entered by
/// `PsEnterPriorityRegion` or `ExEnterPriorityRegionAndAcquireResourceShared`.
pub(crate) extern "C" fn PsLeavePriorityRegion() {}

/// `PsGetProcessDebugPort`: return debug port of `process` (null; no user-mode
/// debug object attached).
pub(crate) extern "C" fn PsGetProcessDebugPort(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

impl Process {
    /// Lock this process's mutable [`ProcessConfig`].
    #[inline]
    pub(super) fn lock_config(&self) -> crate::kcore::spinlock::Guard<'_, ProcessConfig> {
        self.config.lock()
    }
}

/// `PsGetProcessPriorityClass`: return `process`'s stored priority class
/// (`2` = Normal when null).
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessPriorityClass(process: *mut Process) -> u8 {
    if process.is_null() {
        return 2;
    }
    // SAFETY: per the contract.
    unsafe { ((*process).config.lock().priority_class >> 8) as u8 }
}

/// `PsSetProcessPriorityClass`: store `priority_class` on `process`.
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessPriorityClass(
    process: *mut Process,
    priority_class: u8,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let mut cfg = (*process).config.lock();
        cfg.priority_class = (cfg.priority_class & 0x00FF) | (u16::from(priority_class) << 8);
    }
}

/// `PsSetProcessPriorityByClass`: apply priority class mode (accepted no-op).
pub(crate) extern "C" fn PsSetProcessPriorityByClass(_process: *mut Process, _mode: u32) {}

/// `PsGetThreadFreezeCount`: return thread freeze count (`0`).
pub(crate) extern "C" fn PsGetThreadFreezeCount(_thread: *mut thread::Thread) -> u32 {
    0
}

/// `PsIsThreadImpersonating`: return nonzero if `thread` has an active
/// impersonation token.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsThreadImpersonating(thread: *mut thread::Thread) -> u8 {
    if thread.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Worn` drops its token ref automatically.
    u8::from(crate::security::impersonate::reference(unsafe { &*thread }).is_some())
}

/// `PsReferenceKernelStack`: pin `thread`'s kernel stack (no-op; NK never swaps stacks).
pub(crate) extern "C" fn PsReferenceKernelStack(_thread: *mut thread::Thread) {}

/// `PsDereferenceKernelStack`: unpin `thread`'s kernel stack (no-op).
pub(crate) extern "C" fn PsDereferenceKernelStack(_thread: *mut thread::Thread) {}

/// `PsChargeProcessWakeCounter`: charge power wake attribution (no-op).
pub(crate) extern "C" fn PsChargeProcessWakeCounter(
    _process: *mut Process,
    _reason: u32,
    _count: u32,
    _owner: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `PsReleaseProcessWakeCounter`: release power wake attribution (no-op).
pub(crate) extern "C" fn PsReleaseProcessWakeCounter(
    _process: *mut Process,
    _reason: u32,
    _owner: *mut c_void,
) {
}

/// `PsSetProcessFaultInformation`: record process fault flags (accepted no-op).
pub(crate) extern "C" fn PsSetProcessFaultInformation(
    _process: *mut Process,
    _flags: *const u32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `PsIsCurrentThreadInServerSilo`: NK runs no server silos; returns `0`.
pub(crate) extern "C" fn PsIsCurrentThreadInServerSilo() -> u8 {
    0
}

/// `PsUpdateComponentPower`: power accounting hint (no-op).
pub(crate) extern "C" fn PsUpdateComponentPower(
    _process: *mut Process,
    _component: u32,
    _delta: u64,
) {
}

/// `PsGetProcessExitStatus`: `EPROCESS.ExitStatus`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessExitStatus(process: *mut Process) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.exit_status()
}

/// `PsGetProcessExitProcessCalled`: non-zero once `process` has begun exit.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessExitProcessCalled(process: *mut Process) -> u8 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    u8::from(unsafe { &*process }.is_terminating())
}

/// `PsIsSystemProcess`: non-zero if `process` is the Initial System Process.
pub(crate) extern "C" fn PsIsSystemProcess(process: *mut Process) -> u8 {
    u8::from(process == system())
}

/// `PsIsSystemThread`: non-zero if `thread` is a system thread (no TEB / System process).
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsSystemThread(thread: *mut thread::Thread) -> u8 {
    if thread.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    u8::from(thread_teb(unsafe { &*thread }).is_null())
}

/// `PsIsProtectedProcessLight`: NK runs no PPL processes yet (Phase 14).
pub(crate) extern "C" fn PsIsProtectedProcessLight(_process: *mut Process) -> u8 {
    0
}

/// `PsIsProcessBeingDebugged`: NK attaches no user-mode debuggers yet.
pub(crate) extern "C" fn PsIsProcessBeingDebugged(_process: *mut Process) -> u8 {
    0
}

/// `PsGetCurrentProcessWow64Process`: NK runs native 64-bit processes (no WOW64).
pub(crate) extern "C" fn PsGetCurrentProcessWow64Process() -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsGetProcessWow64Process`: NK runs native 64-bit processes (no WOW64).
pub(crate) extern "C" fn PsGetProcessWow64Process(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsWow64GetProcessMachine`: native machine type (`IMAGE_FILE_MACHINE_AMD64` / `ARM64`).
pub(crate) extern "C" fn PsWow64GetProcessMachine(_process: *mut Process) -> u16 {
    nk_pe::MACHINE_NATIVE
}

/// `PsGetServerSiloServiceSessionId`: services session ID for a silo (0 in host silo).
pub(crate) extern "C" fn PsGetServerSiloServiceSessionId(_silo: *mut c_void) -> u32 {
    0
}

/// `PsGetProcessServerSilo`: server silo of `process` (host silo = null).
pub(crate) extern "C" fn PsGetProcessServerSilo(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// Read `KTHREAD.Teb` of `thread`, or null for a system thread.
pub(crate) fn thread_teb(thread: &thread::Thread) -> *mut c_void {
    // SAFETY: `thread` is a live `SafeBody` `Thread`.
    unsafe {
        thread::object_field!(
            core::ptr::from_ref(thread).cast_mut(),
            thread_layout::TEB,
            *mut c_void
        )
        .read()
    }
}

/// `PsGetThreadTeb`: read `KTHREAD.Teb` of `thread` (null for system threads).
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_teb`")]
pub(crate) unsafe extern "C" fn PsGetThreadTeb(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_teb(unsafe { &*thread })
}

/// `PsGetProcessStartKey`: unique non-zero key identifying a process instance
/// across a boot.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessStartKey(process: *mut Process) -> u64 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let pid = unsafe { &*process }.pid();
    (1u64 << 48) | pid
}

/// `PsGetProcessJob`: the job object associated with `process`
/// (`EPROCESS.Job`), or null if none.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessJob(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.job_slot().load(Ordering::Acquire)
}

/// Return the owning [`Process`] pointer of a live [`thread::Thread`].
pub(crate) fn thread_process(thread: &thread::Thread) -> *mut Process {
    let slot = core::ptr::from_ref(thread)
        .cast::<u8>()
        .wrapping_add(thread_layout::PROCESS)
        .cast::<*mut Process>();
    // SAFETY: `thread` is a live `Thread` (`SafeBody`); `PROCESS` is pointer-aligned
    // and written once at creation.
    unsafe { slot.read() }
}

/// [`PsGetThreadProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetthreadprocess):
/// the process a thread belongs to (`KTHREAD.Process`), without a
/// reference, as on Windows.
///
/// # Safety
/// `thread` is a thread object.
#[deprecated(note = "NT export shim; interior code must call `process::thread_process`")]
pub(crate) unsafe extern "C" fn PsGetThreadProcess(thread: *mut thread::Thread) -> *mut Process {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_process(unsafe { &*thread })
}

/// [`IoThreadToProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iothreadtoprocess):
/// alias of [`PsGetThreadProcess`].
///
/// # Safety
/// `thread` is a live thread object.
pub(crate) unsafe extern "C" fn IoThreadToProcess(thread: *mut thread::Thread) -> *mut Process {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_process(unsafe { &*thread })
}

/// [`PsReferencePrimaryToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceprimarytoken):
/// the process's primary token, with a reference the caller gives up
/// through [`PsDereferencePrimaryToken`]. The token is read out of the
/// process's fast reference (`EPROCESS.Token`), whose count bits are
/// not part of the pointer; every reference is taken on the token
/// itself.
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsReferencePrimaryToken(
    process: *mut Process,
) -> *mut crate::security::token::TokenBody {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .primary_token()
        .map_or(core::ptr::null_mut(), object::ObRef::into_typed_raw)
}

/// [`PsDereferencePrimaryToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceprimarytoken):
/// give up a reference [`PsReferencePrimaryToken`] took. The kit's
/// headers turn the name into `ObDereferenceObject`; Microsoft's own
/// drivers import this one.
///
/// # Safety
/// `token` came from [`PsReferencePrimaryToken`] and the caller owns
/// that reference.
pub(crate) unsafe extern "C" fn PsDereferencePrimaryToken(
    token: *mut crate::security::token::TokenBody,
) {
    // SAFETY: per the contract, adopts and drops the primary token reference.
    drop(unsafe { object::ObRef::adopt_typed(token) });
}

/// An id for a new thread.
pub(crate) fn new_thread_id() -> u64 {
    new_id()
}

/// [`PsGetCurrentThreadTeb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadteb):
/// the user-mode `TEB` pointer of the calling thread (`KTHREAD.Teb`), or null
/// for a system thread.
pub(crate) extern "C" fn PsGetCurrentThreadTeb() -> *mut c_void {
    thread::with_running_thread(|t| {
        // SAFETY: `t` is the running thread.
        unsafe {
            thread::object_field!(
                core::ptr::from_ref(t).cast_mut(),
                thread_layout::TEB,
                *mut c_void
            )
            .read()
        }
    })
    .unwrap_or(core::ptr::null_mut())
}

/// [`PsGetProcessCreateTimeQuadPart`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocesscreatetimequadpart):
/// creation time of `process` (`EPROCESS.CreateTime`).
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessCreateTimeQuadPart(process: *mut Process) -> i64 {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.create_time()
}

/// [`PsGetProcessExitTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetprocessexittime):
/// exit time of the current process (`EPROCESS.ExitTime`), or 0 while alive.
pub(crate) extern "C" fn PsGetProcessExitTime() -> i64 {
    CurrentProcess::get().map_or(0, |cp| cp.with(Process::exit_time))
}

/// `PsQueryProcessCommandLine`: write `process`'s command line as a
/// `UNICODE_STRING` followed by its UTF-16 buffer into `command_line`.
///
/// # Safety
/// `process` is a live `EPROCESS`; `command_line` is null or writable for
/// `buffer_length` bytes; `return_length` is null or writable.
pub(crate) unsafe extern "C" fn PsQueryProcessCommandLine(
    process: *mut Process,
    command_line: *mut nk_ntabi::io::UNICODE_STRING,
    buffer_length: u32,
    _flags: u8,
    return_length: *mut u32,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let units: alloc::vec::Vec<u16> = unsafe { &*process }
        .user_state()
        .map(|s| s.cmd_line.clone())
        .unwrap_or_default();
    let char_len = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let byte_len = char_len * 2;
    let hdr = size_of::<nk_ntabi::io::UNICODE_STRING>();
    let Ok(byte_len_u16) = u16::try_from(byte_len) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    let Ok(max_len_u16) = u16::try_from(byte_len + 2) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    let Ok(needed) = u32::try_from(hdr + byte_len + 2) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        unsafe { return_length.write_unaligned(needed) };
    }
    if command_line.is_null() || buffer_length < needed {
        return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
    }
    let buf = command_line.cast::<u8>().wrapping_add(hdr).cast::<u16>();
    if char_len > 0 {
        // SAFETY: `command_line` has at least `needed = hdr + char_len*2 + 2` writable bytes.
        unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), char_len) };
    }
    let nul_slot = buf.wrapping_add(char_len);
    // SAFETY: `nul_slot` is the NUL terminator within the `needed`-byte caller buffer.
    unsafe { nul_slot.write(0) };
    // SAFETY: `command_line` has at least `hdr` writable bytes for the header.
    unsafe {
        command_line.write_unaligned(nk_ntabi::io::UNICODE_STRING {
            Length: byte_len_u16,
            MaximumLength: max_len_u16,
            Buffer: buf,
        });
    }
    STATUS_SUCCESS
}

/// [`PsIsThreadTerminating`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psisthreadterminating):
/// whether `thread` is terminated or terminating.
///
/// # Safety
/// `thread` is a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsThreadTerminating(thread: *mut thread::Thread) -> u8 {
    let state_slot = thread.cast::<u8>().wrapping_add(thread_layout::STATE);
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `STATE` is a 1-byte field.
    let state = unsafe { state_slot.read() };
    let flags_slot = thread
        .cast::<u8>()
        .wrapping_add(thread_layout::CROSS_THREAD_FLAGS)
        .cast::<u32>();
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `CROSS_THREAD_FLAGS` is 4-byte aligned.
    let flags = unsafe { flags_slot.read() };
    u8::from(state == thread_layout::state::TERMINATED || (flags & 1) != 0)
}

/// `PsIsProtectedProcess`: NK does not run PPL/Protected Processes.
pub(crate) extern "C" fn PsIsProtectedProcess(_process: *mut Process) -> u8 {
    0
}

/// [`PsIsDiskCountersEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisdiskcountersenabled):
/// whether file systems are to count each process's disk I/O. Windows
/// turns the counters off only for the registry value
/// `Session Manager\kernel\DisableDiskCounters`, which NK does not
/// read: the counters are on, as on Windows without the value.
pub(crate) extern "C" fn PsIsDiskCountersEnabled() -> u8 {
    1
}

/// [`PsUpdateDiskCounters`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psupdatediskcounters):
/// add a file system's disk I/O to the process's counters, where it has
/// them (`EPROCESS.DiskCounters`); a process without counters is left
/// alone, as on Windows.
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsUpdateDiskCounters(
    process: *mut Process,
    bytes_read: u64,
    bytes_written: u64,
    reads: u32,
    writes: u32,
    flushes: u32,
) {
    use core::sync::atomic::{AtomicU64, Ordering};
    // SAFETY: caller guarantees `process` is a live `Process` (`SafeBody`).
    let counters = unsafe { &*process }.disk_counters().cast::<AtomicU64>();
    if counters.is_null() {
        return;
    }
    for (at, value) in [
        bytes_read,
        bytes_written,
        u64::from(reads),
        u64::from(writes),
        u64::from(flushes),
    ]
    .into_iter()
    .enumerate()
    {
        if value != 0 {
            let slot = counters.wrapping_add(at);
            // SAFETY: non-null `EPROCESS.DiskCounters` points to five 64-bit
            // atomic words owned by the kernel.
            unsafe { &*slot }.fetch_add(value, Ordering::Relaxed);
        }
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    /// The System process as a binary reading it would find it, and the
    /// calling thread's place in it.
    pub(crate) fn self_test() -> Result<(), &'static str> {
        use crate::object::handle;
        let process = system();
        // What a driver reads from the variable it imports, and what the
        // two names for "the current process" give it.
        // SAFETY: the variable is a pointer-sized static.
        let imported = unsafe {
            PsInitialSystemProcess
                .address()
                .cast::<*mut Process>()
                .read()
        };
        if imported != process || process.is_null() {
            return Err("PsInitialSystemProcess does not hold the System process");
        }
        if crate::export::resolve(b"ntoskrnl.exe", b"PsGetCurrentProcess").is_none()
            || crate::export::resolve(b"ntoskrnl.exe", b"IoGetCurrentProcess").is_none()
            || current_ptr() != process
        {
            return Err("the current process is not the System process");
        }
        let thread = crate::kcore::thread::CurrentThread::current()
            .ptr()
            .cast::<u8>();
        let proc_raw = process.cast::<u8>();
        // SAFETY: the System process lives forever; byte 0 is `DISPATCHER_HEADER.Type`.
        let kind = unsafe { proc_raw.read() };
        let id_slot = proc_raw
            .wrapping_add(layout::UNIQUE_PROCESS_ID)
            .cast::<u64>();
        // SAFETY: `UNIQUE_PROCESS_ID` is 8-byte aligned inside the forever-live System process.
        let id = unsafe { id_slot.read() };
        let name_slot = proc_raw
            .wrapping_add(layout::IMAGE_FILE_NAME)
            .cast::<[u8; 7]>();
        // SAFETY: `IMAGE_FILE_NAME` is valid inside the forever-live System process.
        let name = unsafe { name_slot.read() };
        let owner_slot = thread
            .wrapping_add(thread_layout::PROCESS)
            .cast::<*mut Process>();
        // SAFETY: `thread` is the running thread; `PROCESS` is pointer-aligned.
        let owner = unsafe { owner_slot.read() };
        let attached_slot = thread
            .wrapping_add(thread_layout::APC_STATE_PROCESS)
            .cast::<*mut Process>();
        // SAFETY: `thread` is the running thread; `APC_STATE_PROCESS` is pointer-aligned.
        let attached = unsafe { attached_slot.read() };
        let cid_slot = thread.wrapping_add(thread_layout::CID).cast::<[u64; 2]>();
        // SAFETY: `thread` is the running thread; `CID` is 8-byte aligned.
        let client = unsafe { cid_slot.read() };
        if kind != layout::PROCESS_OBJECT || id != layout::SYSTEM_PROCESS_ID || &name != b"System\0"
        {
            return Err("the System process does not say what it is");
        }
        if owner != process || attached != process {
            return Err("the running thread does not belong to the System process");
        }
        if client[0] != layout::SYSTEM_PROCESS_ID || client[1] <= id || client[1] % 4 != 0 {
            return Err("the running thread's client id is not a System thread's");
        }
        // `NtCurrentProcess()` names it, and only as a process.
        let current = (-1i64).cast_unsigned();
        match handle::reference(current, Some(&object::PROCESS_TYPE)) {
            Ok(body) if body.addr() == proc_raw.addr() => {}
            Ok(_) => return Err("NtCurrentProcess names another object"),
            Err(_) => return Err("NtCurrentProcess names nothing"),
        }
        if handle::reference(current, Some(&object::THREAD_TYPE)).is_ok() {
            return Err("NtCurrentProcess was accepted as a thread");
        }
        // F4: per-process handle table isolation, OBJ_INHERIT duplication, and
        // clean process teardown with zero pool leak.
        {
            use crate::memory::pool;
            use nk_object::handles::Attributes;

            let blocks = || pool::usage().blocks - handle::storage().0;
            let before = blocks();
            let ev1 = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
                .ok_or("F4: no memory for event 1")?;
            let ev2 = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
                .ok_or("F4: no memory for event 2")?;
            // SAFETY: `ev1` is a freshly created `EVENT_TYPE` object with refcount 1.
            let ev1 = unsafe { object::ObRef::<nk_ntabi::ke::KEVENT>::adopt_typed(ev1.cast()) };
            // SAFETY: `ev2` is a freshly created `EVENT_TYPE` object with refcount 1.
            let ev2 = unsafe { object::ObRef::<nk_ntabi::ke::KEVENT>::adopt_typed(ev2.cast()) };
            let p1 = create_minimal(b"test1.exe", system_ref(), false)
                .map_err(|_| "F4: could not create process 1")?;
            // Open one inheritable handle and one non-inheritable handle in P1.
            // SAFETY: `p1`, `ev1`, and `ev2` are live.
            let h_inh = unsafe {
                handle::open_in_reason(
                    p1.as_ptr(),
                    ev1.as_ptr().cast(),
                    0x3,
                    Attributes {
                        inherit: true,
                        protect_from_close: false,
                    },
                    false,
                    0,
                )
            }
            .map_err(|_| "F4: could not open inheritable handle in P1")?;
            // SAFETY: `p1` and `ev2` are live.
            let h_priv = unsafe {
                handle::open_in_reason(
                    p1.as_ptr(),
                    ev2.as_ptr().cast(),
                    0x3,
                    Attributes::default(),
                    false,
                    0,
                )
            }
            .map_err(|_| "F4: could not open private handle in P1")?;
            let user_rq = crate::syscall::capture::Requestor::user();
            // P1's handle must resolve in P1 and must NOT resolve in a fresh empty P3.
            // SAFETY: `p1` is live.
            let (found_p1, _) = unsafe {
                handle::reference_in(
                    p1.as_ptr(),
                    h_inh,
                    Some(&raw const object::EVENT_TYPE),
                    0x1,
                    &user_rq,
                )
            }
            .map_err(|_| "F4: handle in P1 did not resolve in P1")?;
            if !found_p1.ptr_eq(&ev1) {
                return Err("F4: handle in P1 resolved to wrong object");
            }
            drop(found_p1);
            let p2 = create_minimal(b"test2.exe", &p1, true)
                .map_err(|_| "F4: could not create child process P2")?;
            // P2 must inherit ev1 (first slot -> same handle value `h_inh`) and NOT ev2 (`h_priv`).
            // SAFETY: `p2` is live.
            let (found_p2, _) = unsafe {
                handle::reference_in(
                    p2.as_ptr(),
                    h_inh,
                    Some(&raw const object::EVENT_TYPE),
                    0x1,
                    &user_rq,
                )
            }
            .map_err(|_| "F4: P2 did not inherit OBJ_INHERIT handle")?;
            if !found_p2.ptr_eq(&ev1) {
                return Err("F4: P2 inherited handle points to wrong object");
            }
            drop(found_p2);
            // SAFETY: `p2` is live.
            if unsafe { handle::reference_in(p2.as_ptr(), h_priv, None, 0, &user_rq) }.is_ok() {
                return Err("F4: P2 inherited a non-inheritable handle");
            }
            // `NtCurrentProcess()` in P2 returns P2, not System.
            // SAFETY: `p2` is live.
            let (cur_p2, _) = unsafe {
                handle::reference_in(
                    p2.as_ptr(),
                    current,
                    Some(&raw const object::PROCESS_TYPE),
                    0,
                    &user_rq,
                )
            }
            .map_err(|_| "F4: NtCurrentProcess failed in P2")?;
            if !cur_p2.ptr_eq(&p2) {
                return Err("F4: NtCurrentProcess in P2 did not return P2");
            }
            drop(cur_p2);
            // CID table + PsLookupProcessByProcessId + ZwOpenProcess + ZwOpenThread.
            {
                use nk_ntabi::ob::OBJECT_ATTRIBUTES;
                use nk_ntabi::user::{
                    CLIENT_ID, PROCESS_QUERY_INFORMATION, THREAD_QUERY_INFORMATION,
                };
                let p2_pid = p2.pid();
                let mut looked: *mut Process = core::ptr::null_mut();
                // SAFETY: `looked` is a local pointer slot.
                let st = unsafe {
                    super::super::cid::PsLookupProcessByProcessId(
                        core::ptr::without_provenance_mut(crate::rt::usize_from_u64(p2_pid)),
                        &raw mut looked,
                    )
                };
                if st != STATUS_SUCCESS || looked != p2.as_ptr() {
                    return Err("PsLookupProcessByProcessId did not find P2");
                }
                // SAFETY: reference taken by `PsLookupProcessByProcessId`.
                unsafe { object::dereference(looked.cast()) };
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "OBJECT_ATTRIBUTES is 48 bytes"
                )]
                let oa_len = size_of::<OBJECT_ATTRIBUTES>() as u32;
                let oa = OBJECT_ATTRIBUTES {
                    Length: oa_len,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: core::ptr::null_mut(),
                    Attributes: 0,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let cid_p2 = CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::from_u64(p2_pid),
                    UniqueThread: nk_ntabi::ob::Handle::NULL,
                };
                let mut h_p2 = nk_ntabi::ob::Handle::NULL;
                // SAFETY: local pointers in kernel mode.
                let st = unsafe {
                    crate::syscall::zw::ZwOpenProcess(
                        &raw mut h_p2,
                        PROCESS_QUERY_INFORMATION,
                        &raw const oa,
                        &raw const cid_p2,
                    )
                };
                if st != STATUS_SUCCESS || h_p2.is_null() {
                    return Err("ZwOpenProcess failed for live P2");
                }
                let _ = handle::close(h_p2.as_u64());
                let cid_me = CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::from_usize(current_pid()),
                    UniqueThread: nk_ntabi::ob::Handle::from_usize(current_tid()),
                };
                let mut h_th = nk_ntabi::ob::Handle::NULL;
                // SAFETY: local pointers in kernel mode.
                let st = unsafe {
                    crate::syscall::zw::ZwOpenThread(
                        &raw mut h_th,
                        THREAD_QUERY_INFORMATION,
                        &raw const oa,
                        &raw const cid_me,
                    )
                };
                if st != STATUS_SUCCESS || h_th.is_null() {
                    return Err("ZwOpenThread failed for current thread");
                }
                let _ = handle::close(h_th.as_u64());
                let cid_bad = CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::from_usize(0xDEAD_0000),
                    UniqueThread: nk_ntabi::ob::Handle::NULL,
                };
                // SAFETY: local pointers in kernel mode.
                if unsafe {
                    crate::syscall::zw::ZwOpenProcess(
                        &raw mut h_p2,
                        PROCESS_QUERY_INFORMATION,
                        &raw const oa,
                        &raw const cid_bad,
                    )
                } != nk_ntabi::status::STATUS_INVALID_CID
                {
                    return Err("ZwOpenProcess did not return STATUS_INVALID_CID for unknown PID");
                }
            }
            drop(p2);
            drop(p1);
            drop(ev2);
            drop(ev1);
            if blocks() != before {
                return Err("F4: destroying processes with open handles leaked pool blocks");
            }
        }
        Ok(())
    }

    /// What a thread beside the tested one says it is.
    static PEER: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

    /// Who a thread is, as a driver asks: the System process's id is 4 by
    /// every route, each thread has an id of its own from the same
    /// sequence, and process and threads are in session 0. Returns the
    /// questions asked.
    pub(crate) fn identity_test() -> Result<u32, &'static str> {
        fn peer(_: usize) {
            PEER[0].store(current_pid() as u64, Ordering::Release);
            PEER[1].store(current_tid() as u64, Ordering::Release);
            PEER[2].store(current_ptr().addr() as u64, Ordering::Release);
        }
        let process = system();
        let me = thread::CurrentThread::current().ptr();
        let (pid, tid) = (current_pid(), current_tid());
        // SAFETY: `process` is the forever-live System `Process` (`SafeBody`).
        let of_process = crate::rt::usize_from_u64(unsafe { &*process }.pid());
        // SAFETY: `me` is the live running `Thread`.
        let of_thread = unsafe { PsGetThreadProcessId(me) }.addr();
        if pid as u64 != layout::SYSTEM_PROCESS_ID || of_process != pid || of_thread != pid {
            return Err("the System process's id is not 4 by every way of asking");
        }
        if tid == 0 || tid % 4 != 0 || tid == pid {
            return Err("the calling thread's id is not an id of its own");
        }
        let other = thread::create_referenced(peer, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: `other` is a live referenced thread dispatcher object.
        let waited = unsafe { crate::kcore::wait::wait(Some(other.cast()), None) };
        // SAFETY: `other` is still kept alive by our reference.
        let its_process = unsafe { PsGetThreadProcessId(other.cast()) }.addr();
        // SAFETY: `process` is the forever-live System process.
        let s0 = unsafe { PsGetProcessSessionId(process) };
        // SAFETY: `me` is the live running thread.
        let s1 = unsafe { PsGetThreadSessionId(me) };
        // SAFETY: `other` is still kept alive by our reference.
        let s2 = unsafe { PsGetThreadSessionId(other.cast()) };
        let sessions = [s0, s1, s2];
        // SAFETY: release the reference returned by `create_referenced`.
        unsafe { object::dereference(other.cast()) };
        let said = PEER
            .each_ref()
            .map(|fact| crate::rt::usize_from_u64(fact.load(Ordering::Acquire)));
        if waited != 0 {
            return Err("the other thread could not be waited for");
        }
        if said[0] != pid || said[2] != process.addr() || its_process != pid {
            return Err("another system thread is not in the System process");
        }
        if said[1] == tid || said[1] == 0 || said[1] % 4 != 0 || said[1] == pid {
            return Err("another thread does not have an id of its own");
        }
        if sessions != [0; 3] {
            return Err("the System process or a thread of it is not in session 0");
        }
        Ok(11)
    }

    /// Attaching to the process the thread is in, single and nested attaches to
    /// distinct per-process address spaces with isolation at the same VA,
    /// firmware CR3 save/restore while attached, and zero frame/pool leak on
    /// teardown.
    pub(crate) fn attach_test() -> Result<(), &'static str> {
        let process = system();
        let before = crate::kcore::irql::current();
        let mut state = [0xAAu8; size_of::<KAPC_STATE>()];
        let at = core::mem::offset_of!(KAPC_STATE, Process);
        // SAFETY: the System process, and a local of a `KAPC_STATE`'s size.
        unsafe { KeStackAttachProcess(process, state.as_mut_ptr().cast()) };
        let marked = state[at..at + 8] == KAPC_STATE_NOT_ATTACHED.to_le_bytes();
        let untouched = state[..at]
            .iter()
            .chain(&state[at + 8..])
            .all(|&b| b == 0xAA);
        if !marked {
            return Err("an attach to the thread's own process did not mark the saved state");
        }
        if !untouched {
            return Err("an attach that saved nothing wrote more than the mark");
        }
        if current_ptr() != process || crate::kcore::irql::current() != before {
            return Err("an attach to the thread's own process moved the thread or the IRQL");
        }
        // SAFETY: the state the attach filled in.
        unsafe { KeUnstackDetachProcess(state.as_mut_ptr().cast()) };
        if current_ptr() != process || crate::kcore::irql::current() != before {
            return Err("a detach moved the thread or the IRQL");
        }

        // F7: two isolated address spaces mapped at the same low-half VA, nested
        // attach/detach, firmware CR3 save/restore, and leak-free teardown.
        use crate::memory::{self, pool};
        use crate::object::handle;
        use nk_memory::pt::Prot;

        const TEST_VA: u64 = 0x2000_0000;
        let frames_before = memory::free_frame_count();
        let pool_before = pool::usage().blocks - handle::storage().0;
        let sys_root = arch::kernel_address_space_pa();

        let p1 = create_minimal(b"space1.exe", system_ref(), false)
            .map_err(|_| "F7: could not create process 1")?;
        let p2 = create_minimal(b"space2.exe", system_ref(), false)
            .map_err(|_| "F7: could not create process 2")?;
        let f1 = memory::OwnedFrame::alloc().ok_or("F7: no frame for p1")?;
        let f2 = memory::OwnedFrame::alloc().ok_or("F7: no frame for p2")?;
        let (f1_pa, f2_pa) = (f1.pa(), f2.pa());
        let (s1, s2) = (
            p1.space().ok_or("F7: p1 has no address space")?,
            p2.space().ok_or("F7: p2 has no address space")?,
        );
        if s1.root() == sys_root || s2.root() == sys_root || s1.root() == s2.root() {
            return Err("F7: processes do not have distinct root page tables");
        }
        // SAFETY: `f1_pa` is a freshly allocated, page-aligned frame owned by this
        // selftest and mapped into `s1` at an unused user VA.
        unsafe { s1.map_page(TEST_VA, f1_pa, Prot::USER_RW) }
            .map_err(|_| "F7: map_page failed for p1")?;
        // SAFETY: `f2_pa` is a freshly allocated, page-aligned frame owned by this
        // selftest and mapped into `s2` at an unused user VA.
        unsafe { s2.map_page(TEST_VA, f2_pa, Prot::USER_RW) }
            .map_err(|_| "F7: map_page failed for p2")?;
        if s1.translate(TEST_VA) != Some(f1_pa) || s2.translate(TEST_VA) != Some(f2_pa) {
            return Err("F7: AddressSpace::translate did not return the mapped frame");
        }

        let mut st1 = core::mem::MaybeUninit::<KAPC_STATE>::zeroed();
        let mut st2 = core::mem::MaybeUninit::<KAPC_STATE>::zeroed();
        let test_ptr = crate::memory::user::UserPtr::<u64>::from_u64(TEST_VA)
            .ok_or("F7: TEST_VA not in user range")?;
        // Attach to p1, write pattern A, nested attach to p2, write pattern B,
        // check isolation on both sides and across firmware_enter/leave.
        // SAFETY: `p1` is live.
        unsafe { KeStackAttachProcess(p1.as_ptr(), st1.as_mut_ptr()) };
        if current_ptr() != p1.as_ptr() || arch::current_address_space().pa() != s1.root() {
            // SAFETY: balances `KeStackAttachProcess` above.
            unsafe { KeUnstackDetachProcess(st1.as_mut_ptr()) };
            return Err("F7: top-level attach did not switch process/address space");
        }
        crate::memory::user::write_pod_user(test_ptr, &0x1111_2222_3333_4444u64).ok();

        // Nested attach to p2.
        // SAFETY: `p2` is live.
        unsafe { KeStackAttachProcess(p2.as_ptr(), st2.as_mut_ptr()) };
        let nested_ok =
            current_ptr() == p2.as_ptr() && arch::current_address_space().pa() == s2.root();
        let initial_p2 = crate::memory::user::read_pod_user(test_ptr).unwrap_or(u64::MAX);
        crate::memory::user::write_pod_user(test_ptr, &0x5555_6666_7777_8888u64).ok();
        let read_p2 = crate::memory::user::read_pod_user(test_ptr).unwrap_or(0);

        // Firmware call while attached to p2 must switch to System and back.
        let in_fw = arch::firmware_call(|| arch::current_address_space().pa() == sys_root);
        let fw_ok = in_fw && arch::current_address_space().pa() == s2.root();

        // SAFETY: balances nested `KeStackAttachProcess(p2)` above.
        unsafe { KeUnstackDetachProcess(st2.as_mut_ptr()) };
        let back_p1 =
            current_ptr() == p1.as_ptr() && arch::current_address_space().pa() == s1.root();
        let read_p1 = crate::memory::user::read_pod_user(test_ptr).unwrap_or(0);

        // SAFETY: balances outer `KeStackAttachProcess(p1)` above.
        unsafe { KeUnstackDetachProcess(st1.as_mut_ptr()) };
        let back_sys = current_ptr() == process && arch::current_address_space().pa() == sys_root;
        if !nested_ok || !back_p1 || !back_sys || initial_p2 != 0 {
            return Err("F7: nested attach/detach or address-space isolation failed");
        }
        let (seen_p1_after, seen_p2) = (read_p1, read_p2);
        if seen_p1_after != 0x1111_2222_3333_4444 || seen_p2 != 0x5555_6666_7777_8888 {
            return Err("F7: writes in p1 and p2 did not stay isolated");
        }
        if !fw_ok {
            return Err("F7: firmware_enter/leave did not switch to System CR3 and back");
        }
        if s1.unmap_page(TEST_VA) != Some(f1_pa) || s2.unmap_page(TEST_VA) != Some(f2_pa) {
            return Err("F7: unmap_page did not return the mapped frame");
        }
        drop(f1);
        drop(f2);
        drop(p2);
        drop(p1);
        if memory::free_frame_count() != frames_before {
            return Err("F7: destroying process address spaces leaked frames");
        }
        if pool::usage().blocks - handle::storage().0 != pool_before {
            return Err("F7: destroying processes leaked pool blocks");
        }
        Ok(())
    }

    /// The System process is charged no quota: any amount is fine, giving
    /// it back is too, and neither touches the process's quota block,
    /// which it does not have.
    pub(crate) fn quota_test() -> Result<(), &'static str> {
        let process = system();
        let pool = crate::memory::pool::usage().blocks;
        let block = || {
            let slot = process
                .cast::<u8>()
                .wrapping_add(layout::QUOTA_BLOCK)
                .cast::<usize>();
            // SAFETY: `process` is the forever-live System process; `QUOTA_BLOCK` is pointer-aligned.
            unsafe { slot.read() }
        };
        for amount in [0, 4096, usize::MAX] {
            // SAFETY: `process` is the forever-live System process.
            if unsafe { PsChargeProcessPagedPoolQuota(process, amount) } != STATUS_SUCCESS {
                return Err("the System process was refused quota");
            }
            // SAFETY: `process` is the forever-live System process.
            unsafe { PsReturnProcessPagedPoolQuota(process, amount) };
        }
        if block() != 0 || crate::memory::pool::usage().blocks != pool {
            return Err("charging the System process left something behind");
        }
        Ok(())
    }

    /// How many references `body` has, the caller's own included.
    ///
    /// # Safety
    /// `body` is an object the caller holds a reference to.
    unsafe fn references(body: *mut u8) -> i64 {
        // SAFETY: caller guarantees `body` is a live referenced OB object.
        unsafe { object::reference(body) };
        // SAFETY: balances the reference taken on the previous line.
        unsafe { object::dereference(body) }
    }

    static TOKEN_WRONG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// The primary token is handed out referenced and given back, by one
    /// thread and by threads on every processor at once: the same token
    /// each time, a token object, with no reference lost or left. Returns
    /// the references taken.
    pub(crate) fn token_test() -> Result<u32, &'static str> {
        const ROUNDS: u32 = 2000;
        fn body(expected: usize) {
            for _ in 0..ROUNDS {
                // SAFETY: `system()` is the forever-live System process.
                let token = unsafe { PsReferencePrimaryToken(system().cast()) };
                if token.addr() != expected {
                    TOKEN_WRONG.fetch_add(1, Ordering::Relaxed);
                }
                // SAFETY: balances `PsReferencePrimaryToken` above.
                unsafe { PsDereferencePrimaryToken(token) };
            }
        }
        let process = system();
        let token_slot = process
            .cast::<u8>()
            .wrapping_add(layout::TOKEN)
            .cast::<usize>();
        // SAFETY: `process` is the forever-live System process; `TOKEN` is pointer-aligned.
        let field = unsafe { token_slot.read() };
        // SAFETY: `process` is the forever-live System process.
        let token = unsafe { PsReferencePrimaryToken(process) }.cast::<u8>();
        let is_token = !token.is_null()
            // SAFETY: `token` is a live referenced OB object returned above.
            && core::ptr::eq(unsafe { object::type_of(token) }, &raw const object::TOKEN_TYPE);
        if token.is_null() || token.addr() != field & !layout::FAST_REF_COUNT_MASK || !is_token {
            return Err("the primary token is not the token object the process holds");
        }
        // SAFETY: `token` is referenced above.
        let held = unsafe { references(token) };
        // SAFETY: `process` is the forever-live System process.
        let again = unsafe { PsReferencePrimaryToken(process) }.cast::<u8>();
        // SAFETY: `token` is referenced above.
        let held_again = unsafe { references(token) };
        // SAFETY: balances the second `PsReferencePrimaryToken` call above.
        unsafe { PsDereferencePrimaryToken(again.cast()) };
        if again != token || held_again != held + 1 {
            return Err("a second reference to the primary token was not counted");
        }
        // SAFETY: `token` is still referenced.
        if unsafe { references(token) } != held {
            return Err("a reference to the primary token was not given back");
        }
        TOKEN_WRONG.store(0, Ordering::Relaxed);
        let threads_before = thread::count();
        let processors = crate::kcore::smp::online_count();
        let threads = processors.max(2);
        for n in 0..threads {
            thread::create_on_cpu(body, token.addr(), thread::NORMAL_PRIORITY, n % processors)?;
        }
        thread::settle(threads_before);
        // SAFETY: `token` is still referenced above.
        let left = unsafe { references(token) };
        // SAFETY: drops the reference acquired at the start of `token_test`.
        unsafe { PsDereferencePrimaryToken(token.cast()) };
        if TOKEN_WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a thread was handed another token");
        }
        if left != held {
            return Err("references taken on several processors were lost or left behind");
        }
        let threads_u32 = u32::try_from(threads).expect("thread count fits in u32");
        Ok(threads_u32 * ROUNDS + 2)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
