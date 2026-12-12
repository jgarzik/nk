//! Handles: small numbers that stand for references to kernel objects.
//!
//! Each user process owns a private [`HandleTable`] (`EPROCESS.ObjectTable`,
//! marked `closed` during process teardown so concurrent duplications cannot
//! re-populate a dying table), while the System process owns the global kernel
//! handle table (handles tagged with `OBJ_KERNEL_HANDLE` / high bit set).
//! Every handle holds a pointer reference and a handle count on its target
//! object until closed, and records its granted access mask and attributes
//! (`nk_object::handles`).
//!
//! `UserMode` references are rejected for kernel handles (`STATUS_INVALID_HANDLE`)
//! and enforced against the handle's granted access mask (matching Windows'
//! `ObReferenceObjectByHandle`); `KernelMode` references bypass handle-access
//! checks unless `OBJ_FORCE_ACCESS_CHECK` is requested. `NtCurrentProcess()`
//! (`-1`) and `NtCurrentThread()` (`-2`) resolve directly to the calling
//! thread's process/thread without a table entry.

#![allow(non_snake_case)]

use super::object::{self, ObRef, ObjectType};
use crate::executive::pushlock::PushLock;
use crate::kcore::seh::{DriverCall, Guard};
use crate::memory::pool;
use crate::syscall::capture::Requestor;
use core::ffi::c_void;
use nk_ntabi::ob::{handle_index, kernel_handle, process_handle};
use nk_ntabi::status::*;
use nk_object::handles::{Attributes, HandleError, Handles, Mode};

/// `NtCurrentThread()` and `NtCurrentProcess()`: not entries of any
/// table, they name whichever thread uses them and its process.
const CURRENT_THREAD: u64 = (-2i64).cast_unsigned();
const CURRENT_PROCESS: u64 = (-1i64).cast_unsigned();

/// Whether `handle` is one of the two values that stand for the caller's
/// own process and thread instead of naming an entry in a handle table.
pub(super) fn stands_for_caller(handle: u64) -> bool {
    matches!(handle, CURRENT_PROCESS | CURRENT_THREAD)
}
/// What they are good for: everything (`THREAD_ALL_ACCESS`,
/// `PROCESS_ALL_ACCESS`).
const ALL_ACCESS: u32 = 0x001F_FFFF;

/// `OBJ_KERNEL_HANDLE`: the opener wants the kernel handle.
pub(crate) use nk_ntabi::ob::OBJ_KERNEL_HANDLE;
/// Handle attributes as `OBJECT_ATTRIBUTES` and
/// `OBJECT_HANDLE_INFORMATION` spell them.
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_PROTECT_CLOSE};

/// An object in a handle table.
struct Entry(*mut u8);

// SAFETY: the table holds a reference to each object it lists, and the
// pointer is only used under the table's lock or with a reference taken
// there. Shared readers only read the pointer identity and bump the atomic
// reference count.
unsafe impl Send for Entry {}
// SAFETY: as above.
unsafe impl Sync for Entry {}

struct TableInner {
    handles: Handles<Entry>,
    closed: bool,
}

/// One process's handle table (`EPROCESS.ObjectTable`), guarded by a passive
/// push lock.
pub(crate) struct HandleTable(PushLock<TableInner>);

impl HandleTable {
    /// An empty handle table.
    pub(crate) const fn new() -> Self {
        Self(PushLock::ranked(
            crate::executive::pushlock::PassiveRank::HandleTable,
            TableInner {
                handles: Handles::new(),
                closed: false,
            },
        ))
    }

    /// Number of open handles in this table.
    pub(crate) fn count(&self) -> usize {
        self.0.read().handles.count()
    }

    /// Pool bytes occupied by the table's slot array.
    #[cfg(feature = "selftest")]
    pub(crate) fn storage(&self) -> usize {
        self.0.read().handles.storage()
    }
}

/// The System process's handle table, which is also the kernel handle table.
static TABLE: HandleTable = HandleTable::new();

/// Pointer to the kernel / System process handle table (stored in the System
/// process's `EPROCESS.ObjectTable`).
pub(crate) fn kernel_table() -> *mut HandleTable {
    (&raw const TABLE).cast_mut()
}

/// Pool tag for per-process handle tables.
const TAG_HANDLE_TABLE: u32 = u32::from_le_bytes(*b"ObHt");

/// Allocate an empty per-process handle table in the pool.
pub(crate) fn create_table() -> Option<*mut HandleTable> {
    pool::PoolBox::try_new(TAG_HANDLE_TABLE, HandleTable::new())
        .ok()
        .map(pool::PoolBox::into_raw)
}

/// Close every handle in `table` (calling each object type's `CloseProcedure`
/// and dropping each handle's reference), then free `table`.
///
/// # Safety
/// `process` is the owning `EPROCESS`; `table` was returned by [`create_table`]
/// and is no longer reachable from any live thread.
pub(crate) unsafe fn destroy_table(
    process: *mut crate::process::process::Process,
    table: *mut HandleTable,
) {
    if table.is_null() || core::ptr::eq(table, &raw const TABLE) {
        return;
    }
    let entries = {
        // SAFETY: `table` is valid and exclusively owned at process teardown.
        let mut inner = unsafe { &(*table).0 }.lock();
        inner.closed = true;
        inner.handles.drain_all()
    };
    // SAFETY: `table` is no longer reachable and was allocated by `PoolBox::try_new` in `create_table`.
    drop(unsafe { pool::PoolBox::from_raw(table) });
    // SAFETY: `process` is a live `EPROCESS` and each drained entry owns a handle count and OB ref.
    unsafe { close_drained_entries(process, entries) };
}

/// Close a drained batch of handle-table entries under `seh::drop_on_unwind`
/// so an SEH unwind inside a driver-created `ObjectType::CloseProcedure`
/// releases both the active entry's OB reference and every remaining entry's
/// handle count, OB reference, and `Vec` storage.
///
/// # Safety
/// `process` is a live `EPROCESS` and every entry in `entries` owns one
/// handle-table reference and one handle count.
unsafe fn close_drained_entries(
    process: *mut crate::process::process::Process,
    mut entries: alloc::vec::Vec<Entry>,
) {
    struct DrainedEntries {
        remaining: core::cell::RefCell<alloc::vec::Vec<Entry>>,
        current: core::cell::Cell<Option<(ObRef, bool)>>,
    }
    impl Drop for DrainedEntries {
        fn drop(&mut self) {
            if let Some((held, check_name)) = self.current.take() {
                if check_name {
                    held.check_deferred_name_delete();
                }
                drop(held);
            }
            for Entry(body) in self.remaining.get_mut().drain(..) {
                // SAFETY: each remaining drained entry held a handle count and an OB reference.
                let held = unsafe { ObRef::adopt(body) };
                let (_, check_name) = held.decrement_handle_count();
                if check_name {
                    held.check_deferred_name_delete();
                }
                drop(held);
            }
        }
    }
    #[cfg_attr(feature = "unwind_audit", inline(never))]
    fn prepare_drained(state: &DrainedEntries) -> Option<(*mut u8, usize, &'static ObjectType)> {
        let Entry(body) = state.remaining.borrow_mut().pop()?;
        // SAFETY: each entry held a reference and a handle count.
        let held = unsafe { ObRef::adopt(body) };
        let (handles, check_name) = held.decrement_handle_count();
        let ty = held.object_type();
        state.current.set(Some((held, check_name)));
        Some((body, handles, ty))
    }
    #[cfg_attr(feature = "unwind_audit", inline(never))]
    fn finish_drained(state: &DrainedEntries) {
        if let Some((held, check_name)) = state.current.take() {
            if check_name {
                held.check_deferred_name_delete();
            }
            drop(held);
        }
    }
    if entries.is_empty() {
        return;
    }
    entries.reverse();
    crate::kcore::seh::drop_on_unwind(
        DrainedEntries {
            remaining: core::cell::RefCell::new(entries),
            current: core::cell::Cell::new(None),
        },
        |state| {
            while let Some((body, handles, ty)) = prepare_drained(state) {
                let closed = ty.close_procedure();
                if closed.is_some() {
                    // SAFETY: `state.current` keeps `body` referenced through `CloseProcedure`
                    // and releases it (plus any deferred name delete) on normal return and SEH unwind.
                    let _ = unsafe {
                        closed.call(
                            (process.cast(), body.cast(), 1, handles),
                            ty.procedure_guard(closed, &Guard::Nothing),
                        )
                    };
                }
                // Take BEFORE dropping so an SEH unwind inside `ObRef::drop`
                // (e.g. `FILE_TYPE`'s `IRP_MJ_CLOSE`) cannot leave `state.current`
                // populated for `DrainedEntries::drop` to double-dereference.
                finish_drained(state);
            }
        },
    );
}

/// Close every open handle in `process`'s handle table immediately (e.g. on
/// process termination), leaving the empty `HandleTable` in place until
/// `destroy_table` frees it in `PROCESS_TYPE`'s delete procedure.
pub(crate) fn close_all_handles(process: &crate::process::process::Process) {
    if process.is_system() {
        return;
    }
    let Some(table) = process.object_table() else {
        return;
    };
    let entries = {
        let mut inner = table.0.lock();
        inner.closed = true;
        inner.handles.drain_all()
    };
    // SAFETY: `process` is live and each drained entry owns a handle count and OB ref.
    unsafe { close_drained_entries(core::ptr::from_ref(process).cast_mut(), entries) };
}

/// Duplicate every `OBJ_INHERIT` handle from `parent`'s handle table into
/// `child`'s handle table, preserving each handle's exact slot index (and thus
/// exact numeric handle value) as Windows `ObInitProcess` does.
pub(crate) fn inherit_handles(
    parent: &crate::process::process::Process,
    child: &crate::process::process::Process,
) -> Result<(), NTSTATUS> {
    let Some(src) = parent.object_table() else {
        return Ok(());
    };
    let Some(dst) = child.object_table() else {
        return Err(STATUS_INVALID_HANDLE);
    };
    if core::ptr::eq(src, dst) {
        return Ok(());
    }
    // Snapshot inheritable handles under `src`'s shared lock with fresh
    // references so we never hold two handle-table locks simultaneously.
    let mut inherited = alloc::vec::Vec::new();
    {
        let src_guard = src.0.read();
        for (index, h) in src_guard.handles.iter() {
            if h.attributes.inherit {
                // Reserve BEFORE taking `ObRef::new` so an OOM error cannot
                // drop `ObRef` (potentially triggering `delete()`) while
                // holding `PassiveRank::HandleTable`.
                if inherited.try_reserve(1).is_err() {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                let target = h.object.0;
                // SAFETY: `src` holds a reference while locked.
                let held = unsafe { ObRef::new(target) };
                inherited.push((index, held, h.granted, h.attributes));
            }
        }
    }
    for (index, held, granted, attrs) in inherited {
        let _ = held.open_in_at(child, index, granted, attrs)?;
    }
    Ok(())
}

/// Duplicate a single handle from `parent` into `child` at the exact same slot
/// index if it is a valid user-table handle in `parent` and not already open
/// in `child`. Used by `NtCreateUserProcess` for `ConsoleHandle`, standard I/O
/// handles, and `PS_ATTRIBUTE_HANDLE_LIST`.
pub(crate) fn duplicate_into_child_same_slot(
    parent: &crate::process::process::Process,
    child: &crate::process::process::Process,
    raw_handle: u64,
    require_inherit: bool,
) -> Result<(), NTSTATUS> {
    if raw_handle == 0 || (raw_handle as i64) < 0 || (raw_handle & 3) != 0 {
        return Ok(());
    }
    let Some(index) = handle_index(raw_handle, false) else {
        return Ok(());
    };
    let Some(src) = parent.object_table() else {
        return Ok(());
    };
    let Some(dst) = child.object_table() else {
        return Err(STATUS_INVALID_HANDLE);
    };
    if core::ptr::eq(src, dst) {
        return Ok(());
    }
    let found = {
        let src_guard = src.0.read();
        src_guard.handles.get(index).and_then(|h| {
            if require_inherit && !h.attributes.inherit {
                return None;
            }
            // SAFETY: `src` holds a reference while locked.
            let held = unsafe { ObRef::new(h.object.0) };
            Some((held, h.granted, h.attributes))
        })
    };
    let Some((held, granted, attrs)) = found else {
        return Ok(());
    };
    if dst.0.read().handles.get(index).is_some() {
        return Ok(());
    }
    let _ = held.open_in_at(child, index, granted, attrs)?;
    Ok(())
}

/// The current thread's attached process (`EPROCESS`).
fn current_process() -> *mut crate::process::process::Process {
    crate::process::process::with_active_address_space(|p| core::ptr::from_ref(p).cast_mut())
        .unwrap_or_else(crate::process::process::system)
}

/// The handle table belonging to `process` (`EPROCESS.ObjectTable`), or
/// `&TABLE` for the System process.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
unsafe fn process_table<'a>(
    process: *mut crate::process::process::Process,
) -> Option<&'a HandleTable> {
    if process.is_null() || process == crate::process::process::system() {
        return Some(&TABLE);
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.object_table()
}

/// Select the handle table for `handle` in `process`: kernel handles always
/// address `&TABLE` (the System/kernel table); non-kernel handles address
/// `process`'s table.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
unsafe fn table_for<'a>(
    process: *mut crate::process::process::Process,
    handle: u64,
) -> Option<&'a HandleTable> {
    if handle & nk_ntabi::ob::KERNEL_HANDLE == nk_ntabi::ob::KERNEL_HANDLE {
        Some(&TABLE)
    } else {
        // SAFETY: per the contract.
        unsafe { process_table(process) }
    }
}

#[inline]
const fn to_mode(rq: &Requestor<'_>) -> Mode {
    Mode::from_kernel(rq.is_kernel())
}

#[cfg(feature = "selftest")]
mod selftest_api {
    use super::*;

    /// The pool memory the kernel handle table itself occupies, as `(blocks, bytes)`. It
    /// grows with the most handles ever open at once and is kept, so a leak
    /// check must not count it as lost.
    pub(crate) fn storage() -> (usize, usize) {
        let bytes = TABLE.storage();
        (usize::from(bytes != 0), bytes)
    }

    /// Handles that are open in the kernel/System handle table.
    pub(crate) fn count() -> usize {
        TABLE.count()
    }

    /// Open a kernel handle to an object, granted `access` (generic rights
    /// are turned into what they mean for the object's type). The handle
    /// takes its own reference.
    ///
    /// # Safety
    /// `body` is an object from `object::create` that the caller holds a
    /// reference to.
    pub(crate) unsafe fn open(body: *mut u8, access: u32) -> Result<u64, NTSTATUS> {
        // SAFETY: per the contract.
        unsafe { open_with(body, access, Attributes::default(), true) }
    }

    /// Selftest wrapper opening a handle in the current process or kernel table.
    ///
    /// # Safety
    /// `body` is a live object the caller holds a reference to.
    pub(crate) unsafe fn open_with(
        body: *mut u8,
        access: u32,
        attributes: Attributes,
        kernel: bool,
    ) -> Result<u64, NTSTATUS> {
        // SAFETY: per the contract.
        unsafe {
            super::open_in_reason_inner(current_process(), body, access, attributes, kernel, 0)
        }
    }

    /// Selftest re-export of [`super::open_in_reason_inner`].
    ///
    /// # Safety
    /// As [`super::open_in_reason_inner`].
    pub(crate) unsafe fn open_in_reason(
        process: *mut crate::process::process::Process,
        body: *mut u8,
        access: u32,
        attributes: Attributes,
        kernel: bool,
        open_reason: u32,
    ) -> Result<u64, NTSTATUS> {
        // SAFETY: per the contract.
        unsafe {
            super::open_in_reason_inner(process, body, access, attributes, kernel, open_reason)
        }
    }

    /// Safe selftest wrapper around [`open`] taking a live [`ObRef`].
    pub(crate) fn open_ref<T>(obj: &ObRef<T>, access: u32) -> Result<u64, NTSTATUS> {
        obj.open_handle_with_reason(access, Attributes::default(), true, 1)
    }

    /// The object a handle names, with a new reference for the caller, if
    /// it is of type `ty` (or of any type, given none). For kernel mode:
    /// the handle's access is not looked at.
    pub(crate) fn reference(
        handle: u64,
        ty: Option<&'static ObjectType>,
    ) -> Result<ObRef, NTSTATUS> {
        // SAFETY: selftest-only kernel handle lookup.
        let rq = unsafe { Requestor::kernel() };
        reference_for(handle, ty, 0, &rq).map(|(body, _)| body)
    }

    /// Close a handle on the kernel's own behalf: what `ZwClose` returns.
    /// See [`close_for`].
    pub(crate) fn close(handle: u64) -> NTSTATUS {
        // SAFETY: selftest-only kernel handle close.
        let rq = unsafe { Requestor::kernel() };
        close_for(handle, &rq)
    }
}

#[cfg(feature = "selftest")]
pub(crate) use selftest_api::*;

/// Number of open handles in `process`'s handle table.
pub(crate) fn process_handle_count(process: &crate::process::process::Process) -> u32 {
    if process.is_system() {
        return u32::try_from(TABLE.count()).unwrap_or(u32::MAX);
    }
    process
        .object_table()
        .map_or(0, |t| u32::try_from(t.count()).unwrap_or(u32::MAX))
}

fn status(error: HandleError) -> NTSTATUS {
    match error {
        HandleError::Invalid => STATUS_INVALID_HANDLE,
        HandleError::Denied => STATUS_ACCESS_DENIED,
        HandleError::Protected => STATUS_HANDLE_NOT_CLOSABLE,
        HandleError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
    }
}

pub(super) fn is_kernel_handle_open_raw(is_kernel: bool, attributes: u32) -> bool {
    if !is_kernel {
        return false;
    }
    if (attributes & OBJ_KERNEL_HANDLE) != 0 {
        return true;
    }
    let proc = current_process();
    proc.is_null() || proc == crate::process::process::system()
}

/// Whether a handle opened with `attributes` under `rq` belongs in
/// the kernel/System handle table (with the `KERNEL_HANDLE` bit set).
///
/// Matches Windows `ObpCreateHandle`:
/// - `UserMode` (`OBJ_KERNEL_HANDLE` already stripped): always a process handle.
/// - `KernelMode` with `OBJ_KERNEL_HANDLE`: always a kernel handle.
/// - `KernelMode` without `OBJ_KERNEL_HANDLE`: kernel handle when executing in
///   the `System` process; process handle when executing in a user process
///   (e.g. `win32k*.sys` calling `ZwCreateEvent` inside `csrss.exe` without
///   `OBJ_KERNEL_HANDLE` and then passing the handle to `ObReferenceObjectByHandle(..., UserMode)`).
pub(crate) fn is_kernel_handle_open(rq: &Requestor<'_>, attributes: u32) -> bool {
    is_kernel_handle_open_raw(rq.is_kernel(), attributes)
}

/// RAII owner of a handle closed in kernel mode on [`Drop`].
///
/// Automatically closes the handle (in the kernel handle table when
/// `KERNEL_HANDLE` is set, or in the active process's handle table otherwise —
/// matching `close_for(..., &Requestor::kernel())`) on [`Drop`] unless
/// ownership is explicitly transferred via [`Self::into_handle`].
#[must_use = "dropping a KernelHandle immediately closes the handle"]
pub(crate) struct KernelHandle(Option<nk_ntabi::ob::Handle>);

impl KernelHandle {
    /// Open a new kernel-table handle (`ObCreateHandle`) to `obj`.
    pub(crate) fn open<T>(
        obj: &ObRef<T>,
        access: u32,
        attributes: Attributes,
    ) -> Result<Self, NTSTATUS> {
        let raw = obj.open_handle_with_reason(access, attributes, true, 0)?;
        Ok(Self(Some(nk_ntabi::ob::Handle::from_u64(raw))))
    }

    /// Adopt an existing kernel-table handle (for example from an internal
    /// `PsCreateSystemThread`, `NtCreateSection`, or ALPC port helper) so it
    /// closes automatically on [`Drop`].
    #[inline]
    pub(crate) fn adopt(handle: nk_ntabi::ob::Handle) -> Self {
        Self(Some(handle))
    }

    /// Transfer ownership out of the RAII guard as an ABI `Handle`.
    #[inline]
    pub(crate) fn into_handle(mut self) -> nk_ntabi::ob::Handle {
        self.0.take().unwrap_or(nk_ntabi::ob::Handle::NULL)
    }
}

impl Drop for KernelHandle {
    fn drop(&mut self) {
        if let Some(h) = self.0.take()
            && !h.is_null()
        {
            let _ = close_current_kernel(h);
        }
    }
}

/// Close `handle` in kernel mode using the same table routing as `close_for`
/// (`&TABLE` for `KERNEL_HANDLE` or the System process; the active process's
/// `ObjectTable` for a non-kernel handle opened inside a user process).
fn close_current_kernel(handle: nk_ntabi::ob::Handle) -> NTSTATUS {
    if handle.as_u64() & nk_ntabi::ob::KERNEL_HANDLE == nk_ntabi::ob::KERNEL_HANDLE {
        close_in_table(
            &TABLE,
            None,
            handle,
            crate::syscall::capture::PreviousMode::Kernel,
        )
    } else {
        crate::process::process::with_active_address_space(|proc_ref| {
            if proc_ref.is_system() {
                close_in_table(
                    &TABLE,
                    None,
                    handle,
                    crate::syscall::capture::PreviousMode::Kernel,
                )
            } else if let Some(table) = proc_ref.object_table() {
                close_in_table(
                    table,
                    Some(proc_ref),
                    handle,
                    crate::syscall::capture::PreviousMode::Kernel,
                )
            } else {
                STATUS_INVALID_HANDLE
            }
        })
        .unwrap_or_else(|| {
            close_in_table(
                &TABLE,
                None,
                handle,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        })
    }
}

/// Open a handle in the current process (or kernel table when `kernel` is true),
/// supplying an explicit `OB_OPEN_REASON` (`0 = ObCreateHandle`,
/// `1 = ObOpenHandle`, `2 = ObDuplicateHandle`, `3 = ObInheritHandle`) to the
/// object type's `OpenProcedure`.
///
/// # Safety
/// `body` is an object from `object::create` that the caller holds a
/// reference to.
pub(in crate::object) unsafe fn open_with_reason(
    body: *mut u8,
    access: u32,
    attributes: Attributes,
    kernel: bool,
    open_reason: u32,
) -> Result<u64, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        open_in_reason_inner(
            current_process(),
            body,
            access,
            attributes,
            kernel,
            open_reason,
        )
    }
}

/// Undo a pre-incremented handle count (and optional `OpenProcedure`) when
/// handle insertion fails, taking ownership of `obj` and `target` so both
/// references and any deferred name deletion run even if `CloseProcedure`
/// unwinds through SEH.
///
/// `close_on_last` controls whether dropping `HandleCount` from `1 -> 0`
/// invokes `CloseProcedure` when `open_called` is false: `true` for cancelling
/// an already-admitted `PendingHandle` (whose live peer handle may have closed
/// concurrently), and `false` when `OpenProcedure` itself refused the first
/// open (`post_count == 1`).
fn undo_handle_claim(
    obj: ObRef,
    target: Option<ObRef<crate::process::process::Process>>,
    ty: &object::ObjectType,
    open_called: bool,
    close_on_last: bool,
) {
    struct UndoCloseGuard {
        obj: ObRef,
        _target: Option<ObRef<crate::process::process::Process>>,
        check_name: bool,
    }
    impl Drop for UndoCloseGuard {
        fn drop(&mut self) {
            if self.check_name {
                self.obj.check_deferred_name_delete();
            }
        }
    }
    let owner = target
        .as_ref()
        .map_or_else(crate::process::process::system, ObRef::as_ptr);
    let (was, check_name) = obj.decrement_handle_count();
    let close_proc = ty.close_procedure();
    if close_proc.is_some() && (open_called || (close_on_last && was == 1)) {
        crate::kcore::seh::drop_on_unwind(
            UndoCloseGuard {
                obj,
                _target: target,
                check_name,
            },
            |guard| {
                // SAFETY: `guard.obj` and `guard._target` (or `system()`) stay live
                // across `CloseProcedure` and clean up on both return and SEH unwind.
                let _ = unsafe {
                    close_proc.call(
                        (owner.cast(), guard.obj.cast(), 0, was),
                        ty.procedure_guard(close_proc, &Guard::Nothing),
                    )
                };
            },
        );
    } else {
        drop(UndoCloseGuard {
            obj,
            _target: target,
            check_name,
        });
    }
}

/// Increment `HandleCount` and invoke the object type's `OpenProcedure` (if
/// any), undoing the count and releasing owned references if `OpenProcedure`
/// refuses the open or unwinds via SEH.
fn claim_handle_open(
    obj: ObRef,
    target: Option<ObRef<crate::process::process::Process>>,
    ty: &object::ObjectType,
    kernel: bool,
    open_reason: u32,
    granted: &mut u32,
) -> Result<(ObRef, Option<ObRef<crate::process::process::Process>>, bool), NTSTATUS> {
    struct OpenClaimGuard {
        obj: core::cell::Cell<Option<ObRef>>,
        target: core::cell::Cell<Option<ObRef<crate::process::process::Process>>>,
        armed: core::cell::Cell<bool>,
    }
    impl Drop for OpenClaimGuard {
        fn drop(&mut self) {
            if self.armed.get()
                && let Some(obj) = self.obj.take()
            {
                let (_, check_name) = obj.decrement_handle_count();
                if check_name {
                    obj.check_deferred_name_delete();
                }
                drop(obj);
            } else {
                drop(self.obj.take());
            }
            drop(self.target.take());
        }
    }

    let body = obj.cast::<u8>();
    let post_count = obj.increment_handle_count();
    let open_proc = ty.open_procedure();
    if !open_proc.is_some() {
        return Ok((obj, target, false));
    }
    let owner = target
        .as_ref()
        .map_or_else(crate::process::process::system, ObRef::as_ptr);
    let mode = if kernel {
        nk_ntabi::io::KERNEL_MODE
    } else {
        nk_ntabi::io::USER_MODE
    };
    let granted_ptr = core::ptr::from_mut(granted);
    let (open_result, obj, target) = crate::kcore::seh::drop_on_unwind(
        OpenClaimGuard {
            obj: core::cell::Cell::new(Some(obj)),
            target: core::cell::Cell::new(target),
            armed: core::cell::Cell::new(true),
        },
        |guard| {
            // SAFETY: `guard.obj` and `guard.target` (or `system()`) stay live
            // across `OpenProcedure` and undo `HandleCount` on SEH unwind.
            let res = unsafe {
                open_proc.call(
                    (
                        open_reason,
                        mode,
                        owner.cast(),
                        body.cast(),
                        granted_ptr,
                        post_count,
                    ),
                    ty.procedure_guard(open_proc, &Guard::Nothing),
                )
            };
            guard.armed.set(false);
            (res, guard.obj.take(), guard.target.take())
        },
    );
    let Some(obj) = obj else {
        return Err(STATUS_INVALID_HANDLE);
    };
    match open_result {
        Some(status) if !nt_success(status) => {
            undo_handle_claim(obj, target, ty, false, post_count > 1);
            Err(status)
        }
        Some(_) => Ok((obj, target, true)),
        None => Ok((obj, target, false)),
    }
}

/// A reserved handle slot whose target object has passed `HandleCount` and
/// `OpenProcedure` admission, but is **not yet published** in the handle table.
///
/// Ring 3 cannot reference, close, duplicate, or mark `OBJ_PROTECT_CLOSE` on
/// `self.handle()` until [`PendingHandle::publish`] commits the slot. If a
/// copy-out to user memory fails and `PendingHandle` is dropped unpublished,
/// [`Drop`] frees the reserved slot and undoes the handle claim without ever
/// touching a live handle.
#[must_use = "publish a PendingHandle or drop it explicitly to cancel"]
pub(crate) struct PendingHandle {
    /// Target process keeping its `HandleTable` alive (`None` => global kernel `&TABLE`).
    target: Option<ObRef<crate::process::process::Process>>,
    index: usize,
    kernel: bool,
    /// Owned pointer reference to the object (`None` once published or dropped).
    obj: Option<ObRef>,
    granted: u32,
    attributes: Attributes,
    open_called: bool,
}

impl PendingHandle {
    /// Resolve the handle table for `target`/`kernel`.
    fn resolve_table(
        target: &Option<ObRef<crate::process::process::Process>>,
        kernel: bool,
    ) -> Option<&HandleTable> {
        if kernel {
            return Some(&TABLE);
        }
        match target.as_ref() {
            None => Some(&TABLE),
            Some(proc_ref) => {
                // SAFETY: `proc_ref` keeps `proc_ref.as_ptr()` and its `ObjectTable` alive.
                unsafe { process_table(proc_ref.as_ptr()) }
            }
        }
    }

    /// Reserve a handle slot for `obj` in `target`'s table (or `&TABLE` when
    /// `kernel` is true or `target` is `None`), incrementing `HandleCount` and
    /// running `OpenProcedure`.
    fn reserve_in(
        target: Option<ObRef<crate::process::process::Process>>,
        obj: ObRef,
        access: u32,
        attributes: Attributes,
        kernel: bool,
        open_reason: u32,
    ) -> Result<Self, NTSTATUS> {
        let target = if kernel { None } else { target };
        let handle_table = Self::resolve_table(&target, kernel).ok_or(STATUS_INVALID_HANDLE)?;
        let ty = obj.object_type();
        let mut granted = ty.handle_access(access);
        if handle_table.0.read().closed {
            return Err(STATUS_PROCESS_IS_TERMINATING);
        }
        let (obj, target, open_called) =
            claim_handle_open(obj, target, ty, kernel, open_reason, &mut granted)?;
        let Some(handle_table) = Self::resolve_table(&target, kernel) else {
            undo_handle_claim(obj, target, ty, open_called, true);
            return Err(STATUS_INVALID_HANDLE);
        };
        let index = {
            let mut table = handle_table.0.lock();
            if table.closed {
                drop(table);
                undo_handle_claim(obj, target, ty, open_called, true);
                return Err(STATUS_PROCESS_IS_TERMINATING);
            }
            match table.handles.reserve() {
                Ok(idx) => idx,
                Err(err) => {
                    drop(table);
                    undo_handle_claim(obj, target, ty, open_called, true);
                    return Err(status(err));
                }
            }
        };
        Ok(Self {
            target,
            index,
            kernel,
            obj: Some(obj),
            granted,
            attributes,
            open_called,
        })
    }

    /// Reserve a handle slot for `obj` in the current process (or the kernel
    /// table when `kernel` is true).
    fn reserve_current(
        obj: ObRef,
        access: u32,
        attributes: Attributes,
        kernel: bool,
        open_reason: u32,
    ) -> Result<Self, NTSTATUS> {
        let proc = current_process();
        let target = if kernel || proc.is_null() || proc == crate::process::process::system() {
            None
        } else {
            // SAFETY: `proc` is a live non-null `EPROCESS`.
            Some(unsafe { ObRef::<crate::process::process::Process>::new_typed(proc) })
        };
        Self::reserve_in(target, obj, access, attributes, kernel, open_reason)
    }

    /// Reserve a handle slot for a typed [`ObRef<T>`] in the current process
    /// (or the kernel table when `kernel` is true).
    pub(crate) fn reserve_typed<T: object::TypedBody>(
        obj: &ObRef<T>,
        access: u32,
        attributes: Attributes,
        kernel: bool,
    ) -> Result<Self, NTSTATUS> {
        Self::reserve_current(obj.clone().into_untyped(), access, attributes, kernel, 0)
    }

    /// Reserve a handle slot for an untyped [`ObRef`] in the current process
    /// (or the kernel table when `kernel` is true).
    pub(crate) fn reserve_untyped(
        obj: &ObRef,
        access: u32,
        attributes: Attributes,
        kernel: bool,
    ) -> Result<Self, NTSTATUS> {
        Self::reserve_current(obj.clone(), access, attributes, kernel, 0)
    }

    /// Reserve a handle slot for `obj` in `target`'s process table (or the
    /// kernel table when `kernel` is true or `target` is `None`), supplying
    /// `open_reason` (`OB_OPEN_REASON`) to `OpenProcedure`.
    pub(crate) fn reserve_in_process(
        target: Option<&ObRef<crate::process::process::Process>>,
        obj: &ObRef,
        access: u32,
        attributes: Attributes,
        kernel: bool,
        open_reason: u32,
    ) -> Result<Self, NTSTATUS> {
        Self::reserve_in(
            target.cloned(),
            obj.clone(),
            access,
            attributes,
            kernel,
            open_reason,
        )
    }

    /// Reserve a handle for `obj` after running `SeAccessCheck` (matching
    /// `ObOpenObjectByPointer`, `open_reason = ObOpenHandle`).
    pub(crate) fn reserve_by_ref<T: object::TypedBody>(
        obj: &ObRef<T>,
        handle_attributes: u32,
        desired_access: u32,
        rq: &Requestor<'_>,
    ) -> Result<Self, NTSTATUS> {
        let attributes = Attributes {
            inherit: handle_attributes & OBJ_INHERIT != 0,
            protect_from_close: handle_attributes & OBJ_PROTECT_CLOSE != 0,
        };
        let force_access_check = handle_attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0;
        // SAFETY: `obj` owns a live `T::TYPE` object reference.
        let granted = unsafe {
            super::check_access_with_prev(
                obj.as_ptr().cast(),
                desired_access,
                0,
                rq.mode(),
                force_access_check,
            )
        }?;
        let kernel = is_kernel_handle_open(rq, handle_attributes);
        Self::reserve_current(obj.clone().into_untyped(), granted, attributes, kernel, 1)
    }

    /// The numeric handle value that will become live once [`Self::publish`] runs.
    #[inline]
    pub(crate) fn handle(&self) -> nk_ntabi::ob::Handle {
        nk_ntabi::ob::Handle::from_u64(if self.kernel {
            kernel_handle(self.index)
        } else {
            process_handle(self.index)
        })
    }

    /// The resolved access rights that will be recorded in the handle entry.
    #[inline]
    pub(crate) fn granted_access(&self) -> u32 {
        self.granted
    }

    /// Atomically publish the reserved slot so it becomes visible in the handle
    /// table, invoking `before_commit` under the handle-table lock right before
    /// the slot transitions to live (and only if the table has not closed).
    pub(crate) fn publish_after<F: FnOnce()>(
        mut self,
        before_commit: F,
    ) -> Result<nk_ntabi::ob::Handle, NTSTATUS> {
        let h = self.handle();
        let Some(obj) = self.obj.as_ref() else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let Some(handle_table) = Self::resolve_table(&self.target, self.kernel) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let mut table = handle_table.0.lock();
        if table.closed {
            return Err(STATUS_PROCESS_IS_TERMINATING);
        }
        before_commit();
        table
            .handles
            .commit(
                self.index,
                Entry(obj.cast::<u8>()),
                self.granted,
                self.attributes,
            )
            .map_err(status)?;
        if let Some(owned) = self.obj.take() {
            let _ = owned.into_raw();
        }
        Ok(h)
    }

    /// Atomically publish the reserved slot so it becomes visible in the handle
    /// table. Returns `Err(STATUS_PROCESS_IS_TERMINATING)` if the owning process
    /// closed its handle table concurrently (in which case `Drop` cleans up).
    pub(crate) fn publish(self) -> Result<nk_ntabi::ob::Handle, NTSTATUS> {
        self.publish_after(|| {})
    }

    /// Copy the reserved handle value out to `out` FIRST, and only publish the
    /// handle into the table after copy-out succeeds. If `out.write` fails,
    /// `self` drops and cancels the reservation without ever publishing a handle.
    pub(crate) fn publish_to(
        self,
        out: crate::syscall::capture::UserOut<'_, nk_ntabi::ob::Handle>,
    ) -> Result<(), NTSTATUS> {
        let handle = self.handle();
        out.write(handle).and_then(|()| self.publish().map(|_| ()))
    }

    /// As [`Self::publish_to`], allowing a null optional `out` pointer.
    pub(crate) fn publish_to_opt(
        self,
        out: crate::syscall::capture::UserOut<'_, nk_ntabi::ob::Handle>,
    ) -> Result<(), NTSTATUS> {
        let handle = self.handle();
        out.write_opt(handle)
            .and_then(|()| self.publish().map(|_| ()))
    }

    /// Atomically publish a pair of reserved handles belonging to the current
    /// process and/or the kernel table so either both become live or neither
    /// does (dropping both cancels any unpublished slots cleanly).
    pub(crate) fn publish_pair(
        mut first: Self,
        mut second: Self,
    ) -> Result<(nk_ntabi::ob::Handle, nk_ntabi::ob::Handle), NTSTATUS> {
        let h1 = first.handle();
        let h2 = second.handle();
        let Some(ht1) = Self::resolve_table(&first.target, first.kernel) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let Some(ht2) = Self::resolve_table(&second.target, second.kernel) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        if core::ptr::eq(ht1, ht2) {
            let (Some(obj1), Some(obj2)) = (first.obj.as_ref(), second.obj.as_ref()) else {
                return Err(STATUS_INVALID_HANDLE);
            };
            let mut table = ht1.0.lock();
            if table.closed {
                return Err(STATUS_PROCESS_IS_TERMINATING);
            }
            table
                .handles
                .commit_pair(
                    (
                        first.index,
                        Entry(obj1.cast::<u8>()),
                        first.granted,
                        first.attributes,
                    ),
                    (
                        second.index,
                        Entry(obj2.cast::<u8>()),
                        second.granted,
                        second.attributes,
                    ),
                )
                .map_err(status)?;
            if let Some(owned) = first.obj.take() {
                let _ = owned.into_raw();
            }
            if let Some(owned) = second.obj.take() {
                let _ = owned.into_raw();
            }
            return Ok((h1, h2));
        }
        // Different tables: at least one must be the global kernel `&TABLE`
        // (which never closes), and the fallible process table is published
        // first so the pair is atomic.
        if core::ptr::eq(ht1, &raw const TABLE) {
            let h2 = second.publish()?;
            let h1 = first.publish()?;
            Ok((h1, h2))
        } else if core::ptr::eq(ht2, &raw const TABLE) {
            let h1 = first.publish()?;
            let h2 = second.publish()?;
            Ok((h1, h2))
        } else {
            Err(STATUS_INVALID_PARAMETER)
        }
    }
}

impl Drop for PendingHandle {
    fn drop(&mut self) {
        let Some(obj) = self.obj.take() else {
            return;
        };
        let target = self.target.take();
        if let Some(handle_table) = Self::resolve_table(&target, self.kernel) {
            let _ = handle_table.0.lock().handles.cancel(self.index);
            let ty = obj.object_type();
            undo_handle_claim(obj, target, ty, self.open_called, true);
        }
    }
}

/// Open a handle to `body` in `process`'s table (or the kernel table when
/// `kernel` is true), passing `open_reason` (`OB_OPEN_REASON`) to `OpenProcedure`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`; `body` is a live object the caller
/// holds a reference to.
pub(in crate::object) unsafe fn open_in_reason_inner(
    process: *mut crate::process::process::Process,
    body: *mut u8,
    access: u32,
    attributes: Attributes,
    kernel: bool,
    open_reason: u32,
) -> Result<u64, NTSTATUS> {
    let target = if kernel || process.is_null() || process == crate::process::process::system() {
        None
    } else {
        // SAFETY: `process` is a live non-System `EPROCESS`.
        Some(unsafe { ObRef::<crate::process::process::Process>::new_typed(process) })
    };
    // SAFETY: `body` is a live object the caller holds a reference to.
    let owned_obj = unsafe { ObRef::new(body) };
    PendingHandle::reserve_in(target, owned_obj, access, attributes, kernel, open_reason)?
        .publish()
        .map(nk_ntabi::ob::Handle::as_u64)
}

/// Open a handle to `body` in `process`'s table at exact slot `index` (for
/// `inherit_handles` to preserve exact parent handle values).
///
/// # Safety
/// `process` is a live non-System `EPROCESS`; `body` is a live object the
/// caller holds a reference to.
pub(in crate::object) unsafe fn open_in_at(
    process: *mut crate::process::process::Process,
    index: usize,
    body: *mut u8,
    access: u32,
    attributes: Attributes,
) -> Result<u64, NTSTATUS> {
    // SAFETY: `process` is a live non-System `EPROCESS`.
    let target = unsafe { ObRef::<crate::process::process::Process>::new_typed(process) };
    // SAFETY: `body` is a live object the caller holds a reference to.
    let owned_obj = unsafe { ObRef::new(body) };
    // SAFETY: `target` keeps `process` and its `ObjectTable` alive.
    let handle_table = unsafe { process_table(target.as_ptr()) }.ok_or(STATUS_INVALID_HANDLE)?;
    let ty = owned_obj.object_type();
    let mut granted = ty.handle_access(access);
    if handle_table.0.read().closed {
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    let (owned_obj, target, open_called) = claim_handle_open(
        owned_obj,
        Some(target),
        ty,
        false,
        3, /* ObInheritHandle */
        &mut granted,
    )?;
    // SAFETY: `target` keeps `process` and its `ObjectTable` alive.
    let Some(handle_table) = target
        .as_ref()
        .and_then(|t| unsafe { process_table(t.as_ptr()) })
    else {
        undo_handle_claim(owned_obj, target, ty, open_called, true);
        return Err(STATUS_INVALID_HANDLE);
    };
    let mut table = handle_table.0.lock();
    if table.closed {
        drop(table);
        undo_handle_claim(owned_obj, target, ty, open_called, true);
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    if let Err(err) =
        table
            .handles
            .insert_at(index, Entry(owned_obj.cast::<u8>()), granted, attributes)
    {
        drop(table);
        undo_handle_claim(owned_obj, target, ty, open_called, true);
        return Err(status(err));
    }
    let _ = owned_obj.into_raw();
    Ok(process_handle(index))
}

/// What a handle is, besides its object: the access it was granted and
/// its attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Information {
    pub granted: u32,
    pub attributes: Attributes,
}

/// The object `handle` names, on behalf of `rq`: user mode gets the object
/// only if the handle was granted every right in `desired`, and a kernel
/// handle is rejected with `STATUS_INVALID_HANDLE`. Also returns the handle's
/// granted access and attributes.
pub(crate) fn reference_for(
    handle: u64,
    ty: Option<&'static ObjectType>,
    desired: u32,
    rq: &Requestor<'_>,
) -> Result<(ObRef, Information), NTSTATUS> {
    // SAFETY: current process is live for the duration of the call.
    unsafe {
        reference_in(
            current_process(),
            handle,
            ty.map(core::ptr::from_ref),
            desired,
            rq,
        )
    }
}

mod sealed {
    pub(crate) trait Sealed {}
}

/// Sealed access-right capability marker for an object type `T`.
///
/// Only [`NoAccess`] and [`AccessRight`] (declared via
/// [`define_right!`](crate::define_right) beside each `TypedBody` impl)
/// implement `Right<T>`, so external modules cannot forge custom `Right`
/// implementations.
pub(crate) trait Right<T: object::TypedBody>: Capability<T> {
    /// Required access-right bitmask (`ACCESS_MASK`).
    const MASK: u32;
}

/// Marker representing a handle lookup that checked zero access rights.
///
/// Callers needing info-class-dependent rights look up `Granted<T, NoAccess>`
/// and upgrade it via [`Granted::check`] or [`Granted::check_any`] once the
/// information class is matched.
pub(crate) struct NoAccess;

impl sealed::Sealed for NoAccess {}

impl<T: object::TypedBody> Right<T> for NoAccess {
    const MASK: u32 = 0;
}

/// Sealed zero-sized access-right token for object type `T` and bitmask `BITS`.
pub(crate) struct AccessRight<T: object::TypedBody, const BITS: u32>(core::marker::PhantomData<T>);

impl<T: object::TypedBody, const BITS: u32> sealed::Sealed for AccessRight<T, BITS> {}

impl<T: object::TypedBody, const BITS: u32> Right<T> for AccessRight<T, BITS> {
    const MASK: u32 = BITS;
}

/// Declare one or more zero-sized sealed [`Right`] capability aliases for an
/// object body `T`.
#[macro_export]
macro_rules! define_right {
    ($body:ty => $( $(#[$meta:meta])* $vis:vis struct $name:ident = $mask:expr; )+) => {
        $(
            $(#[$meta])*
            $vis type $name = $crate::object::handle::AccessRight<$body, { $mask }>;
        )+
    };
}

/// Sealed marker for any capability proof carried by [`Granted`]: either an
/// exact [`Right<T>`] ([`NoAccess`] or [`AccessRight<T, BITS>`], meaning every
/// bit of `R::MASK` was granted) or [`AnyOf<R>`] (at least one bit of `R::MASK`
/// was granted).
pub(crate) trait Capability<T: object::TypedBody>: sealed::Sealed {}

impl<T: object::TypedBody> Capability<T> for NoAccess {}

impl<T: object::TypedBody, const BITS: u32> Capability<T> for AccessRight<T, BITS> {}

/// Capability proof that at least one bit of `R::MASK` was granted (produced
/// by [`Granted::check_any`] and [`lookup_any`]).
///
/// Deliberately does **not** implement [`Right<T>`], so an "any-of" check can
/// never satisfy an API requiring a full-mask `Granted<T, R>`.
pub(crate) struct AnyOf<R>(core::marker::PhantomData<R>);

impl<R> sealed::Sealed for AnyOf<R> {}

impl<T: object::TypedBody, R: Right<T>> Capability<T> for AnyOf<R> {}

/// A referenced kernel object `ObRef<T>` paired with compile-time proof that
/// the caller's handle satisfied capability `C`.
pub(crate) struct Granted<T: object::TypedBody, C: Capability<T>> {
    obj: ObRef<T>,
    info: Information,
    _cap: core::marker::PhantomData<C>,
}

impl<T: object::TypedBody, C: Capability<T>> Granted<T, C> {
    /// Consume `self` and return the underlying [`ObRef<T>`].
    #[inline]
    pub(crate) fn into_inner(self) -> ObRef<T> {
        self.obj
    }

    /// The handle's full granted access mask.
    #[inline]
    pub(crate) fn granted_access(&self) -> u32 {
        self.info.granted
    }

    /// Upgrade `self` to a stricter right `R2` requiring ALL bits of `R2::MASK`.
    ///
    /// In `PreviousMode::Kernel` the check succeeds unconditionally (matching
    /// Windows); in `PreviousMode::User`, returns `STATUS_ACCESS_DENIED` unless
    /// `(self.granted_access() & R2::MASK) == R2::MASK`.
    #[inline]
    pub(crate) fn check<R2: Right<T>>(
        self,
        rq: &crate::syscall::capture::Requestor<'_>,
    ) -> Result<Granted<T, R2>, NTSTATUS> {
        if rq.is_user() && (self.info.granted & R2::MASK) != R2::MASK {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(Granted {
            obj: self.obj,
            info: self.info,
            _cap: core::marker::PhantomData,
        })
    }

    /// Upgrade `self` to [`AnyOf<R2>`] requiring ANY bit of `R2::MASK` to be set
    /// (for NT operations accepting e.g. `PROCESS_QUERY_INFORMATION |
    /// PROCESS_QUERY_LIMITED_INFORMATION`).
    #[inline]
    pub(crate) fn check_any<R2: Right<T>>(
        self,
        rq: &crate::syscall::capture::Requestor<'_>,
    ) -> Result<Granted<T, AnyOf<R2>>, NTSTATUS> {
        if rq.is_user() && R2::MASK != 0 && (self.info.granted & R2::MASK) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(Granted {
            obj: self.obj,
            info: self.info,
            _cap: core::marker::PhantomData,
        })
    }
}

impl<T: object::TypedBody, C: Capability<T>> core::ops::Deref for Granted<T, C> {
    type Target = ObRef<T>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.obj
    }
}

/// Look up `handle` in the current process (or kernel table when `rq.is_kernel()`)
/// verifying object type `T` and ALL access bits in `R::MASK`.
pub(crate) fn lookup<T: object::TypedBody, R: Right<T>>(
    handle: nk_ntabi::ob::Handle,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Granted<T, R>, NTSTATUS> {
    let (obj, info) = reference_for(handle.as_u64(), Some(T::TYPE), R::MASK, rq)?;
    let typed = obj
        .downcast::<T>()
        .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
    Ok(Granted {
        obj: typed,
        info,
        _cap: core::marker::PhantomData,
    })
}

/// Look up `handle` verifying object type `T` and that ANY bit of `R::MASK` is
/// granted in `PreviousMode::User`, returning [`Granted<T, AnyOf<R>>`].
pub(crate) fn lookup_any<T: object::TypedBody, R: Right<T>>(
    handle: nk_ntabi::ob::Handle,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Granted<T, AnyOf<R>>, NTSTATUS> {
    let base = lookup::<T, NoAccess>(handle, rq)?;
    base.check_any::<R>(rq)
}

/// As [`reference_for`], resolving non-kernel handles against `process`'s
/// handle table.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe fn reference_in(
    process: *mut crate::process::process::Process,
    handle: u64,
    ty: Option<*const ObjectType>,
    desired: u32,
    rq: &Requestor<'_>,
) -> Result<(ObRef, Information), NTSTATUS> {
    let mode = to_mode(rq);
    let current = match handle {
        CURRENT_THREAD => Some((
            crate::kcore::thread::CurrentThread::current()
                .ptr()
                .cast::<u8>(),
            &raw const object::THREAD_TYPE,
        )),
        CURRENT_PROCESS => Some((
            if process.is_null() {
                crate::process::process::system().cast::<u8>()
            } else {
                process.cast::<u8>()
            },
            &raw const object::PROCESS_TYPE,
        )),
        _ => None,
    };
    if let Some((body, its_type)) = current {
        if ty.is_some_and(|ty| !core::ptr::eq(ty, its_type)) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        // SAFETY: the running thread holds a reference on itself, and
        // `process` is live per the contract.
        let body = unsafe { ObRef::new(body) };
        let information = Information {
            granted: ALL_ACCESS,
            attributes: Attributes::default(),
        };
        return Ok((body, information));
    }
    // Windows 10 token pseudo-handles (`-4` = current process token, `-5` =
    // current thread token, `-6` = effective token) grant ONLY
    // `TOKEN_QUERY | TOKEN_QUERY_SOURCE` (`0x0018`) in the current process.
    const CURRENT_PROCESS_TOKEN: u64 = (-4i64).cast_unsigned();
    const CURRENT_THREAD_TOKEN: u64 = (-5i64).cast_unsigned();
    const CURRENT_THREAD_EFFECTIVE_TOKEN: u64 = (-6i64).cast_unsigned();
    const TOKEN_PSEUDO_GRANTED: u32 = 0x0018;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let eff_process = if process.is_null() {
        crate::process::process::system()
    } else {
        process
    };
    if matches!(
        handle,
        CURRENT_PROCESS_TOKEN | CURRENT_THREAD_TOKEN | CURRENT_THREAD_EFFECTIVE_TOKEN
    ) && eff_process == current_process()
        && ty.is_some_and(|t| core::ptr::eq(t, &raw const object::TOKEN_TYPE))
    {
        let tok = match handle {
            CURRENT_PROCESS_TOKEN => crate::process::process::CurrentProcess::get()
                .and_then(|p| p.primary_token())
                .ok_or(STATUS_NO_TOKEN)?,
            CURRENT_THREAD_TOKEN => crate::kcore::thread::CurrentThread::get()
                .and_then(|t| t.impersonation_token())
                .map(|(t, _)| t)
                .ok_or(STATUS_NO_TOKEN)?,
            CURRENT_THREAD_EFFECTIVE_TOKEN => crate::kcore::thread::CurrentThread::get()
                .and_then(|t| t.effective_token())
                .map(|(t, _)| t)
                .ok_or(STATUS_NO_TOKEN)?,
            _ => unreachable!(),
        };
        if rq.is_user() {
            let mapped = object::TOKEN_TYPE.resolve_access(desired & !MAXIMUM_ALLOWED);
            if (mapped & !TOKEN_PSEUDO_GRANTED) != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
        }
        return Ok((
            tok.into_untyped(),
            Information {
                granted: TOKEN_PSEUDO_GRANTED,
                attributes: Attributes::default(),
            },
        ));
    }
    let index = handle_index(handle, rq.is_kernel()).ok_or(STATUS_INVALID_HANDLE)?;
    // SAFETY: per the contract.
    let Some(handle_table) = (unsafe { table_for(process, handle) }) else {
        return Err(STATUS_INVALID_HANDLE);
    };
    let guard = handle_table.0.read();
    let open = guard.handles.get(index).ok_or(STATUS_INVALID_HANDLE)?;
    let Entry(raw_body) = *open.object;
    // Check object type before granted access (matches Windows `ObReferenceObjectByHandle`).
    // SAFETY: the table holds a reference while locked.
    if ty.is_some_and(|want| !core::ptr::eq(want, unsafe { object::type_of(raw_body) })) {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    if mode == Mode::User && (desired & !open.granted) != 0 {
        return Err(STATUS_ACCESS_DENIED);
    }
    // SAFETY: the table holds a reference while locked, so the object cannot
    // go away before the new reference is taken.
    let body = unsafe { ObRef::new(raw_body) };
    let information = Information {
        granted: open.granted,
        attributes: open.attributes,
    };
    Ok((body, information))
}

/// Update the `Inherit` / `ProtectFromClose` handle attributes of `handle`
/// (`NtSetInformationObject` with `ObjectHandleFlagInformation`).
pub(crate) fn set_attributes(handle: u64, attrs: Attributes, rq: &Requestor<'_>) -> NTSTATUS {
    let Some(index) = handle_index(handle, rq.is_kernel()) else {
        return STATUS_INVALID_HANDLE;
    };
    let process = current_process();
    // SAFETY: `process` is the live current process.
    let Some(handle_table) = (unsafe { table_for(process, handle) }) else {
        return STATUS_INVALID_HANDLE;
    };
    let res = handle_table.0.lock().handles.set_attributes(index, attrs);
    match res {
        Ok(()) => STATUS_SUCCESS,
        Err(_) => STATUS_INVALID_HANDLE,
    }
}

/// [`ObCloseHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obclosehandle):
/// close `handle` honoring `previous_mode` (`KernelMode` or `UserMode`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn ObCloseHandle(
    handle: nk_ntabi::ob::Handle,
    previous_mode: i8,
) -> NTSTATUS {
    // SAFETY: `ObCloseHandle` is a kernel DDI whose `previous_mode` specifies
    // the caller's access mode.
    let rq = unsafe {
        Requestor::from_mode(crate::syscall::capture::PreviousMode::from_raw(
            previous_mode,
        ))
    };
    close_for(handle.as_u64(), &rq)
}

/// Close a handle on behalf of `rq`: it stops naming its object, the
/// object's type is told (with the number of handles there were, this
/// one included), and the handle's reference is given up. What
/// `NtClose` returns.
///
/// A handle protected from close stays open. User mode is told so
/// (`STATUS_HANDLE_NOT_CLOSABLE`); kernel code that closes a protected
/// kernel handle has a bug, and the system stops as Windows does:
/// [`INVALID_KERNEL_HANDLE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x93--invalid-kernel-handle),
/// whose parameters are the handle, then zeros.
pub(crate) fn close_for(handle: u64, rq: &Requestor<'_>) -> NTSTATUS {
    // SAFETY: current process is live for the duration of the call.
    unsafe { close_in(current_process(), handle, rq) }
}

/// Close `handle` in `process`'s table (or the kernel table for a kernel
/// handle) on behalf of `rq`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe fn close_in(
    process: *mut crate::process::process::Process,
    handle: u64,
    rq: &Requestor<'_>,
) -> NTSTATUS {
    // The handles that stand for the caller's own process, thread and
    // tokens (-1 to -6) are in no table. Windows tells a user-mode
    // caller that closes one that it has succeeded.
    if rq.is_user() && (1..=6).contains(&handle.wrapping_neg()) {
        return STATUS_SUCCESS;
    }
    let (handle_table, owner_proc) = if handle & nk_ntabi::ob::KERNEL_HANDLE
        == nk_ntabi::ob::KERNEL_HANDLE
        || process.is_null()
        || process == crate::process::process::system()
    {
        (&TABLE, None)
    } else {
        // SAFETY: caller guarantees `process` is a live `EPROCESS` (`SafeBody`).
        let proc_ref = unsafe { &*process };
        let Some(table) = proc_ref.object_table() else {
            return STATUS_INVALID_HANDLE;
        };
        (table, Some(proc_ref))
    };
    close_in_table(
        handle_table,
        owner_proc,
        nk_ntabi::ob::Handle::from_u64(handle),
        rq.mode(),
    )
}

fn close_in_table(
    handle_table: &HandleTable,
    owner_proc: Option<&crate::process::process::Process>,
    handle_val: nk_ntabi::ob::Handle,
    mode: crate::syscall::capture::PreviousMode,
) -> NTSTATUS {
    let handle = handle_val.as_u64();
    let Some(index) = handle_index(handle, mode.is_kernel()) else {
        return STATUS_INVALID_HANDLE;
    };
    let owner = owner_proc.map_or_else(crate::process::process::system, |p| {
        core::ptr::from_ref(p).cast_mut()
    });
    let veto_check = {
        let table = handle_table.0.read();
        if let Some(open) = table.handles.get(index) {
            let body = open.object.0;
            // SAFETY: the table holds a reference while locked.
            let ty = unsafe { object::type_of(body) };
            let proc = ty.okay_to_close_procedure();
            proc.is_some().then(|| {
                // SAFETY: the table holds a reference while locked.
                let held = unsafe { ObRef::new(body) };
                (held, ty, proc)
            })
        } else {
            None
        }
    };
    let expected_body = if let Some((held, ty, okay_to_close)) = veto_check {
        let prev = mode.as_i8();
        let (allowed, body_ptr) = crate::kcore::seh::drop_on_unwind(held, |held| {
            let body_ptr = held.cast::<u8>();
            // SAFETY: `held` keeps the object alive across `OkayToCloseProcedure`
            // and drops its OB reference on both normal return and SEH unwind.
            let allowed = unsafe {
                okay_to_close
                    .call(
                        (owner.cast(), body_ptr.cast(), handle_val.as_raw(), prev),
                        ty.procedure_guard(okay_to_close, &Guard::Nothing),
                    )
                    .unwrap_or(1)
            };
            (allowed, body_ptr)
        });
        if allowed == 0 {
            return STATUS_HANDLE_NOT_CLOSABLE;
        }
        Some(body_ptr)
    } else {
        None
    };
    let closed = {
        let mut table = handle_table.0.lock();
        // Re-verify the slot still refers to the same object we checked in
        // `OkayToCloseProcedure` (closes the race with concurrent reuse).
        if let Some(want) = expected_body
            && table.handles.get(index).is_none_or(|h| h.object.0 != want)
        {
            return STATUS_INVALID_HANDLE;
        }
        table.handles.close(index)
    };
    let is_kernel_handle = handle & nk_ntabi::ob::KERNEL_HANDLE == nk_ntabi::ob::KERNEL_HANDLE;
    let body = match closed {
        Ok(Entry(body)) => body,
        Err(HandleError::Protected) if mode.is_kernel() && is_kernel_handle => {
            crate::debug::bugcheck(format_args!(
                "0x00000093 INVALID_KERNEL_HANDLE: kernel mode closed a handle protected \
                 from close (parameters {handle:#x}, 0, 0, 0)"
            ))
        }
        Err(error) => return status(error),
    };
    struct CloseGuard {
        body: ObRef,
        check_name: bool,
    }
    impl Drop for CloseGuard {
        fn drop(&mut self) {
            if self.check_name {
                self.body.check_deferred_name_delete();
            }
        }
    }
    // SAFETY: the entry held a reference, which this gives up, outside
    // the table's lock: the type's procedure may call a driver, and
    // freeing takes the pool's lock.
    let held_body = unsafe { ObRef::adopt(body) };
    let (handles, check_name) = held_body.decrement_handle_count();
    let ty = held_body.object_type();
    let closed = ty.close_procedure();
    if closed.is_some() {
        crate::kcore::seh::drop_on_unwind(
            CloseGuard {
                body: held_body,
                check_name,
            },
            |guard| {
                // SAFETY: `guard.body` keeps `body` referenced through `CloseProcedure`
                // and runs any deferred name cleanup + OB deref on normal return and SEH unwind.
                let _ = unsafe {
                    closed.call(
                        (owner.cast(), guard.body.cast(), handles, handles),
                        ty.procedure_guard(closed, &Guard::Nothing),
                    )
                };
            },
        );
    } else {
        drop(CloseGuard {
            body: held_body,
            check_name,
        });
    }
    STATUS_SUCCESS
}

/// [`ObIsKernelHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obiskernelhandle):
/// whether `handle` is a kernel handle (has `KERNEL_HANDLE` bits set and is
/// not one of the negative pseudo-handles such as `NtCurrentProcess`).
pub(crate) extern "C" fn ObIsKernelHandle(handle: nk_ntabi::ob::Handle) -> u8 {
    let h = handle.as_u64();
    let is_pseudo = (h as i64) >= -6 && (h as i64) < 0;
    u8::from(
        !is_pseudo
            && (h & nk_ntabi::ob::KERNEL_HANDLE) == nk_ntabi::ob::KERNEL_HANDLE
            && h != CURRENT_PROCESS
            && h != CURRENT_THREAD,
    )
}

/// Look up `handle` in the current process and validate access for `mode`.
fn reference_by_handle_inner(
    handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    wanted: Option<&ObjectType>,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<(ObRef, [u32; 2]), NTSTATUS> {
    let wanted_ptr = wanted.map(core::ptr::from_ref);
    // SAFETY: `mode` is the caller-supplied `PreviousMode`.
    let rq = unsafe { Requestor::from_mode(mode) };
    // SAFETY: current process is live for the duration of the call.
    let (body, information) = unsafe {
        reference_in(
            current_process(),
            handle.as_u64(),
            wanted_ptr,
            desired_access,
            &rq,
        )
    }?;
    let mut attributes = 0;
    if information.attributes.inherit {
        attributes |= OBJ_INHERIT;
    }
    if information.attributes.protect_from_close {
        attributes |= OBJ_PROTECT_CLOSE;
    }
    Ok((body, [attributes, information.granted]))
}

/// [`ObReferenceObjectByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle).
/// The desired access is checked against the handle's for `UserMode`
/// and ignored for `KernelMode`.
///
/// # Safety
/// `object` points to room for a pointer; `handle_information` is null
/// or points to room for an `OBJECT_HANDLE_INFORMATION`.
pub(crate) unsafe extern "C" fn ObReferenceObjectByHandle(
    handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    object: *mut *mut c_void,
    handle_information: *mut [u32; 2],
) -> NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `object_type` is null or a valid `ObjectType`.
    let wanted = (!object_type.is_null()).then(|| unsafe { &*object_type });
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    let (ptr, info, status) = match reference_by_handle_inner(handle, desired_access, wanted, mode)
    {
        Ok((body, info)) => (body.into_raw().cast(), Some(info), STATUS_SUCCESS),
        Err(status) => (core::ptr::null_mut(), None, status),
    };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(ptr) };
    if let Some(info) = info
        && !handle_information.is_null()
    {
        // SAFETY: caller guarantees non-null `handle_information` is writable.
        unsafe { handle_information.write_unaligned(info) };
    }
    status
}

/// [`ObReferenceObjectByHandleWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandlewithtag):
/// [`ObReferenceObjectByHandle`], whose reference the tag would name
/// for object reference tracing (`object::ObfReferenceObjectWithTag`).
///
/// # Safety
/// As [`ObReferenceObjectByHandle`].
pub(crate) unsafe extern "C" fn ObReferenceObjectByHandleWithTag(
    handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    _tag: u32,
    object: *mut *mut c_void,
    handle_information: *mut [u32; 2],
) -> NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `object_type` is null or a valid `ObjectType`.
    let wanted = (!object_type.is_null()).then(|| unsafe { &*object_type });
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    let (ptr, info, status) = match reference_by_handle_inner(handle, desired_access, wanted, mode)
    {
        Ok((body, info)) => (body.into_raw().cast(), Some(info), STATUS_SUCCESS),
        Err(status) => (core::ptr::null_mut(), None, status),
    };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(ptr) };
    if let Some(info) = info
        && !handle_information.is_null()
    {
        // SAFETY: caller guarantees non-null `handle_information` is writable.
        unsafe { handle_information.write_unaligned(info) };
    }
    status
}

/// [`ObOpenObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obopenobjectbypointer):
/// a handle to an object the caller has a pointer to, granted the
/// desired access and given the attributes asked for. Enforces `SeAccessCheck`
/// for `UserMode` callers or when `OBJ_FORCE_ACCESS_CHECK` is set.
///
/// # Safety
/// `object` is an object-manager object the caller holds a reference
/// to; `handle` points to room for a handle.
pub(crate) unsafe extern "C" fn ObOpenObjectByPointer(
    object: *mut c_void,
    handle_attributes: u32,
    access_state: *mut c_void,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    if object.is_null() || handle.is_null() {
        if !handle.is_null() {
            // SAFETY: `handle` is non-null and writable per the contract.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    let attributes = Attributes {
        inherit: handle_attributes & OBJ_INHERIT != 0,
        protect_from_close: handle_attributes & OBJ_PROTECT_CLOSE != 0,
    };
    if !object_type.is_null() {
        // SAFETY: `object` is a live referenced OB object.
        let actual_type = unsafe { object::type_of(object.cast()) };
        if !core::ptr::eq(object_type, actual_type) {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
    }
    let force_access_check = handle_attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0;
    let (eff_desired, prev_granted) = if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        // SAFETY: caller guarantees non-null `access_state` points to a valid `ACCESS_STATE`.
        let remaining = unsafe { (*as_ptr).RemainingDesiredAccess };
        // SAFETY: caller guarantees non-null `access_state` points to a valid `ACCESS_STATE`.
        let prev = unsafe { (*as_ptr).PreviouslyGrantedAccess };
        let d = if desired_access != 0 {
            desired_access
        } else {
            remaining
        };
        (d, prev)
    } else {
        (desired_access, 0)
    };
    // SAFETY: `object` is a live referenced OB object.
    let granted = match unsafe {
        super::check_access_with_prev(
            object.cast(),
            eff_desired,
            prev_granted,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            force_access_check,
        )
    } {
        Ok(g) => {
            if !access_state.is_null() {
                let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
                // SAFETY: caller guarantees non-null `access_state` is writable.
                unsafe { (*as_ptr).PreviouslyGrantedAccess = g };
                // SAFETY: caller guarantees non-null `access_state` is writable.
                unsafe { (*as_ptr).RemainingDesiredAccess = 0 };
            }
            g
        }
        Err(status) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            return status;
        }
    };
    let kernel =
        is_kernel_handle_open_raw(access_mode == nk_ntabi::io::KERNEL_MODE, handle_attributes);
    // SAFETY: `object` is a live referenced OB object.
    match unsafe {
        open_with_reason(
            object.cast(),
            granted,
            attributes,
            kernel,
            1, /* ObOpenHandle */
        )
    } {
        Ok(opened) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::from_u64(opened)) };
            STATUS_SUCCESS
        }
        Err(status) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            status
        }
    }
}

/// Open a kernel handle (`OBJ_KERNEL_HANDLE`, `KernelMode`) for a referenced
/// `SafeBody` object.
pub(crate) fn open_kernel_handle<T: object::SafeBody>(
    obj: &ObRef<T>,
    desired_access: u32,
) -> Result<nk_ntabi::ob::Handle, NTSTATUS> {
    let granted = T::TYPE.resolve_access(desired_access);
    let opened = obj.open_handle_with_reason(
        granted,
        Attributes {
            inherit: false,
            protect_from_close: false,
        },
        true,
        1, /* ObOpenHandle */
    )?;
    Ok(nk_ntabi::ob::Handle::from_u64(opened))
}

/// [`ObFindHandleForObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfindhandleforobject):
/// search `process`'s handle table (or the kernel handle table for the System
/// process) for a handle referring to `object` (and optional `object_type`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`; `handle_out` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObFindHandleForObject(
    process: *mut crate::process::process::Process,
    object: *mut c_void,
    object_type: *const object::ObjectType,
    _handle_info: *const c_void,
    handle_out: *mut nk_ntabi::ob::Handle,
) -> u8 {
    if object.is_null() {
        return 0;
    }
    let body = object.cast::<u8>();
    if !object_type.is_null() {
        // SAFETY: `body` is a live object and `object_type` is static.
        if !core::ptr::eq(unsafe { object::type_of(body) }, object_type) {
            return 0;
        }
    }
    let is_system = process.is_null() || process == crate::process::process::system();
    let table: &HandleTable = if is_system {
        &TABLE
    } else {
        // SAFETY: `process` is a live `EPROCESS`.
        match unsafe { process_table(process) } {
            Some(t) => t,
            None => return 0,
        }
    };
    let guard = table.0.read();
    for (idx, h) in guard.handles.iter() {
        if h.object.0 == body {
            if !handle_out.is_null() {
                let val = if is_system {
                    kernel_handle(idx)
                } else {
                    process_handle(idx)
                };
                // SAFETY: per the contract.
                unsafe { handle_out.write_unaligned(nk_ntabi::ob::Handle::from_u64(val)) };
            }
            return 1;
        }
    }
    0
}

/// [`ObQueryObjectAuditingByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obqueryobjectauditingbyhandle):
/// report whether closing `handle` should generate an audit alarm. Auditing is
/// off in NK, so any valid handle reports `0` (`FALSE`).
///
/// # Safety
/// `generate_on_close` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObQueryObjectAuditingByHandle(
    handle: nk_ntabi::ob::Handle,
    generate_on_close: *mut u8,
) -> NTSTATUS {
    if generate_on_close.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: kernel DDI runs in kernel context.
    let rq = unsafe { Requestor::kernel() };
    match reference_for(handle.as_u64(), None, 0, &rq) {
        Ok(_obj) => {
            // SAFETY: `generate_on_close` is non-null and writable by caller guarantee.
            unsafe { generate_on_close.write_unaligned(0) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    use crate::kcore::{thread, time, wait};
    use crate::memory::pool;
    use core::sync::atomic::Ordering;
    use nk_ntabi::ke::KEVENT;

    /// Pool blocks in use, the table's own storage aside.
    fn blocks() -> usize {
        pool::usage().blocks - storage().0
    }

    fn new_event() -> Result<*mut u8, &'static str> {
        let body = object::create(&object::EVENT_TYPE, size_of::<KEVENT>()).ok_or("no memory")?;
        // SAFETY: fresh storage of an event's size.
        unsafe {
            wait::init_event_raw(body.cast(), crate::kcore::EventKind::Synchronization, false)
        };
        Ok(body)
    }

    /// An object lives exactly as long as it is referenced. Returns the
    /// references taken and dropped.
    pub(crate) fn reference_test() -> Result<u32, &'static str> {
        let before = blocks();
        let body = new_event()?;
        if blocks() != before + 1 {
            return Err("creating an object did not allocate exactly one block");
        }
        // SAFETY: `body` is a live object held by this test.
        let ty = unsafe { object::type_of(body) };
        if !core::ptr::eq(ty, &raw const object::EVENT_TYPE) {
            return Err("an object does not know its type");
        }
        // SAFETY: `body` is a live object held by this test.
        let r1 = unsafe { object::reference(body) };
        // SAFETY: `body` is a live object held by this test.
        let r2 = unsafe { object::reference(body) };
        let up = [r1, r2];
        // SAFETY: releases one of the references acquired above.
        let d1 = unsafe { object::ObfDereferenceObject(body.cast()) };
        // SAFETY: releases the second reference acquired above.
        let d2 = isize::try_from(unsafe { object::dereference(body) })
            .map_err(|_| "reference count overflow")?;
        let down = [d1, d2];
        if up != [2, 3] || down != [2, 1] {
            return Err("reference counts did not go 2, 3, 2, 1");
        }
        // As a driver takes and drops them, with a tag and without:
        // each returns the count it made, and a tag changes no count.
        const TAG: u32 = u32::from_le_bytes(*b"NKob");
        // SAFETY: `body` is a live object held by this test.
        let u1 = unsafe { object::ObfReferenceObject(body.cast()) };
        // SAFETY: `body` is a live object held by this test.
        let u2 = unsafe { object::ObfReferenceObjectWithTag(body.cast(), TAG) };
        let up = [u1, u2];
        // SAFETY: releases one of the driver references acquired above.
        let dr1 = unsafe { object::ObfDereferenceObject(body.cast()) };
        // SAFETY: releases the second driver reference acquired above.
        let dr2 = unsafe { object::ObfDereferenceObjectWithTag(body.cast(), TAG) };
        let down = [dr1, dr2];
        if up != [2, 3] || down != [2, 1] {
            return Err("a driver's references did not count 2, 3, 2, 1");
        }
        if blocks() != before + 1 {
            return Err("an object was freed while still referenced");
        }
        // SAFETY: releases the creating reference, which must free `body`.
        if unsafe { object::dereference(body) } != 0 || blocks() != before {
            return Err("dropping the last reference did not free the object");
        }
        Ok(10)
    }

    static SHARED: core::sync::atomic::AtomicPtr<u8> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
    static SHARED_WRONG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// Threads on every processor take and drop references to one object
    /// at once, as drivers do; none is lost and none invented. Returns the
    /// references taken.
    pub(crate) fn shared_reference_test() -> Result<u32, &'static str> {
        const ROUNDS: u32 = 5000;
        fn body(_: usize) {
            let shared = SHARED.load(Ordering::Acquire);
            for round in 0..ROUNDS {
                let up = if round % 2 == 0 {
                    // SAFETY: the test holds a reference to `shared` until every thread ends.
                    unsafe { object::ObfReferenceObject(shared.cast()) }
                } else {
                    // SAFETY: the test holds a reference to `shared` until every thread ends.
                    unsafe { object::ObfReferenceObjectWithTag(shared.cast(), 1) }
                };
                // SAFETY: releases the reference just acquired above.
                let down = unsafe { object::ObfDereferenceObjectWithTag(shared.cast(), 1) };
                // The test's own reference is always there besides.
                if up < 2 || down < 1 {
                    SHARED_WRONG.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let (pool_before, threads_before) = (blocks(), thread::count());
        let shared = new_event()?;
        SHARED.store(shared, Ordering::Release);
        SHARED_WRONG.store(0, Ordering::Relaxed);
        let processors = crate::kcore::smp::online_count();
        let threads = u32::try_from(processors.max(2)).unwrap_or(u32::MAX);
        for n in 0..threads as usize {
            thread::create_on_cpu(body, 0, thread::NORMAL_PRIORITY, n % processors)?;
        }
        thread::settle(threads_before);
        // SAFETY: the creating reference, which must be the last.
        let left = unsafe { object::dereference(shared) };
        if SHARED_WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a reference returned a count below what was certainly held");
        }
        if left != 0 || blocks() != pool_before {
            return Err("references taken on several processors were lost or invented");
        }
        Ok(threads * ROUNDS)
    }

    /// A handle names its object until closed, keeps it alive, and is
    /// checked against the type asked for. Returns the look-ups made.
    pub(crate) fn handle_test() -> Result<u32, &'static str> {
        let by_handle = |handle: u64, ty: *const ObjectType| {
            let mut out = core::ptr::dangling_mut::<c_void>();
            let mut information = [u32::MAX; 2];
            // SAFETY: both outputs are locals.
            let status = unsafe {
                ObReferenceObjectByHandle(
                    nk_ntabi::ob::Handle::from_u64(handle),
                    0,
                    ty,
                    0,
                    &raw mut out,
                    &raw mut information,
                )
            };
            (status, out.cast::<u8>(), information)
        };
        let (before, pool_before) = (count(), blocks());
        let body = new_event()?;
        let event_type = object::ExEventObjectType.value();
        // SAFETY: `body` is a live object created above.
        let handle = unsafe { open(body, 0) }.map_err(|_| "no memory for a handle")?;
        if handle_index(handle, true).is_none() || (handle as i64) >= 0 || handle % 4 != 0 {
            return Err("a kernel handle does not look like one");
        }
        // SAFETY: `body` is kept alive by the test's reference and the open handle.
        let handle_cnt = unsafe { object::handle_count(body) }.load(Ordering::Acquire);
        if count() != before + 1 || handle_cnt != 1 {
            return Err("opening a handle was not counted");
        }
        // The right type, and no type asked for.
        for ty in [event_type, core::ptr::null()] {
            let (status, found, information) = by_handle(handle, ty);
            if status != STATUS_SUCCESS || found != body || information != [0, 0] {
                return Err("a handle did not give back its object");
            }
            // SAFETY: releases the reference acquired by `by_handle`.
            unsafe { object::dereference(body) };
        }
        // The low bits of a handle carry nothing.
        if by_handle(handle | 3, event_type).0 != STATUS_SUCCESS {
            return Err("the low two bits of a handle were not ignored");
        }
        // SAFETY: releases the reference acquired by `by_handle`.
        unsafe { object::dereference(body) };
        let (status, found, _) = by_handle(handle, &raw const object::THREAD_TYPE);
        if status != STATUS_OBJECT_TYPE_MISMATCH || !found.is_null() {
            return Err("a handle to an event was accepted as a thread");
        }
        // Nothing is a job: there are none.
        let (status, found, _) = by_handle(handle, object::PsJobType.value());
        if status != STATUS_OBJECT_TYPE_MISMATCH || !found.is_null() {
            return Err("a handle to an event was accepted as a job");
        }
        for bogus in [0, handle + 4096, handle & 0xFFFF_FFFF] {
            let (status, found, _) = by_handle(bogus, core::ptr::null());
            if status != STATUS_INVALID_HANDLE || !found.is_null() {
                return Err("something that is not an open handle was accepted");
            }
        }
        // The entry's other name: the System process's own handle.
        let own = handle & !nk_ntabi::ob::KERNEL_HANDLE;
        let (status, found, _) = by_handle(own, event_type);
        if status != STATUS_SUCCESS || found != body {
            return Err("the System process's own handle does not name the kernel handle's entry");
        }
        // SAFETY: releases the reference acquired by `by_handle`.
        unsafe { object::dereference(body) };
        // The creator lets go: the handle alone keeps the object.
        // SAFETY: releases the creating reference; the open handle still keeps `body` alive.
        unsafe { object::dereference(body) };
        // SAFETY: `body` is a live `KEVENT` kept alive by `handle`.
        if unsafe { wait::set_event_raw(body.cast(), 0) } != 0 {
            return Err("an object kept alive by a handle was not usable");
        }
        if close(handle) != STATUS_SUCCESS || close(handle) != STATUS_INVALID_HANDLE {
            return Err("a handle was not closed exactly once");
        }
        if by_handle(handle, core::ptr::null()).0 != STATUS_INVALID_HANDLE {
            return Err("a closed handle still names its object");
        }
        if count() != before || blocks() != pool_before {
            return Err("closing the last handle did not free the object");
        }
        Ok(12)
    }

    /// A thread is an object: it can be waited for, it stays valid after it
    /// ends for as long as it is referenced, and a handle can keep it.
    /// Returns the waits made.
    pub(crate) fn thread_test() -> Result<u32, &'static str> {
        fn body(ms: usize) {
            let interval = -(ms as i64) * 10_000;
            // SAFETY: the interval is a local.
            unsafe { wait::KeDelayExecutionThread(0, 0, &raw const interval) };
        }
        let join = |thread: *mut thread::Thread, ms: Option<i64>| {
            // SAFETY: the test holds a reference to the thread.
            unsafe { wait::wait(Some(thread.cast()), ms.map(|ms| -ms * 10_000)) }
        };
        let (pool_before, threads_before) = (blocks(), thread::count());
        let started = time::interrupt_time();
        let short = thread::create_referenced(body, 30, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        let long = thread::create_referenced(body, 300, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: `long` is a live referenced thread created above.
        let handle = unsafe { open(long.cast(), 0) }.map_err(|_| "no memory for a handle")?;
        if join(long, Some(5)) != wait::STATUS_TIMEOUT {
            return Err("a wait for a running thread did not time out");
        }
        if join(short, None) != wait::STATUS_SUCCESS || time::interrupt_time() - started < 300_000 {
            return Err("a wait for a thread returned before the thread ended");
        }
        // Ended, but referenced: still an object, still signalled.
        if join(short, Some(0)) != wait::STATUS_SUCCESS {
            return Err("a thread that ended is not signalled");
        }
        // SAFETY: releases the test's reference to `short`.
        unsafe { object::dereference(short.cast()) };
        // The other is reached through its handle after the pointer is
        // given up.
        // SAFETY: releases the test's direct reference to `long`; `handle` keeps it alive.
        unsafe { object::dereference(long.cast()) };
        let by_handle = reference(handle, Some(&object::THREAD_TYPE))
            .map_err(|_| "a handle to a thread did not give it back")?;
        if by_handle.cast::<u8>() != long.cast() || join(long, None) != wait::STATUS_SUCCESS {
            return Err("a thread could not be waited for through its handle");
        }
        if time::interrupt_time() - started < 3_000_000 {
            return Err("a wait for a thread returned before the thread ended");
        }
        drop(by_handle);
        if close(handle) != STATUS_SUCCESS {
            return Err("the thread's handle could not be closed");
        }
        // A thread seen to have ended is buried: its own reference went
        // before the waits for it returned.
        if thread::count() != threads_before || blocks() != pool_before {
            return Err("threads that ended and were let go of were not freed");
        }
        Ok(5)
    }

    /// A handle remembers the access it was opened with and its
    /// attributes; user mode gets the object only for access the handle
    /// has, kernel mode always; and a kernel handle is no handle for user
    /// mode. Returns the look-ups made.
    pub(crate) fn access_test() -> Result<u32, &'static str> {
        use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
        // `EVENT_QUERY_STATE`, `EVENT_MODIFY_STATE`, `SYNCHRONIZE`.
        const QUERY: u32 = 0x1;
        const MODIFY: u32 = 0x2;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let by_handle = |handle: u64, desired: u32, mode: i8| {
            let mut out = core::ptr::dangling_mut::<c_void>();
            let mut information = [u32::MAX; 2];
            // SAFETY: both outputs are locals.
            let status = unsafe {
                ObReferenceObjectByHandle(
                    nk_ntabi::ob::Handle::from_u64(handle),
                    desired,
                    core::ptr::null(),
                    mode,
                    &raw mut out,
                    &raw mut information,
                )
            };
            if status == STATUS_SUCCESS {
                // SAFETY: the reference the look-up took.
                unsafe { object::dereference(out.cast()) };
            }
            (status, out.cast::<u8>(), information)
        };
        let (before, pool_before) = (count(), blocks());
        let body = new_event()?;
        let mut looked = 0;
        let verdict = (|| {
            // SAFETY: `body` is a live object held by this test.
            let handle = unsafe { open_with(body, QUERY, Attributes::default(), false) }
                .map_err(|_| "no memory for a handle")?;
            if (handle as i64) <= 0 || handle % 4 != 0 {
                return Err("the System process's own handle is not a small positive number");
            }
            // The same entry as a kernel handle: nothing for user mode,
            // whatever it asks; the object for kernel mode.
            let kernel = handle | nk_ntabi::ob::KERNEL_HANDLE;
            for desired in [0, QUERY] {
                looked += 1;
                let (status, found, information) = by_handle(kernel, desired, USER_MODE);
                if status != STATUS_INVALID_HANDLE
                    || !found.is_null()
                    || information != [u32::MAX; 2]
                {
                    return Err("a kernel handle was a handle for user mode");
                }
            }
            looked += 1;
            if by_handle(kernel, MODIFY, KERNEL_MODE) != (STATUS_SUCCESS, body, [0, QUERY]) {
                return Err("kernel mode did not get the object through the kernel handle");
            }
            // Kernel mode is not held to the handle's access.
            for desired in [0, QUERY, MODIFY, QUERY | MODIFY | SYNCHRONIZE] {
                looked += 1;
                if by_handle(handle, desired, KERNEL_MODE) != (STATUS_SUCCESS, body, [0, QUERY]) {
                    return Err("kernel mode did not get the object and what the handle is");
                }
            }
            // User mode gets what the handle was granted, and no more.
            for desired in [0, QUERY] {
                looked += 1;
                if by_handle(handle, desired, USER_MODE) != (STATUS_SUCCESS, body, [0, QUERY]) {
                    return Err("user mode was refused access the handle has");
                }
            }
            for desired in [MODIFY, QUERY | MODIFY, SYNCHRONIZE] {
                looked += 1;
                let (status, found, _) = by_handle(handle, desired, USER_MODE);
                if status != STATUS_ACCESS_DENIED || !found.is_null() {
                    return Err("user mode was given access the handle does not have");
                }
            }
            // A second handle, with its own access and attributes.
            let mut second = nk_ntabi::ob::Handle::NULL;
            // SAFETY: `body` is a live referenced event and `second` is a local out-param.
            let status = unsafe {
                ObOpenObjectByPointer(
                    body.cast(),
                    OBJ_INHERIT,
                    core::ptr::null_mut(),
                    QUERY | MODIFY,
                    object::ExEventObjectType.value(),
                    KERNEL_MODE,
                    &raw mut second,
                )
            };
            let second = second.as_u64();
            // Asked for with `OBJ_KERNEL_HANDLE` or without, the kernel
            // handle comes back.
            let mut third = nk_ntabi::ob::Handle::NULL;
            // SAFETY: `body` is a live referenced event and `third` is a local out-param.
            let opened = unsafe {
                ObOpenObjectByPointer(
                    body.cast(),
                    OBJ_KERNEL_HANDLE,
                    core::ptr::null_mut(),
                    QUERY,
                    object::ExEventObjectType.value(),
                    KERNEL_MODE,
                    &raw mut third,
                )
            };
            let third = third.as_u64();
            looked += 1;
            let kinds = ((second as i64) < 0, (third as i64) < 0);
            let refused = (
                by_handle(second, 0, USER_MODE).0,
                by_handle(third, 0, USER_MODE).0,
            );
            if opened != STATUS_SUCCESS || close(third) != STATUS_SUCCESS {
                return Err("a kernel handle could not be opened by pointer and closed");
            }
            if kinds != (true, true) || refused != (STATUS_INVALID_HANDLE, STATUS_INVALID_HANDLE) {
                return Err(
                    "an open by pointer did not give a kernel handle, which user mode has no use of",
                );
            }
            // The System process's own name for the second handle's
            // entry: by it user mode gets what the handle was granted.
            let own = second & !nk_ntabi::ob::KERNEL_HANDLE;
            let through = (
                by_handle(own, MODIFY, USER_MODE),
                by_handle(own, SYNCHRONIZE, USER_MODE).0,
                by_handle(handle, MODIFY, USER_MODE).0,
            );
            looked += 3;
            let closed = [close(second), close(handle)];
            let expected = (
                (STATUS_SUCCESS, body, [OBJ_INHERIT, QUERY | MODIFY]),
                STATUS_ACCESS_DENIED,
                STATUS_ACCESS_DENIED,
            );
            if status != STATUS_SUCCESS || through != expected {
                return Err("a handle opened by pointer does not have the access asked for");
            }
            if closed != [STATUS_SUCCESS; 2] {
                return Err("a handle could not be closed");
            }
            // The caller's own thread, by the handle that needs no table.
            looked += 1;
            let (status, found, information) = by_handle(CURRENT_THREAD, SYNCHRONIZE, USER_MODE);
            if status != STATUS_SUCCESS
                || found.addr() != crate::kcore::thread::current_id()
                || information != [0, ALL_ACCESS]
            {
                return Err("NtCurrentThread() is not a handle with every access");
            }
            Ok(())
        })();
        // SAFETY: the creating reference.
        unsafe { object::dereference(body) };
        verdict?;
        // Generic rights are granted as what they mean for the type: a
        // key's `GENERIC_READ` is `KEY_READ`.
        let path: alloc::vec::Vec<u16> = "\\Registry\\Machine".encode_utf16().collect();
        let path_len = u16::try_from(path.len() * 2).map_err(|_| "path length overflow")?;
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: path_len,
            MaximumLength: path_len,
            Buffer: path.as_ptr().cast_mut(),
        };
        let attributes = nk_ntabi::ob::OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const name,
            Attributes: 0x240,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut key = nk_ntabi::ob::Handle::NULL;
        // SAFETY: locals that outlive the call.
        let opened = unsafe {
            crate::syscall::zw::ZwOpenKey(&raw mut key, 0x8000_0000, &raw const attributes)
        };
        // Asked of the entry by the name user mode can use.
        let own = key.as_u64() & !nk_ntabi::ob::KERNEL_HANDLE;
        let information = by_handle(own, 0x0002_0019, USER_MODE);
        let refused = by_handle(own, 0x2, USER_MODE).0;
        looked += 2;
        close(key.as_u64());
        drop(path);
        if opened != STATUS_SUCCESS
            || (information.0, information.2) != (STATUS_SUCCESS, [0, 0x0002_0019])
            || refused != STATUS_ACCESS_DENIED
        {
            return Err("a handle asked for a generic right was not granted what it means");
        }
        // `PendingHandle`: a reserved handle slot must be invisible until
        // `publish()`, and a faulting `UserOut` in `publish_to` must cancel the
        // reservation without ever publishing a live handle.
        {
            let user_rq = Requestor::user();
            let (ev_ref, _) = crate::object::create_event_with_sd_ref(
                None,
                &[],
                false,
                false,
                false,
                0,
                0,
                None,
                &user_rq,
            )
            .map_err(|_| "PendingHandle test event creation failed")?;
            let pending =
                PendingHandle::reserve_typed(&ev_ref, 0x001F_0003, Attributes::default(), false)
                    .map_err(|_| "PendingHandle::reserve_typed failed")?;
            let reserved_h = pending.handle().as_u64();
            if !matches!(
                reference_for(reserved_h, None, 0, &user_rq),
                Err(STATUS_INVALID_HANDLE)
            ) || close_for(reserved_h, &user_rq) != STATUS_INVALID_HANDLE
                || set_attributes(
                    reserved_h,
                    Attributes {
                        inherit: false,
                        protect_from_close: true,
                    },
                    &user_rq,
                ) != STATUS_INVALID_HANDLE
            {
                drop(pending);
                return Err("reserved PendingHandle was visible before publish");
            }
            // SAFETY: intentionally unmapped user VA to force copy-out failure.
            let bad_out = unsafe {
                crate::syscall::capture::UserOut::<nk_ntabi::ob::Handle>::new(
                    core::ptr::with_exposed_provenance_mut(0x1000),
                    &user_rq,
                )
            };
            if pending.publish_to(bad_out) != Err(STATUS_ACCESS_VIOLATION) {
                return Err("PendingHandle::publish_to did not fail on unmapped UserOut");
            }
            if count() != before
                || !matches!(
                    reference_for(reserved_h, None, 0, &user_rq),
                    Err(STATUS_INVALID_HANDLE)
                )
            {
                return Err("PendingHandle::publish_to published handle before copy-out succeeded");
            }
            let pending_ok =
                PendingHandle::reserve_typed(&ev_ref, 0x001F_0003, Attributes::default(), true)
                    .map_err(|_| "PendingHandle::reserve_typed(kernel) failed")?;
            let expected_h = pending_ok.handle();
            let mut written_h = nk_ntabi::ob::Handle::NULL;
            let krq_ok = crate::selftest::with_kernel_rq(|krq| {
                let good_out = crate::syscall::capture::UserOut::from_local(&mut written_h, krq);
                pending_ok.publish_to(good_out).is_ok()
                    && written_h == expected_h
                    && reference_for(written_h.as_u64(), None, 0, krq).is_ok()
                    && close_for(written_h.as_u64(), krq) == STATUS_SUCCESS
            });
            if !krq_ok {
                return Err("published PendingHandle could not be referenced and closed");
            }
            looked += 3;
        }
        if count() != before || blocks() != pool_before {
            return Err("handles or memory were left behind");
        }
        // Regression check: `KernelHandle::adopt` on a non-`KERNEL_HANDLE`
        // process handle (e.g. `MmCreateSection` called in a user process)
        // must close that process's handle and never clobber an unrelated
        // kernel handle sharing the same slot index.
        {
            let proc = crate::process::process::create_minimal(
                b"kh-test.exe",
                crate::process::process::system_ref(),
                false,
            )
            .map_err(|_| "create_minimal failed")?;
            let k_h = KernelHandle::open(&proc, 0, Attributes::default())
                .map_err(|_| "KernelHandle::open failed")?;
            let proc_check = crate::process::process::with_attached_process(&proc, |_att| {
                let p_raw = proc
                    .open_handle_with_reason(0, Attributes::default(), false, 0)
                    .map_err(|_| "open process handle failed")?;
                if p_raw & nk_ntabi::ob::KERNEL_HANDLE != 0 {
                    return Err("expected non-kernel process handle");
                }
                let p_h = nk_ntabi::ob::Handle::from_u64(p_raw);
                drop(KernelHandle::adopt(p_h));
                if process_handle_count(&proc) != 0 {
                    return Err("KernelHandle::drop leaked non-kernel process handle");
                }
                Ok(())
            });
            let k_alive = reference(k_h.0.expect("live KernelHandle").as_u64(), None).is_ok();
            drop(k_h);
            proc_check?;
            if !k_alive {
                return Err("KernelHandle::drop on process handle clobbered kernel handle");
            }
            looked += 1;
        }
        Ok(looked)
    }

    /// A handle protected from close: user mode is refused and the handle
    /// stays good; then kernel mode closes it, which must stop the system.
    /// `armed` is called just before that. Returns only if something went
    /// wrong, saying what.
    pub(crate) fn protected_close_test(armed: impl FnOnce()) -> &'static str {
        let Ok(body) = new_event() else {
            return "no memory";
        };
        let mut handle = nk_ntabi::ob::Handle::NULL;
        // SAFETY: a live object this test holds a reference to; the handle
        // is a local.
        let status = unsafe {
            ObOpenObjectByPointer(
                body.cast(),
                OBJ_PROTECT_CLOSE,
                core::ptr::null_mut(),
                0,
                object::ExEventObjectType.value(),
                nk_ntabi::io::KERNEL_MODE,
                &raw mut handle,
            )
        };
        let handle = handle.as_u64();
        if status != STATUS_SUCCESS {
            return "a protected handle could not be opened";
        }
        // User mode knows the entry by the System process's own name for it.
        if close_for(handle & !nk_ntabi::ob::KERNEL_HANDLE, &Requestor::user())
            != STATUS_HANDLE_NOT_CLOSABLE
        {
            return "user mode was not told that a protected handle cannot be closed";
        }
        match reference(handle, None) {
            Ok(found) if found.cast::<u8>() == body => {}
            _ => return "a protected handle user mode tried to close no longer names its object",
        }
        armed();
        close(handle);
        "kernel mode closed a protected kernel handle and the system went on"
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
