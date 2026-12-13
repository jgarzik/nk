//! I/O request packets: allocation, dispatch to a driver, completion.

#![allow(non_snake_case)]

use super::{TAG_IO_BUFFER, TAG_IRP};
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use crate::memory::pool;
use crate::{debug, kcore};
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use nk_ntabi::io::*;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

/// Non-`Copy` role-typed view of one `IO_STACK_LOCATION` inside a live `IRP`.
///
/// # Invariants
/// `raw` points to a valid `IO_STACK_LOCATION` slot belonging to a live `IRP`
/// for the lifetime `'a`. Field accesses use raw pointers and never form Rust
/// references into driver-writable memory.
pub(crate) struct StackLoc<'a> {
    raw: NonNull<IO_STACK_LOCATION>,
    _scope: PhantomData<&'a mut ()>,
}

impl<'a> StackLoc<'a> {
    /// Wrap a live `IO_STACK_LOCATION` pointer.
    ///
    /// # Safety
    /// `raw` must point to a valid `IO_STACK_LOCATION` slot within a live `IRP`
    /// for `'a`.
    pub(crate) unsafe fn from_raw(raw: *mut IO_STACK_LOCATION) -> Self {
        let Some(ptr) = NonNull::new(raw) else {
            debug::bugcheck(format_args!("StackLoc::from_raw: null stack location"));
        };
        Self {
            raw: ptr,
            _scope: PhantomData,
        }
    }

    /// Raw ABI pointer for driver dispatch and external interfaces.
    pub(crate) fn as_ptr(&self) -> *mut IO_STACK_LOCATION {
        self.raw.as_ptr()
    }

    fn field<F>(&self, offset: usize) -> *mut F {
        self.raw.as_ptr().wrapping_byte_add(offset).cast::<F>()
    }

    pub(crate) fn major_function(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, MajorFunction));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_major_function(&self, major: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, MajorFunction));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.write(major) }
    }

    pub(crate) fn minor_function(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, MinorFunction));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_minor_function(&self, minor: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, MinorFunction));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.write(minor) }
    }

    pub(crate) fn flags(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, Flags));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_flags(&self, flags: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, Flags));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.write(flags) }
    }

    pub(crate) fn or_flags(&self, bits: u8) {
        self.set_flags(self.flags() | bits);
    }

    pub(crate) fn control(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, Control));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_control(&self, control: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IO_STACK_LOCATION, Control));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.write(control) }
    }

    pub(crate) fn or_control(&self, bits: u8) {
        self.set_control(self.control() | bits);
    }

    pub(crate) fn parameters(&self) -> [u64; 4] {
        let slot = self.field::<[u64; 4]>(core::mem::offset_of!(IO_STACK_LOCATION, Parameters));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_parameters(&self, params: [u64; 4]) {
        let slot = self.field::<[u64; 4]>(core::mem::offset_of!(IO_STACK_LOCATION, Parameters));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.write(params) }
    }

    pub(crate) fn param(&self, index: usize) -> u64 {
        self.parameters()[index]
    }

    pub(crate) fn set_param(&self, index: usize, value: u64) {
        let mut params = self.parameters();
        params[index] = value;
        self.set_parameters(params);
    }

    pub(crate) fn device_object(&self) -> *mut DEVICE_OBJECT {
        let slot = self
            .field::<*mut DEVICE_OBJECT>(core::mem::offset_of!(IO_STACK_LOCATION, DeviceObject));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_device(&self, device: &super::device::DevPtr<'_>) {
        let slot = self
            .field::<*mut DEVICE_OBJECT>(core::mem::offset_of!(IO_STACK_LOCATION, DeviceObject));
        // SAFETY: `self.raw` is live and `device` is a valid `DevPtr`.
        unsafe { slot.write(device.as_ptr()) }
    }

    pub(crate) fn file_object(&self) -> *mut FILE_OBJECT {
        let slot =
            self.field::<*mut FILE_OBJECT>(core::mem::offset_of!(IO_STACK_LOCATION, FileObject));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    /// Assign a raw `FILE_OBJECT` pointer to this stack location.
    ///
    /// # Safety
    /// `file` must be null or a live `FILE_OBJECT` valid for the IRP's lifetime.
    pub(crate) unsafe fn set_file_raw(&self, file: *mut FILE_OBJECT) {
        let slot =
            self.field::<*mut FILE_OBJECT>(core::mem::offset_of!(IO_STACK_LOCATION, FileObject));
        // SAFETY: `self.raw` is live; caller guarantees `file` lifetime.
        unsafe { slot.write(file) }
    }

    pub(crate) fn completion_routine(&self) -> DriverFn<IO_COMPLETION_ROUTINE> {
        let slot = self.field::<DriverFn<IO_COMPLETION_ROUTINE>>(core::mem::offset_of!(
            IO_STACK_LOCATION,
            CompletionRoutine
        ));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn context(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IO_STACK_LOCATION, Context));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn clear_completion(&self) {
        let routine_slot = self.field::<DriverFn<IO_COMPLETION_ROUTINE>>(core::mem::offset_of!(
            IO_STACK_LOCATION,
            CompletionRoutine
        ));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { routine_slot.write(DriverFn::NULL) };
        let ctx_slot = self.field::<PVOID>(core::mem::offset_of!(IO_STACK_LOCATION, Context));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { ctx_slot.write(core::ptr::null_mut()) };
    }

    /// Install a completion routine, opaque context, and control mask.
    ///
    /// # Safety
    /// `context` must stay valid until `routine` runs or is cleared.
    pub(crate) unsafe fn set_completion_routine(
        &self,
        routine: DriverFn<IO_COMPLETION_ROUTINE>,
        context: *mut core::ffi::c_void,
        control: u8,
    ) {
        let routine_slot = self.field::<DriverFn<IO_COMPLETION_ROUTINE>>(core::mem::offset_of!(
            IO_STACK_LOCATION,
            CompletionRoutine
        ));
        // SAFETY: `self.raw` is live; caller guarantees `routine` validity.
        unsafe { routine_slot.write(routine) };
        let ctx_slot = self.field::<PVOID>(core::mem::offset_of!(IO_STACK_LOCATION, Context));
        // SAFETY: `self.raw` is live; caller guarantees `context` lifetime.
        unsafe { ctx_slot.write(context) };
        self.set_control(control);
    }

    /// Copy the driver-visible stack fields from `src` (`IoCopyCurrentIrpStackLocationToNext`):
    /// preserves completion routine and context untouched, clears `Control`.
    pub(crate) fn copy_from(&self, src: &StackLoc<'_>) {
        self.set_major_function(src.major_function());
        self.set_minor_function(src.minor_function());
        self.set_flags(src.flags());
        self.set_control(0);
        self.set_parameters(src.parameters());
        let dev_slot = self
            .field::<*mut DEVICE_OBJECT>(core::mem::offset_of!(IO_STACK_LOCATION, DeviceObject));
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` for `'a`.
        unsafe { dev_slot.write(src.device_object()) };
        // SAFETY: `self.raw` is live; `src.file_object()` remains valid for the IRP's lifetime.
        unsafe { self.set_file_raw(src.file_object()) };
    }

    /// Zero a stack location during `IofCompleteRequest` unwind, keeping
    /// `MajorFunction` and `preserved_control`.
    fn clear_for_completion(&self, preserved_control: u8) {
        self.set_minor_function(0);
        self.set_flags(0);
        self.set_control(preserved_control);
        let params_base = self
            .field::<[u64; 4]>(core::mem::offset_of!(IO_STACK_LOCATION, Parameters))
            .cast::<u64>();
        for i in 0..3 {
            let slot = params_base.wrapping_add(i);
            // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` owned by completion and `i < 3`.
            unsafe { slot.write(0) };
        }
        // SAFETY: `self.raw` is a live `IO_STACK_LOCATION` owned by completion; null is valid.
        unsafe { self.set_file_raw(core::ptr::null_mut()) };
        self.clear_completion();
    }
}

/// Non-`Copy` role-typed view of a live `IRP` at the driver boundary or inside
/// `kernel/io`.
///
/// # Invariants
/// `raw` points to a live, properly aligned `IRP` valid for `'a`. Field
/// accesses never form `&IRP`/`&mut IRP`, and driver-shared atomic fields
/// (`Cancel`, `CancelRoutine`) are only accessed atomically.
pub(crate) struct DrvIrp<'a> {
    raw: NonNull<IRP>,
    _scope: PhantomData<&'a mut ()>,
}

impl<'a> DrvIrp<'a> {
    /// Wrap a non-null live driver `IRP` pointer (bugchecks on null).
    ///
    /// # Safety
    /// `raw` must point to a live `IRP` valid for `'a`.
    pub(crate) unsafe fn from_driver(raw: *mut IRP) -> Self {
        let Some(ptr) = NonNull::new(raw) else {
            debug::bugcheck(format_args!("DrvIrp::from_driver: null IRP"));
        };
        Self {
            raw: ptr,
            _scope: PhantomData,
        }
    }

    /// Wrap a nullable live driver `IRP` pointer.
    ///
    /// # Safety
    /// `raw` must be null or point to a live `IRP` valid for `'a`.
    pub(crate) unsafe fn try_from_driver(raw: *mut IRP) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self {
            raw: ptr,
            _scope: PhantomData,
        })
    }

    /// Raw ABI pointer for driver dispatch and external interfaces.
    pub(crate) fn as_ptr(&self) -> *mut IRP {
        self.raw.as_ptr()
    }

    fn field<F>(&self, offset: usize) -> *mut F {
        self.raw.as_ptr().wrapping_byte_add(offset).cast::<F>()
    }

    pub(crate) fn irp_type(&self) -> i16 {
        let slot = self.field::<i16>(core::mem::offset_of!(IRP, Type));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn stack_count(&self) -> i8 {
        let slot = self.field::<i8>(core::mem::offset_of!(IRP, StackCount));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn current_location_index(&self) -> i8 {
        let slot = self.field::<i8>(core::mem::offset_of!(IRP, CurrentLocation));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn current_stack_location_raw(&self) -> *mut IO_STACK_LOCATION {
        let slot =
            self.field::<*mut IO_STACK_LOCATION>(core::mem::offset_of!(IRP, CurrentStackLocation));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    /// Bounds-checked view of the current stack location (`1 <= CurrentLocation <= StackCount`).
    pub(crate) fn current_location(&self) -> Option<StackLoc<'_>> {
        let cur = self.current_location_index();
        let count = self.stack_count();
        if cur < 1 || cur > count {
            return None;
        }
        let loc = self.current_stack_location_raw();
        NonNull::new(loc).map(|raw| StackLoc {
            raw,
            _scope: PhantomData,
        })
    }

    /// Bounds-checked view of the next lower stack location (`1 < CurrentLocation <= StackCount + 1`).
    pub(crate) fn next_location(&self) -> Option<StackLoc<'_>> {
        let cur = self.current_location_index();
        let count = self.stack_count();
        if cur <= 1 || cur > count.saturating_add(1) {
            return None;
        }
        let loc = self.current_stack_location_raw();
        if loc.is_null() {
            return None;
        }
        // SAFETY: `CurrentLocation > 1` guarantees a valid lower stack slot precedes `CurrentStackLocation`.
        let next = unsafe { loc.sub(1) };
        NonNull::new(next).map(|raw| StackLoc {
            raw,
            _scope: PhantomData,
        })
    }

    /// Step down to the next stack location (`IoSetNextIrpStackLocation`) and
    /// return its view, or `None` if no slot remains.
    pub(crate) fn step_to_next_location(&self) -> Option<StackLoc<'_>> {
        let next = self.next_location()?;
        let cur = self.current_location_index();
        let loc_slot = self.field::<i8>(core::mem::offset_of!(IRP, CurrentLocation));
        // SAFETY: `self.raw` is a live `IRP` with a verified lower stack slot.
        unsafe { loc_slot.write(cur - 1) };
        let stack_slot =
            self.field::<*mut IO_STACK_LOCATION>(core::mem::offset_of!(IRP, CurrentStackLocation));
        // SAFETY: `self.raw` is a live `IRP` with a verified lower stack slot.
        unsafe { stack_slot.write(next.as_ptr()) };
        Some(next)
    }

    pub(crate) fn flags(&self) -> u32 {
        let slot = self.field::<u32>(core::mem::offset_of!(IRP, Flags));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_flags(&self, flags: u32) {
        let slot = self.field::<u32>(core::mem::offset_of!(IRP, Flags));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(flags) }
    }

    pub(crate) fn or_flags(&self, bits: u32) {
        self.set_flags(self.flags() | bits);
    }

    pub(crate) fn allocation_flags(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IRP, AllocationFlags));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_allocation_flags(&self, flags: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IRP, AllocationFlags));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(flags) }
    }

    pub(crate) fn or_allocation_flags(&self, bits: u8) {
        self.set_allocation_flags(self.allocation_flags() | bits);
    }

    pub(crate) fn clear_allocation_flags(&self, bits: u8) {
        self.set_allocation_flags(self.allocation_flags() & !bits);
    }

    pub(crate) fn io_status(&self) -> IO_STATUS_BLOCK {
        let slot = self.field::<IO_STATUS_BLOCK>(core::mem::offset_of!(IRP, IoStatus));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn status(&self) -> NTSTATUS {
        self.io_status().Status
    }

    pub(crate) fn information(&self) -> usize {
        self.io_status().Information
    }

    pub(crate) fn status_ptr(&self) -> *mut NTSTATUS {
        self.field::<NTSTATUS>(core::mem::offset_of!(IRP, IoStatus.Status))
    }

    pub(crate) fn set_status(&self, status: NTSTATUS) {
        let slot = self.field::<NTSTATUS>(core::mem::offset_of!(IRP, IoStatus.Status));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(status) }
    }

    pub(crate) fn set_information(&self, info: usize) {
        let slot = self.field::<usize>(core::mem::offset_of!(IRP, IoStatus.Information));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(info) }
    }

    pub(crate) fn requestor_mode_raw(&self) -> i8 {
        let slot = self.field::<i8>(core::mem::offset_of!(IRP, RequestorMode));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_requestor_mode(&self, mode: crate::syscall::capture::PreviousMode) {
        let slot = self.field::<i8>(core::mem::offset_of!(IRP, RequestorMode));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(mode.as_i8()) }
    }

    pub(crate) fn apc_environment(&self) -> i8 {
        let slot = self.field::<i8>(core::mem::offset_of!(IRP, ApcEnvironment));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn pending_returned(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IRP, PendingReturned));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        // SAFETY: `self.raw` is a live `IRP`; `Cancel` is atomic in `lib/ntabi`.
        unsafe { (*self.raw.as_ptr()).Cancel.load(Ordering::Acquire) != 0 }
    }

    pub(crate) fn cancel_irql(&self) -> u8 {
        let slot = self.field::<u8>(core::mem::offset_of!(IRP, CancelIrql));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn set_cancel_irql(&self, irql: u8) {
        let slot = self.field::<u8>(core::mem::offset_of!(IRP, CancelIrql));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(irql) }
    }

    pub(crate) fn cancel_routine_raw(&self) -> *mut core::ffi::c_void {
        // SAFETY: `self.raw` is a live `IRP`; `CancelRoutine` is atomic.
        unsafe { (*self.raw.as_ptr()).CancelRoutine.load(Ordering::Acquire) }
    }

    /// Store `cancel` into `IRP.CancelRoutine` under `CancelLock`.
    pub(crate) fn set_cancel_routine_relaxed(&self, cancel: DRIVER_CANCEL) {
        // SAFETY: `self.raw` is a live `IRP`; `CancelRoutine` is atomic.
        unsafe {
            (*self.raw.as_ptr())
                .CancelRoutine
                .store(cancel as *mut core::ffi::c_void, Ordering::Relaxed);
        }
    }

    /// Clear `IRP.CancelRoutine` to null under `CancelLock`.
    pub(crate) fn clear_cancel_routine_relaxed(&self) {
        // SAFETY: `self.raw` is a live `IRP`; `CancelRoutine` is atomic.
        unsafe {
            (*self.raw.as_ptr())
                .CancelRoutine
                .store(core::ptr::null_mut(), Ordering::Relaxed);
        }
    }

    pub(crate) fn system_buffer(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, SystemBuffer));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    /// Assign `IRP.SystemBuffer`.
    ///
    /// # Safety
    /// `ptr` must satisfy the WDK contract for the IRP's flags/buffering mode.
    pub(crate) unsafe fn set_system_buffer(&self, ptr: *mut core::ffi::c_void) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, SystemBuffer));
        // SAFETY: `self.raw` is live; caller guarantees `ptr` validity.
        unsafe { slot.write(ptr) }
    }

    pub(crate) fn user_buffer(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, UserBuffer));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    /// Assign `IRP.UserBuffer`.
    ///
    /// # Safety
    /// `ptr` must satisfy the WDK contract for the IRP's flags/buffering mode.
    pub(crate) unsafe fn set_user_buffer(&self, ptr: *mut core::ffi::c_void) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, UserBuffer));
        // SAFETY: `self.raw` is live; caller guarantees `ptr` validity.
        unsafe { slot.write(ptr) }
    }

    pub(crate) fn mdl_address(&self) -> *mut MDL {
        let slot = self.field::<*mut MDL>(core::mem::offset_of!(IRP, MdlAddress));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn clear_mdl_address(&self) {
        let slot = self.field::<*mut MDL>(core::mem::offset_of!(IRP, MdlAddress));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(core::ptr::null_mut()) }
    }

    /// Assign `IRP.MdlAddress`.
    ///
    /// # Safety
    /// `mdl` must be null or a live MDL chain owned by or pinned for this IRP.
    pub(crate) unsafe fn set_mdl_address(&self, mdl: *mut MDL) {
        let slot = self.field::<*mut MDL>(core::mem::offset_of!(IRP, MdlAddress));
        // SAFETY: `self.raw` is live; caller guarantees `mdl` lifetime.
        unsafe { slot.write(mdl) }
    }

    pub(crate) fn user_iosb(&self) -> *mut IO_STATUS_BLOCK {
        let slot = self.field::<*mut IO_STATUS_BLOCK>(core::mem::offset_of!(IRP, UserIosb));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    /// Assign `IRP.UserIosb`.
    ///
    /// # Safety
    /// `iosb` must be null or valid until completion writes it.
    pub(crate) unsafe fn set_user_iosb(&self, iosb: *mut IO_STATUS_BLOCK) {
        let slot = self.field::<*mut IO_STATUS_BLOCK>(core::mem::offset_of!(IRP, UserIosb));
        // SAFETY: `self.raw` is live; caller guarantees `iosb` lifetime.
        unsafe { slot.write(iosb) }
    }

    pub(crate) fn user_event(&self) -> *mut KEVENT {
        let slot = self.field::<*mut KEVENT>(core::mem::offset_of!(IRP, UserEvent));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    /// Assign `IRP.UserEvent`.
    ///
    /// # Safety
    /// `event` must be null or valid until completion signals it.
    pub(crate) unsafe fn set_user_event(&self, event: *mut KEVENT) {
        let slot = self.field::<*mut KEVENT>(core::mem::offset_of!(IRP, UserEvent));
        // SAFETY: `self.raw` is live; caller guarantees `event` lifetime.
        unsafe { slot.write(event) }
    }

    /// Assign `IRP.OriginalFileObject`.
    ///
    /// # Safety
    /// `file` must be null or live for the IRP's lifetime.
    pub(crate) unsafe fn set_original_file_object(&self, file: *mut FILE_OBJECT) {
        let slot = self.field::<*mut FILE_OBJECT>(core::mem::offset_of!(IRP, OriginalFileObject));
        // SAFETY: `self.raw` is live; caller guarantees `file` lifetime.
        unsafe { slot.write(file) }
    }

    pub(crate) fn thread(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, Thread));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn clear_thread(&self) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, Thread));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(core::ptr::null_mut()) }
    }

    /// Bind this IRP to the current thread and its active APC environment.
    pub(crate) fn bind_current_thread(&self) {
        let me = kcore::thread::CurrentThread::current().ptr();
        let thread_slot = self.field::<PVOID>(core::mem::offset_of!(IRP, Thread));
        // SAFETY: `self.raw` is live; `me` is the current running thread.
        unsafe { thread_slot.write(me.cast()) };
        // SAFETY: `me` is the current running thread.
        let env = unsafe { kcore::apc::current_environment(me) } as i8;
        let env_slot = self.field::<i8>(core::mem::offset_of!(IRP, ApcEnvironment));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { env_slot.write(env) };
    }

    pub(crate) fn set_overlay(&self, index: usize, value: u64) {
        let slot = self.field::<[u64; 2]>(core::mem::offset_of!(IRP, Overlay));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        let mut ov = unsafe { slot.read() };
        ov[index] = value;
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(ov) };
    }

    pub(crate) fn driver_context(&self, index: usize) -> *mut core::ffi::c_void {
        let slot = self.field::<[PVOID; 4]>(core::mem::offset_of!(IRP, DriverContext));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        let ctx = unsafe { slot.read() };
        ctx[index]
    }

    pub(crate) fn clear_driver_context(&self, index: usize) {
        let slot = self.field::<[PVOID; 4]>(core::mem::offset_of!(IRP, DriverContext));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        let mut ctx = unsafe { slot.read() };
        ctx[index] = core::ptr::null_mut();
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(ctx) };
    }

    /// Assign one slot in `IRP.DriverContext`.
    ///
    /// # Safety
    /// `value` must obey the driver/CSQ contract for `DriverContext[index]`.
    pub(crate) unsafe fn set_driver_context(&self, index: usize, value: *mut core::ffi::c_void) {
        let slot = self.field::<[PVOID; 4]>(core::mem::offset_of!(IRP, DriverContext));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        let mut ctx = unsafe { slot.read() };
        ctx[index] = value;
        // SAFETY: `self.raw` is live; caller guarantees `value` obeys the CSQ/driver contract.
        unsafe { slot.write(ctx) };
    }

    pub(crate) fn irp_extension(&self) -> *mut core::ffi::c_void {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, IrpExtension));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.read() }
    }

    pub(crate) fn clear_irp_extension(&self) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, IrpExtension));
        // SAFETY: `self.raw` is a live `IRP` for `'a`.
        unsafe { slot.write(core::ptr::null_mut()) }
    }

    /// Assign `IRP.IrpExtension`.
    ///
    /// # Safety
    /// `ptr` must be null or a live `IOP_IRP_EXTENSION` block owned by this IRP.
    pub(crate) unsafe fn set_irp_extension(&self, ptr: *mut core::ffi::c_void) {
        let slot = self.field::<PVOID>(core::mem::offset_of!(IRP, IrpExtension));
        // SAFETY: `self.raw` is live; caller guarantees `ptr` validity.
        unsafe { slot.write(ptr) }
    }

    /// Read the inline 4-byte generic IRP extension stored inside `IRP.IrpExtension`.
    pub(crate) fn inline_generic_extension(&self) -> [u8; IRP_GENERIC_EXTENSION_SIZE] {
        let slot = self
            .field::<[u8; IRP_GENERIC_EXTENSION_SIZE]>(core::mem::offset_of!(IRP, IrpExtension));
        // SAFETY: `IrpExtension` is 8 bytes (`*mut c_void`), larger than `IRP_GENERIC_EXTENSION_SIZE` (4).
        unsafe { slot.read() }
    }

    /// Write the inline 4-byte generic IRP extension stored inside `IRP.IrpExtension`.
    pub(crate) fn set_inline_generic_extension(&self, bytes: [u8; IRP_GENERIC_EXTENSION_SIZE]) {
        let slot = self
            .field::<[u8; IRP_GENERIC_EXTENSION_SIZE]>(core::mem::offset_of!(IRP, IrpExtension));
        // SAFETY: `IrpExtension` is 8 bytes (`*mut c_void`), larger than `IRP_GENERIC_EXTENSION_SIZE` (4).
        unsafe { slot.write(bytes) };
    }
}

/// By-value owning handle for an `IRP` in final completion (`finish` /
/// `complete_paging` / `complete_associated` / `complete_request`).
///
/// Consuming methods (`free`, `leave_for_requestor`) prevent use-after-free
/// at compile time.
///
/// # Invariants
/// `raw` points to a live `IRP` whose stack locations have finished unwinding
/// and that is uniquely owned by the final completion path.
#[must_use = "CompletingIrp must be explicitly freed or left for the requestor"]
pub(crate) struct CompletingIrp {
    raw: NonNull<IRP>,
}

impl CompletingIrp {
    /// Take final-completion ownership of a live unwound `IRP`.
    ///
    /// # Safety
    /// `raw` must point to a live `IRP` uniquely owned by final completion.
    pub(crate) unsafe fn from_raw(raw: *mut IRP) -> Self {
        let Some(ptr) = NonNull::new(raw) else {
            debug::bugcheck(format_args!("CompletingIrp::from_raw: null IRP"));
        };
        Self { raw: ptr }
    }

    pub(crate) fn as_view(&self) -> DrvIrp<'_> {
        DrvIrp {
            raw: self.raw,
            _scope: PhantomData,
        }
    }

    pub(crate) fn as_ptr(&self) -> *mut IRP {
        self.raw.as_ptr()
    }

    /// Consume and free this completing IRP.
    pub(crate) fn free(self) {
        // SAFETY: `self` uniquely owns this unwound IRP.
        unsafe { free(self.raw.as_ptr()) };
    }

    /// Consume without freeing (the requestor owns freeing after its event fires).
    pub(crate) fn leave_for_requestor(self) {
        let _ = self.raw;
    }
}

const TAG_SYNC_WAIT: u32 = u32::from_le_bytes(*b"IoSw");

/// Pool-backed completion state for [`SyncWait`].
///
/// Held inside `PoolBox<Opaque<SyncState>>` so an in-flight driver writing
/// `UserIosb`/`UserEvent` (or signalling the completion event) never aliases a
/// Rust `&mut` or dangles across SEH unwind.
#[repr(C)]
struct SyncState {
    iosb: IO_STATUS_BLOCK,
    done: KEVENT,
}

impl SyncState {
    fn try_new() -> Option<pool::PoolBox<crate::object::object::Opaque<Self>>> {
        #[expect(
            clippy::disallowed_methods,
            reason = "embedded KEVENT field inside Opaque<SyncState> initialized via init_event_raw below"
        )]
        // SAFETY: an all-zero `KEVENT` is initialized immediately before use.
        let done: KEVENT = unsafe { core::mem::zeroed() };
        let bx = pool::PoolBox::try_new(
            TAG_SYNC_WAIT,
            crate::object::object::Opaque::new(Self {
                iosb: IO_STATUS_BLOCK {
                    Status: STATUS_PENDING,
                    Information: 0,
                },
                done,
            }),
        )
        .ok()?;
        let ptr = crate::object::object::Opaque::as_ptr(&*bx);
        let done_ptr = ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, done))
            .cast::<KEVENT>();
        // SAFETY: `bx` is exclusively owned and not yet exposed to any driver.
        unsafe {
            kcore::wait::init_event_raw(done_ptr, crate::kcore::EventKind::Notification, false);
        }
        Some(bx)
    }
}

/// Completion routine for [`FreshIrp::send_sync_completion`]: signals the
/// pool-backed `SyncState.done` event and returns
/// `STATUS_MORE_PROCESSING_REQUIRED` so [`SyncWait`] retains the IRP.
///
/// # Safety
/// Invoked by `IofCompleteRequest` with `context` pointing to a live `KEVENT`
/// inside `PoolBox<Opaque<SyncState>>`.
unsafe extern "C" fn sync_completion_signal(
    _device: *mut DEVICE_OBJECT,
    _irp: *mut IRP,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    if !context.is_null() {
        // SAFETY: `context` points to `SyncState.done`, which stays live in
        // pool until `SyncWait` observes it signalled (or forever on unwind).
        unsafe { kcore::wait::set_event_raw(context.cast(), 0) };
    }
    STATUS_MORE_PROCESSING_REQUIRED
}

/// Dispatch options for [`FreshIrp::send_sync`].
pub(crate) struct SyncSendOpts {
    pub mode: crate::syscall::capture::PreviousMode,
    /// Optional referenced device object kept alive until [`SyncWait`] completes.
    pub held_device: Option<crate::object::object::ObRef<DEVICE_OBJECT>>,
    /// Optional referenced file object kept alive until [`SyncWait`] completes.
    pub held_file: Option<crate::object::object::ObRef<FILE_OBJECT>>,
    /// When `Some(caller_iosb)`, enrolls the IRP on the current thread's
    /// synchronous IRP list and captures private user-mode completion targets.
    pub enroll_sync_iosb: Option<usize>,
    /// When `true`, enters a critical region across `call_driver` (required
    /// for synchronous file I/O requests).
    pub critical_region: bool,
}

impl SyncSendOpts {
    /// Kernel-mode synchronous send with no critical region or thread enrollment.
    pub(crate) fn kernel(held_device: Option<crate::object::object::ObRef<DEVICE_OBJECT>>) -> Self {
        Self {
            mode: crate::syscall::capture::PreviousMode::Kernel,
            held_device,
            held_file: None,
            enroll_sync_iosb: None,
            critical_region: false,
        }
    }
}

/// Result returned by [`SyncWait::wait_outcome`] once completion has fired and
/// both the IRP and pool-backed `SyncState` have been freed.
pub(crate) struct SyncOutcome {
    pub dispatch_status: NTSTATUS,
    /// Status left in `IRP.IoStatus.Status` by the completing driver (before
    /// final user-buffer copy-out, which may fault).
    pub completed_status: NTSTATUS,
    /// Final status written to `UserIosb` (or `completed_status` when completed
    /// via a `STATUS_MORE_PROCESSING_REQUIRED` completion routine).
    pub iosb_status: NTSTATUS,
    pub information: usize,
    pub returned_before_complete: bool,
}

/// Exclusive owner of a freshly allocated, unsent NK `IRP`.
///
/// Dropping a `FreshIrp` without sending it automatically discards the request:
/// frees any charged `SystemBuffer` when `IRP_DEALLOCATE_BUFFER` is set,
/// releases any attached MDLs (including NK's `IoLockedMdl`), and frees the IRP.
///
/// # Invariants
/// `raw` points to a live, unsent `IRP` allocated by [`alloc`] that no driver
/// has seen yet.
pub(crate) struct FreshIrp {
    raw: NonNull<IRP>,
}

impl FreshIrp {
    /// Allocate a fresh unsent IRP with `stack_size` stack locations.
    pub(crate) fn try_new(stack_size: i8) -> Option<Self> {
        NonNull::new(alloc(stack_size)).map(|raw| Self { raw })
    }

    /// Borrow a role-typed [`DrvIrp`] view of this unsent IRP.
    pub(crate) fn as_view(&self) -> DrvIrp<'_> {
        DrvIrp {
            raw: self.raw,
            _scope: PhantomData,
        }
    }

    /// The next stack location to populate before sending.
    pub(crate) fn next_location(&self) -> Option<StackLoc<'_>> {
        let view = self.as_view();
        let loc = view.next_location()?;
        Some(StackLoc {
            raw: loc.raw,
            _scope: PhantomData,
        })
    }

    /// Reserve and allocate a RAM-budgeted `TAG_IO_BUFFER` pool block charged
    /// to this unsent IRP. Returns null if budget or pool is exhausted.
    pub(crate) fn alloc_system_buffer(&self, len: usize) -> *mut u8 {
        // SAFETY: `self.raw` is a fresh unsent NK-allocated IRP.
        unsafe { alloc_system_buffer(self.raw.as_ptr(), len) }
    }

    /// Record the caller's output buffer room on this unsent IRP.
    pub(crate) fn set_requestor_room(&self, room: usize) {
        // SAFETY: `self.raw` is a fresh unsent NK-allocated IRP.
        unsafe { set_requestor_room(self.raw.as_ptr(), room) }
    }

    /// Attach an NK-owned [`super::mdl::IoLockedMdl`] to this unsent IRP.
    pub(crate) fn attach_locked_mdl(&self, locked: super::mdl::IoLockedMdl) {
        attach_locked_mdl(&self.as_view(), locked);
    }

    /// Disarm automatic discard and transfer raw `*mut IRP` ownership to an
    /// asynchronous completion path or driver-facing builder export.
    pub(crate) fn into_raw(self) -> *mut IRP {
        let ptr = self.raw.as_ptr();
        let _disarmed = ManuallyDrop::new(self);
        ptr
    }

    /// Send this IRP synchronously to `target`, wiring pool-backed `UserEvent`
    /// and `UserIosb` storage and keeping the IRP for [`SyncWait`] to free.
    ///
    /// On pool allocation failure before dispatch, drops `self` (discarding the
    /// IRP and any attached buffers/MDLs) and returns `Err(STATUS_INSUFFICIENT_RESOURCES)`.
    /// If `call_driver` unwinds via SEH, the IRP, `SyncState`, and any held
    /// device/file references remain leaked in pool rather than dangling.
    ///
    /// # Safety
    /// Any buffers or pointers written into the IRP's stack location or header
    /// must remain valid until the returned [`SyncWait`] is waited to completion.
    pub(crate) unsafe fn send_sync(
        self,
        target: &super::device::DevPtr<'_>,
        opts: SyncSendOpts,
    ) -> Result<SyncWait, NTSTATUS> {
        let Some(state) = SyncState::try_new() else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let state_ptr = crate::object::object::Opaque::as_ptr(&*state);
        let irp_raw = self.into_raw();
        let state_raw = state.into_raw();
        let dev_raw = opts
            .held_device
            .map(crate::object::object::ObRef::into_typed_raw);
        let file_raw = opts
            .held_file
            .map(crate::object::object::ObRef::into_typed_raw);
        let view = DrvIrp {
            // SAFETY: `irp_raw` came from `FreshIrp::into_raw` and is non-null.
            raw: unsafe { NonNull::new_unchecked(irp_raw) },
            _scope: PhantomData,
        };
        view.set_requestor_mode(opts.mode);
        view.bind_current_thread();
        let iosb_ptr = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, iosb))
            .cast::<IO_STATUS_BLOCK>();
        let done_ptr = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, done))
            .cast::<KEVENT>();
        // SAFETY: `state_ptr` is pool-backed and stays live until `SyncWait` finishes (or forever on unwind).
        unsafe { view.set_user_iosb(iosb_ptr) };
        // SAFETY: `state_ptr` is pool-backed and stays live until `SyncWait` finishes (or forever on unwind).
        unsafe { view.set_user_event(done_ptr) };
        // SAFETY: `irp_raw` is a fresh unsent NK-allocated IRP.
        unsafe { requestor_keeps(irp_raw) };
        if let Some(caller_iosb) = opts.enroll_sync_iosb {
            // SAFETY: `irp_raw` is a fresh unsent NK-allocated IRP with its thread bound.
            unsafe { enroll_sync_irp(irp_raw, caller_iosb, opts.mode.is_user()) };
        }
        let dispatch_status = if opts.critical_region {
            seh::drop_on_unwind(kcore::mutex::CriticalRegionGuard::enter(), |_| {
                // SAFETY: `target` and `irp_raw` are live and the next stack location is populated.
                unsafe { call_driver(target.as_ptr(), irp_raw, &Guard::Nothing) }
            })
        } else {
            // SAFETY: `target` and `irp_raw` are live and the next stack location is populated.
            unsafe { call_driver(target.as_ptr(), irp_raw, &Guard::Nothing) }
        };
        // SAFETY: `irp_raw` came from `FreshIrp::into_raw` and is non-null.
        let irp_nn = unsafe { NonNull::new_unchecked(irp_raw) };
        // SAFETY: `call_driver` returned normally; reclaim pool-backed `SyncState`.
        let state = unsafe { pool::PoolBox::from_raw(state_raw) };
        let held_device = dev_raw.map(|p| {
            // SAFETY: `p` came from `ObRef::into_typed_raw` above and `call_driver` returned normally.
            unsafe { crate::object::object::ObRef::<DEVICE_OBJECT>::adopt_typed(p) }
        });
        let held_file = file_raw.map(|p| {
            // SAFETY: `p` came from `ObRef::into_typed_raw` above and `call_driver` returned normally.
            unsafe { crate::object::object::ObRef::<FILE_OBJECT>::adopt_typed(p) }
        });
        Ok(SyncWait {
            irp: irp_nn,
            state,
            dispatch_status,
            via_completion_routine: false,
            held_device,
            held_file,
            user_mode: opts.mode.is_user(),
        })
    }

    /// Send this IRP synchronously to `target`, catching completion via a
    /// `STATUS_MORE_PROCESSING_REQUIRED` completion routine on the next stack
    /// location that signals a pool-backed `KEVENT`.
    ///
    /// Used by WMI (`IRP_MJ_SYSTEM_CONTROL`) and direct close/cleanup
    /// (`IoCancelFileOpen`) where the caller keeps its own stack location or
    /// bypasses Stage 2 `IopCompleteRequest`.
    ///
    /// # Safety
    /// Any buffers or pointers referenced by the IRP must remain valid until
    /// the returned [`SyncWait`] is waited to completion.
    pub(crate) unsafe fn send_sync_completion(
        self,
        target: &super::device::DevPtr<'_>,
        held_device: Option<crate::object::object::ObRef<DEVICE_OBJECT>>,
    ) -> Result<SyncWait, NTSTATUS> {
        let Some(state) = SyncState::try_new() else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let state_ptr = crate::object::object::Opaque::as_ptr(&*state);
        let irp_raw = self.into_raw();
        let state_raw = state.into_raw();
        let dev_raw = held_device.map(crate::object::object::ObRef::into_typed_raw);
        let view = DrvIrp {
            // SAFETY: `irp_raw` came from `FreshIrp::into_raw` and is non-null.
            raw: unsafe { NonNull::new_unchecked(irp_raw) },
            _scope: PhantomData,
        };
        let next = view
            .next_location()
            .expect("send_sync_completion IRP has a next stack location");
        let done_ptr = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, done))
            .cast::<core::ffi::c_void>();
        // SAFETY: `state_ptr` stays live in pool until `SyncWait` finishes (or forever on unwind).
        unsafe {
            next.set_completion_routine(
                DriverFn::some(sync_completion_signal),
                done_ptr,
                SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL,
            );
        }
        // SAFETY: `target` and `irp_raw` are live and the next stack location is populated.
        let dispatch_status = unsafe { call_driver(target.as_ptr(), irp_raw, &Guard::Nothing) };
        // SAFETY: `irp_raw` came from `FreshIrp::into_raw` and is non-null.
        let irp_nn = unsafe { NonNull::new_unchecked(irp_raw) };
        // SAFETY: `call_driver` returned normally; reclaim pool-backed `SyncState`.
        let state = unsafe { pool::PoolBox::from_raw(state_raw) };
        let held_device = dev_raw.map(|p| {
            // SAFETY: `p` came from `ObRef::into_typed_raw` above and `call_driver` returned normally.
            unsafe { crate::object::object::ObRef::<DEVICE_OBJECT>::adopt_typed(p) }
        });
        Ok(SyncWait {
            irp: irp_nn,
            state,
            dispatch_status,
            via_completion_routine: true,
            held_device,
            held_file: None,
            user_mode: false,
        })
    }
}

impl Drop for FreshIrp {
    fn drop(&mut self) {
        let view = self.as_view();
        let system = view.system_buffer();
        if !system.is_null() && (view.flags() & IRP_DEALLOCATE_BUFFER) != 0 {
            // SAFETY: `self.raw` is a fresh unsent NK-allocated IRP.
            unsafe { release_system_buffer_charge(self.raw.as_ptr()) };
            // SAFETY: `system` is uniquely owned by this unsent IRP.
            drop(unsafe { pool::PoolBlock::adopt(system.cast()) });
        }
        super::mdl::release_chain(&view);
        // SAFETY: `self.raw` was never handed to any driver.
        unsafe { free(self.raw.as_ptr()) };
    }
}

/// Owning handle for an in-flight synchronous NK-allocated `IRP` paired with
/// its pool-backed completion state and any held device/file references.
///
/// Consuming methods (`wait_outcome`, `wait_with_heartbeat`,
/// `leak_for_bugcheck`) guarantee the IRP and `SyncState` are freed exactly
/// once after completion is observed.
///
/// # Invariants
/// `irp` points to a live NK-allocated `IRP` kept for the requestor
/// (`REQUESTOR_KEEPS` or `STATUS_MORE_PROCESSING_REQUIRED`), whose completion
/// signals `state.done`.
#[must_use = "SyncWait must be waited to completion (or leaked for bugcheck) before dropping"]
pub(crate) struct SyncWait {
    irp: NonNull<IRP>,
    state: pool::PoolBox<crate::object::object::Opaque<SyncState>>,
    dispatch_status: NTSTATUS,
    via_completion_routine: bool,
    held_device: Option<crate::object::object::ObRef<DEVICE_OBJECT>>,
    held_file: Option<crate::object::object::ObRef<FILE_OBJECT>>,
    user_mode: bool,
}

impl SyncWait {
    /// Status returned synchronously by the target driver's dispatch routine.
    pub(crate) fn dispatch_status(&self) -> NTSTATUS {
        self.dispatch_status
    }

    /// True if the driver returned a non-`STATUS_PENDING` status before its
    /// completion event was signalled.
    pub(crate) fn returned_before_complete(&self) -> bool {
        if self.dispatch_status == STATUS_PENDING {
            return false;
        }
        let state_ptr = crate::object::object::Opaque::as_ptr(&*self.state);
        let done_ptr = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, done))
            .cast::<KEVENT>();
        // SAFETY: `self.state` is live for `&self` and `done_ptr` points to its initialized `KEVENT`.
        unsafe { kcore::wait::read_state_event_raw(done_ptr) == 0 }
    }

    /// Request cancellation of this in-flight IRP (`IoCancelIrp`).
    pub(crate) fn cancel(&self) -> bool {
        // SAFETY: `self` owns this IRP until `wait_outcome` frees it.
        unsafe { cancel_irp(self.irp.as_ptr()) }
    }

    /// Consume without freeing (used only before an immediate bugcheck when a
    /// create driver returned non-pending without completing the IRP).
    pub(crate) fn leak_for_bugcheck(self) {
        let _disarmed = ManuallyDrop::new(self);
    }

    /// Wait until the driver completes the IRP, free the IRP and pool state,
    /// release any held device/file references, and return the full outcome.
    pub(crate) fn wait_outcome(self) -> SyncOutcome {
        self.wait_outcome_inner(None)
    }

    /// Wait as [`wait_outcome`], logging a diagnostic heartbeat every 30
    /// seconds if the driver has not yet completed (used by `IRP_MN_START_DEVICE`).
    pub(crate) fn wait_with_heartbeat(self, device: &super::device::DevPtr<'_>) -> SyncOutcome {
        let top = self
            .held_device
            .as_ref()
            .map_or(0usize, |d| d.as_ptr().addr());
        self.wait_outcome_inner(Some((device.as_ptr().addr(), top)))
    }

    fn wait_outcome_inner(self, heartbeat: Option<(usize, usize)>) -> SyncOutcome {
        let returned_before_complete = self.returned_before_complete();
        let state_ptr = crate::object::object::Opaque::as_ptr(&*self.state);
        let done = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, done))
            .cast::<KEVENT>();
        if let Some((device, top)) = heartbeat {
            let mut waited_secs = 0u64;
            // SAFETY: `done` stays live in `self.state` for the entire wait.
            while unsafe { kcore::wait::wait(Some(done.cast()), Some(-300_000_000)) }
                == STATUS_TIMEOUT as u32
            {
                waited_secs += 30;
                kprintln!(
                    "pnp: START_DEVICE still waiting after {waited_secs}s for device {device:#x} (top={top:#x})"
                );
            }
        } else if self.user_mode {
            let alertable = self.held_file.as_ref().is_some_and(|f| {
                // SAFETY: `held_file` is a live referenced `FILE_OBJECT`.
                unsafe { (*f.as_ptr()).Flags.load(Ordering::Acquire) & FO_ALERTABLE_IO != 0 }
            });
            // SAFETY: `done` stays live in `self.state` until completion is observed.
            let wst = unsafe {
                kcore::wait::wait_as(
                    Some(done.cast()),
                    None,
                    crate::syscall::capture::PreviousMode::User,
                    alertable,
                )
            };
            if wst != 0 {
                let _ = self.cancel();
                // SAFETY: wait uninterruptibly until the driver actually completes
                // the cancelled IRP so `self.state` and `self.irp` stay valid.
                unsafe { kcore::wait::wait(Some(done.cast()), None) };
            }
        } else {
            // SAFETY: `done` stays live in `self.state` for the entire wait.
            let _ = unsafe { kcore::wait::wait(Some(done.cast()), None) };
        }
        let view = DrvIrp {
            raw: self.irp,
            _scope: PhantomData,
        };
        let completed_status = view.status();
        let completed_info = view.information();
        // SAFETY: completion has signalled `done`; `self` uniquely owns the IRP.
        unsafe { free(self.irp.as_ptr()) };
        let iosb_slot = state_ptr
            .wrapping_byte_add(core::mem::offset_of!(SyncState, iosb))
            .cast::<IO_STATUS_BLOCK>();
        // SAFETY: the IRP is freed and no driver can write `iosb` after this point.
        let iosb = unsafe { iosb_slot.read() };
        drop(self.state);
        drop(self.held_device);
        drop(self.held_file);
        SyncOutcome {
            dispatch_status: self.dispatch_status,
            completed_status,
            iosb_status: if self.via_completion_routine {
                completed_status
            } else {
                iosb.Status
            },
            information: if self.via_completion_routine {
                completed_info
            } else {
                iosb.Information
            },
            returned_before_complete,
        }
    }
}

/// Dynamic per-request limit on unavoidable buffered I/O kernel bounce buffers
/// (`DO_BUFFERED_IO`, `METHOD_BUFFERED`, information queries), scaled to
/// installed physical RAM via `nk_io::budget::system_buffer_limits`.
#[allow(dead_code)]
pub(crate) fn max_system_buffer() -> usize {
    let total_bytes = crate::memory::physical_memory()
        .0
        .saturating_mul(crate::memory::PAGE_SIZE as u64);
    nk_io::budget::system_buffer_limits(total_bytes).0
}

/// Dynamic aggregate limit across all concurrent in-flight buffered I/O system
/// buffers so concurrent requests cannot exhaust the kernel pool.
#[allow(dead_code)]
pub(crate) fn max_aggregate_system_buffers() -> usize {
    let total_bytes = crate::memory::physical_memory()
        .0
        .saturating_mul(crate::memory::PAGE_SIZE as u64);
    nk_io::budget::system_buffer_limits(total_bytes).1
}

// ATOMIC(stat): diagnostic counter of allocated IRP SystemBuffer bytes
static SYSTEM_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Current aggregate bytes charged to in-flight buffered I/O system buffers.
#[allow(dead_code)]
pub(crate) fn system_buffer_bytes_in_flight() -> usize {
    SYSTEM_BUFFER_BYTES.load(Ordering::Acquire)
}

/// Reserve `len` bytes against [`max_aggregate_system_buffers`] (subject to
/// [`max_system_buffer`]) and allocate a `TAG_IO_BUFFER` pool block attached
/// to `irp`'s private charge record. Returns null if the budget or pool is
/// exhausted.
///
/// # Safety
/// `irp` came from [`alloc`] and has not been sent.
pub(crate) unsafe fn alloc_system_buffer(irp: *mut IRP, len: usize) -> *mut u8 {
    let total_bytes = crate::memory::physical_memory()
        .0
        .saturating_mul(crate::memory::PAGE_SIZE as u64);
    let (max_single, max_agg) = nk_io::budget::system_buffer_limits(total_bytes);
    if len == 0 || len > max_single {
        return core::ptr::null_mut();
    }
    let mut cur = SYSTEM_BUFFER_BYTES.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(len) else {
            return core::ptr::null_mut();
        };
        if next > max_agg {
            return core::ptr::null_mut();
        }
        match SYSTEM_BUFFER_BYTES.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
    // Zero the system buffer so METHOD_BUFFERED / DO_BUFFERED_IO never exposes
    // stale kernel pool bytes to user mode if a driver over-reports Information.
    let Ok(block) = pool::PoolBlock::try_alloc_zeroed(len, TAG_IO_BUFFER) else {
        SYSTEM_BUFFER_BYTES.fetch_sub(len, Ordering::AcqRel);
        return core::ptr::null_mut();
    };
    // SAFETY: per the contract; `irp` came from `alloc`.
    if let Some(priv_block) = unsafe { private(irp) } {
        // SAFETY: exclusive ownership of fresh IRP before send.
        unsafe { (*priv_block).system_buffer_charge = len };
    } else {
        SYSTEM_BUFFER_BYTES.fetch_sub(len, Ordering::AcqRel);
    }
    block.into_raw()
}

/// Release any aggregate system-buffer budget charged to `irp`.
///
/// # Safety
/// `irp` is a live IRP.
pub(crate) unsafe fn release_system_buffer_charge(irp: *mut IRP) {
    // SAFETY: per the contract.
    if let Some(priv_block) = unsafe { private(irp) } {
        // SAFETY: called on discard or final completion (single owner).
        let charge = unsafe { core::mem::replace(&mut (*priv_block).system_buffer_charge, 0) };
        if charge != 0 {
            SYSTEM_BUFFER_BYTES.fetch_sub(charge, Ordering::AcqRel);
        }
    }
}

/// Mutually exclusive Stage 2 completion carrier stored inside [`Private`]:
/// either the `IopCompleteRequest` special kernel APC or (when completing at
/// `>= DISPATCH_LEVEL` without an active thread APC target) the embedded
/// `WORK_QUEUE_ITEM` queued to a system worker with zero heap allocation.
#[repr(C)]
union DeferredSlot {
    apc: ManuallyDrop<nk_ntabi::ke::KAPC>,
    work_item: ManuallyDrop<nk_ntabi::ex::WORK_QUEUE_ITEM>,
}

/// What NK keeps about an IRP it allocated itself, behind the stack
/// locations and outside what Windows lays out: the locations are
/// cleared as the request completes, and an IRP in a driver's own
/// memory (`IoInitializeIrp`) has no such block.
#[repr(C)]
struct Private {
    /// Back-pointer to the owning `IRP` so intrusive `file_link` walks recover
    /// the IRP in O(1) without relying on `IRP.Size`.
    irp_self: *mut IRP,
    /// Intrusive link in `(*tracked_file).IrpList`, guarded by
    /// `NkFileExt.irp_lock`.
    file_link: LIST_ENTRY,
    /// Thread whose intrusive `irp_list` (`IRP.ThreadListEntry`) currently
    /// contains this IRP, or null. Holds one OB reference on the thread until
    /// claimed and unlinked once in [`untrack_irp_keep_thread`].
    // ATOMIC(protocol(Lock-Free Publication and Claims)): single-claim CAS/swap tracking owning thread OB ref
    tracked_thread: AtomicPtr<kcore::thread::Thread>,
    /// `FILE_OBJECT` whose intrusive `IrpList` (`file_link`) currently
    /// contains this IRP, or null. Holds one OB reference on the file object
    /// until claimed and unlinked once in [`untrack_irp_keep_thread`].
    // ATOMIC(protocol(Lock-Free Publication and Claims)): single-claim CAS/swap tracking owning file OB ref
    tracked_file: AtomicPtr<FILE_OBJECT>,
    /// Caller's `IO_STATUS_BLOCK` address (for `NtCancelIoFileEx` and
    /// `NtCancelSynchronousIoFile` filtering).
    caller_iosb: usize,
    /// How many bytes the requestor's own buffer (`UserBuffer`) holds,
    /// for a buffered request whose results are copied to it on
    /// completion ([`ROOM_KNOWN`]).
    room: usize,
    flags: usize,
    /// Bytes charged to `SYSTEM_BUFFER_BYTES` for this IRP's `SystemBuffer`.
    system_buffer_charge: usize,
    /// Embedded APC / worker item for Stage 2 completion (zero DISPATCH alloc).
    deferred: DeferredSlot,
    /// File object held by an asynchronous IRP until completion runs.
    held_file: *mut FILE_OBJECT,
    /// Optional caller event object held by an asynchronous IRP until
    /// completion runs.
    held_event: *mut u8,
    /// Issuing thread referenced by an asynchronous IRP until completion runs,
    /// preventing UAF if the thread exits while a driver holds the pending IRP.
    held_thread: *mut u8,
    /// Optional user-mode I/O completion APC routine and context.
    apc_routine: usize,
    apc_context: usize,
    /// Raw caller event handle bits (bit 0 suppresses IOCP notification).
    user_event_raw: usize,
    /// Lifetime references held by final completion (1) plus any concurrent
    /// cancellers; `free_now` runs when this hits 0.
    // ATOMIC(lock): IRP lifetime reference count shared by completion and cancellation
    live_refs: AtomicU32,
    /// Dynamic priority boost passed to `IofCompleteRequest`, forwarded to
    /// event signaling in `complete_request`.
    priority_boost: i8,
    /// NK-owned validated user output range captured before driver dispatch
    /// (never re-read from driver-writable `IRP.UserBuffer`).
    user_buffer: Option<crate::memory::user::UserRange>,
    /// NK-owned validated user `IO_STATUS_BLOCK` deferred output and raw ABI
    /// pointer captured before driver dispatch (never re-read from
    /// driver-writable `IRP.UserIosb`).
    user_iosb: Option<crate::syscall::capture::DeferredUserOut<IO_STATUS_BLOCK>>,
    user_iosb_raw: *mut IO_STATUS_BLOCK,
    /// Referenced target process for user-mode completion copy-out (never
    /// re-read from driver-writable `IRP.Thread`).
    target_process: Option<crate::object::object::ObRef<crate::process::process::Process>>,
    /// NK-owned direct-I/O MDL paired with NK-private pin records, released in
    /// `mdl::release_chain` without trusting driver-writable MDL fields.
    owned_mdl: Option<super::mdl::IoLockedMdl>,
    /// Optional kernel-side completion status slot populated before the
    /// completion event is signaled, so synchronous waiters on async IRPs
    /// (`sync_wait`) never read `IO_STATUS_BLOCK.Status` back from Ring 3.
    sync_status: Option<pool::PoolArc<kcore::spinlock::SpinLock<NTSTATUS>>>,
}

/// `Private.flags`: `room` has been set.
const ROOM_KNOWN: usize = 1;
/// `Private.flags`: the requestor keeps the IRP when it completes, and
/// frees it itself.
const REQUESTOR_KEEPS: usize = 2;
/// `Private.flags`: `UserIosb` is a user-mode pointer and must be written
/// via fault-protected `mm::user::copy_to_user`.
const USER_IOSB_IS_USER: usize = 4;
/// `Private.flags`: also signal `OriginalFileObject->Event` on completion.
const SIGNAL_FILE_EVENT: usize = 8;
/// `Private.flags`: synchronous I/O request cancellable by
/// `NtCancelSynchronousIoFile`.
const SYNC_TRACKED: usize = 16;
/// `Private.flags`: asynchronous completion ownership configured via
/// [`set_async_completion`].
const ASYNC_COMPLETION: usize = 32;
/// `Private.flags`: NK recorded the authoritative requestor mode at send time
/// in [`REQUESTOR_IS_USER`], so completion ignores driver mutations to
/// `IRP.RequestorMode`.
const REQUESTOR_MODE_SET: usize = 64;
/// `Private.flags`: when [`REQUESTOR_MODE_SET`] is set, the request originated
/// from `UserMode` and must use fault-protected user-mode copy-out and user APCs.
const REQUESTOR_IS_USER: usize = 128;
/// `Private.flags`: `Private.user_buffer` holds NK's captured user output range.
const USER_BUF_CAPTURED: usize = 256;
/// `Private.flags`: `Private.user_iosb` holds NK's captured user IOSB range.
const USER_IOSB_CAPTURED: usize = 512;

/// Intrusive doubly-linked list insert at tail of sentinel `head`.
///
/// # Safety
/// Caller holds the lock guarding `head`; `entry` is not currently linked.
unsafe fn list_insert_tail(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    // SAFETY: caller holds the lock guarding `head`.
    let prev = unsafe { (*head).Blink };
    // SAFETY: `entry` is unlinked and exclusively owned by this insertion under the list lock.
    unsafe { (*entry).Flink = head };
    // SAFETY: `entry` is unlinked under the list lock.
    unsafe { (*entry).Blink = prev };
    // SAFETY: `prev` is the live tail node of `head` under the list lock.
    unsafe { (*prev).Flink = entry };
    // SAFETY: caller holds the lock guarding `head`.
    unsafe { (*head).Blink = entry };
}

/// Intrusive doubly-linked list remove `entry`, resetting it to self-linked.
///
/// # Safety
/// Caller holds the lock guarding the list containing `entry`.
unsafe fn list_remove(entry: *mut LIST_ENTRY) {
    // SAFETY: caller holds the list lock guarding `entry`.
    let next = unsafe { (*entry).Flink };
    // SAFETY: caller holds the list lock guarding `entry`.
    let prev = unsafe { (*entry).Blink };
    if !next.is_null() && !prev.is_null() && next != entry && prev != entry {
        // SAFETY: `prev` is the live predecessor of `entry` under the list lock.
        unsafe { (*prev).Flink = next };
        // SAFETY: `next` is the live successor of `entry` under the list lock.
        unsafe { (*next).Blink = prev };
    }
    // SAFETY: caller holds the list lock guarding `entry`.
    unsafe { (*entry).Flink = entry };
    // SAFETY: caller holds the list lock guarding `entry`.
    unsafe { (*entry).Blink = entry };
}

/// Read the authoritative requestor mode of `irp`: consults `Private.flags`
/// when NK recorded the mode at send time (ignoring any filter-driver mutation
/// of `IRP.RequestorMode`), falling back to `(*irp).RequestorMode` only for
/// foreign driver-allocated IRPs without a `Private` block.
///
/// # Safety
/// `irp` must point to a live `IRP`.
pub(crate) unsafe fn requestor_mode(irp: *const IRP) -> crate::syscall::capture::PreviousMode {
    // SAFETY: caller guarantees `irp` points to a live `IRP`.
    if let Some(p) = unsafe { private(irp.cast_mut()) } {
        // SAFETY: `p` is NK's `Private` block behind `irp`.
        let flags = unsafe { (*p).flags };
        if flags & REQUESTOR_MODE_SET != 0 {
            return if flags & REQUESTOR_IS_USER != 0 {
                crate::syscall::capture::PreviousMode::User
            } else {
                crate::syscall::capture::PreviousMode::Kernel
            };
        }
    }
    let mode_slot = irp
        .wrapping_byte_add(core::mem::offset_of!(IRP, RequestorMode))
        .cast::<i8>();
    // SAFETY: caller guarantees `irp` points to a live `IRP`.
    crate::syscall::capture::PreviousMode::from_raw(unsafe { mode_slot.read() })
}

/// Make `packet_size` bytes at `irp` an IRP with `locations` stack
/// locations, positioned one past the first of them, so that the
/// sender fills in the "next" location and `call_driver` steps onto
/// it.
///
/// # Safety
/// Initialize `irp`'s header and stack locations (`packet_size` bytes for
/// `locations` stack locations). When `reset_private` is `true`, validates
/// `packet_size` and `locations` (as `IoInitializeIrp` does), untracks any
/// NK-allocated IRP, and clears its trailing `Private` metadata block.
///
/// # Safety
/// `irp` is writable for `packet_size` bytes, which hold an IRP and
/// that many locations, and nothing else uses them.
unsafe fn init(irp: *mut IRP, packet_size: u16, locations: i8, reset_private: bool) {
    let own_expected = if reset_private {
        let (_, needed) = irp_size(locations);
        if !(1..i8::MAX).contains(&locations) || usize::from(packet_size) < needed {
            debug::bugcheck(format_args!(
                "IoInitializeIrp: {packet_size:#x} bytes do not hold an IRP with {locations} \
                 stack locations"
            ));
        }
        match pool::info(irp.addr()) {
            Some((block, TAG_IRP))
                if block >= size_of::<IRP>() + size_of::<Private>()
                    && usize::from(packet_size) <= block - size_of::<Private>() =>
            {
                Some(block - size_of::<Private>())
            }
            _ => None,
        }
    } else {
        None
    };
    if own_expected.is_some() {
        // SAFETY: `irp` is an NK-allocated IRP being reinitialized by its sole owner.
        unsafe { untrack_irp(irp) };
    }
    // SAFETY: `irp` is writable for `packet_size` bytes and exclusively owned by caller.
    unsafe { core::ptr::write_bytes(irp.cast::<u8>(), 0, usize::from(packet_size)) };
    // SAFETY: `irp` is exclusively owned and large enough for an `IRP` header.
    unsafe { (*irp).Type = IO_TYPE_IRP };
    // SAFETY: `irp` is exclusively owned.
    unsafe { (*irp).Size = packet_size };
    // SAFETY: `irp` is exclusively owned.
    unsafe { (*irp).StackCount = locations };
    // SAFETY: `irp` is exclusively owned.
    unsafe { (*irp).CurrentLocation = locations + 1 };
    // SAFETY: `irp` is exclusively owned.
    unsafe { (*irp).ApcEnvironment = ORIGINAL_APC_ENVIRONMENT };
    let initial_stack = irp
        .wrapping_add(1)
        .cast::<IO_STACK_LOCATION>()
        .wrapping_add(usize::try_from(locations).unwrap_or(0));
    // SAFETY: `irp` is exclusively owned.
    unsafe { (*irp).CurrentStackLocation = initial_stack };
    let head = irp
        .wrapping_byte_add(core::mem::offset_of!(IRP, ThreadListEntry))
        .cast::<LIST_ENTRY>();
    // SAFETY: `head` points to `ThreadListEntry` inside the exclusively owned `IRP`.
    unsafe { (*head).Flink = head };
    // SAFETY: `head` points to `ThreadListEntry` inside the exclusively owned `IRP`.
    unsafe { (*head).Blink = head };
    if let Some(expected) = own_expected {
        let priv_block = irp.wrapping_byte_add(expected).cast::<Private>();
        // Zero every `Private` field EXCEPT `live_refs` so a concurrent
        // `CancelBatch` releasing its pin cannot race with a non-atomic
        // zero-then-restore of `live_refs`.
        // SAFETY: `priv_block` lies within the NK pool block and is writable up to `live_refs`.
        unsafe {
            priv_block
                .cast::<u8>()
                .write_bytes(0, core::mem::offset_of!(Private, live_refs));
        }
        // SAFETY: `priv_block` is NK's trailing `Private` block for this reinitialized IRP.
        unsafe { (*priv_block).priority_boost = 0 };
        // SAFETY: `priv_block` is exclusively owned except for atomic `live_refs` untouched by `clear_targets`.
        unsafe { (*priv_block).clear_targets() };
        // SAFETY: `priv_block` is NK's trailing `Private` block for this reinitialized IRP.
        unsafe { (*priv_block).irp_self = irp };
        let fl = priv_block
            .wrapping_byte_add(core::mem::offset_of!(Private, file_link))
            .cast::<LIST_ENTRY>();
        // SAFETY: `fl` points to `file_link` inside `priv_block`.
        unsafe { (*fl).Flink = fl };
        // SAFETY: `fl` points to `file_link` inside `priv_block`.
        unsafe { (*fl).Blink = fl };
        // SAFETY: `live_refs` is an atomic field inside `priv_block`.
        unsafe {
            (*priv_block)
                .live_refs
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        }
        .ok();
    }
}

/// Allocate an IRP with `stack_size` stack locations, as `IoAllocateIrp`
/// does. Rejects `stack_size <= 0` or `>= i8::MAX` (since `CurrentLocation =
/// stack_size + 1` must fit in `i8`).
pub(crate) fn alloc(stack_size: i8) -> *mut IRP {
    if !(1..i8::MAX).contains(&stack_size) {
        return core::ptr::null_mut();
    }
    // The IRP and its stack locations, as large as Windows makes them,
    // then NK's own block.
    let (locations, size) = irp_size(stack_size);
    let (Ok(size_u16), Ok(loc_i8)) = (u16::try_from(size), i8::try_from(locations)) else {
        return core::ptr::null_mut();
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(size + size_of::<Private>(), TAG_IRP)
    else {
        return core::ptr::null_mut();
    };
    let irp = block.as_mut_ptr().cast::<IRP>();
    // SAFETY: `irp` is a fresh zeroed block large enough for `size` bytes of IRP + stack locations.
    unsafe { init(irp, size_u16, loc_i8, false) };
    let priv_block = irp.wrapping_byte_add(size).cast::<Private>();
    let fl = priv_block
        .wrapping_byte_add(core::mem::offset_of!(Private, file_link))
        .cast::<LIST_ENTRY>();
    let init_priv = Private {
        irp_self: irp,
        file_link: LIST_ENTRY {
            Flink: fl,
            Blink: fl,
        },
        tracked_thread: AtomicPtr::new(core::ptr::null_mut()),
        tracked_file: AtomicPtr::new(core::ptr::null_mut()),
        caller_iosb: 0,
        room: 0,
        flags: 0,
        system_buffer_charge: 0,
        deferred: DeferredSlot {
            work_item: ManuallyDrop::new(nk_ntabi::ex::WORK_QUEUE_ITEM {
                List: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                WorkerRoutine: nk_ntabi::DriverFn::NULL,
                Parameter: core::ptr::null_mut(),
            }),
        },
        held_file: core::ptr::null_mut(),
        held_event: core::ptr::null_mut(),
        held_thread: core::ptr::null_mut(),
        apc_routine: 0,
        apc_context: 0,
        user_event_raw: 0,
        live_refs: AtomicU32::new(1),
        priority_boost: 0,
        user_buffer: None,
        user_iosb: None,
        user_iosb_raw: core::ptr::null_mut(),
        target_process: None,
        owned_mdl: None,
        sync_status: None,
    };
    // SAFETY: `priv_block` is the fresh, unshared `Private` tail of `irp`.
    unsafe { priv_block.write(init_priv) };
    block.into_raw().cast::<IRP>()
}

/// NK's block behind `irp`, if `irp` is an IRP NK allocated that is
/// still the size it was allocated with: the pool knows.
///
/// # Safety
/// `irp` is a live IRP.
unsafe fn private(irp: *mut IRP) -> Option<*mut Private> {
    // SAFETY: per the contract.
    let size = usize::from(unsafe { (*irp).Size });
    match pool::info(irp.addr()) {
        Some((block, TAG_IRP)) if block >= size_of::<IRP>() + size_of::<Private>() => {
            let expected = block - size_of::<Private>();
            if size > expected {
                // driver inflated `IRP.Size` past the allocated IRP body;
                // report via verifier while still recovering NK's `Private` tail
                // from the trusted pool block size. (`size < expected` is valid
                // after a driver calls `IoInitializeIrp` with a smaller packet size.)
                debug::verify(format_args!(
                    "IRP {irp:p} Size exceeds allocation ({size} > {expected}); recovering private tail"
                ));
            }
            // SAFETY: the pool block is `block` bytes long, so `Private` sits
            // at `expected = block - size_of::<Private>()`.
            Some(unsafe { irp.cast::<u8>().add(expected).cast() })
        }
        _ => None,
    }
}

/// Say how many bytes the requestor's own buffer (`UserBuffer`) holds:
/// a driver that reports more than that as returned stops the system
/// instead of overrunning the buffer.
///
/// # Safety
/// `irp` came from [`alloc`] and has not been sent.
pub(crate) unsafe fn set_requestor_room(irp: *mut IRP, room: usize) {
    // SAFETY: `irp` is a live NK-allocated unsent IRP per caller contract.
    let Some(private) = (unsafe { private(irp) }) else {
        debug::bugcheck(format_args!("IRP {irp:p} is not one NK allocated"));
    };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).room = room };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).flags |= ROOM_KNOWN };
}

/// Have final completion leave `irp` allocated: the requestor frees it
/// once it has seen the completion, which the request's event tells it.
///
/// # Safety
/// `irp` came from [`alloc`] and has not been sent.
pub(crate) unsafe fn requestor_keeps(irp: *mut IRP) {
    // SAFETY: `irp` is a live NK-allocated unsent IRP per caller contract.
    let Some(private) = (unsafe { private(irp) }) else {
        debug::bugcheck(format_args!("IRP {irp:p} is not one NK allocated"));
    };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).flags |= REQUESTOR_KEEPS };
}

/// Link an NK-allocated `irp` onto its owning `Thread`'s intrusive `irp_list`
/// (`IRP.ThreadListEntry`), holding one OB reference on the thread until
/// [`untrack_irp`] unlinks it. Idempotent if `irp` is already linked.
///
/// # Safety
/// `irp` is a live IRP whose `Thread` field is null or a valid `Thread`.
unsafe fn enroll_thread_irp(irp: *mut IRP, sync_iosb: Option<(usize, bool)>) {
    // SAFETY: `irp` is a live IRP per caller contract.
    let Some(priv_block) = (unsafe { private(irp) }) else {
        return;
    };
    // SAFETY: `irp` is a live IRP per caller contract.
    let thread = unsafe { (*irp).Thread }.cast::<kcore::thread::Thread>();
    if thread.is_null() {
        return;
    }
    // SAFETY: non-null `thread` is a live `Thread` object per caller contract.
    if !unsafe {
        crate::object::object::is_object_of_type(thread.cast(), &crate::object::object::THREAD_TYPE)
    } {
        return;
    }
    if let Some((iosb, user_mode)) = sync_iosb {
        let mode_bits =
            SYNC_TRACKED | REQUESTOR_MODE_SET | if user_mode { REQUESTOR_IS_USER } else { 0 };
        // SAFETY: `priv_block` is NK's `Private` block for this unsent IRP.
        unsafe { (*priv_block).flags |= mode_bits };
        // SAFETY: `priv_block` is NK's `Private` block for this unsent IRP.
        unsafe { (*priv_block).caller_iosb = iosb };
    }
    // SAFETY: `tracked_thread` is an atomic field in `priv_block`.
    let claimed = unsafe {
        (*priv_block).tracked_thread.compare_exchange(
            core::ptr::null_mut(),
            thread,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    };
    if claimed.is_err() {
        return;
    }
    // SAFETY: `thread` was verified to be a live OB `THREAD_TYPE` object; transfer +1 ref to `tracked_thread`.
    let _ = unsafe { crate::object::object::ObRef::new(thread.cast()) }.into_raw();
    let entry = irp
        .wrapping_byte_add(core::mem::offset_of!(IRP, ThreadListEntry))
        .cast::<LIST_ENTRY>();
    // SAFETY: `thread` is pinned by the OB reference taken above.
    let thread_ref = unsafe { &*thread };
    thread_ref.with_irp_list(|head| {
        // SAFETY: `with_irp_list` holds `thread`'s IRP list lock and `entry` is unlinked.
        unsafe { list_insert_tail(head.as_ptr(), entry) };
    });
}

/// Capture NK's private completion targets (`user_buffer`, `user_iosb`, and a
/// referenced `target_process`) BEFORE handing `irp` to any driver so
/// driver mutations to `IRP.UserBuffer`, `IRP.UserIosb`, or `IRP.Thread`
/// cannot redirect user-mode completion copy-out.
///
/// # Safety
/// `irp` is an NK-allocated unsent IRP; `priv_block` is its `Private` block.
unsafe fn capture_user_targets(
    irp: *mut IRP,
    priv_block: *mut Private,
    deferred_iosb: Option<(
        Option<crate::syscall::capture::DeferredUserOut<IO_STATUS_BLOCK>>,
        *mut IO_STATUS_BLOCK,
    )>,
) {
    // SAFETY: per caller contract; exclusive ownership before driver dispatch.
    let user_buf_addr = unsafe { (*irp).UserBuffer.addr() };
    // SAFETY: `priv_block` is NK-private and uniquely owned before dispatch.
    let pb = unsafe { &mut *priv_block };
    if pb.target_process.is_none() {
        // Capture the current (possibly attached) process whose address space
        // owns the probed `UserBuffer` / `UserIosb`.
        pb.target_process = crate::process::process::active_address_space_ref();
    }
    // Capture the caller's output user buffer whenever NK recorded its room
    // (covers both buffered requests and NEITHER-I/O requests that a file
    // system or filter legitimately converts to buffered completion).
    pb.user_buffer = if pb.flags & ROOM_KNOWN != 0 {
        crate::memory::user::UserRange::new(user_buf_addr, pb.room)
    } else {
        None
    };
    pb.flags |= USER_BUF_CAPTURED;
    if let Some((deferred, raw_ptr)) = deferred_iosb {
        pb.user_iosb = deferred;
        pb.user_iosb_raw = raw_ptr;
        pb.flags |= USER_IOSB_CAPTURED;
    }
}

impl Private {
    /// Clear all NK-captured private requestor mode and user completion targets
    /// (dropping any held `target_process` reference).
    fn clear_targets(&mut self) {
        self.flags &= !(REQUESTOR_MODE_SET
            | REQUESTOR_IS_USER
            | USER_BUF_CAPTURED
            | USER_IOSB_CAPTURED
            | USER_IOSB_IS_USER);
        self.user_buffer = None;
        self.user_iosb = None;
        self.user_iosb_raw = core::ptr::null_mut();
        drop(self.target_process.take());
        drop(self.owned_mdl.take());
        drop(self.sync_status.take());
    }
}

/// Attach an NK-owned [`super::mdl::IoLockedMdl`] to an unsent NK-allocated IRP,
/// publishing its ABI pointer in `IRP.MdlAddress` while keeping pin ownership
/// in NK's `Private` block.
pub(crate) fn attach_locked_mdl(irp: &DrvIrp<'_>, locked: super::mdl::IoLockedMdl) {
    let raw = irp.as_ptr();
    // SAFETY: `irp` is a live unsent IRP; `locked` keeps the MDL alive until `take_owned_mdl`.
    unsafe { irp.set_mdl_address(locked.as_ptr()) };
    // SAFETY: `raw` is a live NK-allocated IRP.
    let Some(p) = (unsafe { private(raw) }) else {
        debug::bugcheck(format_args!(
            "attach_locked_mdl: IRP {raw:p} is not one NK allocated"
        ));
    };
    // SAFETY: `p` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*p).owned_mdl = Some(locked) };
}

/// Claim and remove any NK-owned [`super::mdl::IoLockedMdl`] attached to `irp`.
pub(super) fn take_owned_mdl(irp: &DrvIrp<'_>) -> Option<super::mdl::IoLockedMdl> {
    // SAFETY: `irp` is live.
    let p = unsafe { private(irp.as_ptr()) }?;
    // SAFETY: called on final completion or discard (single owner of `Private.owned_mdl`).
    unsafe { (*p).owned_mdl.take() }
}

/// Enroll a synchronous NK-allocated `irp` onto the current thread's intrusive
/// `irp_list` so `NtCancelSynchronousIoFile` and thread exit can cancel
/// it safely, record NK's minted requestor mode in `Private.flags`, and
/// capture NK's private user-mode completion targets before dispatch.
///
/// # Safety
/// `irp` came from [`alloc`], has its `Thread` bound, and has not been sent.
pub(crate) unsafe fn enroll_sync_irp(irp: *mut IRP, caller_iosb: usize, user_mode: bool) {
    // SAFETY: `irp` is a live NK-allocated unsent IRP with `Thread` bound.
    unsafe { enroll_thread_irp(irp, Some((caller_iosb, user_mode))) };
    if user_mode {
        // SAFETY: `irp` is a live NK-allocated unsent IRP.
        if let Some(priv_block) = unsafe { private(irp) } {
            // SAFETY: `irp` and `priv_block` are exclusively owned before dispatch.
            unsafe { capture_user_targets(irp, priv_block, None) };
        }
    }
}

/// Link an NK-allocated async `irp` onto `(*file).IrpList` (`Private.file_link`)
/// under `NkFileExt.irp_lock`, holding one OB reference on `file` until
/// [`untrack_irp`] unlinks it.
///
/// # Safety
/// `irp` is a live NK-allocated IRP; `file` is a live `FILE_OBJECT`.
unsafe fn enroll_file_irp(irp: *mut IRP, file: *mut FILE_OBJECT, caller_iosb: usize) {
    // SAFETY: `irp` is a live NK-allocated IRP per caller contract.
    let Some(priv_block) = (unsafe { private(irp) }) else {
        return;
    };
    // SAFETY: `file` is a live `FILE_OBJECT` per caller contract.
    let Some(file_ext) = (unsafe { super::file::ext_raw(file) }) else {
        return;
    };
    // SAFETY: `priv_block` is NK's trailing `Private` block for this unsent IRP.
    unsafe { (*priv_block).caller_iosb = caller_iosb };
    // SAFETY: `tracked_file` is an atomic field inside `priv_block`.
    let claimed = unsafe {
        (*priv_block).tracked_file.compare_exchange(
            core::ptr::null_mut(),
            file,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    };
    if claimed.is_err() {
        return;
    }
    // SAFETY: `file` is a live OB `FILE_OBJECT` per caller contract; transfer +1 ref to `tracked_file`.
    let _ =
        unsafe { crate::object::object::ObRef::<FILE_OBJECT>::new_typed(file) }.into_typed_raw();
    let head = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, IrpList))
        .cast::<LIST_ENTRY>();
    let link = priv_block
        .wrapping_byte_add(core::mem::offset_of!(Private, file_link))
        .cast::<LIST_ENTRY>();
    let _guard = file_ext.irp_lock.lock();
    // SAFETY: `file_ext.irp_lock` guards `(*file).IrpList` and `file_link` is unlinked.
    unsafe { list_insert_tail(head, link) };
}

/// Unlink `irp` from both its owning thread's `irp_list` and its `FILE_OBJECT`'s
/// `IrpList` (if linked), releasing the corresponding OB references. Must run
/// BEFORE `live_refs` drops to 0.
///
/// # Safety
/// `irp` is a live IRP.
/// Unlink `irp` from its owning thread's `irp_list` and file's `IrpList`,
/// dropping the tracked file reference and returning any tracked thread
/// reference to the caller so [`complete_request`] can keep `(*irp).Thread`
/// pinned across copy-out and APC delivery.
///
/// # Safety
/// `irp` must be a live IRP.
unsafe fn untrack_irp_keep_thread(irp: *mut IRP) -> Option<crate::object::object::ObRef> {
    // SAFETY: `irp` is a live IRP per caller contract.
    let priv_block = unsafe { private(irp) }?;
    // SAFETY: `tracked_thread` is an atomic field inside `priv_block`.
    let thread = unsafe {
        (*priv_block)
            .tracked_thread
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    };
    if !thread.is_null() {
        let entry = irp
            .wrapping_byte_add(core::mem::offset_of!(IRP, ThreadListEntry))
            .cast::<LIST_ENTRY>();
        // SAFETY: `thread` is kept live by the tracked OB reference claimed above.
        let thread_ref = unsafe { &*thread };
        thread_ref.with_irp_list(|_| {
            // SAFETY: `with_irp_list` holds `thread`'s IRP list lock.
            unsafe { list_remove(entry) };
        });
    }
    // SAFETY: `tracked_file` is an atomic field inside `priv_block`.
    let file = unsafe {
        (*priv_block)
            .tracked_file
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    };
    if !file.is_null() {
        // SAFETY: `file` is kept live by the tracked OB reference claimed above.
        if let Some(file_ext) = unsafe { super::file::ext_raw(file) } {
            let link = priv_block
                .wrapping_byte_add(core::mem::offset_of!(Private, file_link))
                .cast::<LIST_ENTRY>();
            let _guard = file_ext.irp_lock.lock();
            // SAFETY: `file_ext.irp_lock` guards `(*file).IrpList`.
            unsafe { list_remove(link) };
        }
        // SAFETY: adopts and drops the tracked OB reference claimed above.
        drop(unsafe { crate::object::object::ObRef::<FILE_OBJECT>::adopt_typed(file) });
    }
    if thread.is_null() {
        None
    } else {
        // SAFETY: transfers the tracked thread OB reference claimed above to an RAII `ObRef`.
        Some(unsafe { crate::object::object::ObRef::adopt(thread.cast()) })
    }
}

/// Unlink `irp` from its owning thread's `irp_list` and file's `IrpList`,
/// releasing both tracked references.
///
/// # Safety
/// `irp` must be a live IRP.
unsafe fn untrack_irp(irp: *mut IRP) {
    // SAFETY: `irp` is a live IRP per caller contract.
    drop(unsafe { untrack_irp_keep_thread(irp) });
}

/// Configure asynchronous completion ownership on an NK-allocated IRP:
/// `IopCompleteRequest` will signal `OriginalFileObject->Event` (when
/// `signal_file_event` is set and `FO_SKIP_SET_EVENT` is clear), write
/// `UserIosb` via fault-protected user copy when `user_iosb` is set,
/// post to `OriginalFileObject->CompletionContext` or queue `apc_routine`,
/// drop the owned `held_event` and `held_file` references, and release `irp`.
///
/// Also enrolls `irp` on both `(*irp->Thread).irp_list` (so thread exit
/// cancels pending async IRPs) and `(*held_file).IrpList` (for
/// `NtCancelIoFile` / `NtCancelIoFileEx`).
///
/// # Safety
/// `irp` came from [`alloc`] and has not been sent; ownership of one
/// reference on each non-null `held_file` / `held_event` passes to `irp`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn set_async_completion(
    irp: *mut IRP,
    held_file: *mut FILE_OBJECT,
    held_event: *mut u8,
    signal_file_event: bool,
    user_iosb: bool,
    deferred_iosb: Option<crate::syscall::capture::DeferredUserOut<IO_STATUS_BLOCK>>,
    apc_routine: usize,
    apc_context: usize,
    user_event_raw: usize,
    sync_status: Option<pool::PoolArc<kcore::spinlock::SpinLock<NTSTATUS>>>,
) {
    // SAFETY: `irp` came from `alloc` and is exclusively owned before send.
    let Some(private) = (unsafe { private(irp) }) else {
        debug::bugcheck(format_args!("IRP {irp:p} is not one NK allocated"));
    };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).sync_status = sync_status };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).held_file = held_file };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).held_event = held_event };
    // SAFETY: `irp` is a live unsent IRP per caller contract.
    let irp_thread = unsafe { (*irp).Thread }.cast::<u8>();
    if !irp_thread.is_null() {
        // SAFETY: `irp_thread` is the live issuing `Thread` object bound to `irp`; transfer +1 ref to `held_thread`.
        let held_raw = unsafe { crate::object::object::ObRef::new(irp_thread) }.into_raw();
        // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
        unsafe { (*private).held_thread = held_raw };
    }
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).apc_routine = apc_routine };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).apc_context = apc_context };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).user_event_raw = user_event_raw };
    // SAFETY: `live_refs` is an atomic field inside `private`.
    unsafe { (*private).live_refs.store(1, Ordering::Release) };
    let extra_flags = ASYNC_COMPLETION
        | REQUESTOR_MODE_SET
        | if signal_file_event {
            SIGNAL_FILE_EVENT
        } else {
            0
        }
        | if user_iosb {
            USER_IOSB_IS_USER | REQUESTOR_IS_USER
        } else {
            0
        };
    // SAFETY: `private` is NK's trailing `Private` block, exclusively owned before send.
    unsafe { (*private).flags |= extra_flags };
    // SAFETY: `irp` is a live unsent IRP per caller contract.
    let raw_user_iosb = unsafe { (*irp).UserIosb };
    if user_iosb {
        // SAFETY: `irp` and `private` are exclusively owned before driver dispatch.
        unsafe { capture_user_targets(irp, private, Some((deferred_iosb, raw_user_iosb))) };
    }
    // SAFETY: `irp` is a live unsent IRP with `Thread` bound.
    unsafe { enroll_thread_irp(irp, None) };
    if !held_file.is_null() {
        // SAFETY: `irp` is live and `held_file` is a referenced live `FILE_OBJECT`.
        unsafe { enroll_file_irp(irp, held_file, raw_user_iosb.addr()) };
    }
}

/// Drop one lifetime reference on an NK-allocated IRP, freeing it when the last
/// reference (owner/completion + any concurrent cancellers) releases.
///
/// # Safety
/// `irp` is a live NK-allocated IRP whose `live_refs` was previously incremented.
unsafe fn release_irp_ref(irp: *mut IRP) {
    // SAFETY: `irp` is a live NK-allocated IRP per caller contract.
    let priv_opt = unsafe { private(irp) };
    let should_free = match priv_opt {
        Some(p) => {
            // SAFETY: `live_refs` is an atomic field inside `p`.
            let prev = unsafe { (*p).live_refs.fetch_sub(1, Ordering::AcqRel) };
            prev == 1
        }
        None => true,
    };
    if should_free {
        // SAFETY: last reference dropped.
        unsafe { free_now(irp) };
    }
}

/// Stack-backed collector for pinned IRPs to cancel after dropping list locks
/// (avoids heap allocation in the common <=16 IRP case).
struct CancelBatch {
    inline: [*mut IRP; 16],
    inline_len: usize,
    overflow: Vec<*mut IRP>,
}

impl CancelBatch {
    fn new() -> Self {
        Self {
            inline: [core::ptr::null_mut(); 16],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    /// Pin `irp`'s `live_refs` and record it if still alive (`live_refs > 0`).
    ///
    /// # Safety
    /// Caller holds the list lock keeping `irp` alive until `live_refs` bumps.
    unsafe fn pin(&mut self, irp: *mut IRP) {
        // SAFETY: caller holds the list lock keeping `irp` alive.
        let pinned = if let Some(p) = unsafe { private(irp) } {
            // SAFETY: `live_refs` is an atomic field inside `p`.
            unsafe {
                (*p).live_refs
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        (n > 0).then(|| n + 1)
                    })
            }
            .is_ok()
        } else {
            false
        };
        if !pinned {
            return;
        }
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = irp;
            self.inline_len += 1;
        } else if self.overflow.try_reserve(1).is_ok() {
            self.overflow.push(irp);
        } else {
            // SAFETY: could not store pointer; drop the pin we just took.
            unsafe { release_irp_ref(irp) };
        }
    }

    /// Cancel every pinned IRP and release its temporary pin. Returns how many
    /// `IoCancelIrp` calls succeeded.
    fn cancel_all(self) -> usize {
        let mut cancelled = 0usize;
        for &irp in &self.inline[..self.inline_len] {
            // SAFETY: `live_refs` pin keeps `irp` alive across `cancel_irp`.
            if unsafe { cancel_irp(irp) } {
                cancelled += 1;
            }
            // SAFETY: releasing the temporary `live_refs` pin taken in `pin`.
            unsafe { release_irp_ref(irp) };
        }
        for irp in self.overflow {
            // SAFETY: `live_refs` pin keeps `irp` alive across `cancel_irp`.
            if unsafe { cancel_irp(irp) } {
                cancelled += 1;
            }
            // SAFETY: releasing the temporary `live_refs` pin taken in `pin`.
            unsafe { release_irp_ref(irp) };
        }
        cancelled
    }
}

/// Cancel in-flight asynchronous IRPs matching `file` (and optionally `thread`
/// and/or `user_iosb`). Returns the number of IRPs cancelled.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub(crate) unsafe fn cancel_async_irps(
    file: *mut FILE_OBJECT,
    thread_filter: Option<usize>,
    iosb_filter: Option<usize>,
) -> usize {
    // SAFETY: `file` is a live `FILE_OBJECT` per caller contract.
    let Some(file_ext) = (unsafe { super::file::ext_raw(file) }) else {
        return 0;
    };
    let mut batch = CancelBatch::new();
    {
        let _guard = file_ext.irp_lock.lock();
        let head = file
            .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, IrpList))
            .cast::<LIST_ENTRY>();
        // SAFETY: `file` is live and `irp_lock` guards `(*file).IrpList`.
        let mut at = unsafe { (*head).Flink };
        while !at.is_null() && at != head {
            let p = at
                .cast::<u8>()
                .wrapping_sub(core::mem::offset_of!(Private, file_link))
                .cast::<Private>();
            // SAFETY: `p` is a live `Private` node on `IrpList` guarded by `irp_lock`.
            let irp = unsafe { (*p).irp_self };
            let matches_thread = thread_filter.is_none_or(|t| {
                // SAFETY: `irp` is kept live on `IrpList` under `irp_lock`.
                unsafe { (*irp).Thread }.addr() == t
            });
            let matches_iosb = iosb_filter.is_none_or(|iosb| {
                // SAFETY: `p` is kept live on `IrpList` under `irp_lock`.
                let cur = unsafe { (*p).caller_iosb };
                cur == iosb
            });
            if matches_thread && matches_iosb {
                // SAFETY: `irp_lock` keeps `irp` alive until `batch.pin` bumps `live_refs`.
                unsafe { batch.pin(irp) };
            }
            // SAFETY: `at` is a live list node guarded by `irp_lock`.
            at = unsafe { (*at).Flink };
        }
    }
    batch.cancel_all()
}

/// Cancel in-flight synchronous IRPs belonging to `thread` (optionally filtered
/// by `caller_iosb`), implementing `NtCancelSynchronousIoFile`. Returns
/// the number of IRPs cancelled.
///
/// # Safety
/// `thread` is a live `Thread` object.
pub(crate) unsafe fn cancel_synchronous_irps(
    thread: *mut kcore::thread::Thread,
    iosb_filter: Option<usize>,
) -> usize {
    if thread.is_null() {
        return 0;
    }
    let mut batch = CancelBatch::new();
    // SAFETY: `thread` is a live `Thread` object per caller contract.
    let thread_ref = unsafe { &*thread };
    thread_ref.with_irp_list(|head| {
        let head = head.as_ptr();
        // SAFETY: `with_irp_list` guards `thread`'s `irp_list`.
        let mut at = unsafe { (*head).Flink };
        while !at.is_null() && at != head {
            let irp = at
                .cast::<u8>()
                .wrapping_sub(core::mem::offset_of!(IRP, ThreadListEntry))
                .cast::<IRP>();
            // SAFETY: `irp` is kept live on `thread`'s `irp_list` under the list lock.
            if let Some(p) = unsafe { private(irp) } {
                // SAFETY: `p` is NK's `Private` block for `irp`, kept live under the list lock.
                let is_sync = unsafe { (*p).flags } & SYNC_TRACKED != 0;
                let matches_iosb = iosb_filter.is_none_or(|iosb| {
                    // SAFETY: `p` is kept live under the list lock.
                    let cur = unsafe { (*p).caller_iosb };
                    cur == iosb
                });
                if is_sync && matches_iosb {
                    // SAFETY: list lock keeps `irp` alive until `batch.pin` bumps `live_refs`.
                    unsafe { batch.pin(irp) };
                }
            }
            // SAFETY: `at` is a live list node guarded by `with_irp_list`.
            at = unsafe { (*at).Flink };
        }
    });
    batch.cancel_all()
}

/// Send `irp` to the driver that owns `device`: what `IofCallDriver` does.
/// Returns the dispatch routine's status. `guard` is what the caller
/// owes if an exception unwinds the dispatch routine.
///
/// # Safety
/// `device` must be a live device object and `irp` a live IRP whose next
/// stack location has been set up.
pub(crate) unsafe fn call_driver(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
    guard: &Guard,
) -> NTSTATUS {
    // SAFETY: `irp` is a live `IRP` per caller contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(location) = view.step_to_next_location() else {
        debug::bugcheck(format_args!(
            "IoCallDriver: IRP {irp:p} has no stack location left"
        ));
    };
    let dev_slot = location
        .as_ptr()
        .wrapping_byte_add(core::mem::offset_of!(IO_STACK_LOCATION, DeviceObject))
        .cast::<*mut DEVICE_OBJECT>();
    // SAFETY: `location` is the active `IO_STACK_LOCATION` stepped onto above.
    unsafe { dev_slot.write(device) };
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let driver = unsafe { (*device).DriverObject };
    let major = usize::from(location.major_function());
    if major > IRP_MJ_MAXIMUM_FUNCTION {
        debug::bugcheck(format_args!(
            "IoCallDriver: invalid major function {major:#x}"
        ));
    }
    // Read the slot via raw pointer arithmetic without forming a shared
    // slice over driver-writable `DRIVER_OBJECT.MajorFunction`.
    let dispatch_slot = driver
        .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, MajorFunction))
        .cast::<DriverFn<DRIVER_DISPATCH>>()
        .wrapping_add(major);
    // SAFETY: `driver` is live and `major <= IRP_MJ_MAXIMUM_FUNCTION` lies within `MajorFunction`.
    let dispatch = unsafe { dispatch_slot.read() };
    // SAFETY: `driver::load` fills every dispatch slot with a valid `DRIVER_DISPATCH` routine.
    match unsafe { dispatch.call((device, irp), guard) } {
        Some(status) => status,
        None => debug::bugcheck(format_args!(
            "IoCallDriver: no dispatch routine for major function {major:#x}"
        )),
    }
}

/// The dispatch routine every driver starts with for every request type:
/// fail the request as invalid for the device. Plug and Play and power
/// requests are no exception: the pinned kernel fills a new driver
/// object's whole table with one routine, which completes the request
/// with this status whatever its major function.
///
/// # Safety
/// `irp` must be a live IRP being dispatched.
pub(crate) unsafe extern "C" fn invalid_device_request(
    _device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    // SAFETY: `irp` is a live IRP being dispatched per caller contract.
    unsafe { (*irp).IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST };
    // SAFETY: `irp` is a live uncompleted IRP owned by this dispatch routine.
    unsafe { complete(irp, 0) };
    STATUS_INVALID_DEVICE_REQUEST
}

/// [`IoAllocateIrpEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirpex):
/// allocate an IRP with `stack_size` locations for `device_object`, adding an
/// extra stack location when `DO_DEVICE_IRP_REQUIRES_EXTENSION` (`0x0800_0000`)
/// is set. `_charge_quota` is ignored (NK does not enforce pool quota).
///
/// # Safety
/// `device_object` is null or a live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoAllocateIrpEx(
    device_object: *mut DEVICE_OBJECT,
    stack_size: i8,
    _charge_quota: u8,
) -> *mut IRP {
    if !(1..i8::MAX).contains(&stack_size) {
        return core::ptr::null_mut();
    }
    let mut needed = stack_size;
    let needs_ext = if device_object.is_null() {
        false
    } else if device_object.addr() == usize::MAX {
        // Windows 10 `IoAllocateIrpEx` accepts `(PDEVICE_OBJECT)-1` as a
        // sentinel requesting an IRP extension without a target device object.
        true
    } else {
        // SAFETY: `device_object` is non-null, non-sentinel, and live per caller contract.
        unsafe { (*device_object).Flags.load(Ordering::Acquire) & 0x0800_0000 != 0 }
    };
    if needs_ext {
        let Some(inc) = needed.checked_add(1).filter(|&n| n < i8::MAX) else {
            return core::ptr::null_mut();
        };
        needed = inc;
    }
    alloc(needed)
}

/// Context for a completion routine installed by [`IoSetCompletionRoutineEx`].
///
/// Owns the OB reference on `device` and the driver unload pin taken in
/// [`IoSetCompletionRoutineEx`], releasing both automatically on `Drop`
/// (including across SEH unwinds via [`seh::drop_on_unwind`]).
struct CompletionEx {
    _device: crate::object::object::ObRef<DEVICE_OBJECT>,
    driver: *mut DRIVER_OBJECT,
    pinned: bool,
    routine: IO_COMPLETION_ROUTINE,
    context: *mut core::ffi::c_void,
    control: u8,
}

impl Drop for CompletionEx {
    fn drop(&mut self) {
        if self.pinned {
            super::driver::unpin_completion(self.driver.addr());
        }
    }
}

const TAG_COMPLETION_EX: u32 = u32::from_le_bytes(*b"IoCp");

/// Trampoline invoked on every IRP completion for [`IoSetCompletionRoutineEx`]:
/// reclaims the `PoolBox<CompletionEx>` wrapper and keeps its device reference
/// and driver unload pin live across the driver's completion routine via
/// [`seh::drop_on_unwind`] so the image cannot unload while its completion
/// routine executes or while the IRP is pending.
///
/// # Safety
/// Called by `IofCompleteRequest` with `context` from `IoSetCompletionRoutineEx`.
unsafe extern "C" fn completion_ex_trampoline(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    let raw = context.cast::<CompletionEx>();
    // SAFETY: allocated via `PoolBox::try_new` in `IoSetCompletionRoutineEx` and
    // detached from the stack location before this trampoline runs.
    let saved = unsafe { pool::PoolBox::<CompletionEx>::from_raw(raw) };
    seh::drop_on_unwind(saved, |saved| {
        // SAFETY: `irp` is live during completion.
        let status = unsafe { (*irp).IoStatus.Status };
        // SAFETY: `irp` is live during completion; `Cancel` is atomic.
        let cancelled = unsafe { (*irp).Cancel.load(Ordering::Acquire) } != 0;
        let wanted = completion_routine_wanted(saved.control, status, cancelled);
        if wanted {
            // SAFETY: `saved.device` and `saved.driver` are pinned by `saved`; `saved.routine` was registered by the driver.
            let raw = unsafe {
                seh::call(
                    saved.routine as *const () as usize,
                    [device.addr(), irp.addr(), saved.context.addr(), 0],
                    &Guard::Nothing,
                )
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
            )]
            let lo = raw as u32;
            lo.cast_signed()
        } else {
            // SAFETY: `irp` is live during completion.
            let pending = unsafe { (*irp).PendingReturned };
            // SAFETY: `irp` is live during completion.
            let cur_loc = unsafe { (*irp).CurrentLocation };
            // SAFETY: `irp` is live during completion.
            let stack_count = unsafe { (*irp).StackCount };
            if pending != 0 && cur_loc <= stack_count {
                // SAFETY: `CurrentLocation <= StackCount` guarantees `CurrentStackLocation` is in-bounds.
                let cur_stack = unsafe { (*irp).CurrentStackLocation };
                // SAFETY: `cur_stack` is a live `IO_STACK_LOCATION` within `irp`.
                unsafe { (*cur_stack).Control |= SL_PENDING_RETURNED };
            }
            STATUS_SUCCESS
        }
    })
}

/// Release any [`CompletionEx`] wrapper, device reference, and driver unload
/// pin installed on stack location `loc`.
fn release_completion_ex_at(loc: &StackLoc<'_>) {
    if loc.completion_routine() == DriverFn::some(completion_ex_trampoline as IO_COMPLETION_ROUTINE)
        && !loc.context().is_null()
    {
        let raw = loc.context().cast::<CompletionEx>();
        loc.clear_completion();
        // SAFETY: `raw` was allocated via `PoolBox::try_new` in
        // `IoSetCompletionRoutineEx` and just detached by `clear_completion`.
        drop(unsafe { pool::PoolBox::<CompletionEx>::from_raw(raw) });
    }
}

/// Release every uncompleted [`CompletionEx`] wrapper attached to `irp` so
/// freeing or reusing an IRP that was never completed never leaks its pool
/// block, device reference, or driver unload pin.
fn release_all_completion_ex(irp: &DrvIrp<'_>) {
    let count = usize::try_from(irp.stack_count()).unwrap_or(0);
    let base = irp.as_ptr().wrapping_add(1).cast::<IO_STACK_LOCATION>();
    for i in 0..count {
        let slot = base.wrapping_add(i);
        // SAFETY: `i < count` lies within the IRP's trailing stack location array.
        let loc = unsafe { StackLoc::from_raw(slot) };
        release_completion_ex_at(&loc);
    }
}

/// [`IoSetCompletionRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetcompletionroutineex):
/// install a completion routine on the next stack location of `irp`, holding a
/// reference on `device` and pinning its driver image against unload until the
/// completion trampoline returns.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`; `irp` is a live `IRP` with a next stack
/// location available.
pub(crate) unsafe extern "C" fn IoSetCompletionRoutineEx(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
    completion_routine: Option<IO_COMPLETION_ROUTINE>,
    context: *mut core::ffi::c_void,
    invoke_on_success: u8,
    invoke_on_error: u8,
    invoke_on_cancel: u8,
) -> NTSTATUS {
    let Some(routine) = completion_routine else {
        return STATUS_INVALID_PARAMETER;
    };
    if device.is_null() || irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `irp` is a live `IRP` per caller contract.
    let irp_view = unsafe { DrvIrp::from_driver(irp) };
    let Some(next) = irp_view.next_location() else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut control = 0u8;
    if invoke_on_success != 0 {
        control |= SL_INVOKE_ON_SUCCESS;
    }
    if invoke_on_error != 0 {
        control |= SL_INVOKE_ON_ERROR;
    }
    if invoke_on_cancel != 0 {
        control |= SL_INVOKE_ON_CANCEL;
    }
    // SAFETY: `device` is a live `DEVICE_OBJECT` per caller contract.
    let driver = unsafe { (*device).DriverObject };
    // SAFETY: `device` is a live OB `DEVICE_TYPE` object per caller contract.
    let dev_ref = unsafe { crate::object::object::ObRef::<DEVICE_OBJECT>::new_typed(device) };
    let pinned = super::driver::pin_completion(driver.addr());
    let Ok(block) = pool::PoolBox::try_new(
        TAG_COMPLETION_EX,
        CompletionEx {
            _device: dev_ref,
            driver,
            pinned,
            routine,
            context,
            control,
        },
    ) else {
        // `PoolBox::try_new` drops the moved `CompletionEx` value on OOM,
        // releasing both `_device` and the driver completion pin via `Drop`.
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    release_completion_ex_at(&next);
    let block = block.into_raw();
    // Always invoke the trampoline so the wrapper, device reference, and
    // driver unload pin are released even when the caller's condition does
    // not match.
    // SAFETY: `block` stays live in pool until `completion_ex_trampoline` or `release_completion_ex_at` frees it.
    unsafe {
        next.set_completion_routine(
            DriverFn::some(completion_ex_trampoline),
            block.cast(),
            SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL,
        );
    }
    STATUS_SUCCESS
}

/// `IofCompleteRequest` (`IoCompleteRequest`): the driver is done with
/// the IRP. Runs completion routines of the drivers above it, then
/// finishes the request and frees the IRP.
///
/// # Safety
/// `irp` must be a live IRP that the caller owns and has not completed.
/// Complete `irp`, unwinding completion routines above the current stack
/// location and finishing/freeing the IRP.
///
/// # Safety
/// `irp` must be a live IRP that the caller owns and has not completed.
pub(crate) unsafe fn complete(irp: *mut IRP, priority_boost: i8) {
    // SAFETY: caller guarantees `irp` is a live uncompleted IRP when non-null.
    if irp.is_null() || unsafe { (*irp).Type } != IO_TYPE_IRP {
        debug::bugcheck(format_args!("IoCompleteRequest: {irp:p} is not an IRP"));
    }
    // SAFETY: `irp` is a live `IRP` validated above.
    let stack_count = unsafe { (*irp).StackCount };
    let top = stack_count + 1;
    // SAFETY: `irp` is a live `IRP`.
    let mut cur_loc = unsafe { (*irp).CurrentLocation };
    if cur_loc > top {
        debug::bugcheck(format_args!(
            "MULTIPLE_IRP_COMPLETE_REQUESTS: IRP {irp:p} completed twice"
        ));
    }
    // SAFETY: `irp` is a live `IRP`.
    if unsafe { (*irp).IoStatus.Status } == STATUS_PENDING {
        debug::bugcheck(format_args!(
            "IoCompleteRequest: IRP {irp:p} completed with STATUS_PENDING"
        ));
    }
    // SAFETY: `irp` is a live `IRP`; `CancelRoutine` is atomic.
    let cancel_routine = unsafe { (*irp).CancelRoutine.load(Ordering::Acquire) };
    if !cancel_routine.is_null() {
        debug::bugcheck(format_args!(
            "CANCEL_STATE_IN_COMPLETED_IRP: IRP {irp:p} still has CancelRoutine {cancel_routine:p}"
        ));
    }

    // Unwind the stack: each location's completion routine may run.
    // SAFETY: `irp` is a live `IRP`.
    let mut location = unsafe { (*irp).CurrentStackLocation };
    cur_loc += 1;
    // SAFETY: `irp` is uniquely owned by completion.
    unsafe { (*irp).CurrentLocation = cur_loc };
    let mut cur_stack = location.wrapping_add(1);
    // SAFETY: `irp` is uniquely owned by completion.
    unsafe { (*irp).CurrentStackLocation = cur_stack };
    while cur_loc <= top {
        // SAFETY: `location` is a valid `IO_STACK_LOCATION` slot within `irp`.
        let loc_view = unsafe { StackLoc::from_raw(location) };
        let control = loc_view.control();
        let pending_bit = control & SL_PENDING_RETURNED;
        // SAFETY: `irp` is uniquely owned by completion.
        unsafe { (*irp).PendingReturned = pending_bit };
        // SAFETY: `irp` is uniquely owned by completion.
        let status = unsafe { (*irp).IoStatus.Status };
        // SAFETY: `irp` is live; `Cancel` is atomic.
        let cancelled = unsafe { (*irp).Cancel.load(Ordering::Acquire) } != 0;
        let wanted = completion_routine_wanted(control, status, cancelled);
        let (routine, context) = (loc_view.completion_routine(), loc_view.context());
        // Match Windows `IopfCompleteRequest`: clear MinorFunction, Flags,
        // Control (except SL_ERROR_RETURNED = 0x02), Parameters[0..3],
        // FileObject, CompletionRoutine, and Context, while preserving
        // MajorFunction (drivers such as `kbdclass.sys` reuse the
        // completing stack location's MajorFunction after returning
        // STATUS_MORE_PROCESSING_REQUIRED).
        loc_view.clear_for_completion(control & 0x02);
        if wanted && routine.is_some() {
            // The routine is told the device of the location above.
            let device = if cur_loc == top {
                core::ptr::null_mut()
            } else {
                // SAFETY: `cur_loc < top` guarantees `cur_stack` lies within `irp`'s stack array.
                unsafe { (*cur_stack).DeviceObject }
            };
            // Nothing is held across the routine: an unwind
            // through it leaves the IRP as the routine left it.
            // SAFETY: `routine` is the driver's registered completion callback for this stack slot.
            if unsafe { routine.call((device, irp, context), &Guard::Nothing) }
                == Some(STATUS_MORE_PROCESSING_REQUIRED)
            {
                return; // the routine took the IRP back
            }
            // Re-read stack cursor and pending flag in case the completion routine mutated them.
            // SAFETY: `irp` is still live after the completion routine returned `STATUS_CONTINUE_COMPLETION`.
            cur_loc = unsafe { (*irp).CurrentLocation };
            // SAFETY: `irp` is still live after the completion routine returned.
            cur_stack = unsafe { (*irp).CurrentStackLocation };
        } else {
            // SAFETY: `irp` is uniquely owned by completion.
            let pending = unsafe { (*irp).PendingReturned };
            // SAFETY: `irp` is uniquely owned by completion.
            let count = unsafe { (*irp).StackCount };
            if pending != 0 && cur_loc <= count {
                // SAFETY: `cur_loc <= StackCount` guarantees `cur_stack` lies within `irp`'s stack array.
                unsafe { (*cur_stack).Control |= SL_PENDING_RETURNED };
            }
        }
        location = location.wrapping_add(1);
        cur_loc += 1;
        // SAFETY: `irp` is uniquely owned by completion.
        unsafe { (*irp).CurrentLocation = cur_loc };
        cur_stack = cur_stack.wrapping_add(1);
        // SAFETY: `irp` is uniquely owned by completion.
        unsafe { (*irp).CurrentStackLocation = cur_stack };
    }
    // SAFETY: all stack locations have unwound and `irp` is uniquely owned by final completion.
    let completing = unsafe { CompletingIrp::from_raw(irp) };
    finish(completing, priority_boost);
}

/// `IofCompleteRequest` (`IoCompleteRequest`): the driver is done with
/// the IRP. Runs completion routines of the drivers above it, then
/// finishes the request and frees the IRP.
///
/// # Safety
/// `irp` must be a live IRP that the caller owns and has not completed.
#[deprecated(note = "NT export shim; interior code must call `io::irp::complete`")]
pub(crate) unsafe extern "C" fn IofCompleteRequest(irp: *mut IRP, priority_boost: i8) {
    // SAFETY: per the contract.
    unsafe { complete(irp, priority_boost) };
}

/// Special kernel APC routine (`IopCompleteRequest`): finishes `irp` in the
/// requesting thread's context at `APC_LEVEL`.
///
/// # Safety
/// Called by `ke::apc` with `system_argument1` holding the completing `*mut IRP`.
unsafe extern "C" fn iop_complete_request(
    _apc: *mut nk_ntabi::ke::KAPC,
    _normal_routine: *mut DriverFn<nk_ntabi::ke::PKNORMAL_ROUTINE>,
    _normal_context: *mut *mut core::ffi::c_void,
    system_argument1: *mut *mut core::ffi::c_void,
    _system_argument2: *mut *mut core::ffi::c_void,
) {
    // SAFETY: `ke::apc` passes a valid pointer to `system_argument1`.
    let raw_irp = unsafe { *system_argument1 }.cast::<IRP>();
    // SAFETY: `finish` queued this APC with the live unwound IRP pointer in arg1.
    let irp = unsafe { CompletingIrp::from_raw(raw_irp) };
    complete_request(irp);
}

/// Rundown routine for an `IopCompleteRequest` APC whose target thread exited
/// before delivery: releases buffers, MDLs, held references, and frees `irp`.
///
/// # Safety
/// Called by `ke::apc::rundown` with `apc` inside a live `Private` block.
unsafe extern "C" fn iop_complete_rundown(apc: *mut nk_ntabi::ke::KAPC) {
    // SAFETY: `apc` lies inside the completing IRP's live `Private` block.
    let raw_irp = unsafe { (*apc).NormalContext }.cast::<IRP>();
    // SAFETY: `finish` stored the unwound IRP pointer in `NormalContext`.
    let irp = unsafe { CompletingIrp::from_raw(raw_irp) };
    complete_request(irp);
}

/// Worker trampoline used when `finish` is invoked at `>= DISPATCH_LEVEL` and
/// no special kernel APC can be queued to the owning thread (threadless or
/// already-exited thread). Uses the `WORK_QUEUE_ITEM` embedded inside
/// `Private.deferred` with zero heap allocation.
///
/// # Safety
/// `ctx` is the live `*mut IRP` whose `Private.deferred.work_item` was queued
/// by `finish`.
unsafe extern "C" fn deferred_complete_worker(ctx: *mut core::ffi::c_void) {
    // SAFETY: per the contract; finishes `irp` at `PASSIVE_LEVEL`.
    let irp = unsafe { CompletingIrp::from_raw(ctx.cast::<IRP>()) };
    complete_request(irp);
}

/// Final completion: associated and synchronous paging requests finish inline,
/// as do threadless or non-pended `IRP_DEFER_IO_COMPLETION` requests when at
/// `<= APC_LEVEL`. Every other NK-allocated IRP with an owning thread queues
/// `IopCompleteRequest` as a special kernel APC to `irp->Thread` so
/// `UserBuffer` / `UserIosb` copy-out runs in the requesting thread's address
/// space at `APC_LEVEL`; if called at `>= DISPATCH_LEVEL` without an owning
/// thread (or after the thread exited), completion is deferred via the
/// `WORK_QUEUE_ITEM` embedded in `Private.deferred` (zero `DISPATCH_LEVEL`
/// allocation).
fn finish(irp: CompletingIrp, priority_boost: i8) {
    let irp = match complete_associated(irp) {
        Ok(()) => return,
        Err(irp) => irp,
    };
    let irp = match complete_paging(irp) {
        Ok(()) => return,
        Err(irp) => irp,
    };
    let raw_irp = irp.as_ptr();
    let view = irp.as_view();
    let thread = view.thread().cast::<kcore::thread::Thread>();
    let flags = view.flags();
    let pending_returned = view.pending_returned();
    let apc_env = view.apc_environment().cast_unsigned();
    let irql = kcore::irql::current();
    let at_dispatch = irql >= nk_ntabi::pcr::DISPATCH_LEVEL;
    // SAFETY: `irp` is uniquely owned by final completion.
    let priv_opt = unsafe { private(raw_irp) };
    if let Some(priv_block) = priv_opt {
        // SAFETY: `priv_block` is NK's trailing `Private` block for this completing IRP.
        unsafe { (*priv_block).priority_boost = priority_boost };
    }
    // A synchronous kernel-mode request (`PendingReturned == 0`,
    // `RequestorMode == KERNEL_MODE`, no user IOSB / async completion /
    // completion APC) only touches non-paged kernel memory, pool, MDLs,
    // and `KeSetEvent`, all of which are valid at `<= DISPATCH_LEVEL` on
    // any CPU. Completing it inline guarantees `UserIosb`, buffered
    // output, and `UserEvent` are updated before `IoCallDriver` returns
    // even if the driver completed under a spinlock, inside a guarded
    // region, while attached (`KeStackAttachProcess`), or from another
    // CPU — preventing callers that do not wait on non-pending returns
    // from popping stack-resident `KEVENT` / `IO_STATUS_BLOCK` before a
    // deferred `IopCompleteRequest` APC runs.
    // SAFETY: `raw_irp` is a live completing IRP.
    let is_kernel_req = unsafe { requestor_mode(raw_irp) }.is_kernel();
    let priv_sync_ok = priv_opt.is_none_or(|p| {
        // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
        let p_flags = unsafe { (*p).flags };
        // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
        let p_apc = unsafe { (*p).apc_routine };
        (p_flags & (USER_IOSB_IS_USER | ASYNC_COMPLETION)) == 0 && p_apc == 0
    });
    let kernel_sync_inline = pending_returned == 0 && is_kernel_req && priv_sync_ok;
    let deferred_inline =
        !at_dispatch && flags & IRP_DEFER_IO_COMPLETION != 0 && pending_returned == 0;
    let same_thread_blocked = !at_dispatch
        && !thread.is_null()
        && pending_returned == 0
        && thread.addr() == kcore::thread::current_id()
        && {
            if irql == nk_ntabi::pcr::APC_LEVEL {
                true
            } else {
                // SAFETY: `thread` equals the current running thread.
                let blocked = unsafe { kcore::apc::special_apcs_blocked(thread) };
                // SAFETY: `thread` equals the current running thread.
                let cur_env = unsafe { kcore::apc::current_environment(thread) };
                blocked || apc_env != cur_env
            }
        };
    if !thread.is_null()
        && !kernel_sync_inline
        && !deferred_inline
        && !same_thread_blocked
        && let Some(priv_block) = priv_opt
    {
        let apc = priv_block
            .wrapping_byte_add(core::mem::offset_of!(Private, deferred))
            .cast::<nk_ntabi::ke::KAPC>();
        // SAFETY: `apc` is the exclusive embedded `KAPC` slot inside `priv_block` and `thread` is live.
        unsafe {
            kcore::apc::initialize_apc(
                apc,
                thread,
                u32::from(apc_env),
                Some(iop_complete_request),
                Some(iop_complete_rundown),
                None,
                crate::syscall::capture::PreviousMode::Kernel,
                raw_irp.cast(),
            );
        }
        // SAFETY: `apc` was initialized above and `raw_irp` stays live until the APC runs or runs down.
        let queued = unsafe {
            kcore::apc::insert_queue_apc(
                apc,
                raw_irp.cast(),
                core::ptr::null_mut(),
                i32::from(priority_boost),
            )
        };
        if queued {
            irp.leave_for_requestor();
            return;
        }
    }
    if at_dispatch
        && !kernel_sync_inline
        && let Some(priv_block) = priv_opt
    {
        // Never run Stage 2 `complete_request` (paged user copy-out, passive
        // handles/objects) inline at DISPATCH_LEVEL, and never allocate
        // from the pool here: reuse the embedded `WORK_QUEUE_ITEM` slot.
        let item = priv_block
            .wrapping_byte_add(core::mem::offset_of!(Private, deferred))
            .cast::<nk_ntabi::ex::WORK_QUEUE_ITEM>();
        // SAFETY: `item` is the exclusive embedded `WORK_QUEUE_ITEM` slot inside `priv_block`.
        unsafe { item.write_bytes(0, 1) };
        // SAFETY: `item` is exclusively owned inside `priv_block`.
        unsafe { (*item).WorkerRoutine = DriverFn::some(deferred_complete_worker) };
        // SAFETY: `item` is exclusively owned inside `priv_block`.
        unsafe { (*item).Parameter = raw_irp.cast() };
        // SAFETY: `item` is initialized and `priv_block` stays live until `deferred_complete_worker` runs.
        unsafe {
            crate::executive::work::queue_raw(item, 1 /* DelayedWorkQueue */)
        };
        irp.leave_for_requestor();
        return;
    }
    complete_request(irp);
}

/// Bind `irp` to the current thread and its active APC environment
/// (`KTHREAD.ApcStateIndex`), matching Windows' `IoBuild*Request` /
/// `IopAllocateIrpExReturn`.
///
/// # Safety
/// `irp` is a live IRP.
pub(crate) unsafe fn bind_current_thread(irp: *mut IRP) {
    let me = kcore::thread::CurrentThread::current().ptr();
    // SAFETY: `irp` is a live IRP per caller contract.
    unsafe { (*irp).Thread = me.cast() };
    // SAFETY: `me` is the live current running thread.
    let env = unsafe { kcore::apc::current_environment(me) } as i8;
    // SAFETY: `irp` is a live IRP per caller contract.
    unsafe { (*irp).ApcEnvironment = env };
}

/// [`IoQueueThreadIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioqueuethreadirp):
/// associate `irp` with its owning thread (binding to the current thread if
/// unbound) and enroll it onto the thread's intrusive `irp_list` so
/// completion/free unlinks it and thread exit cancels any still-pending IRPs.
///
/// # Safety
/// `irp` is a live IRP allocated by `IoAllocateIrp` / `IoBuild*Request`.
pub(crate) unsafe extern "C" fn IoQueueThreadIrp(irp: *mut IRP) {
    if irp.is_null() {
        return;
    }
    // SAFETY: `irp` is a live IRP per caller contract.
    if unsafe { (*irp).Thread }.is_null() {
        // SAFETY: `irp` is a live IRP per caller contract.
        unsafe { bind_current_thread(irp) };
    }
    // SAFETY: `irp` is a live IRP whose `Thread` is bound.
    unsafe { enroll_thread_irp(irp, None) };
}

/// Cancel all still-pending IRPs on `thread`'s intrusive `irp_list` (including
/// NK async IRPs, synchronous IRPs, and driver `IoQueueThreadIrp` IRPs).
///
/// # Safety
/// `thread` is the exiting `ETHREAD`, called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn cancel_thread_irps(thread: *mut kcore::thread::Thread) {
    if thread.is_null() {
        return;
    }
    let mut batch = CancelBatch::new();
    // SAFETY: `thread` is the live exiting `ETHREAD` per caller contract.
    let thread_ref = unsafe { &*thread };
    thread_ref.with_irp_list(|head| {
        let head = head.as_ptr();
        // SAFETY: `with_irp_list` guards `thread`'s intrusive `irp_list`.
        let mut at = unsafe { (*head).Flink };
        while !at.is_null() && at != head {
            let irp = at
                .cast::<u8>()
                .wrapping_sub(core::mem::offset_of!(IRP, ThreadListEntry))
                .cast::<IRP>();
            // SAFETY: list lock keeps `irp` alive until `batch.pin` bumps `live_refs`.
            unsafe { batch.pin(irp) };
            // SAFETY: `at` is a live list node guarded by `with_irp_list`.
            at = unsafe { (*at).Flink };
        }
    });
    let _ = batch.cancel_all();
}

/// Fault-protected write of a padded 16-byte `IO_STATUS_BLOCK` to a validated
/// user range.
fn write_user_iosb(dst: crate::memory::user::UserRange, result: IO_STATUS_BLOCK) {
    let mut iosb_bytes = [0u8; 16];
    iosb_bytes[0..4].copy_from_slice(&result.Status.to_le_bytes());
    iosb_bytes[8..16].copy_from_slice(&result.Information.to_le_bytes());
    crate::memory::user::copy_to_user(dst, &iosb_bytes).ok();
}

/// Stage 2 final completion (`IopCompleteRequest` body): copies buffered
/// output back to the caller's buffer (using NK's private captured range for
/// user-mode requests), frees system buffer and MDLs, writes `UserIosb`,
/// signals `UserEvent` (and `FileObject->Event` for async I/O), drops async
/// held references, and frees `irp` unless `REQUESTOR_KEEPS`.
fn complete_request(completing: CompletingIrp) {
    let irp = completing.as_ptr();
    let view = completing.as_view();
    let mut result = view.io_status();
    let flags = view.flags();
    let pending_returned = view.pending_returned() != 0;
    let irp_thread = view.thread();
    let sys_buf = view.system_buffer();
    let raw_iosb = view.user_iosb();
    let status = result.Status;
    // Read before the requestor is told: it may free the IRP then.
    // SAFETY: `irp` is live until `completing.free()` below.
    let req_is_user = unsafe { requestor_mode(irp) }.is_user();
    // SAFETY: `irp` is live until `completing.free()` below.
    let priv_opt = unsafe { private(irp) };
    let (
        room,
        keeps,
        user_iosb,
        signal_file_event,
        async_completion,
        held_file,
        held_event,
        held_thread,
        apc_routine,
        apc_context,
        user_event_raw,
        priv_user_buf,
        user_buf_captured,
        priv_user_iosb,
        priv_user_iosb_raw,
        user_iosb_captured,
        target_proc,
        boost,
        sync_status,
    ) = match priv_opt {
        Some(p) => {
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_flags = unsafe { (*p).flags };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_room = unsafe { (*p).room };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_held_file = unsafe { (*p).held_file };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_held_event = unsafe { (*p).held_event };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_held_thread = unsafe { (*p).held_thread };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_apc_routine = unsafe { (*p).apc_routine };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_apc_context = unsafe { (*p).apc_context };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_user_event_raw = unsafe { (*p).user_event_raw };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_user_buf = unsafe { (*p).user_buffer };
            // SAFETY: `user_iosb` is exclusively owned by final completion.
            let p_user_iosb = unsafe { (*p).user_iosb.take() };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_user_iosb_raw = unsafe { (*p).user_iosb_raw };
            // SAFETY: `target_process` is exclusively owned by final completion.
            let p_target_proc = unsafe { (*p).target_process.take() };
            // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
            let p_boost = i32::from(unsafe { (*p).priority_boost });
            // SAFETY: `sync_status` is exclusively owned by final completion.
            let p_sync_status = unsafe { (*p).sync_status.take() };
            (
                (p_flags & ROOM_KNOWN != 0).then_some(p_room),
                p_flags & REQUESTOR_KEEPS != 0,
                p_flags & USER_IOSB_IS_USER != 0,
                p_flags & SIGNAL_FILE_EVENT != 0,
                p_flags & ASYNC_COMPLETION != 0,
                p_held_file,
                p_held_event,
                p_held_thread,
                p_apc_routine,
                p_apc_context,
                p_user_event_raw,
                p_user_buf,
                p_flags & USER_BUF_CAPTURED != 0,
                p_user_iosb,
                p_user_iosb_raw,
                p_flags & USER_IOSB_CAPTURED != 0,
                p_target_proc,
                p_boost,
                p_sync_status,
            )
        }
        None => (
            None,
            false,
            false,
            false,
            false,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            0,
            0,
            None,
            false,
            None,
            core::ptr::null_mut(),
            false,
            None,
            0,
            None,
        ),
    };
    // Keep any tracked thread reference alive until after user copy-out
    // and APC delivery so `irp_thread` cannot be freed mid-completion.
    // SAFETY: `irp` is live.
    let tracked_thread_ref = unsafe { untrack_irp_keep_thread(irp) };
    let req_proc = if let Some(ref p) = target_proc {
        p.as_ptr()
    } else if irp_thread.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: `irp_thread` is live while `tracked_thread_ref` / `held_thread` holds it.
        crate::process::process::thread_process(unsafe { &*irp_thread.cast() })
    };
    let same_process = !req_proc.is_null()
        && req_proc.addr() == crate::process::process::active_address_space_id();
    let raw_user_buf = view.user_buffer().cast::<u8>();
    let buf_in_user_range = !req_is_user
        && !raw_user_buf.is_null()
        && (raw_user_buf.addr() as u64) < crate::memory::user::USER_PROBE_ADDRESS;
    let needs_user_buf_copy = (flags & IRP_BUFFERED_IO != 0)
        && (flags & IRP_INPUT_OPERATION != 0)
        && !nt_error(status)
        && !sys_buf.is_null()
        && (req_is_user || buf_in_user_range);
    let sync_error_async_pre = async_completion && nt_error(result.Status) && !pending_returned;
    let has_iosb_target = if user_iosb_captured {
        priv_user_iosb.is_some()
    } else {
        !raw_iosb.is_null()
    };
    let iosb_in_user_range = !user_iosb
        && !raw_iosb.is_null()
        && (raw_iosb.addr() as u64) < crate::memory::user::USER_PROBE_ADDRESS;
    let needs_user_iosb =
        has_iosb_target && !sync_error_async_pre && (user_iosb || iosb_in_user_range);
    let mut priv_user_iosb = priv_user_iosb;
    let mut do_copy_and_iosb =
        |can_copy_user: bool, att: Option<&crate::process::process::Attached<'_>>| {
            if flags & IRP_BUFFERED_IO != 0 {
                let buffer = sys_buf.cast::<u8>();
                // Results are copied out unless the request failed outright
                // (warnings still return data).
                if flags & IRP_INPUT_OPERATION != 0 && !nt_error(status) && !buffer.is_null() {
                    let count = result.Information;
                    // The driver reports how much it wrote. A count larger
                    // than the buffer it was given means it overran it.
                    // Allow non-pool caller-supplied `SystemBuffer` when
                    // `ROOM_KNOWN` supplies the explicit bound below.
                    match pool::info(buffer.addr()) {
                        Some((size, _)) if count <= size => {}
                        Some(_) => debug::bugcheck(format_args!(
                            "driver completed a buffered request with Information={count:#x}, larger than its buffer"
                        )),
                        None if room.is_some() => {}
                        None if count == 0 => {}
                        None => debug::bugcheck(format_args!(
                            "driver completed a buffered request with non-pool SystemBuffer {buffer:p} and unknown room (Information={count:#x})"
                        )),
                    }
                    // Nor may it report more than the requestor has room
                    // for: the system buffer is as large as the larger of
                    // input and output, the requestor's buffer only as
                    // large as the output.
                    if let Some(room) = room
                        && count > room
                    {
                        debug::bugcheck(format_args!(
                            "a driver completed a buffered request with Information={count:#x}, more than the {room:#x} bytes its requestor has room for"
                        ));
                    }
                    if !req_is_user {
                        if count > 0 {
                            let dst = view.user_buffer().cast::<u8>();
                            if (dst.addr() as u64) >= crate::memory::user::USER_PROBE_ADDRESS {
                                // SAFETY: kernel-mode caller buffer is valid for `count` bytes.
                                unsafe { core::ptr::copy_nonoverlapping(buffer, dst, count) };
                            } else if can_copy_user
                                && crate::memory::user::UserRange::new(dst.addr(), count)
                                    .and_then(|r| {
                                        // SAFETY: `buffer` holds `count` readable kernel bytes.
                                        unsafe { crate::memory::user::copy_to_user_raw(r, buffer) }
                                            .ok()
                                    })
                                    .is_none()
                            {
                                result.Status = STATUS_ACCESS_VIOLATION;
                            }
                        }
                    } else if can_copy_user && count > 0 {
                        let dst_range = if user_buf_captured {
                            priv_user_buf.and_then(|r| r.subrange(0, count))
                        } else {
                            // SAFETY: reading fallback `UserBuffer` for driver-allocated IRP.
                            crate::memory::user::UserRange::new(
                                unsafe { (*irp).UserBuffer.addr() },
                                count,
                            )
                        };
                        if dst_range
                            .and_then(|dst| {
                                // SAFETY: `buffer` holds `count` readable kernel bytes.
                                unsafe { crate::memory::user::copy_to_user_raw(dst, buffer) }.ok()
                            })
                            .is_none()
                        {
                            // User mode's buffer was probed when the request was
                            // made and may be gone by now: the request ends
                            // with the fault, as the exception Windows catches
                            // here becomes its final status.
                            result.Status = STATUS_ACCESS_VIOLATION;
                        }
                    }
                }
                if flags & IRP_DEALLOCATE_BUFFER != 0 && !buffer.is_null() {
                    // SAFETY: `irp` is live and owns `buffer`.
                    unsafe { release_system_buffer_charge(irp) };
                    // SAFETY: `buffer` is uniquely owned by this completing IRP.
                    drop(unsafe { pool::PoolBlock::adopt(buffer.cast()) });
                }
            }
            super::mdl::release_chain(&view);
            // Per Windows `IopCompleteRequest`: an asynchronous request that fails
            // synchronously (`NT_ERROR` with `PendingReturned == 0`) reports the
            // error via the syscall return value alone — skip UserIosb, IOCP
            // completion packet, user APC, and event signaling to avoid double
            // completion of the caller's OVERLAPPED structure.
            let sync_error_async = async_completion && nt_error(result.Status) && !pending_returned;
            if !sync_error_async {
                if user_iosb {
                    if can_copy_user {
                        if user_iosb_captured {
                            if let Some(deferred) = priv_user_iosb.take() {
                                deferred.write_iosb_in_context(result, att).ok();
                            }
                        } else if let Some(dst) = (!raw_iosb.is_null())
                            .then(|| {
                                crate::memory::user::UserRange::new(
                                    raw_iosb.addr(),
                                    size_of::<IO_STATUS_BLOCK>(),
                                )
                            })
                            .flatten()
                        {
                            write_user_iosb(dst, result);
                        }
                    }
                } else if !raw_iosb.is_null() {
                    if (raw_iosb.addr() as u64) >= crate::memory::user::USER_PROBE_ADDRESS {
                        // SAFETY: kernel-mode `UserIosb` is valid and writable per contract.
                        unsafe { raw_iosb.write(result) };
                    } else if can_copy_user
                        && let Some(dst) = crate::memory::user::UserRange::new(
                            raw_iosb.addr(),
                            size_of::<IO_STATUS_BLOCK>(),
                        )
                    {
                        write_user_iosb(dst, result);
                    }
                }
            }
        };
    if same_process {
        do_copy_and_iosb(true, None);
    } else if (needs_user_buf_copy || needs_user_iosb)
        && !req_proc.is_null()
        && kcore::irql::current() <= nk_ntabi::pcr::APC_LEVEL
    {
        // SAFETY: `req_proc` is pinned by `target_proc` / `tracked_thread_ref` (`SafeBody`).
        let proc = unsafe { &*req_proc };
        crate::process::process::with_attached_process(proc, |att| {
            do_copy_and_iosb(true, Some(att))
        });
    } else {
        do_copy_and_iosb(false, None);
    }
    drop(priv_user_iosb);
    if let Some(slot) = sync_status {
        *slot.lock() = result.Status;
    }
    let sync_error_async = async_completion && nt_error(result.Status) && !pending_returned;
    let user_iosb_ptr = if user_iosb_captured {
        priv_user_iosb_raw
    } else {
        raw_iosb
    };
    let event = view.user_event();
    // SAFETY: `irp` is live until `completing.free()` below.
    let orig_file = unsafe { (*irp).OriginalFileObject };
    let (fo_flags, comp_ctx) = if !orig_file.is_null() {
        // SAFETY: `orig_file` is kept live by `held_file` or caller until completion signals.
        let ctx = unsafe { (*orig_file).CompletionContext.load(Ordering::Acquire) }
            .cast::<IO_COMPLETION_CONTEXT>();
        // SAFETY: `orig_file` is live; `Flags` is atomic.
        let fl = unsafe { (*orig_file).Flags.load(Ordering::Acquire) };
        (fl, ctx)
    } else {
        (0, core::ptr::null_mut())
    };
    let orig_file_ev = if !orig_file.is_null() {
        orig_file
            .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
            .cast::<KEVENT>()
    } else {
        core::ptr::null_mut()
    };
    let file_event = if signal_file_event && (fo_flags & FO_SKIP_SET_EVENT) == 0 {
        orig_file_ev
    } else {
        core::ptr::null_mut()
    };
    if !keeps {
        completing.free();
    } else {
        completing.leave_for_requestor();
    }
    // Post to the file object's associated I/O completion port when
    // configured (no APC routine, non-null APC context, event low bit clear).
    if !sync_error_async
        && !comp_ctx.is_null()
        && apc_routine == 0
        && apc_context != 0
        && (user_event_raw & 1) == 0
        && (pending_returned || (fo_flags & FO_SKIP_COMPLETION_PORT) == 0)
    {
        // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT` attached to `orig_file`.
        let port = unsafe { (*comp_ctx).Port };
        // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT` attached to `orig_file`.
        let key = unsafe { (*comp_ctx).Key };
        // SAFETY: `port` came from `orig_file`'s `IO_COMPLETION_CONTEXT` and is verified by `borrow_verified`.
        if let Some(iocp) = unsafe {
            crate::object::object::ObRef::<super::completion::IoCompletion>::borrow_verified(
                port.cast(),
            )
        } {
            let _ = iocp.post(key.addr(), apc_context, result.Status, result.Information);
        }
    } else if !sync_error_async && apc_routine != 0 && !irp_thread.is_null() {
        // SAFETY: `irp_thread` stays pinned by `tracked_thread_ref` / `held_thread`.
        let terminating = unsafe { &*irp_thread.cast::<kcore::thread::Thread>() }.is_terminating();
        if !terminating {
            let (apc_mode, apc_boost, apc_routine_ptr, apc_context_ptr) = if req_is_user {
                (
                    crate::syscall::capture::PreviousMode::User,
                    0,
                    crate::syscall::capture::nested_va_ptr_mut(nk_ntabi::UserVa::from_usize(
                        apc_routine,
                    )),
                    crate::syscall::capture::nested_va_ptr_mut(nk_ntabi::UserVa::from_usize(
                        apc_context,
                    )),
                )
            } else {
                (
                    crate::syscall::capture::PreviousMode::Kernel,
                    boost,
                    apc_routine as *mut core::ffi::c_void,
                    apc_context as *mut core::ffi::c_void,
                )
            };
            // SAFETY: `irp_thread` is live and pinned; `apc_routine` and `apc_context` were supplied by the requestor.
            let _ = unsafe {
                kcore::apc::queue_normal_apc_to_thread(
                    irp_thread.cast(),
                    apc_routine_ptr,
                    apc_context_ptr,
                    user_iosb_ptr.cast(),
                    core::ptr::null_mut(),
                    apc_mode,
                    apc_boost,
                )
            };
        }
    }
    if !sync_error_async && !file_event.is_null() && file_event != event {
        // SAFETY: `file_event` points to `orig_file`'s embedded `KEVENT`, kept live by `held_file`.
        unsafe { kcore::wait::set_event_raw(file_event, boost) };
    }
    if !sync_error_async
        && !event.is_null()
        && (event != orig_file_ev || (fo_flags & FO_SKIP_SET_EVENT) == 0)
    {
        // Last: from here a requestor that keeps its IRP may free
        // it, and one that does not may let go of the event.
        // SAFETY: `event` is the requestor's live `KEVENT`, kept alive until signalled here.
        unsafe { kcore::wait::set_event_raw(event, boost) };
    }
    drop(tracked_thread_ref);
    if !held_thread.is_null() {
        // SAFETY: adopts and drops the async `held_thread` OB reference taken in `set_async_completion`.
        drop(unsafe { crate::object::object::ObRef::adopt(held_thread) });
    }
    if !held_event.is_null() {
        // SAFETY: adopts and drops the async `held_event` OB reference transferred to `set_async_completion`.
        drop(unsafe { crate::object::object::ObRef::adopt(held_event) });
    }
    if !held_file.is_null() {
        // SAFETY: adopts and drops the async `held_file` OB reference transferred to `set_async_completion`.
        drop(unsafe { crate::object::object::ObRef::<FILE_OBJECT>::adopt_typed(held_file) });
    }
}

/// Final completion of a synchronous paging request, as the pinned
/// kernel's `IopfCompleteRequest` does it: the status goes to the memory
/// manager's status block, the IRP is freed and the memory manager's
/// event signalled, inline and with no APC; the MDL and its pages stay
/// the memory manager's (`io::paging`). Returns `Err(irp)` for any other
/// request.
fn complete_paging(irp: CompletingIrp) -> Result<(), CompletingIrp> {
    let view = irp.as_view();
    let flags = view.flags();
    if flags & IRP_PAGING_IO == 0 || flags & IRP_SYNCHRONOUS_PAGING_IO == 0 {
        return Err(irp);
    }
    let iosb = view.user_iosb();
    let status = view.io_status();
    let event = view.user_event();
    // SAFETY: `irp` is uniquely owned by final completion.
    let priv_opt = unsafe { private(irp.as_ptr()) };
    let keeps = priv_opt.is_some_and(|p| {
        // SAFETY: `p` is NK's trailing `Private` block for this completing IRP.
        let p_flags = unsafe { (*p).flags };
        p_flags & REQUESTOR_KEEPS != 0
    });
    view.clear_mdl_address();
    if keeps {
        irp.leave_for_requestor();
    } else {
        irp.free();
    }
    // SAFETY: a paging request's status block stays live until its completion event is signalled.
    unsafe { iosb.write(status) };
    // SAFETY: a paging request's event stays live until signalled here.
    unsafe { kcore::wait::set_event_raw(event, 0) };
    Ok(())
}

/// Final completion of an associated request, as the pinned kernel's
/// `IopfCompleteRequest` does it: its MDLs go and it is freed, and its
/// master's count of associated requests falls; the last one completes
/// the master, whose status is what the file system left in it. Returns
/// `Err(irp)` for a request that is not associated.
fn complete_associated(irp: CompletingIrp) -> Result<(), CompletingIrp> {
    let view = irp.as_view();
    if view.flags() & IRP_ASSOCIATED_IRP == 0 {
        return Err(irp);
    }
    let master = view.system_buffer().cast::<IRP>();
    super::mdl::release_chain(&view);
    irp.free();
    // SAFETY: `master` stays live until its associated-IRP count reaches zero.
    let prev = unsafe { irp_count(master) }.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        // SAFETY: this was the last associated IRP, so completion now owns `master`.
        unsafe { complete(master, 0) };
    }
    Ok(())
}

/// A master request's `AssociatedIrp.IrpCount`: the low 32 bits of the
/// union that is `SystemBuffer` in other requests.
///
/// # Safety
/// `master` is a live IRP that is a master of associated requests.
unsafe fn irp_count<'a>(master: *mut IRP) -> &'a core::sync::atomic::AtomicI32 {
    let slot = master
        .wrapping_byte_add(core::mem::offset_of!(IRP, SystemBuffer))
        .cast::<i32>();
    // SAFETY: `master` is a live master IRP; drivers also update `IrpCount` with interlocked ops.
    unsafe { core::sync::atomic::AtomicI32::from_ptr(slot) }
}

fn make_associated_irp(master: &DrvIrp<'_>, stack_size: i8) -> *mut IRP {
    if stack_size <= 0 {
        return core::ptr::null_mut();
    }
    let irp = alloc(stack_size);
    if irp.is_null() {
        return irp;
    }
    let master_raw = master.as_ptr();
    // SAFETY: `irp` was just allocated by `alloc`.
    let view = unsafe { DrvIrp::from_driver(irp) };
    view.set_flags(IRP_ASSOCIATED_IRP);
    // SAFETY: `master_raw` is a live master IRP for this associated IRP.
    unsafe { view.set_system_buffer(master_raw.cast()) };
    let master_thread = master.thread();
    let master_env = master.apc_environment();
    let master_mode = master.requestor_mode_raw();
    // SAFETY: `irp` is freshly allocated and exclusively owned here.
    unsafe { (*irp).Thread = master_thread };
    // SAFETY: `irp` is freshly allocated and exclusively owned here.
    unsafe { (*irp).ApcEnvironment = master_env };
    // SAFETY: `irp` is freshly allocated and exclusively owned here.
    unsafe { (*irp).RequestorMode = master_mode };
    // SAFETY: `master_raw` is a live `IRP`.
    let mp_opt = unsafe { private(master_raw) };
    // SAFETY: `irp` is a live freshly allocated `IRP`.
    let ap_opt = unsafe { private(irp) };
    if let (Some(mp), Some(ap)) = (mp_opt, ap_opt) {
        // SAFETY: `mp` is `master`'s live `Private` block.
        let mode_bits = unsafe { (*mp).flags } & (REQUESTOR_MODE_SET | REQUESTOR_IS_USER);
        // SAFETY: `ap` is the fresh exclusively owned `Private` block of `irp`.
        unsafe { (*ap).flags |= mode_bits };
    }
    irp
}

/// [`IoMakeAssociatedIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iomakeassociatedirp):
/// a request of `stack_size` locations associated with `master`, for
/// the same thread. The caller sets the master's `IrpCount`; the master
/// completes when its last associated request does.
///
/// # Safety
/// `master` is a live IRP.
pub(crate) unsafe extern "C" fn IoMakeAssociatedIrp(master: *mut IRP, stack_size: i8) -> *mut IRP {
    // SAFETY: per the contract.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    make_associated_irp(&master_view, stack_size)
}

/// `IoMakeAssociatedIrpEx`: allocate an associated IRP like
/// [`IoMakeAssociatedIrp`], adding one extra stack location when `device`
/// requests it (`DO_DEVICE_INITIALIZING`-style extended flag `0x0800_0000`).
///
/// # Safety
/// `master` is a live IRP; `device` is null or a live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoMakeAssociatedIrpEx(
    master: *mut IRP,
    device: *mut DEVICE_OBJECT,
    stack_size: i8,
) -> *mut IRP {
    if stack_size <= 0 {
        return core::ptr::null_mut();
    }
    let mut needed = stack_size;
    // SAFETY: `device` is null or live per caller contract.
    if !device.is_null() && unsafe { (*device).Flags.load(Ordering::Acquire) & 0x0800_0000 != 0 } {
        needed = needed.saturating_add(1);
    }
    // SAFETY: per the contract.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    make_associated_irp(&master_view, needed)
}

/// Free an IRP (`IoFreeIrp`).
///
/// # Safety
/// `irp` must be a live IRP that no driver still holds.
/// Immediately release `irp`'s pool allocation once its last reference is gone.
///
/// # Safety
/// `irp` must have no remaining references or cancellers.
unsafe fn free_now(irp: *mut IRP) {
    // Clearing `Type` makes a stale pointer fail the check in `IofCompleteRequest`.
    // The IRP's extension block, if it has one, goes with it.
    // SAFETY: `irp` has no remaining references or cancellers.
    let view = unsafe { DrvIrp::from_driver(irp) };
    // SAFETY: `irp` is exclusively owned by `free_now`.
    if let Some(p) = unsafe { private(irp) } {
        // SAFETY: `p` is uniquely owned by `free_now` (no remaining references or cancellers).
        unsafe { (*p).clear_targets() };
    }
    release_all_completion_ex(&view);
    super::irpext::freed(&view);
    // SAFETY: `irp` is exclusively owned and about to be freed.
    unsafe { (*irp).Type = 0 };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(irp.cast()) });
}

/// Release the owner's reference on `irp`, freeing it immediately unless a
/// concurrent `cancel_async_irps` or `cancel_thread_irps` holds a temporary pin.
///
/// # Safety
/// `irp` must be an NK-allocated IRP no longer used by its owner.
pub(crate) unsafe fn free(irp: *mut IRP) {
    // SAFETY: `irp` is a live NK-allocated IRP no longer used by its owner.
    unsafe { untrack_irp(irp) };
    // SAFETY: `irp` is live until its last `live_refs` reference is dropped below.
    let priv_opt = unsafe { private(irp) };
    let should_free = match priv_opt {
        Some(p) => {
            // SAFETY: `live_refs` is an atomic field inside `p`.
            let prev = unsafe { (*p).live_refs.fetch_sub(1, Ordering::AcqRel) };
            prev <= 1
        }
        None => true,
    };
    if should_free {
        // SAFETY: all references on `irp` have been released.
        unsafe { free_now(irp) };
    }
}

/// [`IoAllocateIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirp):
/// an IRP of a driver's own, with `stack_size` stack locations, or null.
/// Nothing is charged to a process: NK keeps no quota.
pub(crate) extern "C" fn IoAllocateIrp(stack_size: i8, _charge_quota: u8) -> *mut IRP {
    if !(1..i8::MAX).contains(&stack_size) {
        return core::ptr::null_mut();
    }
    alloc(stack_size)
}

/// [`IoFreeIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeirp).
///
/// # Safety
/// `irp` is an IRP from `IoAllocateIrp` that no driver still holds.
pub(crate) unsafe extern "C" fn IoFreeIrp(irp: *mut IRP) {
    // SAFETY: `irp` is a live IRP per caller contract.
    if unsafe { (*irp).Type } != IO_TYPE_IRP {
        debug::bugcheck(format_args!("IoFreeIrp: {irp:p} is not an IRP"));
    }
    // SAFETY: `irp` is an NK-allocated IRP no longer held by any driver.
    unsafe { free(irp) };
}

/// [`IoInitializeIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeirp):
/// make `packet_size` bytes of the caller's an IRP with `stack_size`
/// stack locations. Everything in them is cleared, the allocation
/// flags included, as on Windows.
///
/// # Safety
/// `irp` is writable for `packet_size` bytes, which no request uses.
pub(crate) unsafe extern "C" fn IoInitializeIrp(irp: *mut IRP, packet_size: u16, stack_size: i8) {
    // SAFETY: per the contract.
    unsafe { init(irp, packet_size, stack_size, true) };
}

/// [`IoReuseIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreuseirp):
/// make an IRP of the caller's ready to be sent again, with `status` as
/// its status. It keeps its size, its stack locations, the
/// allocation flags the pinned kernel keeps ([`REUSE_KEEPS`]), and of
/// its extensions the block and the activity id (`irpext`).
///
/// # Safety
/// `irp` is an IRP of the caller's that no driver holds.
pub(crate) unsafe extern "C" fn IoReuseIrp(irp: *mut IRP, status: NTSTATUS) {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if view.irp_type() != IO_TYPE_IRP {
        debug::bugcheck(format_args!("IoReuseIrp: {irp:p} is not an IRP"));
    }
    if !view.cancel_routine_raw().is_null() {
        debug::bugcheck(format_args!(
            "IoReuseIrp: IRP {irp:p} still has a cancel routine"
        ));
    }
    let kept = view.allocation_flags() & REUSE_KEEPS;
    release_all_completion_ex(&view);
    let extension = super::irpext::before_reuse(&view);
    // SAFETY: `irp` is a live IRP owned by caller for reuse.
    let size = unsafe { (*irp).Size };
    // SAFETY: `irp` is owned by caller for reuse and writable for `size` bytes.
    unsafe { init(irp, size, view.stack_count(), true) };
    view.set_allocation_flags(kept);
    super::irpext::after_reuse(&view, extension);
    view.set_status(status);
}

/// [`IoCleanupIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocleanupirp):
/// release any kernel-side state (completion contexts, IRP extension) attached
/// to a driver-owned IRP initialized with `IoInitializeIrp`, without freeing
/// the IRP storage itself.
///
/// # Safety
/// `irp` is a valid IRP that no driver holds.
pub(crate) unsafe extern "C" fn IoCleanupIrp(irp: *mut IRP) {
    if irp.is_null() {
        return;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    if view.irp_type() != IO_TYPE_IRP {
        return;
    }
    // SAFETY: `irp` is exclusively owned by caller during cleanup.
    unsafe { untrack_irp(irp) };
    // SAFETY: `irp` is exclusively owned by caller during cleanup.
    if let Some(p) = unsafe { private(irp) } {
        // SAFETY: `p` is NK's trailing `Private` block for this cleaned-up IRP.
        unsafe { (*p).clear_targets() };
    }
    release_all_completion_ex(&view);
    super::irpext::freed(&view);
    view.clear_thread();
    // SAFETY: per the contract; mark invalid after cleanup.
    unsafe { (*irp).Type = 0 };
}

/// The bits of `IRP.AllocationFlags` that `IoReuseIrp` of the pinned
/// kernel carries over. NK sets one of them: that the IRP has an
/// extension block.
const REUSE_KEEPS: u8 = 0x6D;

/// Return the requesting process of `view` (without taking a reference).
pub(crate) fn requestor_process(view: &DrvIrp<'_>) -> *mut crate::process::process::Process {
    use nk_ntabi::thread as thread_layout;
    let irp = view.as_ptr();
    if view.flags() & IRP_ISSUING_PROCESS_IN_OVERLAY != 0 {
        let ov_slot = irp
            .wrapping_byte_add(core::mem::offset_of!(IRP, Overlay))
            .cast::<u64>();
        // SAFETY: `view` guarantees `irp` is a live `IRP`.
        let word = unsafe { ov_slot.read() };
        return (crate::rt::usize_from_u64(word) & !7) as *mut crate::process::process::Process;
    }
    let thread = view.thread().cast::<u8>();
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    let process = match view.apc_environment() {
        ORIGINAL_APC_ENVIRONMENT => thread_layout::PROCESS,
        ATTACHED_APC_ENVIRONMENT => thread_layout::APC_STATE_PROCESS,
        _ => return core::ptr::null_mut(),
    };
    let proc_slot = thread
        .wrapping_add(process)
        .cast::<*mut crate::process::process::Process>();
    // SAFETY: `thread` is a live `KTHREAD` whose `Process`/`ApcState.Process` slot is readable.
    unsafe { proc_slot.read() }
}

/// [`IoGetRequestorProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetrequestorprocess):
/// the process of the thread that made the request, or null for a
/// request no thread made (`Tail.Overlay.Thread` null: an IRP a driver
/// allocated itself). Read as the pinned kernel reads it:
///
/// | The IRP | Answer |
/// | --- | --- |
/// | marked [`IRP_ISSUING_PROCESS_IN_OVERLAY`] | `Overlay`'s first word, less its low three bits, whatever the thread |
/// | no thread | null |
/// | `ApcEnvironment` original | the thread's own process (`KTHREAD.Process`) |
/// | `ApcEnvironment` attached | the process the thread is attached to (`KTHREAD.ApcState.Process`), as it stands now |
/// | any other `ApcEnvironment` | null |
///
/// Every thread of NK's is in the System process, so a request NK
/// sends for a thread answers `PsInitialSystemProcess`. No reference is
/// taken, as on Windows.
///
/// # Safety
/// `irp` is a live IRP, and its thread, if it names one, a live thread.
#[deprecated(note = "NT export shim; interior code must call `io::irp::requestor_process`")]
pub(crate) unsafe extern "C" fn IoGetRequestorProcess(
    irp: *mut IRP,
) -> *mut crate::process::process::Process {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    requestor_process(&view)
}

/// [`IofCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofcalldriver):
/// what `IoCallDriver` compiles to. A driver sends a request to another.
/// An exception the other's dispatch routine lets out passes through to
/// the sender's handlers, and NK holds nothing across the call.
///
/// # Safety
/// `device` is a live device object and `irp` a live IRP whose next
/// stack location the caller has set up.
pub(crate) unsafe extern "C" fn IofCallDriver(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { call_driver(device, irp, &Guard::Nothing) }
}

/// [`IoForwardIrpSynchronously`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioforwardirpsynchronously):
/// pass `irp` down to `device` with the caller's stack location copied
/// to the next, and wait for the drivers below to complete it. The
/// request comes back to the caller, its status in `IoStatus`, for the
/// caller to complete. FALSE, and nothing sent, if the request has no
/// location left below the current one.
///
/// # Safety
/// `device` is a live device object and `irp` a live IRP its caller
/// owns. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoForwardIrpSynchronously(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> u8 {
    crate::kcore::irql::expect_passive("IoForwardIrpSynchronously");
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let (Some(current), Some(next)) = (view.current_location(), view.next_location()) else {
        return 0;
    };
    next.copy_from(&current);
    // SAFETY: per the contract; `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { super::device::DevPtr::from_raw(device) };
    super::build::synchronous_call(&dev, &view);
    1
}

/// [`PoCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pocalldriver):
/// send a power request to the next driver. Since Windows Vista a power
/// request is sent as any other; the pinned kernel's `PoCallDriver` is
/// a call of `IofCallDriver` and nothing more.
///
/// # Safety
/// As [`IofCallDriver`].
pub(crate) unsafe extern "C" fn PoCallDriver(
    device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { call_driver(device, irp, &Guard::Nothing) }
}

/// [`PoStartNextPowerIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-postartnextpowerirp):
/// nothing, since Windows Vista: the power manager no longer holds the
/// next power request back until a driver calls this. The pinned
/// kernel's returns at once.
pub(crate) extern "C" fn PoStartNextPowerIrp(_irp: *mut IRP) {}

/// The cancel spin lock: one lock for the whole system, which a driver's
/// cancel routine is entered holding and must release. It is a driver's
/// kind of lock (taken here, released there), so it is not one of NK's
/// ranked locks.
// ATOMIC(lock): global driver-visible IRP cancel spin lock (IoAcquireCancelSpinLock)
static CANCEL_LOCK: nk_ntabi::ke::KSPIN_LOCK = nk_ntabi::ke::KSPIN_LOCK::new(0);

/// Acquire the global IRP cancel spin lock, raising IRQL to at least
/// `DISPATCH_LEVEL` and returning the prior IRQL.
pub(crate) fn acquire_cancel_lock() -> u8 {
    kcore::kspin::acquire_global(&CANCEL_LOCK)
}

/// Release the global IRP cancel spin lock and restore `irql`.
pub(crate) fn release_cancel_lock(irql: u8) {
    kcore::kspin::release_global(&CANCEL_LOCK, irql, "the cancel spin lock");
}

/// [`IoAcquireCancelSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquirecancelspinlock):
/// take the cancel lock, raising the IRQL to `DISPATCH_LEVEL`; the level
/// before goes to `*irql`.
///
/// # Safety
/// `irql` points to room for a `KIRQL`.
pub(crate) unsafe extern "C" fn IoAcquireCancelSpinLock(irql: *mut u8) {
    let old = acquire_cancel_lock();
    // SAFETY: per the contract.
    unsafe { irql.write(old) };
}

/// [`IoReleaseCancelSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleasecancelspinlock):
/// release the cancel lock and set the IRQL to `irql`.
pub(crate) extern "C" fn IoReleaseCancelSpinLock(irql: u8) {
    release_cancel_lock(irql);
}

/// Scoped RAII guard and witness for the global IRP cancel spin lock
/// (`CANCEL_LOCK`, acquired by [`IoAcquireCancelSpinLock`]).
///
/// Serves as the compile-time proof that the cancel spin lock is held for
/// writes to `IRP.Cancel`, `IRP.CancelIrql`, and `DEVICE_OBJECT.CurrentIrp`.
#[must_use = "dropping CancelLock immediately releases the cancel spin lock"]
pub(crate) struct CancelLock {
    old_irql: u8,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl CancelLock {
    /// Acquire the global cancel spin lock, raising IRQL to `DISPATCH_LEVEL`.
    pub(crate) fn acquire() -> Self {
        Self {
            old_irql: acquire_cancel_lock(),
            _not_send: core::marker::PhantomData,
        }
    }

    /// Consume `self` without releasing the cancel spin lock, returning the
    /// saved `KIRQL` to store in `IRP.CancelIrql` before transferring lock
    /// ownership to a driver's cancel routine.
    #[inline]
    pub(crate) fn into_raw_irql(self) -> u8 {
        let old_irql = self.old_irql;
        let _disarmed = core::mem::ManuallyDrop::new(self);
        old_irql
    }

    /// Write `DEVICE_OBJECT.CurrentIrp` while holding the cancel spin lock.
    ///
    /// # Safety
    /// `device` points to a live `DEVICE_OBJECT`.
    #[inline]
    pub(crate) unsafe fn set_current_irp(&self, device: *mut DEVICE_OBJECT, irp: *mut IRP) {
        // SAFETY: `device` is a live `DEVICE_OBJECT` and `self` holds `CANCEL_LOCK`.
        unsafe { (*device).CurrentIrp = irp };
    }
}

impl Drop for CancelLock {
    fn drop(&mut self) {
        release_cancel_lock(self.old_irql);
    }
}

/// Outcome of installing a cancel routine on a pended IRP via
/// [`install_cancel_routine`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use = "caller must handle AlreadyCancelled by completing the IRP as cancelled"]
pub(crate) enum CancelInstall {
    /// Cancel routine is armed (or `IoCancelIrp` already claimed it and is
    /// running the cancel routine concurrently).
    Installed,
    /// `IRP.Cancel` was already set and we reclaimed our cancel routine before
    /// `IoCancelIrp` could claim it; the caller owns completing the IRP.
    AlreadyCancelled,
}

/// Atomically install `routine` as `irp`'s cancel routine and Dekker-check
/// `IRP.Cancel`, pairing with [`IoCancelIrp`]'s `store(Cancel)/swap(CancelRoutine)`.
///
/// # Safety
/// `irp` is a live IRP owned by the caller with no cancel routine currently set.
pub(crate) unsafe fn install_cancel_routine(
    irp: *mut IRP,
    routine: DRIVER_CANCEL,
) -> CancelInstall {
    // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
    // SAFETY: `irp` is a live IRP; `CancelRoutine` is atomic.
    unsafe {
        (*irp)
            .CancelRoutine
            .swap(routine as *mut core::ffi::c_void, Ordering::SeqCst);
    }
    // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
    // SAFETY: `irp` is a live IRP; `Cancel` is atomic.
    let cancelled = unsafe { (*irp).Cancel.load(Ordering::SeqCst) } != 0;
    if cancelled {
        // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
        // SAFETY: `irp` is a live IRP; `CancelRoutine` is atomic.
        let prev = unsafe {
            (*irp)
                .CancelRoutine
                .swap(core::ptr::null_mut(), Ordering::SeqCst)
        };
        if !prev.is_null() {
            return CancelInstall::AlreadyCancelled;
        }
    }
    CancelInstall::Installed
}

/// Atomically clear `irp`'s cancel routine to reclaim ownership for normal
/// completion. Returns `true` if a non-null cancel routine was cleared (so
/// `IoCancelIrp` will not run it), or `false` if `IoCancelIrp` already claimed it.
///
/// # Safety
/// `irp` is a live IRP.
#[must_use = "only complete the IRP if clear_cancel_routine returned true"]
pub(crate) unsafe fn clear_cancel_routine(irp: *mut IRP) -> bool {
    // SAFETY: `irp` is a live IRP; `CancelRoutine` is `AtomicPtr<c_void>`.
    // Single-word atomic claim racing with `IoCancelIrp`'s `swap(null, SeqCst)`.
    !unsafe {
        (*irp)
            .CancelRoutine
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    }
    .is_null()
}

/// [`IoCancelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocancelirp):
/// mark the IRP cancelled and, if its driver left a cancel routine,
/// Cancel `irp`, invoking its cancel routine (with the cancel lock held) if one
/// is installed. Returns `true` if a cancel routine was called.
///
/// # Safety
/// `irp` is a live IRP that will not be freed during the call.
pub(crate) unsafe fn cancel_irp(irp: *mut IRP) -> bool {
    let call_target = {
        let lock = CancelLock::acquire();
        // The flag, then the routine; whoever makes a request
        // cancellable installs the routine, then reads the flag. Both
        // orders must be seen by both sides: sequentially consistent
        // operations (`doc/design/io.md`).
        // SeqCst: pairs with cancel-routine installers' swap(CancelRoutine)/load(Cancel) Dekker.
        // SAFETY: `irp` is live for the duration of the call; `Cancel` is atomic.
        unsafe { (*irp).Cancel.store(1, Ordering::SeqCst) };
        // Taken out in one step: the driver takes it out the same way
        // when it means to complete the request itself.
        let null = core::ptr::null_mut();
        // SeqCst: pairs with cancel-routine installers' swap(CancelRoutine)/load(Cancel) Dekker.
        // SAFETY: `irp` is live for the duration of the call; `CancelRoutine` is atomic.
        let routine = unsafe { (*irp).CancelRoutine.swap(null, Ordering::SeqCst) };
        if routine.is_null() {
            drop(lock);
            return false;
        }
        // SAFETY: `irp` is live for the duration of the call.
        let cur_loc = unsafe { (*irp).CurrentLocation };
        // SAFETY: `irp` is live for the duration of the call.
        let stack_count = unsafe { (*irp).StackCount };
        if cur_loc > stack_count + 1 {
            debug::bugcheck(format_args!(
                "0x00000048 CANCEL_STATE_IN_COMPLETED_IRP: IRP {irp:p} was completed with its \
                 cancel routine still set"
            ));
        }
        // SAFETY: `irp` is live and `lock` holds `CancelLock`.
        unsafe { (*irp).CancelIrql = lock.into_raw_irql() };
        // The cancel lock and the IRQL it raised are the routine's to
        // give back; nothing else is held across it. Avoid reading past the
        // stack location array if `CurrentLocation == StackCount + 1`.
        let device = if cur_loc <= stack_count {
            // SAFETY: `cur_loc <= stack_count` guarantees `CurrentStackLocation` is in-bounds.
            let cur_stack = unsafe { (*irp).CurrentStackLocation };
            // SAFETY: `cur_stack` is a live `IO_STACK_LOCATION` within `irp`.
            unsafe { (*cur_stack).DeviceObject }
        } else {
            core::ptr::null_mut()
        };
        (routine.addr(), device.addr())
    };
    // SAFETY: `CancelLock` was transferred via `CancelIrql` above.
    unsafe {
        seh::call(
            call_target.0,
            [call_target.1, irp.addr(), 0, 0],
            &Guard::Nothing,
        );
    }
    true
}

/// [`IoCancelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocancelirp):
/// mark `irp` cancelled and, if it has a cancel routine, take it out and
/// call it, with the cancel lock held, for the routine to release.
/// Returns whether a routine was called.
///
/// # Safety
/// `irp` is a live IRP that will not be freed during the call.
#[deprecated(note = "NT export shim; interior code must call `io::irp::cancel_irp`")]
pub(crate) unsafe extern "C" fn IoCancelIrp(irp: *mut IRP) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { cancel_irp(irp) })
}
