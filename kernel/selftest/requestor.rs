//! Tests of what the I/O manager does for a requestor before a driver
//! sees the request and after the driver is done with it: the access a
//! user-mode request needs of its handle, the memory it may name as
//! its buffers, what becomes of results that cannot be copied to it,
//! and an open whose create request the driver pends.
//!
//! The driver is here, in Rust, as in `pend`: what is under test is the
//! I/O manager's side.

use super::USER_OUTPUT;
use crate::io::file::{self, IoError, IoResult, OpenRequest};
use crate::io::irp;
use crate::kcore::{thread, time};
use crate::lib::bootinfo::BootInfo;
use crate::memory::{self, pool, user};
use crate::test::{Group, Report, Slot};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use nk_ntabi::io::*;
use nk_ntabi::ke::{KDPC, KTIMER};
use nk_ntabi::status::*;

pub(super) static GROUP: Group = Group {
    names: &[
        "io.user.access",
        "io.user.firmware-buffer",
        "io.user.copy-out-fault",
        "io.open.pended",
        "io.open.user-root",
        "io.open.closed-at-once",
    ],
    run,
    manual: false,
};

const DEVICE: &str = "\\Device\\NkRequestor";
const PIPE: &str = "\\Device\\NkRequestor\\pipe";
const SYNCHRONIZE: u32 = 0x0010_0000;

/// Requests the driver was sent, creates, cleanups and closes aside.
static SERVED: AtomicU32 = AtomicU32::new(0);

/// Complete `irp` with `status` and `information`.
///
/// # Safety
/// Called from a dispatch routine or test with a live IRP.
unsafe fn complete_with(irp: *mut IRP, status: NTSTATUS, information: usize) {
    // SAFETY: caller holds a live IRP until `IofCompleteRequest` consumes it.
    unsafe {
        (*irp).IoStatus = IO_STATUS_BLOCK {
            Status: status,
            Information: information,
        };
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
}

/// Complete `irp` with success and nothing returned.
///
/// # Safety
/// Called from a dispatch routine with its IRP.
unsafe fn succeed(irp: *mut IRP) -> NTSTATUS {
    // SAFETY: caller holds a live IRP until `IofCompleteRequest` consumes it.
    unsafe { complete_with(irp, STATUS_SUCCESS, 0) };
    STATUS_SUCCESS
}

/// What the last character of a file's name asks of its create
/// request: pended, and completed 20 ms later by a timer's DPC, with
/// success or as refused; or left uncompleted, the dispatch routine
/// returning success all the same.
const LATER: u16 = b'+' as u16;
const LATER_REFUSED: u16 = b'-' as u16;
const NEVER: u16 = b'!' as u16;
/// What a pended create that succeeds reports for the open.
const OPENED_LATER: usize = 0x5A;

/// The create request the driver holds, its timer and the timer's DPC.
static HELD: AtomicPtr<IRP> = AtomicPtr::new(core::ptr::null_mut());
static TIMER: Slot<KTIMER> = Slot::new();
static DPC: Slot<KDPC> = Slot::new();
/// The access the held create asked for, as its security context and
/// access state said when the request was completed.
static ASKED_AT_COMPLETION: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
/// Create, cleanup and close requests the driver was sent.
static CREATES: AtomicU32 = AtomicU32::new(0);
static CLEANUPS: AtomicU32 = AtomicU32::new(0);
static CLOSES: AtomicU32 = AtomicU32::new(0);

/// Complete the held create request.
///
/// # Safety
/// Called as a DPC routine; it dereferences none of its arguments.
unsafe extern "C" fn complete_held(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
    let irp = HELD.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if irp.is_null() {
        return;
    }
    // SAFETY: the driver's own pended create request: what it points to
    // is the I/O manager's and stays until the request is completed.
    let (desired, orig_desired, last) = unsafe {
        (
            (*((*(*irp).CurrentStackLocation).Parameters[0] as *const IO_SECURITY_CONTEXT))
                .DesiredAccess,
            (*(*((*(*irp).CurrentStackLocation).Parameters[0] as *const IO_SECURITY_CONTEXT))
                .AccessState)
                .OriginalDesiredAccess,
            (*(*(*irp).CurrentStackLocation).FileObject)
                .FileName
                .Buffer
                .add(
                    usize::from((*(*(*irp).CurrentStackLocation).FileObject).FileName.Length) / 2
                        - 1,
                )
                .read(),
        )
    };
    ASKED_AT_COMPLETION[0].store(desired, Ordering::Release);
    ASKED_AT_COMPLETION[1].store(orig_desired, Ordering::Release);
    let (status, information) = if last == LATER {
        (STATUS_SUCCESS, OPENED_LATER)
    } else {
        (STATUS_ACCESS_DENIED, 0)
    };
    // SAFETY: `irp` is live and owned by this DPC until `IofCompleteRequest`.
    unsafe { complete_with(irp, status, information) };
}

/// A file opened by a name below the device is a named pipe, marked as
/// a pipe's file system marks it.
///
/// # Safety
/// Called as a dispatch routine for a create, cleanup or close request.
unsafe extern "C" fn open_or_close(_: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    // SAFETY: a live IRP being dispatched, and its file object.
    let (location, major, file, name) = unsafe {
        (
            (*irp).CurrentStackLocation,
            (*(*irp).CurrentStackLocation).MajorFunction,
            (*(*irp).CurrentStackLocation).FileObject,
            (*(*(*irp).CurrentStackLocation).FileObject).FileName,
        )
    };
    match major {
        IRP_MJ_CREATE => drop(CREATES.fetch_add(1, Ordering::AcqRel)),
        IRP_MJ_CLEANUP => drop(CLEANUPS.fetch_add(1, Ordering::AcqRel)),
        IRP_MJ_CLOSE => drop(CLOSES.fetch_add(1, Ordering::AcqRel)),
        _ => {}
    }
    if major == IRP_MJ_CREATE && name.Length != 0 {
        // SAFETY: `file` and `name.Buffer` are live per `IRP_MJ_CREATE` contract.
        let last = unsafe {
            (*file).Flags.fetch_or(FO_NAMED_PIPE, Ordering::AcqRel);
            name.Buffer.add(usize::from(name.Length) / 2 - 1).read()
        };
        if last == NEVER {
            return STATUS_SUCCESS;
        }
        if last == LATER || last == LATER_REFUSED {
            HELD.store(irp, Ordering::Release);
            // SAFETY: `location` is live; pend the IRP and arm the static timer.
            unsafe {
                (*location).Control |= SL_PENDING_RETURNED;
                crate::kcore::exports::KeSetTimer(TIMER.ptr(), -20 * 10_000, DPC.ptr());
            }
            return STATUS_PENDING;
        }
    }
    // SAFETY: `irp` is live.
    unsafe { succeed(irp) }
}

/// Buffered control requests during which the requestor's output
/// buffer, the page at `USER_OUTPUT`, goes away: answered in full, at
/// once, or marked pending first.
const GONE: u32 = ctl_code(0x22, 0x810, METHOD_BUFFERED, 0);
const GONE_PENDED: u32 = ctl_code(0x22, 0x811, METHOD_BUFFERED, 0);
const REWRITE_TARGET: u32 = ctl_code(0x22, 0x812, METHOD_BUFFERED, 0);
const ECHO_BUFFERED: u32 = ctl_code(0x22, 0x813, METHOD_BUFFERED, 0);
const SCATTER_PEND_OFFSET: i64 = 0x7000;
static DECOY_BASE: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

/// # Safety
/// Called as a dispatch routine for a read, write or control request.
unsafe extern "C" fn serve(_: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    SERVED.fetch_add(1, Ordering::AcqRel);
    // SAFETY: a live IRP being dispatched; a buffered request's system
    // buffer is as long as the output asked for.
    let (location, major, code, wanted, rw_offset, sys_buf) = unsafe {
        (
            (*irp).CurrentStackLocation,
            (*(*irp).CurrentStackLocation).MajorFunction,
            match (*(*irp).CurrentStackLocation).MajorFunction {
                IRP_MJ_DEVICE_CONTROL => (*(*irp).CurrentStackLocation).Parameters[2] as u32,
                _ => 0,
            },
            (*(*irp).CurrentStackLocation).Parameters[0] as usize,
            (*(*irp).CurrentStackLocation).Parameters[2] as i64,
            (*irp).SystemBuffer.cast::<u8>(),
        )
    };
    if major == IRP_MJ_READ && rw_offset == SCATTER_PEND_OFFSET {
        // SAFETY: `location` is live; pend and complete cleanly with `STATUS_SUCCESS`.
        unsafe {
            (*location).Control |= SL_PENDING_RETURNED;
            complete_with(irp, STATUS_SUCCESS, wanted);
        }
        return STATUS_PENDING;
    }
    if code == ECHO_BUFFERED {
        if !sys_buf.is_null() {
            for i in 0..wanted {
                let p = sys_buf.wrapping_add(i);
                // SAFETY: `sys_buf` is a live buffered `SystemBuffer` of `wanted` bytes.
                unsafe { p.write(p.read() ^ 0xFF) };
            }
        }
        // SAFETY: `irp` is live.
        unsafe { complete_with(irp, STATUS_SUCCESS, wanted) };
        return STATUS_SUCCESS;
    }
    if code == REWRITE_TARGET {
        let n = if wanted > 0 { wanted } else { 8 };
        let decoy = DECOY_BASE.load(Ordering::Acquire);
        // SAFETY: `irp` is a live buffered IRP; overwrite `UserBuffer` and
        // `UserIosb` to decoy addresses before completion.
        unsafe {
            if wanted == 0 {
                (*irp).Flags |= IRP_INPUT_OPERATION;
            }
            (*irp).UserBuffer = decoy.cast();
            if (!(*irp).UserIosb.is_null()
                && ((*irp).UserIosb.addr() as u64) < user::USER_PROBE_ADDRESS)
                || (wanted == 0 && (*irp).UserIosb.is_null())
            {
                (*irp).UserIosb = decoy.wrapping_add(0x0080).cast();
            }
            (*irp).SystemBuffer.cast::<u8>().write_bytes(0xA5, n);
            complete_with(irp, STATUS_SUCCESS, n);
        }
        return STATUS_SUCCESS;
    }
    if code != GONE && code != GONE_PENDED {
        // SAFETY: `irp` is live.
        return unsafe { succeed(irp) };
    }
    // What another thread of the requestor's process may do while
    // its request is served.
    user::unmap_pages(USER_OUTPUT, 1);
    // SAFETY: `irp` is a live buffered IRP.
    unsafe {
        (*irp).SystemBuffer.cast::<u8>().write_bytes(0x5A, wanted);
        if code == GONE_PENDED {
            // `IoMarkIrpPending`.
            (*location).Control |= SL_PENDING_RETURNED;
        }
        complete_with(irp, STATUS_SUCCESS, wanted);
    }
    if code == GONE_PENDED {
        STATUS_PENDING
    } else {
        STATUS_SUCCESS
    }
}

/// Make the driver and its device, run `test`, and take both down.
fn with_driver(test: impl FnOnce() -> Result<u32, &'static str>) -> Result<u32, &'static str> {
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let Ok(mut driver_block) =
        pool::PoolBlock::try_alloc_zeroed(size, u32::from_le_bytes(*b"Test"))
    else {
        return Err("no memory for a driver object");
    };
    let driver = driver_block.as_mut_ptr().cast::<DRIVER_OBJECT>();
    let mut name: Vec<u16> = DEVICE.encode_utf16().collect();
    let name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_mut_ptr(),
    };
    let mut majors: [crate::kcore::seh::DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [crate::kcore::seh::DriverFn::some(irp::invalid_device_request);
            IRP_MJ_MAXIMUM_FUNCTION + 1];
    for major in [IRP_MJ_CREATE, IRP_MJ_CLEANUP, IRP_MJ_CLOSE] {
        majors[usize::from(major)] = crate::kcore::seh::DriverFn::some(open_or_close);
    }
    for major in [
        IRP_MJ_READ,
        IRP_MJ_WRITE,
        IRP_MJ_DEVICE_CONTROL,
        IRP_MJ_FILE_SYSTEM_CONTROL,
    ] {
        majors[usize::from(major)] = crate::kcore::seh::DriverFn::some(serve);
    }
    let mut device_object = core::ptr::null_mut();
    // SAFETY: the test's own driver object, set up as `driver::load` sets one up.
    let created = unsafe {
        (*driver).MajorFunction = majors;
        crate::kcore::exports::KeInitializeDpc(
            DPC.ptr(),
            Some(complete_held),
            core::ptr::null_mut(),
        );
        crate::kcore::exports::KeInitializeTimer(TIMER.ptr());
        crate::io::exports::IoCreateDevice(
            driver,
            0,
            &raw const name,
            0x22,
            0,
            0,
            &raw mut device_object,
        )
    };
    if created != 0 {
        return Err("could not create the test device");
    }
    // SAFETY: `device_object` was just created above.
    unsafe {
        (*device_object)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
    }
    let result = test();
    // SAFETY: `device_object` is live until `IoDeleteDevice` below.
    let open = unsafe { (*device_object).ReferenceCount };
    // SAFETY: `device_object` is live and ready for teardown.
    unsafe { crate::io::exports::IoDeleteDevice(device_object) };
    drop(driver_block);
    result.and_then(|n| match open {
        0 => Ok(n),
        _ => Err("a file closed for good still holds its device"),
    })
}

/// Open the device, or the pipe below it, for exactly `access`.
fn open_for(access: u32, pipe: bool) -> Result<u64, &'static str> {
    let request = OpenRequest {
        desired_access: access,
        ..OpenRequest::new(if pipe { PIPE } else { DEVICE })
    };
    file::open_for(&request, &crate::syscall::capture::Requestor::user())
        .map(|(handle, _)| handle)
        .map_err(|_| "the device did not open")
}

/// A request made for user mode reaches the driver only through a
/// handle that was granted the access the request needs: to read, to
/// write or append, and for a control request what its code says.
/// Kernel mode's requests are not held to it. Returns the requests
/// made.
fn access() -> Result<u32, &'static str> {
    const READ: u32 = 1;
    const WRITE: u32 = 2;
    const APPEND: u32 = 4;
    let control = |access| ctl_code(0x22, 0x800, METHOD_NEITHER, access);
    // The handles, by what they were opened for and whether to a pipe,
    // and which of the requests below each may make.
    let handles = [
        (READ, false, [true, false, true, true, false, false]),
        (WRITE, false, [false, true, true, false, true, false]),
        (APPEND, false, [false, true, true, false, false, false]),
        (READ | WRITE, false, [true, true, true, true, true, true]),
        (0, false, [false, false, true, false, false, false]),
        // A pipe has no appending.
        (APPEND, true, [false, false, true, false, false, false]),
        (WRITE, true, [false, true, true, false, true, false]),
    ];
    let mut made = 0;
    for (granted, pipe, allowed) in handles {
        let handle = open_for(granted | SYNCHRONIZE, pipe)?;
        let none = file::Buffer::NONE;
        let requests = [
            file::user_transfer(handle, IRP_MJ_READ, none),
            file::user_transfer(handle, IRP_MJ_WRITE, none),
            file::user_control(handle, IRP_MJ_DEVICE_CONTROL, control(0), none, none),
            file::user_control(handle, IRP_MJ_DEVICE_CONTROL, control(1), none, none),
            file::user_control(handle, IRP_MJ_FILE_SYSTEM_CONTROL, control(2), none, none),
            file::user_control(handle, IRP_MJ_DEVICE_CONTROL, control(3), none, none),
        ];
        let before = SERVED.load(Ordering::Acquire);
        // Kernel mode asks for nothing of its handle.
        let kernel = [
            file::read(handle, &mut []),
            file::write(handle, &[]),
            file::device_control(handle, control(3), &[], &mut []),
        ];
        let served = SERVED.load(Ordering::Acquire) - before;
        file::close(handle);
        for (got, allowed) in requests.iter().zip(allowed) {
            made += 1;
            match (got, allowed) {
                (Ok(r), true) if r.status == STATUS_SUCCESS => {}
                (Ok(r), false) if r.status == STATUS_ACCESS_DENIED => {}
                (Ok(_), false) => {
                    return Err(
                        "a user-mode request went through a handle not granted the access it needs",
                    );
                }
                _ => return Err("a user-mode request the handle allows was refused"),
            }
        }
        if served != 3
            || kernel
                .iter()
                .any(|r| r.map(|r| r.status) != Ok(STATUS_SUCCESS))
        {
            return Err("a kernel-mode request was held to its handle's access");
        }
        made += 3;
    }
    // Every handle's three kernel requests, and the user requests
    // allowed: the driver saw no other.
    let allowed: u32 = handles
        .iter()
        .map(|(_, _, allowed)| allowed.iter().filter(|a| **a).count() as u32)
        .sum();
    if SERVED.swap(0, Ordering::AcqRel) != allowed + 3 * handles.len() as u32 {
        return Err("the driver was sent a request the I/O manager refused");
    }
    // `KernelFile` opened under `UserMode` with only `FILE_READ_ATTRIBUTES`
    // must enforce its granted access mask on every I/O method rather than
    // escalating to unrestricted `KernelMode` I/O.
    let user_rq = crate::syscall::capture::Requestor::user();
    let ro_req = OpenRequest {
        desired_access: 0x0080 | SYNCHRONIZE, // FILE_READ_ATTRIBUTES | SYNCHRONIZE
        ..OpenRequest::new(DEVICE)
    };
    let (kf, _) = file::KernelFile::open(&ro_req, &user_rq)
        .map_err(|_| "KernelFile::open(UserMode) failed")?;
    let mut rbuf = [0u8; 4];
    let denied = |r: Result<file::IoResult, file::IoError>| matches!(r, Err(file::IoError::Handle(st)) if st.as_raw() == STATUS_ACCESS_DENIED);
    if !denied(kf.read_at(0, &mut rbuf))
        || !denied(kf.write_at(0, &[1]))
        || !denied(kf.flush())
        || !denied(kf.set_information(20, &[0; 8]))
        || !denied(kf.device_control(control(2), &[], &mut []))
    {
        return Err("KernelFile opened under UserMode bypassed granted access checks");
    }
    drop(kf);
    // `KernelFile::from_granted` on a read-only user handle must also refuse
    // write/flush/IOCTL escalation AND keep `IRP_MJ_CLEANUP` balanced.
    let ro_h = open_for(READ | SYNCHRONIZE, false)?;
    let ro_granted = crate::object::handle::lookup::<FILE_OBJECT, crate::object::handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(ro_h),
        &user_rq,
    )
    .map_err(|_| "handle::lookup on read-only user handle failed")?;
    let kf_from = file::KernelFile::from_granted(&ro_granted, &user_rq)
        .map_err(|_| "KernelFile::from_granted(UserMode) failed")?;
    if !denied(kf_from.write_at(0, &[1]))
        || !denied(kf_from.flush())
        || !denied(kf_from.set_information(20, &[0; 8]))
        || !denied(kf_from.device_control(control(2), &[], &mut []))
    {
        drop(kf_from);
        drop(ro_granted);
        file::close(ro_h);
        return Err("KernelFile::from_granted bypassed read-only granted access");
    }
    drop(kf_from);
    drop(ro_granted);
    // Wrapping a capability-checked `Granted<FILE_OBJECT, NoAccess>` via
    // `KernelFile::from_granted` must preserve `UserMode` access enforcement
    // and send `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` cleanly once on teardown.
    CLEANUPS.store(0, Ordering::Release);
    CLOSES.store(0, Ordering::Release);
    let ro_h2 = open_for(FILE_READ_DATA, false)?;
    let granted_ro = crate::object::handle::lookup::<FILE_OBJECT, crate::object::handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(ro_h2),
        &user_rq,
    )
    .map_err(|_| "handle::lookup for KernelFile::from_granted failed")?;
    let kf_once = file::KernelFile::from_granted(&granted_ro, &user_rq)
        .map_err(|_| "KernelFile::from_granted failed")?;
    if kf_once.write_at(0, &[0u8; 4]).is_ok() {
        drop(kf_once);
        drop(granted_ro);
        file::close(ro_h2);
        return Err("KernelFile::from_granted bypassed UserMode write check");
    }
    drop(kf_once);
    drop(granted_ro);
    file::close(ro_h2);
    if CLEANUPS.load(Ordering::Acquire) != 1 || CLOSES.load(Ordering::Acquire) != 1 {
        return Err("KernelFile::from_granted sent duplicate IRP_MJ_CLEANUP");
    }
    if SERVED.swap(0, Ordering::AcqRel) != 0 {
        return Err("driver received IRP for a KernelFile operation that lacked access");
    }
    // Concurrent last-handle close while a second `PendingHandle` is reserved
    // and then dropped unpublished: `undo_handle_claim` drops `HandleCount`
    // from 1 -> 0 and must run `FILE_TYPE`'s `CloseProcedure` (`IRP_MJ_CLEANUP`)
    // once (without double-cleanup in `file::deleted`).
    CLEANUPS.store(0, Ordering::Release);
    CLOSES.store(0, Ordering::Release);
    let close_race = (|| -> Result<(), &'static str> {
        let h_live = open_for(FILE_READ_DATA, false)?;
        let granted_live = crate::object::handle::lookup::<
            FILE_OBJECT,
            crate::object::handle::NoAccess,
        >(nk_ntabi::ob::Handle::from_u64(h_live), &user_rq)
        .map_err(|_| {
            file::close(h_live);
            "handle::lookup for PendingHandle close-race test failed"
        })?;
        let pending_dup = crate::object::handle::PendingHandle::reserve_typed(
            &granted_live,
            FILE_READ_DATA,
            crate::lib::object::handles::Attributes::default(),
            false,
        )
        .map_err(|_| {
            file::close(h_live);
            "PendingHandle::reserve_typed for close-race test failed"
        })?;
        drop(granted_live);
        file::close(h_live);
        drop(pending_dup);
        if CLEANUPS.load(Ordering::Acquire) != 1 || CLOSES.load(Ordering::Acquire) != 1 {
            return Err("PendingHandle drop at HandleCount 1->0 lost or duplicated IRP_MJ_CLEANUP");
        }
        Ok(())
    })();
    file::close(ro_h);
    close_race?;
    Ok(made + 9)
}

/// The low half of the address space holds firmware's runtime memory
/// besides the user range, mapped and writable. It is not user mode's
/// to name: a request whose buffer touches it is refused with the
/// access violation of a buffer that is not there, by every probe, and
/// no driver sees it. Returns the requests made.
fn firmware_buffer() -> Result<u32, &'static str> {
    let region = memory::firmware_regions()
        .map(|(region, _)| region)
        .find(|r| r.phys > user::LOWEST_USER_ADDRESS && r.end() <= user::USER_PROBE_ADDRESS)
        .ok_or("firmware has no runtime region in the user range")?;
    // SAFETY: negative test probing firmware address as user-mode buffer.
    let firmware = unsafe {
        file::Buffer::from_raw(
            core::ptr::with_exposed_provenance_mut(region.phys as usize),
            16,
        )
    };
    let handle = open_for(0x1F_01FF, false)?;
    let none = file::Buffer::NONE;
    let control = |method| ctl_code(0x22, 0x801, method, 0);
    let device = IRP_MJ_DEVICE_CONTROL;
    let requests = [
        file::user_transfer(handle, IRP_MJ_READ, firmware),
        file::user_transfer(handle, IRP_MJ_WRITE, firmware),
        file::user_control(handle, device, control(METHOD_BUFFERED), firmware, none),
        file::user_control(handle, device, control(METHOD_BUFFERED), none, firmware),
        file::user_control(handle, device, control(METHOD_IN_DIRECT), none, firmware),
        file::user_control(handle, device, control(METHOD_OUT_DIRECT), none, firmware),
    ];
    file::close(handle);
    let served = SERVED.swap(0, Ordering::AcqRel);
    if requests
        .iter()
        .any(|r| r.map(|r| r.status) != Ok(STATUS_ACCESS_VIOLATION))
    {
        return Err("a user-mode request was let name firmware's memory as its buffer");
    }
    if served != 0 {
        return Err("the driver was sent a request whose buffer is firmware's memory");
    }
    // The last byte of a range is firmware's, or the first.
    if user::UserRange::new(region.phys as usize - 1, 2).is_some()
        || user::UserRange::new(region.end() as usize - 1, 2).is_some()
    {
        return Err("a range that runs into or out of firmware's memory passed as user memory");
    }
    if user::frame_of(region.phys).is_some() {
        return Err("a page of firmware's memory was found as a user page");
    }
    Ok(requests.len() as u32)
}

/// A user-mode requestor's buffer is probed when the request is made
/// and may be gone when the results are copied to it. The fault is the
/// request's final status, as on Windows, where the exception of the
/// copy becomes `IoStatus.Status`: what the system service returns for
/// a request the driver pended. For one the driver completed before
/// its dispatch routine returned, the service returns the routine's
/// own status. Either way the driver kept its contract. Returns the
/// requests made.
fn copy_out_fault() -> Result<u32, &'static str> {
    let handle = open_for(0x1F_01FF, false)?;
    let out_ptr: *mut u8 = core::ptr::with_exposed_provenance_mut(USER_OUTPUT as usize);
    // SAFETY: user-mode VA mapped below per iteration.
    let output = unsafe { file::Buffer::from_raw(out_ptr, 8) };
    let mut results = [Err(IoError::NoMemory); 2];
    for (result, code) in results.iter_mut().zip([GONE, GONE_PENDED]) {
        if user::map_pages(USER_OUTPUT, 1).is_err() {
            file::close(handle);
            return Err("cannot map a user page");
        }
        *result = file::user_control(
            handle,
            IRP_MJ_DEVICE_CONTROL,
            code,
            file::Buffer::NONE,
            output,
        );
        if user::frame_of(USER_OUTPUT).is_some() {
            user::unmap_pages(USER_OUTPUT, 1);
            file::close(handle);
            return Err("the driver was not sent the request, or left the buffer mapped");
        }
    }
    file::close(handle);
    SERVED.store(0, Ordering::Release);
    if matches!(results[0], Err(IoError::StatusMismatch { .. })) {
        return Err("results that could not be copied out were blamed on the driver's statuses");
    }
    let came_back = |status| {
        Ok(IoResult {
            status,
            information: 8,
        })
    };
    if results[0] != came_back(STATUS_SUCCESS) {
        return Err("a request completed at once did not return its dispatch routine's status");
    }
    if results[1] != came_back(STATUS_ACCESS_VIOLATION) {
        return Err("a pended request whose results could not be copied did not end as the fault");
    }

    // Driver tampering with `IRP.UserBuffer` or `IRP.UserIosb` during dispatch
    // must not redirect NK's completion copy-out away from the probed caller targets.
    if user::map_pages(USER_OUTPUT, 2).is_err() {
        return Err("cannot map two user pages for tamper check");
    }
    let tamper_res = (|| -> Result<(), &'static str> {
        DECOY_BASE.store(out_ptr.wrapping_add(0x1000), Ordering::Release);
        let h = open_for(0x1F_01FF, false)?;
        let out_r = user::UserRange::from_allocation(USER_OUTPUT, 8).ok_or("out_r invalid")?;
        let decoy_r =
            user::UserRange::from_allocation(USER_OUTPUT + 0x1000, 8).ok_or("decoy_r invalid")?;
        let iosb_r = user::UserRange::from_allocation(
            USER_OUTPUT + 0x0080,
            size_of::<nk_ntabi::io::IO_STATUS_BLOCK>(),
        )
        .ok_or("iosb_r invalid")?;
        let decoy_iosb_r = user::UserRange::from_allocation(
            USER_OUTPUT + 0x1080,
            size_of::<nk_ntabi::io::IO_STATUS_BLOCK>(),
        )
        .ok_or("decoy_iosb_r invalid")?;
        let zeros = [0u8; 8];
        user::copy_to_user(out_r, &zeros).ok();
        user::copy_to_user(decoy_r, &zeros).ok();

        // 1. Synchronous buffered IOCTL where driver overwrites `UserBuffer`.
        let r_sync = file::user_control(
            h,
            IRP_MJ_DEVICE_CONTROL,
            REWRITE_TARGET,
            file::Buffer::NONE,
            output,
        );
        let mut got_out = [0u8; 8];
        let mut got_decoy = [0u8; 8];
        user::copy_from_user(&mut got_out, out_r).ok();
        user::copy_from_user(&mut got_decoy, decoy_r).ok();
        if r_sync != came_back(STATUS_SUCCESS) || got_out != [0xA5; 8] || got_decoy != [0u8; 8] {
            file::close(h);
            return Err("sync completion followed driver-rewritten IRP.UserBuffer");
        }

        // 2. Asynchronous buffered IOCTL where driver overwrites both `UserBuffer` and `UserIosb`.
        user::copy_to_user(out_r, &zeros).ok();
        user::copy_to_user(decoy_r, &zeros).ok();
        let pending_iosb = [0xFFu8; size_of::<nk_ntabi::io::IO_STATUS_BLOCK>()];
        user::copy_to_user(iosb_r, &pending_iosb).ok();
        user::copy_to_user(decoy_iosb_r, &pending_iosb).ok();
        let user_rq = crate::syscall::capture::Requestor::user();
        let run_async =
            |in_buf, out_buf, iosb: *mut IO_STATUS_BLOCK| -> Result<NTSTATUS, &'static str> {
                let ah = open_for(0x1F_01FF, false)?;
                let (fref, granted) =
                    file::reference_file_for_io(ah, &user_rq, file::control_needs(REWRITE_TARGET))
                        .map_err(|_| {
                            file::close(ah);
                            "reference_file_for_io failed"
                        })?;
                let cp = crate::process::process::CurrentProcess::get()
                    .ok_or("no CurrentProcess in tamper check")?;
                // SAFETY: caller buffers/IOSB are mapped user pages or empty/null.
                let r = unsafe {
                    file::control_referenced_async(
                        fref,
                        granted,
                        IRP_MJ_DEVICE_CONTROL,
                        REWRITE_TARGET,
                        in_buf,
                        out_buf,
                        &user_rq,
                        file::AsyncCompletion {
                            event_handle: None,
                            apc_routine: 0,
                            apc_context: 0,
                            iosb: crate::syscall::capture::DeferredIosb::from_user_raw(iosb, &cp),
                        },
                    )
                };
                file::close(ah);
                r.map(nk_ntabi::status::NtSuccess::as_raw)
                    .map_err(|_| "control_referenced_async failed")
            };
        file::close(h);
        let r_async = run_async(
            file::Buffer::NONE,
            output,
            out_ptr.wrapping_add(0x0080).cast(),
        );
        user::copy_from_user(&mut got_out, out_r).ok();
        user::copy_from_user(&mut got_decoy, decoy_r).ok();
        let mut got_iosb = [0u8; size_of::<nk_ntabi::io::IO_STATUS_BLOCK>()];
        let mut got_decoy_iosb = [0u8; size_of::<nk_ntabi::io::IO_STATUS_BLOCK>()];
        user::copy_from_user(&mut got_iosb, iosb_r).ok();
        user::copy_from_user(&mut got_decoy_iosb, decoy_iosb_r).ok();
        if r_async != Ok(STATUS_SUCCESS)
            || got_out != [0xA5; 8]
            || got_decoy != [0u8; 8]
            || got_iosb == pending_iosb
            || got_decoy_iosb != pending_iosb
        {
            return Err("async completion followed driver-rewritten UserBuffer or UserIosb");
        }

        // 3. Non-input user IRP + null-IOSB async IRP: driver forging
        // `IRP_INPUT_OPERATION`, `UserBuffer`, or `UserIosb` must not redirect copy-out.
        user::copy_to_user(decoy_r, &zeros).ok();
        user::copy_to_user(decoy_iosb_r, &pending_iosb).ok();
        run_async(output, file::Buffer::NONE, core::ptr::null_mut()).ok();
        user::copy_from_user(&mut got_decoy, decoy_r).ok();
        user::copy_from_user(&mut got_decoy_iosb, decoy_iosb_r).ok();
        if got_decoy != [0u8; 8] || got_decoy_iosb != pending_iosb {
            return Err("non-input or null-IOSB user IRP fell back to driver-forged targets");
        }

        // 4. `IoReuseIrp` and `IoInitializeIrp` must clear captured private user
        // targets and `target_process`.
        let mut sys_buf = [0x3Cu8; 8];
        let mut reuse_ok = true;
        for direct_init in [false, true] {
            let t_irp = irp::alloc(1);
            if t_irp.is_null() {
                return Err("irp::alloc failed in IoReuseIrp test");
            }
            let mut run_once = |buf: *mut c_void, info: usize, enroll: bool| {
                // SAFETY: `t_irp` is a live NK-allocated IRP kept by `requestor_keeps`.
                unsafe {
                    irp::requestor_keeps(t_irp);
                    irp::set_requestor_room(t_irp, 8);
                    (*t_irp).RequestorMode = USER_MODE;
                    (*t_irp).Flags = IRP_BUFFERED_IO | IRP_INPUT_OPERATION;
                    (*t_irp).SystemBuffer = sys_buf.as_mut_ptr().cast();
                    (*t_irp).UserBuffer = buf;
                    irp::bind_current_thread(t_irp);
                    if enroll {
                        irp::enroll_sync_irp(t_irp, 0, true);
                    }
                    complete_with(t_irp, STATUS_SUCCESS, info);
                }
            };
            user::copy_to_user(out_r, &zeros).ok();
            user::copy_to_user(decoy_r, &zeros).ok();
            run_once(out_ptr.cast(), 0, true);
            // SAFETY: `t_irp` was just completed and kept for reuse/reinit.
            unsafe {
                if direct_init {
                    crate::io::exports::IoInitializeIrp(t_irp, (*t_irp).Size, (*t_irp).StackCount)
                } else {
                    crate::io::exports::IoReuseIrp(t_irp, STATUS_SUCCESS)
                }
            }
            run_once(out_ptr.wrapping_add(0x1000).cast(), 8, false);
            // SAFETY: `t_irp` was just completed and kept for this free.
            unsafe { irp::free(t_irp) };
            user::copy_from_user(&mut got_out, out_r).ok();
            user::copy_from_user(&mut got_decoy, decoy_r).ok();
            reuse_ok &= got_out == [0u8; 8] && got_decoy == [0x3C; 8];
        }
        if !reuse_ok {
            return Err("IoReuseIrp/IoInitializeIrp retained stale private user targets");
        }

        // 5. KernelMode I/O (`ZwDeviceIoControlFile` / async `KernelMode` IRP)
        // with driver-probed `Prot::USER_RW` user-range input/output/IOSB
        // buffers must route through fault-safe user copy (never SMAP/PAN-faulting
        // on `copy_nonoverlapping` or `raw_iosb.write`).
        {
            const SMAP_USER_VA: u64 = USER_OUTPUT + 0x4000;
            let smap_frame = memory::OwnedFrame::alloc().ok_or("cannot alloc USER_RW frame")?;
            let smap_map = memory::map::KernelMapping::map_fixed_at(
                SMAP_USER_VA,
                smap_frame.pa(),
                1,
                crate::lib::memory::pt::Prot::USER_RW,
            )
            .map_err(|_| "cannot map Prot::USER_RW page for KernelMode IO test")?;
            let smap_ptr: *mut u8 = out_ptr.wrapping_add(0x4000);
            let kh_sync = open_for(0x1F_01FF, false)?;
            let async_req = OpenRequest {
                desired_access: 0x1F_01FF,
                create_options: 0,
                ..OpenRequest::new(DEVICE)
            };
            let (kh_async, _) = file::open(&async_req).map_err(|_| {
                file::close(kh_sync);
                "open async handle for KernelMode USER_RW test failed"
            })?;
            let in_r = user::UserRange::from_allocation(SMAP_USER_VA, 8).ok_or("in_r invalid")?;
            let kout_r = user::UserRange::from_allocation(SMAP_USER_VA + 0x100, 8)
                .ok_or("kout_r invalid")?;
            let kiosb_r = user::UserRange::from_allocation(
                SMAP_USER_VA + 0x200,
                size_of::<IO_STATUS_BLOCK>(),
            )
            .ok_or("kiosb_r invalid")?;
            let pat = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
            let expected = [0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77];
            user::copy_to_user(in_r, &pat).ok();
            let mut kernel_io_ok = true;
            for h_k in [kh_sync, kh_async] {
                user::copy_to_user(kout_r, &[0u8; 8]).ok();
                user::copy_to_user(kiosb_r, &[0xFFu8; size_of::<IO_STATUS_BLOCK>()]).ok();
                // SAFETY: `h_k` is a live handle; `Prot::USER_RW` page is mapped for this call.
                let st = unsafe {
                    crate::syscall::zw::ZwDeviceIoControlFile(
                        nk_ntabi::ob::Handle::from_u64(h_k),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        smap_ptr.wrapping_add(0x200).cast(),
                        ECHO_BUFFERED,
                        smap_ptr.cast(),
                        8,
                        smap_ptr.wrapping_add(0x100).cast(),
                        8,
                    )
                };
                let mut got = [0u8; 8];
                let mut got_kiosb = [0u8; size_of::<IO_STATUS_BLOCK>()];
                user::copy_from_user(&mut got, kout_r).ok();
                user::copy_from_user(&mut got_kiosb, kiosb_r).ok();
                kernel_io_ok &= st == STATUS_SUCCESS
                    && got == expected
                    && got_kiosb[..4] == STATUS_SUCCESS.to_le_bytes();
            }
            file::close(kh_sync);
            file::close(kh_async);
            drop(smap_map);
            drop(smap_frame);
            if !kernel_io_ok {
                return Err("KernelMode ZwDeviceIoControlFile with USER_RW buffers failed");
            }
        }

        // 6. Synchronous scatter read (`send_async_referenced_ex` with `sync_wait`)
        // must return the kernel completion status rather than re-reading
        // `UserIosb.Status` back from Ring 3 memory.
        {
            let sh = open_for(0x1F_01FF, false)?;
            let cp = crate::process::process::CurrentProcess::get()
                .ok_or("no CurrentProcess in scatter sync_wait check")?;
            let unmapped_iosb: *mut IO_STATUS_BLOCK = out_ptr.wrapping_add(0x2000).cast();
            let segs = [USER_OUTPUT as usize];
            // SAFETY: `segs[0]` is a mapped user page; `unmapped_iosb` intentionally
            // tests that `sync_wait` does not read its return status back from Ring 3.
            let st_scatter = unsafe {
                file::transfer_scatter_gather_async(
                    sh,
                    IRP_MJ_READ,
                    None,
                    0,
                    0,
                    crate::syscall::capture::DeferredIosb::from_user_raw(unmapped_iosb, &cp),
                    &segs,
                    crate::memory::PAGE_SIZE,
                    Some(SCATTER_PEND_OFFSET),
                    &user_rq,
                )
            };
            file::close(sh);
            if st_scatter.map(nk_ntabi::status::NtSuccess::as_raw) != Ok(STATUS_SUCCESS) {
                return Err("scatter sync_wait read completion status back from user IOSB");
            }
        }

        // 7. `FsRtlGetCurrentProcessLoaderList` (`loader_list_from_peb`) must
        // refuse kernel-range or wrapping `PEB->Ldr` pointers.
        {
            let peb_ldr_r =
                user::UserRange::from_allocation(USER_OUTPUT + 0x18, size_of::<usize>())
                    .ok_or("peb_ldr_r invalid")?;
            let kernel_ldr: usize = 0xFFFF_8000_0000_0000;
            user::copy_to_user(peb_ldr_r, &kernel_ldr.to_ne_bytes()).ok();
            if !crate::fsrtl::loader_list_from_peb(USER_OUTPUT as usize).is_null() {
                return Err("loader_list_from_peb accepted kernel-range PEB->Ldr");
            }
            let edge_ldr: usize = (user::USER_PROBE_ADDRESS - 8) as usize;
            user::copy_to_user(peb_ldr_r, &edge_ldr.to_ne_bytes()).ok();
            if !crate::fsrtl::loader_list_from_peb(USER_OUTPUT as usize).is_null() {
                return Err("loader_list_from_peb accepted boundary-straddling PEB->Ldr");
            }
            let ok_ldr: usize = 0x20000;
            user::copy_to_user(peb_ldr_r, &ok_ldr.to_ne_bytes()).ok();
            if crate::fsrtl::loader_list_from_peb(USER_OUTPUT as usize).addr() != 0x20010 {
                return Err("loader_list_from_peb rejected valid user PEB->Ldr");
            }
        }

        Ok(())
    })();
    user::unmap_pages(USER_OUTPUT, 2);
    SERVED.store(0, Ordering::Release);
    tamper_res?;
    Ok(4)
}

/// A driver may pend a create request and complete it later. The open
/// waits, as `IoCreateFile` does: what the request points to (the
/// security context, the access state) is there until then, and the
/// open ends as the request was completed. Returns the opens made.
fn pended_open() -> Result<u32, &'static str> {
    const READ: u32 = 0x0012_0089;
    let open = |name| {
        ASKED_AT_COMPLETION[0].store(0, Ordering::Release);
        ASKED_AT_COMPLETION[1].store(0, Ordering::Release);
        let request = OpenRequest {
            desired_access: READ,
            ..OpenRequest::new(name)
        };
        let before = time::interrupt_time();
        let opened = file::open(&request);
        let asked = [
            ASKED_AT_COMPLETION[0].load(Ordering::Acquire),
            ASKED_AT_COMPLETION[1].load(Ordering::Acquire),
        ];
        // The timer's 20 ms is the least the open can have waited.
        (opened, time::interrupt_time() - before >= 200_000, asked)
    };
    CLEANUPS.store(0, Ordering::Release);
    CLOSES.store(0, Ordering::Release);
    let (opened, waited, asked) = open("\\Device\\NkRequestor\\pended+");
    let Ok((handle, information)) = opened else {
        return Err("a create the driver pended and then completed did not open the file");
    };
    let closed = file::close(handle);
    if information != OPENED_LATER || !waited {
        return Err("the open did not wait for the pended create and return what it reported");
    }
    if asked != [READ; 2] {
        return Err("a pended create's security context was not there when it was completed");
    }
    let requests = |cleanups, closes| {
        CLEANUPS.load(Ordering::Acquire) == cleanups && CLOSES.load(Ordering::Acquire) == closes
    };
    if closed != STATUS_SUCCESS || !requests(1, 1) {
        return Err("a file opened by a pended create was not cleaned up and closed, once");
    }
    let (opened, waited, asked) = open("\\Device\\NkRequestor\\pended-");
    if opened != Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED)) || !waited || asked != [READ; 2] {
        return Err("a create pended and then refused did not fail the open with its status");
    }
    if !requests(1, 1) {
        return Err("the driver heard more of a file whose pended create it refused");
    }
    Ok(2)
}

/// An open names its root by handle, and the handle is the requestor's:
/// Windows references it on behalf of the open's mode and asks no
/// access of it (`ObpLookupObjectName`). So a kernel handle is no root
/// for an open made for user mode, and no driver hears of that open;
/// the same entry by the name user mode has for it is one. Returns the
/// opens made.
fn user_root() -> Result<u32, &'static str> {
    // Granted nothing: no access is asked of a root.
    let request = OpenRequest {
        desired_access: 0,
        ..OpenRequest::new(DEVICE)
    };
    let kernel = file::open(&request)
        .map(|(handle, _)| handle)
        .map_err(|_| "the device did not open")?;
    let relative = |root, as_user: bool| {
        CREATES.store(0, Ordering::Release);
        let request = OpenRequest {
            root: Some(root),
            ..OpenRequest::new("below")
        };
        let opened = if as_user {
            file::open_for(&request, &crate::syscall::capture::Requestor::user())
        } else {
            file::open(&request)
        }
        .map(|(handle, _)| file::close(handle));
        (opened, CREATES.load(Ordering::Acquire))
    };
    let own = kernel & !nk_ntabi::ob::KERNEL_HANDLE;
    let opens = [
        relative(kernel, true),
        relative(own, true),
        relative(kernel, false),
        relative(own, false),
    ];
    file::close(kernel);
    if opens[0].0.is_ok() {
        return Err("an open for user mode was resolved from a kernel handle as its root");
    }
    if opens[0] != (Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE)), 0) {
        return Err("an open for user mode from a kernel handle was not an invalid handle");
    }
    if opens[1..]
        .iter()
        .any(|open| *open != (Ok(STATUS_SUCCESS), 1))
    {
        return Err("an open relative to a handle its requestor may use was refused");
    }
    Ok(opens.len() as u32)
}

/// The handle the opens of [`closed_at_once`] are given, for the thread
/// that closes it under them; whether that thread is to go on; and how
/// often it got there first.
static GUESSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static GUESSING: AtomicU32 = AtomicU32::new(0);
static GUESSED_RIGHT: AtomicU32 = AtomicU32::new(0);

/// Close the handle the next open will be given, again and again.
fn close_guessed(_: usize) {
    let alone = crate::kcore::smp::online_count() == 1;
    while GUESSING.load(Ordering::Acquire) == 1 {
        if file::close(GUESSED.load(Ordering::Acquire)) == STATUS_SUCCESS {
            GUESSED_RIGHT.fetch_add(1, Ordering::AcqRel);
        }
        if alone {
            thread::yield_now();
        }
    }
}

/// A handle's number can be guessed, so a handle can be closed by
/// another thread the instant it exists, while the open that made it
/// is still returning. Whoever closes it, the driver is sent one
/// cleanup and one close for each file it opened. Returns the opens
/// made.
fn closed_at_once() -> Result<u32, &'static str> {
    const ROUNDS: u32 = 2000;
    let wait = |ready: &dyn Fn() -> bool| {
        let deadline = time::interrupt_time() + 100_000_000;
        while !ready() && time::interrupt_time() < deadline {
            thread::yield_now();
        }
        ready()
    };
    let sent = || {
        (
            CLEANUPS.load(Ordering::Acquire),
            CLOSES.load(Ordering::Acquire),
        )
    };
    CLEANUPS.store(0, Ordering::Release);
    CLOSES.store(0, Ordering::Release);
    // Every open is given the lowest free number: the same each time.
    let (handle, _) =
        file::open(&OpenRequest::new(DEVICE)).map_err(|_| "the device did not open")?;
    file::close(handle);
    if sent() != (1, 1) {
        return Err("a file opened and closed was not cleaned up and closed once");
    }
    GUESSED.store(handle, Ordering::Release);
    GUESSED_RIGHT.store(0, Ordering::Release);
    GUESSING.store(1, Ordering::Release);
    let threads = thread::count();
    thread::create(close_guessed, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
    let mut verdict = Ok(ROUNDS);
    for round in 1..=ROUNDS {
        match file::open(&OpenRequest::new(DEVICE)) {
            // Closed here, unless the other thread was first.
            Ok((handle, _)) => drop(file::close(handle)),
            Err(_) => {
                verdict = Err("the device did not open");
                break;
            }
        }
        // The close request is the last a file's driver hears of it.
        if !wait(&|| sent().1 == round + 1) {
            verdict = Err("a file whose handle was closed was never closed for its driver");
            break;
        }
        if sent().0 != round + 1 {
            verdict = Err("a file whose handle was closed under its open was cleaned up twice");
            break;
        }
    }
    GUESSING.store(0, Ordering::Release);
    thread::settle(threads);
    kprintln!(
        "io: handles closed by the thread that guessed them: {}",
        GUESSED_RIGHT.load(Ordering::Acquire)
    );
    verdict
}

/// A dispatch routine that returns success for a create request it has
/// not completed breaks the driver's contract, and the driver may still
/// hold the IRP, which points at the opener's stack. The system stops,
/// naming the routine.
pub(super) static CREATE_NOT_COMPLETED: Group = Group {
    names: &["neg.create-not-completed"],
    run: create_not_completed,
    manual: true,
};

fn create_not_completed(r: &mut Report, _: &BootInfo) {
    kprintln!("NK-NEG-ARMED neg.create-not-completed");
    let opened = with_driver(|| {
        Ok(
            file::open(&OpenRequest::new("\\Device\\NkRequestor\\abandoned!"))
                .map_or_else(|s| s.as_raw().cast_unsigned(), |_| 0),
        )
    });
    r.fail(
        "neg.create-not-completed",
        format_args!(
            "a driver returned success for a create it had not completed, and the open came back: {opened:x?}"
        ),
    );
}

fn run(r: &mut Report, _: &BootInfo) {
    let mut counted = |name, result: Result<u32, &'static str>| match result {
        Ok(n) => r.ok_with(name, format_args!("requests: {n}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    };
    counted("io.user.access", with_driver(access));
    counted("io.user.firmware-buffer", with_driver(firmware_buffer));
    counted("io.user.copy-out-fault", with_driver(copy_out_fault));
    counted("io.open.pended", with_driver(pended_open));
    counted("io.open.user-root", with_driver(user_root));
    counted("io.open.closed-at-once", with_driver(closed_at_once));
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP, &CREATE_NOT_COMPLETED];
