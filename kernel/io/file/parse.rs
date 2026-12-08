//! File and device name parsing, creation, cleanup, and teardown
//! (`IopParseDevice`, `IopParseFile`, `IRP_MJ_CREATE`/`CLEANUP`/`CLOSE`).

use super::super::{TAG_FILE_NAME, device, irp, mount};
use super::{
    IoError, IoResult, NK_FILE_EXT_MAGIC, NkFileExt, alloc_file_object, clear_file_flags,
    related_device, request, set_file_flags, start, submit,
};
use crate::memory::pool;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{PreviousMode, Requestor};
use crate::{kcore, security};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::se::{ACCESS_STATE, AUX_ACCESS_DATA};
use nk_ntabi::status::*;

/// `FILE_VALID_PIPE_OPTION_FLAGS` and `FILE_VALID_MAILSLOT_OPTION_FLAGS`
/// (`ntifs.h`): write-through and the two synchronous modes.
const FILE_VALID_PIPE_OPTION_FLAGS: u32 = 0x32;

/// What is opened.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    /// A file or device (`NtCreateFile`): `IRP_MJ_CREATE`.
    File,
    /// An instance of a named pipe (`NtCreateNamedPipeFile`):
    /// `IRP_MJ_CREATE_NAMED_PIPE`, with these parameters.
    NamedPipe(NAMED_PIPE_CREATE_PARAMETERS),
    /// A mailslot (`NtCreateMailslotFile`): `IRP_MJ_CREATE_MAILSLOT`,
    /// with these parameters.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    Mailslot(MAILSLOT_CREATE_PARAMETERS),
}

/// An open, as the system services take it.
pub(crate) struct OpenRequest<'a> {
    /// A path in the object namespace; relative to `root` if there is
    /// one.
    pub name: &'a str,
    /// A handle to a directory object or to an open file
    /// (`OBJECT_ATTRIBUTES.RootDirectory`).
    pub root: Option<u64>,
    pub desired_access: u32,
    pub share_access: u32,
    pub create_options: u32,
    pub disposition: u32,
    pub kind: Kind,
}

impl<'a> OpenRequest<'a> {
    /// Open what `name` leads to, as the oracle's runner does on
    /// Windows for a plain `open` step: for reading and writing,
    /// synchronously, shared with nobody, and only if it exists.
    pub(crate) const fn new(name: &'a str) -> Self {
        Self {
            name,
            root: None,
            // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            desired_access: 0xC010_0000,
            share_access: 0,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            disposition: FILE_OPEN,
            kind: Kind::File,
        }
    }
}

/// RAII registration of an in-flight stack [`OpenPacket`] on the current
/// thread's intrusive LIFO stack (zero lock, zero heap allocation).
struct OpenPacketGuard {
    prev: kcore::thread::OpenPacketHead,
    pkt: kcore::thread::OpenPacketHead,
}

impl OpenPacketGuard {
    fn enter(pkt: kcore::thread::OpenPacketHead) -> Self {
        kcore::thread::guard_enter();
        let prev = kcore::thread::swap_open_packet_head(pkt);
        Self { prev, pkt }
    }
}

impl Drop for OpenPacketGuard {
    fn drop(&mut self) {
        let popped = kcore::thread::swap_open_packet_head(self.prev);
        debug_assert_eq!(
            popped.addr(),
            self.pkt.addr(),
            "OpenPacketGuard dropped out of LIFO order"
        );
        kcore::thread::guard_leave();
    }
}

/// True iff `addr` is a live [`OpenPacket`] registered on the current thread's
/// intrusive stack.
fn is_active_open_packet_addr(addr: usize) -> bool {
    if addr == 0 {
        return false;
    }
    let mut cur = kcore::thread::open_packet_head();
    while !cur.is_null() {
        if cur.addr() == addr {
            return true;
        }
        // SAFETY: every node on this thread's `open_packet_head` chain is a
        // live `#[repr(C)] OpenPacket` on this thread's stack whose first field
        // is `prev: OpenPacketHead`, unlinked before its stack frame leaves.
        cur = unsafe { cur.as_ptr().cast::<kcore::thread::OpenPacketHead>().read() };
    }
    false
}

/// Magic tag still carried on [`OpenPacket`] for diagnostics alongside
/// per-thread intrusive stack membership.
const OPEN_PACKET_MAGIC: u64 = u64::from_le_bytes(*b"NKOPNPKT");

/// Maximum number of `STATUS_REPARSE` redirections followed during one open
/// (matching Windows' `MAX_REPARSE` bound).
const MAX_REPARSE: usize = 32;

/// Internal parse context passed through `ob::open_by_name_with_state` into
/// [`parse_device`] / [`parse_file`] (`IopParseDevice` / `IopParseFile`).
///
/// `prev` MUST remain the first field (`offset_of!(OpenPacket, prev) == 0`) so
/// [`is_active_open_packet_addr`] can walk the per-thread intrusive chain.
#[repr(C)]
pub(crate) struct OpenPacket<'a> {
    prev: kcore::thread::OpenPacketHead,
    magic: u64,
    request: &'a OpenRequest<'a>,
    extra: &'a Extra,
    requestor_mode: PreviousMode,
    related: Option<ObRef>,
    io_result: Option<IoResult>,
    granted: u32,
    reparse_name: Option<Vec<u16>>,
}

/// `DEVICE_TYPE`'s `OB_PARSE_METHOD` (`IopParseDevice`):
///
/// - When `object_type == &DEVICE_TYPE`, `remaining_name` is empty, and
///   `context` is not an [`OpenPacket`], returns a referenced pointer to the
///   `DEVICE_OBJECT` itself (enabling `ObReferenceObjectByName(IoDeviceObjectType)`
///   and `ObOpenObjectByName(IoDeviceObjectType)`).
/// - Otherwise (for `FILE_TYPE` or null `object_type`), performs the full
///   device/file open (`IRP_MJ_CREATE` / `NAMED_PIPE` / `MAILSLOT`), handles
///   `STATUS_REPARSE` without sending cleanup/close to the reparsing driver,
///   and returns the referenced `FILE_OBJECT`.
///
/// # Safety
/// Called by `ob::open_by_name_with_state` with a live `DEVICE_OBJECT` in
/// `parse_object`, valid `UNICODE_STRING`s, optional `ACCESS_STATE`, optional
/// [`OpenPacket`] in `context`, and a writable `*mut *mut c_void` in `object`.
pub(crate) unsafe extern "C" fn parse_device(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    _complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    _security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if parse_object.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let remainder_owned = unsafe {
        if remaining_name.is_null() || (*remaining_name).Length == 0 {
            alloc::vec::Vec::new()
        } else {
            let len = usize::from((*remaining_name).Length) / 2;
            let Some(view) = crate::foreign::ForeignSlice::from_raw((*remaining_name).Buffer, len)
            else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(vec) = view.try_to_vec() else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            vec
        }
    };
    let remainder = remainder_owned.as_slice();
    // Verify `context` against the current thread's active `OpenPacket` table
    // rather than trusting magic bytes in foreign memory.
    let is_pkt = is_active_open_packet_addr(context.addr());

    // Direct `DEVICE_OBJECT` lookup via `ObReferenceObjectByName` /
    // `ObOpenObjectByName` with `IoDeviceObjectType`.
    if !is_pkt
        && core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::DEVICE_TYPE,
        )
    {
        if !remainder.is_empty() {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        // SAFETY: `parse_object` is a live `DEVICE_OBJECT`; take a ref for caller.
        unsafe {
            let out_ref = ObRef::new(parse_object.cast());
            object.write_unaligned(out_ref.into_raw().cast());
        }
        return STATUS_SUCCESS;
    }

    if !object_type.is_null()
        && !core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::FILE_TYPE,
        )
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }

    // Default open parameters when invoked externally via `ObOpenObjectByName`
    // / `ObReferenceObjectByName` without an `OpenPacket`.
    let default_desired = if !access_state.is_null() {
        let as_ptr = access_state.cast::<ACCESS_STATE>();
        // SAFETY: `access_state` is a live `ACCESS_STATE` (raw-pointer read).
        unsafe {
            (&raw const (*as_ptr).RemainingDesiredAccess).read()
                | (&raw const (*as_ptr).PreviouslyGrantedAccess).read()
        }
    } else {
        0x0010_0000 // SYNCHRONIZE
    };
    let default_req = OpenRequest {
        name: "",
        root: None,
        desired_access: default_desired,
        share_access: 0x7, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        create_options: 0,
        disposition: FILE_OPEN,
        kind: Kind::File,
    };
    let mut default_loc_flags = 0u8;
    if attributes & nk_ntabi::ob::OBJ_CASE_INSENSITIVE == 0
        && !crate::registry::ob_case_insensitive()
    {
        default_loc_flags |= SL_CASE_SENSITIVE;
    }
    if attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0 {
        default_loc_flags |= SL_FORCE_ACCESS_CHECK;
    }
    let default_extra = Extra {
        location_flags: default_loc_flags,
        ..Extra::default()
    };

    // Extract `(req, extra, requestor_mode, related)` and optional output packet reference.
    let (request, extra, req_mode, related, pkt_ptr): (
        &OpenRequest<'_>,
        &Extra,
        PreviousMode,
        Option<ObRef>,
        *mut OpenPacket<'_>,
    ) = if is_pkt {
        // SAFETY: `is_pkt` verified `context` points to a live `OpenPacket`.
        let pkt = unsafe { &mut *context.cast::<OpenPacket<'_>>() };
        let rel = pkt.related.take();
        (
            pkt.request,
            pkt.extra,
            pkt.requestor_mode,
            rel,
            core::ptr::from_mut(pkt),
        )
    } else {
        (
            &default_req,
            &default_extra,
            PreviousMode::from_raw(access_mode),
            None,
            core::ptr::null_mut(),
        )
    };

    let device = parse_object.cast::<DEVICE_OBJECT>();
    // Finding the device and counting the open are two steps, and the
    // device may be deleted between them: `ob::open_by_name_with_state`
    // holds a pointer reference until the device's own count has been taken.
    // SAFETY: `device` is live during `parse_device`. A device still being
    // initialized is not opened.
    let live = unsafe {
        let counted = device::reference_unless_deleted(device);
        let ready =
            counted && device::DevPtr::from_raw(device).flags() & DO_DEVICE_INITIALIZING == 0;
        if counted && !ready {
            device::dereference(device);
        }
        ready
    };
    if !live {
        return STATUS_NO_SUCH_DEVICE;
    }
    let desired = object::FILE_TYPE.resolve_access(request.desired_access);
    let itself = remainder.is_empty() && related.is_none();
    const FILE_DEVICE_SECURE_OPEN: u32 = 0x100;
    let (has_vpb, secure_open) = {
        // SAFETY: the device is counted.
        let dev = unsafe { device::DevPtr::from_raw(device) };
        (
            !dev.vpb().is_null(),
            dev.characteristics() & FILE_DEVICE_SECURE_OPEN != 0,
        )
    };
    let force_check = extra.location_flags & SL_FORCE_ACCESS_CHECK != 0;
    if itself || secure_open {
        // SAFETY: `device` is a live counted device object.
        if let Err(status) = unsafe {
            crate::object::check_access(
                device.cast(),
                request.desired_access,
                req_mode,
                force_check,
            )
        } {
            // SAFETY: the count taken above.
            unsafe { device::dereference(device) };
            return status;
        }
    }
    let vpb = if has_vpb && !mount::direct_open(itself, desired) {
        // SAFETY: as above; at `PASSIVE_LEVEL`, as an open is.
        match unsafe { mount::mounted(device, itself) } {
            Ok(vpb) => vpb,
            Err(status) => {
                // SAFETY: the count taken above.
                unsafe { device::dereference(device) };
                return status;
            }
        }
    } else {
        core::ptr::null_mut()
    };
    // Validate `DeviceObjectHint` (when provided) belongs to the target
    // device stack and take a counted OB reference on it before creating the file.
    let hint_dev = if extra.device_object_hint != 0 {
        let hint_ptr =
            core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(extra.device_object_hint);
        // SAFETY: `device` is counted and `vpb` (when non-null) is referenced.
        let stack_base = unsafe {
            if !vpb.is_null() && !(*vpb).DeviceObject.is_null() {
                (*vpb).DeviceObject
            } else {
                device
            }
        };
        // SAFETY: `stack_base` is live; `reference_in_stack` checks pointer
        // equality under `DATABASE` before taking a reference.
        if !unsafe { device::reference_in_stack(stack_base, hint_ptr) } {
            // SAFETY: release references taken above.
            unsafe {
                if !vpb.is_null() {
                    mount::release(vpb);
                }
                device::dereference(device);
            }
            return STATUS_INVALID_DEVICE_OBJECT_PARAMETER;
        }
        hint_ptr
    } else {
        core::ptr::null_mut()
    };
    let body_and_ctx = alloc_file_object().and_then(|body| {
        // Pool-backed create context so `ACCESS_STATE`, `AUX_ACCESS_DATA`,
        // `IO_SECURITY_CONTEXT`, optional QoS, and pipe/mailslot parameters
        // stay at a fixed heap address while a driver holds the create IRP
        // (even across SEH unwind).
        const TAG_CREATE_CTX: u32 = u32::from_le_bytes(*b"IoCr");
        #[repr(C)]
        struct CreateContext {
            state: ACCESS_STATE,
            aux: AUX_ACCESS_DATA,
            qos: nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
            sec_ctx: IO_SECURITY_CONTEXT,
            pipe: NAMED_PIPE_CREATE_PARAMETERS,
            mailslot: MAILSLOT_CREATE_PARAMETERS,
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "zero-initializes pool-allocated C ABI CreateContext fields before SeCreateAccessState"
        )]
        // SAFETY: all-zero ABI placeholders initialized below before use.
        let zero_ctx = unsafe {
            CreateContext {
                state: core::mem::zeroed(),
                aux: core::mem::zeroed(),
                qos: extra.qos.unwrap_or_else(|| core::mem::zeroed()),
                sec_ctx: core::mem::zeroed(),
                pipe: match request.kind {
                    Kind::NamedPipe(pipe) => pipe,
                    _ => core::mem::zeroed(),
                },
                mailslot: match request.kind {
                    Kind::Mailslot(mailslot) => mailslot,
                    _ => core::mem::zeroed(),
                },
            }
        };
        let Ok(ctx_box) = crate::memory::pool::PoolBox::try_new(
            TAG_CREATE_CTX,
            crate::object::object::Opaque::new(zero_ctx),
        ) else {
            // SAFETY: sole unpublished reference to freshly allocated `body`.
            unsafe { object::dereference(body) };
            return None;
        };
        Some((body, ctx_box))
    });
    let Some((body, ctx_box)) = body_and_ctx else {
        // SAFETY: the count and the block's reference taken above.
        unsafe {
            if !hint_dev.is_null() {
                object::dereference(hint_dev.cast());
            }
            if !vpb.is_null() {
                mount::release(vpb);
            }
            device::dereference(device);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let file = body.cast::<FILE_OBJECT>();
    let ctx = crate::object::object::Opaque::as_ptr(&*ctx_box);
    // SAFETY: `ctx_box` is freshly allocated and exclusively owned before dispatch.
    let (state, aux, major, parameters) = unsafe {
        let state = &raw mut (*ctx).state;
        let aux = &raw mut (*ctx).aux;
        let qos_ptr = if extra.qos.is_some() {
            (&raw mut (*ctx).qos).cast()
        } else {
            core::ptr::null_mut()
        };
        (&raw mut (*ctx).sec_ctx).write(IO_SECURITY_CONTEXT {
            SecurityQos: qos_ptr,
            AccessState: state,
            DesiredAccess: desired,
            FullCreateOptions: request.create_options,
        });
        let sec_ctx_addr = (&raw mut (*ctx).sec_ctx) as u64;
        let options = create_options(request.disposition, request.create_options);
        let share = request.share_access as u16;
        let (major, parameters) = match request.kind {
            Kind::NamedPipe(_) => (
                IRP_MJ_CREATE_NAMED_PIPE,
                create_pipe_parameters(sec_ctx_addr, options, share, (&raw mut (*ctx).pipe) as u64),
            ),
            Kind::Mailslot(_) => (
                IRP_MJ_CREATE_MAILSLOT,
                create_pipe_parameters(
                    sec_ctx_addr,
                    options,
                    share,
                    (&raw mut (*ctx).mailslot) as u64,
                ),
            ),
            Kind::File => {
                let ea_len = extra.ea_buffer.as_ref().map_or(0, |b| b.len() as u32);
                (
                    IRP_MJ_CREATE,
                    create_parameters(sec_ctx_addr, options, extra.file_attributes, share, ea_len),
                )
            }
        };
        (state, aux, major, parameters)
    };
    // Disarm `PoolBox` drop across `call_driver` so an SEH unwind while a
    // driver still holds the create IRP leaves `CreateContext` pinned in pool.
    let ctx_raw = ctx_box.into_raw();
    // SAFETY: `device` is counted, so it is live; `file` is a fresh
    // zeroed object of the right size; `ctx_raw` stays pinned in pool until
    // reclaimed below after `wait_for_create()` returns.
    let result = unsafe {
        (*file).Type = IO_TYPE_FILE;
        (*file).Size = size_of::<FILE_OBJECT>() as i16;
        (*file).DeviceObject = device;
        (*file).Vpb = vpb.cast();
        (*file).RelatedFileObject = related.as_ref().map_or(core::ptr::null_mut(), ObRef::cast);
        if request.create_options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0
        {
            (*file).Flags.store(
                FO_SYNCHRONOUS_IO
                    | if request.create_options & FILE_SYNCHRONOUS_IO_ALERT != 0 {
                        FO_ALERTABLE_IO
                    } else {
                        0
                    },
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        kcore::wait::init_event_raw(
            &raw mut (*file).Lock,
            crate::kcore::EventKind::Synchronization,
            false,
        );
        kcore::wait::init_event_raw(
            &raw mut (*file).Event,
            crate::kcore::EventKind::Notification,
            false,
        );
        (*file).IrpList.Flink = &raw mut (*file).IrpList;
        (*file).IrpList.Blink = &raw mut (*file).IrpList;
        let _ = security::token::create_access_state(
            &mut *state.cast::<core::mem::MaybeUninit<_>>(),
            &mut *aux.cast::<core::mem::MaybeUninit<_>>(),
            desired,
            Some(FILE_GENERIC_MAPPING),
        );
        let named = set_name(file, remainder);
        // SAFETY: `file` is freshly allocated and owned by this open path.
        if let Some(file_ext) = super::ext_raw(file) {
            if !hint_dev.is_null() {
                file_ext
                    .device_hint
                    .store(hint_dev, core::sync::atomic::Ordering::Release);
            }
            if extra.txn_parameters != 0 {
                file_ext
                    .txn_parameters
                    .store(extra.txn_parameters, core::sync::atomic::Ordering::Release);
            }
        }
        let result = if named {
            self::request(file, major, parameters).and_then(|irp| {
                let view = irp.as_view();
                view.set_flags(
                    IRP_CREATE_OPERATION | IRP_SYNCHRONOUS_API | IRP_DEFER_IO_COMPLETION,
                );
                view.set_overlay(0, extra.allocation_size as u64);
                if extra.ecp_list != 0 {
                    view.set_user_buffer(core::ptr::with_exposed_provenance_mut(extra.ecp_list));
                }
                view.next_location()
                    .expect("create IRP has a next stack location")
                    .set_flags(extra.location_flags);
                if matches!(request.kind, Kind::File)
                    && let Some(ea) = extra.ea_buffer.as_deref()
                    && !ea.is_empty()
                {
                    let system = irp.alloc_system_buffer(ea.len());
                    if system.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    core::ptr::copy_nonoverlapping(ea.as_ptr(), system, ea.len());
                    view.set_system_buffer(system.cast());
                    view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                }
                match start(file, irp, req_mode)?.wait_for_create() {
                    Err(IoError::NotCompleted { dispatch_status }) => {
                        create_not_completed(related_device(file), major, dispatch_status)
                    }
                    result => result,
                }
            })
        } else {
            Err(IoError::NoMemory)
        };
        let granted = (&raw const (*state).PreviouslyGrantedAccess).read()
            | (&raw const (*state).RemainingDesiredAccess).read();
        security::token::delete_access_state(&mut *state);
        drop(crate::memory::pool::PoolBox::from_raw(ctx_raw));
        (*file).RelatedFileObject = core::ptr::null_mut();
        result.map(|r| (r, granted))
    };
    let status = match result {
        Ok((r, _)) if r.status == STATUS_REPARSE => {
            // The driver redirected the open to `(*file).FileName`.
            // Capture the new target path and tear down `file` WITHOUT
            // sending `IRP_MJ_CLEANUP`/`IRP_MJ_CLOSE` (the driver never opened it).
            if !pkt_ptr.is_null() {
                // SAFETY: `file` is live; `pkt_ptr` is valid for this call.
                unsafe {
                    let target_path = crate::rtl::copy_unicode(&raw const (*file).FileName);
                    (*pkt_ptr).reparse_name = (!target_path.is_empty()).then_some(target_path);
                    (*pkt_ptr).io_result = Some(r);
                }
            }
            STATUS_REPARSE
        }
        Ok((r, granted)) if nt_success(r.status) => {
            if !pkt_ptr.is_null() {
                // SAFETY: `pkt_ptr` is valid for this call.
                unsafe {
                    (*pkt_ptr).io_result = Some(r);
                    (*pkt_ptr).granted = granted;
                }
            }
            if !access_state.is_null() {
                let as_ptr = access_state.cast::<ACCESS_STATE>();
                // SAFETY: `access_state` is a live `ACCESS_STATE` (raw-pointer write).
                unsafe {
                    (&raw mut (*as_ptr).PreviouslyGrantedAccess).write(granted);
                    (&raw mut (*as_ptr).RemainingDesiredAccess).write(0);
                }
            }
            // SAFETY: transfer the creator's reference on `body` to `ob`.
            unsafe { object.write_unaligned(body.cast()) };
            return STATUS_SUCCESS;
        }
        Ok((r, _)) => r.status,
        Err(IoError::StatusMismatch {
            dispatch_status,
            completed,
        }) if nt_success(completed) => {
            // The file system completed the create with a success status
            // (opening its FCB/CCB) despite returning a mismatched dispatch
            // status. Leave `DeviceObject` / `Vpb` intact so `file::deleted`
            // sends `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` and tears down FS state
            // cleanly instead of leaking it.
            // SAFETY: creator's sole reference; `file::deleted` runs cleanup+close
            // and releases `vpb` and `device`.
            unsafe { object::dereference(body) };
            return if nt_error(dispatch_status) {
                dispatch_status
            } else {
                STATUS_UNSUCCESSFUL
            };
        }
        Err(e) => e.status(),
    };
    // SAFETY: the create failed or reparsed, so the driver has nothing open:
    // clear `DeviceObject` and `Vpb` so `deleted` skips `IRP_MJ_CLEANUP`/
    // `IRP_MJ_CLOSE`.
    unsafe {
        (*file).DeviceObject = core::ptr::null_mut();
        (*file).Vpb = core::ptr::null_mut();
        if !vpb.is_null() {
            mount::release(vpb);
        }
        device::dereference(device);
        object::dereference(body);
    }
    status
}

/// `FILE_TYPE`'s `OB_PARSE_METHOD` (`IopParseFile` entry): records the related
/// open `FILE_OBJECT` and delegates parsing to its underlying `DEVICE_OBJECT`.
///
/// # Safety
/// Called by `ob::open_by_name_with_state` with a live `FILE_OBJECT` in
/// `parse_object`, valid `UNICODE_STRING`s, optional `OpenPacket` in `context`,
/// and a writable `*mut *mut c_void` in `object`.
pub(crate) unsafe extern "C" fn parse_file(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if parse_object.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !object_type.is_null()
        && !core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::FILE_TYPE,
        )
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: per the contract; an open file holds a reference on its device.
    unsafe {
        let dev = (*parse_object.cast::<FILE_OBJECT>()).DeviceObject;
        // Guard null `DeviceObject` (e.g., failed/torn-down file object).
        if dev.is_null() {
            return STATUS_INVALID_HANDLE;
        }
        // Relative opens against a `FILE_OBJECT` reject a leading `\` with
        // `STATUS_OBJECT_PATH_SYNTAX_BAD`, except for `FILE_DEVICE_CONSOLE`
        // (`0x50`, `condrv.sys`), which expects leading-backslash sub-paths
        // (`\Reference`, `\Connect`, `\Input`, `\Output`, `\CurrentIn`, `\CurrentOut`).
        if !remaining_name.is_null()
            && (*remaining_name).Length >= 2
            && !(*remaining_name).Buffer.is_null()
            && (*remaining_name).Buffer.read() == u16::from(b'\\')
            && device::DevPtr::from_raw(dev).device_type() != 0x50
        {
            return STATUS_OBJECT_PATH_SYNTAX_BAD;
        }
        let is_pkt = is_active_open_packet_addr(context.addr());
        if is_pkt {
            let pkt = &mut *context.cast::<OpenPacket<'_>>();
            pkt.related = Some(ObRef::new(parse_object.cast()));
            parse_device(
                dev.cast(),
                object_type,
                access_state,
                access_mode,
                attributes,
                complete_name,
                remaining_name,
                context,
                security_qos,
                object,
            )
        } else {
            // External `ObOpenObjectByName` with a `FILE_OBJECT` root: wrap a
            // stack-local `OpenPacket` carrying the related file object.
            let default_desired = if !access_state.is_null() {
                let as_ptr = access_state.cast::<ACCESS_STATE>();
                (&raw const (*as_ptr).RemainingDesiredAccess).read()
                    | (&raw const (*as_ptr).PreviouslyGrantedAccess).read()
            } else {
                0x0010_0000
            };
            let req = OpenRequest {
                name: "",
                root: None,
                desired_access: default_desired,
                share_access: 0x7, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                create_options: 0,
                disposition: FILE_OPEN,
                kind: Kind::File,
            };
            let mut loc_flags = 0u8;
            if attributes & nk_ntabi::ob::OBJ_CASE_INSENSITIVE == 0
                && !crate::registry::ob_case_insensitive()
            {
                loc_flags |= SL_CASE_SENSITIVE;
            }
            if attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0 {
                loc_flags |= SL_FORCE_ACCESS_CHECK;
            }
            let extra = Extra {
                location_flags: loc_flags,
                ..Extra::default()
            };
            let prev = kcore::thread::open_packet_head();
            let mut pkt = OpenPacket {
                prev,
                magic: OPEN_PACKET_MAGIC,
                request: &req,
                extra: &extra,
                requestor_mode: PreviousMode::from_raw(access_mode),
                related: Some(ObRef::new(parse_object.cast())),
                io_result: None,
                granted: 0,
                reparse_name: None,
            };
            let pkt_ptr = &raw mut pkt;
            let pkt_head = kcore::thread::OpenPacketHead(pkt_ptr.cast::<u8>().cast_const());
            kcore::seh::drop_on_unwind(OpenPacketGuard::enter(pkt_head), |_| {
                parse_device(
                    dev.cast(),
                    object_type,
                    access_state,
                    access_mode,
                    attributes,
                    complete_name,
                    remaining_name,
                    pkt_ptr.cast(),
                    security_qos,
                    object,
                )
            })
        }
    }
}

/// Give a new file object its name: a counted string in a pool block
/// of the I/O manager's, with room for a terminator. An empty name
/// needs no block. `false` without memory.
///
/// # Safety
/// `file` is a fresh file object nothing else has.
unsafe fn set_name(file: *mut FILE_OBJECT, name: &[u16]) -> bool {
    let Ok(bytes) = u16::try_from(name.len() * 2) else {
        return false;
    };
    if bytes == 0 {
        return true;
    }
    let Some(room) = bytes.checked_add(2) else {
        return false;
    };
    let buffer = pool::alloc_zeroed(usize::from(room), TAG_FILE_NAME).cast::<u16>();
    if buffer.is_null() {
        return false;
    }
    // SAFETY: per the contract; the block has room for the name.
    unsafe {
        buffer.copy_from_nonoverlapping(name.as_ptr(), name.len());
        (*file).FileName = UNICODE_STRING {
            Length: bytes,
            MaximumLength: room,
            Buffer: buffer,
        };
    }
    true
}

/// A create request came back from its dispatch routine neither
/// completed nor pending. The driver may still hold the IRP, which
/// points at the file object and at the opener's stack (the security
/// context, the access state, a pipe's or a mailslot's parameters), so
/// the open can neither go on nor be given up: the system stops, naming
/// the routine. Windows goes on to finish the IRP as if it had been
/// completed.
///
/// # Safety
/// `device` is a live device object.
unsafe fn create_not_completed(device: *mut DEVICE_OBJECT, major: u8, status: NTSTATUS) -> ! {
    // SAFETY: per the contract; a device's driver object outlives it.
    let routine = unsafe {
        (*device::DevPtr::from_raw(device).driver_object()).MajorFunction[usize::from(major)]
    }
    .addr()
    .unwrap_or(0) as u64;
    match crate::loader::module_containing(routine) {
        Some(module) => crate::debug::bugcheck(format_args!(
            "a driver's dispatch routine at {}+{:#x} returned {status:#x} for a create request \
             it had not completed",
            core::str::from_utf8(module.name()).unwrap_or("?"),
            routine - module.base
        )),
        None => crate::debug::bugcheck(format_args!(
            "a driver's dispatch routine at {routine:#x} returned {status:#x} for a create \
             request it had not completed"
        )),
    }
}

/// An open file handle owned exclusively by the kernel in NK's private kernel
/// handle table.
///
/// A `KernelFile` can only be created through [`KernelFile::open`],
/// [`KernelFile::open_wide`], or [`KernelFile::from_granted`], which always
/// enforce the caller's [`Requestor`] mode on the open/lookup and never accept
/// a raw `u64` handle or caller-chosen access mask. When created on behalf of
/// `UserMode`, every I/O method also checks the required access right against
/// the handle's granted access mask before dispatching an IRP.
pub(crate) struct KernelFile {
    handle: u64,
    /// When `Some(granted)`, every I/O method enforces `granted` against the
    /// operation's required access mask (`None` only for `KernelMode` callers).
    enforced_granted: Option<u32>,
    /// `FILE_OBJECT.Flags` snapshot from handle installation (carries immutable
    /// `FO_NAMED_PIPE` for `may_write` checks).
    file_flags: u32,
}

impl KernelFile {
    /// Open `request` under `rq` (enforcing `rq`'s mode for access checks) and
    /// install the resulting `FILE_OBJECT` in the private kernel handle table.
    pub(crate) fn open(
        request: &OpenRequest<'_>,
        rq: &Requestor<'_>,
    ) -> Result<(Self, usize), NTSTATUS> {
        let name: Vec<u16> = request.name.encode_utf16().collect();
        Self::open_wide(request, &name, &Extra::default(), rq)
            .map(|(kf, result)| (kf, result.information))
    }

    /// As [`KernelFile::open`], using the explicit UTF-16 `name` and `extra`
    /// parameters while forcing installation into the private kernel handle table.
    pub(crate) fn open_wide(
        request: &OpenRequest<'_>,
        name: &[u16],
        extra: &Extra,
        rq: &Requestor<'_>,
    ) -> Result<(Self, IoResult), NTSTATUS> {
        open_as_inner(request, name, extra, rq, true).map(|(handle, granted, file_flags, r)| {
            (
                Self {
                    handle,
                    enforced_granted: rq.is_user().then_some(granted),
                    file_flags,
                },
                r,
            )
        })
    }

    fn check_needs(&self, needs: super::Needs) -> Result<(), IoError> {
        let Some(granted) = self.enforced_granted else {
            return Ok(());
        };
        let ok = match needs {
            super::Needs::All(mask) => (granted & mask) == mask,
            super::Needs::Any(mask) => mask == 0 || (granted & mask) != 0,
            super::Needs::Write => may_write(granted, self.file_flags),
        };
        if ok {
            Ok(())
        } else {
            Err(IoError::Handle(STATUS_ACCESS_DENIED))
        }
    }

    /// Read up to `buffer.len()` bytes at byte `offset` of this kernel-owned file.
    pub(crate) fn read_at(&self, offset: i64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
        self.check_needs(super::Needs::All(FILE_READ_DATA))?;
        super::read_at_kernel(self.handle, offset, buffer)
    }

    /// Write `buffer` at byte `offset` of this kernel-owned file.
    pub(crate) fn write_at(&self, offset: i64, buffer: &[u8]) -> Result<IoResult, IoError> {
        self.check_needs(super::Needs::Write)?;
        super::write_at_kernel(self.handle, offset, buffer)
    }

    /// Flush buffered writes on this kernel-owned file.
    pub(crate) fn flush(&self) -> Result<IoResult, IoError> {
        self.check_needs(super::Needs::Write)?;
        super::flush_kernel(self.handle)
    }

    /// Set file information `class` from `input` on this kernel-owned file.
    pub(crate) fn set_information(&self, class: u32, input: &[u8]) -> Result<IoResult, IoError> {
        self.check_needs(super::Needs::All(super::set_file_info_access(class)))?;
        super::set_information_kernel(self.handle, class, input)
    }

    /// Query file information `class` into `output` on this kernel-owned file.
    pub(crate) fn query_information(
        &self,
        class: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        self.check_needs(super::Needs::All(super::query_file_info_access(class)))?;
        super::query_information_kernel(self.handle, class, output)
    }

    /// Send a synchronous `IRP_MJ_DEVICE_CONTROL` request to this kernel-owned file.
    pub(crate) fn device_control(
        &self,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        self.check_needs(super::control_needs(code))?;
        super::device_control_kernel(self.handle, code, input, output)
    }

    /// Take an owned [`ObRef<FILE_OBJECT>`] to this kernel-owned file.
    pub(crate) fn reference_file_object(&self) -> Result<ObRef<FILE_OBJECT>, NTSTATUS> {
        // SAFETY: `self.handle` is a private kernel handle owned by `KernelFile`.
        let rq = unsafe { Requestor::kernel() };
        handle::lookup::<FILE_OBJECT, handle::NoAccess>(
            nk_ntabi::ob::Handle::from_u64(self.handle),
            &rq,
        )
        .map(handle::Granted::into_inner)
    }

    /// Wrap an already-validated [`handle::Granted<FILE_OBJECT, R>`] in a
    /// private kernel handle, preserving its handle-table-minted granted mask
    /// for `UserMode` access enforcement and setting `FO_HANDLE_CREATED` so
    /// teardown cannot issue a duplicate `IRP_MJ_CLEANUP`.
    pub(crate) fn from_granted<R: handle::Right<FILE_OBJECT>>(
        granted: &handle::Granted<FILE_OBJECT, R>,
        rq: &Requestor<'_>,
    ) -> Result<Self, NTSTATUS> {
        let access = granted.granted_access();
        let (handle, prev_flags) = install_file_handle(
            granted,
            access,
            nk_object::handles::Attributes::default(),
            true,
        )?;
        Ok(Self {
            handle,
            enforced_granted: rq.is_user().then_some(access),
            file_flags: prev_flags,
        })
    }
}

impl Drop for KernelFile {
    fn drop(&mut self) {
        let _ = close_kernel_handle(self.handle);
    }
}

/// Extra create parameters carried by `NtCreateFile` / `IoCreateFileEx`
/// beyond [`OpenRequest`].
#[derive(Default)]
pub(crate) struct Extra {
    /// `Parameters.Create.FileAttributes`.
    pub file_attributes: u16,
    /// `Irp->Overlay.AllocationSize`.
    pub allocation_size: i64,
    /// The create's stack location flags (`SL_CASE_SENSITIVE`,
    /// `SL_FORCE_ACCESS_CHECK`).
    pub location_flags: u8,
    /// The handle is inherited by child processes (`OBJ_INHERIT`).
    pub inherit: bool,
    /// An open for kernel mode gives the System process's own name for
    /// the handle, not the kernel handle (no `OBJ_KERNEL_HANDLE`).
    pub process_handle: bool,
    /// Always install the resulting handle in the private kernel handle table
    /// even when `rq.is_user()` (for kernel-owned files authorized on behalf
    /// of a Ring 3 caller, e.g. KTM log files).
    pub force_kernel_handle: bool,
    /// Optional validated `FILE_FULL_EA_INFORMATION` buffer for `IRP_MJ_CREATE`
    /// (`Parameters.Create.EaLength` + `Irp->AssociatedIrp.SystemBuffer`).
    pub ea_buffer: Option<Vec<u8>>,
    /// Optional `SECURITY_QUALITY_OF_SERVICE` from `OBJECT_ATTRIBUTES`.
    pub qos: Option<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>,
    /// Optional `ECP_LIST` pointer (`IO_DRIVER_CREATE_CONTEXT.ExtraCreateParameter`),
    /// stored in `Irp->UserBuffer` on `IRP_MJ_CREATE`.
    pub ecp_list: usize,
    /// Optional device-object hint (`IO_DRIVER_CREATE_CONTEXT.DeviceObjectHint`).
    pub device_object_hint: usize,
    /// Optional KTM transaction parameter block (`IO_DRIVER_CREATE_CONTEXT.TxnParameters`).
    pub txn_parameters: usize,
}

/// Open a `FILE_OBJECT` without inserting a handle into any handle table,
/// routing through `ob::open_by_name_with_state` -> [`parse_device`] /
/// [`parse_file`] with a bounded [`MAX_REPARSE`] loop for `STATUS_REPARSE`
/// redirections.
///
/// Returns the referenced `ObRef`, granted access mask, and `IoResult`.
pub(crate) fn open_object_as(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
    rq: &Requestor<'_>,
) -> Result<(ObRef, u32, IoResult), NTSTATUS> {
    // A pipe or a mailslot is created with few options
    // (`FILE_VALID_PIPE_OPTION_FLAGS`, `FILE_VALID_MAILSLOT_OPTION_FLAGS`
    // in `ntifs.h`): any other is refused before the name is looked at.
    if !matches!(request.kind, Kind::File)
        && request.create_options & !FILE_VALID_PIPE_OPTION_FLAGS != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut cur_root = request
        .root
        .map_or(core::ptr::null_mut(), |h| h as *mut c_void);
    let mut owned_name: Option<Vec<u16>> = None;
    let ob_attrs = if extra.location_flags & SL_FORCE_ACCESS_CHECK != 0 {
        nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK
    } else {
        0
    };
    for _ in 0..=MAX_REPARSE {
        let cur_name = owned_name.as_deref().unwrap_or(name);
        let prev = kcore::thread::open_packet_head();
        let pkt = core::cell::UnsafeCell::new(OpenPacket {
            prev,
            magic: OPEN_PACKET_MAGIC,
            request,
            extra,
            requestor_mode: rq.mode(),
            related: None,
            io_result: None,
            granted: 0,
            reparse_name: None,
        });
        // Both `pkt_head` and `ParseContext::Io(&pkt)` share `&UnsafeCell<OpenPacket>`
        // so `ParseProcedure` mutating `*mut OpenPacket` never invalidates the
        // thread-linked `open_packet_head` pointer during nested opens.
        let pkt_head = kcore::thread::OpenPacketHead(pkt.get().cast::<u8>());
        let open_res = kcore::seh::drop_on_unwind(OpenPacketGuard::enter(pkt_head), |_| {
            // SAFETY: `access_state` is null; `pkt` stays live on this stack frame
            // and is linked on the current thread's `open_packet_head` chain until
            // `OpenPacketGuard` drops on return or SEH unwind.
            unsafe {
                crate::object::open_by_name_with_state(
                    cur_root,
                    cur_name,
                    ob_attrs,
                    Some(&object::FILE_TYPE),
                    request.desired_access,
                    rq.mode(),
                    core::ptr::null_mut(),
                    crate::object::ParseContext::Io(&pkt),
                )
            }
        });
        let mut pkt = pkt.into_inner();
        match open_res {
            Ok((ob, granted, _, _)) => {
                let res = pkt.io_result.unwrap_or(IoResult {
                    status: STATUS_SUCCESS,
                    information: 0,
                });
                let eff_granted = if pkt.granted != 0 {
                    pkt.granted
                } else {
                    granted
                };
                return Ok((ob, eff_granted, res));
            }
            Err(STATUS_REPARSE) => {
                let Some(next_name) = pkt.reparse_name.take() else {
                    return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
                };
                if next_name.is_empty() {
                    return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
                }
                cur_root = core::ptr::null_mut();
                owned_name = Some(next_name);
            }
            Err(st) => return Err(st),
        }
    }
    Err(STATUS_REPARSE_POINT_NOT_RESOLVED)
}

/// A reserved handle to an open [`FILE_OBJECT`] whose `FO_HANDLE_CREATED` flag
/// is set only when [`Self::publish`] commits the slot into the handle table.
///
/// Dropping an unpublished `PendingFileHandle` (e.g. when copy-out of the
/// handle or `IO_STATUS_BLOCK` faults) cancels the reservation and lets
/// `FILE_OBJECT` drop with `FO_HANDLE_CREATED` unset so `file::deleted` issues
/// `IRP_MJ_CLEANUP` and `IRP_MJ_CLOSE` cleanly once.
#[must_use = "publish a PendingFileHandle or drop it explicitly to cancel"]
pub(crate) struct PendingFileHandle {
    pending: handle::PendingHandle,
    file_ob: ObRef<FILE_OBJECT>,
}

impl PendingFileHandle {
    /// Reserve a handle slot for `file_ob` without setting `FO_HANDLE_CREATED`
    /// or making the handle visible in the table.
    fn reserve(
        file_ob: ObRef<FILE_OBJECT>,
        granted: u32,
        attributes: nk_object::handles::Attributes,
        kernel: bool,
    ) -> Result<Self, NTSTATUS> {
        let pending = handle::PendingHandle::reserve_typed(&file_ob, granted, attributes, kernel)?;
        Ok(Self { pending, file_ob })
    }

    /// Numeric handle value that will become live when [`Self::publish`] runs.
    #[inline]
    pub(crate) fn handle(&self) -> nk_ntabi::ob::Handle {
        self.pending.handle()
    }

    /// Mark `FO_HANDLE_CREATED` and atomically publish the reserved handle.
    pub(crate) fn publish(self) -> Result<(u64, u32), NTSTATUS> {
        let file = self.file_ob.as_ptr();
        let mut prev_flags = 0u32;
        let mut marked = false;
        let res = self.pending.publish_after(|| {
            // SAFETY: `self.file_ob` keeps `file` live; mark `FO_HANDLE_CREATED`
            // right before the handle enters the table so teardown stays
            // balanced and never issues a duplicate `IRP_MJ_CLEANUP`.
            let prev = unsafe { set_file_flags(file, FO_HANDLE_CREATED) };
            prev_flags = prev;
            marked = true;
        });
        match res {
            Ok(h) => Ok((h.as_u64(), prev_flags)),
            Err(st) => {
                if marked && prev_flags & FO_HANDLE_CREATED == 0 {
                    // SAFETY: `self.file_ob` is live; restore flag after failed commit.
                    unsafe { clear_file_flags(file, FO_HANDLE_CREATED) };
                }
                Err(st)
            }
        }
    }
}

/// Reserve a handle to a file opened with `name` and `extra` without
/// publishing it yet so callers can copy out both the handle and
/// `IO_STATUS_BLOCK` before committing.
pub(crate) fn open_pending_as(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
    rq: &Requestor<'_>,
) -> Result<(PendingFileHandle, IoResult), NTSTATUS> {
    open_pending_inner(request, name, extra, rq, false).map(|(p, _, r)| (p, r))
}

/// Atomically mark `FO_HANDLE_CREATED` and install a handle to `file_ob`,
/// restoring `FO_HANDLE_CREATED` on failure only if it was previously unset.
fn install_file_handle(
    file_ob: &ObRef<FILE_OBJECT>,
    granted: u32,
    attributes: nk_object::handles::Attributes,
    kernel: bool,
) -> Result<(u64, u32), NTSTATUS> {
    PendingFileHandle::reserve(file_ob.clone(), granted, attributes, kernel)?.publish()
}

fn open_pending_inner(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
    rq: &Requestor<'_>,
    force_kernel: bool,
) -> Result<(PendingFileHandle, u32, IoResult), NTSTATUS> {
    let (ob, granted, r) = open_object_as(request, name, extra, rq)?;
    let file_ob = ob
        .downcast::<FILE_OBJECT>()
        .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
    let kernel =
        force_kernel || extra.force_kernel_handle || (rq.is_kernel() && !extra.process_handle);
    let attributes = nk_object::handles::Attributes {
        inherit: extra.inherit,
        protect_from_close: false,
    };
    let pending = PendingFileHandle::reserve(file_ob, granted, attributes, kernel)?;
    Ok((pending, granted, r))
}

fn open_as_inner(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
    rq: &Requestor<'_>,
    force_kernel: bool,
) -> Result<(u64, u32, u32, IoResult), NTSTATUS> {
    let (pending, granted, r) = open_pending_inner(request, name, extra, rq, force_kernel)?;
    let (handle, prev_flags) = pending.publish()?;
    Ok((handle, granted, prev_flags, r))
}

/// Close a handle owned in NK's private kernel handle table.
pub(super) fn close_kernel_handle(handle: u64) -> NTSTATUS {
    // SAFETY: closes a handle in NK's private kernel handle table.
    let rq = unsafe { Requestor::kernel() };
    handle::close_for(handle, &rq)
}

/// Allocate an IRP for `IRP_MJ_CLEANUP` or `IRP_MJ_CLOSE`, which must not be
/// silently dropped (`IopAllocateIrpMustSucceed`): retry briefly after yielding
/// on pool pressure and bugcheck if memory remains exhausted rather than
/// freeing the `FILE_OBJECT` behind the file system's back.
///
/// # Safety
/// `file` is a live file object with a device, called at `PASSIVE_LEVEL`.
unsafe fn request_must_succeed(file: *mut FILE_OBJECT, major: u8) -> irp::FreshIrp {
    for _ in 0..8 {
        // SAFETY: per the contract.
        if let Ok(irp) = unsafe { request(file, major, [0; 4]) } {
            return irp;
        }
        kcore::thread::yield_now();
    }
    crate::debug::bugcheck(format_args!(
        "0x00000019 MUST_SUCCEED_POOL_EMPTY: failed to allocate IRP (major {major:#x}) for file {file:p}"
    ));
}

/// Tell the driver the last handle to `file` has closed.
///
/// # Safety
/// `file` is a live file object with a device.
unsafe fn cleanup(file: *mut FILE_OBJECT) {
    // SAFETY: per the contract. A driver may legitimately not handle
    // cleanup, so its completion status is nobody's concern, but the
    // request itself must be allocated and sent.
    unsafe {
        let irp = request_must_succeed(file, IRP_MJ_CLEANUP);
        irp.as_view()
            .set_flags(IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
        submit(file, irp).ok();
        set_file_flags(file, FO_CLEANUP_COMPLETE);
    }
}

/// The file type's close procedure: a handle to a file object has been
/// closed. When it was the last one in the system, the driver is sent
/// `IRP_MJ_CLEANUP`: no handle will make another request, though
/// requests under way and references may remain.
///
/// # Safety
/// `object` is a file object the caller holds a reference to.
pub(crate) unsafe extern "C" fn handle_closed(
    _process: *mut c_void,
    object: *mut c_void,
    process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    let file = object.cast::<FILE_OBJECT>();
    // When `process_handle_count == 0`, an unpublished `PendingHandle` is
    // rolling back its reservation. Only issue `IRP_MJ_CLEANUP` here if a real
    // handle had already been published (`FO_HANDLE_CREATED` set); otherwise
    // `file::deleted` will issue the single `IRP_MJ_CLEANUP` on teardown.
    // SAFETY: per the contract: `object` is a live `FILE_OBJECT` whose create
    // succeeded (so it has its device).
    unsafe {
        if process_handle_count != 0
            || (*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_HANDLE_CREATED != 0
        {
            cleanup(object.cast());
        }
    }
}

/// The file type's delete procedure: the last reference to a file
/// object has gone. The driver is sent `IRP_MJ_CLOSE` (after a cleanup
/// request, if the file never had a handle to be closed), the device
/// loses the file's reference, a mounted volume's block the open's, and
/// the name its block. A file object
/// whose create failed has no device, and the driver hears nothing.
///
/// A driver is called at `PASSIVE_LEVEL`: when the last reference to
/// a file goes above it, the object manager leaves this to a worker
/// thread (`ob::object`), as Windows does.
///
/// # Safety
/// `object` is a file object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(object: *mut c_void) {
    let file = object.cast::<FILE_OBJECT>();
    // SAFETY: per the contract; the name's block is the I/O manager's
    // own, or one a file system put in its place from the pool.
    // Keep `NkFileExt` (device hint, txn parameters, per-file contexts,
    // oplock key) intact until AFTER `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` complete.
    unsafe {
        let device = (*file).DeviceObject;
        if !device.is_null() {
            kcore::irql::expect_passive("closing a file object");
            let fo_flags = (*file).Flags.load(core::sync::atomic::Ordering::Acquire);
            if fo_flags & FO_FILE_OPEN_CANCELLED == 0 {
                if fo_flags & FO_HANDLE_CREATED == 0 {
                    cleanup(file);
                }
                let irp = request_must_succeed(file, IRP_MJ_CLOSE);
                irp.as_view()
                    .set_flags(IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
                submit(file, irp).ok();
            }
            let vpb = (*file).Vpb.cast::<VPB>();
            if !vpb.is_null() {
                mount::release(vpb);
            }
            device::dereference(device);
        }
        // Tear down `NkFileExt` now that the driver's final `IRP_MJ_CLOSE`
        // callback has returned.
        let ext_ptr = object::own_record(object.cast()).cast::<NkFileExt>();
        if (*ext_ptr).magic == NK_FILE_EXT_MAGIC {
            // Free any SFIO stream identifier pool blocks owned by this file
            // without allocating (no other references remain).
            let sfio_entries = core::mem::take(&mut *(*ext_ptr).sfio.lock());
            for (_, data) in sfio_entries {
                pool::free(core::ptr::with_exposed_provenance_mut(data)).ok();
            }
            let hint = (*ext_ptr)
                .device_hint
                .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel);
            if !hint.is_null() {
                object::dereference(hint.cast());
            }
            (*ext_ptr).magic = 0;
            core::ptr::drop_in_place(ext_ptr);
        }
        let comp_ctx = (*file)
            .CompletionContext
            .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel)
            .cast::<IO_COMPLETION_CONTEXT>();
        if !comp_ctx.is_null() {
            let port = (*comp_ctx).Port;
            if !port.is_null() {
                object::dereference(port.cast());
            }
            pool::free(comp_ctx.cast()).ok();
        }
        let name = (*file).FileName.Buffer;
        if !name.is_null() {
            pool::free(name.cast()).ok();
        }
        (*file).Type = 0;
    }
}

/// [`IoReplaceFileObjectName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreplacefileobjectname):
/// replace `file_object.FileName` with a freshly allocated copy of
/// `new_file_name` (`new_file_name_length` bytes), freeing the previous buffer.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `new_file_name` is readable for
/// `new_file_name_length` bytes when non-zero.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoReplaceFileObjectName(
    file_object: *mut FILE_OBJECT,
    new_file_name: *const u16,
    new_file_name_length: u16,
) -> NTSTATUS {
    if file_object.is_null() || (new_file_name_length != 0 && new_file_name.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let len = usize::from(new_file_name_length);
    let buf = if len == 0 {
        core::ptr::null_mut()
    } else {
        let raw = pool::alloc(len, u32::from_le_bytes(*b"IoNm"));
        if raw.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // SAFETY: per the contract.
        unsafe { raw.copy_from_nonoverlapping(new_file_name.cast::<u8>(), len) };
        raw.cast::<u16>()
    };
    // SAFETY: per the contract.
    unsafe {
        let old = (*file_object).FileName.Buffer;
        (*file_object).FileName = UNICODE_STRING {
            Length: new_file_name_length,
            MaximumLength: new_file_name_length,
            Buffer: buf,
        };
        if !old.is_null() {
            pool::free(old.cast()).ok();
        }
    }
    STATUS_SUCCESS
}

/// Completion routine for [`IoCancelFileOpen`] direct IRPs: signal the
/// stack-local event and retain the IRP for the caller to free.
///
/// Build and synchronously deliver `major` directly to `device_object`
/// (bypassing any filters attached above it) for `file_object`.
///
/// # Safety
/// `device_object` and `file_object` are live objects; called at `PASSIVE_LEVEL`.
unsafe fn send_direct_close_irp(
    device_object: *mut DEVICE_OBJECT,
    file_object: *mut FILE_OBJECT,
    major: u8,
) {
    // SAFETY: caller guarantees `device_object` is a live `DEVICE_OBJECT`.
    let dev = unsafe { device::DevPtr::from_raw(device_object) };
    let stack_size = dev.stack_size().max(1);
    let Some(req) = irp::FreshIrp::try_new(stack_size) else {
        return;
    };
    let view = req.as_view();
    view.set_flags(IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
    view.bind_current_thread();
    // SAFETY: caller guarantees `file_object` stays live across the wait.
    unsafe {
        view.set_original_file_object(file_object);
        let next = view
            .next_location()
            .expect("direct close IRP has a next stack location");
        next.set_major_function(major);
        next.set_file_raw(file_object);
        if let Ok(wait) = req.send_sync_completion(&dev, None) {
            let _ = wait.wait_outcome();
        }
    }
}

/// [`IoCancelFileOpen`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocancelfileopen):
/// cancel an already-completed create by sending `IRP_MJ_CLEANUP` and
/// `IRP_MJ_CLOSE` directly to `device_object` (not the top of the stack) for
/// `file_object`, and mark `FO_FILE_OPEN_CANCELLED`. Bugchecks with
/// `0xE8 INVALID_CANCEL_OF_FILE_OPEN` if a handle has already been created.
///
/// # Safety
/// `device_object` and `file_object` are live objects. Called at `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCancelFileOpen(
    device_object: *mut DEVICE_OBJECT,
    file_object: *mut FILE_OBJECT,
) {
    if file_object.is_null() || device_object.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        if (*file_object)
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
            & FO_HANDLE_CREATED
            != 0
        {
            crate::debug::bugcheck(format_args!(
                "0x000000E8 INVALID_CANCEL_OF_FILE_OPEN: handle already created for {file_object:p}"
            ));
        }
        send_direct_close_irp(device_object, file_object, IRP_MJ_CLEANUP);
        send_direct_close_irp(device_object, file_object, IRP_MJ_CLOSE);
        kcore::wait::reset_event_raw(&raw mut (*file_object).Event);
        set_file_flags(file_object, FO_FILE_OPEN_CANCELLED);
    }
}

/// [`IoGetDeviceObjectPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceobjectpointer):
/// open the named device for kernel mode and hand the caller the file
/// object, with a reference, and the device the file's requests go to:
/// the top of the stack the named device is in.
/// The handle of the open is closed again, so the device's driver is
/// sent a create and a cleanup now, and a close when the caller gives
/// the file object's reference up.
///
/// Open device `name` in kernel mode and return `(file_ref, related_device)`.
pub(crate) fn get_device_object_pointer(
    name: &str,
    desired_access: u32,
) -> Result<
    (
        crate::object::object::ObRef<FILE_OBJECT>,
        *mut DEVICE_OBJECT,
    ),
    NTSTATUS,
> {
    let request = OpenRequest {
        name,
        root: None,
        desired_access,
        share_access: 0,
        create_options: FILE_NON_DIRECTORY_FILE,
        disposition: FILE_OPEN,
        kind: Kind::File,
    };
    // SAFETY: kernel-mode open.
    let rq = unsafe { Requestor::kernel() };
    let kf = match KernelFile::open(&request, &rq) {
        Ok((kf, _)) => kf,
        Err(status) => {
            if crate::debug::trace_miss() {
                crate::debug::print(format_args!(
                    "dev-miss: IoGetDeviceObjectPointer(\"{name}\") -> {status:#x}\n"
                ));
            }
            return Err(status);
        }
    };
    let Ok(ob) = kf.reference_file_object() else {
        crate::debug::bugcheck(format_args!(
            "IoGetDeviceObjectPointer: a handle just opened names no file"
        ))
    };
    drop(kf);
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let dev = unsafe { related_device(ob.as_ptr()) };
    Ok((ob, dev))
}

/// # Safety
/// `name` is a counted string and the two last arguments are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetDeviceObjectPointer(
    name: *const UNICODE_STRING,
    desired_access: u32,
    file_object: *mut *mut FILE_OBJECT,
    device_object: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let name = alloc::string::String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(name) });
    match get_device_object_pointer(&name, desired_access) {
        Ok((ob, dev)) => {
            let file = ob.into_typed_raw();
            // SAFETY: per the contract.
            unsafe {
                file_object.write(file);
                device_object.write(dev);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`IoGetIrpExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetirpextracreateparameter):
/// retrieve the `ECP_LIST` attached to an `IRP_MJ_CREATE` IRP (`Irp->UserBuffer`).
///
/// # Safety
/// `irp` is a live IRP; `ecp_list` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetIrpExtraCreateParameter(
    irp: *mut IRP,
    ecp_list: *mut *mut c_void,
) -> NTSTATUS {
    if irp.is_null() || ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let view = unsafe { irp::DrvIrp::from_driver(irp) };
    if (view.flags() & IRP_CREATE_OPERATION) == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract; `ecp_list` is writable.
    unsafe { ecp_list.write_unaligned(view.user_buffer()) };
    STATUS_SUCCESS
}

/// `IoCopyDeviceObjectHint`: copy any device-object hint attached to `source`
/// onto `target`, failing with `STATUS_UNSUCCESSFUL` if `target` already has one.
///
/// # Safety
/// `source` and `target` are live `FILE_OBJECT`s.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCopyDeviceObjectHint(
    source: *mut FILE_OBJECT,
    target: *mut FILE_OBJECT,
) -> NTSTATUS {
    // SAFETY: `source` and `target` are live `FILE_OBJECT`s per caller contract.
    let (Some(src_ext), Some(dst_ext)) = (unsafe { super::ext_raw(source) }, unsafe {
        super::ext_raw(target)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !dst_ext
        .device_hint
        .load(core::sync::atomic::Ordering::Acquire)
        .is_null()
    {
        return STATUS_UNSUCCESSFUL;
    }
    let hint = src_ext
        .device_hint
        .load(core::sync::atomic::Ordering::Acquire);
    if !hint.is_null() {
        // SAFETY: `source` holds a live reference on `hint`.
        unsafe { object::reference(hint.cast()) };
        if dst_ext
            .device_hint
            .compare_exchange(
                core::ptr::null_mut(),
                hint,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            // SAFETY: lost race to another setter; drop our extra reference.
            unsafe { object::dereference(hint.cast()) };
            return STATUS_UNSUCCESSFUL;
        }
    }
    STATUS_SUCCESS
}
