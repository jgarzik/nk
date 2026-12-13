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
    let remainder_owned = if remaining_name.is_null() {
        alloc::vec::Vec::new()
    } else {
        // SAFETY: caller guarantees non-null `remaining_name` points to a valid `UNICODE_STRING`.
        let rem_us = unsafe { remaining_name.read() };
        if rem_us.Length == 0 {
            alloc::vec::Vec::new()
        } else {
            let len = usize::from(rem_us.Length) / 2;
            // SAFETY: `rem_us.Buffer` holds `len` UTF-16 code units per the caller's `UNICODE_STRING`.
            let Some(view) =
                (unsafe { crate::foreign::ForeignSlice::from_raw(rem_us.Buffer, len) })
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
        let out_ref = unsafe { ObRef::new(parse_object.cast()) };
        let out_raw = out_ref.into_raw().cast();
        // SAFETY: caller guarantees `object` is writable.
        unsafe { object.write_unaligned(out_raw) };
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
        let rem_slot = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, RemainingDesiredAccess))
            .cast::<u32>();
        // SAFETY: `access_state` is a live `ACCESS_STATE`.
        let rem = unsafe { rem_slot.read() };
        let prev_slot = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PreviouslyGrantedAccess))
            .cast::<u32>();
        // SAFETY: `access_state` is a live `ACCESS_STATE`.
        let prev = unsafe { prev_slot.read() };
        rem | prev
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
    // SAFETY: `device` is live during `parse_device`.
    let counted = unsafe { device::reference_unless_deleted(device) };
    let ready = counted && {
        // SAFETY: `device` was counted above so it stays live.
        let dev = unsafe { device::DevPtr::from_raw(device) };
        dev.flags() & DO_DEVICE_INITIALIZING == 0
    };
    if counted && !ready {
        // SAFETY: releases the device count taken above because `DO_DEVICE_INITIALIZING` is still set.
        unsafe { device::dereference(device) };
    }
    let live = ready;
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
    let hint_dev = if !extra.driver_ctx.device_object_hint.is_null() {
        let hint_ptr = extra.driver_ctx.device_object_hint;
        let stack_base = if !vpb.is_null() {
            // SAFETY: `vpb` is referenced and live.
            let vpb_dev = unsafe { (*vpb).DeviceObject };
            if !vpb_dev.is_null() { vpb_dev } else { device }
        } else {
            device
        };
        // SAFETY: `stack_base` is live; `reference_in_stack` checks pointer
        // equality under `DATABASE` before returning a counted `ObRef`.
        let Some(hint_ref) = (unsafe { device::reference_in_stack(stack_base, hint_ptr) }) else {
            if !vpb.is_null() {
                // SAFETY: releases the `vpb` reference taken above.
                unsafe { mount::release(vpb) };
            }
            // SAFETY: releases the `device` count taken above.
            unsafe { device::dereference(device) };
            return STATUS_INVALID_DEVICE_OBJECT_PARAMETER;
        };
        Some(hint_ref)
    } else {
        None
    };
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
    let body_and_ctx = alloc_file_object().and_then(|raw_body| {
        // SAFETY: sole unpublished creator reference to freshly allocated `FILE_OBJECT`.
        let body = unsafe { ObRef::adopt(raw_body) };
        #[expect(
            clippy::disallowed_methods,
            reason = "zero-initializes pool-allocated C ABI CreateContext fields before SeCreateAccessState"
        )]
        // SAFETY: `CreateContext` consists solely of C ABI structs valid when zero-initialized before use.
        let mut zero_ctx: CreateContext = unsafe { core::mem::zeroed() };
        if let Some(qos) = extra.qos {
            zero_ctx.qos = qos;
        }
        match request.kind {
            Kind::NamedPipe(pipe) => zero_ctx.pipe = pipe,
            Kind::Mailslot(mailslot) => zero_ctx.mailslot = mailslot,
            Kind::File => {}
        }
        let ctx_box = crate::memory::pool::PoolBox::try_new(
            TAG_CREATE_CTX,
            crate::object::object::Opaque::new(zero_ctx),
        )
        .ok()?;
        Some((body, ctx_box))
    });
    let Some((body, ctx_box)) = body_and_ctx else {
        drop(hint_dev);
        if !vpb.is_null() {
            // SAFETY: releases the `vpb` reference taken in `mount::mounted`.
            unsafe { mount::release(vpb) };
        }
        // SAFETY: releases the `device` count taken above.
        unsafe { device::dereference(device) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let file = body.cast::<FILE_OBJECT>();
    let ctx = crate::object::object::Opaque::as_ptr(&*ctx_box);
    let state = ctx
        .wrapping_byte_add(core::mem::offset_of!(CreateContext, state))
        .cast::<ACCESS_STATE>();
    let aux = ctx
        .wrapping_byte_add(core::mem::offset_of!(CreateContext, aux))
        .cast::<AUX_ACCESS_DATA>();
    let qos_ptr = if extra.qos.is_some() {
        ctx.wrapping_byte_add(core::mem::offset_of!(CreateContext, qos))
            .cast()
    } else {
        core::ptr::null_mut()
    };
    let sec_ctx_ptr = ctx
        .wrapping_byte_add(core::mem::offset_of!(CreateContext, sec_ctx))
        .cast::<IO_SECURITY_CONTEXT>();
    let sec_ctx_val = IO_SECURITY_CONTEXT {
        SecurityQos: qos_ptr,
        AccessState: state,
        DesiredAccess: desired,
        FullCreateOptions: request.create_options,
    };
    // SAFETY: `ctx_box` is freshly allocated and exclusively owned before dispatch.
    unsafe { sec_ctx_ptr.write(sec_ctx_val) };
    let sec_ctx_addr = sec_ctx_ptr as u64;
    let options = create_options(request.disposition, request.create_options);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION.Parameters.Create.ShareAccess is a 16-bit USHORT taking the low 16 bits"
    )]
    let share = request.share_access as u16;
    let pipe_ptr = ctx.wrapping_byte_add(core::mem::offset_of!(CreateContext, pipe));
    let mailslot_ptr = ctx.wrapping_byte_add(core::mem::offset_of!(CreateContext, mailslot));
    let (major, parameters) = match request.kind {
        Kind::NamedPipe(_) => (
            IRP_MJ_CREATE_NAMED_PIPE,
            create_pipe_parameters(sec_ctx_addr, options, share, pipe_ptr as u64),
        ),
        Kind::Mailslot(_) => (
            IRP_MJ_CREATE_MAILSLOT,
            create_pipe_parameters(sec_ctx_addr, options, share, mailslot_ptr as u64),
        ),
        Kind::File => {
            let ea_len = extra
                .ea_buffer
                .as_ref()
                .map_or(0, |b| u32::try_from(b.len()).unwrap_or(u32::MAX));
            (
                IRP_MJ_CREATE,
                create_parameters(sec_ctx_addr, options, extra.file_attributes, share, ea_len),
            )
        }
    };
    // Disarm `PoolBox` drop across `call_driver` so an SEH unwind while a
    // driver still holds the create IRP leaves `CreateContext` pinned in pool.
    let ctx_raw = ctx_box.into_raw();
    const FILE_OBJECT_SIZE: i16 = {
        const { assert!(size_of::<FILE_OBJECT>() <= i16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<FILE_OBJECT>() is compile-time asserted to fit in i16"
        )]
        {
            size_of::<FILE_OBJECT>() as i16
        }
    };
    // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
    unsafe { (*file).Type = IO_TYPE_FILE };
    // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
    unsafe { (*file).Size = FILE_OBJECT_SIZE };
    // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
    unsafe { (*file).DeviceObject = device };
    // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
    unsafe { (*file).Vpb = vpb.cast() };
    let rel_ptr = related.as_ref().map_or(core::ptr::null_mut(), ObRef::cast);
    // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
    unsafe { (*file).RelatedFileObject = rel_ptr };
    if request.create_options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0 {
        let sync_flags = FO_SYNCHRONOUS_IO
            | if request.create_options & FILE_SYNCHRONOUS_IO_ALERT != 0 {
                FO_ALERTABLE_IO
            } else {
                0
            };
        // SAFETY: `file` is a fresh zeroed `FILE_OBJECT` exclusively owned before dispatch.
        unsafe {
            (*file)
                .Flags
                .store(sync_flags, core::sync::atomic::Ordering::Relaxed)
        };
    }
    let lock_ptr = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Lock))
        .cast();
    // SAFETY: `lock_ptr` points to `file.Lock` inside the fresh `FILE_OBJECT`.
    unsafe {
        kcore::wait::init_event_raw(lock_ptr, crate::kcore::EventKind::Synchronization, false);
    }
    let event_ptr = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
        .cast();
    // SAFETY: `event_ptr` points to `file.Event` inside the fresh `FILE_OBJECT`.
    unsafe {
        kcore::wait::init_event_raw(event_ptr, crate::kcore::EventKind::Notification, false);
    }
    let irp_list = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, IrpList))
        .cast::<LIST_ENTRY>();
    // SAFETY: `irp_list` points to `file.IrpList` inside the fresh `FILE_OBJECT`.
    unsafe { (*irp_list).Flink = irp_list };
    // SAFETY: `irp_list` points to `file.IrpList` inside the fresh `FILE_OBJECT`.
    unsafe { (*irp_list).Blink = irp_list };
    // SAFETY: `state` points to `ctx.state` which is exclusively owned before dispatch.
    let state_uninit = unsafe { &mut *state.cast::<core::mem::MaybeUninit<_>>() };
    // SAFETY: `aux` points to `ctx.aux` which is disjoint from `state` and exclusively owned.
    let aux_uninit = unsafe { &mut *aux.cast::<core::mem::MaybeUninit<_>>() };
    let _ = security::token::create_access_state(
        state_uninit,
        aux_uninit,
        desired,
        Some(FILE_GENERIC_MAPPING),
    );
    // SAFETY: `file` is a fresh `FILE_OBJECT` exclusively owned before dispatch.
    let named = unsafe { set_name(file, remainder) };
    // SAFETY: `file` is freshly allocated and owned by this open path.
    if let Some(file_ext) = unsafe { super::ext_raw(file) } {
        if let Some(hint_ref) = hint_dev {
            file_ext.device_hint.store(
                hint_ref.into_typed_raw(),
                core::sync::atomic::Ordering::Release,
            );
        }
        if !extra.driver_ctx.txn_parameters.is_null() {
            file_ext.txn_parameters.store(
                extra.driver_ctx.txn_parameters,
                core::sync::atomic::Ordering::Release,
            );
        }
    }
    let result = if named {
        // SAFETY: `file` is initialized with its live `device` and optional `vpb`.
        unsafe { self::request(file, major, parameters) }.and_then(|irp| {
            let view = irp.as_view();
            view.set_flags(IRP_CREATE_OPERATION | IRP_SYNCHRONOUS_API | IRP_DEFER_IO_COMPLETION);
            view.set_overlay(0, extra.allocation_size.cast_unsigned());
            if !extra.driver_ctx.ecp_list.is_null() {
                // SAFETY: caller's `ecp_list` stays live across the create IRP.
                unsafe { view.set_user_buffer(extra.driver_ctx.ecp_list) };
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
                // SAFETY: `system` is freshly allocated for `ea.len()` bytes and does not overlap `ea`.
                unsafe { core::ptr::copy_nonoverlapping(ea.as_ptr(), system, ea.len()) };
                // SAFETY: `system` is freshly allocated and owned by `irp`.
                unsafe { view.set_system_buffer(system.cast()) };
                view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
            }
            // SAFETY: `file` and `ctx_raw` stay pinned until `wait_for_create()` returns.
            match unsafe { start(file, irp, req_mode) }?.wait_for_create() {
                Err(IoError::NotCompleted { dispatch_status }) => {
                    // SAFETY: `file` is live for `related_device`.
                    let rel_dev = unsafe { related_device(file) };
                    // SAFETY: `rel_dev` is live; bugchecks naming the offending driver routine.
                    unsafe { create_not_completed(rel_dev, major, dispatch_status) }
                }
                result => result,
            }
        })
    } else {
        Err(IoError::NoMemory)
    };
    let prev_granted_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PreviouslyGrantedAccess))
        .cast::<u32>();
    // SAFETY: `state` is initialized and exclusively owned after create completes.
    let prev_granted = unsafe { prev_granted_slot.read() };
    let rem_desired_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, RemainingDesiredAccess))
        .cast::<u32>();
    // SAFETY: `state` is initialized and exclusively owned after create completes.
    let rem_desired = unsafe { rem_desired_slot.read() };
    let granted = prev_granted | rem_desired;
    // SAFETY: `state` is exclusively owned after create completes.
    let state_mut = unsafe { &mut *state };
    // SAFETY: `state_mut` was initialized by `create_access_state` above.
    unsafe { security::token::delete_access_state(state_mut) };
    // SAFETY: create completed so no driver references `ctx_raw`; reclaim `PoolBox`.
    drop(unsafe { crate::memory::pool::PoolBox::from_raw(ctx_raw) });
    // SAFETY: `file` is live and `RelatedFileObject` is cleared after create completes.
    unsafe { (*file).RelatedFileObject = core::ptr::null_mut() };
    let result = result.map(|r| (r, granted));
    let status = match result {
        Ok((r, _)) if r.status == STATUS_REPARSE => {
            // The driver redirected the open to `(*file).FileName`.
            // Capture the new target path and tear down `file` WITHOUT
            // sending `IRP_MJ_CLEANUP`/`IRP_MJ_CLOSE` (the driver never opened it).
            if !pkt_ptr.is_null() {
                let fname_ptr = file
                    .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, FileName))
                    .cast::<UNICODE_STRING>();
                // SAFETY: `file` is live and its `FileName` was populated by the reparsing driver.
                let target_path = unsafe { crate::rtl::copy_unicode(fname_ptr) };
                // SAFETY: `pkt_ptr` points to the active `OpenPacket` on the caller's stack.
                let pkt = unsafe { &mut *pkt_ptr };
                pkt.reparse_name = (!target_path.is_empty()).then_some(target_path);
                pkt.io_result = Some(r);
            }
            STATUS_REPARSE
        }
        Ok((r, granted)) if nt_success(r.status) => {
            if !pkt_ptr.is_null() {
                // SAFETY: `pkt_ptr` points to the active `OpenPacket` on the caller's stack.
                let pkt = unsafe { &mut *pkt_ptr };
                pkt.io_result = Some(r);
                pkt.granted = granted;
            }
            if !access_state.is_null() {
                let as_ptr = access_state.cast::<ACCESS_STATE>();
                let prev_slot = as_ptr
                    .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PreviouslyGrantedAccess))
                    .cast::<u32>();
                // SAFETY: `access_state` is a live writable `ACCESS_STATE`.
                unsafe { prev_slot.write(granted) };
                let rem_slot = as_ptr
                    .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, RemainingDesiredAccess))
                    .cast::<u32>();
                // SAFETY: `access_state` is a live writable `ACCESS_STATE`.
                unsafe { rem_slot.write(0) };
            }
            // SAFETY: transfer the creator's reference on `body` to `ob`.
            unsafe { object.write_unaligned(body.into_raw().cast()) };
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
            drop(body);
            return if nt_error(dispatch_status) {
                dispatch_status
            } else {
                STATUS_UNSUCCESSFUL
            };
        }
        Err(e) => e.status(),
    };
    // The create failed or reparsed, so the driver has nothing open:
    // clear `DeviceObject` and `Vpb` so `deleted` skips `IRP_MJ_CLEANUP`/`IRP_MJ_CLOSE`.
    // SAFETY: sole unpublished reference to `file`.
    unsafe { (*file).DeviceObject = core::ptr::null_mut() };
    // SAFETY: sole unpublished reference to `file`.
    unsafe { (*file).Vpb = core::ptr::null_mut() };
    if !vpb.is_null() {
        // SAFETY: releases the `vpb` reference taken in `mount::mounted`.
        unsafe { mount::release(vpb) };
    }
    // SAFETY: releases the `device` count taken above.
    unsafe { device::dereference(device) };
    drop(body);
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
    // SAFETY: caller guarantees `parse_object` is a live `FILE_OBJECT`.
    let dev = unsafe { (*parse_object.cast::<FILE_OBJECT>()).DeviceObject };
    // Guard null `DeviceObject` (e.g., failed/torn-down file object).
    if dev.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    // Relative opens against a `FILE_OBJECT` reject a leading `\` with
    // `STATUS_OBJECT_PATH_SYNTAX_BAD`, except for `FILE_DEVICE_CONSOLE`
    // (`0x50`, `condrv.sys`), which expects leading-backslash sub-paths
    // (`\Reference`, `\Connect`, `\Input`, `\Output`, `\CurrentIn`, `\CurrentOut`).
    if !remaining_name.is_null() {
        // SAFETY: caller guarantees non-null `remaining_name` points to a readable `UNICODE_STRING`.
        let rem_us = unsafe { remaining_name.read() };
        if rem_us.Length >= 2 && !rem_us.Buffer.is_null() {
            // SAFETY: `rem_us.Length >= 2` guarantees at least one UTF-16 code unit at `rem_us.Buffer`.
            let first = unsafe { rem_us.Buffer.read() };
            if first == u16::from(b'\\') {
                // SAFETY: an open `FILE_OBJECT` keeps its `DeviceObject` alive.
                let dev_type = unsafe { device::DevPtr::from_raw(dev) }.device_type();
                if dev_type != 0x50 {
                    return STATUS_OBJECT_PATH_SYNTAX_BAD;
                }
            }
        }
    }
    let is_pkt = is_active_open_packet_addr(context.addr());
    if is_pkt {
        // SAFETY: `is_pkt` verified `context` points to the active `OpenPacket` on this thread's stack.
        let pkt = unsafe { &mut *context.cast::<OpenPacket<'_>>() };
        // SAFETY: `parse_object` is a live `FILE_OBJECT`; take a reference for `pkt.related`.
        let rel = unsafe { ObRef::new(parse_object.cast()) };
        pkt.related = Some(rel);
        // SAFETY: `dev` is kept live by `parse_object` and all arguments satisfy `parse_device`.
        unsafe {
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
        }
    } else {
        // External `ObOpenObjectByName` with a `FILE_OBJECT` root: wrap a
        // stack-local `OpenPacket` carrying the related file object.
        let default_desired = if !access_state.is_null() {
            let as_ptr = access_state.cast::<ACCESS_STATE>();
            let rem_slot = as_ptr
                .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, RemainingDesiredAccess))
                .cast::<u32>();
            // SAFETY: `access_state` is a live `ACCESS_STATE`.
            let rem = unsafe { rem_slot.read() };
            let prev_slot = as_ptr
                .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PreviouslyGrantedAccess))
                .cast::<u32>();
            // SAFETY: `access_state` is a live `ACCESS_STATE`.
            let prev = unsafe { prev_slot.read() };
            rem | prev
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
        // SAFETY: `parse_object` is a live `FILE_OBJECT`; take a reference for `pkt.related`.
        let rel = unsafe { ObRef::new(parse_object.cast()) };
        let mut pkt = OpenPacket {
            prev,
            magic: OPEN_PACKET_MAGIC,
            request: &req,
            extra: &extra,
            requestor_mode: PreviousMode::from_raw(access_mode),
            related: Some(rel),
            io_result: None,
            granted: 0,
            reparse_name: None,
        };
        let pkt_ptr = &raw mut pkt;
        let pkt_head = kcore::thread::OpenPacketHead(pkt_ptr.cast::<u8>().cast_const());
        kcore::seh::drop_on_unwind(OpenPacketGuard::enter(pkt_head), |_| {
            // SAFETY: `dev` is kept live by `parse_object` and `pkt_ptr` is live on this stack frame.
            unsafe {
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
            }
        })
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
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(usize::from(room), TAG_FILE_NAME) else {
        return false;
    };
    let buffer = block.as_mut_ptr().cast::<u16>();
    // SAFETY: `buffer` is freshly allocated for `name.len() + 1` UTF-16 units and does not overlap `name`.
    unsafe { buffer.copy_from_nonoverlapping(name.as_ptr(), name.len()) };
    let file_name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: room,
        Buffer: block.into_raw().cast::<u16>(),
    };
    // SAFETY: caller guarantees `file` is a fresh `FILE_OBJECT` nothing else has.
    unsafe { (*file).FileName = file_name };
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
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let drv = unsafe { device::DevPtr::from_raw(device) }.driver_object();
    // SAFETY: a live device's `DriverObject` outlives it.
    let routine = unsafe { (*drv).MajorFunction[usize::from(major)] }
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
    /// Open `request` under `KernelMode` into NK's private kernel handle table
    /// (for kernel-internal system/hive/driver/device opens).
    pub(crate) fn open_kernel(request: &OpenRequest<'_>) -> Result<(Self, usize), NTSTATUS> {
        super::with_kernel_rq(|rq| Self::open(request, rq))
    }

    /// As [`KernelFile::open_kernel`], using explicit UTF-16 `name` and `extra`.
    pub(crate) fn open_kernel_wide(
        request: &OpenRequest<'_>,
        name: &[u16],
        extra: &Extra,
    ) -> Result<(Self, IoResult), NTSTATUS> {
        super::with_kernel_rq(|rq| Self::open_wide(request, name, extra, rq))
    }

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
        super::with_kernel_rq(|rq| {
            handle::lookup::<FILE_OBJECT, handle::NoAccess>(
                nk_ntabi::ob::Handle::from_u64(self.handle),
                rq,
            )
            .map(handle::Granted::into_inner)
        })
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

/// Optional kernel driver create-context pointers (`IO_DRIVER_CREATE_CONTEXT`)
/// passed from `IoCreateFileEx` / `IoCreateFileSpecifyDeviceObjectHint`.
#[derive(Clone, Copy)]
pub(crate) struct DriverCreateContext {
    /// Optional `ECP_LIST` pointer (`IO_DRIVER_CREATE_CONTEXT.ExtraCreateParameter`),
    /// stored in `Irp->UserBuffer` on `IRP_MJ_CREATE`.
    pub ecp_list: *mut c_void,
    /// Optional device-object hint (`IO_DRIVER_CREATE_CONTEXT.DeviceObjectHint`).
    pub device_object_hint: *mut DEVICE_OBJECT,
    /// Optional KTM transaction parameter block (`IO_DRIVER_CREATE_CONTEXT.TxnParameters`).
    pub txn_parameters: *mut c_void,
}

impl Default for DriverCreateContext {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl DriverCreateContext {
    pub(crate) const EMPTY: Self = Self {
        ecp_list: core::ptr::null_mut(),
        device_object_hint: core::ptr::null_mut(),
        txn_parameters: core::ptr::null_mut(),
    };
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
    /// Optional kernel driver create-context pointers.
    pub driver_ctx: DriverCreateContext,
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
                    Some(rq),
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
    super::with_kernel_rq(|rq| handle::close_for(handle, rq))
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
    // A driver may legitimately not handle cleanup, so its completion status is
    // nobody's concern, but the request itself must be allocated and sent.
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT` with a device.
    let irp = unsafe { request_must_succeed(file, IRP_MJ_CLEANUP) };
    irp.as_view()
        .set_flags(IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
    // SAFETY: `file` is a live `FILE_OBJECT` and `irp` was built for it above.
    unsafe { submit(file, irp) }.ok();
    // SAFETY: `file` is a live `FILE_OBJECT`.
    unsafe { set_file_flags(file, FO_CLEANUP_COMPLETE) };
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
    let needs_cleanup = process_handle_count != 0 || {
        // SAFETY: caller holds a reference to live `file`.
        let flags = unsafe { (*file).Flags.load(core::sync::atomic::Ordering::Acquire) };
        flags & FO_HANDLE_CREATED != 0
    };
    if needs_cleanup {
        // SAFETY: `object` is a live `FILE_OBJECT` whose create succeeded (so it has its device).
        unsafe { cleanup(object.cast()) };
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
    // Keep `NkFileExt` (device hint, txn parameters, per-file contexts,
    // oplock key) intact until AFTER `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` complete.
    // SAFETY: caller guarantees exclusive deletion access to `file`.
    let device = unsafe { (*file).DeviceObject };
    if !device.is_null() {
        kcore::irql::expect_passive("closing a file object");
        // SAFETY: `file` is exclusively owned during deletion.
        let fo_flags = unsafe { (*file).Flags.load(core::sync::atomic::Ordering::Acquire) };
        if fo_flags & FO_FILE_OPEN_CANCELLED == 0 {
            if fo_flags & FO_HANDLE_CREATED == 0 {
                // SAFETY: `file` has a live `device` and never received `IRP_MJ_CLEANUP`.
                unsafe { cleanup(file) };
            }
            // SAFETY: `file` has a live `device` for final `IRP_MJ_CLOSE`.
            let irp = unsafe { request_must_succeed(file, IRP_MJ_CLOSE) };
            irp.as_view()
                .set_flags(IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API);
            // SAFETY: `file` is live during `deleted` teardown and `irp` was built above.
            unsafe { submit(file, irp) }.ok();
        }
        // SAFETY: `file` is exclusively owned during deletion.
        let vpb = unsafe { (*file).Vpb }.cast::<VPB>();
        if !vpb.is_null() {
            // SAFETY: balances the `vpb` reference owned by `file`.
            unsafe { mount::release(vpb) };
        }
        // SAFETY: balances the `device` reference owned by `file`.
        unsafe { device::dereference(device) };
    }
    // Tear down `NkFileExt` now that the driver's final `IRP_MJ_CLOSE`
    // callback has returned.
    // SAFETY: `FILE_TYPE` registered `own_front = FILE_EXT_FRONT`.
    let ext_ptr = unsafe { object::own_record(object.cast()) }.cast::<NkFileExt>();
    // SAFETY: `ext_ptr` points to `file`'s initialized `own_front` prefix.
    let magic = unsafe { (*ext_ptr).magic };
    if magic == NK_FILE_EXT_MAGIC {
        // Free any SFIO stream identifier pool blocks owned by this file
        // without allocating (no other references remain).
        // SAFETY: `ext_ptr` is exclusively owned during deletion.
        let sfio_entries = core::mem::take(&mut *unsafe { (*ext_ptr).sfio.lock() });
        drop(sfio_entries);
        // SAFETY: `ext_ptr` is exclusively owned during deletion.
        let hint = unsafe {
            (*ext_ptr)
                .device_hint
                .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel)
        };
        if !hint.is_null() {
            // SAFETY: adopts and drops the OB reference taken when `device_hint` was stored.
            drop(unsafe { ObRef::adopt_typed(hint) });
        }
        // SAFETY: `ext_ptr` is exclusively owned during deletion.
        unsafe { (*ext_ptr).magic = 0 };
        // SAFETY: `ext_ptr` was initialized by `alloc_file_object` and is dropped once here.
        unsafe { core::ptr::drop_in_place(ext_ptr) };
    }
    // SAFETY: `file` is exclusively owned during deletion.
    let comp_ctx = unsafe {
        (*file)
            .CompletionContext
            .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel)
    }
    .cast::<IO_COMPLETION_CONTEXT>();
    if !comp_ctx.is_null() {
        // SAFETY: `comp_ctx` was allocated by `set_completion_context` and detached above.
        let port = unsafe { (*comp_ctx).Port };
        if !port.is_null() {
            // SAFETY: adopts and drops the OB reference stored in `comp_ctx.Port`.
            drop(unsafe { ObRef::adopt(port.cast()) });
        }
        // SAFETY: `comp_ctx` was pool-allocated and is uniquely owned after swap.
        drop(unsafe { pool::PoolBlock::adopt(comp_ctx.cast()) });
    }
    // SAFETY: `file` is exclusively owned during deletion.
    let name = unsafe { (*file).FileName.Buffer };
    // SAFETY: `name` is null or the I/O manager's or driver's pool-allocated `FileName.Buffer`.
    drop(unsafe { pool::PoolBlock::adopt(name.cast()) });
    // SAFETY: `file` is exclusively owned during deletion.
    unsafe { (*file).Type = 0 };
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
        let Ok(mut block) = pool::PoolBlock::try_alloc(len, u32::from_le_bytes(*b"IoNm")) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        // SAFETY: per the contract.
        unsafe {
            block
                .as_mut_ptr()
                .copy_from_nonoverlapping(new_file_name.cast::<u8>(), len)
        };
        block.into_raw().cast::<u16>()
    };
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    let old = unsafe { (*file_object).FileName.Buffer };
    let new_us = UNICODE_STRING {
        Length: new_file_name_length,
        MaximumLength: new_file_name_length,
        Buffer: buf,
    };
    // SAFETY: caller guarantees `file_object` is a live writable `FILE_OBJECT`.
    unsafe { (*file_object).FileName = new_us };
    // SAFETY: `old` is null or was the previous pool-allocated `FileName.Buffer` and is no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(old.cast()) });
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
    unsafe { view.set_original_file_object(file_object) };
    let next = view
        .next_location()
        .expect("direct close IRP has a next stack location");
    next.set_major_function(major);
    // SAFETY: caller guarantees `file_object` stays live across the wait.
    unsafe { next.set_file_raw(file_object) };
    // SAFETY: `dev` and `file_object` stay live until `wait_outcome` returns.
    if let Ok(wait) = unsafe { req.send_sync_completion(&dev, None) } {
        let _ = wait.wait_outcome();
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
    // SAFETY: caller guarantees non-null `file_object` is a live `FILE_OBJECT`.
    let flags = unsafe {
        (*file_object)
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if flags & FO_HANDLE_CREATED != 0 {
        crate::debug::bugcheck(format_args!(
            "0x000000E8 INVALID_CANCEL_OF_FILE_OPEN: handle already created for {file_object:p}"
        ));
    }
    // SAFETY: caller guarantees `device_object` and `file_object` are live at `PASSIVE_LEVEL`.
    unsafe { send_direct_close_irp(device_object, file_object, IRP_MJ_CLEANUP) };
    // SAFETY: caller guarantees `device_object` and `file_object` are live at `PASSIVE_LEVEL`.
    unsafe { send_direct_close_irp(device_object, file_object, IRP_MJ_CLOSE) };
    let event_ptr = file_object
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
        .cast();
    // SAFETY: `event_ptr` points to `file_object.Event` inside the live `FILE_OBJECT`.
    unsafe { kcore::wait::reset_event_raw(event_ptr) };
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    unsafe { set_file_flags(file_object, FO_FILE_OPEN_CANCELLED) };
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
    let kf = match KernelFile::open_kernel(&request) {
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
            // SAFETY: caller guarantees `file_object` is writable.
            unsafe { file_object.write(file) };
            // SAFETY: caller guarantees `device_object` is writable.
            unsafe { device_object.write(dev) };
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
        let hint_ref = unsafe { object::ObRef::<DEVICE_OBJECT>::new_typed(hint) };
        if dst_ext
            .device_hint
            .compare_exchange(
                core::ptr::null_mut(),
                hint_ref.as_ptr(),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
        let _ = hint_ref.into_typed_raw();
    }
    STATUS_SUCCESS
}
