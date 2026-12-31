//! Stage 1 networking proof: Microsoft's inbox NDIS 6.x wrapper (`ndis.sys`),
//! NetIO subsystem (`netio.sys`), and Intel PRO/1000 MT NDIS 6.0 miniport
//! (`e1g6032e.sys`) on QEMU's `e1000` NIC (`PCI\VEN_8086&DEV_100E`).
//!
//! `net.ndis.boot` checks that NDIS, NetIO, and E1G60 start cleanly and expose
//! `\Device\NDIS` and the NIC interface device.
//! `net.ndis.txrx` registers a minimal NDIS 6.0 protocol driver, binds to the
//! live `e1g6032e.sys` miniport, verifies its MAC address via `OID_802_3_CURRENT_ADDRESS`,
//! enables RX via `OID_GEN_CURRENT_PACKET_FILTER`, transmits a custom EtherType
//! `0x88B5` ping frame (`NK-NDIS-PING-01`) over QEMU's `-netdev stream` Unix
//! socket, receives the host peer's reply (`NK-NDIS-PONG-01`), and tears down
//! the binding and NBL pool cleanly.

#![allow(non_snake_case)]

use crate::io::exports::MmMapLockedPagesSpecifyCache;
use crate::io::service;
use crate::kcore::wait::{init_event_raw, reset_event_raw, set_event_raw, wait};
use crate::lib::bootinfo::BootInfo;
use crate::loader;
use crate::memory::pool;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use nk_ntabi::io::{MDL, UNICODE_STRING};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{NTSTATUS, STATUS_PENDING, STATUS_SUCCESS};

pub(super) static GROUP: Group = Group {
    names: &["net.ndis.boot", "net.ndis.txrx"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

const ADAPTER_DEVICE: &str = "\\Device\\{ABC39EBC-8142-44AA-B2F9-130DBA598B65}";

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const PEER_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
const ETHERTYPE: [u8; 2] = [0x88, 0xb5];
const PING_PAYLOAD: &[u8] = b"NK-NDIS-PING-01";
const PONG_PAYLOAD: &[u8] = b"NK-NDIS-PONG-01";

const NDIS_OBJECT_TYPE_DEFAULT: u8 = 0x80;
const NDIS_OBJECT_TYPE_PROTOCOL_DRIVER_CHARACTERISTICS: u8 = 0x95;
const NDIS_OBJECT_TYPE_OID_REQUEST: u8 = 0x96;
const NDIS_OBJECT_TYPE_OPEN_PARAMETERS: u8 = 0x97;

const NDIS_MEDIUM_802_3: u32 = 0;
const NDIS_REQUEST_QUERY_INFORMATION: u32 = 0;
const NDIS_REQUEST_SET_INFORMATION: u32 = 1;
const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;
const OID_802_3_CURRENT_ADDRESS: u32 = 0x0101_0102;
const NDIS_PACKET_TYPE_DIRECTED: u32 = 0x0000_0001;
const NDIS_PACKET_TYPE_BROADCAST: u32 = 0x0000_0008;
const NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL: u32 = 0x0000_0001;
const NDIS_RECEIVE_FLAGS_RESOURCES: u32 = 0x0000_0200;
const NDIS_RETURN_FLAGS_DISPATCH_LEVEL: u32 = 0x0000_0001;

const POOL_TAG: u32 = u32::from_le_bytes(*b"NkNt");

#[repr(C)]
#[derive(Copy, Clone)]
struct NdisObjectHeader {
    r#type: u8,
    revision: u8,
    size: u16,
}

#[repr(C)]
struct NdisProtocolDriverCharacteristics {
    header: NdisObjectHeader,
    major_ndis_version: u8,
    minor_ndis_version: u8,
    major_driver_version: u8,
    minor_driver_version: u8,
    flags: u32,
    _pad: u32,
    name: UNICODE_STRING,
    set_options_handler: *const c_void,
    bind_adapter_handler_ex: *const c_void,
    unbind_adapter_handler_ex: *const c_void,
    open_adapter_complete_handler_ex: *const c_void,
    close_adapter_complete_handler_ex: *const c_void,
    net_pnp_event_handler: *const c_void,
    uninstall_handler: *const c_void,
    oid_request_complete_handler: *const c_void,
    status_handler_ex: *const c_void,
    receive_net_buffer_lists_handler: *const c_void,
    send_net_buffer_lists_complete_handler: *const c_void,
}

const _: () = assert!(size_of::<NdisProtocolDriverCharacteristics>() == 0x78);

#[repr(C)]
struct NdisBindParametersHeader {
    header: NdisObjectHeader,
    _pad: u32,
    protocol_section: *mut UNICODE_STRING,
    adapter_name: *mut UNICODE_STRING,
}

#[repr(C)]
struct NdisOpenParameters {
    header: NdisObjectHeader,
    _pad: u32,
    adapter_name: *mut UNICODE_STRING,
    medium_array: *mut u32,
    medium_array_size: u32,
    _pad2: u32,
    selected_medium_index: *mut u32,
    frame_type_array: *mut u16,
    frame_type_array_size: u32,
    _pad3: u32,
}

const _: () = assert!(size_of::<NdisOpenParameters>() == 0x38);

#[repr(C)]
struct NdisOidRequest {
    header: NdisObjectHeader,
    request_type: u32,
    port_number: u32,
    timeout: u32,
    request_id: *mut c_void,
    request_handle: *mut c_void,
    oid: u32,
    _pad: u32,
    information_buffer: *mut c_void,
    information_buffer_length: u32,
    bytes_transferred: u32,
    bytes_needed: u32,
    _pad_data: [u32; 3],
    // `NdisReserved` (16 pointers = 0x80) + `MiniportReserved` (2 pointers = 0x10)
    // + `SourceHandle` + trailing fields = total 0xF0 bytes on Windows x64.
    _tail: [u8; 0xF0 - 0x48],
}

const _: () = assert!(size_of::<NdisOidRequest>() == 0xF0);

#[repr(C)]
struct NetBufferListPoolParameters {
    header: NdisObjectHeader,
    protocol_id: u8,
    allocate_net_buffer: u8,
    context_size: u16,
    pool_tag: u32,
    data_size: u32,
}

const _: () = assert!(size_of::<NetBufferListPoolParameters>() == 0x10);

#[repr(C)]
struct NetBufferListHeader {
    next: *mut NetBufferListHeader,
    first_net_buffer: *mut NetBufferHeader,
}

#[repr(C)]
struct NetBufferHeader {
    next: *mut NetBufferHeader,
    current_mdl: *mut MDL,
    current_mdl_offset: u32,
    _pad: u32,
    data_length: u32,
    _pad2: u32,
    mdl_chain: *mut MDL,
    data_offset: u32,
}

type FnRegisterProtocol = unsafe extern "C" fn(
    *mut c_void,
    *const NdisProtocolDriverCharacteristics,
    *mut *mut c_void,
) -> NTSTATUS;
type FnDeregisterProtocol = unsafe extern "C" fn(*mut c_void);
type FnOpenAdapterEx = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *const NdisOpenParameters,
    *mut c_void,
    *mut *mut c_void,
) -> NTSTATUS;
type FnCloseAdapterEx = unsafe extern "C" fn(*mut c_void) -> NTSTATUS;
type FnOidRequest = unsafe extern "C" fn(*mut c_void, *mut NdisOidRequest) -> NTSTATUS;
type FnAllocNblPool =
    unsafe extern "C" fn(*mut c_void, *const NetBufferListPoolParameters) -> *mut c_void;
type FnFreeNblPool = unsafe extern "C" fn(*mut c_void);
type FnAllocNbAndNbl =
    unsafe extern "C" fn(*mut c_void, u16, u16, *mut MDL, u32, usize) -> *mut NetBufferListHeader;
type FnFreeNbl = unsafe extern "C" fn(*mut NetBufferListHeader);
type FnSendNbls = unsafe extern "C" fn(*mut c_void, *mut NetBufferListHeader, u32, u32);
type FnReturnNbls = unsafe extern "C" fn(*mut c_void, *mut NetBufferListHeader, u32);
type FnAllocMdl = unsafe extern "C" fn(*mut c_void, *mut c_void, u32) -> *mut MDL;
type FnFreeMdl = unsafe extern "C" fn(*mut MDL);

#[derive(Copy, Clone)]
struct NdisApi {
    register_protocol: FnRegisterProtocol,
    deregister_protocol: FnDeregisterProtocol,
    open_adapter_ex: FnOpenAdapterEx,
    close_adapter_ex: FnCloseAdapterEx,
    oid_request: FnOidRequest,
    alloc_nbl_pool: FnAllocNblPool,
    free_nbl_pool: FnFreeNblPool,
    alloc_nb_and_nbl: FnAllocNbAndNbl,
    free_nbl: FnFreeNbl,
    send_nbls: FnSendNbls,
    return_nbls: FnReturnNbls,
    alloc_mdl: FnAllocMdl,
    free_mdl: FnFreeMdl,
}

impl NdisApi {
    fn resolve() -> Option<Self> {
        // SAFETY: every symbol is resolved from the loaded `ndis.sys` PE export
        // directory and cast to its documented Windows x64 NDIS 6.0 signature.
        unsafe {
            macro_rules! sym {
                ($name:literal, $ty:ty) => {
                    core::mem::transmute::<u64, $ty>(loader::module_export("ndis.sys", $name)?)
                };
            }
            Some(Self {
                register_protocol: sym!(b"NdisRegisterProtocolDriver", FnRegisterProtocol),
                deregister_protocol: sym!(b"NdisDeregisterProtocolDriver", FnDeregisterProtocol),
                open_adapter_ex: sym!(b"NdisOpenAdapterEx", FnOpenAdapterEx),
                close_adapter_ex: sym!(b"NdisCloseAdapterEx", FnCloseAdapterEx),
                oid_request: sym!(b"NdisOidRequest", FnOidRequest),
                alloc_nbl_pool: sym!(b"NdisAllocateNetBufferListPool", FnAllocNblPool),
                free_nbl_pool: sym!(b"NdisFreeNetBufferListPool", FnFreeNblPool),
                alloc_nb_and_nbl: sym!(b"NdisAllocateNetBufferAndNetBufferList", FnAllocNbAndNbl),
                free_nbl: sym!(b"NdisFreeNetBufferList", FnFreeNbl),
                send_nbls: sym!(b"NdisSendNetBufferLists", FnSendNbls),
                return_nbls: sym!(b"NdisReturnNetBufferLists", FnReturnNbls),
                alloc_mdl: sym!(b"NdisAllocateMdl", FnAllocMdl),
                free_mdl: sym!(b"NdisFreeMdl", FnFreeMdl),
            })
        }
    }
}

/// Shared state for a single NDIS 6.0 protocol test run.
struct ProtoState {
    api: NdisApi,
    protocol_handle: AtomicUsize,
    binding_handle: AtomicUsize,
    bind_calls: AtomicUsize,
    bind_last_status: AtomicI32,
    open_status: AtomicI32,
    close_status: AtomicI32,
    oid_status: AtomicI32,
    send_done: AtomicBool,
    recv_matched: AtomicBool,
    rx_frames: AtomicUsize,
    open_event: KEVENT,
    bound_event: KEVENT,
    close_event: KEVENT,
    oid_event: KEVENT,
    send_event: KEVENT,
    recv_event: KEVENT,
}

static ACTIVE_STATE: AtomicUsize = AtomicUsize::new(0);

fn active_state() -> Option<&'static ProtoState> {
    let ptr = ACTIVE_STATE.load(Ordering::Acquire) as *const ProtoState;
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `ACTIVE_STATE` points to a heap-allocated `ProtoState` that
        // outlives protocol registration and is cleared after deregistration.
        Some(unsafe { &*ptr })
    }
}

fn event_ptr(ev: &KEVENT) -> *mut KEVENT {
    core::ptr::from_ref(ev).cast_mut()
}

fn wait_event_ms(ev: &KEVENT, ms: i64) -> NTSTATUS {
    let timeout = -(ms * 10_000);
    // SAFETY: `ev` is an initialized notification `KEVENT` at PASSIVE_LEVEL.
    unsafe { wait(Some(event_ptr(ev).cast()), Some(timeout)) as i32 }
}

/// NDIS `BindAdapterHandlerEx` callback.
///
/// # Safety
/// Called by `ndis.sys` at `PASSIVE_LEVEL` with valid `bind_context` and
/// `bind_parameters` pointers.
unsafe extern "C" fn on_bind_adapter(
    _protocol_driver_context: *mut c_void,
    bind_context: *mut c_void,
    bind_parameters: *const NdisBindParametersHeader,
) -> NTSTATUS {
    let Some(state) = active_state() else {
        return STATUS_SUCCESS;
    };
    state.bind_calls.fetch_add(1, Ordering::Relaxed);
    if bind_parameters.is_null() {
        state
            .bind_last_status
            .store(0xC000_000Du32 as i32, Ordering::Release);
        return 0xC000_000Du32 as NTSTATUS;
    }
    let proto_handle = state.protocol_handle.load(Ordering::Acquire) as *mut c_void;
    if proto_handle.is_null() {
        state
            .bind_last_status
            .store(0xC000_0001u32 as i32, Ordering::Release);
        return 0xC000_0001u32 as NTSTATUS;
    }
    // Only bind the first Ethernet adapter.
    if state.binding_handle.load(Ordering::Acquire) != 0 {
        return STATUS_SUCCESS;
    }

    // SAFETY: `bind_parameters` comes from NDIS during BindAdapterHandlerEx.
    let adapter_name = unsafe { (*bind_parameters).adapter_name };
    let mut mediums = [NDIS_MEDIUM_802_3];
    let mut selected = 0u32;
    let open_params = NdisOpenParameters {
        header: NdisObjectHeader {
            r#type: NDIS_OBJECT_TYPE_OPEN_PARAMETERS,
            revision: 1,
            size: size_of::<NdisOpenParameters>() as u16,
        },
        _pad: 0,
        adapter_name,
        medium_array: mediums.as_mut_ptr(),
        medium_array_size: mediums.len() as u32,
        _pad2: 0,
        selected_medium_index: &raw mut selected,
        frame_type_array: core::ptr::null_mut(),
        frame_type_array_size: 0,
        _pad3: 0,
    };

    // SAFETY: `open_event` is initialized and reset before NdisOpenAdapterEx.
    unsafe { reset_event_raw(event_ptr(&state.open_event)) };
    let mut binding = core::ptr::null_mut();
    // SAFETY: called inside BindAdapterHandlerEx with NDIS's bind_context.
    let mut status = unsafe {
        (state.api.open_adapter_ex)(
            proto_handle,
            core::ptr::from_ref(state).cast_mut().cast(),
            &raw const open_params,
            bind_context,
            &raw mut binding,
        )
    };
    if status == STATUS_PENDING {
        let _ = wait_event_ms(&state.open_event, 5000);
        status = state.open_status.load(Ordering::Acquire);
    }
    state.bind_last_status.store(status, Ordering::Release);
    if status == STATUS_SUCCESS && !binding.is_null() {
        state
            .binding_handle
            .store(binding as usize, Ordering::Release);
    }
    status
}

/// NDIS `OpenAdapterCompleteHandlerEx` callback.
///
/// # Safety
/// Called by `ndis.sys` upon asynchronous completion of `NdisOpenAdapterEx`.
unsafe extern "C" fn on_open_adapter_complete(
    _protocol_binding_context: *mut c_void,
    status: NTSTATUS,
) {
    if let Some(state) = active_state() {
        state.open_status.store(status, Ordering::Release);
        // SAFETY: `open_event` is initialized for the lifetime of `ProtoState`.
        unsafe { set_event_raw(event_ptr(&state.open_event), 0) };
    }
}

/// NDIS `UnbindAdapterHandlerEx` callback.
///
/// # Safety
/// Called by `ndis.sys` at `PASSIVE_LEVEL` to unbind our active adapter binding.
unsafe extern "C" fn on_unbind_adapter(
    _unbind_context: *mut c_void,
    _protocol_binding_context: *mut c_void,
) -> NTSTATUS {
    let Some(state) = active_state() else {
        return STATUS_SUCCESS;
    };
    let binding = state.binding_handle.swap(0, Ordering::AcqRel) as *mut c_void;
    if binding.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: close the active binding inside UnbindAdapterHandlerEx.
    let mut status = unsafe {
        reset_event_raw(event_ptr(&state.close_event));
        (state.api.close_adapter_ex)(binding)
    };
    if status == STATUS_PENDING {
        let _ = wait_event_ms(&state.close_event, 5000);
        status = state.close_status.load(Ordering::Acquire);
    }
    status
}

/// NDIS `CloseAdapterCompleteHandlerEx` callback.
///
/// # Safety
/// Called by `ndis.sys` upon asynchronous completion of `NdisCloseAdapterEx`.
unsafe extern "C" fn on_close_adapter_complete(_protocol_binding_context: *mut c_void) {
    if let Some(state) = active_state() {
        state.close_status.store(STATUS_SUCCESS, Ordering::Release);
        // SAFETY: `close_event` is initialized for the lifetime of `ProtoState`.
        unsafe { set_event_raw(event_ptr(&state.close_event), 0) };
    }
}

/// NDIS `OidRequestCompleteHandler` callback.
///
/// # Safety
/// Called by `ndis.sys` upon asynchronous completion of `NdisOidRequest`.
unsafe extern "C" fn on_oid_request_complete(
    _protocol_binding_context: *mut c_void,
    _oid_request: *mut NdisOidRequest,
    status: NTSTATUS,
) {
    if let Some(state) = active_state() {
        state.oid_status.store(status, Ordering::Release);
        // SAFETY: `oid_event` is initialized for the lifetime of `ProtoState`.
        unsafe { set_event_raw(event_ptr(&state.oid_event), 0) };
    }
}

/// NDIS `SendNetBufferListsCompleteHandler` callback.
///
/// # Safety
/// Called by `ndis.sys` when a transmitted `NET_BUFFER_LIST` completes.
unsafe extern "C" fn on_send_nbls_complete(
    _protocol_binding_context: *mut c_void,
    _net_buffer_lists: *mut NetBufferListHeader,
    _send_complete_flags: u32,
) {
    if let Some(state) = active_state() {
        state.send_done.store(true, Ordering::Release);
        // SAFETY: `send_event` is initialized for the lifetime of `ProtoState`.
        unsafe { set_event_raw(event_ptr(&state.send_event), 0) };
    }
}

/// Copy the first `out.len()` bytes of a `NET_BUFFER` starting at
/// `current_mdl` + `current_mdl_offset`.
///
/// # Safety
/// `nb` must point to a valid `NET_BUFFER` with an intact MDL chain owned by the
/// caller for the duration of this copy.
unsafe fn read_nb_bytes(nb: *const NetBufferHeader, out: &mut [u8]) -> usize {
    // SAFETY: per the contract, `nb` and every MDL in its chain are live.
    unsafe {
        let total = (*nb).data_length as usize;
        let want = total.min(out.len());
        let mut mdl = (*nb).current_mdl;
        let mut skip = (*nb).current_mdl_offset as usize;
        let mut copied = 0usize;
        while !mdl.is_null() && copied < want {
            let mdl_len = (*mdl).ByteCount as usize;
            if skip >= mdl_len {
                skip -= mdl_len;
                mdl = (*mdl).Next;
                continue;
            }
            let va = if ((*mdl).MdlFlags & 0x0005) != 0 {
                (*mdl).MappedSystemVa
            } else {
                MmMapLockedPagesSpecifyCache(mdl, 0, 1, core::ptr::null_mut(), 0, 16)
            }
            .cast::<u8>();
            if va.is_null() {
                break;
            }
            let avail = mdl_len - skip;
            let take = avail.min(want - copied);
            let src = core::slice::from_raw_parts(va.add(skip), take);
            out[copied..copied + take].copy_from_slice(src);
            copied += take;
            skip = 0;
            mdl = (*mdl).Next;
        }
        copied
    }
}

/// NDIS `ReceiveNetBufferListsHandler` callback.
///
/// # Safety
/// Called by `ndis.sys` with a valid chain of receive `NET_BUFFER_LIST`s.
unsafe extern "C" fn on_receive_nbls(
    _protocol_binding_context: *mut c_void,
    net_buffer_lists: *mut NetBufferListHeader,
    _port_number: u32,
    _number_of_nbls: u32,
    receive_flags: u32,
) {
    let Some(state) = active_state() else {
        return;
    };
    let mut nbl = net_buffer_lists;
    while !nbl.is_null() {
        // SAFETY: `nbl` and its `NET_BUFFER` chain are owned by NDIS for this callback.
        unsafe {
            let mut nb = (*nbl).first_net_buffer;
            while !nb.is_null() {
                state.rx_frames.fetch_add(1, Ordering::Relaxed);
                let mut frame = [0u8; 64];
                let n = read_nb_bytes(nb, &mut frame);
                let need = 14 + PONG_PAYLOAD.len();
                if n >= need
                    && frame[0..6] == GUEST_MAC
                    && frame[6..12] == PEER_MAC
                    && frame[12..14] == ETHERTYPE
                    && &frame[14..need] == PONG_PAYLOAD
                {
                    state.recv_matched.store(true, Ordering::Release);
                    set_event_raw(event_ptr(&state.recv_event), 0);
                }
                nb = (*nb).next;
            }
            nbl = (*nbl).next;
        }
    }

    if (receive_flags & NDIS_RECEIVE_FLAGS_RESOURCES) == 0 {
        let binding = state.binding_handle.load(Ordering::Acquire) as *mut c_void;
        if !binding.is_null() {
            let return_flags = if (receive_flags & NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL) != 0 {
                NDIS_RETURN_FLAGS_DISPATCH_LEVEL
            } else {
                0
            };
            // SAFETY: returning NDIS-owned receive NBLs back to NDIS.
            unsafe { (state.api.return_nbls)(binding, net_buffer_lists, return_flags) };
        }
    }
}

/// NDIS `StatusHandlerEx` callback.
///
/// # Safety
/// Called by `ndis.sys` to indicate adapter status changes.
unsafe extern "C" fn on_status_ex(
    _protocol_binding_context: *mut c_void,
    _indication: *mut c_void,
) {
}

#[repr(C)]
struct NetPnpEventNotificationHeader {
    header: NdisObjectHeader,
    port_number: u32,
    net_event: u32,
}

const NET_EVENT_RESTART: u32 = 9;

/// NDIS `NetPnPEventHandler` callback.
///
/// # Safety
/// Called by `ndis.sys` with a valid `NET_PNP_EVENT_NOTIFICATION` pointer.
unsafe extern "C" fn on_net_pnp_event(
    _protocol_binding_context: *mut c_void,
    event: *mut c_void,
) -> NTSTATUS {
    if let Some(state) = active_state()
        && !event.is_null()
    {
        // SAFETY: `event` is a `NET_PNP_EVENT_NOTIFICATION` passed by NDIS.
        let code = unsafe { (*event.cast::<NetPnpEventNotificationHeader>()).net_event };
        if code == NET_EVENT_RESTART {
            // SAFETY: signal `bound_event` once NDIS finishes restart and
            // wires up the open block's OID and send handlers.
            unsafe { set_event_raw(event_ptr(&state.bound_event), 0) };
        }
    }
    STATUS_SUCCESS
}

/// NDIS `UninstallHandler` callback.
///
/// # Safety
/// Called by `ndis.sys` during protocol driver uninstall.
unsafe extern "C" fn on_uninstall() {}

fn unicode_from_wide(buf: &mut [u16]) -> UNICODE_STRING {
    let bytes = (buf.len() * 2) as u16;
    UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buf.as_mut_ptr(),
    }
}

fn do_oid(
    state: &ProtoState,
    binding: *mut c_void,
    request_type: u32,
    oid: u32,
    buf: &mut [u8],
) -> Result<u32, NTSTATUS> {
    let mut req = NdisOidRequest {
        header: NdisObjectHeader {
            r#type: NDIS_OBJECT_TYPE_OID_REQUEST,
            revision: 1,
            size: size_of::<NdisOidRequest>() as u16,
        },
        request_type,
        port_number: 0,
        timeout: 0,
        request_id: core::ptr::null_mut(),
        request_handle: core::ptr::null_mut(),
        oid,
        _pad: 0,
        information_buffer: buf.as_mut_ptr().cast(),
        information_buffer_length: buf.len() as u32,
        bytes_transferred: 0,
        bytes_needed: 0,
        _pad_data: [0; 3],
        _tail: [0; 0xF0 - 0x48],
    };
    // SAFETY: `oid_event` is initialized; `req` stays pinned on stack until
    // synchronous completion or `oid_event` signals.
    let mut status = unsafe {
        reset_event_raw(event_ptr(&state.oid_event));
        (state.api.oid_request)(binding, &raw mut req)
    };
    if status == STATUS_PENDING {
        let _ = wait_event_ms(&state.oid_event, 5000);
        status = state.oid_status.load(Ordering::Acquire);
    }
    if status == STATUS_SUCCESS {
        Ok(req.bytes_transferred)
    } else {
        Err(status)
    }
}

fn test_txrx() -> Result<alloc::string::String, alloc::string::String> {
    let api = NdisApi::resolve().ok_or_else(|| {
        alloc::string::String::from("failed to resolve NDIS 6.0 exports from ndis.sys")
    })?;

    let mut state = alloc::boxed::Box::new(ProtoState {
        api,
        protocol_handle: AtomicUsize::new(0),
        binding_handle: AtomicUsize::new(0),
        bind_calls: AtomicUsize::new(0),
        bind_last_status: AtomicI32::new(0),
        open_status: AtomicI32::new(0),
        close_status: AtomicI32::new(0),
        oid_status: AtomicI32::new(0),
        send_done: AtomicBool::new(false),
        recv_matched: AtomicBool::new(false),
        rx_frames: AtomicUsize::new(0),
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        open_event: unsafe { core::mem::zeroed() },
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        bound_event: unsafe { core::mem::zeroed() },
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        close_event: unsafe { core::mem::zeroed() },
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        oid_event: unsafe { core::mem::zeroed() },
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        send_event: unsafe { core::mem::zeroed() },
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        recv_event: unsafe { core::mem::zeroed() },
    });
    // SAFETY: initialize every KEVENT as NotificationEvent (0), unsignaled (0).
    unsafe {
        init_event_raw(
            &raw mut state.open_event,
            crate::kcore::EventKind::Notification,
            false,
        );
        init_event_raw(
            &raw mut state.bound_event,
            crate::kcore::EventKind::Notification,
            false,
        );
        init_event_raw(
            &raw mut state.close_event,
            crate::kcore::EventKind::Notification,
            false,
        );
        init_event_raw(
            &raw mut state.oid_event,
            crate::kcore::EventKind::Notification,
            false,
        );
        init_event_raw(
            &raw mut state.send_event,
            crate::kcore::EventKind::Notification,
            false,
        );
        init_event_raw(
            &raw mut state.recv_event,
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    let state_ptr = alloc::boxed::Box::into_raw(state);
    ACTIVE_STATE.store(state_ptr as usize, Ordering::Release);

    let outcome = (|| -> Result<alloc::string::String, alloc::string::String> {
        // SAFETY: `state_ptr` remains valid until after `NdisDeregisterProtocolDriver`.
        let st_ref = unsafe { &*state_ptr };
        let mut proto_name_wide: Vec<u16> = "NkNdisTest".encode_utf16().collect();
        let chars = NdisProtocolDriverCharacteristics {
            header: NdisObjectHeader {
                r#type: NDIS_OBJECT_TYPE_PROTOCOL_DRIVER_CHARACTERISTICS,
                revision: 1,
                size: size_of::<NdisProtocolDriverCharacteristics>() as u16,
            },
            major_ndis_version: 6,
            minor_ndis_version: 0,
            major_driver_version: 1,
            minor_driver_version: 0,
            flags: 0,
            _pad: 0,
            name: unicode_from_wide(&mut proto_name_wide),
            set_options_handler: core::ptr::null(),
            bind_adapter_handler_ex: (on_bind_adapter as *const ()).cast::<c_void>(),
            unbind_adapter_handler_ex: (on_unbind_adapter as *const ()).cast::<c_void>(),
            open_adapter_complete_handler_ex: (on_open_adapter_complete as *const ())
                .cast::<c_void>(),
            close_adapter_complete_handler_ex: (on_close_adapter_complete as *const ())
                .cast::<c_void>(),
            net_pnp_event_handler: (on_net_pnp_event as *const ()).cast::<c_void>(),
            uninstall_handler: (on_uninstall as *const ()).cast::<c_void>(),
            oid_request_complete_handler: (on_oid_request_complete as *const ()).cast::<c_void>(),
            status_handler_ex: (on_status_ex as *const ()).cast::<c_void>(),
            receive_net_buffer_lists_handler: (on_receive_nbls as *const ()).cast::<c_void>(),
            send_net_buffer_lists_complete_handler: (on_send_nbls_complete as *const ())
                .cast::<c_void>(),
        };

        // NDIS writes `*NdisProtocolHandle` before invoking `BindAdapterHandlerEx`
        // (which can run synchronously before `NdisRegisterProtocolDriver` returns),
        // so point it straight at `state.protocol_handle`.
        let handle_slot = st_ref.protocol_handle.as_ptr().cast::<*mut c_void>();
        // SAFETY: registering an NDIS 6.0 protocol driver at PASSIVE_LEVEL;
        // `handle_slot` is an aligned `usize`-sized slot inside `ProtoState`.
        let reg_st =
            unsafe { (api.register_protocol)(state_ptr.cast(), &raw const chars, handle_slot) };
        let proto_handle = st_ref.protocol_handle.load(Ordering::Acquire) as *mut c_void;
        if reg_st != STATUS_SUCCESS || proto_handle.is_null() {
            return Err(alloc::format!(
                "NdisRegisterProtocolDriver failed: {reg_st:#010x}"
            ));
        }

        // Wait for NDIS to finish binding and deliver NetEventRestart (which
        // activates the open block's OID and datapath handlers).
        let _ = wait_event_ms(&st_ref.bound_event, 5000);
        let binding = st_ref.binding_handle.load(Ordering::Acquire) as *mut c_void;
        if binding.is_null() {
            let calls = st_ref.bind_calls.load(Ordering::Acquire);
            let last = st_ref.bind_last_status.load(Ordering::Acquire);
            // SAFETY: deregister before returning error.
            unsafe { (api.deregister_protocol)(proto_handle) };
            return Err(alloc::format!(
                "NDIS bind failed for NkNdisTest (bind_calls={calls}, last_status={last:#010x})"
            ));
        }

        let inner = (|| -> Result<alloc::string::String, alloc::string::String> {
            // 1. Verify MAC address via OID_802_3_CURRENT_ADDRESS.
            let mut mac = [0u8; 6];
            do_oid(
                st_ref,
                binding,
                NDIS_REQUEST_QUERY_INFORMATION,
                OID_802_3_CURRENT_ADDRESS,
                &mut mac,
            )
            .map_err(|s| alloc::format!("OID_802_3_CURRENT_ADDRESS failed: {s:#010x}"))?;
            if mac != GUEST_MAC {
                return Err(alloc::format!(
                    "unexpected MAC {:02x?}, expected {:02x?}",
                    mac,
                    GUEST_MAC
                ));
            }

            // 2. Enable RX on e1g6032e via OID_GEN_CURRENT_PACKET_FILTER.
            let mut filter = (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_BROADCAST).to_le_bytes();
            do_oid(
                st_ref,
                binding,
                NDIS_REQUEST_SET_INFORMATION,
                OID_GEN_CURRENT_PACKET_FILTER,
                &mut filter,
            )
            .map_err(|s| alloc::format!("OID_GEN_CURRENT_PACKET_FILTER failed: {s:#010x}"))?;

            // 3. Allocate NBL pool + 60-byte TX Ethernet frame.
            let pool_params = NetBufferListPoolParameters {
                header: NdisObjectHeader {
                    r#type: NDIS_OBJECT_TYPE_DEFAULT,
                    revision: 1,
                    size: size_of::<NetBufferListPoolParameters>() as u16,
                },
                protocol_id: 0,
                allocate_net_buffer: 1,
                context_size: 0,
                pool_tag: POOL_TAG,
                data_size: 0,
            };
            // SAFETY: valid NDIS handle and pool parameters.
            let nbl_pool = unsafe { (api.alloc_nbl_pool)(proto_handle, &raw const pool_params) };
            if nbl_pool.is_null() {
                return Err(alloc::string::String::from(
                    "NdisAllocateNetBufferListPool returned null",
                ));
            }

            let tx_buf = pool::alloc(60, POOL_TAG);
            if tx_buf.is_null() {
                // SAFETY: free allocated pool before returning.
                unsafe { (api.free_nbl_pool)(nbl_pool) };
                return Err(alloc::string::String::from("pool::alloc(60) failed"));
            }
            // SAFETY: `tx_buf` is a freshly allocated 60-byte nonpaged block.
            unsafe {
                let frame = core::slice::from_raw_parts_mut(tx_buf, 60);
                frame.fill(0);
                frame[0..6].copy_from_slice(&PEER_MAC);
                frame[6..12].copy_from_slice(&GUEST_MAC);
                frame[12..14].copy_from_slice(&ETHERTYPE);
                frame[14..14 + PING_PAYLOAD.len()].copy_from_slice(PING_PAYLOAD);
            }

            // Retry up to 5 times (1s each) in case the miniport finishes link-up
            // or the host peer socket connects slightly after binding completes.
            let mut got_pong = false;
            for attempt in 0..5 {
                // SAFETY: `tx_buf` is a 60-byte nonpaged buffer; MDL is freed below.
                let mdl = unsafe { (api.alloc_mdl)(binding, tx_buf.cast(), 60) };
                if mdl.is_null() {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    unsafe { pool::free(tx_buf) }.ok();
                    // SAFETY: `nbl_pool` is valid and has no outstanding NBLs.
                    unsafe { (api.free_nbl_pool)(nbl_pool) };
                    return Err(alloc::string::String::from("NdisAllocateMdl returned null"));
                }
                // SAFETY: `nbl_pool` and `mdl` are live allocations.
                let nbl = unsafe { (api.alloc_nb_and_nbl)(nbl_pool, 0, 0, mdl, 0, 60) };
                if nbl.is_null() {
                    // SAFETY: free the MDL and NBL pool on allocation failure.
                    unsafe {
                        (api.free_mdl)(mdl);
                        pool::free(tx_buf).ok();
                        (api.free_nbl_pool)(nbl_pool);
                    }
                    return Err(alloc::string::String::from(
                        "NdisAllocateNetBufferAndNetBufferList returned null",
                    ));
                }

                st_ref.send_done.store(false, Ordering::Release);
                // SAFETY: reset send_event and transmit the single NBL via NDIS.
                unsafe {
                    reset_event_raw(event_ptr(&st_ref.send_event));
                    (api.send_nbls)(binding, nbl, 0, 0);
                }
                let _ = wait_event_ms(&st_ref.send_event, 3000);
                let sent = st_ref.send_done.load(Ordering::Acquire);
                if sent {
                    // SAFETY: send completed; return the NBL and MDL to their pools.
                    unsafe {
                        (api.free_nbl)(nbl);
                        (api.free_mdl)(mdl);
                    }
                } else {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    unsafe { pool::free(tx_buf) }.ok();
                    // SAFETY: destroy NBL pool before returning timeout error.
                    unsafe { (api.free_nbl_pool)(nbl_pool) };
                    return Err(alloc::format!(
                        "NdisSendNetBufferLists did not complete (attempt {attempt})"
                    ));
                }

                if st_ref.recv_matched.load(Ordering::Acquire) {
                    got_pong = true;
                    break;
                }
                let _ = wait_event_ms(&st_ref.recv_event, 1000);
                if st_ref.recv_matched.load(Ordering::Acquire) {
                    got_pong = true;
                    break;
                }
            }

            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(tx_buf) }.ok();
            // SAFETY: all NBLs have been freed before destroying the pool.
            unsafe { (api.free_nbl_pool)(nbl_pool) };

            if !got_pong {
                return Err(alloc::format!(
                    "no NK-NDIS-PONG-01 reply received (rx_frames={})",
                    st_ref.rx_frames.load(Ordering::Relaxed)
                ));
            }
            Ok(alloc::format!(
                "MAC 52:54:00:12:34:56 verified; TX NK-NDIS-PING-01 -> RX NK-NDIS-PONG-01 (rx_frames={})",
                st_ref.rx_frames.load(Ordering::Relaxed)
            ))
        })();

        // `NdisDeregisterProtocolDriver` pauses the miniport, invokes our
        // `UnbindAdapterHandlerEx` (which calls `NdisCloseAdapterEx`), and
        // waits for unbind to complete before returning.
        // SAFETY: deregister the protocol driver so no NDIS callbacks can fire
        // after `ProtoState` is dropped.
        unsafe { (api.deregister_protocol)(proto_handle) };
        inner
    })();

    ACTIVE_STATE.store(0, Ordering::Release);
    // SAFETY: protocol is deregistered and `ACTIVE_STATE` cleared; reclaim Box.
    drop(unsafe { alloc::boxed::Box::from_raw(state_ptr) });
    outcome
}

fn exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().collect();
    crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn run(r: &mut Report, _: &BootInfo) {
    if ["ndis.sys", "netio.sys", "e1g6032e.sys"]
        .iter()
        .any(|file| loader::boot_file(file).is_none())
    {
        r.skip_rest(format_args!(
            "ndis.sys, netio.sys or e1g6032e.sys not provided"
        ));
        return;
    }

    // Settle PnP so demand-started E1G60 has finished AddDevice + StartDevice.
    // The NDIS/E1G60 stack remains live and `ndis.sys` retains internal adapter
    // state across first bind/unbind.
    crate::pnp::settle();
    crate::test::keeps_what_it_started();

    let ndis_ok = service::running("NDIS");
    let e1g60_ok = service::running("E1G60");
    let netio_ok = loader::module_named("netio.sys").is_some();
    let dev_ok = exists(ADAPTER_DEVICE);
    let ndis_dev_ok = exists("\\Device\\NDIS");

    if ndis_ok && e1g60_ok && netio_ok && dev_ok && ndis_dev_ok {
        r.ok_with(
            "net.ndis.boot",
            format_args!(
                "NDIS + netio + E1G60 running; \\Device\\NDIS and {ADAPTER_DEVICE} present"
            ),
        );
    } else {
        r.fail(
            "net.ndis.boot",
            format_args!(
                "ndis={ndis_ok} e1g60={e1g60_ok} netio={netio_ok} ndis_dev={ndis_dev_ok} adapter_dev={dev_ok}"
            ),
        );
        r.skip("net.ndis.txrx", format_args!("NDIS/E1G60 boot failed"));
        return;
    }

    match test_txrx() {
        Ok(detail) => r.ok_with("net.ndis.txrx", format_args!("{detail}")),
        Err(err) => r.fail("net.ndis.txrx", format_args!("{err}")),
    }
}
