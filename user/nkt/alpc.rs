//! Ring 3 ALPC and legacy LPC test suite for `nkt.exe`.
//!
//! Runs unmodified against real Windows 10 `ntdll.dll` (via
//! `oracle/user/run-native.ps1`) and against NK (`x86_64-user-nkt` and
//! `x86_64-os-nkt`). Every output line is deterministic across both systems
//! (exact NTSTATUS values, boolean invariants, and message payloads; never
//! raw PIDs, TIDs, MessageIds, or virtual addresses).

use super::{
    CURRENT_PROCESS, CURRENT_THREAD, FileIoCompletionInformation, Handle, IO_COMPLETION_ALL_ACCESS,
    Log, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, NtAllocateVirtualMemory, NtClose, NtConnectPort,
    NtCreateIoCompletion, NtCreateSection, NtCreateThreadEx, NtFreeVirtualMemory,
    NtMapViewOfSection, NtQueryInformationProcess, NtRemoveIoCompletionEx, NtResumeThread,
    NtStatus, NtTerminateThread, NtUnmapViewOfSection, NtWaitForSingleObject, OBJ_CASE_INSENSITIVE,
    ObjectAttributes, PAGE_READWRITE, ProcessBasicInformation, SEC_COMMIT, SECTION_ALL_ACCESS,
    STATUS_SUCCESS, THREAD_ALL_ACCESS, UnicodeString, VIEW_UNMAP, wide_buf,
};
use core::ffi::c_void;
use core::fmt::Write as _;
use core::mem::size_of;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as NtStatus;
const STATUS_PORT_CONNECTION_REFUSED: NtStatus = 0xC000_0041u32 as NtStatus;
const STATUS_PORT_DISCONNECTED: NtStatus = 0xC000_0037u32 as NtStatus;
const STATUS_INVALID_ADDRESS: NtStatus = 0xC000_0141u32 as NtStatus;
const STATUS_SERVER_SID_MISMATCH: NtStatus = 0xC000_02A0u32 as NtStatus;
const STATUS_REPLY_MESSAGE_MISMATCH: NtStatus = 0xC000_021Fu32 as NtStatus;
const STATUS_INVALID_MESSAGE: NtStatus = 0xC000_0702u32 as NtStatus;
const STATUS_MESSAGE_RETRIEVED: NtStatus = 0x4000_002E;
const STATUS_REQUEST_CANCELED: NtStatus = 0xC000_0703u32 as NtStatus;

const LPC_REQUEST: u16 = 1;
const LPC_DATAGRAM: u16 = 3;
const LPC_PORT_CLOSED: u16 = 5;
const LPC_CONNECTION_REQUEST: u16 = 10;
const LPC_CONTINUATION_REQUIRED: u16 = 0x2000;

const ALPC_PORFLG_ALLOW_IMPERSONATION: u32 = 0x0001_0000;
const ALPC_PORFLG_ALLOW_LPC_REQUESTS: u32 = 0x0002_0000;

const ALPC_MSGFLG_REPLY_MESSAGE: u32 = 0x0000_0001;
const ALPC_MSGFLG_RELEASE_MESSAGE: u32 = 0x0001_0000;
const ALPC_MSGFLG_SYNC_REQUEST: u32 = 0x0002_0000;

const ALPC_MESSAGE_SECURITY_ATTRIBUTE: u32 = 0x8000_0000;
const ALPC_MESSAGE_CONTEXT_ATTRIBUTE: u32 = 0x2000_0000;
const ALPC_MESSAGE_TOKEN_ATTRIBUTE: u32 = 0x0800_0000;

const ALPC_BASIC_INFORMATION_CLASS: u32 = 0;
const ALPC_PORT_INFORMATION_CLASS_ATTR: u32 = 1;
const ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION: u32 = 2;
const ALPC_MESSAGE_ZONE_INFORMATION: u32 = 5;
const ALPC_REGISTER_COMPLETION_LIST_INFORMATION: u32 = 6;
const ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION: u32 = 7;
const ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT: u32 = 8;
const ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION: u32 = 10;
const ALPC_WAIT_FOR_PORT_REFERENCES: u32 = 11;
const ALPC_SERVER_SESSION_INFORMATION: u32 = 12;

const ALPC_MSG_INFO_TOKEN_MODIFIED_ID: u32 = 1;

const ALPC_COMPLETION_LIST_PACKET: usize = usize::MAX;
const THREAD_IMPERSONATION_TOKEN: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ClientId {
    pub(super) unique_process: usize,
    pub(super) unique_thread: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct PortMessage {
    pub(super) data_length: u16,
    pub(super) total_length: u16,
    pub(super) msg_type: u16,
    pub(super) data_info_offset: u16,
    pub(super) client_id: ClientId,
    pub(super) message_id: u32,
    _pad: u32,
    pub(super) client_view_size_or_callback_id: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PortMessageBuf {
    hdr: PortMessage,
    data: [u8; 64],
}

impl Default for PortMessageBuf {
    fn default() -> Self {
        Self {
            hdr: PortMessage::default(),
            data: [0u8; 64],
        }
    }
}

impl PortMessageBuf {
    fn with_u64(val: u64) -> Self {
        let mut msg = Self::default();
        msg.hdr.data_length = 8;
        msg.hdr.total_length = (size_of::<PortMessage>() + 8) as u16;
        msg.data[..8].copy_from_slice(&val.to_le_bytes());
        msg
    }

    fn payload_u64(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.data[..8]);
        u64::from_le_bytes(b)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecurityQualityOfService {
    length: u32,
    impersonation_level: u32,
    context_tracking_mode: u8,
    effective_only: u8,
    _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct AlpcPortAttributes {
    flags: u32,
    security_qos: SecurityQualityOfService,
    max_message_length: usize,
    memory_bandwidth: usize,
    max_pool_usage: usize,
    max_section_size: usize,
    max_view_size: usize,
    max_total_section_size: usize,
    dup_object_types: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct AlpcMessageAttributes {
    allocated_attributes: u32,
    valid_attributes: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AlpcSecurityAttr {
    flags: u32,
    _pad: u32,
    qos: *mut SecurityQualityOfService,
    context_handle: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AlpcDataViewAttr {
    flags: u32,
    _pad: u32,
    section_handle: Handle,
    view_base: *mut c_void,
    view_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct AlpcContextAttr {
    port_context: *mut c_void,
    message_context: *mut c_void,
    sequence: u32,
    pub(super) message_id: u32,
    pub(super) callback_id: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AlpcTokenAttr {
    token_id: i64,
    authentication_id: i64,
    modified_id: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AlpcBasicInformation {
    flags: u32,
    sequence_no: u32,
    port_context: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AlpcServerSessionInfo {
    session_id: u32,
    process_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AlpcPortAssociateCompletionPort {
    completion_key: *mut c_void,
    completion_port: Handle,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AlpcPortCompletionListInfo {
    buffer: *mut c_void,
    size: u32,
    concurrency_count: u32,
    attribute_flags: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PortView {
    length: u32,
    _pad: u32,
    section_handle: Handle,
    section_offset: u32,
    _pad2: u32,
    view_size: usize,
    view_base: *mut c_void,
    view_remote_base: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RemotePortView {
    length: u32,
    _pad: u32,
    view_size: usize,
    view_base: *mut c_void,
}

const _: () = {
    assert!(size_of::<PortMessage>() == 40);
    assert!(size_of::<AlpcPortAttributes>() == 72);
    assert!(size_of::<AlpcMessageAttributes>() == 8);
    assert!(size_of::<AlpcSecurityAttr>() == 24);
    assert!(size_of::<AlpcDataViewAttr>() == 32);
    assert!(size_of::<AlpcContextAttr>() == 32);
    assert!(size_of::<AlpcTokenAttr>() == 24);
    assert!(size_of::<AlpcBasicInformation>() == 16);
    assert!(size_of::<AlpcServerSessionInfo>() == 8);
    assert!(size_of::<AlpcPortAssociateCompletionPort>() == 16);
    assert!(size_of::<AlpcPortCompletionListInfo>() == 24);
    assert!(size_of::<PortView>() == 48);
    assert!(size_of::<RemotePortView>() == 24);
};

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    pub(super) fn NtAlpcCreatePort(
        port_handle: *mut Handle,
        object_attributes: *const ObjectAttributes,
        port_attributes: *const AlpcPortAttributes,
    ) -> NtStatus;
    fn NtAlpcConnectPort(
        port_handle: *mut Handle,
        port_name: *const UnicodeString,
        object_attributes: *const ObjectAttributes,
        port_attributes: *const AlpcPortAttributes,
        flags: u32,
        required_server_sid: *const c_void,
        connection_message: *mut PortMessage,
        buffer_length: *mut usize,
        out_message_attributes: *mut AlpcMessageAttributes,
        in_message_attributes: *mut AlpcMessageAttributes,
        timeout: *const i64,
    ) -> NtStatus;
    fn NtAlpcConnectPortEx(
        port_handle: *mut Handle,
        connection_port_oa: *const ObjectAttributes,
        client_port_oa: *const ObjectAttributes,
        port_attributes: *const AlpcPortAttributes,
        flags: u32,
        server_security_requirements: *const c_void,
        connection_message: *mut PortMessage,
        buffer_length: *mut usize,
        out_message_attributes: *mut AlpcMessageAttributes,
        in_message_attributes: *mut AlpcMessageAttributes,
        timeout: *const i64,
    ) -> NtStatus;
    fn NtAlpcAcceptConnectPort(
        port_handle: *mut Handle,
        connection_port_handle: Handle,
        flags: u32,
        object_attributes: *const ObjectAttributes,
        port_attributes: *const AlpcPortAttributes,
        port_context: *mut c_void,
        connection_request: *const PortMessage,
        connection_message_attributes: *mut AlpcMessageAttributes,
        accept_connection: u8,
    ) -> NtStatus;
    pub(super) fn NtAlpcSendWaitReceivePort(
        port_handle: Handle,
        flags: u32,
        send_message: *const PortMessage,
        send_message_attributes: *mut AlpcMessageAttributes,
        receive_message: *mut PortMessage,
        buffer_length: *mut usize,
        receive_message_attributes: *mut AlpcMessageAttributes,
        timeout: *const i64,
    ) -> NtStatus;
    pub(super) fn NtAlpcCancelMessage(
        port_handle: Handle,
        flags: u32,
        message_context: *const AlpcContextAttr,
    ) -> NtStatus;
    fn NtAlpcDisconnectPort(port_handle: Handle, flags: u32) -> NtStatus;
    fn NtAlpcQueryInformation(
        port_handle: Handle,
        info_class: u32,
        port_info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn NtAlpcSetInformation(
        port_handle: Handle,
        info_class: u32,
        port_info: *const c_void,
        length: u32,
    ) -> NtStatus;
    fn NtAlpcQueryInformationMessage(
        port_handle: Handle,
        port_message: *const PortMessage,
        info_class: u32,
        message_info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn NtAlpcCreateSecurityContext(
        port_handle: Handle,
        flags: u32,
        security_attr: *mut AlpcSecurityAttr,
    ) -> NtStatus;
    fn NtAlpcDeleteSecurityContext(
        port_handle: Handle,
        flags: u32,
        context_handle: usize,
    ) -> NtStatus;
    fn NtAlpcImpersonateClientOfPort(
        port_handle: Handle,
        message: *const PortMessage,
        flags: u32,
    ) -> NtStatus;
    fn NtAlpcCreatePortSection(
        port_handle: Handle,
        flags: u32,
        section_handle: Handle,
        section_size: usize,
        alpc_section_handle: *mut Handle,
        actual_section_size: *mut usize,
    ) -> NtStatus;
    fn NtAlpcDeletePortSection(port_handle: Handle, flags: u32, section_handle: Handle)
    -> NtStatus;
    fn NtAlpcCreateSectionView(
        port_handle: Handle,
        flags: u32,
        view_attributes: *mut AlpcDataViewAttr,
    ) -> NtStatus;
    fn NtAlpcDeleteSectionView(port_handle: Handle, flags: u32, view_base: *mut c_void)
    -> NtStatus;
    fn NtAlpcCreateResourceReserve(
        port_handle: Handle,
        flags: u32,
        message_size: usize,
        resource_id: *mut usize,
    ) -> NtStatus;
    fn NtAlpcDeleteResourceReserve(port_handle: Handle, flags: u32, resource_id: usize)
    -> NtStatus;
    fn AlpcInitializeMessageAttribute(
        attribute_flags: u32,
        buffer: *mut AlpcMessageAttributes,
        buffer_size: usize,
        required_buffer_size: *mut usize,
    ) -> NtStatus;
    fn AlpcGetMessageAttribute(
        buffer: *mut AlpcMessageAttributes,
        attribute_flag: u32,
    ) -> *mut c_void;
    fn AlpcGetMessageFromCompletionList(
        completion_list: *mut c_void,
        message_attributes: *mut *mut AlpcMessageAttributes,
    ) -> *mut PortMessage;
    fn AlpcFreeCompletionListMessage(completion_list: *mut c_void, message: *mut PortMessage);

    // Legacy LPC syscalls
    fn NtCreatePort(
        port_handle: *mut Handle,
        object_attributes: *const ObjectAttributes,
        max_connection_info_length: u32,
        max_message_length: u32,
        max_pool_usage: u32,
    ) -> NtStatus;
    fn NtListenPort(port_handle: Handle, connection_request: *mut PortMessage) -> NtStatus;
    fn NtAcceptConnectPort(
        port_handle: *mut Handle,
        port_context: *mut c_void,
        connection_request: *const PortMessage,
        accept_connection: u8,
        server_view: *mut PortView,
        client_view: *mut RemotePortView,
    ) -> NtStatus;
    fn NtCompleteConnectPort(port_handle: Handle) -> NtStatus;
    fn NtRequestPort(port_handle: Handle, request_message: *const PortMessage) -> NtStatus;
    fn NtRequestWaitReplyPort(
        port_handle: Handle,
        request_message: *const PortMessage,
        reply_message: *mut PortMessage,
    ) -> NtStatus;
    fn NtReplyPort(port_handle: Handle, reply_message: *const PortMessage) -> NtStatus;
    fn NtReplyWaitReceivePort(
        port_handle: Handle,
        port_context: *mut *mut c_void,
        reply_message: *const PortMessage,
        receive_message: *mut PortMessage,
    ) -> NtStatus;
    fn NtReplyWaitReplyPort(port_handle: Handle, reply_message: *mut PortMessage) -> NtStatus;
    fn NtImpersonateClientOfPort(port_handle: Handle, message: *const PortMessage) -> NtStatus;
    fn NtQueryInformationPort(
        port_handle: Handle,
        info_class: u32,
        port_info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    pub(super) fn NtQueryPortInformationProcess() -> NtStatus;
    fn NtSetInformationThread(
        thread_handle: Handle,
        info_class: u32,
        info: *const c_void,
        length: u32,
    ) -> NtStatus;
}

fn default_port_attr(flags: u32) -> AlpcPortAttributes {
    AlpcPortAttributes {
        flags,
        security_qos: SecurityQualityOfService {
            length: size_of::<SecurityQualityOfService>() as u32,
            impersonation_level: 2, // SecurityImpersonation
            context_tracking_mode: 1,
            effective_only: 0,
            _pad: [0; 2],
        },
        max_message_length: 0x200,
        memory_bandwidth: 0,
        max_pool_usage: 0x10000,
        max_section_size: 0x10000,
        max_view_size: 0x10000,
        max_total_section_size: 0x10000,
        dup_object_types: 0,
        reserved: 0,
    }
}

pub(super) fn spawn_and_run(
    entry: unsafe extern "system" fn(*mut c_void) -> u32,
    arg: usize,
) -> Handle {
    let mut th: Handle = core::ptr::null_mut();
    // SAFETY: creating and resuming a worker thread in the current process.
    unsafe {
        let st = NtCreateThreadEx(
            &raw mut th,
            THREAD_ALL_ACCESS,
            core::ptr::null(),
            CURRENT_PROCESS,
            entry as *const () as *mut c_void,
            core::ptr::with_exposed_provenance_mut(arg),
            1, // CREATE_SUSPENDED
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
        if st == STATUS_SUCCESS && !th.is_null() {
            let mut prev = 0u32;
            let _ = NtResumeThread(th, &raw mut prev);
            th
        } else {
            core::ptr::null_mut()
        }
    }
}

fn join_thread(th: Handle) -> bool {
    if th.is_null() {
        return false;
    }
    let timeout_5s: i64 = -50_000_000;
    // SAFETY: joining and closing a live thread handle.
    unsafe {
        let st = NtWaitForSingleObject(th, 0, &raw const timeout_5s);
        let _ = NtClose(th);
        st == STATUS_SUCCESS
    }
}

fn revert_impersonation() {
    let null_tok: Handle = core::ptr::null_mut();
    // SAFETY: clearing thread impersonation token back to primary process token.
    unsafe {
        let _ = NtSetInformationThread(
            CURRENT_THREAD,
            THREAD_IMPERSONATION_TOKEN,
            (&raw const null_tok).cast(),
            size_of::<Handle>() as u32,
        );
    }
}

// ---- Test 1: ALPC lifecycle, continuations, cancel, disconnect ----------

static SYNC_REQ_STATUS: AtomicI32 = AtomicI32::new(-1);
static SYNC_REQ_REPLY_VAL: AtomicU32 = AtomicU32::new(0);
static SYNC_REQ_PORT: AtomicUsize = AtomicUsize::new(0);

/// Worker thread sending a synchronous ALPC request and recording its reply.
///
/// # Safety
/// Invoked by `ntdll!RtlUserThreadStart` while `SYNC_REQ_PORT` holds a live port handle.
unsafe extern "system" fn sync_request_worker(_arg: *mut c_void) -> u32 {
    let cli =
        core::ptr::with_exposed_provenance_mut::<c_void>(SYNC_REQ_PORT.load(Ordering::Acquire));
    let req = PortMessageBuf::with_u64(0x1122_3344_5566_7788);
    let mut rep = PortMessageBuf::default();
    let mut rep_len = size_of::<PortMessageBuf>();
    // SAFETY: live client port handle and stack message buffers.
    let st = unsafe {
        NtAlpcSendWaitReceivePort(
            cli,
            ALPC_MSGFLG_SYNC_REQUEST,
            &raw const req.hdr,
            core::ptr::null_mut(),
            &raw mut rep.hdr,
            &raw mut rep_len,
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    };
    SYNC_REQ_STATUS.store(st, Ordering::Release);
    if st == STATUS_SUCCESS && rep.hdr.data_length == 8 {
        SYNC_REQ_REPLY_VAL.store(rep.payload_u64() as u32, Ordering::Release);
    }
    // SAFETY: cleanly terminate worker thread.
    unsafe {
        let _ = NtTerminateThread(CURRENT_THREAD, STATUS_SUCCESS);
    }
    0
}

fn run_alpc_lifecycle(log: &mut Log) -> bool {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktAlpcLife");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const nus,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let pattr = default_port_attr(ALPC_PORFLG_ALLOW_IMPERSONATION | ALPC_PORFLG_ALLOW_LPC_REQUESTS);

    let mut conn: Handle = core::ptr::null_mut();
    let mut cli: Handle = core::ptr::null_mut();
    let mut srv: Handle = core::ptr::null_mut();

    let mut connect_ok = false;
    let mut sync_ok = false;
    let mut cancel_ok = false;
    let mut disc_ok = false;

    // SAFETY: ALPC lifecycle calls with stack-owned structs and valid port handles.
    let st_create = unsafe { NtAlpcCreatePort(&raw mut conn, &raw const oa, &raw const pattr) };
    if st_create == STATUS_SUCCESS {
        // Async connect with ALPC_MESSAGE_CONTEXT_ATTRIBUTE writeback.
        let mut send_attr_raw = [0u64; 8];
        let mut req_sz = 0usize;
        let send_attr = send_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
        // SAFETY: 8-byte aligned attribute buffer and async connect.
        unsafe {
            let st_ai = AlpcInitializeMessageAttribute(
                ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                send_attr,
                size_of_val(&send_attr_raw),
                &raw mut req_sz,
            );
            (*send_attr).valid_attributes = ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
            let ctx_ptr = AlpcGetMessageAttribute(send_attr, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                .cast::<AlpcContextAttr>();
            if !ctx_ptr.is_null() {
                (*ctx_ptr).message_context = core::ptr::with_exposed_provenance_mut(0x5555);
            }
            let mut cmsg = PortMessageBuf::with_u64(0xDEAD_C0DE);
            let mut clen = size_of::<PortMessageBuf>();
            let st_conn = NtAlpcConnectPort(
                &raw mut cli,
                &raw const nus,
                core::ptr::null(),
                &raw const pattr,
                0, // async connect
                core::ptr::null(),
                &raw mut cmsg.hdr,
                &raw mut clen,
                send_attr,
                core::ptr::null_mut(),
                core::ptr::null(),
            );
            let async_mid_nz = !ctx_ptr.is_null() && (*ctx_ptr).message_id != 0;

            // Server receives LPC_CONNECTION_REQUEST and accepts with PortContext.
            let mut rmsg = PortMessageBuf::default();
            let mut rlen = size_of::<PortMessageBuf>();
            let timeout_2s: i64 = -20_000_000;
            let st_recv = NtAlpcSendWaitReceivePort(
                conn,
                0,
                core::ptr::null(),
                core::ptr::null_mut(),
                &raw mut rmsg.hdr,
                &raw mut rlen,
                core::ptr::null_mut(),
                &raw const timeout_2s,
            );
            let st_acc = if st_recv == STATUS_SUCCESS {
                NtAlpcAcceptConnectPort(
                    &raw mut srv,
                    conn,
                    0,
                    core::ptr::null(),
                    &raw const pattr,
                    core::ptr::with_exposed_provenance_mut(0xCAFE_1234),
                    &raw const rmsg.hdr,
                    core::ptr::null_mut(),
                    1,
                )
            } else {
                st_recv
            };
            connect_ok = st_ai == STATUS_SUCCESS
                && st_conn == STATUS_SUCCESS
                && async_mid_nz
                && st_recv == STATUS_SUCCESS
                && (rmsg.hdr.msg_type & 0xFF) == LPC_CONNECTION_REQUEST
                && rmsg.payload_u64() == 0xDEAD_C0DE
                && st_acc == STATUS_SUCCESS;

            if connect_ok {
                // Synchronous request/reply with continuation check.
                SYNC_REQ_STATUS.store(-1, Ordering::Release);
                SYNC_REQ_REPLY_VAL.store(0, Ordering::Release);
                SYNC_REQ_PORT.store(cli.addr(), Ordering::Release);
                let th = spawn_and_run(sync_request_worker, 0);

                let mut recv_attr_raw = [0u64; 8];
                let recv_attr = recv_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
                let _ = AlpcInitializeMessageAttribute(
                    ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                    recv_attr,
                    size_of_val(&recv_attr_raw),
                    &raw mut req_sz,
                );
                let mut req_in = PortMessageBuf::default();
                let mut req_len = size_of::<PortMessageBuf>();
                let st_sr = NtAlpcSendWaitReceivePort(
                    conn,
                    0,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    &raw mut req_in.hdr,
                    &raw mut req_len,
                    recv_attr,
                    &raw const timeout_2s,
                );
                let rctx = AlpcGetMessageAttribute(recv_attr, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                    .cast::<AlpcContextAttr>();
                let pctx_ok = !rctx.is_null() && (*rctx).port_context.addr() == 0xCAFE_1234;
                let cont_flag_ok = (req_in.hdr.msg_type & LPC_CONTINUATION_REQUIRED) != 0
                    && (req_in.hdr.msg_type & 0xFF) == LPC_REQUEST;

                let mut reply = PortMessageBuf::with_u64(0x9988_7766);
                reply.hdr.message_id = req_in.hdr.message_id;
                let st_rep = NtAlpcSendWaitReceivePort(
                    srv,
                    ALPC_MSGFLG_REPLY_MESSAGE,
                    &raw const reply.hdr,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );
                let joined = join_thread(th);
                sync_ok = st_sr == STATUS_SUCCESS
                    && req_in.payload_u64() == 0x1122_3344_5566_7788
                    && pctx_ok
                    && cont_flag_ok
                    && st_rep == STATUS_SUCCESS
                    && joined
                    && SYNC_REQ_STATUS.load(Ordering::Acquire) == STATUS_SUCCESS
                    && SYNC_REQ_REPLY_VAL.load(Ordering::Acquire) == 0x9988_7766;

                // NtAlpcCancelMessage: not-found, queued (PENDING), already-canceled, retrieved.
                let bad_ctx = AlpcContextAttr {
                    message_id: 0x7FFF_1234,
                    ..AlpcContextAttr::default()
                };
                let st_c_nf = NtAlpcCancelMessage(cli, 0, &raw const bad_ctx);

                // Queue an async datagram and cancel it before server receives.
                let mut dg_attr_raw = [0u64; 8];
                let dg_attr = dg_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
                let _ = AlpcInitializeMessageAttribute(
                    ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                    dg_attr,
                    size_of_val(&dg_attr_raw),
                    &raw mut req_sz,
                );
                (*dg_attr).valid_attributes = ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
                let dg_ctx = AlpcGetMessageAttribute(dg_attr, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                    .cast::<AlpcContextAttr>();
                let dg = PortMessageBuf::with_u64(0xABCD_0001);
                let st_dg1 = NtAlpcSendWaitReceivePort(
                    cli,
                    0,
                    &raw const dg.hdr,
                    dg_attr,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );
                let c1 = *dg_ctx;
                let st_c_pend = NtAlpcCancelMessage(cli, 0, &raw const c1);
                let st_c_again = NtAlpcCancelMessage(cli, 0, &raw const c1);

                // Queue a second async request (without RELEASE_MESSAGE) so server holds it.
                let mut dg2_attr_raw = [0u64; 8];
                let dg2_attr = dg2_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
                let _ = AlpcInitializeMessageAttribute(
                    ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                    dg2_attr,
                    size_of_val(&dg2_attr_raw),
                    &raw mut req_sz,
                );
                (*dg2_attr).valid_attributes = ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
                let dg2_ctx = AlpcGetMessageAttribute(dg2_attr, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                    .cast::<AlpcContextAttr>();
                let dg2 = PortMessageBuf::with_u64(0xABCD_0002);
                let st_dg2 = NtAlpcSendWaitReceivePort(
                    cli,
                    0,
                    &raw const dg2.hdr,
                    dg2_attr,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );
                let c2 = *dg2_ctx;
                let mut held = PortMessageBuf::default();
                let mut st_hr = STATUS_SUCCESS;
                // Drain dg1's canceled entry (if queued on conn) so we hold dg2 itself.
                for _ in 0..2 {
                    let mut hlen = size_of::<PortMessageBuf>();
                    st_hr = NtAlpcSendWaitReceivePort(
                        conn,
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw mut held.hdr,
                        &raw mut hlen,
                        core::ptr::null_mut(),
                        &raw const timeout_2s,
                    );
                    if st_hr != STATUS_SUCCESS || held.hdr.message_id == c2.message_id {
                        break;
                    }
                }
                let st_c_ret = NtAlpcCancelMessage(cli, 0, &raw const c2);
                // Release held message on server side.
                let mut rel = PortMessageBuf::default();
                rel.hdr.total_length = size_of::<PortMessage>() as u16;
                rel.hdr.message_id = held.hdr.message_id;
                let _ = NtAlpcSendWaitReceivePort(
                    srv,
                    ALPC_MSGFLG_RELEASE_MESSAGE,
                    &raw const rel.hdr,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );

                cancel_ok = st_c_nf == STATUS_INVALID_MESSAGE
                    && st_dg1 == STATUS_SUCCESS
                    && st_c_pend == STATUS_SUCCESS
                    && st_c_again == STATUS_REQUEST_CANCELED
                    && st_dg2 == STATUS_SUCCESS
                    && st_hr == STATUS_SUCCESS
                    && held.hdr.message_id == c2.message_id
                    && st_c_ret == STATUS_MESSAGE_RETRIEVED;

                // Disconnect: 1st succeeds, 2nd returns STATUS_PORT_DISCONNECTED;
                // closing the server port delivers the 8-byte LPC_PORT_CLOSED notice.
                let st_d1 = NtAlpcDisconnectPort(srv, 0);
                let st_d2 = NtAlpcDisconnectPort(srv, 0);
                let _ = NtClose(srv);
                srv = core::ptr::null_mut();
                let mut closed = PortMessageBuf::default();
                let mut st_cl_msg = STATUS_SUCCESS;
                // Drain any prior async connect/cancel notices on `cli` until LPC_PORT_CLOSED.
                for _ in 0..4 {
                    let mut closed_len = size_of::<PortMessageBuf>();
                    st_cl_msg = NtAlpcSendWaitReceivePort(
                        cli,
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw mut closed.hdr,
                        &raw mut closed_len,
                        core::ptr::null_mut(),
                        &raw const timeout_2s,
                    );
                    if st_cl_msg != STATUS_SUCCESS
                        || (closed.hdr.msg_type & 0xFF) == LPC_PORT_CLOSED
                    {
                        break;
                    }
                }
                disc_ok = st_d1 == STATUS_SUCCESS
                    && st_d2 == STATUS_PORT_DISCONNECTED
                    && st_cl_msg == STATUS_SUCCESS
                    && (closed.hdr.msg_type & 0xFF) == LPC_PORT_CLOSED
                    && closed.hdr.data_length == 8;
                if !cancel_ok {
                    writeln!(
                        log,
                        "NKT diag.cancel: nf={:#x} dg1={:#x} pend={:#x} again={:#x} dg2={:#x} hr={:#x} ret={:#x}",
                        st_c_nf as u32,
                        st_dg1 as u32,
                        st_c_pend as u32,
                        st_c_again as u32,
                        st_dg2 as u32,
                        st_hr as u32,
                        st_c_ret as u32,
                    )
                    .ok();
                }
                if !disc_ok {
                    writeln!(
                        log,
                        "NKT diag.disc: d1={:#x} d2={:#x} cl={:#x} ty={:#x} dl={}",
                        st_d1 as u32,
                        st_d2 as u32,
                        st_cl_msg as u32,
                        closed.hdr.msg_type,
                        closed.hdr.data_length,
                    )
                    .ok();
                }
            }

            if !srv.is_null() {
                let _ = NtClose(srv);
            }
            if !cli.is_null() {
                let _ = NtClose(cli);
            }
            let _ = NtClose(conn);
        }
    }

    writeln!(
        log,
        "NKT alpc.lifecycle: create={:#010x} conn={} sync={} cancel={} disc={}",
        st_create as u32,
        u8::from(connect_ok),
        u8::from(sync_ok),
        u8::from(cancel_ok),
        u8::from(disc_ok),
    )
    .ok();
    st_create == STATUS_SUCCESS && connect_ok && sync_ok && cancel_ok && disc_ok
}

// ---- Test 2: QueryInformation, SetInformation, Views, Reserves ----------

fn run_alpc_info_and_views(log: &mut Log) -> bool {
    let mut conn: Handle = core::ptr::null_mut();
    let pattr = default_port_attr(ALPC_PORFLG_ALLOW_IMPERSONATION);
    let mut info_ok = false;
    let mut views_ok = false;

    // SAFETY: ALPC query/set info and section/view/reserve calls on valid port handle.
    unsafe {
        if NtAlpcCreatePort(&raw mut conn, core::ptr::null(), &raw const pattr) == STATUS_SUCCESS {
            let mut pbi = ProcessBasicInformation::default();
            let mut pbi_len = 0u32;
            let _ = NtQueryInformationProcess(
                CURRENT_PROCESS,
                0,
                (&raw mut pbi).cast(),
                size_of::<ProcessBasicInformation>() as u32,
                &raw mut pbi_len,
            );

            let mut basic = AlpcBasicInformation::default();
            let mut rlen = 0u32;
            let st_q0 = NtAlpcQueryInformation(
                conn,
                ALPC_BASIC_INFORMATION_CLASS,
                (&raw mut basic).cast(),
                size_of::<AlpcBasicInformation>() as u32,
                &raw mut rlen,
            );
            let mut dummy = [0u8; 16];
            let st_q11 = NtAlpcQueryInformation(
                conn,
                ALPC_WAIT_FOR_PORT_REFERENCES,
                dummy.as_mut_ptr().cast(),
                16,
                &raw mut rlen,
            );
            let mut sess = AlpcServerSessionInfo::default();
            let st_q12 = NtAlpcQueryInformation(
                conn,
                ALPC_SERVER_SESSION_INFORMATION,
                (&raw mut sess).cast(),
                size_of::<AlpcServerSessionInfo>() as u32,
                &raw mut rlen,
            );

            let st_s0 = NtAlpcSetInformation(
                conn,
                ALPC_BASIC_INFORMATION_CLASS,
                (&raw const basic).cast(),
                size_of::<AlpcBasicInformation>() as u32,
            );
            let st_s11 = NtAlpcSetInformation(
                conn,
                ALPC_WAIT_FOR_PORT_REFERENCES,
                dummy.as_ptr().cast(),
                16,
            );
            let st_s1 = NtAlpcSetInformation(
                conn,
                ALPC_PORT_INFORMATION_CLASS_ATTR,
                (&raw const pattr).cast(),
                size_of::<AlpcPortAttributes>() as u32,
            );
            let st_s5 = NtAlpcSetInformation(
                conn,
                ALPC_MESSAGE_ZONE_INFORMATION,
                dummy.as_ptr().cast(),
                16,
            );
            let st_s7 = NtAlpcSetInformation(
                conn,
                ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION,
                core::ptr::null(),
                0,
            );

            info_ok = st_q0 == STATUS_SUCCESS
                && (basic.flags & 0x0002_0000) != 0
                && st_q11 == STATUS_INVALID_PARAMETER
                && st_q12 == STATUS_SUCCESS
                && sess.process_id as usize == pbi.unique_process_id
                && st_s0 == STATUS_INVALID_PARAMETER
                && st_s11 == STATUS_INVALID_PARAMETER
                && st_s1 == STATUS_SUCCESS
                && st_s5 == STATUS_SUCCESS
                && st_s7 == STATUS_SUCCESS;

            // Section, view (including unknown-address rejection), and reserve.
            let mut sec_h: Handle = core::ptr::null_mut();
            let mut actual_sz = 0usize;
            let st_cs = NtAlpcCreatePortSection(
                conn,
                0,
                core::ptr::null_mut(),
                0x2000,
                &raw mut sec_h,
                &raw mut actual_sz,
            );
            let mut view = AlpcDataViewAttr {
                flags: 0,
                _pad: 0,
                section_handle: sec_h,
                view_base: core::ptr::null_mut(),
                view_size: 0x2000,
            };
            let st_cv = if st_cs == STATUS_SUCCESS {
                NtAlpcCreateSectionView(conn, 0, &raw mut view)
            } else {
                st_cs
            };
            let mut view_rw_ok = false;
            if st_cv == STATUS_SUCCESS && !view.view_base.is_null() {
                view.view_base.cast::<u64>().write_volatile(0x5A5A_A5A5);
                view_rw_ok = view.view_base.cast::<u64>().read_volatile() == 0x5A5A_A5A5;
            }
            let st_dv_bad = NtAlpcDeleteSectionView(
                conn,
                0,
                core::ptr::with_exposed_provenance_mut(0x1234_0000),
            );
            let st_dv_ok = if st_cv == STATUS_SUCCESS {
                NtAlpcDeleteSectionView(conn, 0, view.view_base)
            } else {
                st_cv
            };
            let st_ds = if st_cs == STATUS_SUCCESS {
                NtAlpcDeletePortSection(conn, 0, sec_h)
            } else {
                st_cs
            };

            let mut res_id = 0usize;
            let st_cr = NtAlpcCreateResourceReserve(conn, 0, 0x100, &raw mut res_id);
            let st_dr = if st_cr == STATUS_SUCCESS {
                NtAlpcDeleteResourceReserve(conn, 0, res_id)
            } else {
                st_cr
            };

            views_ok = st_cs == STATUS_SUCCESS
                && actual_sz >= 0x2000
                && st_cv == STATUS_SUCCESS
                && view_rw_ok
                && st_dv_bad == STATUS_INVALID_ADDRESS
                && st_dv_ok == STATUS_SUCCESS
                && st_ds == STATUS_SUCCESS
                && st_cr == STATUS_SUCCESS
                && res_id != 0
                && st_dr == STATUS_SUCCESS;

            let _ = NtClose(conn);
        }
    }

    writeln!(
        log,
        "NKT alpc.info: info={} views={}",
        u8::from(info_ok),
        u8::from(views_ok),
    )
    .ok();
    info_ok && views_ok
}

// ---- Test 3: Security context, ALPC_TOKEN_ATTR, impersonation, Ex SD ----

#[repr(C, align(8))]
struct AlignedSd([u8; 72]);

/// Self-relative SD `O:WDG:WDD:(A;;0x1;;;WD)` (allows `PORT_CONNECT` for Everyone).
const SD_ALLOW_WORLD: AlignedSd = AlignedSd([
    1, 0, 0x04, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, // SD header
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // Owner S-1-1-0 (offset 20)
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // Group S-1-1-0 (offset 32)
    2, 0, 28, 0, 1, 0, 0, 0, // ACL header (offset 44, size 28, count 1)
    0, 0, 20, 0, 1, 0, 0, 0, // ACCESS_ALLOWED_ACE, mask=PORT_CONNECT (1)
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // SID S-1-1-0 (World)
]);

/// Self-relative SD `O:WDG:WDD:(D;;0x1;;;WD)` (denies `PORT_CONNECT` for Everyone).
const SD_DENY_WORLD: AlignedSd = AlignedSd([
    1, 0, 0x04, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, // SD header
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // Owner S-1-1-0 (offset 20)
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // Group S-1-1-0 (offset 32)
    2, 0, 28, 0, 1, 0, 0, 0, // ACL header (offset 44, size 28, count 1)
    1, 0, 20, 0, 1, 0, 0, 0, // ACCESS_DENIED_ACE, mask=PORT_CONNECT (1)
    1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // SID S-1-1-0 (World)
]);

fn run_alpc_security(log: &mut Log) -> bool {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktAlpcSec");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const nus,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let pattr = default_port_attr(ALPC_PORFLG_ALLOW_IMPERSONATION);

    let mut conn: Handle = core::ptr::null_mut();
    let mut cli: Handle = core::ptr::null_mut();
    let mut srv: Handle = core::ptr::null_mut();
    let mut sec_ok = false;
    let mut ex_sd_ok = false;

    // SAFETY: ALPC security context, token attribute, impersonation, and ConnectPortEx SD tests.
    unsafe {
        if NtAlpcCreatePort(&raw mut conn, &raw const oa, &raw const pattr) == STATUS_SUCCESS {
            // 1. ConnectPortEx with denying ServerSecurityRequirements -> STATUS_SERVER_SID_MISMATCH.
            let mut bad_cli: Handle = core::ptr::null_mut();
            let st_deny = NtAlpcConnectPortEx(
                &raw mut bad_cli,
                &raw const oa,
                core::ptr::null(),
                &raw const pattr,
                0,
                SD_DENY_WORLD.0.as_ptr().cast(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null(),
            );
            // 2. ConnectPortEx with allowing ServerSecurityRequirements -> STATUS_SUCCESS.
            let st_allow = NtAlpcConnectPortEx(
                &raw mut cli,
                &raw const oa,
                core::ptr::null(),
                &raw const pattr,
                0,
                SD_ALLOW_WORLD.0.as_ptr().cast(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null(),
            );
            ex_sd_ok = st_deny == STATUS_SERVER_SID_MISMATCH && st_allow == STATUS_SUCCESS;
            if !ex_sd_ok {
                writeln!(
                    log,
                    "NKT diag.ex_sd: deny={:#x} allow={:#x}",
                    st_deny as u32, st_allow as u32
                )
                .ok();
            }

            if st_allow == STATUS_SUCCESS {
                let mut rmsg = PortMessageBuf::default();
                let mut rlen = size_of::<PortMessageBuf>();
                let timeout_2s: i64 = -20_000_000;
                let st_rc = NtAlpcSendWaitReceivePort(
                    conn,
                    0,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    &raw mut rmsg.hdr,
                    &raw mut rlen,
                    core::ptr::null_mut(),
                    &raw const timeout_2s,
                );
                let st_ac = if st_rc == STATUS_SUCCESS {
                    NtAlpcAcceptConnectPort(
                        &raw mut srv,
                        conn,
                        0,
                        core::ptr::null(),
                        &raw const pattr,
                        core::ptr::null_mut(),
                        &raw const rmsg.hdr,
                        core::ptr::null_mut(),
                        1,
                    )
                } else {
                    st_rc
                };

                if st_ac == STATUS_SUCCESS {
                    let mut qos = SecurityQualityOfService {
                        length: size_of::<SecurityQualityOfService>() as u32,
                        impersonation_level: 2,
                        context_tracking_mode: 1,
                        effective_only: 0,
                        _pad: [0; 2],
                    };
                    let mut sa = AlpcSecurityAttr {
                        flags: 0,
                        _pad: 0,
                        qos: &raw mut qos,
                        context_handle: 0,
                    };
                    let st_csc = NtAlpcCreateSecurityContext(cli, 0, &raw mut sa);

                    let mut send_attr_raw = [0u64; 8];
                    let mut req_sz = 0usize;
                    let send_attr = send_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
                    let _ = AlpcInitializeMessageAttribute(
                        ALPC_MESSAGE_SECURITY_ATTRIBUTE,
                        send_attr,
                        size_of_val(&send_attr_raw),
                        &raw mut req_sz,
                    );
                    (*send_attr).valid_attributes = ALPC_MESSAGE_SECURITY_ATTRIBUTE;
                    let s_ptr = AlpcGetMessageAttribute(send_attr, ALPC_MESSAGE_SECURITY_ATTRIBUTE)
                        .cast::<AlpcSecurityAttr>();
                    if !s_ptr.is_null() {
                        *s_ptr = sa;
                    }
                    let msg = PortMessageBuf::with_u64(0x7777);
                    let st_send = NtAlpcSendWaitReceivePort(
                        cli,
                        0,
                        &raw const msg.hdr,
                        send_attr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    );

                    let mut recv_attr_raw = [0u64; 16];
                    let recv_attr = recv_attr_raw.as_mut_ptr().cast::<AlpcMessageAttributes>();
                    let _ = AlpcInitializeMessageAttribute(
                        ALPC_MESSAGE_TOKEN_ATTRIBUTE | ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                        recv_attr,
                        size_of_val(&recv_attr_raw),
                        &raw mut req_sz,
                    );
                    let mut in_msg = PortMessageBuf::default();
                    let mut in_len = size_of::<PortMessageBuf>();
                    let st_recv = NtAlpcSendWaitReceivePort(
                        conn,
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw mut in_msg.hdr,
                        &raw mut in_len,
                        recv_attr,
                        &raw const timeout_2s,
                    );
                    let tok_valid =
                        ((*recv_attr).valid_attributes & ALPC_MESSAGE_TOKEN_ATTRIBUTE) != 0;
                    let tok_ptr = AlpcGetMessageAttribute(recv_attr, ALPC_MESSAGE_TOKEN_ATTRIBUTE)
                        .cast::<AlpcTokenAttr>();
                    let tok_nz = !tok_ptr.is_null() && (*tok_ptr).token_id != 0;

                    let mut mod_id = 0i64;
                    let mut ret_len = 0u32;
                    let st_qmid = NtAlpcQueryInformationMessage(
                        srv,
                        &raw const in_msg.hdr,
                        ALPC_MSG_INFO_TOKEN_MODIFIED_ID,
                        (&raw mut mod_id).cast(),
                        size_of::<i64>() as u32,
                        &raw mut ret_len,
                    );
                    let st_imp = NtAlpcImpersonateClientOfPort(srv, &raw const in_msg.hdr, 0);
                    revert_impersonation();

                    // Release the held message before deleting the security context.
                    let mut rel = PortMessageBuf::default();
                    rel.hdr.total_length = size_of::<PortMessage>() as u16;
                    rel.hdr.message_id = in_msg.hdr.message_id;
                    let _ = NtAlpcSendWaitReceivePort(
                        srv,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw const rel.hdr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    );
                    let st_dsc = NtAlpcDeleteSecurityContext(cli, 0, sa.context_handle);

                    sec_ok = st_csc == STATUS_SUCCESS
                        && sa.context_handle != 0
                        && st_send == STATUS_SUCCESS
                        && st_recv == STATUS_SUCCESS
                        && tok_valid
                        && tok_nz
                        && st_qmid == STATUS_SUCCESS
                        && st_imp == STATUS_SUCCESS
                        && st_dsc == STATUS_SUCCESS;
                }
            }

            if !srv.is_null() {
                let _ = NtClose(srv);
            }
            if !cli.is_null() {
                let _ = NtClose(cli);
            }
            let _ = NtClose(conn);
        }
    }

    writeln!(
        log,
        "NKT alpc.security: sec={} ex_sd={}",
        u8::from(sec_ok),
        u8::from(ex_sd_ok),
    )
    .ok();
    sec_ok && ex_sd_ok
}

// ---- Test 4: Unmodified ntdll completion list end-to-end ----------------

fn run_alpc_completion_list(log: &mut Log) -> bool {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktAlpcCl");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const nus,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let pattr = default_port_attr(ALPC_PORFLG_ALLOW_IMPERSONATION);

    let mut reg_ok = false;
    let mut ring_ok = false;
    let mut ctrl_ok = false;

    // SAFETY: allocating a 64 KiB completion list, registering with ALPC + IOCP,
    // and consuming/freeing messages through unmodified ntdll!Alpc*CompletionList*.
    unsafe {
        let mut cl_buf: *mut c_void = core::ptr::null_mut();
        let mut cl_size: usize = 0x10000;
        let mut iocp: Handle = core::ptr::null_mut();
        let mut conn: Handle = core::ptr::null_mut();
        let mut cli: Handle = core::ptr::null_mut();
        let mut srv: Handle = core::ptr::null_mut();

        if NtAllocateVirtualMemory(
            CURRENT_PROCESS,
            &raw mut cl_buf,
            0,
            &raw mut cl_size,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        ) == STATUS_SUCCESS
            && NtCreateIoCompletion(
                &raw mut iocp,
                IO_COMPLETION_ALL_ACCESS,
                core::ptr::null(),
                1,
            ) == STATUS_SUCCESS
            && NtAlpcCreatePort(&raw mut conn, &raw const oa, &raw const pattr) == STATUS_SUCCESS
        {
            let assoc = AlpcPortAssociateCompletionPort {
                completion_key: core::ptr::with_exposed_provenance_mut(0x434C_4B59),
                completion_port: iocp,
            };
            let st_assoc = NtAlpcSetInformation(
                conn,
                ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION,
                (&raw const assoc).cast(),
                size_of::<AlpcPortAssociateCompletionPort>() as u32,
            );
            let cl_info = AlpcPortCompletionListInfo {
                buffer: cl_buf,
                size: cl_size as u32,
                concurrency_count: 1,
                attribute_flags: ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                _pad: 0,
            };
            let st_reg = NtAlpcSetInformation(
                conn,
                ALPC_REGISTER_COMPLETION_LIST_INFORMATION,
                (&raw const cl_info).cast(),
                size_of::<AlpcPortCompletionListInfo>() as u32,
            );
            reg_ok = st_assoc == STATUS_SUCCESS && st_reg == STATUS_SUCCESS;

            if reg_ok {
                // Async connect -> delivered directly into completion list + IOCP (-1).
                let mut cmsg = PortMessageBuf::with_u64(0xC011_EC71);
                let mut clen = size_of::<PortMessageBuf>();
                let st_conn = NtAlpcConnectPort(
                    &raw mut cli,
                    &raw const nus,
                    core::ptr::null(),
                    &raw const pattr,
                    0,
                    core::ptr::null(),
                    &raw mut cmsg.hdr,
                    &raw mut clen,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );

                let mut pkt = [FileIoCompletionInformation::default(); 4];
                let mut rem = 0u32;
                let timeout_2s: i64 = -20_000_000;
                let st_iocp0 = NtRemoveIoCompletionEx(
                    iocp,
                    pkt.as_mut_ptr(),
                    4,
                    &raw mut rem,
                    &raw const timeout_2s,
                    0,
                );
                let mut attr0: *mut AlpcMessageAttributes = core::ptr::null_mut();
                let m0 = AlpcGetMessageFromCompletionList(cl_buf, &raw mut attr0);
                let mut acc_ok = false;
                if !m0.is_null() && ((*m0).msg_type & 0xFF) == LPC_CONNECTION_REQUEST {
                    let st_acc = NtAlpcAcceptConnectPort(
                        &raw mut srv,
                        conn,
                        0,
                        core::ptr::null(),
                        &raw const pattr,
                        core::ptr::with_exposed_provenance_mut(0x5555_1234),
                        m0,
                        core::ptr::null_mut(),
                        1,
                    );
                    acc_ok = st_acc == STATUS_SUCCESS;
                    AlpcFreeCompletionListMessage(cl_buf, m0);
                }

                // Send 3 datagrams and pop/verify/free every one through unmodified ntdll.
                let payloads = [0x1111_2222u64, 0x3333_4444u64, 0x5555_6666u64];
                let mut send_all_ok = st_conn == STATUS_SUCCESS
                    && st_iocp0 == STATUS_SUCCESS
                    && rem >= 1
                    && pkt[0].key_context == 0x434C_4B59
                    && pkt[0].apc_context == ALPC_COMPLETION_LIST_PACKET
                    && acc_ok;
                for &val in &payloads {
                    let dg = PortMessageBuf::with_u64(val);
                    let st_s = NtAlpcSendWaitReceivePort(
                        cli,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw const dg.hdr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    );
                    if st_s != STATUS_SUCCESS {
                        send_all_ok = false;
                    }
                }

                let mut popped = 0usize;
                let mut payloads_ok = true;
                while popped < payloads.len() {
                    let mut attr_p: *mut AlpcMessageAttributes = core::ptr::null_mut();
                    let m = AlpcGetMessageFromCompletionList(cl_buf, &raw mut attr_p);
                    if m.is_null() {
                        let mut rem_n = 0u32;
                        let st_w = NtRemoveIoCompletionEx(
                            iocp,
                            pkt.as_mut_ptr(),
                            4,
                            &raw mut rem_n,
                            &raw const timeout_2s,
                            0,
                        );
                        if st_w != STATUS_SUCCESS || rem_n == 0 {
                            payloads_ok = false;
                            break;
                        }
                        continue;
                    }
                    let pay_ptr = m.cast::<u8>().add(size_of::<PortMessage>());
                    let mut b = [0u8; 8];
                    core::ptr::copy_nonoverlapping(pay_ptr, b.as_mut_ptr(), 8);
                    let got = u64::from_le_bytes(b);
                    let ctx_ptr = if !attr_p.is_null()
                        && ((*attr_p).valid_attributes & ALPC_MESSAGE_CONTEXT_ATTRIBUTE) != 0
                    {
                        AlpcGetMessageAttribute(attr_p, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                            .cast::<AlpcContextAttr>()
                    } else {
                        core::ptr::null_mut()
                    };
                    let ctx_ok =
                        !ctx_ptr.is_null() && (*ctx_ptr).port_context.addr() == 0x5555_1234;
                    if ((*m).msg_type & 0xFF) != LPC_DATAGRAM
                        || (*m).data_length != 8
                        || got != payloads[popped]
                        || !ctx_ok
                    {
                        payloads_ok = false;
                    }
                    AlpcFreeCompletionListMessage(cl_buf, m);
                    popped += 1;
                }

                let mut empty_attr: *mut AlpcMessageAttributes = core::ptr::null_mut();
                let empty_after =
                    AlpcGetMessageFromCompletionList(cl_buf, &raw mut empty_attr).is_null();
                // Header offsets: PostCount=+128, ReturnCount=+192, Bitmap=+0x3000.
                let post_cnt = cl_buf.cast::<u8>().add(128).cast::<u32>().read_volatile();
                let ret_cnt = cl_buf.cast::<u8>().add(192).cast::<u32>().read_volatile();
                let bmp0 = cl_buf
                    .cast::<u8>()
                    .add(0x3000)
                    .cast::<u32>()
                    .read_volatile();

                ring_ok = send_all_ok
                    && payloads_ok
                    && popped == 3
                    && empty_after
                    && post_cnt == 4
                    && ret_cnt == 4
                    && bmp0 == 0;

                let conc = 2u32;
                let st_adj = NtAlpcSetInformation(
                    conn,
                    ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT,
                    (&raw const conc).cast(),
                    size_of::<u32>() as u32,
                );
                let st_rd = NtAlpcSetInformation(
                    conn,
                    ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION,
                    core::ptr::null(),
                    0,
                );
                let st_unreg = NtAlpcSetInformation(
                    conn,
                    ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION,
                    core::ptr::null(),
                    0,
                );
                ctrl_ok = st_adj == STATUS_SUCCESS
                    && st_rd == STATUS_SUCCESS
                    && st_unreg == STATUS_SUCCESS;
            }
        }

        if !srv.is_null() {
            let _ = NtClose(srv);
        }
        if !cli.is_null() {
            let _ = NtClose(cli);
        }
        if !conn.is_null() {
            let _ = NtClose(conn);
        }
        if !iocp.is_null() {
            let _ = NtClose(iocp);
        }
        if !cl_buf.is_null() {
            let mut fb = cl_buf;
            let mut fs = 0usize;
            let _ = NtFreeVirtualMemory(CURRENT_PROCESS, &raw mut fb, &raw mut fs, MEM_RELEASE);
        }
    }

    writeln!(
        log,
        "NKT alpc.clist: reg={} ring={} ctrl={}",
        u8::from(reg_ok),
        u8::from(ring_ok),
        u8::from(ctrl_ok),
    )
    .ok();
    reg_ok && ring_ok && ctrl_ok
}

// ---- Test 5: Legacy LPC syscalls + bidirectional PORT_VIEW --------------

static LPC_CLI_STATUS: AtomicI32 = AtomicI32::new(-1);
static LPC_CLI_VIEW_OK: AtomicU32 = AtomicU32::new(0);
static LPC_CLI_PORT: AtomicUsize = AtomicUsize::new(0);
static LPC_CLI_REQ_STATUS: AtomicI32 = AtomicI32::new(-1);
static LPC_CLI_RWR_STATUS: AtomicI32 = AtomicI32::new(-1);
static LPC_REFUSE_STATUS: AtomicI32 = AtomicI32::new(-1);

/// Worker thread connecting to the legacy LPC server with bidirectional views.
///
/// # Safety
/// Invoked by `ntdll!RtlUserThreadStart` after the server created `\BaseNamedObjects\NkNktLpcLeg`.
unsafe extern "system" fn lpc_connect_worker(_arg: *mut c_void) -> u32 {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktLpcLeg");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let qos = SecurityQualityOfService {
        length: size_of::<SecurityQualityOfService>() as u32,
        impersonation_level: 2,
        context_tracking_mode: 1,
        effective_only: 0,
        _pad: [0; 2],
    };

    // SAFETY: creating client section, connecting with bidirectional PORT_VIEW,
    // verifying shared memory written by server, and sending NtRequestPort datagram.
    unsafe {
        let mut csec: Handle = core::ptr::null_mut();
        let max_sz = 0x2000i64;
        let st_sec = NtCreateSection(
            &raw mut csec,
            SECTION_ALL_ACCESS,
            core::ptr::null(),
            &raw const max_sz,
            PAGE_READWRITE,
            SEC_COMMIT,
            core::ptr::null_mut(),
        );
        let mut cview = PortView {
            length: size_of::<PortView>() as u32,
            _pad: 0,
            section_handle: csec,
            section_offset: 0,
            _pad2: 0,
            view_size: 0x2000,
            view_base: core::ptr::null_mut(),
            view_remote_base: core::ptr::null_mut(),
        };
        let mut rview = RemotePortView {
            length: size_of::<RemotePortView>() as u32,
            _pad: 0,
            view_size: 0,
            view_base: core::ptr::null_mut(),
        };
        let mut cli: Handle = core::ptr::null_mut();
        let mut max_msg = 0u32;
        let mut cinfo = 0x1234_5678u32.to_le_bytes();
        let mut cinfo_len = 4u32;
        let st_conn = if st_sec == STATUS_SUCCESS {
            NtConnectPort(
                &raw mut cli,
                &raw const nus,
                (&raw const qos).cast(),
                (&raw mut cview).cast(),
                (&raw mut rview).cast(),
                &raw mut max_msg,
                cinfo.as_mut_ptr(),
                &raw mut cinfo_len,
            )
        } else {
            st_sec
        };
        LPC_CLI_STATUS.store(st_conn, Ordering::Release);
        if st_conn == STATUS_SUCCESS {
            let mut v_ok = false;
            if !cview.view_base.is_null() && !rview.view_base.is_null() {
                cview.view_base.cast::<u32>().write_volatile(0xCAFE_BABE);
                v_ok = rview.view_base.cast::<u32>().read_volatile() == 0xDEAD_BEEF;
            }
            LPC_CLI_VIEW_OK.store(u32::from(v_ok), Ordering::Release);
            LPC_CLI_PORT.store(cli.addr(), Ordering::Release);

            let dg = PortMessageBuf::with_u64(0x4C50_4321);
            let st_rp = NtRequestPort(cli, &raw const dg.hdr);
            LPC_CLI_REQ_STATUS.store(st_rp, Ordering::Release);

            // Follow up with a synchronous LPC_REQUEST so the server can test
            // NtImpersonateClientOfPort on a live reply-expecting request.
            let req = PortMessageBuf::with_u64(0x4C50_4322);
            let mut rep = PortMessageBuf::default();
            let st_rwr = NtRequestWaitReplyPort(cli, &raw const req.hdr, &raw mut rep.hdr);
            LPC_CLI_RWR_STATUS.store(st_rwr, Ordering::Release);
        }
        if !csec.is_null() {
            let _ = NtClose(csec);
        }
        let _ = NtTerminateThread(CURRENT_THREAD, STATUS_SUCCESS);
    }
    0
}

/// Worker thread connecting to a legacy LPC server that closes unanswered.
///
/// # Safety
/// Invoked by `ntdll!RtlUserThreadStart` after the server created `\BaseNamedObjects\NkNktLpcRef`.
unsafe extern "system" fn lpc_refuse_worker(_arg: *mut c_void) -> u32 {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktLpcRef");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let qos = SecurityQualityOfService {
        length: size_of::<SecurityQualityOfService>() as u32,
        impersonation_level: 2,
        context_tracking_mode: 1,
        effective_only: 0,
        _pad: [0; 2],
    };
    let mut cli: Handle = core::ptr::null_mut();
    // SAFETY: connecting to a legacy LPC port whose server closes without accepting.
    let st = unsafe {
        NtConnectPort(
            &raw mut cli,
            &raw const nus,
            (&raw const qos).cast(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    LPC_REFUSE_STATUS.store(st, Ordering::Release);
    if st == STATUS_SUCCESS && !cli.is_null() {
        // SAFETY: closing unexpected handle.
        unsafe {
            let _ = NtClose(cli);
        }
    }
    // SAFETY: cleanly terminate worker thread.
    unsafe {
        let _ = NtTerminateThread(CURRENT_THREAD, STATUS_SUCCESS);
    }
    0
}

fn run_lpc_legacy(log: &mut Log) -> bool {
    let (nbuf, nlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktLpcLeg");
    let nus = UnicodeString {
        length: (nlen * 2) as u16,
        maximum_length: (nlen * 2) as u16,
        buffer: nbuf.as_ptr().cast_mut(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const nus,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };

    let mut views_ok = false;
    let mut syscalls_ok = false;
    let mut refuse_ok = false;

    // SAFETY: legacy LPC server + worker client exercising all legacy LPC syscalls.
    unsafe {
        let mut conn: Handle = core::ptr::null_mut();
        let mut srv: Handle = core::ptr::null_mut();
        let mut ssec: Handle = core::ptr::null_mut();
        if NtCreatePort(&raw mut conn, &raw const oa, 64, 256, 0) == STATUS_SUCCESS {
            let max_sz = 0x2000i64;
            let st_ssec = NtCreateSection(
                &raw mut ssec,
                SECTION_ALL_ACCESS,
                core::ptr::null(),
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_COMMIT,
                core::ptr::null_mut(),
            );
            // Pre-seed the server section before NtAcceptConnectPort so the
            // client sees 0xDEAD_BEEF immediately on connect return without racing.
            if st_ssec == STATUS_SUCCESS {
                let mut tmp_base: *mut c_void = core::ptr::null_mut();
                let mut tmp_sz = 0usize;
                if NtMapViewOfSection(
                    ssec,
                    CURRENT_PROCESS,
                    &raw mut tmp_base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut tmp_sz,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                ) == STATUS_SUCCESS
                    && !tmp_base.is_null()
                {
                    tmp_base.cast::<u32>().write_volatile(0xDEAD_BEEF);
                    let _ = NtUnmapViewOfSection(CURRENT_PROCESS, tmp_base);
                }
            }
            LPC_CLI_STATUS.store(-1, Ordering::Release);
            LPC_CLI_VIEW_OK.store(0, Ordering::Release);
            LPC_CLI_PORT.store(0, Ordering::Release);
            LPC_CLI_REQ_STATUS.store(-1, Ordering::Release);
            LPC_CLI_RWR_STATUS.store(-1, Ordering::Release);

            let th = spawn_and_run(lpc_connect_worker, 0);
            let mut lreq = PortMessageBuf::default();
            let st_listen = NtListenPort(conn, &raw mut lreq.hdr);

            let mut sview = PortView {
                length: size_of::<PortView>() as u32,
                _pad: 0,
                section_handle: ssec,
                section_offset: 0,
                _pad2: 0,
                view_size: 0x2000,
                view_base: core::ptr::null_mut(),
                view_remote_base: core::ptr::null_mut(),
            };
            let mut cli_rview = RemotePortView {
                length: size_of::<RemotePortView>() as u32,
                _pad: 0,
                view_size: 0,
                view_base: core::ptr::null_mut(),
            };
            let st_acc = if st_listen == STATUS_SUCCESS {
                NtAcceptConnectPort(
                    &raw mut srv,
                    core::ptr::with_exposed_provenance_mut(0x4C50_4331),
                    &raw const lreq.hdr,
                    1,
                    &raw mut sview,
                    &raw mut cli_rview,
                )
            } else {
                st_listen
            };
            let st_comp = if st_acc == STATUS_SUCCESS {
                NtCompleteConnectPort(srv)
            } else {
                st_acc
            };

            let mut rctx: *mut c_void = core::ptr::null_mut();
            let mut rdg = PortMessageBuf::default();
            let st_recv = if st_comp == STATUS_SUCCESS {
                NtReplyWaitReceivePort(conn, &raw mut rctx, core::ptr::null(), &raw mut rdg.hdr)
            } else {
                st_comp
            };

            // Legacy NtImpersonateClientOfPort rejects LPC_DATAGRAM with STATUS_REPLY_MESSAGE_MISMATCH.
            let st_imp_dg = if st_recv == STATUS_SUCCESS {
                NtImpersonateClientOfPort(srv, &raw const rdg.hdr)
            } else {
                st_recv
            };

            // Receive the synchronous LPC_REQUEST, impersonate on the communication port, and reply.
            let mut rreq_ctx: *mut c_void = core::ptr::null_mut();
            let mut rreq = PortMessageBuf::default();
            let st_recv_req = if st_recv == STATUS_SUCCESS {
                NtReplyWaitReceivePort(
                    conn,
                    &raw mut rreq_ctx,
                    core::ptr::null(),
                    &raw mut rreq.hdr,
                )
            } else {
                st_recv
            };
            let st_imp_req = if st_recv_req == STATUS_SUCCESS {
                NtImpersonateClientOfPort(srv, &raw const rreq.hdr)
            } else {
                st_recv_req
            };
            if st_imp_req == STATUS_SUCCESS {
                revert_impersonation();
            }
            if st_recv_req == STATUS_SUCCESS {
                let mut lrep = PortMessageBuf::with_u64(0x4C50_4399);
                lrep.hdr.client_id = rreq.hdr.client_id;
                lrep.hdr.message_id = rreq.hdr.message_id;
                let _ = NtReplyPort(srv, &raw const lrep.hdr);
            }
            let joined = join_thread(th);

            let srv_saw_cli = !cli_rview.view_base.is_null()
                && cli_rview.view_base.cast::<u32>().read_volatile() == 0xCAFE_BABE;
            views_ok = st_listen == STATUS_SUCCESS
                && st_acc == STATUS_SUCCESS
                && st_comp == STATUS_SUCCESS
                && joined
                && LPC_CLI_STATUS.load(Ordering::Acquire) == STATUS_SUCCESS
                && LPC_CLI_VIEW_OK.load(Ordering::Acquire) == 1
                && srv_saw_cli;

            let mut bad_reply = PortMessageBuf::default();
            bad_reply.hdr.total_length = size_of::<PortMessage>() as u16;
            bad_reply.hdr.message_id = 0x7FFF_9999;
            let st_rwr = NtReplyWaitReplyPort(srv, &raw mut bad_reply.hdr);

            let mut qbuf = [0u8; 16];
            let mut qret = 0xFFFFu32;
            let st_qip =
                NtQueryInformationPort(conn, 0, qbuf.as_mut_ptr().cast(), 16, &raw mut qret);
            let st_qpip = NtQueryPortInformationProcess();

            syscalls_ok = st_recv == STATUS_SUCCESS
                && (rdg.hdr.msg_type & 0xFF) == LPC_DATAGRAM
                && rdg.payload_u64() == 0x4C50_4321
                && LPC_CLI_REQ_STATUS.load(Ordering::Acquire) == STATUS_SUCCESS
                && LPC_CLI_RWR_STATUS.load(Ordering::Acquire) == STATUS_SUCCESS
                && rctx.addr() == 0x4C50_4331
                && st_recv_req == STATUS_SUCCESS
                && (rreq.hdr.msg_type & 0xFF) == LPC_REQUEST
                && rreq.payload_u64() == 0x4C50_4322
                && st_imp_dg == STATUS_REPLY_MESSAGE_MISMATCH
                && st_imp_req == STATUS_SUCCESS
                && st_rwr == STATUS_INVALID_MESSAGE
                && st_qip == STATUS_SUCCESS
                && qret == 0
                && (st_qpip == 0 || st_qpip == 1);
            if !syscalls_ok {
                writeln!(
                    log,
                    "NKT diag.lpc: recv={:#x} rreq={:#x} impdg={:#x} impreq={:#x} rwr={:#x} qip={:#x}/{} qpip={:#x}",
                    st_recv as u32,
                    st_recv_req as u32,
                    st_imp_dg as u32,
                    st_imp_req as u32,
                    st_rwr as u32,
                    st_qip as u32,
                    qret,
                    st_qpip as u32,
                )
                .ok();
            }

            let cli_addr = LPC_CLI_PORT.load(Ordering::Acquire);
            if cli_addr != 0 {
                let _ = NtClose(core::ptr::with_exposed_provenance_mut(cli_addr));
            }
            if !srv.is_null() {
                let _ = NtClose(srv);
            }
            if !ssec.is_null() {
                let _ = NtClose(ssec);
            }
            let _ = NtClose(conn);
        }

        // Unanswered legacy LPC close -> STATUS_PORT_CONNECTION_REFUSED.
        let (rbuf, rlen) = wide_buf::<64>("\\BaseNamedObjects\\NkNktLpcRef");
        let rus = UnicodeString {
            length: (rlen * 2) as u16,
            maximum_length: (rlen * 2) as u16,
            buffer: rbuf.as_ptr().cast_mut(),
        };
        let roa = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root_directory: core::ptr::null_mut(),
            object_name: &raw const rus,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: core::ptr::null_mut(),
            security_qos: core::ptr::null_mut(),
        };
        let mut rconn: Handle = core::ptr::null_mut();
        if NtCreatePort(&raw mut rconn, &raw const roa, 64, 256, 0) == STATUS_SUCCESS {
            LPC_REFUSE_STATUS.store(-1, Ordering::Release);
            let th = spawn_and_run(lpc_refuse_worker, 0);
            let mut lreq = PortMessageBuf::default();
            let st_l = NtListenPort(rconn, &raw mut lreq.hdr);
            let _ = NtClose(rconn);
            let joined = join_thread(th);
            refuse_ok = st_l == STATUS_SUCCESS
                && joined
                && LPC_REFUSE_STATUS.load(Ordering::Acquire) == STATUS_PORT_CONNECTION_REFUSED;
        }
    }

    writeln!(
        log,
        "NKT lpc.legacy: views={} syscalls={} refuse={}",
        u8::from(views_ok),
        u8::from(syscalls_ok),
        u8::from(refuse_ok),
    )
    .ok();
    views_ok && syscalls_ok && refuse_ok
}

/// Run the full Ring 3 ALPC and legacy LPC test suite, returning `true` if all
/// checks passed.
pub(crate) fn run_alpc_tests(log: &mut Log) -> bool {
    let a = run_alpc_lifecycle(log);
    let b = run_alpc_info_and_views(log);
    let c = run_alpc_security(log);
    let d = run_alpc_completion_list(log);
    let e = run_lpc_legacy(log);
    a && b && c && d && e
}
