//! Ring 3 hard errors: `NtRaiseHardError` to the process's own exception
//! port, which this process owns, sets and answers.
//!
//! Run as SYSTEM (`--hard-error`): setting the port takes SeTcbPrivilege.
//! The default hard-error port is `csrss.exe`'s and is only refused here.

use super::alpc::{
    AlpcContextAttr, NtAlpcCancelMessage, NtAlpcCreatePort, NtAlpcSendWaitReceivePort,
    NtQueryPortInformationProcess, PortMessage, spawn_and_run,
};
use super::{
    CURRENT_PROCESS, CURRENT_THREAD, Handle, Log, NtClose, NtQueryInformationProcess, NtStatus,
    NtTerminateThread, NtWaitForSingleObject, ObjectAttributes, STATUS_SUCCESS, UnicodeString,
};
use core::ffi::c_void;
use core::fmt::Write as _;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};

pub(super) const SE_TCB: u32 = 7;
pub(super) const SE_SHUTDOWN: u32 = 19;
const PROCESS_EXCEPTION_PORT: u32 = 8;
const PROCESS_DEFAULT_HARD_ERROR_MODE: u32 = 12;

const LPC_CLIENT_DIED: u16 = 6;
const UNANSWERED: u32 = 0xEEEE_EEEE;
const ACCESS_VIOLATION: u32 = 0xC000_0005;
const OVERRIDE: u32 = 0x1000_0000;
const KERNEL_ADDRESS: usize = 0xFFFF_F800_0000_0000;

/// `TEB.HardErrorMode`.
const TEB_HARD_ERROR_MODE: usize = 0x16B0;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtRaiseHardError(
        status: u32,
        count: u32,
        string_mask: u32,
        parameters: usize,
        options: u32,
        response: usize,
    ) -> NtStatus;
    fn NtSetDefaultHardErrorPort(port: Handle) -> NtStatus;
    fn NtSetInformationProcess(
        process: Handle,
        class: u32,
        info: *const c_void,
        length: u32,
    ) -> NtStatus;
    fn NtAlertThread(thread: Handle) -> NtStatus;
    fn RtlAdjustPrivilege(privilege: u32, enable: u8, thread: u8, was: *mut u8) -> NtStatus;
}

/// One call of `NtRaiseHardError`.
#[derive(Clone, Copy)]
struct Raise {
    status: u32,
    count: u32,
    mask: u32,
    parameters: usize,
    options: u32,
    /// The response pointer; 0 is null and 1 this module's own variable.
    response: usize,
    thread_mode: u32,
}

const PLAIN: Raise = Raise {
    status: ACCESS_VIOLATION,
    count: 0,
    mask: 0,
    parameters: 0,
    options: 1,
    response: 1,
    thread_mode: 0,
};

/// The call the next raiser makes, as `Raise` lists it.
static CALL: [AtomicUsize; 7] = [const { AtomicUsize::new(0) }; 7];
static RESPONSE: AtomicU32 = AtomicU32::new(0);
static RETURNED: AtomicU32 = AtomicU32::new(0);

/// Raise the hard error in `CALL` and end the thread.
///
/// # Safety
/// Started as a thread of this process by `spawn_and_run`.
unsafe extern "system" fn raiser(_: *mut c_void) -> u32 {
    let arg = |i: usize| CALL[i].load(SeqCst);
    let response = match arg(5) {
        1 => RESPONSE.as_ptr().addr(),
        other => other,
    };
    // SAFETY: the TEB is this thread's; the service checks every pointer.
    unsafe {
        let teb: *mut u8;
        core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly));
        teb.add(TEB_HARD_ERROR_MODE)
            .cast::<u32>()
            .write(arg(6) as u32);
        let status = NtRaiseHardError(
            arg(0) as u32,
            arg(1) as u32,
            arg(2) as u32,
            arg(3),
            arg(4) as u32,
            response,
        );
        RETURNED.store(status as u32, SeqCst);
        let _ = NtTerminateThread(CURRENT_THREAD, 0);
    }
    0
}

fn start(call: Raise) -> Handle {
    let fields = [
        call.status as usize,
        call.count as usize,
        call.mask as usize,
        call.parameters,
        call.options as usize,
        call.response,
        call.thread_mode as usize,
    ];
    for (slot, value) in CALL.iter().zip(fields) {
        slot.store(value, SeqCst);
    }
    RESPONSE.store(UNANSWERED, SeqCst);
    RETURNED.store(UNANSWERED, SeqCst);
    spawn_and_run(raiser, 0)
}

fn wait(thread: Handle, milliseconds: i64) -> NtStatus {
    let timeout = -milliseconds * 10_000;
    // SAFETY: `thread` is a live handle.
    unsafe { NtWaitForSingleObject(thread, 0, &raw const timeout) }
}

/// Wait for the raiser to end; what it got, as `returned/response`.
fn outcome(thread: Handle) -> (u32, u32) {
    if wait(thread, 5000) != STATUS_SUCCESS {
        RETURNED.store(0xDEAD_DEAD, SeqCst);
    }
    // SAFETY: closes the raiser's handle, which is not used again.
    let _ = unsafe { NtClose(thread) };
    (RETURNED.load(SeqCst), RESPONSE.load(SeqCst))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Message {
    header: PortMessage,
    data: [u8; 472],
}

impl Message {
    fn new() -> Self {
        Self {
            header: PortMessage::default(),
            data: [0; 472],
        }
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.data[at..at + 4].try_into().unwrap_or_default())
    }

    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.data[at..at + 8].try_into().unwrap_or_default())
    }

    fn set_response(&mut self, response: u32) {
        self.data[20..24].copy_from_slice(&response.to_le_bytes());
    }

    fn set_length(&mut self, data: u16) {
        self.header.data_length = data;
        self.header.total_length = data + size_of::<PortMessage>() as u16;
    }
}

/// The next message at `port` within `milliseconds`, thread ends included.
fn receive_any(port: Handle, milliseconds: i64) -> Option<Message> {
    let mut message = Message::new();
    let mut length = size_of::<Message>();
    let timeout = -milliseconds * 10_000;
    // SAFETY: all buffers are live and `length` is the message buffer's.
    let status = unsafe {
        NtAlpcSendWaitReceivePort(
            port,
            0,
            core::ptr::null(),
            core::ptr::null_mut(),
            (&raw mut message).cast(),
            &raw mut length,
            core::ptr::null_mut(),
            &raw const timeout,
        )
    };
    (status == STATUS_SUCCESS).then_some(message)
}

/// The next message at `port` that is not of a thread's end: the ends of
/// earlier raisers arrive in between.
fn receive(port: Handle, milliseconds: i64) -> Option<Message> {
    loop {
        let message = receive_any(port, milliseconds)?;
        if message.header.msg_type & 0xFF != LPC_CLIENT_DIED {
            return Some(message);
        }
    }
}

fn reply(port: Handle, message: &Message) -> u32 {
    // SAFETY: `message` is live; the reply waits for nothing.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port,
            1, // ALPC_MSGFLG_REPLY_MESSAGE
            (&raw const *message).cast(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        ) as u32
    }
}

fn new_port() -> Handle {
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: core::ptr::null(),
        attributes: 0,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut port: Handle = core::ptr::null_mut();
    // SAFETY: both arguments are live.
    let _ = unsafe { NtAlpcCreatePort(&raw mut port, &raw const attributes, core::ptr::null()) };
    port
}

fn set_port(port: Handle) -> u32 {
    // SAFETY: the buffer is the live local `port`.
    unsafe {
        NtSetInformationProcess(
            CURRENT_PROCESS,
            PROCESS_EXCEPTION_PORT,
            (&raw const port).cast(),
            size_of::<Handle>() as u32,
        ) as u32
    }
}

fn set_mode(mode: u32) {
    // SAFETY: the buffer is the live local `mode`.
    let _ = unsafe {
        NtSetInformationProcess(
            CURRENT_PROCESS,
            PROCESS_DEFAULT_HARD_ERROR_MODE,
            (&raw const mode).cast(),
            4,
        )
    };
}

fn own_pid() -> usize {
    let mut basic = [0usize; 6];
    // SAFETY: `basic` is as large as `PROCESS_BASIC_INFORMATION`.
    let _ = unsafe {
        NtQueryInformationProcess(
            CURRENT_PROCESS,
            0,
            (&raw mut basic).cast(),
            size_of_val(&basic) as u32,
            core::ptr::null_mut(),
        )
    };
    basic[4]
}

/// Enable or disable a privilege of this process.
pub(super) fn privilege(which: u32, enable: bool) {
    let mut was = 0u8;
    // SAFETY: `was` is live.
    let _ = unsafe { RtlAdjustPrivilege(which, u8::from(enable), 0, &raw mut was) };
}

/// Raise `call`, answer it with 6 if it arrives, and write down the result.
fn exchange(log: &mut Log, port: Handle, name: &str, call: Raise) {
    let thread = start(call);
    // A call that ends by itself was refused or not reported.
    let mut asked = None;
    while asked.is_none() && wait(thread, 0) != STATUS_SUCCESS {
        asked = receive(port, 50);
    }
    if let Some(message) = &mut asked {
        message.set_response(6);
        let _ = reply(port, message);
    }
    let (returned, response) = outcome(thread);
    let asked = asked.map_or(0, |message| message.u32(0));
    writeln!(
        log,
        "NKT he.{name} asked={asked:#x} ret={returned:#x} resp={response:#x}"
    )
    .ok();
}

/// Raise a plain error and return the message, unanswered.
fn ask(port: Handle) -> (Handle, Message) {
    let thread = start(PLAIN);
    (thread, receive(port, 5000).unwrap_or_else(Message::new))
}

fn port_and_privileges(log: &mut Log, port: Handle) {
    privilege(SE_TCB, false);
    // SAFETY: the service checks its handle.
    let default = unsafe { NtSetDefaultHardErrorPort(core::ptr::null_mut()) } as u32;
    writeln!(
        log,
        "NKT he.no-tcb set={:#x} default={default:#x}",
        set_port(port)
    )
    .ok();
    privilege(SE_TCB, true);
    writeln!(
        log,
        "NKT he.set null={:#x} bad={:#x} thread={:#x} good={:#x}",
        set_port(core::ptr::null_mut()),
        set_port(core::ptr::without_provenance_mut(0x7FFC)),
        set_port(CURRENT_THREAD),
        set_port(port),
    )
    .ok();
    // SAFETY: takes no argument.
    let has_port = unsafe { NtQueryPortInformationProcess() };
    writeln!(log, "NKT he.has-port {has_port:#x}").ok();
}

fn arguments(log: &mut Log, port: Handle, strings: usize, numbers: usize, bad: usize) {
    let with = |count, mask, parameters| Raise {
        count,
        mask,
        parameters,
        ..PLAIN
    };
    for (name, call) in [
        ("count-5", with(5, 0, numbers)),
        ("count-6", with(6, 0, numbers)),
        ("no-array", with(1, 0, 0)),
        ("no-count", with(0, 0, numbers)),
        ("array-bad", with(1, 0, 8)),
        ("array-kernel", with(1, 0, KERNEL_ADDRESS)),
        ("array-odd", with(1, 0, numbers + 1)),
        ("mask-past", with(1, 2, numbers)),
        ("string-odd", with(1, 1, numbers)),
        ("string-null", with(1, 1, bad)),
        ("text-kernel", with(1, 1, bad + 8)),
        ("text-unmapped", with(1, 1, bad + 16)),
        ("string", with(2, 1, strings)),
    ] {
        exchange(log, port, name, call);
    }
    for (name, options, response) in [
        ("option-8", 8, 1),
        ("option-9", 9, 1),
        ("option-7", 7, 1),
        ("response-null", 1, 0),
        ("response-kernel", 1, KERNEL_ADDRESS),
        ("option-first", 9, 0),
    ] {
        let call = Raise {
            options,
            response,
            ..PLAIN
        };
        exchange(log, port, name, call);
    }
    privilege(SE_SHUTDOWN, false);
    let shutdown = Raise {
        options: 6,
        ..PLAIN
    };
    exchange(log, port, "shutdown-refused", shutdown);
    privilege(SE_SHUTDOWN, true);
    let warning = Raise {
        status: 0x8000_0005,
        ..shutdown
    };
    exchange(log, port, "shutdown-warning", warning);
}

fn modes(log: &mut Log, port: Handle) {
    for (name, mode, status, thread_mode) in [
        ("mode-0", 0, ACCESS_VIOLATION, 0),
        ("mode-0-insist", 0, ACCESS_VIOLATION | OVERRIDE, 0),
        ("mode-8000", 0x8000, ACCESS_VIOLATION, 0),
        ("mode-1", 1, ACCESS_VIOLATION, 0),
        ("mode-1-insist", 1, ACCESS_VIOLATION | OVERRIDE, 0),
        ("thread-10", 1, ACCESS_VIOLATION, 0x10),
        ("thread-10-insist", 1, ACCESS_VIOLATION | OVERRIDE, 0x10),
        ("thread-60", 1, ACCESS_VIOLATION, 0x60),
    ] {
        set_mode(mode);
        let call = Raise {
            status,
            thread_mode,
            ..PLAIN
        };
        exchange(log, port, name, call);
    }
    set_mode(0);
    let refused = Raise {
        options: 9,
        ..PLAIN
    };
    exchange(log, port, "mode-0-option-9", refused);
    set_mode(1);
}

fn message(log: &mut Log, port: Handle, strings: usize, first: usize) {
    let thread = start(Raise {
        count: 2,
        mask: 3,
        parameters: strings,
        options: 4,
        ..PLAIN
    });
    let mut got = receive(port, 5000).unwrap_or_else(Message::new);
    writeln!(
        log,
        "NKT he.message type={:#x} data={} total={} mine={} thread={} id={}",
        got.header.msg_type,
        got.header.data_length,
        got.header.total_length,
        got.header.client_id.unique_process == own_pid(),
        got.header.client_id.unique_thread != 0,
        got.header.message_id != 0,
    )
    .ok();
    writeln!(
        log,
        "NKT he.message status={:#x} timed={} options={} response={} count={} mask={:#x} same={} rest={:#x},{:#x},{:#x}",
        got.u32(0),
        got.u64(8) != 0,
        got.u32(16),
        got.u32(20),
        got.u32(24),
        got.u32(28),
        got.u64(32) == first as u64,
        got.u64(48),
        got.u64(56),
        got.u64(64),
    )
    .ok();
    got.set_response(8);
    let _ = reply(port, &got);
    let (returned, response) = outcome(thread);
    writeln!(log, "NKT he.message ret={returned:#x} resp={response}").ok();
}

fn replies(log: &mut Log, port: Handle) {
    for (name, length, response) in [
        ("none", 0u16, 6u32),
        ("short", 8, 6),
        ("enough", 24, 6),
        ("long", 100, 6),
        ("ten", 72, 10),
        ("eleven", 72, 11),
        ("huge", 72, u32::MAX),
    ] {
        let (thread, mut got) = ask(port);
        got.set_response(response);
        got.set_length(length);
        let sent = reply(port, &got);
        let (returned, response) = outcome(thread);
        writeln!(
            log,
            "NKT he.reply-{name} sent={sent:#x} ret={returned:#x} resp={response}"
        )
        .ok();
    }
}

fn waits(log: &mut Log, port: Handle) {
    // An alert does not end the wait.
    let (thread, mut got) = ask(port);
    // SAFETY: `thread` is a live thread handle.
    let alerted = unsafe { NtAlertThread(thread) } as u32;
    let still = wait(thread, 200);
    got.set_response(6);
    let _ = reply(port, &got);
    let (returned, response) = outcome(thread);
    writeln!(
        log,
        "NKT he.alert alerted={alerted:#x} wait={still:#x} ret={returned:#x} resp={response}"
    )
    .ok();

    // Ending the thread does, and the reply finds nobody.
    let (thread, got) = ask(port);
    // SAFETY: `thread` is a live thread handle; the thread holds no lock.
    let ended = unsafe { NtTerminateThread(thread, 0x77) } as u32;
    let gone = wait(thread, 5000);
    let (returned, response) = outcome(thread);
    writeln!(
        log,
        "NKT he.killed end={ended:#x} wait={gone:#x} reply={:#x} ret={returned:#x} resp={response:#x}",
        reply(port, &got),
    )
    .ok();

    // The owner cancels the message.
    let (thread, got) = ask(port);
    let mut context = AlpcContextAttr::default();
    context.message_id = got.header.message_id;
    context.callback_id = got.header.client_view_size_or_callback_id as u32;
    // SAFETY: `context` is live.
    let canceled = unsafe { NtAlpcCancelMessage(port, 0, &raw const context) } as u32;
    let (returned, response) = outcome(thread);
    writeln!(
        log,
        "NKT he.canceled cancel={canceled:#x} ret={returned:#x} resp={response}"
    )
    .ok();
}

fn replacement(log: &mut Log, port: Handle) {
    while receive_any(port, 100).is_some() {}
    // A thread's end is told to the port.
    let thread = start(Raise {
        options: 9,
        ..PLAIN
    });
    let _ = outcome(thread);
    let end = receive_any(port, 5000).unwrap_or_else(Message::new);
    writeln!(
        log,
        "NKT he.thread-end type={:#x} data={} mine={} time={}",
        end.header.msg_type,
        end.header.data_length,
        end.header.client_id.unique_process == own_pid(),
        end.u64(0) != 0,
    )
    .ok();

    // Another port takes over, and the first is told.
    let second = new_port();
    let set = set_port(second);
    let told = receive(port, 5000).unwrap_or_else(Message::new);
    writeln!(
        log,
        "NKT he.replaced set={set:#x} type={:#x} data={} pid={}",
        told.header.msg_type,
        told.header.data_length,
        told.u64(0) == own_pid() as u64,
    )
    .ok();
    exchange(log, second, "second", PLAIN);

    // The port closes under a raiser, then is raised to closed.
    let (thread, _) = ask(second);
    // SAFETY: `second` is live and not used as a handle again.
    let _ = unsafe { NtClose(second) };
    let (returned, response) = outcome(thread);
    writeln!(
        log,
        "NKT he.closed-waiting ret={returned:#x} resp={response}"
    )
    .ok();
    let (returned, response) = outcome(start(PLAIN));
    writeln!(log, "NKT he.closed ret={returned:#x} resp={response}").ok();
    let (returned, response) = outcome(start(Raise {
        options: 9,
        ..PLAIN
    }));
    writeln!(
        log,
        "NKT he.closed-option-9 ret={returned:#x} resp={response:#x}"
    )
    .ok();
}

pub(super) fn run(log: &mut Log) {
    let text = [0x48u16, 0x69];
    let string = |length: u16, buffer: *mut u16| UnicodeString {
        length,
        maximum_length: length,
        buffer,
    };
    let texts = [
        string(4, text.as_ptr().cast_mut()),
        string(2, text.as_ptr().cast_mut()),
        string(4, core::ptr::with_exposed_provenance_mut(KERNEL_ADDRESS)),
        string(4, core::ptr::without_provenance_mut(8)),
    ];
    let at = |index: usize| (&raw const texts[index]).expose_provenance();
    let strings = [at(0), at(1)];
    let bad = [0, at(2), at(3)];
    let numbers = [0x1235usize, 0x5678, 3, 4, 5, 6];

    let port = new_port();
    set_mode(1);
    port_and_privileges(log, port);
    arguments(
        log,
        port,
        strings.as_ptr().expose_provenance(),
        numbers.as_ptr().expose_provenance(),
        bad.as_ptr().expose_provenance(),
    );
    modes(log, port);
    message(log, port, strings.as_ptr().expose_provenance(), at(0));
    replies(log, port);
    waits(log, port);
    replacement(log, port);
}
