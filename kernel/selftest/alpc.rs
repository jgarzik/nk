//! ALPC ports through the services user mode calls, held to what
//! Windows 10 does (`doc/design/alpc.md`).
//!
//! The services run here with kernel previous mode: no access check is
//! made and the handles are the system process's.

use crate::lib::bootinfo::BootInfo;
use crate::syscall::nt::{
    NtAlpcAcceptConnectPort, NtAlpcConnectPort, NtAlpcConnectPortEx, NtAlpcCreatePort,
    NtAlpcSendWaitReceivePort, NtAlpcSetInformation, NtClose, NtCreateIoCompletion,
    NtWaitForSingleObject,
};
use crate::test::{Group, Report};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use nk_ntabi::alpc::{
    ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION, ALPC_MSGFLG_RELEASE_MESSAGE,
    ALPC_MSGFLG_SYNC_REQUEST, ALPC_PORFLG_WAITABLE_PORT, ALPC_PORT_ASSOCIATE_COMPLETION_PORT,
    ALPC_PORT_ATTRIBUTES, ALPC_REGISTER_CALLBACK, ALPC_REGISTER_CALLBACK_INFORMATION,
    LPC_CONNECTION_REQUEST, LPC_DATAGRAM, LPC_KERNELMODE_MESSAGE, LPC_REQUEST, PORT_MESSAGE,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER, STATUS_MESSAGE_LOST,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PORT_ALREADY_SET, STATUS_PORT_CLOSED,
    STATUS_PORT_DISCONNECTED, STATUS_SERVER_SID_MISMATCH, STATUS_SUCCESS, STATUS_TIMEOUT,
    STATUS_UNSUCCESSFUL,
};
use nk_ntabi::user::CLIENT_ID;

static GROUP: Group = Group {
    names: &[
        "alpc.wait.plain",
        "alpc.wait.waitable",
        "alpc.receive.empty",
        "alpc.completion.associate",
        "alpc.close.pending-connect",
        "alpc.close.pending-request",
        "alpc.connect.requirements",
    ],
    run,
    manual: false,
};

fn run(r: &mut Report, _: &BootInfo) {
    r.check("alpc.wait.plain", wait_plain);
    r.check("alpc.wait.waitable", wait_waitable);
    r.check("alpc.receive.empty", receive_empty);
    r.check("alpc.completion.associate", associate);
    r.check("alpc.close.pending-connect", pending_connect);
    r.check("alpc.close.pending-request", pending_request);
    r.check("alpc.connect.requirements", requirements);
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];

/// Bytes of data a test message carries.
const DATA: usize = 8;
/// Long enough for another thread to get to where it blocks, and for a
/// thread that was let go to end; a test that needs it all has failed.
static PATIENCE: i64 = -30_000_000;
/// No wait at all.
static NOW: i64 = 0;

/// A message and room for its data.
#[repr(C)]
struct Packet {
    head: PORT_MESSAGE,
    data: [u8; 64],
}

impl Packet {
    fn new(data: usize) -> Self {
        Self {
            head: PORT_MESSAGE {
                DataLength: data as u16,
                TotalLength: (size_of::<PORT_MESSAGE>() + data) as u16,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: CLIENT_ID {
                    UniqueProcess: Handle::NULL,
                    UniqueThread: Handle::NULL,
                },
                MessageId: 0,
                _pad: 0,
                ClientViewSizeOrCallbackId: 0,
            },
            data: [0x5a; 64],
        }
    }

    /// The kind of message, without the flags beside it.
    fn kind(&self) -> u16 {
        self.head.Type & 0xff
    }
}

fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
    if got == want { Ok(()) } else { Err(what) }
}

/// The handles a test opened; they close when it ends, however it ends.
struct Made(Vec<Handle>);

impl Drop for Made {
    fn drop(&mut self) {
        for &handle in &self.0 {
            let _ = NtClose(handle);
        }
    }
}

impl Made {
    fn keep(&mut self, handle: Handle) -> Handle {
        self.0.push(handle);
        handle
    }

    /// Close one of the handles now.
    fn close(&mut self, handle: Handle) -> NTSTATUS {
        self.0.retain(|&kept| kept != handle);
        NtClose(handle)
    }
}

/// A port's name, as the services take it.
struct Name {
    text: Vec<u16>,
}

impl Name {
    fn new(leaf: &str) -> Self {
        let text = "\\BaseNamedObjects\\"
            .encode_utf16()
            .chain(leaf.encode_utf16())
            .collect();
        Self { text }
    }

    fn string(&self) -> UNICODE_STRING {
        UNICODE_STRING {
            Length: (self.text.len() * 2) as u16,
            MaximumLength: (self.text.len() * 2) as u16,
            Buffer: self.text.as_ptr().cast_mut(),
        }
    }
}

/// A connection port of that name.
fn create(made: &mut Made, name: &Name) -> Result<Handle, &'static str> {
    let string = name.string();
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: null_mut(),
        ObjectName: &raw const string,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    let mut port = Handle::NULL;
    // SAFETY: the handle, the attributes and the name they point at are
    // on this stack.
    let status = unsafe { NtAlpcCreatePort(&raw mut port, &raw const attributes, null()) };
    expect("no connection port", status, STATUS_SUCCESS)?;
    Ok(made.keep(port))
}

/// A connection port without a name, with those port flags.
fn create_unnamed(made: &mut Made, flags: u32) -> Result<Handle, &'static str> {
    let attributes = ALPC_PORT_ATTRIBUTES {
        Flags: flags,
        SecurityQos: SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
            ImpersonationLevel: 2,
            ContextTrackingMode: 0,
            EffectiveOnly: 0,
        },
        MaxMessageLength: size_of::<Packet>(),
        MemoryBandwidth: 0,
        MaxPoolUsage: 0,
        MaxSectionSize: 0,
        MaxViewSize: 0,
        MaxTotalSectionSize: 0,
        DupObjectTypes: 0,
        Reserved: 0,
    };
    let mut port = Handle::NULL;
    // SAFETY: the handle and the attributes are on this stack.
    let status = unsafe { NtAlpcCreatePort(&raw mut port, null(), &raw const attributes) };
    expect("no connection port", status, STATUS_SUCCESS)?;
    Ok(made.keep(port))
}

/// Whether a wait on `port`'s handle is satisfied at once.
fn wait(port: Handle) -> NTSTATUS {
    // SAFETY: the time limit outlives the call.
    unsafe { NtWaitForSingleObject(port, 0, &raw const NOW) }
}

/// Connect to the port of that name and wait for the answer, no longer
/// than `timeout`.
fn connect(name: &Name, timeout: &i64) -> (NTSTATUS, Handle) {
    let string = name.string();
    let mut port = Handle::NULL;
    // SAFETY: the handle, the name and the time limit outlive the call.
    let status = unsafe {
        NtAlpcConnectPort(
            &raw mut port,
            &raw const string,
            null(),
            null(),
            ALPC_MSGFLG_SYNC_REQUEST,
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            timeout,
        )
    };
    (status, port)
}

/// Send `packet` through `port`.
fn send(port: Handle, flags: u32, packet: &mut Packet) -> NTSTATUS {
    // SAFETY: the message is whole and outlives the call; nothing is
    // received.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port,
            flags,
            &raw mut packet.head,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        )
    }
}

/// The next message in `port`'s queue, waiting no longer than `timeout`.
fn receive(port: Handle, timeout: &i64) -> (NTSTATUS, Packet) {
    let mut packet = Packet::new(0);
    let mut length = size_of::<Packet>();
    // SAFETY: the buffer is `length` bytes and outlives the call, as do
    // the length and the time limit.
    let status = unsafe {
        NtAlpcSendWaitReceivePort(
            port,
            0,
            null_mut(),
            null_mut(),
            &raw mut packet.head,
            &raw mut length,
            null_mut(),
            timeout,
        )
    };
    (status, packet)
}

/// Accept the connection `request` asks `server` for.
fn accept(made: &mut Made, server: Handle, request: &Packet) -> Result<Handle, &'static str> {
    let mut port = Handle::NULL;
    // SAFETY: the handle and the request outlive the call.
    let status = unsafe {
        NtAlpcAcceptConnectPort(
            &raw mut port,
            server,
            0,
            null(),
            null(),
            null_mut(),
            &raw const request.head,
            null_mut(),
            1,
        )
    };
    expect("the connection was not accepted", status, STATUS_SUCCESS)?;
    Ok(made.keep(port))
}

/// What came of a thread's errand.
#[derive(Clone, Copy)]
struct Outcome {
    status: NTSTATUS,
    port: Handle,
}

/// What a thread of a test is to do, and what came of it.
struct Errand {
    /// The port to connect to.
    name: Name,
    /// The port a request goes through.
    through: Handle,
    outcome: Outcome,
}

impl Errand {
    fn connect(leaf: &str) -> Self {
        Self {
            name: Name::new(leaf),
            through: Handle::NULL,
            outcome: Outcome {
                status: STATUS_SUCCESS,
                port: Handle::NULL,
            },
        }
    }

    fn request(through: Handle) -> Self {
        Self {
            through,
            ..Self::connect("")
        }
    }
}

/// # Safety
/// A system thread's start routine; `context` is the `Errand` of the
/// thread's `Runner`, which nothing else touches until the thread has ended.
unsafe extern "C" fn connects(context: *mut c_void) {
    // SAFETY: `context` is this thread's `Errand`, and its alone for now.
    let errand = unsafe { &mut *context.cast::<Errand>() };
    let (status, port) = connect(&errand.name, &PATIENCE);
    errand.outcome = Outcome { status, port };
}

/// # Safety
/// As [`connects`].
unsafe extern "C" fn receives(context: *mut c_void) {
    // SAFETY: `context` is this thread's `Errand`, and its alone for now.
    let errand = unsafe { &mut *context.cast::<Errand>() };
    let (status, _) = receive(errand.through, &PATIENCE);
    errand.outcome.status = status;
}

/// # Safety
/// As [`connects`].
unsafe extern "C" fn requests(context: *mut c_void) {
    // SAFETY: `context` is this thread's `Errand`, and its alone for now.
    let errand = unsafe { &mut *context.cast::<Errand>() };
    let mut request = Packet::new(DATA);
    let mut reply = Packet::new(0);
    let mut length = size_of::<Packet>();
    // SAFETY: both messages, the length and the time limit outlive the call.
    errand.outcome.status = unsafe {
        NtAlpcSendWaitReceivePort(
            errand.through,
            ALPC_MSGFLG_SYNC_REQUEST,
            &raw mut request.head,
            null_mut(),
            &raw mut reply.head,
            &raw mut length,
            null_mut(),
            &raw const PATIENCE,
        )
    };
}

/// A thread on an errand. The errand is the thread's until the thread
/// has ended; dropping the `Runner` waits for that and frees the errand.
struct Runner {
    thread: Handle,
    errand: *mut Errand,
}

impl Runner {
    fn start(
        errand: Errand,
        routine: unsafe extern "C" fn(*mut c_void),
    ) -> Result<Self, &'static str> {
        let errand = Box::into_raw(Box::new(errand));
        let mut thread = null_mut();
        // SAFETY: the handle is written to this stack; the routine takes an
        // `Errand`, which stays allocated until the thread has ended.
        let status = unsafe {
            crate::process::exports::PsCreateSystemThread(
                &raw mut thread,
                0x001F_FFFF,
                null_mut(),
                null_mut(),
                null_mut(),
                Some(routine),
                errand.cast(),
            )
        };
        if status != STATUS_SUCCESS {
            // SAFETY: no thread was made, so the errand is still this
            // function's alone.
            drop(unsafe { Box::from_raw(errand) });
            return Err("no thread for the errand");
        }
        Ok(Self {
            thread: Handle::from_raw(thread),
            errand,
        })
    }

    /// What the thread's service returned, once the thread has ended.
    fn end(self) -> (NTSTATUS, Handle) {
        self.join();
        // SAFETY: the thread has ended, so nothing writes the errand, which
        // stays allocated until this `Runner` drops.
        let outcome = unsafe { (*self.errand).outcome };
        (outcome.status, outcome.port)
    }

    fn join(&self) {
        // SAFETY: no time limit is given.
        let _ = unsafe { NtWaitForSingleObject(self.thread, 0, null()) };
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.join();
        let _ = NtClose(self.thread);
        // SAFETY: `start` allocated the errand, and the thread that used it
        // has ended.
        drop(unsafe { Box::from_raw(self.errand) });
    }
}

/// A server's connection port, a client connected to it and the server's
/// communication port for that client.
struct Pair {
    server: Handle,
    client: Handle,
    link: Handle,
}

fn pair(made: &mut Made, leaf: &str) -> Result<Pair, &'static str> {
    let server = create(made, &Name::new(leaf))?;
    let runner = Runner::start(Errand::connect(leaf), connects)?;
    let (status, request) = receive(server, &PATIENCE);
    expect("no connection request arrived", status, STATUS_SUCCESS)?;
    let link = accept(made, server, &request)?;
    let (status, client) = runner.end();
    expect("the client was not connected", status, STATUS_SUCCESS)?;
    Ok(Pair {
        server,
        client: made.keep(client),
        link,
    })
}

/// A port made without `ALPC_PORFLG_WAITABLE_PORT` is always signaled,
/// with nothing queued and with a message queued.
fn wait_plain() -> Result<(), &'static str> {
    let mut made = Made(Vec::new());
    let port = create_unnamed(&mut made, 0)?;
    expect("an empty port is not signaled", wait(port), STATUS_SUCCESS)?;
    let sent = send(port, ALPC_MSGFLG_RELEASE_MESSAGE, &mut Packet::new(DATA));
    expect("no message to the port itself", sent, STATUS_SUCCESS)?;
    expect("a port with a message", wait(port), STATUS_SUCCESS)?;
    expect("the wait took the signal", wait(port), STATUS_SUCCESS)
}

/// A waitable port is a semaphore released once for each message queued:
/// a satisfied wait takes one count and a receive takes none.
fn wait_waitable() -> Result<(), &'static str> {
    let mut made = Made(Vec::new());
    let port = create_unnamed(&mut made, ALPC_PORFLG_WAITABLE_PORT)?;
    expect(
        "an empty waitable port is signaled",
        wait(port),
        STATUS_TIMEOUT,
    )?;
    for _ in 0..2 {
        let sent = send(port, ALPC_MSGFLG_RELEASE_MESSAGE, &mut Packet::new(DATA));
        expect("no message to the port itself", sent, STATUS_SUCCESS)?;
    }
    let (status, first_msg) = receive(port, &NOW);
    expect("the first message is not received", status, STATUS_SUCCESS)?;
    if first_msg.head.Type != (LPC_DATAGRAM | LPC_KERNELMODE_MESSAGE) {
        return Err("kernel-mode datagram did not carry LPC_KERNELMODE_MESSAGE");
    }
    expect("the first message's count", wait(port), STATUS_SUCCESS)?;
    expect(
        "the receive took the second message's count",
        wait(port),
        STATUS_SUCCESS,
    )?;
    expect("a third count for two messages", wait(port), STATUS_TIMEOUT)?;
    let (status, _) = receive(port, &NOW);
    expect("the second message is not received", status, STATUS_SUCCESS)?;

    // A port made by `NtCreateWaitablePort` is such a port: with nothing
    // queued a wait on it does not end at once.
    let mut older = Handle::NULL;
    // SAFETY: the handle is written to this stack; no name.
    let created = unsafe {
        crate::syscall::nt::NtCreateWaitablePort(&raw mut older, core::ptr::null(), 0, 0x100, 0)
    };
    expect("NtCreateWaitablePort", created, STATUS_SUCCESS)?;
    made.0.push(older);
    expect(
        "an empty port of NtCreateWaitablePort is signaled",
        wait(older),
        STATUS_TIMEOUT,
    )
}

/// A receive that finds the queue empty waits, unless the port announces
/// its messages some other way: one that is waitable, or has a completion
/// port, fails the receive at once.
fn receive_empty() -> Result<(), &'static str> {
    /// Too short to matter, long enough to be a wait.
    static BRIEFLY: i64 = -200_000;
    let mut made = Made(Vec::new());
    let plain = create_unnamed(&mut made, 0)?;
    let (status, _) = receive(plain, &BRIEFLY);
    expect("an empty port does not wait", status, STATUS_TIMEOUT)?;

    let waitable = create_unnamed(&mut made, ALPC_PORFLG_WAITABLE_PORT)?;
    let (status, _) = receive(waitable, &BRIEFLY);
    expect("an empty waitable port", status, STATUS_UNSUCCESSFUL)?;
    let sent = send(
        waitable,
        ALPC_MSGFLG_RELEASE_MESSAGE,
        &mut Packet::new(DATA),
    );
    expect("no message to the port itself", sent, STATUS_SUCCESS)?;
    let (status, _) = receive(waitable, &BRIEFLY);
    expect("a waitable port's message", status, STATUS_SUCCESS)?;
    let (status, _) = receive(waitable, &NOW);
    expect("a waitable port emptied", status, STATUS_UNSUCCESSFUL)?;

    let completed = create_unnamed(&mut made, 0)?;
    let completion = completion_port(&mut made)?;
    let status = associate_with(completed, &[to(completion)], ASSOCIATION);
    expect(
        "the completion port is not associated",
        status,
        STATUS_SUCCESS,
    )?;
    let (status, _) = receive(completed, &BRIEFLY);
    expect(
        "an empty port with a completion port",
        status,
        STATUS_UNSUCCESSFUL,
    )?;
    let sent = send(
        completed,
        ALPC_MSGFLG_RELEASE_MESSAGE,
        &mut Packet::new(DATA),
    );
    expect("no message to the port itself", sent, STATUS_SUCCESS)?;
    let (status, _) = receive(completed, &BRIEFLY);
    expect("a message with a completion port", status, STATUS_SUCCESS)?;

    // A kernel port with a registered callback object (`AlpcRegisterCallbackInformation`)
    // is drained non-blockingly (`CoreMessagingK::ServerPorts::DrainPort`): an empty
    // receive returns `STATUS_TIMEOUT` immediately even with a long or absent timeout.
    let cb_port = create_unnamed(&mut made, 0)?;
    let mut cb_obj: *mut crate::executive::callback::Callback = null_mut();
    let cb_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: null_mut(),
        ObjectName: null(),
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    // SAFETY: `cb_obj` and `cb_oa` live on this stack.
    let st = unsafe {
        crate::executive::exports::ExCreateCallback(&raw mut cb_obj, &raw const cb_oa, 1, 1)
    };
    expect("ExCreateCallback", st, STATUS_SUCCESS)?;
    let reg = ALPC_REGISTER_CALLBACK {
        CallbackObject: cb_obj.cast(),
        CallbackContext: null_mut(),
    };
    // SAFETY: `reg` is a live `ALPC_REGISTER_CALLBACK` on this stack.
    let st = unsafe {
        NtAlpcSetInformation(
            cb_port,
            ALPC_REGISTER_CALLBACK_INFORMATION,
            (&raw const reg).cast(),
            size_of::<ALPC_REGISTER_CALLBACK>() as u32,
        )
    };
    // SAFETY: `cb_obj` holds the creation reference from `ExCreateCallback`.
    let _ = unsafe { crate::object::exports::ObfDereferenceObject(cb_obj.cast()) };
    expect("AlpcRegisterCallbackInformation", st, STATUS_SUCCESS)?;

    let t0 = crate::kcore::time::interrupt_time();
    let (status, _) = receive(cb_port, &PATIENCE);
    let elapsed = crate::kcore::time::interrupt_time().saturating_sub(t0);
    expect("an empty callback port", status, STATUS_TIMEOUT)?;
    if elapsed >= 5_000_000 {
        return Err("empty callback port waited instead of returning STATUS_TIMEOUT immediately");
    }
    let sent = send(cb_port, ALPC_MSGFLG_RELEASE_MESSAGE, &mut Packet::new(DATA));
    expect("no message to callback port", sent, STATUS_SUCCESS)?;
    let (status, _) = receive(cb_port, &BRIEFLY);
    expect("a message on a callback port", status, STATUS_SUCCESS)?;
    let mut packet = Packet::new(0);
    let mut length = size_of::<Packet>();
    // SAFETY: `packet` and `length` live on this stack; null timeout tests untimed drain.
    let status = unsafe {
        NtAlpcSendWaitReceivePort(
            cb_port,
            0,
            null_mut(),
            null_mut(),
            &raw mut packet.head,
            &raw mut length,
            null_mut(),
            null(),
        )
    };
    expect("an emptied callback port (untimed)", status, STATUS_TIMEOUT)
}

/// The length of a completion port's association with a port.
const ASSOCIATION: u32 = size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() as u32;

fn completion_port(made: &mut Made) -> Result<Handle, &'static str> {
    let mut completion = Handle::NULL;
    // SAFETY: the handle is written to this stack.
    let status = unsafe { NtCreateIoCompletion(&raw mut completion, 0x001F_0003, null(), 0) };
    expect("no completion port", status, STATUS_SUCCESS)?;
    Ok(made.keep(completion))
}

/// The association of a port with the completion port `completion`.
fn to(completion: Handle) -> ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
    ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: null_mut(),
        CompletionPort: completion.as_raw(),
    }
}

/// Give `port` the association that begins `buffer`, saying it is `length`
/// bytes long.
fn associate_with(
    port: Handle,
    buffer: &[ALPC_PORT_ASSOCIATE_COMPLETION_PORT],
    length: u32,
) -> NTSTATUS {
    assert!(length as usize <= size_of_val(buffer));
    // SAFETY: the buffer is at least as long as the length given.
    unsafe {
        NtAlpcSetInformation(
            port,
            ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            buffer.as_ptr().cast(),
            length,
        )
    }
}

/// A port takes one completion port, in an association of exactly its
/// size, and keeps it: Windows 10 was measured to refuse a second.
fn associate() -> Result<(), &'static str> {
    let mut made = Made(Vec::new());
    let port = create_unnamed(&mut made, 0)?;
    let completion = completion_port(&mut made)?;
    let other = completion_port(&mut made)?;
    let named = [to(completion), to(completion)];

    let status = associate_with(port, &[to(Handle::NULL)], ASSOCIATION);
    expect("no completion port named", status, STATUS_INVALID_PARAMETER)?;
    let status = associate_with(port, &named, ASSOCIATION / 2);
    expect("half an association", status, STATUS_INFO_LENGTH_MISMATCH)?;
    let status = associate_with(port, &named, ASSOCIATION + 8);
    expect(
        "more than an association",
        status,
        STATUS_INFO_LENGTH_MISMATCH,
    )?;
    let status = associate_with(port, &named, ASSOCIATION);
    expect("the first completion port", status, STATUS_SUCCESS)?;
    let status = associate_with(port, &named, ASSOCIATION);
    expect(
        "the same completion port again",
        status,
        STATUS_PORT_ALREADY_SET,
    )?;
    let status = associate_with(port, &[to(other)], ASSOCIATION);
    expect("a second completion port", status, STATUS_PORT_ALREADY_SET)?;

    // The port still has the first: a message is announced there.
    let sent = send(port, ALPC_MSGFLG_RELEASE_MESSAGE, &mut Packet::new(DATA));
    expect("no message to the port itself", sent, STATUS_SUCCESS)?;
    expect("no packet at the first", wait(completion), STATUS_SUCCESS)?;
    expect("a packet at the second", wait(other), STATUS_TIMEOUT)
}

/// A client waiting for its connection to be answered is let go when the
/// server closes the port, told that its request is lost; the port's
/// name went with the last handle.
fn pending_connect() -> Result<(), &'static str> {
    const LEAF: &str = "NkAlpcPendingConnect";
    let mut made = Made(Vec::new());
    let name = Name::new(LEAF);
    let server = create(&mut made, &name)?;
    let runner = Runner::start(Errand::connect(LEAF), connects)?;
    let (status, request) = receive(server, &PATIENCE);
    expect("no connection request arrived", status, STATUS_SUCCESS)?;
    if request.kind() != LPC_CONNECTION_REQUEST {
        return Err("what arrived is not a connection request");
    }
    expect("the port did not close", made.close(server), STATUS_SUCCESS)?;
    let (status, port) = runner.end();
    if status == STATUS_SUCCESS {
        made.keep(port);
    }
    expect(
        "the client waiting to connect was not told its request is lost",
        status,
        STATUS_MESSAGE_LOST,
    )?;
    let (status, port) = connect(&name, &NOW);
    if status == STATUS_SUCCESS {
        made.keep(port);
    }
    expect(
        "the closed port still has its name",
        status,
        STATUS_OBJECT_NAME_NOT_FOUND,
    )
}

/// A client waiting for a reply is let go when the server closes its end
/// of the connection, told that its request is lost; what it sends
/// afterwards finds the port disconnected.
fn pending_request() -> Result<(), &'static str> {
    let mut made = Made(Vec::new());
    let pair = pair(&mut made, "NkAlpcPendingRequest")?;
    let runner = Runner::start(Errand::request(pair.client), requests)?;
    let (status, request) = receive(pair.server, &PATIENCE);
    expect("no request arrived", status, STATUS_SUCCESS)?;
    if request.kind() != LPC_REQUEST {
        return Err("what arrived is not a request");
    }
    if (request.head.Type & LPC_KERNELMODE_MESSAGE) == 0 {
        return Err("kernel-mode request did not carry LPC_KERNELMODE_MESSAGE");
    }
    expect(
        "the server's end did not close",
        made.close(pair.link),
        STATUS_SUCCESS,
    )?;
    let (status, _) = runner.end();
    expect(
        "the client waiting for a reply was not told its request is lost",
        status,
        STATUS_MESSAGE_LOST,
    )?;
    expect(
        "a send to a server that has gone",
        send(
            pair.client,
            ALPC_MSGFLG_RELEASE_MESSAGE,
            &mut Packet::new(DATA),
        ),
        STATUS_PORT_DISCONNECTED,
    )?;
    // Closing a port's last handle while a thread is blocked receiving on it
    // wakes that receiver with `STATUS_PORT_CLOSED`.
    let closing_port = create_unnamed(&mut made, 0)?;
    let recv_runner = Runner::start(Errand::request(closing_port), receives)?;
    // Give the receiver a moment to enter `wait_ready`.
    crate::kcore::wait::delay(-50_000); // 5 ms
    expect(
        "closing port under receive failed",
        made.close(closing_port),
        STATUS_SUCCESS,
    )?;
    let (recv_status, _) = recv_runner.end();
    expect(
        "blocked receive on closed port did not return STATUS_PORT_CLOSED",
        recv_status,
        STATUS_PORT_CLOSED,
    )
}

/// What a client's `ServerSecurityRequirements` ask of a server, as
/// Windows 10 was measured to judge them: the descriptor's DACL has to
/// grant the server's token the right to connect, whatever generic or
/// specific right names it. The server here is the system's token at
/// high integrity, as the measured server was.
fn requirements() -> Result<(), &'static str> {
    use crate::lib::security::token::{SECURITY_MANDATORY_HIGH_RID, Token};
    const MET: &[&str] = &[
        "D:(A;;0x1;;;SY)",
        "D:(A;;0x1;;;WD)",
        "D:(A;;0x1;;;BA)",
        "D:(A;;0x20001;;;SY)",
        "D:(A;;0x1f0001;;;SY)",
        "D:(A;;GA;;;SY)",
        "D:(A;;GR;;;SY)",
        "D:(A;;GW;;;SY)",
        "D:(A;;0xffff;;;SY)",
        "O:LSG:LSD:(A;;0x1;;;SY)",
        "O:LSG:LS",
        "O:SYG:LSD:(A;;0x1;;;S-1-3-4)",
        "D:(A;;0x1;;;SY)S:(ML;;NW;;;LW)",
        "D:(A;;0x1;;;SY)S:(ML;;NW;;;SI)",
    ];
    const UNMET: &[&str] = &[
        "D:(A;;0x1;;;LS)",
        "D:(A;;0x2;;;SY)",
        "D:(A;;0x10000;;;SY)",
        "D:(A;;0x20000;;;SY)",
        "D:(A;;0x1f0000;;;SY)",
        "D:(A;;GX;;;SY)",
        "D:(A;;0xfffe;;;SY)",
        "O:SYG:LSD:(A;;0x1;;;LS)",
        "D:",
        "O:LSG:LSD:",
        "D:(D;;0x1;;;WD)(A;;0x1;;;SY)",
        "D:(D;;0x1;;;BA)(A;;0x1;;;SY)",
    ];
    let judge = |sddl: &str| -> Result<bool, &'static str> {
        let block = crate::lib::security::sddl::parse(sddl).map_err(|_| {
            kprintln!("alpc.connect.requirements: {sddl} does not parse");
            "the SDDL does not parse"
        })?;
        let parts = crate::lib::security::parse_relative(&block).ok_or("no descriptor")?;
        let mut server = Token::system();
        server.set_integrity_level(SECURITY_MANDATORY_HIGH_RID);
        Ok(crate::alpc::server_meets(server, &parts))
    };
    for sddl in MET {
        if !judge(sddl)? {
            kprintln!("alpc.connect.requirements: {sddl} is not met");
            return Err("requirements the server meets are refused");
        }
    }
    for sddl in UNMET {
        if judge(sddl)? {
            kprintln!("alpc.connect.requirements: {sddl} is met");
            return Err("requirements the server does not meet are accepted");
        }
    }

    // Low-integrity server token (measured on Windows 10 19045.2006):
    // `NO_WRITE_UP` and `NO_EXECUTE_UP` permit `PORT_CONNECT` (a read-class
    // right), whereas `NO_READ_UP` against Medium IL denies it.
    {
        let judge_low = |sddl: &str| -> Result<bool, &'static str> {
            let block = crate::lib::security::sddl::parse(sddl).map_err(|_| "low SDDL parse")?;
            let parts = crate::lib::security::parse_relative(&block).ok_or("no low descriptor")?;
            let mut server = Token::system();
            server.set_integrity_level(crate::lib::security::token::SECURITY_MANDATORY_LOW_RID);
            Ok(crate::alpc::server_meets(server, &parts))
        };
        for sddl in [
            "D:(A;;0x1;;;WD)",
            "D:(A;;0x1;;;WD)S:(ML;;NW;;;LW)",
            "D:(A;;0x1;;;WD)S:(ML;;NW;;;ME)",
            "D:(A;;0x1;;;WD)S:(ML;;NW;;;HI)",
            "D:(A;;0x1;;;WD)S:(ML;;NX;;;ME)",
        ] {
            if !judge_low(sddl)? {
                return Err("low-IL server unexpectedly rejected");
            }
        }
        if judge_low("D:(A;;0x1;;;WD)S:(ML;;NR;;;ME)")? {
            return Err("low-IL server accepted despite Medium NO_READ_UP");
        }
    }

    // AppContainer server token (measured on Windows 10 19045.2006):
    // requires BOTH Pass 1 (user/group) and Pass 2 (`AC` or package SID).
    {
        let pkg_sid_raw =
            crate::lib::security::sddl::parse_sid("S-1-15-2-100-200-300-400-500-600-700")
                .map_err(|_| "pkg sid parse")?;
        let pkg_sid = crate::lib::security::Sid::from_vec(pkg_sid_raw).ok_or("pkg sid valid")?;
        let judge_ac = |sddl: &str| -> Result<bool, &'static str> {
            let block = crate::lib::security::sddl::parse(sddl).map_err(|_| "ac SDDL parse")?;
            let parts = crate::lib::security::parse_relative(&block).ok_or("no ac descriptor")?;
            let mut server = Token::system();
            server.is_appcontainer = true;
            server.package_sid = Some(pkg_sid.clone());
            Ok(crate::alpc::server_meets(server, &parts))
        };
        if judge_ac("D:(A;;0x1;;;WD)")? {
            return Err("AppContainer server accepted without AC/package ACE");
        }
        if judge_ac("D:(A;;0x1;;;AC)")? {
            return Err("AppContainer server accepted with AC-only ACE");
        }
        if !judge_ac("D:(A;;0x1;;;WD)(A;;0x1;;;AC)")? {
            return Err("AppContainer server rejected despite WD+AC");
        }
        if !judge_ac("D:(A;;0x1;;;WD)(A;;0x1;;;S-1-15-2-100-200-300-400-500-600-700)")? {
            return Err("AppContainer server rejected despite WD+package SID");
        }
    }

    // End-to-end `NtAlpcConnectPortEx` check against a live server port.
    {
        let pname: Vec<u16> = "\\NkAlpcConnExReqTest".encode_utf16().collect();
        let pus = UNICODE_STRING {
            Length: (pname.len() * 2) as u16,
            MaximumLength: (pname.len() * 2) as u16,
            Buffer: pname.as_ptr().cast_mut(),
        };
        let poa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: null_mut(),
            ObjectName: &raw const pus,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            SecurityDescriptor: null_mut(),
            SecurityQualityOfService: null_mut(),
        };
        let mut srv = Handle::NULL;
        // SAFETY: kernel stack pointers.
        if unsafe { NtAlpcCreatePort(&raw mut srv, &raw const poa, null()) } != STATUS_SUCCESS {
            return Err("NtAlpcCreatePort(ConnExReqTest) failed");
        }
        let sd_ok =
            crate::lib::security::sddl::parse("D:(A;;0x1;;;SY)").map_err(|_| "sd_ok parse")?;
        let sd_bad =
            crate::lib::security::sddl::parse("D:(A;;0x1;;;LS)").map_err(|_| "sd_bad parse")?;
        let mut cli_bad = Handle::NULL;
        // SAFETY: kernel stack pointers; async connect (`flags = 0`).
        let st_bad = unsafe {
            NtAlpcConnectPortEx(
                &raw mut cli_bad,
                &raw const poa,
                null(),
                null(),
                0,
                sd_bad.as_ptr().cast_mut().cast(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            )
        };
        if !cli_bad.is_null() {
            let _ = NtClose(cli_bad);
        }
        let mut cli_ok = Handle::NULL;
        // SAFETY: kernel stack pointers; async connect (`flags = 0`).
        let st_ok = unsafe {
            NtAlpcConnectPortEx(
                &raw mut cli_ok,
                &raw const poa,
                null(),
                null(),
                0,
                sd_ok.as_ptr().cast_mut().cast(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            )
        };
        if !cli_ok.is_null() {
            let _ = NtClose(cli_ok);
        }
        let _ = NtClose(srv);
        if st_bad != STATUS_SERVER_SID_MISMATCH {
            return Err("NtAlpcConnectPortEx did not reject unmet ServerSecurityRequirements");
        }
        if st_ok != STATUS_SUCCESS {
            return Err("NtAlpcConnectPortEx rejected met ServerSecurityRequirements");
        }
    }
    Ok(())
}
