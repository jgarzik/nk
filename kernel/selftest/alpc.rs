//! ALPC ports through the services user mode calls, held to what
//! Windows 10 does (`doc/design/alpc.md`).
//!
//! The services run here with kernel previous mode: no access check is
//! made and the handles are the system process's.

use crate::syscall::nt::{
    NtAlpcCreatePort, NtAlpcSendWaitReceivePort, NtClose, NtWaitForSingleObject,
};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::ptr::{null, null_mut};
use nk_bootinfo::BootInfo;
use nk_ntabi::alpc::{
    ALPC_MSGFLG_RELEASE_MESSAGE, ALPC_PORFLG_WAITABLE_PORT, ALPC_PORT_ATTRIBUTES, PORT_MESSAGE,
};
use nk_ntabi::ob::Handle;
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS, STATUS_TIMEOUT};
use nk_ntabi::user::CLIENT_ID;

static GROUP: Group = Group {
    names: &["alpc.wait.plain", "alpc.wait.waitable"],
    run,
    manual: false,
};

fn run(r: &mut Report, _: &BootInfo) {
    r.check("alpc.wait.plain", wait_plain);
    r.check("alpc.wait.waitable", wait_waitable);
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];

/// Bytes of data a test message carries.
const DATA: usize = 8;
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
    let (status, _) = receive(port, &NOW);
    expect("the first message is not received", status, STATUS_SUCCESS)?;
    expect("the first message's count", wait(port), STATUS_SUCCESS)?;
    expect(
        "the receive took the second message's count",
        wait(port),
        STATUS_SUCCESS,
    )?;
    expect("a third count for two messages", wait(port), STATUS_TIMEOUT)?;
    let (status, _) = receive(port, &NOW);
    expect("the second message is not received", status, STATUS_SUCCESS)
}
