//! The ports hard errors go to: the system's default one
//! (`NtSetDefaultHardErrorPort`, which `csrss.exe` calls) and the exception
//! port of a process.
//!
//! An error is a request the raising thread waits for the answer to, queued
//! on the port as `LPC_ERROR_EVENT`; `crate::lib::executive::harderror` lays out its
//! body and reads the answer, and `executive::harderror` decides which port
//! is asked.

#![forbid(unsafe_code)]

use super::{
    AlpcPort, KernelReplyOutcome, ReadyWake, STATE, WaiterEvent, alpc_err, capture_current_sender,
    current_ids, ref_port, remove_delivered_sender,
};
use crate::lib::alpc::PortKind;
use crate::object::handle::{self, NoAccess};
use crate::object::object::ObRef;
use crate::syscall::capture::{PreviousMode, Requestor};
use alloc::vec::Vec;
use nk_ntabi::alpc::*;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

/// `NtSetDefaultHardErrorPort`: the caller needs `SeTcbPrivilege`, and only
/// the first port is taken. Both are judged before the handle is.
pub(super) fn set_default_port(rq: &Requestor<'_>, port: Handle) -> NtResult {
    rq.require_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE)?;
    if STATE.read().hard_error_port.is_some() {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    let (port, _) = ref_port(rq, port)?;
    let mut st = STATE.lock();
    if st.hard_error_port.is_some() {
        drop(st);
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    st.hard_error_port = Some(port);
    Ok(NtSuccess::SUCCESS)
}

/// The default hard-error port, once there is one.
pub(crate) fn default_port() -> Option<ObRef<AlpcPort>> {
    STATE.read().hard_error_port.clone()
}

/// Whether `pid` is the process that created `port`.
pub(crate) fn is_owner(port: &ObRef<AlpcPort>, pid: usize) -> bool {
    port.owner_pid == pid
}

/// The port behind `port`, to be a process's exception port.
pub(crate) fn reference_port(rq: &Requestor<'_>, port: Handle) -> Result<ObRef<AlpcPort>, NtError> {
    Ok(handle::lookup::<AlpcPort, NoAccess>(port, rq)?.into_inner())
}

/// Tell `port` that it is no longer the exception port of process `pid`.
pub(crate) fn unregistered(port: &ObRef<AlpcPort>, pid: u64) {
    let (caller_pid, caller_tid) = current_ids();
    let wake = {
        let mut st = STATE.lock();
        st.engine
            .notify(port.id, LPC_UNREGISTER_PROCESS, caller_pid, caller_tid, pid)
            .map(|wake| ReadyWake::prepare(&mut st, wake))
    };
    if let Some(wake) = wake {
        wake.fire();
    }
}

/// Send `body` to `port` as `LPC_ERROR_EVENT` and wait, as long as it takes,
/// for its owner's reply, whose body is returned. Neither an alert nor a
/// user APC ends the wait; with `mode` user, the thread's termination does.
///
/// A port that is closed already is `STATUS_PORT_DISCONNECTED`; one closed
/// with the error unanswered, and an error the owner cancels, are
/// `STATUS_LPC_REPLY_LOST`.
pub(crate) fn ask(
    port: &ObRef<AlpcPort>,
    mode: PreviousMode,
    body: &[u8],
) -> Result<Vec<u8>, NtError> {
    let payload = crate::rt::try_clone_slice(body)?;
    let (pid, tid) = current_ids();
    let sender = capture_current_sender();
    let level = sender.effective_level;
    let mut sender = Some(sender);
    let waiter = WaiterEvent::try_new()?;
    let mut waiting = Some(waiter.clone());
    let sent = {
        let mut st = STATE.lock();
        let continued = match st.engine.port_kind(port.id) {
            PortKind::Alpc => LPC_CONTINUATION_REQUIRED,
            PortKind::Lpc => 0,
        };
        st.engine
            .send_message(
                port.id,
                LPC_ERROR_EVENT | continued,
                0,
                pid,
                tid,
                0,
                payload,
                None,
                &mut None,
                true,
                &mut waiting,
                level,
                &mut sender,
            )
            .map(|(info, wake)| (info.msg_id, ReadyWake::prepare(&mut st, wake)))
    };
    drop(sender);
    let (message, wake) = sent.map_err(alpc_err)?;
    wake.fire();

    let waited = waiter.wait_until(None, false, mode);
    if waited != STATUS_SUCCESS {
        let abandoned = STATE.lock().engine.abandon_pending(message);
        drop(abandoned);
        remove_delivered_sender(message.0);
        // An untimed wait ends early only because the thread is to end.
        return Err(
            NtError::try_from(waited).unwrap_or(nk_ntabi::nt_err!(STATUS_THREAD_IS_TERMINATING))
        );
    }
    let answer = STATE.lock().engine.take_reply(message);
    match answer {
        Some(KernelReplyOutcome::Replied(reply)) => Ok(reply.payload),
        _ => Err(nk_ntabi::nt_err!(STATUS_LPC_REPLY_LOST)),
    }
}
