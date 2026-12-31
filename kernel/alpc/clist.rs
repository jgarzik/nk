//! Kernel ALPC completion-list lifecycle and direct-to-user-ring delivery.
//!
//! Backed by PFN-pinned user pages ([`crate::memory::vm::PinnedUserPages`])
//! and the pure protocol engine in [`crate::lib::alpc::completion_list`], keeping this
//! module completely free of `unsafe`.

#![forbid(unsafe_code)]

use super::msg::build_port_message_header;
use super::{KernelMessage, STATE};
use crate::lib::alpc::PortId;
use crate::lib::alpc::completion_list::{
    CL_PAGE_SIZE, CompletionListStorage, init_completion_list, try_post_message, validate_geometry,
};
use crate::memory::vm::{PinnedUserPages, pin_user_pages};
use alloc::vec::Vec;
use core::mem::size_of;
use nk_ntabi::alpc::{
    ALPC_CONTEXT_ATTR, ALPC_MESSAGE_ATTRIBUTES, ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
    ALPC_MESSAGE_TOKEN_ATTRIBUTE, ALPC_PORT_COMPLETION_LIST_INFORMATION, ALPC_TOKEN_ATTR,
    PORT_MESSAGE, alpc_attr_offset, alpc_header_size,
};
use nk_ntabi::status::*;
use nk_ntabi::user::UserVa;
use nk_pod::IntoBytes;

/// Adapter bridging [`PinnedUserPages`] to [`CompletionListStorage`].
struct PinnedClStorage<'a>(&'a PinnedUserPages);

impl CompletionListStorage for PinnedClStorage<'_> {
    fn len_bytes(&self) -> usize {
        self.0.len_bytes()
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> bool {
        self.0.write_bytes(off, src)
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> bool {
        self.0.read_bytes(off, dst)
    }

    fn zero_range(&self, off: usize, len: usize) -> bool {
        self.0.zero_range(off, len)
    }

    fn fill_u32(&self, off: usize, count: usize, val: u32) -> bool {
        self.0.fill_u32(off, count, val)
    }

    fn load_u64(&self, off: usize) -> Option<u64> {
        self.0.load_u64(off)
    }

    fn cas_u64(&self, off: usize, cur: u64, new: u64) -> Option<Result<u64, u64>> {
        self.0.cas_u64(off, cur, new)
    }

    fn load_u32(&self, off: usize) -> Option<u32> {
        self.0.load_u32(off)
    }

    fn cas_u32(&self, off: usize, cur: u32, new: u32) -> Option<Result<u32, u32>> {
        self.0.cas_u32(off, cur, new)
    }

    fn fetch_add_u32(&self, off: usize, delta: u32) -> Option<u32> {
        self.0.fetch_add_u32(off, delta)
    }
}

/// Active completion list bound to a port via
/// `NtAlpcSetInformation(AlpcRegisterCompletionListInformation)` (class 6).
pub(super) struct CompletionList {
    pages: PinnedUserPages,
    total_size: usize,
    concurrency_count: u32,
    attribute_flags: u32,
    pub(super) owner_pid: usize,
    pub(super) rundown: bool,
}

/// Register a completion list on `port_id` (class 6).
pub(super) fn register_completion_list(
    port_id: PortId,
    info: ALPC_PORT_COMPLETION_LIST_INFORMATION,
) -> NtResult {
    let total_size = info.Size as usize;
    let base_va = info.Buffer.addr() as u64;
    if info.Buffer.is_null()
        || (base_va & ((CL_PAGE_SIZE as u64) - 1)) != 0
        || !validate_geometry(total_size)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }

    // Require an associated IOCP and no pre-existing completion list before
    // pinning pages.
    {
        let st = STATE.read();
        if st.engine.port_iocp(port_id).is_none() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let Some(meta) = st.engine.port_meta(port_id) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
        };
        if meta.completion_list.is_some() {
            return Err(nk_ntabi::nt_err!(STATUS_PORT_ALREADY_SET));
        }
    }

    // Pin user pages and initialize the Windows 10 header/list/bitmap outside `STATE`.
    let pages = pin_user_pages(base_va, total_size, true)?;
    init_completion_list(&PinnedClStorage(&pages), total_size, info.AttributeFlags)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;

    let cl = crate::rt::try_box(CompletionList {
        pages,
        total_size,
        concurrency_count: info.ConcurrencyCount.max(1),
        attribute_flags: info.AttributeFlags,
        owner_pid: crate::process::process::current_pid(),
        rundown: false,
    })?;

    // Publish under `STATE`, dropping any rejected `CompletionList` outside `STATE`.
    let mut rejected: Option<alloc::boxed::Box<CompletionList>> = None;
    let (install_res, drain_wake) = {
        let mut st = STATE.lock();
        if st.engine.port_iocp(port_id).is_none() {
            rejected = Some(cl);
            (Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)), None)
        } else if let Some(meta) = st.engine.port_meta_mut(port_id) {
            if meta.completion_list.is_some() {
                rejected = Some(cl);
                (Err(nk_ntabi::nt_err!(STATUS_PORT_ALREADY_SET)), None)
            } else {
                meta.completion_list = Some(cl);
                let wake = (st.engine.inbox_len(port_id) > 0).then(|| {
                    let iocp = st.engine.port_iocp(port_id).cloned();
                    super::ReadyWake::prepare(
                        &mut st,
                        super::KernelWake {
                            port: Some(port_id),
                            iocp,
                            callback: None,
                            waiter: None,
                        },
                    )
                });
                (Ok(()), wake)
            }
        } else {
            rejected = Some(cl);
            (Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE)), None)
        }
    };
    drop(rejected);
    install_res?;
    if let Some(rw) = drain_wake {
        rw.fire();
    }
    Ok(NtSuccess::SUCCESS)
}

/// Unregister any completion list bound to `port_id` (class 7).
///
/// Matches Windows 10 19045.2006: succeeds even when the port has no
/// registered completion list, and drops pinned pages outside `STATE`.
pub(super) fn unregister_completion_list(port_id: PortId) -> NtResult {
    let removed = {
        let mut st = STATE.lock();
        let Some(meta) = st.engine.port_meta_mut(port_id) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
        };
        meta.completion_list.take()
    };
    drop(removed);
    Ok(NtSuccess::SUCCESS)
}

/// Adjust `ConcurrencyCount` on `port_id`'s completion list (class 8).
pub(super) fn adjust_concurrency_count(port_id: PortId, count: u32) -> NtResult {
    if count == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut st = STATE.lock();
    let Some(meta) = st.engine.port_meta_mut(port_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    let Some(cl) = meta.completion_list.as_mut() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    cl.concurrency_count = count;
    Ok(NtSuccess::SUCCESS)
}

/// Put `port_id`'s completion list into rundown so subsequent deliveries stop
/// using it (class 10).
pub(super) fn rundown_completion_list(port_id: PortId) -> NtResult {
    let mut st = STATE.lock();
    let Some(meta) = st.engine.port_meta_mut(port_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    let Some(cl) = meta.completion_list.as_mut() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    cl.rundown = true;
    Ok(NtSuccess::SUCCESS)
}

/// Return whether `msg` is eligible for direct completion-list delivery
/// (i.e., `cl` is not in rundown and `msg` carries no cross-process views or
/// handles requiring receiver-context mapping).
pub(super) fn can_deliver_front(cl: &CompletionList, msg: &KernelMessage) -> bool {
    !cl.rundown && msg.view.is_none() && msg.handle.is_none() && msg.extra_handles.is_empty()
}

/// Attempt to serialize `msg` (plus its requested completion-list attributes)
/// directly into `cl`'s pinned ring/data buffer.
///
/// `sender_token_ids` carries the pre-captured `(token_id, auth_id, mod_id)`
/// when the sender attached `ALPC_MESSAGE_SECURITY_ATTRIBUTE` (needed because
/// `msg.sender` is installed into `DELIVERED_SENDERS` before ring publish).
pub(super) fn try_deliver_front(
    cl: &CompletionList,
    msg: &KernelMessage,
    sender_token_ids: Option<(u64, u64, u64)>,
) -> bool {
    if !can_deliver_front(cl, msg) {
        return false;
    }
    let Some(needed) = size_of::<PORT_MESSAGE>().checked_add(msg.payload.len()) else {
        return false;
    };
    let Ok(hdr) = build_port_message_header(msg, needed) else {
        return false;
    };
    let mut msg_bytes = Vec::new();
    if msg_bytes.try_reserve_exact(needed).is_err() {
        return false;
    }
    msg_bytes.extend_from_slice(hdr.as_bytes());
    msg_bytes.extend_from_slice(&msg.payload);

    let alloc = cl.attribute_flags;
    let attr_len = alpc_header_size(alloc);
    let mut attr_bytes = Vec::new();
    if attr_bytes.try_reserve_exact(attr_len).is_err() {
        return false;
    }
    attr_bytes.resize(attr_len, 0);

    let mut valid = 0u32;
    if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
        let ca = ALPC_CONTEXT_ATTR {
            PortContext: UserVa::from_usize(msg.port_context),
            MessageContext: UserVa::from_usize(msg.message_context),
            Sequence: msg.sequence,
            MessageId: msg.id.0,
            CallbackId: u32::try_from(msg.callback_id).unwrap_or(u32::MAX),
            _pad: 0,
        };
        let ca_bytes = ca.as_bytes();
        if let Some(dst) = attr_bytes.get_mut(off..off + ca_bytes.len()) {
            dst.copy_from_slice(ca_bytes);
            valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        }
    }

    if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_TOKEN_ATTRIBUTE)
        && let Some((tok_id, auth_id, mod_id)) = sender_token_ids
    {
        let ta = ALPC_TOKEN_ATTR {
            TokenId: tok_id.cast_signed(),
            AuthenticationId: auth_id.cast_signed(),
            ModifiedId: mod_id.cast_signed(),
        };
        let ta_bytes = ta.as_bytes();
        if let Some(dst) = attr_bytes.get_mut(off..off + ta_bytes.len()) {
            dst.copy_from_slice(ta_bytes);
            valid |= ALPC_MESSAGE_TOKEN_ATTRIBUTE;
        }
    }

    let attr_hdr = ALPC_MESSAGE_ATTRIBUTES {
        AllocatedAttributes: alloc,
        ValidAttributes: valid,
    };
    let ah_bytes = attr_hdr.as_bytes();
    if let Some(dst) = attr_bytes.get_mut(..ah_bytes.len()) {
        dst.copy_from_slice(ah_bytes);
    }

    let cb_u32 = u32::try_from(msg.callback_id).unwrap_or(u32::MAX);
    try_post_message(
        &PinnedClStorage(&cl.pages),
        cl.total_size,
        alloc,
        &msg_bytes,
        &attr_bytes,
        msg.id.0,
        cb_u32,
    )
    .is_ok()
}
