//! WMI's record of the devices registered as data providers, the
//! registration requests it owes them, and the check of what a driver
//! answers such a request with.
//!
//! A device registers
//! ([`IoWMIRegistrationControl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiregistrationcontrol))
//! and is then asked, from a worker thread, which data blocks it has.
//! [`Registry`] is the bookkeeping: who is registered under which
//! provider id, which requests wait to be sent, and whether a worker is
//! sending. The kernel wraps it in a lock and does the sending.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use alloc::vec::Vec;

/// A device registered with WMI.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Provider {
    device: usize,
    id: u32,
    /// No more requests are to be sent to it (`WMIREG_ACTION_BLOCK_IRPS`).
    blocked: bool,
    /// A worker is sending it a request now.
    busy: bool,
    /// It is being deregistered, and has no provider id any more.
    leaving: bool,
    /// The data blocks its last good registration named.
    guids: Vec<[u8; 16]>,
}

/// A registration request to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    pub device: usize,
    /// The device asked for its registration to be read again
    /// (`WMIREG_ACTION_UPDATE_GUIDS`), which the request states.
    pub update: bool,
}

/// What registering a device did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registered {
    /// It is registered already.
    Exists,
    /// It is registered now, and a request waits to be sent to it.
    /// `start` says a worker must be started to send it: none is at
    /// work.
    New { id: u32, start: bool },
}

/// What deregistering a device did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deregistered {
    /// It was not registered.
    Absent,
    /// A request is on its way to it: it has lost its provider id and
    /// its waiting requests, and is to be deregistered again when the
    /// request has come back.
    Busy,
    /// It is gone.
    Removed,
}

pub struct Registry {
    providers: Vec<Provider>,
    work: Vec<Work>,
    /// A worker is sending, or has been started to.
    working: bool,
    /// Next provider id to hand out (starts at 2, wrapping past 0 and 1).
    next_id: u32,
}

impl Registry {
    pub const fn new() -> Self {
        Self {
            providers: Vec::new(),
            work: Vec::new(),
            working: false,
            next_id: 2,
        }
    }

    fn find(&mut self, device: usize) -> Option<&mut Provider> {
        self.providers.iter_mut().find(|p| p.device == device)
    }

    /// Queue a request; whether a worker must be started for it.
    fn queue(&mut self, work: Work) -> bool {
        self.work.push(work);
        !core::mem::replace(&mut self.working, true)
    }

    /// Register `device`. Provider ids count up from 2, as Windows'
    /// do, and are never given out twice.
    pub fn register(&mut self, device: usize) -> Registered {
        if self.find(device).is_some() {
            return Registered::Exists;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id < 2 {
            self.next_id = 2;
        }
        self.providers.push(Provider {
            device,
            id,
            blocked: false,
            busy: false,
            leaving: false,
            guids: Vec::new(),
        });
        let start = self.queue(Work {
            device,
            update: false,
        });
        Registered::New { id, start }
    }

    /// Have `device` asked for its registration again. `None` if it is
    /// not registered; else whether a worker must be started.
    pub fn update(&mut self, device: usize) -> Option<bool> {
        self.find(device).filter(|p| !p.leaving)?;
        Some(self.queue(Work {
            device,
            update: true,
        }))
    }

    /// Send `device` no more requests. `false` if it is not registered.
    pub fn block(&mut self, device: usize) -> bool {
        self.find(device)
            .filter(|p| !p.leaving)
            .map(|p| p.blocked = true)
            .is_some()
    }

    /// The provider id of `device`: zero if it is not registered, or is
    /// being deregistered.
    pub fn provider_id(&self, device: usize) -> u32 {
        self.providers
            .iter()
            .find(|p| p.device == device && !p.leaving)
            .map_or(0, |p| p.id)
    }

    /// The next request for the worker to send, its device marked as
    /// being sent to; requests for a blocked device are dropped. `None`
    /// when nothing waits: the worker is then done, and the next
    /// request starts another.
    pub fn next_work(&mut self) -> Option<Work> {
        while !self.work.is_empty() {
            let work = self.work.remove(0);
            if let Some(provider) = self.find(work.device)
                && !provider.blocked
            {
                provider.busy = true;
                return Some(work);
            }
        }
        self.work.shrink_to_fit();
        self.working = false;
        None
    }

    /// `device` answered a registration request with these data
    /// blocks: they are the ones it registers now.
    pub fn set_guids(&mut self, device: usize, guids: Vec<[u8; 16]>) {
        if let Some(provider) = self.find(device).filter(|p| !p.leaving) {
            provider.guids = guids;
        }
    }

    /// Whether a registered device's registration names the data block
    /// `guid`.
    pub fn registers(&self, guid: &[u8; 16]) -> bool {
        self.providers
            .iter()
            .any(|p| !p.leaving && p.guids.contains(guid))
    }

    /// Every active, unblocked provider `(device, provider_id)` whose
    /// registration names the data block `guid`.
    pub fn providers_for(&self, guid: &[u8; 16]) -> Vec<(usize, u32)> {
        self.providers
            .iter()
            .filter(|p| !p.leaving && !p.blocked && p.guids.contains(guid))
            .map(|p| (p.device, p.id))
            .collect()
    }

    /// The request to `device` has come back.
    pub fn work_done(&mut self, device: usize) {
        if let Some(provider) = self.find(device) {
            provider.busy = false;
        }
    }

    /// Deregister `device`: drop the requests waiting for it and, unless
    /// one is on its way to it now, forget it.
    pub fn deregister(&mut self, device: usize) -> Deregistered {
        let Some(provider) = self.find(device) else {
            return Deregistered::Absent;
        };
        provider.leaving = true;
        let busy = provider.busy;
        self.work.retain(|work| work.device != device);
        if busy {
            return Deregistered::Busy;
        }
        self.providers.retain(|p| p.device != device);
        // Empty lists hold no memory, so leak checks see none.
        self.providers.shrink_to_fit();
        self.work.shrink_to_fit();
        Deregistered::Removed
    }
}

/// Minimum input buffer length (`HandleCount: u32, Action: u32, Handles[1]`)
/// and safety cap for `IOCTL_WMI_RECEIVE_NOTIFICATIONS` (`0x228144`).
pub const WMI_RECEIVE_MIN_IN: usize = 16;
pub const WMI_RECEIVE_MAX_HANDLES: usize = 1024;
/// Maximum open `WmiGuid` event blocks tracked simultaneously by
/// [`NotificationHub`] (caps kernel memory held by event consumers).
pub const MAX_OPEN_EVENT_BLOCKS: usize = 512;
/// Maximum queued WMI events retained per open `WmiGuid` event block.
pub const MAX_QUEUED_EVENTS_PER_BLOCK: usize = 16;
/// Maximum WMI event payload size buffered for user-mode notification delivery
/// (matches Windows' default 64 KiB WMI `MaxEventSize`).
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Validation error from [`parse_receive_notifications_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveParseError {
    InvalidDeviceRequest,
    InvalidParameter,
    InsufficientResources,
}

/// Parse a `WMIRECEIVENOTIFICATION` input buffer (`wmiumkm.h`) for
/// `IOCTL_WMI_RECEIVE_NOTIFICATIONS` (`0x228144`), matching Windows 10
/// 19045.2006 validation:
/// - `in_len < 16` or `out_len < 56` (`WNODE_TOO_SMALL_SIZE`) ->
///   `InvalidDeviceRequest` (`STATUS_INVALID_DEVICE_REQUEST`).
/// - `HandleCount == 0` with `in_len >= 16` is valid (pends cancelably).
/// - `in_len < 8 + 8 * HandleCount` -> `InvalidDeviceRequest`.
pub fn parse_receive_notifications_input(
    buf: &[u8],
    out_len: usize,
) -> Result<Vec<u64>, ReceiveParseError> {
    if buf.len() < WMI_RECEIVE_MIN_IN || out_len < WNODE_TOO_SMALL_SIZE {
        return Err(ReceiveParseError::InvalidDeviceRequest);
    }
    let Some(count_u32) = u32_at(buf, 0) else {
        return Err(ReceiveParseError::InvalidDeviceRequest);
    };
    let count = count_u32 as usize;
    if count > WMI_RECEIVE_MAX_HANDLES {
        return Err(ReceiveParseError::InvalidParameter);
    }
    let Some(needed) = count.checked_mul(8).and_then(|n| n.checked_add(8)) else {
        return Err(ReceiveParseError::InvalidParameter);
    };
    if buf.len() < needed {
        return Err(ReceiveParseError::InvalidDeviceRequest);
    }
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(count)
        .map_err(|_| ReceiveParseError::InsufficientResources)?;
    for i in 0..count {
        let Some(off) = i.checked_mul(8).and_then(|n| n.checked_add(8)) else {
            return Err(ReceiveParseError::InvalidParameter);
        };
        let Some(end) = off.checked_add(8) else {
            return Err(ReceiveParseError::InvalidParameter);
        };
        let Some(raw) = buf.get(off..end).and_then(|s| s.first_chunk::<8>()) else {
            return Err(ReceiveParseError::InvalidDeviceRequest);
        };
        handles.push(u64::from_le_bytes(*raw));
    }
    Ok(handles)
}

/// Payload delivered to a user-mode `IOCTL_WMI_RECEIVE_NOTIFICATIONS` caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationDelivery {
    /// Complete event WNODE fitting in the caller's output buffer.
    Event(Vec<u8>),
    /// Event exceeded `out_len`; caller receives 56-byte `WNODE_TOO_SMALL` and
    /// the event stays queued for the caller's resized retry.
    TooSmall {
        guid: [u8; 16],
        provider_id: u32,
        size_needed: u32,
    },
}

/// Outcome of [`NotificationHub::publish_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    /// Claimed pending IRPs ready for completion outside the hub lock.
    pub completions: Vec<(usize, NotificationDelivery)>,
    /// True if an open consumer for the event's GUID could neither wake a
    /// waiter nor buffer the event due to allocation failure.
    pub oom: bool,
}

/// Result of registering an open `WmiGuid` event block in [`NotificationHub`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterBlockOutcome {
    /// True if the block is registered (already present or newly added).
    pub registered: bool,
    /// True if this block transitioned the GUID's active consumer count `0 -> 1`
    /// (caller should send `IRP_MN_ENABLE_EVENTS` to providers of this GUID).
    pub first_for_guid: bool,
}

struct QueuedEvent {
    provider_id: u32,
    payload: Vec<u8>,
}

struct OpenEventBlock {
    block_addr: usize,
    guid: [u8; 16],
    events: Vec<QueuedEvent>,
}

struct PendingWaiter {
    irp: usize,
    file_object: usize,
    out_len: usize,
    watched_blocks: Vec<usize>,
}

/// Pure in-memory hub pairing open `WmiGuid` event blocks, buffered WMI event
/// payloads, and pending `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRPs.
pub struct NotificationHub {
    blocks: Vec<OpenEventBlock>,
    waiters: Vec<PendingWaiter>,
}

impl NotificationHub {
    pub const fn new() -> Self {
        Self {
            blocks: Vec::new(),
            waiters: Vec::new(),
        }
    }

    /// Number of currently registered open `WmiGuid` event blocks.
    #[cfg(any(test, feature = "selftest"))]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Whether at least one open `WmiGuid` event consumer is currently watching `guid`.
    pub fn has_consumers(&self, guid: &[u8; 16]) -> bool {
        self.blocks.iter().any(|b| &b.guid == guid)
    }

    /// Track an open `WmiGuid` event block so events fired before or during
    /// `IOCTL_WMI_RECEIVE_NOTIFICATIONS` are buffered for it.
    pub fn register_block(&mut self, block_addr: usize, guid: [u8; 16]) -> RegisterBlockOutcome {
        if self.blocks.iter().any(|b| b.block_addr == block_addr) {
            return RegisterBlockOutcome {
                registered: true,
                first_for_guid: false,
            };
        }
        if self.blocks.len() >= MAX_OPEN_EVENT_BLOCKS || self.blocks.try_reserve(1).is_err() {
            return RegisterBlockOutcome {
                registered: false,
                first_for_guid: false,
            };
        }
        let first_for_guid = !self.has_consumers(&guid);
        self.blocks.push(OpenEventBlock {
            block_addr,
            guid,
            events: Vec::new(),
        });
        RegisterBlockOutcome {
            registered: true,
            first_for_guid,
        }
    }

    /// Check if any watched `WmiGuid` block already has a queued event.
    ///
    /// If the front event fits in `out_len`, pops and returns it; if it exceeds
    /// `out_len`, leaves it queued so the caller's resized retry receives it and
    /// returns [`NotificationDelivery::TooSmall`].
    pub fn try_dequeue_for(
        &mut self,
        watched_blocks: &[usize],
        out_len: usize,
    ) -> Option<NotificationDelivery> {
        for &addr in watched_blocks {
            let Some(block) = self.blocks.iter_mut().find(|b| b.block_addr == addr) else {
                continue;
            };
            let Some(front) = block.events.first() else {
                continue;
            };
            if front.payload.len() <= out_len {
                let ev = block.events.remove(0);
                if block.events.is_empty() {
                    block.events.shrink_to_fit();
                }
                return Some(NotificationDelivery::Event(ev.payload));
            }
            let size_needed = u32::try_from(front.payload.len()).unwrap_or(u32::MAX);
            return Some(NotificationDelivery::TooSmall {
                guid: block.guid,
                provider_id: front.provider_id,
                size_needed,
            });
        }
        None
    }

    /// Queue a pended `IOCTL_WMI_RECEIVE_NOTIFICATIONS` IRP.
    pub fn enqueue_waiter(
        &mut self,
        irp: usize,
        file_object: usize,
        out_len: usize,
        watched_blocks: Vec<usize>,
    ) -> bool {
        if self.waiters.try_reserve(1).is_err() {
            return false;
        }
        self.waiters.push(PendingWaiter {
            irp,
            file_object,
            out_len,
            watched_blocks,
        });
        true
    }

    /// Remove a pending waiter by IRP address (e.g. from its cancel routine).
    pub fn remove_waiter(&mut self, irp: usize) -> bool {
        let Some(pos) = self.waiters.iter().position(|w| w.irp == irp) else {
            return false;
        };
        let _ = self.waiters.remove(pos);
        if self.waiters.is_empty() {
            self.waiters.shrink_to_fit();
        }
        true
    }

    /// Claim and remove all pending waiters belonging to `file_object` for
    /// `IRP_MJ_CLEANUP`. `claim` must atomically clear the IRP's cancel routine;
    /// capacity in the returned vector is reserved *before* removing and
    /// claiming each waiter so low memory can never orphan a claimed IRP.
    pub fn drain_file_waiters(
        &mut self,
        file_object: usize,
        claim: impl FnMut(usize) -> bool,
    ) -> Vec<usize> {
        self.drain_file_waiters_with(file_object, claim, |v| v.try_reserve(1).is_ok())
    }

    fn drain_file_waiters_with(
        &mut self,
        file_object: usize,
        mut claim: impl FnMut(usize) -> bool,
        mut reserve: impl FnMut(&mut Vec<usize>) -> bool,
    ) -> Vec<usize> {
        let mut owned = Vec::new();
        let mut i = 0;
        while i < self.waiters.len() {
            if let Some(w) = self.waiters.get(i)
                && w.file_object == file_object
            {
                if !reserve(&mut owned) {
                    // Leave remaining waiters armed and queued rather than
                    // clearing a cancel routine we cannot return to complete.
                    break;
                }
                let removed = self.waiters.remove(i);
                if claim(removed.irp) {
                    owned.push(removed.irp);
                }
            } else {
                i = i.saturating_add(1);
            }
        }
        if self.waiters.is_empty() {
            self.waiters.shrink_to_fit();
        }
        owned
    }

    /// Claim and remove all pending waiters watching `block_addr` when its last
    /// handle closes (Windows completes them with `STATUS_INVALID_HANDLE`).
    /// Capacity is reserved before removing and claiming each waiter so low
    /// memory can never orphan a claimed IRP.
    pub fn on_block_closed(
        &mut self,
        block_addr: usize,
        claim: impl FnMut(usize) -> bool,
    ) -> Vec<usize> {
        self.on_block_closed_with(block_addr, claim, |v| v.try_reserve(1).is_ok())
    }

    fn on_block_closed_with(
        &mut self,
        block_addr: usize,
        mut claim: impl FnMut(usize) -> bool,
        mut reserve: impl FnMut(&mut Vec<usize>) -> bool,
    ) -> Vec<usize> {
        let mut owned = Vec::new();
        let mut i = 0;
        while i < self.waiters.len() {
            if let Some(w) = self.waiters.get(i)
                && w.watched_blocks.contains(&block_addr)
            {
                if !reserve(&mut owned) {
                    break;
                }
                let removed = self.waiters.remove(i);
                if claim(removed.irp) {
                    owned.push(removed.irp);
                }
            } else {
                i = i.saturating_add(1);
            }
        }
        if self.waiters.is_empty() {
            self.waiters.shrink_to_fit();
        }
        owned
    }

    /// Unregister a deleted `WmiGuid` block, dropping any buffered events and
    /// releasing residual capacity so leak checks stay zero.
    ///
    /// Returns `(woken_irps, disabled_guid)` where `disabled_guid` is `Some(guid)`
    /// if this removal transitioned `guid`'s active consumer count `1 -> 0`
    /// (caller should send `IRP_MN_DISABLE_EVENTS` to providers of `guid`).
    pub fn remove_block(
        &mut self,
        block_addr: usize,
        claim: impl FnMut(usize) -> bool,
    ) -> (Vec<usize>, Option<[u8; 16]>) {
        let woken = self.on_block_closed(block_addr, claim);
        let removed_guid = self
            .blocks
            .iter()
            .find(|b| b.block_addr == block_addr)
            .map(|b| b.guid);
        self.blocks.retain(|b| b.block_addr != block_addr);
        if self.blocks.is_empty() {
            self.blocks.shrink_to_fit();
        }
        let disabled_guid = removed_guid.filter(|g| !self.has_consumers(g));
        (woken, disabled_guid)
    }

    /// Publish a kernel WMI event (`IoWMIWriteEvent`) to every open event block
    /// matching `guid`.
    ///
    /// For each matching block, reserves completion-list and payload-copy
    /// storage *before* removing or claiming a waiter so allocation failure
    /// never clears a cancel routine on an IRP that cannot be completed.
    pub fn publish_event(
        &mut self,
        guid: [u8; 16],
        provider_id: u32,
        payload: &[u8],
        claim: impl FnMut(usize) -> bool,
    ) -> PublishOutcome {
        self.publish_event_with(
            guid,
            provider_id,
            payload,
            claim,
            |v| v.try_reserve(1).is_ok(),
            |bytes| {
                let mut copy = Vec::new();
                copy.try_reserve_exact(bytes.len()).ok()?;
                copy.extend_from_slice(bytes);
                Some(copy)
            },
        )
    }

    fn publish_event_with(
        &mut self,
        guid: [u8; 16],
        provider_id: u32,
        payload: &[u8],
        mut claim: impl FnMut(usize) -> bool,
        mut reserve_completion: impl FnMut(&mut Vec<(usize, NotificationDelivery)>) -> bool,
        mut alloc_payload: impl FnMut(&[u8]) -> Option<Vec<u8>>,
    ) -> PublishOutcome {
        if payload.len() < WNODE_HEADER_SIZE || payload.len() > MAX_EVENT_PAYLOAD_BYTES {
            return PublishOutcome {
                completions: Vec::new(),
                oom: false,
            };
        }
        let mut completions = Vec::new();
        let mut oom = false;
        let size_needed = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        for block in &mut self.blocks {
            if block.guid != guid {
                continue;
            }
            let addr = block.block_addr;
            let mut delivered = false;
            let mut i = 0;
            while i < self.waiters.len() {
                let Some(waiter_out_len) = self
                    .waiters
                    .get(i)
                    .filter(|w| w.watched_blocks.contains(&addr))
                    .map(|w| w.out_len)
                else {
                    i = i.saturating_add(1);
                    continue;
                };
                // Reserve all output memory BEFORE removing the waiter and
                // BEFORE calling `claim(irp)` (which clears the cancel routine).
                if !reserve_completion(&mut completions) {
                    oom = true;
                    break;
                }
                let delivery = if payload.len() <= waiter_out_len {
                    let Some(copy) = alloc_payload(payload) else {
                        oom = true;
                        break;
                    };
                    NotificationDelivery::Event(copy)
                } else {
                    NotificationDelivery::TooSmall {
                        guid,
                        provider_id,
                        size_needed,
                    }
                };
                let waiter = self.waiters.remove(i);
                if !claim(waiter.irp) {
                    // Cancel routine won this IRP; keep looking for a live waiter.
                    continue;
                }
                if matches!(delivery, NotificationDelivery::TooSmall { .. })
                    && !Self::buffer_on_block(block, provider_id, payload)
                {
                    oom = true;
                }
                completions.push((waiter.irp, delivery));
                delivered = true;
                break;
            }
            if !delivered && !Self::buffer_on_block(block, provider_id, payload) {
                oom = true;
            }
        }
        if self.waiters.is_empty() {
            self.waiters.shrink_to_fit();
        }
        PublishOutcome { completions, oom }
    }

    fn buffer_on_block(block: &mut OpenEventBlock, provider_id: u32, payload: &[u8]) -> bool {
        if block.events.len() >= MAX_QUEUED_EVENTS_PER_BLOCK {
            let _ = block.events.remove(0);
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(payload.len()).is_err() || block.events.try_reserve(1).is_err() {
            return false;
        }
        copy.extend_from_slice(payload);
        block.events.push(QueuedEvent {
            provider_id,
            payload: copy,
        });
        true
    }
}

/// Fixed WMI WNODE structure sizes and flags (`wmistr.h`).
pub const WNODE_HEADER_SIZE: usize = 0x30;
pub const WNODE_TOO_SMALL_SIZE: usize = 0x38;
pub const WNODE_ALL_DATA_HEADER_SIZE: usize = 0x48;
pub const WNODE_EVENT_REFERENCE_MIN_SIZE: usize = 0x48;
pub const WNODE_FLAG_ALL_DATA: u32 = 0x0000_0001;
pub const WNODE_FLAG_EVENT_ITEM: u32 = 0x0000_0008;
pub const WNODE_FLAG_TOO_SMALL: u32 = 0x0000_0020;
pub const WNODE_FLAG_STATIC_INSTANCE_NAMES: u32 = 0x0000_0080;
pub const WNODE_FLAG_PDO_INSTANCE_NAMES: u32 = 0x0000_0400;
pub const WNODE_FLAG_EVENT_REFERENCE: u32 = 0x0000_2000;

/// Target selector inside a [`WNODE_EVENT_REFERENCE`] (`wmistr.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventReferenceTarget {
    /// Static/PDO instance index (`TargetInstanceIndex` at `+0x44`).
    InstanceIndex(u32),
    /// Dynamic counted UTF-16LE instance name (`TargetInstanceName` at `+0x44`).
    InstanceName(Vec<u16>),
}

/// Parsed `WNODE_EVENT_REFERENCE` payload (`wmistr.h`) awaiting `PASSIVE_LEVEL`
/// `IRP_MN_QUERY_SINGLE_INSTANCE` resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReference {
    pub event_guid: [u8; 16],
    pub provider_id: u32,
    pub target_guid: [u8; 16],
    pub target_data_size: u32,
    pub target: EventReferenceTarget,
}

/// Parse a `WNODE_EVENT_REFERENCE` (`Flags & WNODE_FLAG_EVENT_REFERENCE != 0`,
/// WDK `wmistr.h`). Returns `None` if malformed or truncated.
pub fn parse_event_reference(payload: &[u8]) -> Option<EventReference> {
    if payload.len() < WNODE_EVENT_REFERENCE_MIN_SIZE {
        return None;
    }
    let flags = u32_at(payload, 0x2C)?;
    if flags & WNODE_FLAG_EVENT_REFERENCE == 0 {
        return None;
    }
    let provider_id = u32_at(payload, 0x04)?;
    let event_guid: [u8; 16] = payload.get(0x18..0x28)?.try_into().ok()?;
    let target_guid: [u8; 16] = payload.get(0x30..0x40)?.try_into().ok()?;
    let target_data_size = u32_at(payload, 0x40)?;
    let target = if flags & (WNODE_FLAG_STATIC_INSTANCE_NAMES | WNODE_FLAG_PDO_INSTANCE_NAMES) != 0
    {
        EventReferenceTarget::InstanceIndex(u32_at(payload, 0x44)?)
    } else {
        let &[b0, b1] = payload.get(0x44..0x46)?.first_chunk::<2>()?;
        let byte_len = usize::from(u16::from_le_bytes([b0, b1]));
        if byte_len & 1 != 0 {
            return None;
        }
        let name_end = 0x46usize.checked_add(byte_len)?;
        let raw_name = payload.get(0x46..name_end)?;
        let mut units = Vec::new();
        units.try_reserve_exact(byte_len / 2).ok()?;
        for &chunk in raw_name.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes(chunk));
        }
        while units.last() == Some(&0) {
            let _ = units.pop();
        }
        EventReferenceTarget::InstanceName(units)
    };
    Some(EventReference {
        event_guid,
        provider_id,
        target_guid,
        target_data_size,
        target,
    })
}

/// Populate `OffsetInstanceNameOffsets` and counted UTF-16LE NUL-terminated
/// `<instance_base>_<k>` names on a `WNODE_ALL_DATA` reply whose provider left
/// naming to WMI (`WNODE_FLAG_PDO_INSTANCE_NAMES` set and
/// `OffsetInstanceNameOffsets == 0`), matching Windows 10 19045.2006.
pub fn append_pdo_instance_names(wnode: &[u8], instance_base: &str) -> Option<Vec<u8>> {
    const MAX_INSTANCES: usize = 4096;
    if wnode.len() < WNODE_ALL_DATA_HEADER_SIZE {
        return None;
    }
    let flags = u32_at(wnode, 0x2C)?;
    let inst_count = u32_at(wnode, 0x34)? as usize;
    let name_off_tbl = u32_at(wnode, 0x38)?;
    if flags & WNODE_FLAG_PDO_INSTANCE_NAMES == 0
        || name_off_tbl != 0
        || inst_count == 0
        || instance_base.is_empty()
    {
        let mut copy = Vec::new();
        copy.try_reserve_exact(wnode.len()).ok()?;
        copy.extend_from_slice(wnode);
        return Some(copy);
    }
    if inst_count > MAX_INSTANCES {
        return None;
    }
    let tbl_off = wnode.len().checked_add(3)? & !3;
    let tbl_bytes = inst_count.checked_mul(4)?;
    let strings_start = tbl_off.checked_add(tbl_bytes)?;

    let mut offsets = Vec::new();
    offsets.try_reserve_exact(inst_count).ok()?;
    let mut strings = Vec::new();
    let mut cur_off = strings_start;
    for k in 0..inst_count {
        let off_u32 = u32::try_from(cur_off).ok()?;
        offsets.push(off_u32);
        let name = alloc::format!("{instance_base}_{k}");
        let utf16_units = name.encode_utf16().count();
        let byte_len = utf16_units
            .checked_add(1)?
            .checked_mul(2)
            .and_then(|n| u16::try_from(n).ok())?;
        let entry_bytes = 2usize.checked_add(usize::from(byte_len))?;
        strings.try_reserve(entry_bytes).ok()?;
        strings.extend_from_slice(&byte_len.to_le_bytes());
        for u in name.encode_utf16() {
            strings.extend_from_slice(&u.to_le_bytes());
        }
        strings.extend_from_slice(&0u16.to_le_bytes());
        cur_off = cur_off.checked_add(entry_bytes)?;
    }

    let total = strings_start.checked_add(strings.len())?;
    let total_u32 = u32::try_from(total).ok()?;
    let tbl_off_u32 = u32::try_from(tbl_off).ok()?;
    let new_flags = (flags & !WNODE_FLAG_PDO_INSTANCE_NAMES) | WNODE_FLAG_STATIC_INSTANCE_NAMES;

    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    out.extend_from_slice(wnode);
    out.resize(tbl_off, 0);
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&strings);
    out.get_mut(0x00..0x04)?
        .copy_from_slice(&total_u32.to_le_bytes());
    out.get_mut(0x2C..0x30)?
        .copy_from_slice(&new_flags.to_le_bytes());
    out.get_mut(0x38..0x3C)?
        .copy_from_slice(&tbl_off_u32.to_le_bytes());
    Some(out)
}

/// Chain one or more `WNODE_ALL_DATA` provider replies into a single buffer
/// using 8-byte aligned `WNODE_HEADER.Linkage` offsets (`0` on the final node).
pub fn chain_wnode_all_data(nodes: &[Vec<u8>]) -> Option<Vec<u8>> {
    if nodes.is_empty() {
        return None;
    }
    let mut total = 0usize;
    for (idx, node) in nodes.iter().enumerate() {
        if node.len() < WNODE_ALL_DATA_HEADER_SIZE {
            return None;
        }
        let step = if idx.saturating_add(1) < nodes.len() {
            node.len().checked_add(7)? & !7
        } else {
            node.len()
        };
        total = total.checked_add(step)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    for (idx, node) in nodes.iter().enumerate() {
        let start = out.len();
        out.extend_from_slice(node);
        let linkage = if idx.saturating_add(1) < nodes.len() {
            let aligned = node.len().checked_add(7)? & !7;
            out.resize(start.checked_add(aligned)?, 0);
            u32::try_from(aligned).ok()?
        } else {
            0u32
        };
        let link_end = start.checked_add(0x2C)?;
        out.get_mut(start.checked_add(0x28)?..link_end)?
            .copy_from_slice(&linkage.to_le_bytes());
    }
    Some(out)
}

/// Parse an `IOCTL_WMI_QUERY_ALL_DATA` (`0x224000`) input `WNODE_HEADER`,
/// verifying `WNODE_FLAG_ALL_DATA` is set and returning the caller's
/// `KernelHandle` (`WNODE_HEADER` offset `0x10`).
pub fn parse_query_all_data_input(buf: &[u8]) -> Option<u64> {
    if buf.len() < WNODE_HEADER_SIZE {
        return None;
    }
    let flags = u32_at(buf, 0x2C)?;
    if flags & WNODE_FLAG_ALL_DATA == 0 {
        return None;
    }
    let handle_bytes = buf.get(0x10..0x18)?;
    Some(u64::from_le_bytes(handle_bytes.try_into().ok()?))
}

/// Encode a 56-byte `WNODE_TOO_SMALL` reply (`wmistr.h`), matching Windows 10
/// 19045.2006 (`BufferSize = 0x38`, `Flags = WNODE_FLAG_TOO_SMALL`,
/// `SizeNeeded` at `0x30`, `Retrying = 1` at `0x34`).
pub fn encode_wnode_too_small(
    guid: &[u8; 16],
    provider_id: u32,
    size_needed: u32,
) -> [u8; WNODE_TOO_SMALL_SIZE] {
    let mut out = [0u8; WNODE_TOO_SMALL_SIZE];
    out[0x00..0x04].copy_from_slice(&(WNODE_TOO_SMALL_SIZE as u32).to_le_bytes());
    out[0x04..0x08].copy_from_slice(&provider_id.to_le_bytes());
    out[0x18..0x28].copy_from_slice(guid);
    out[0x2C..0x30].copy_from_slice(&WNODE_FLAG_TOO_SMALL.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&size_needed.to_le_bytes());
    out[0x34] = 1;
    out
}

/// `WMIREG_FLAG_INSTANCE_PDO`: a data block's instances are named after
/// a physical device object, which the entry points to.
pub const WMIREG_FLAG_INSTANCE_PDO: u32 = 0x20;
/// `WMIREG_FLAG_REMOVE_GUID`: the entry takes the data block away.
pub const WMIREG_FLAG_REMOVE_GUID: u32 = 0x0001_0000;

/// Sizes and offsets of `WMIREGINFOW` and of the `WMIREGGUIDW` entries
/// that follow it.
const HEADER: usize = 0x18;
const ENTRY: usize = 0x20;
const ENTRY_FLAGS: usize = 0x10;
const ENTRY_PDO: usize = 0x18;

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// Whether a counted string lies inside `bytes` at `offset`; zero means
/// there is none, which is allowed.
fn string_fits(bytes: &[u8], offset: usize) -> bool {
    if offset == 0 {
        return true;
    }
    if offset & 1 != 0 {
        return false;
    }
    let Some(len_end) = offset.checked_add(2) else {
        return false;
    };
    let Some(&[b0, b1]) = bytes
        .get(offset..len_end)
        .and_then(|s| s.first_chunk::<2>())
    else {
        return false;
    };
    let Some(str_end) = len_end.checked_add(usize::from(u16::from_le_bytes([b0, b1]))) else {
        return false;
    };
    str_end <= bytes.len()
}

/// Validate a driver's `WMIREGINFOW` chain in a single pass, returning both
/// the non-null physical device objects referenced for WMI (when `extended` is
/// true) and the registered (non-removed) GUIDs.
pub fn parse_registration(reply: &[u8], extended: bool) -> Option<(Vec<u64>, Vec<[u8; 16]>)> {
    let entries = guid_entries(reply)?;
    let mut pdos = Vec::new();
    let mut guids = Vec::new();
    for entry in entries {
        let flags = u32_at(entry, ENTRY_FLAGS)?;
        if extended && flags & WMIREG_FLAG_INSTANCE_PDO != 0 {
            let pdo_end = ENTRY_PDO.checked_add(8)?;
            let pdo = entry.get(ENTRY_PDO..pdo_end)?;
            let addr = u64::from_le_bytes(pdo.try_into().ok()?);
            if addr != 0 {
                pdos.try_reserve(1).ok()?;
                pdos.push(addr);
            }
        }
        if flags & WMIREG_FLAG_REMOVE_GUID == 0 {
            guids.try_reserve(1).ok()?;
            guids.push(entry.get(..16)?.try_into().ok()?);
        }
    }
    Some((pdos, guids))
}

/// Check a driver's answer to a registration request, `reply` being the
/// bytes it reported as written, by Windows' rules: each `WMIREGINFOW`
/// of the chain states a size within the reply, its strings and its
/// GUID entries lie inside that `WMIREGINFOW`. `None` for an answer that
/// breaks them.
///
/// For a good answer, the non-null physical device objects its GUID entries
/// point to. A driver answering `IRP_MN_REGINFO_EX` (`extended`) has
/// referenced each for WMI, which owes the references back; answering
/// the older request it has not, and the list is empty.
#[cfg(test)]
pub fn registration_pdos(reply: &[u8], extended: bool) -> Option<Vec<u64>> {
    parse_registration(reply, extended).map(|(pdos, _)| pdos)
}

/// The data blocks a driver's answer to a registration request
/// registers: the GUID of each entry that does not take its block
/// away. `None` for an answer that breaks Windows' rules
/// ([`registration_pdos`]).
#[cfg(test)]
pub fn registration_guids(reply: &[u8]) -> Option<Vec<[u8; 16]>> {
    parse_registration(reply, false).map(|(_, guids)| guids)
}

/// The GUID entries of every `WMIREGINFOW` of a good answer, in order.
fn guid_entries(reply: &[u8]) -> Option<Vec<&[u8]>> {
    let mut entries = Vec::new();
    let mut at = 0usize;
    loop {
        let rem = reply.get(at..)?;
        let size = u32_at(rem, 0)? as usize;
        let next = u32_at(rem, 4)? as usize;
        let registry_path = u32_at(rem, 8)? as usize;
        let mof_resource = u32_at(rem, 12)? as usize;
        let guids = u32_at(rem, 16)? as usize;
        if size < HEADER {
            return None;
        }
        let info = rem.get(..size)?;
        if !string_fits(info, registry_path)
            || !string_fits(info, mof_resource)
            || guids.checked_mul(ENTRY)?.checked_add(HEADER)? > size
        {
            return None;
        }
        for index in 0..guids {
            let entry = index.checked_mul(ENTRY)?.checked_add(HEADER)?;
            let end = entry.checked_add(ENTRY)?;
            entries.try_reserve(1).ok()?;
            entries.push(info.get(entry..end)?);
        }
        if next == 0 {
            return Some(entries);
        }
        if next < HEADER {
            return None;
        }
        // A chain goes strictly forward by at least one header, so it ends linearly.
        at = at.checked_add(next)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: usize = 0x1000;
    const B: usize = 0x2000;

    #[test]
    fn a_device_registers_once_and_gets_an_id_of_its_own() {
        let mut wmi = Registry::new();
        assert_eq!(wmi.provider_id(A), 0);
        assert_eq!(wmi.register(A), Registered::New { id: 2, start: true });
        assert_eq!(wmi.register(A), Registered::Exists);
        // A worker has been started: the second request needs none.
        assert_eq!(
            wmi.register(B),
            Registered::New {
                id: 3,
                start: false
            }
        );
        assert_eq!((wmi.provider_id(A), wmi.provider_id(B)), (2, 3));
    }

    #[test]
    fn requests_are_sent_in_order_and_the_worker_ends_when_none_is_left() {
        let mut wmi = Registry::new();
        wmi.register(A);
        wmi.register(B);
        assert_eq!(wmi.update(A), Some(false));
        let sent: Vec<Work> = core::iter::from_fn(|| {
            let work = wmi.next_work()?;
            wmi.work_done(work.device);
            Some(work)
        })
        .collect();
        assert_eq!(
            sent,
            [
                Work {
                    device: A,
                    update: false
                },
                Work {
                    device: B,
                    update: false
                },
                Work {
                    device: A,
                    update: true
                },
            ]
        );
        // The worker is done: the next request starts one.
        assert_eq!(wmi.update(B), Some(true));
    }

    #[test]
    fn only_a_registered_device_can_be_updated_or_blocked() {
        let mut wmi = Registry::new();
        assert_eq!(wmi.update(A), None);
        assert!(!wmi.block(A));
        assert_eq!(wmi.deregister(A), Deregistered::Absent);
    }

    #[test]
    fn a_blocked_device_is_sent_nothing_more() {
        let mut wmi = Registry::new();
        wmi.register(A);
        wmi.register(B);
        assert!(wmi.block(A));
        assert_eq!(
            wmi.next_work(),
            Some(Work {
                device: B,
                update: false
            })
        );
        wmi.work_done(B);
        assert_eq!(wmi.update(A), Some(false));
        assert_eq!(wmi.next_work(), None);
        // It stays registered.
        assert_eq!(wmi.provider_id(A), 2);
    }

    #[test]
    fn deregistering_drops_what_waits_for_the_device() {
        let mut wmi = Registry::new();
        wmi.register(A);
        wmi.register(B);
        assert_eq!(wmi.deregister(A), Deregistered::Removed);
        assert_eq!(wmi.provider_id(A), 0);
        assert_eq!(wmi.next_work().map(|w| w.device), Some(B));
        wmi.work_done(B);
        assert_eq!(wmi.next_work(), None);
        // Registered again, it is a new provider.
        assert!(matches!(wmi.register(A), Registered::New { id: 4, .. }));
    }

    #[test]
    fn a_device_being_sent_to_is_deregistered_when_the_request_is_back() {
        let mut wmi = Registry::new();
        wmi.register(A);
        wmi.update(A);
        assert_eq!(wmi.next_work().map(|w| w.device), Some(A));
        assert_eq!(wmi.deregister(A), Deregistered::Busy);
        // Meanwhile it has no id, is still there, and gets nothing more.
        assert_eq!(wmi.provider_id(A), 0);
        assert_eq!(wmi.register(A), Registered::Exists);
        assert_eq!(wmi.update(A), None);
        assert!(!wmi.block(A));
        assert_eq!(wmi.deregister(A), Deregistered::Busy);
        wmi.work_done(A);
        assert_eq!(wmi.next_work(), None);
        assert_eq!(wmi.deregister(A), Deregistered::Removed);
        assert_eq!(wmi.deregister(A), Deregistered::Absent);
    }

    /// A `WMIREGINFOW` of `size` stated bytes with `guids` entries, in
    /// a buffer just large enough.
    fn info(size: u32, next: u32, guids: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER + guids as usize * ENTRY];
        bytes[0..4].copy_from_slice(&size.to_le_bytes());
        bytes[4..8].copy_from_slice(&next.to_le_bytes());
        bytes[16..20].copy_from_slice(&guids.to_le_bytes());
        bytes
    }

    fn with_pdo(mut bytes: Vec<u8>, at: usize, index: usize, pdo: u64) -> Vec<u8> {
        let entry = at + HEADER + index * ENTRY;
        bytes[entry + ENTRY_FLAGS..entry + ENTRY_FLAGS + 4]
            .copy_from_slice(&WMIREG_FLAG_INSTANCE_PDO.to_le_bytes());
        bytes[entry + ENTRY_PDO..entry + ENTRY_PDO + 8].copy_from_slice(&pdo.to_le_bytes());
        bytes
    }

    #[test]
    fn a_registration_with_no_guids_is_the_smallest_good_answer() {
        assert_eq!(registration_pdos(&info(0x18, 0, 0), true), Some(vec![]));
        // Shorter than the structure is no answer.
        assert_eq!(registration_pdos(&info(0x18, 0, 0)[..0x17], true), None);
        assert_eq!(registration_pdos(&[], true), None);
    }

    #[test]
    fn the_stated_size_and_the_entries_must_lie_in_the_reply() {
        assert_eq!(registration_pdos(&info(0x19, 0, 0), true), None);
        let two = info(0x58, 0, 2);
        assert_eq!(registration_pdos(&two, true), Some(vec![]));
        assert_eq!(registration_pdos(&two[..0x57], true), None);
        // A count far beyond the reply.
        let mut many = info(0x18, 0, 0);
        many[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(registration_pdos(&many, true), None);
    }

    #[test]
    fn strings_must_be_aligned_and_inside() {
        let mut bytes = info(0x20, 0, 0);
        bytes.extend_from_slice(&[4, 0, b'a', 0, b'b', 0, 0, 0]);
        let registry = |offset: u32, bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            bytes[8..12].copy_from_slice(&offset.to_le_bytes());
            registration_pdos(&bytes, true)
        };
        assert_eq!(registry(0x18, &bytes), Some(vec![]));
        assert_eq!(registry(0x19, &bytes), None);
        // Its characters run past the end.
        assert_eq!(registry(0x1C, &bytes), None);
        assert_eq!(registry(0x100, &bytes), None);
        // The MOF resource name is held to the same.
        let mut mof = bytes.clone();
        mof[12..16].copy_from_slice(&0x19u32.to_le_bytes());
        assert_eq!(registration_pdos(&mof, true), None);
    }

    #[test]
    fn a_registration_names_its_data_blocks() {
        let mut reply = info(0x78, 0, 3);
        for (index, flags) in [(0usize, 0u32), (1, WMIREG_FLAG_REMOVE_GUID), (2, 0x20)] {
            let entry = HEADER + index * ENTRY;
            reply[entry..entry + 16].copy_from_slice(&[index as u8 + 1; 16]);
            reply[entry + ENTRY_FLAGS..][..4].copy_from_slice(&flags.to_le_bytes());
        }
        assert_eq!(registration_guids(&reply), Some(vec![[1; 16], [3; 16]]));
        assert_eq!(registration_guids(&reply[..0x77]), None);
        assert_eq!(registration_guids(&info(0x18, 0, 0)), Some(vec![]));

        let mut registry = Registry::new();
        registry.register(A);
        assert!(!registry.registers(&[1; 16]));
        registry.set_guids(A, vec![[1; 16], [3; 16]]);
        registry.set_guids(B, vec![[9; 16]]);
        assert!(registry.registers(&[1; 16]) && registry.registers(&[3; 16]));
        assert!(!registry.registers(&[2; 16]) && !registry.registers(&[9; 16]));
        // A new answer replaces the old one's blocks.
        registry.set_guids(A, vec![[2; 16]]);
        assert!(registry.registers(&[2; 16]) && !registry.registers(&[1; 16]));
        // With the device, its blocks go.
        registry.next_work();
        registry.work_done(A);
        assert_eq!(registry.deregister(A), Deregistered::Removed);
        assert!(!registry.registers(&[2; 16]));
    }

    #[test]
    fn an_extended_answer_hands_over_its_device_references() {
        let reply = with_pdo(with_pdo(info(0x78, 0, 3), 0, 0, 0xAAAA), 0, 2, 0xBBBB);
        assert_eq!(registration_pdos(&reply, true), Some(vec![0xAAAA, 0xBBBB]));
        // The older request's answer names the devices without
        // references.
        assert_eq!(registration_pdos(&reply, false), Some(vec![]));
    }

    #[test]
    fn a_chain_of_registrations_is_followed_forward() {
        let mut reply = with_pdo(info(0x38, 0x38, 1), 0, 0, 0xAAAA);
        let second = with_pdo(info(0x38, 0, 1), 0, 0, 0xBBBB);
        reply.extend_from_slice(&second);
        assert_eq!(registration_pdos(&reply, true), Some(vec![0xAAAA, 0xBBBB]));
        // A link that leads outside the reply.
        let mut broken = reply.clone();
        broken[4..8].copy_from_slice(&0x100u32.to_le_bytes());
        assert_eq!(registration_pdos(&broken, true), None);
    }

    #[test]
    fn providers_for_lists_registered_devices_for_guid() {
        let mut registry = Registry::new();
        let id_a = match registry.register(A) {
            Registered::New { id, .. } => id,
            Registered::Exists => panic!("expected new registration"),
        };
        let id_b = match registry.register(B) {
            Registered::New { id, .. } => id,
            Registered::Exists => panic!("expected new registration"),
        };
        registry.set_guids(A, vec![[1; 16], [2; 16]]);
        registry.set_guids(B, vec![[2; 16]]);
        assert_eq!(registry.providers_for(&[1; 16]), vec![(A, id_a)]);
        assert_eq!(registry.providers_for(&[2; 16]), vec![(A, id_a), (B, id_b)]);
        assert!(registry.providers_for(&[3; 16]).is_empty());
    }

    #[test]
    fn malformed_sizes_overlapping_next_and_null_pdos_are_handled() {
        // BufferSize < HEADER is rejected.
        let mut tiny = info(0x38, 0, 1);
        tiny[0..4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_registration(&tiny, true), None);

        // NextWmiRegInfo < HEADER (overlapping chain) is rejected.
        let mut overlap = info(0x38, 1, 1);
        overlap.resize(0x80, 0);
        assert_eq!(parse_registration(&overlap, true), None);

        // GUIDs extending past `size` (even if within `reply.len()`) are rejected.
        let mut oversize = info(0x38, 0, 2);
        oversize.resize(0x80, 0);
        oversize[0..4].copy_from_slice(&0x38u32.to_le_bytes());
        assert_eq!(parse_registration(&oversize, true), None);

        // Null PDO pointer with WMIREG_FLAG_INSTANCE_PDO is filtered out (never adopted).
        let null_pdo = with_pdo(info(0x38, 0, 1), 0, 0, 0);
        let (pdos, guids) = parse_registration(&null_pdo, true).unwrap();
        assert!(pdos.is_empty());
        assert_eq!(guids.len(), 1);
    }

    #[test]
    fn query_all_data_input_and_wnode_too_small_roundtrip() {
        assert_eq!(parse_query_all_data_input(&[0u8; 40]), None);
        let mut hdr = [0u8; WNODE_HEADER_SIZE];
        assert_eq!(parse_query_all_data_input(&hdr), None);
        hdr[0x10..0x18].copy_from_slice(&0x1234u64.to_le_bytes());
        hdr[0x2C..0x30].copy_from_slice(&WNODE_FLAG_ALL_DATA.to_le_bytes());
        assert_eq!(parse_query_all_data_input(&hdr), Some(0x1234));

        let guid = [7u8; 16];
        let small = encode_wnode_too_small(&guid, 9, 384);
        assert_eq!(u32::from_le_bytes(small[0..4].try_into().unwrap()), 56);
        assert_eq!(u32::from_le_bytes(small[4..8].try_into().unwrap()), 9);
        assert_eq!(&small[0x18..0x28], &guid);
        assert_eq!(
            u32::from_le_bytes(small[0x2C..0x30].try_into().unwrap()),
            WNODE_FLAG_TOO_SMALL
        );
        assert_eq!(
            u32::from_le_bytes(small[0x30..0x34].try_into().unwrap()),
            384
        );
        assert_eq!(small[0x34], 1);
    }

    #[test]
    fn receive_notifications_parsing_and_hub_lifecycle() {
        assert_eq!(
            parse_receive_notifications_input(&[0u8; 8], 56),
            Err(ReceiveParseError::InvalidDeviceRequest)
        );
        assert_eq!(
            parse_receive_notifications_input(&[0u8; 16], 48),
            Err(ReceiveParseError::InvalidDeviceRequest)
        );
        assert_eq!(
            parse_receive_notifications_input(&[0u8; 16], 56),
            Ok(vec![])
        );
        let mut bad_len = [0u8; 16];
        bad_len[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_receive_notifications_input(&bad_len, 56),
            Err(ReceiveParseError::InvalidDeviceRequest)
        );
        let mut too_many = [0u8; 16];
        too_many[0..4].copy_from_slice(&((WMI_RECEIVE_MAX_HANDLES as u32) + 1).to_le_bytes());
        assert_eq!(
            parse_receive_notifications_input(&too_many, 56),
            Err(ReceiveParseError::InvalidParameter)
        );
        let mut ok_buf = [0u8; 24];
        ok_buf[0..4].copy_from_slice(&2u32.to_le_bytes());
        ok_buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        ok_buf[8..16].copy_from_slice(&0x100u64.to_le_bytes());
        ok_buf[16..24].copy_from_slice(&0x200u64.to_le_bytes());
        assert_eq!(
            parse_receive_notifications_input(&ok_buf, 56),
            Ok(vec![0x100, 0x200])
        );

        let mut hub = NotificationHub::new();
        let guid = [0xAB; 16];
        assert_eq!(
            hub.register_block(0x1000, guid),
            RegisterBlockOutcome {
                registered: true,
                first_for_guid: true,
            }
        );
        assert_eq!(
            hub.register_block(0x1000, guid),
            RegisterBlockOutcome {
                registered: true,
                first_for_guid: false,
            }
        );
        assert!(hub.has_consumers(&guid));

        let ev = vec![0x55u8; 80];
        assert!(
            hub.publish_event(guid, 7, &ev, |_| true)
                .completions
                .is_empty()
        );
        assert_eq!(
            hub.try_dequeue_for(&[0x1000], 56),
            Some(NotificationDelivery::TooSmall {
                guid,
                provider_id: 7,
                size_needed: 80,
            })
        );
        assert_eq!(
            hub.try_dequeue_for(&[0x1000], 128),
            Some(NotificationDelivery::Event(ev.clone()))
        );
        assert_eq!(hub.try_dequeue_for(&[0x1000], 128), None);

        assert!(hub.enqueue_waiter(0xAAA, 0xF1, 128, vec![0x1000]));
        assert!(hub.enqueue_waiter(0xBBB, 0xF1, 56, vec![0x1000]));
        let woken = hub.publish_event(guid, 9, &ev, |irp| irp != 0xAAA);
        assert!(!woken.oom);
        assert_eq!(
            woken.completions,
            vec![(
                0xBBB,
                NotificationDelivery::TooSmall {
                    guid,
                    provider_id: 9,
                    size_needed: 80,
                }
            )]
        );
        assert_eq!(
            hub.try_dequeue_for(&[0x1000], 128),
            Some(NotificationDelivery::Event(ev.clone()))
        );

        assert!(hub.enqueue_waiter(0xCCC, 0xF1, 128, vec![0x1000]));
        assert_eq!(
            hub.publish_event(guid, 9, &ev, |_| true).completions,
            vec![(0xCCC, NotificationDelivery::Event(ev.clone()))]
        );

        assert!(hub.enqueue_waiter(0xDDD, 0xF1, 56, vec![0x1000]));
        assert!(hub.remove_waiter(0xDDD));
        assert!(!hub.remove_waiter(0xDDD));

        assert!(hub.enqueue_waiter(0xEEE, 0xF2, 56, vec![0x1000]));
        assert!(hub.enqueue_waiter(0xEEF, 0xF3, 56, vec![0x1000]));
        assert_eq!(hub.drain_file_waiters(0xF2, |_| true), vec![0xEEE]);
        // Non-matching file waiter stays queued; unclaimed waiter is dropped without returning.
        assert!(hub.drain_file_waiters(0xF3, |_| false).is_empty());

        let other_guid = [0xCD; 16];
        assert_eq!(
            hub.register_block(0x2000, other_guid),
            RegisterBlockOutcome {
                registered: true,
                first_for_guid: true,
            }
        );
        assert_eq!(hub.block_count(), 2);
        assert_eq!(hub.try_dequeue_for(&[0x9999, 0x2000], 128), None);
        assert!(hub.enqueue_waiter(0xFFE, 0xF1, 128, vec![0x2000]));
        assert!(hub.enqueue_waiter(0xFFF, 0xF1, 128, vec![0x1000]));
        // Publishing for `guid` skips the `other_guid` block and non-matching `0xFFE` waiter.
        assert_eq!(
            hub.publish_event(guid, 2, &ev, |_| true).completions,
            vec![(0xFFF, NotificationDelivery::Event(ev.clone()))]
        );
        // Closing `0x1000` leaves `0xFFE` (watching `0x2000`) intact.
        assert!(hub.on_block_closed(0x1000, |_| true).is_empty());
        assert_eq!(hub.on_block_closed(0x2000, |_| true), vec![0xFFE]);
        assert!(hub.enqueue_waiter(0xFFD, 0xF1, 56, vec![0x2000]));
        assert!(hub.on_block_closed(0x2000, |_| false).is_empty());

        for _ in 0..(MAX_QUEUED_EVENTS_PER_BLOCK + 3) {
            let _ = hub.publish_event(guid, 1, &ev, |_| true);
        }
        assert_eq!(hub.remove_block(0x1000, |_| true), (vec![], Some(guid)));
        assert_eq!(
            hub.remove_block(0x2000, |_| true),
            (vec![], Some(other_guid))
        );
        assert!(!hub.has_consumers(&guid));
        assert_eq!(hub.block_count(), 0);
        assert!(
            hub.publish_event(guid, 1, &[0u8; 8], |_| true)
                .completions
                .is_empty()
        );
        assert!(
            hub.publish_event(guid, 1, &vec![0u8; MAX_EVENT_PAYLOAD_BYTES + 1], |_| true)
                .completions
                .is_empty()
        );
    }

    #[test]
    fn low_memory_never_orphans_claimed_irps_and_enforces_block_cap() {
        let mut hub = NotificationHub::new();
        let guid = [0x42; 16];
        for i in 0..MAX_OPEN_EVENT_BLOCKS {
            let r = hub.register_block(0x1000 + i * 8, guid);
            assert!(r.registered && r.first_for_guid == (i == 0));
        }
        // Cap rejects excess registrations without disturbing existing blocks.
        assert_eq!(
            hub.register_block(0x9999_0000, guid),
            RegisterBlockOutcome {
                registered: false,
                first_for_guid: false,
            }
        );
        assert_eq!(hub.block_count(), MAX_OPEN_EVENT_BLOCKS);
        for i in 1..MAX_OPEN_EVENT_BLOCKS {
            assert_eq!(hub.remove_block(0x1000 + i * 8, |_| true), (vec![], None));
        }
        assert_eq!(hub.block_count(), 1);

        let ev = vec![0x77u8; 80];
        assert!(hub.enqueue_waiter(0xC001, 0xF1, 128, vec![0x1000]));

        // 1) Reservation failure on completions vec must NOT claim or remove the waiter.
        let claimed = core::cell::Cell::new(0usize);
        let mut count_claim = |_: usize| {
            claimed.set(claimed.get() + 1);
            true
        };
        let r1 = hub.publish_event_with(
            guid,
            1,
            &ev,
            &mut count_claim,
            |_| false,
            |b| Some(b.to_vec()),
        );
        assert!(r1.oom && r1.completions.is_empty() && claimed.get() == 0);

        // 2) Payload allocation failure must NOT claim or remove the waiter.
        let r2 = hub.publish_event_with(
            guid,
            1,
            &ev,
            &mut count_claim,
            |v| v.try_reserve(1).is_ok(),
            |_| None,
        );
        assert!(r2.oom && r2.completions.is_empty() && claimed.get() == 0);

        // 3) Reservation failure in drain_file_waiters / on_block_closed must NOT claim.
        assert!(
            hub.drain_file_waiters_with(0xF1, &mut count_claim, |_| false)
                .is_empty()
        );
        assert!(
            hub.on_block_closed_with(0x1000, &mut count_claim, |_| false)
                .is_empty()
        );
        assert_eq!(claimed.get(), 0);

        // Waiter is still intact and cleanly drainable once memory recovers.
        assert_eq!(hub.drain_file_waiters(0xF1, &mut count_claim), vec![0xC001]);
        assert_eq!(claimed.get(), 1);
    }

    #[test]
    fn pdo_instance_names_chaining_and_event_reference_parsing() {
        // 1) PDO instance name appending matches Win10 layout.
        assert_eq!(append_pdo_instance_names(&[0u8; 32], "DEV\\0"), None);
        let mut node1 = vec![0u8; 0x48 + 4]; // 76 bytes (4-byte aligned, not 8-byte aligned)
        let node1_len = node1.len() as u32;
        node1[0x00..0x04].copy_from_slice(&node1_len.to_le_bytes());
        node1[0x2C..0x30]
            .copy_from_slice(&(WNODE_FLAG_ALL_DATA | WNODE_FLAG_PDO_INSTANCE_NAMES).to_le_bytes());
        node1[0x34..0x38].copy_from_slice(&2u32.to_le_bytes()); // InstanceCount = 2
        let named = append_pdo_instance_names(&node1, "ROOT\\DISK\\0").unwrap();
        let flags = u32::from_le_bytes(named[0x2C..0x30].try_into().unwrap());
        assert_eq!(flags & WNODE_FLAG_PDO_INSTANCE_NAMES, 0);
        assert_ne!(flags & WNODE_FLAG_STATIC_INSTANCE_NAMES, 0);
        let tbl_off = u32::from_le_bytes(named[0x38..0x3C].try_into().unwrap()) as usize;
        assert_eq!(tbl_off, 76);
        let off0 = u32::from_le_bytes(named[tbl_off..tbl_off + 4].try_into().unwrap()) as usize;
        let off1 = u32::from_le_bytes(named[tbl_off + 4..tbl_off + 8].try_into().unwrap()) as usize;
        let len0 = u16::from_le_bytes(named[off0..off0 + 2].try_into().unwrap()) as usize;
        let len1 = u16::from_le_bytes(named[off1..off1 + 2].try_into().unwrap()) as usize;
        let expected0: Vec<u16> = "ROOT\\DISK\\0_0\0".encode_utf16().collect();
        let expected1: Vec<u16> = "ROOT\\DISK\\0_1\0".encode_utf16().collect();
        assert_eq!(len0, expected0.len() * 2);
        assert_eq!(len1, expected1.len() * 2);
        assert_eq!(
            u32::from_le_bytes(named[0x00..0x04].try_into().unwrap()) as usize,
            named.len()
        );
        // Without PDO flag (or empty base), node is returned unmodified.
        assert_eq!(
            append_pdo_instance_names(&named, "ROOT\\DISK\\0").unwrap(),
            named
        );
        // Excessive InstanceCount (> 4096) is rejected.
        let mut huge_cnt = node1.clone();
        huge_cnt[0x34..0x38].copy_from_slice(&5000u32.to_le_bytes());
        assert_eq!(append_pdo_instance_names(&huge_cnt, "ROOT\\DISK\\0"), None);

        // 2) Multi-provider chaining via 8-byte aligned Linkage.
        assert_eq!(chain_wnode_all_data(&[]), None);
        assert_eq!(chain_wnode_all_data(&[vec![0u8; 32]]), None);
        let node2 = vec![0x22u8; 0x50];
        let chained = chain_wnode_all_data(&[node1.clone(), node2.clone()]).unwrap();
        let stride0 = node1.len().next_multiple_of(8);
        assert_eq!(chained.len(), stride0 + node2.len());
        assert_eq!(
            u32::from_le_bytes(chained[0x28..0x2C].try_into().unwrap()) as usize,
            stride0
        );
        assert_eq!(
            u32::from_le_bytes(chained[stride0 + 0x28..stride0 + 0x2C].try_into().unwrap()),
            0
        );

        // 3) WNODE_EVENT_REFERENCE parsing (both static index and dynamic name).
        assert_eq!(parse_event_reference(&[0u8; 0x40]), None);
        assert_eq!(parse_event_reference(&[0u8; 0x48]), None);
        let mut ev_idx = vec![0u8; 0x48];
        ev_idx[0x04..0x08].copy_from_slice(&5u32.to_le_bytes());
        ev_idx[0x18..0x28].copy_from_slice(&[0xAA; 16]);
        ev_idx[0x2C..0x30].copy_from_slice(
            &(WNODE_FLAG_EVENT_REFERENCE | WNODE_FLAG_STATIC_INSTANCE_NAMES).to_le_bytes(),
        );
        ev_idx[0x30..0x40].copy_from_slice(&[0xBB; 16]);
        ev_idx[0x40..0x44].copy_from_slice(&128u32.to_le_bytes());
        ev_idx[0x44..0x48].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            parse_event_reference(&ev_idx),
            Some(EventReference {
                event_guid: [0xAA; 16],
                provider_id: 5,
                target_guid: [0xBB; 16],
                target_data_size: 128,
                target: EventReferenceTarget::InstanceIndex(3),
            })
        );

        let name_u16: Vec<u16> = "Tst\0".encode_utf16().collect();
        let mut ev_name = vec![0u8; 0x46 + name_u16.len() * 2];
        ev_name[0x18..0x28].copy_from_slice(&[0x11; 16]);
        ev_name[0x2C..0x30].copy_from_slice(&WNODE_FLAG_EVENT_REFERENCE.to_le_bytes());
        ev_name[0x30..0x40].copy_from_slice(&[0x22; 16]);
        ev_name[0x44..0x46].copy_from_slice(&((name_u16.len() * 2) as u16).to_le_bytes());
        for (i, u) in name_u16.iter().enumerate() {
            ev_name[0x46 + i * 2..0x48 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            parse_event_reference(&ev_name),
            Some(EventReference {
                event_guid: [0x11; 16],
                provider_id: 0,
                target_guid: [0x22; 16],
                target_data_size: 0,
                target: EventReferenceTarget::InstanceName("Tst".encode_utf16().collect()),
            })
        );
        // Odd byte length in TargetInstanceName is rejected.
        ev_name[0x44..0x46].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(parse_event_reference(&ev_name), None);
    }
}
