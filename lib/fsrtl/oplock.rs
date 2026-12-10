//! Pure Windows NT opportunistic lock (oplock) state machine.
//!
//! Models legacy oplocks (Level 1, Level 2, Batch, Filter) and Windows 7+
//! granular oplocks (`R`, `RH`, `RW`, `RWH`) along with oplock keys, pending
//! break acknowledgements, and break-waiter readiness. No pointers or kernel
//! types live here so host unit tests exercise every state transition.

use alloc::vec::Vec;

/// Oplock level flags matching Windows `OPLOCK_LEVEL_CACHE_*`.
pub const LEVEL_NONE: u32 = 0x00;
pub const LEVEL_READ: u32 = 0x01;
pub const LEVEL_HANDLE: u32 = 0x02;
pub const LEVEL_WRITE: u32 = 0x04;
pub const LEVEL_R: u32 = LEVEL_READ;
pub const LEVEL_RH: u32 = LEVEL_READ | LEVEL_HANDLE;
pub const LEVEL_RW: u32 = LEVEL_READ | LEVEL_WRITE;
pub const LEVEL_RWH: u32 = LEVEL_READ | LEVEL_HANDLE | LEVEL_WRITE;

/// Legacy `IoStatus.Information` values returned when a legacy oplock breaks.
pub const FILE_OPLOCK_BROKEN_TO_LEVEL_2: usize = 0x07;
pub const FILE_OPLOCK_BROKEN_TO_NONE: usize = 0x08;

/// `REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED`.
pub const OUTPUT_FLAG_ACK_REQUIRED: u32 = 0x01;
/// `REQUEST_OPLOCK_OUTPUT_FLAG_MODES_PROVIDED`.
pub const OUTPUT_FLAG_MODES_PROVIDED: u32 = 0x02;

/// `OPLOCK_FLAG_COMPLETE_IF_OPLOCKED`.
pub const FLAG_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0001;
/// `OPLOCK_FLAG_OPLOCK_KEY_CHECK_ONLY`.
pub const FLAG_OPLOCK_KEY_CHECK_ONLY: u32 = 0x0000_0002;
/// `OPLOCK_FLAG_BACK_OUT_ATOMIC_OPLOCK`.
pub const FLAG_BACK_OUT_ATOMIC_OPLOCK: u32 = 0x0000_0004;
/// `OPLOCK_FLAG_IGNORE_OPLOCK_KEYS`.
pub const FLAG_IGNORE_OPLOCK_KEYS: u32 = 0x0000_0008;
/// `OPLOCK_FLAG_PARENT_OBJECT`.
pub const FLAG_PARENT_OBJECT: u32 = 0x0000_0010;
/// `OPLOCK_FLAG_CLOSING_DELETE_ON_CLOSE`.
pub const FLAG_CLOSING_DELETE_ON_CLOSE: u32 = 0x0000_0020;

/// 16-byte GUID oplock key attached via `GUID_ECP_OPLOCK_KEY` / `GUID_ECP_DUAL_OPLOCK_KEY`.
pub type OplockKey = [u8; 16];

/// Kind of oplock held by a single file-object holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OplockKind {
    Level1,
    Level2,
    Batch,
    Filter,
    /// Windows 7+ granular oplock (`R`, `RH`, `RW`, or `RWH`).
    Granular(u32),
    /// The reservation a create with `FILE_OPEN_REQUIRING_OPLOCK` takes,
    /// atomically with the open, for the oplock its file object then
    /// requests (`FSCTL_REQUEST_OPLOCK`). It caches nothing, so it breaks
    /// for nothing, and no IRP waits on it.
    Atomic,
}

impl OplockKind {
    /// Convert to canonical `LEVEL_*` bitmask for conflict evaluation.
    pub fn bits(self) -> u32 {
        match self {
            Self::Level1 => LEVEL_RW,
            Self::Level2 => LEVEL_R,
            Self::Batch | Self::Filter => LEVEL_RWH,
            Self::Granular(b) => b,
            Self::Atomic => LEVEL_NONE,
        }
    }

    /// True if this oplock is exclusive (holds write caching, at most 1 holder).
    pub fn is_exclusive(self) -> bool {
        (self.bits() & LEVEL_WRITE) != 0
    }

    /// True if this oplock holds handle caching (Batch, Filter, RH, or RWH).
    pub fn has_handle(self) -> bool {
        (self.bits() & LEVEL_HANDLE) != 0
    }

    /// True if this oplock requires acknowledgement when broken.
    pub fn requires_ack(self) -> bool {
        self.is_exclusive() || self.has_handle()
    }

    /// True if this is a Windows 7+ granular oplock (uses `REQUEST_OPLOCK_OUTPUT_BUFFER`).
    pub fn is_granular(self) -> bool {
        matches!(self, Self::Granular(_))
    }

    /// Validate a Win7+ granular requested bitmask.
    pub fn valid_granular(level: u32) -> bool {
        matches!(level, LEVEL_R | LEVEL_RH | LEVEL_RW | LEVEL_RWH)
    }
}

/// Active oplock holder record (pure identity: opaque IRP handle ID + file ID + process ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// Opaque caller-chosen identifier for the pending oplock IRP.
    pub id: u64,
    /// Opaque `FILE_OBJECT` address that owns this oplock.
    pub file_id: u64,
    /// Opaque `EPROCESS` address that requested this oplock.
    pub process_id: u64,
    /// Optional 16-byte oplock key associated with `file_id`.
    pub key: Option<OplockKey>,
    /// Current granted kind.
    pub kind: OplockKind,
    /// If `Some(target_bits)`, a break notification was completed to the holder
    /// and we are waiting for acknowledgement down to `target_bits`.
    pub breaking_to: Option<u32>,
    /// True if this holder was broken and acked as close-pending (no further ack).
    pub ack_on_close: bool,
}

/// Notification that the kernel must complete a holder's pending oplock IRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakCompletion {
    /// Holder's pending IRP identifier.
    pub id: u64,
    /// Original level bits before the break.
    pub original_level: u32,
    /// New target level bits (`0` = none, `LEVEL_R` = Level 2 / R, `LEVEL_RH` = RH).
    pub new_level: u32,
    /// True if the holder uses `REQUEST_OPLOCK_OUTPUT_BUFFER`; false for legacy.
    pub granular: bool,
    /// True if the holder must acknowledge the break before conflicting ops proceed.
    pub ack_required: bool,
    /// True if the IRP should be completed with `STATUS_OPLOCK_HANDLE_CLOSED` rather than `STATUS_SUCCESS`.
    pub handle_closed: bool,
}

/// Incoming oplock request from `FsRtlOplockFsctrl{,Ex}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestParams {
    pub id: u64,
    pub file_id: u64,
    pub process_id: u64,
    pub key: Option<OplockKey>,
    pub kind: OplockKind,
    pub open_count: u32,
    pub all_keys_match: bool,
}

/// Result of processing an oplock request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestOutcome {
    /// Oplock granted immediately; kernel pends the IRP under `id`.
    Granted,
    /// Request refused with NTSTATUS-equivalent error reason.
    Rejected(RejectReason),
    /// Conflicting holder(s) must break first; complete `breaks`, and if `must_wait`
    /// is true the requester must wait until breaks are acknowledged, else retry/grant.
    BreakNeeded {
        breaks: Vec<BreakCompletion>,
        must_wait: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    NotGranted,
    /// Granting would break another holder's oplock (`STATUS_CANNOT_BREAK_OPLOCK`).
    CannotBreak,
    InvalidProtocol,
    InvalidParameter,
}

/// Type of oplock break acknowledgement sent by the holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckKind {
    /// Legacy `FSCTL_OPLOCK_BREAK_ACKNOWLEDGE` (accepts Level 2 if offered, else None).
    LegacyAck,
    /// Legacy `FSCTL_OPLOCK_BREAK_ACK_NO_2` (drop directly to None).
    LegacyAckNo2,
    /// Legacy `FSCTL_OPBATCH_ACK_CLOSE_PENDING` (closing handle, drop to None).
    LegacyClosePending,
    /// Win7+ `FSCTL_REQUEST_OPLOCK` with `REQUEST_OPLOCK_INPUT_FLAG_ACK`.
    GranularAck {
        new_id: u64,
        requested_level: u32,
        complete_on_close: bool,
    },
}

/// Result of processing an acknowledgement FSCTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AckOutcome {
    /// Break acknowledged and holder transitioned to `None` (no new pending IRP).
    CompletedToNone { wake_waiters: bool },
    /// Break acknowledged and holder continues with a lower oplock level on `new_id`
    /// (kernel must pend the ack IRP).
    ContinuedWithLevel { new_level: u32, wake_waiters: bool },
    /// Protocol error (e.g., no break in progress for this file object).
    InvalidProtocol,
}

/// File-system operation being checked by `FsRtlCheckOplock*` / `FsRtlOplockBreak*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOp {
    /// `IRP_MJ_CREATE` (with `desired_access`, `share_access`, `disposition` / `delete_on_close`).
    Create {
        is_write_or_delete: bool,
        is_overwrite_or_supersede: bool,
        is_share_conflict: bool,
    },
    /// `IRP_MJ_READ` (breaks exclusive W-oplocks to Read/Level2).
    Read,
    /// `IRP_MJ_WRITE` / `SetEndOfFile` / `SetAllocation` (breaks all oplocks to None).
    Write,
    /// `IRP_MJ_SET_INFORMATION` rename/delete/link (breaks Handle oplocks + Write oplocks).
    RenameOrDelete,
    /// `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` on `file_id` (closes that file object's own oplock).
    Cleanup,
    /// `IRP_MJ_LOCK_CONTROL` byte-range lock (breaks Write oplocks to Read/Level2).
    LockControl,
    /// Explicit `FsRtlOplockBreakH` (breaks Handle-caching oplocks, preserving R/W if possible).
    BreakHandle,
    /// Explicit `FsRtlOplockBreakToNone{,Ex}` (breaks ALL non-matching oplocks to None).
    BreakToNone,
}

/// Result of `OplockMachine::check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// No conflicting oplocks; operation may proceed immediately (`STATUS_SUCCESS`).
    Proceed,
    /// One or more oplocks were broken (or are already breaking).
    Broken {
        /// Pending oplock IRPs to complete immediately to notify holders.
        breaks: Vec<BreakCompletion>,
        /// True if at least one breaking holder requires acknowledgement before this
        /// operation may continue.
        must_wait: bool,
        /// True if `FLAG_COMPLETE_IF_OPLOCKED` was set and a break is pending -> return
        /// `STATUS_OPLOCK_BREAK_IN_PROGRESS` without waiting.
        complete_if_oplocked: bool,
    },
}

/// Complete pure state machine for one file's `OPLOCK`.
#[derive(Debug, Default)]
pub struct OplockMachine {
    holders: Vec<Holder>,
}

impl OplockMachine {
    pub fn new() -> Self {
        Self {
            holders: Vec::new(),
        }
    }

    /// True if any oplock is currently held (including one in the middle of breaking).
    pub fn has_any(&self) -> bool {
        self.holders.iter().any(|h| h.kind != OplockKind::Atomic)
    }

    /// True if a Batch, Filter, or RWH oplock is currently held.
    pub fn has_batch(&self) -> bool {
        self.holders.iter().any(|h| {
            matches!(
                h.kind,
                OplockKind::Batch | OplockKind::Filter | OplockKind::Granular(LEVEL_RWH)
            )
        })
    }

    /// True if any Handle-caching oplock (`Batch`, `Filter`, `RH`, `RWH`) is currently held.
    pub fn has_handle(&self) -> bool {
        self.holders.iter().any(|h| h.kind.has_handle())
    }

    /// `FsRtlOplockIsFastIoPossible`: true unless an exclusive or breaking oplock
    /// prevents direct fast I/O. (Windows returns `FastIoIsPossible` when no oplock
    /// or only unbroken exclusive oplock? Actually `FsRtlOplockIsFastIoPossible` returns
    /// `TRUE` when NO oplock is held or no Level2/shared oplock forces checks — Wait:
    /// per WDK, `FsRtlOplockIsFastIoPossible` returns `FALSE` when there are oplocks
    /// that require synchronization, specifically when a Level 2 / R oplock is held or
    /// any oplock break is in progress; `TRUE` when no oplock is held or an unbroken
    /// exclusive oplock is held? Wait: WDK states `FsRtlOplockIsFastIoPossible` returns
    /// `TRUE` ONLY if no oplocks are held that prevent fast I/O: specifically `FALSE`
    /// whenever ANY oplock is held except unbroken Level 1/Batch/Filter/RW/RWH? No —
    /// WDK docs literally say: "returns TRUE if there are outstanding oplocks that prevent
    /// fast I/O from being performed? No: returns FALSE if there are outstanding oplocks
    /// that prevent fast I/O, TRUE otherwise". For Level 2 / R / RH or any breaking
    /// oplock, fast I/O is NOT possible (`false`); when no oplock is held, fast I/O IS
    /// possible (`true`). Returning `false` whenever ANY oplock is held is always safe
    /// and forces `fastfat`/`ntfs` through the IRP path where `FsRtlCheckOplock` runs!)
    pub fn is_fast_io_possible(&self) -> bool {
        !self.has_any()
    }

    /// True if any holder is currently waiting for a break acknowledgement.
    pub fn is_breaking(&self) -> bool {
        self.holders.iter().any(|h| h.breaking_to.is_some())
    }

    /// Return the `process_id` of the first holder currently in a break-ack state.
    pub fn any_break_owner_process(&self) -> Option<u64> {
        self.holders
            .iter()
            .find(|h| h.breaking_to.is_some())
            .map(|h| h.process_id)
    }

    /// True if any active or breaking holder belongs to `process_id`.
    pub fn has_process(&self, process_id: u64) -> bool {
        self.holders.iter().any(|h| h.process_id == process_id)
    }

    /// Drain all active holders on `FsRtlUninitializeOplock`, returning completions
    /// for any still-pending oplock IRPs.
    pub fn uninitialize(&mut self) -> Vec<BreakCompletion> {
        let mut out = Vec::new();
        for h in self.holders.drain(..) {
            if h.breaking_to.is_none() && h.kind != OplockKind::Atomic {
                out.push(BreakCompletion {
                    id: h.id,
                    original_level: h.kind.bits(),
                    new_level: LEVEL_NONE,
                    granular: h.kind.is_granular(),
                    ack_required: false,
                    handle_closed: true,
                });
            }
        }
        out
    }

    /// True if two file objects match on oplock keys (so they do not break each other).
    fn keys_match(
        holder: &Holder,
        caller_file_id: u64,
        caller_key: Option<OplockKey>,
        flags: u32,
    ) -> bool {
        if (flags & FLAG_IGNORE_OPLOCK_KEYS) != 0 {
            return false;
        }
        if holder.file_id == caller_file_id {
            return true;
        }
        match (holder.key, caller_key) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Reserve an oplock for `file_id` atomically with its open
    /// (`FILE_OPEN_REQUIRING_OPLOCK`), where `op` is that open. The open
    /// must not break anyone: if it would, nothing changes and the answer
    /// is [`RejectReason::CannotBreak`] (`STATUS_CANNOT_BREAK_OPLOCK`).
    pub fn reserve_atomic(
        &mut self,
        file_id: u64,
        process_id: u64,
        key: Option<OplockKey>,
        op: CheckOp,
    ) -> Result<(), RejectReason> {
        if self.holders.iter().any(|h| h.file_id == file_id) {
            return Err(RejectReason::InvalidProtocol);
        }
        let mut trial = OplockMachine {
            holders: self.holders.clone(),
        };
        if trial.check(op, file_id, key, 0) != CheckOutcome::Proceed {
            return Err(RejectReason::CannotBreak);
        }
        self.holders.push(Holder {
            id: 0,
            file_id,
            process_id,
            key,
            kind: OplockKind::Atomic,
            breaking_to: None,
            ack_on_close: false,
        });
        Ok(())
    }

    /// Handle an oplock request (`FSCTL_REQUEST_OPLOCK*`).
    pub fn request(&mut self, req: RequestParams) -> RequestOutcome {
        if let OplockKind::Granular(bits) = req.kind
            && !OplockKind::valid_granular(bits)
        {
            return RequestOutcome::Rejected(RejectReason::InvalidParameter);
        }

        // The file object's own reservation becomes the oplock it asks for.
        self.holders
            .retain(|h| !(h.file_id == req.file_id && h.kind == OplockKind::Atomic));

        // Reject if this exact file object already holds an unbroken oplock.
        if self
            .holders
            .iter()
            .any(|h| h.file_id == req.file_id && h.breaking_to.is_none())
        {
            return RequestOutcome::Rejected(RejectReason::InvalidProtocol);
        }

        if req.kind.is_exclusive() {
            // Exclusive oplocks (Level 1, Batch, Filter, RW, RWH) require no other
            // open handles (unless all keys match) and no other oplock holders.
            if req.open_count > 1 && !req.all_keys_match {
                return RequestOutcome::Rejected(RejectReason::NotGranted);
            }
            if self.has_any() {
                // Another oplock is already held (or breaking).
                return RequestOutcome::Rejected(RejectReason::NotGranted);
            }
            self.holders.push(Holder {
                id: req.id,
                file_id: req.file_id,
                process_id: req.process_id,
                key: req.key,
                kind: req.kind,
                breaking_to: None,
                ack_on_close: false,
            });
            return RequestOutcome::Granted;
        }

        // Shared oplock request (`Level2`, `R`, or `RH`).
        // If any exclusive holder exists (with a different key), break it down to
        // Read/Level2 first; requester waits if ack is required.
        let mut breaks = Vec::new();
        let mut must_wait = false;
        for h in &mut self.holders {
            if h.kind.is_exclusive() {
                if Self::keys_match(h, req.file_id, req.key, 0) {
                    return RequestOutcome::Rejected(RejectReason::NotGranted);
                }
                let target = LEVEL_R;
                if h.breaking_to.is_none() {
                    h.breaking_to = Some(target);
                    breaks.push(BreakCompletion {
                        id: h.id,
                        original_level: h.kind.bits(),
                        new_level: target,
                        granular: h.kind.is_granular(),
                        ack_required: true,
                        handle_closed: false,
                    });
                }
                must_wait = true;
            }
        }
        if !breaks.is_empty() || must_wait {
            return RequestOutcome::BreakNeeded { breaks, must_wait };
        }

        // No exclusive holder: grant shared oplock alongside any existing shared holders.
        self.holders.push(Holder {
            id: req.id,
            file_id: req.file_id,
            process_id: req.process_id,
            key: req.key,
            kind: req.kind,
            breaking_to: None,
            ack_on_close: false,
        });
        RequestOutcome::Granted
    }

    /// Handle an oplock break acknowledgement (`FSCTL_OPLOCK_BREAK_ACKNOWLEDGE`,
    /// `FSCTL_OPBATCH_ACK_CLOSE_PENDING`, `FSCTL_OPLOCK_BREAK_ACK_NO_2`, or
    /// `FSCTL_REQUEST_OPLOCK` with `ACK` flag).
    pub fn acknowledge(&mut self, file_id: u64, ack: AckKind) -> AckOutcome {
        let Some(pos) = self
            .holders
            .iter()
            .position(|h| h.file_id == file_id && h.breaking_to.is_some())
        else {
            return AckOutcome::InvalidProtocol;
        };
        let target = self.holders[pos].breaking_to.unwrap_or(LEVEL_NONE);
        let is_granular = self.holders[pos].kind.is_granular();

        match ack {
            AckKind::LegacyAck => {
                if is_granular {
                    return AckOutcome::InvalidProtocol;
                }
                if (target & LEVEL_READ) != 0 {
                    // Legacy ack downgrades to Level 2 (caller will NOT pend the ack IRP;
                    // Windows immediately transitions to Level 2? Actually for legacy
                    // FSCTL_OPLOCK_BREAK_ACKNOWLEDGE, if broken to Level 2 the ack IRP
                    // ITSELF becomes the new pending Level 2 oplock IRP!).
                    let h = &mut self.holders[pos];
                    h.kind = OplockKind::Level2;
                    h.breaking_to = None;
                    let wake = !self.is_breaking();
                    AckOutcome::ContinuedWithLevel {
                        new_level: LEVEL_R,
                        wake_waiters: wake,
                    }
                } else {
                    self.holders.remove(pos);
                    let wake = !self.is_breaking();
                    AckOutcome::CompletedToNone { wake_waiters: wake }
                }
            }
            AckKind::LegacyAckNo2 | AckKind::LegacyClosePending => {
                self.holders.remove(pos);
                let wake = !self.is_breaking();
                AckOutcome::CompletedToNone { wake_waiters: wake }
            }
            AckKind::GranularAck {
                new_id,
                requested_level,
                complete_on_close,
            } => {
                if !is_granular {
                    return AckOutcome::InvalidProtocol;
                }
                // Effective new level is the intersection of allowed target and requested level.
                let granted = requested_level & target;
                if granted == LEVEL_NONE || !OplockKind::valid_granular(granted) {
                    self.holders.remove(pos);
                    let wake = !self.is_breaking();
                    AckOutcome::CompletedToNone { wake_waiters: wake }
                } else {
                    let h = &mut self.holders[pos];
                    h.id = new_id;
                    h.kind = OplockKind::Granular(granted);
                    h.breaking_to = None;
                    h.ack_on_close = complete_on_close;
                    let wake = !self.is_breaking();
                    AckOutcome::ContinuedWithLevel {
                        new_level: granted,
                        wake_waiters: wake,
                    }
                }
            }
        }
    }

    /// Update the pending IRP id of a legacy holder that transitioned to Level 2 on ack.
    pub fn set_holder_id(&mut self, file_id: u64, new_id: u64) {
        if let Some(h) = self.holders.iter_mut().find(|h| h.file_id == file_id) {
            h.id = new_id;
        }
    }

    /// Remove a holder whose pending oplock IRP was cancelled or closed.
    /// Returns `true` if removing this holder cleared the last pending break
    /// (so kernel should wake waiting operations).
    pub fn cancel_holder(&mut self, id: u64) -> bool {
        let was_breaking = self.is_breaking();
        self.holders.retain(|h| h.id != id);
        was_breaking && !self.is_breaking()
    }

    /// Check an incoming file operation against active oplocks (`FsRtlCheckOplock*`
    /// and `FsRtlOplockBreak*`).
    pub fn check(
        &mut self,
        op: CheckOp,
        caller_file_id: u64,
        caller_key: Option<OplockKey>,
        flags: u32,
    ) -> CheckOutcome {
        if self.holders.is_empty() || (flags & FLAG_OPLOCK_KEY_CHECK_ONLY) != 0 {
            return CheckOutcome::Proceed;
        }
        // The create that took a reservation failed: give it back.
        if (flags & FLAG_BACK_OUT_ATOMIC_OPLOCK) != 0 {
            self.holders
                .retain(|h| !(h.file_id == caller_file_id && h.kind == OplockKind::Atomic));
            return CheckOutcome::Proceed;
        }

        // Cleanup of a file object removes only that file object's own oplock
        // (and breaks nothing else, unless delete-on-close).
        if matches!(op, CheckOp::Cleanup) {
            let mut breaks = Vec::new();
            let mut i = 0;
            while i < self.holders.len() {
                if self.holders[i].file_id == caller_file_id {
                    let h = self.holders.remove(i);
                    if h.breaking_to.is_none() && h.kind != OplockKind::Atomic {
                        breaks.push(BreakCompletion {
                            id: h.id,
                            original_level: h.kind.bits(),
                            new_level: LEVEL_NONE,
                            granular: h.kind.is_granular(),
                            ack_required: false,
                            handle_closed: true,
                        });
                    }
                } else {
                    i += 1;
                }
            }
            if breaks.is_empty() {
                return CheckOutcome::Proceed;
            }
            return CheckOutcome::Broken {
                breaks,
                must_wait: false,
                complete_if_oplocked: false,
            };
        }

        let mut breaks = Vec::new();
        let mut must_wait = false;
        let mut to_remove = Vec::new();

        for (idx, h) in self.holders.iter_mut().enumerate() {
            if h.kind == OplockKind::Atomic
                || Self::keys_match(h, caller_file_id, caller_key, flags)
            {
                continue;
            }

            // Compute what target level (if any) this holder must break down to.
            let bits = h.kind.bits();
            let target_opt: Option<u32> = match op {
                CheckOp::Create {
                    is_write_or_delete,
                    is_overwrite_or_supersede,
                    is_share_conflict,
                } => {
                    if is_overwrite_or_supersede {
                        // Overwrite/supersede breaks ALL oplocks (R/W/H) to None.
                        Some(LEVEL_NONE)
                    } else if is_share_conflict || is_write_or_delete {
                        // Conflicting create breaks Handle + Write oplocks.
                        let stripped = bits & !(LEVEL_HANDLE | LEVEL_WRITE);
                        (stripped != bits).then_some(stripped)
                    } else {
                        // Non-conflicting read create breaks Write (and Batch/Filter H).
                        let stripped = if matches!(h.kind, OplockKind::Batch | OplockKind::Filter) {
                            LEVEL_R
                        } else {
                            bits & !LEVEL_WRITE
                        };
                        (stripped != bits).then_some(stripped)
                    }
                }
                CheckOp::Read | CheckOp::LockControl => {
                    // Breaks Write caching down to Read (keeps H on RWH -> RH if granular).
                    ((bits & LEVEL_WRITE) != 0).then(|| {
                        if h.kind.is_granular() {
                            bits & !LEVEL_WRITE
                        } else {
                            LEVEL_R
                        }
                    })
                }
                CheckOp::Write => {
                    // Any write breaks ALL caching (R, W, H? Wait: for granular RH, write
                    // breaks R -> None because H without R is not valid!).
                    Some(LEVEL_NONE)
                }
                CheckOp::RenameOrDelete => {
                    // Breaks Handle + Write caching to None.
                    ((bits & (LEVEL_HANDLE | LEVEL_WRITE)) != 0).then_some(LEVEL_NONE)
                }
                CheckOp::BreakHandle => {
                    ((bits & LEVEL_HANDLE) != 0).then_some(bits & !LEVEL_HANDLE)
                }
                CheckOp::BreakToNone => Some(LEVEL_NONE),
                CheckOp::Cleanup => None,
            };

            let Some(new_target) = target_opt else {
                continue;
            };

            if let Some(cur_target) = h.breaking_to {
                // Already breaking: tighten target if needed, and caller must wait.
                h.breaking_to = Some(cur_target & new_target);
                must_wait = true;
                continue;
            }

            let ack_req = h.kind.requires_ack();
            breaks.push(BreakCompletion {
                id: h.id,
                original_level: bits,
                new_level: new_target,
                granular: h.kind.is_granular(),
                ack_required: ack_req,
                handle_closed: false,
            });
            if ack_req {
                h.breaking_to = Some(new_target);
                must_wait = true;
            } else {
                // Level 2 / R requires no ack: remove immediately!
                to_remove.push(idx);
            }
        }

        for idx in to_remove.into_iter().rev() {
            self.holders.remove(idx);
        }

        if breaks.is_empty() && !must_wait {
            return CheckOutcome::Proceed;
        }

        let complete_if = must_wait && (flags & FLAG_COMPLETE_IF_OPLOCKED) != 0;
        CheckOutcome::Broken {
            breaks,
            must_wait: must_wait && !complete_if,
            complete_if_oplocked: complete_if,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ_CREATE: CheckOp = CheckOp::Create {
        is_write_or_delete: false,
        is_overwrite_or_supersede: false,
        is_share_conflict: false,
    };

    fn granular(id: u64, file_id: u64, level: u32) -> RequestParams {
        RequestParams {
            id,
            file_id,
            process_id: 10,
            key: None,
            kind: OplockKind::Granular(level),
            open_count: 1,
            all_keys_match: false,
        }
    }

    #[test]
    fn atomic_reservation_caches_nothing_and_breaks_for_nothing() {
        let mut m = OplockMachine::new();
        assert_eq!(m.reserve_atomic(100, 10, None, READ_CREATE), Ok(()));
        assert!(!m.has_any());
        assert!(m.is_fast_io_possible());
        assert_eq!(m.check(CheckOp::Write, 200, None, 0), CheckOutcome::Proceed);
        assert_eq!(
            m.check(CheckOp::BreakToNone, 200, None, 0),
            CheckOutcome::Proceed
        );
        assert_eq!(m.uninitialize(), alloc::vec![]);
    }

    #[test]
    fn atomic_reservation_is_replaced_by_the_same_file_objects_request() {
        let mut m = OplockMachine::new();
        assert_eq!(m.reserve_atomic(100, 10, None, READ_CREATE), Ok(()));
        assert_eq!(
            m.request(granular(1, 100, LEVEL_RWH)),
            RequestOutcome::Granted
        );
        assert!(m.has_batch());
        // A second request on that file object is a protocol error, as before.
        assert_eq!(
            m.request(granular(2, 100, LEVEL_R)),
            RequestOutcome::Rejected(RejectReason::InvalidProtocol)
        );
    }

    #[test]
    fn atomic_reservation_refuses_to_break_and_changes_nothing() {
        let mut m = OplockMachine::new();
        assert_eq!(
            m.request(granular(1, 100, LEVEL_RW)),
            RequestOutcome::Granted
        );
        // A read open from another file object would break RW to R.
        assert_eq!(
            m.reserve_atomic(200, 10, None, READ_CREATE),
            Err(RejectReason::CannotBreak)
        );
        assert!(!m.is_breaking());
        // A shared holder that the open does not break is no obstacle.
        let mut m = OplockMachine::new();
        assert_eq!(
            m.request(granular(1, 100, LEVEL_R)),
            RequestOutcome::Granted
        );
        assert_eq!(m.reserve_atomic(200, 10, None, READ_CREATE), Ok(()));
    }

    #[test]
    fn atomic_reservation_is_backed_out_and_cleaned_up() {
        let mut m = OplockMachine::new();
        assert_eq!(m.reserve_atomic(100, 10, None, READ_CREATE), Ok(()));
        assert_eq!(
            m.check(READ_CREATE, 100, None, FLAG_BACK_OUT_ATOMIC_OPLOCK),
            CheckOutcome::Proceed
        );
        // Gone: another file object may now take an exclusive oplock.
        assert_eq!(
            m.request(granular(1, 200, LEVEL_RW)),
            RequestOutcome::Granted
        );

        let mut m = OplockMachine::new();
        assert_eq!(m.reserve_atomic(100, 10, None, READ_CREATE), Ok(()));
        assert_eq!(
            m.check(CheckOp::Cleanup, 100, None, 0),
            CheckOutcome::Proceed
        );
        assert_eq!(
            m.request(granular(1, 200, LEVEL_RW)),
            RequestOutcome::Granted
        );
    }

    #[test]
    fn level1_grant_break_to_level2_and_ack() {
        let mut m = OplockMachine::new();
        assert!(m.is_fast_io_possible());
        assert!(!m.has_any());

        // Exclusive Level 1 granted when open_count == 1.
        let r = m.request(RequestParams {
            id: 1,
            file_id: 100,
            process_id: 10,
            key: None,
            kind: OplockKind::Level1,
            open_count: 1,
            all_keys_match: false,
        });
        assert_eq!(r, RequestOutcome::Granted);
        assert!(m.has_any());
        assert!(!m.has_batch());
        assert!(!m.has_handle());
        assert!(!m.is_fast_io_possible());

        // Same file object reading does NOT break its own oplock.
        assert_eq!(m.check(CheckOp::Read, 100, None, 0), CheckOutcome::Proceed);

        // Another file object reading breaks Level 1 -> Level 2 and must wait for ack.
        let c = m.check(CheckOp::Read, 200, None, 0);
        assert_eq!(
            c,
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 1,
                    original_level: LEVEL_RW,
                    new_level: LEVEL_R,
                    granular: false,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        assert_eq!(m.any_break_owner_process(), Some(10));

        // Holder acknowledges -> transitions to Level 2 and wakes waiters.
        let a = m.acknowledge(100, AckKind::LegacyAck);
        assert_eq!(
            a,
            AckOutcome::ContinuedWithLevel {
                new_level: LEVEL_R,
                wake_waiters: true,
            }
        );
        m.set_holder_id(100, 2);
        assert_eq!(m.any_break_owner_process(), None);

        // Another file object writing breaks Level 2 -> None with NO ack required!
        let w = m.check(CheckOp::Write, 200, None, 0);
        assert_eq!(
            w,
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 2,
                    original_level: LEVEL_R,
                    new_level: LEVEL_NONE,
                    granular: false,
                    ack_required: false,
                    handle_closed: false,
                }],
                must_wait: false,
                complete_if_oplocked: false,
            }
        );
        assert!(!m.has_any());
        assert!(m.is_fast_io_possible());
    }

    #[test]
    fn granular_rh_multi_holder_and_oplock_keys() {
        let mut m = OplockMachine::new();
        let key_a = [0xAA; 16];
        let key_b = [0xBB; 16];

        // Two distinct handles both acquire shared RH oplocks.
        assert_eq!(
            m.request(RequestParams {
                id: 10,
                file_id: 1,
                process_id: 1,
                key: Some(key_a),
                kind: OplockKind::Granular(LEVEL_RH),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert_eq!(
            m.request(RequestParams {
                id: 11,
                file_id: 2,
                process_id: 2,
                key: Some(key_b),
                kind: OplockKind::Granular(LEVEL_RH),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert!(m.has_handle());

        // BreakH from a handle carrying key_a breaks ONLY holder 2 (key_b), NOT holder 1!
        let brk = m.check(CheckOp::BreakHandle, 3, Some(key_a), 0);
        assert_eq!(
            brk,
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 11,
                    original_level: LEVEL_RH,
                    new_level: LEVEL_R,
                    granular: true,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );

        // Holder 2 acks with GranularAck requesting R -> stays as R and wakes waiters.
        assert_eq!(
            m.acknowledge(
                2,
                AckKind::GranularAck {
                    new_id: 12,
                    requested_level: LEVEL_R,
                    complete_on_close: false,
                }
            ),
            AckOutcome::ContinuedWithLevel {
                new_level: LEVEL_R,
                wake_waiters: true,
            }
        );

        // Write with COMPLETE_IF_OPLOCKED breaks holder 1 (RH, ack required) and holder 2 (R, no ack),
        // returning complete_if_oplocked=true, must_wait=false.
        let wr = m.check(CheckOp::Write, 99, None, FLAG_COMPLETE_IF_OPLOCKED);
        match wr {
            CheckOutcome::Broken {
                breaks,
                must_wait,
                complete_if_oplocked,
            } => {
                assert_eq!(breaks.len(), 2);
                assert!(!must_wait);
                assert!(complete_if_oplocked);
            }
            _ => panic!("expected Broken"),
        }
    }

    #[test]
    fn exclusive_rejected_when_multiple_opens_unless_keys_match() {
        let mut m = OplockMachine::new();
        assert_eq!(
            m.request(RequestParams {
                id: 1,
                file_id: 1,
                process_id: 1,
                key: None,
                kind: OplockKind::Batch,
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Rejected(RejectReason::NotGranted)
        );
        assert_eq!(
            m.request(RequestParams {
                id: 2,
                file_id: 1,
                process_id: 1,
                key: Some([1; 16]),
                kind: OplockKind::Granular(LEVEL_RWH),
                open_count: 2,
                all_keys_match: true,
            }),
            RequestOutcome::Granted
        );
        assert!(m.has_batch());
        assert!(m.has_handle());
    }

    #[test]
    fn cancel_breaking_holder_wakes_waiters() {
        let mut m = OplockMachine::new();
        assert_eq!(
            m.request(RequestParams {
                id: 5,
                file_id: 50,
                process_id: 7,
                key: None,
                kind: OplockKind::Filter,
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        let _ = m.check(CheckOp::BreakToNone, 60, None, 0);
        assert!(m.is_breaking());
        assert!(m.cancel_holder(5));
        assert!(!m.is_breaking());
        assert!(!m.has_any());
    }

    #[test]
    fn request_validation_conflicts_and_shared_breaks_exclusive() {
        let mut m = OplockMachine::new();
        let key_a = [0x11; 16];
        let key_b = [0x22; 16];

        // Invalid granular level rejected.
        assert_eq!(
            m.request(RequestParams {
                id: 1,
                file_id: 1,
                process_id: 10,
                key: None,
                kind: OplockKind::Granular(LEVEL_HANDLE),
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Rejected(RejectReason::InvalidParameter)
        );

        // Grant exclusive Level1 on file_id 1 with key_a.
        assert_eq!(
            m.request(RequestParams {
                id: 1,
                file_id: 1,
                process_id: 10,
                key: Some(key_a),
                kind: OplockKind::Level1,
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert!(m.has_process(10));
        assert!(!m.has_process(99));

        // Same file_id requesting again while unbroken -> InvalidProtocol.
        assert_eq!(
            m.request(RequestParams {
                id: 2,
                file_id: 1,
                process_id: 10,
                key: Some(key_a),
                kind: OplockKind::Level2,
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Rejected(RejectReason::InvalidProtocol)
        );

        // Different file_id requesting exclusive while another holder exists -> NotGranted.
        assert_eq!(
            m.request(RequestParams {
                id: 3,
                file_id: 2,
                process_id: 20,
                key: Some(key_a),
                kind: OplockKind::Granular(LEVEL_RW),
                open_count: 2,
                all_keys_match: true,
            }),
            RequestOutcome::Rejected(RejectReason::NotGranted)
        );

        // Shared request with matching oplock key -> NotGranted.
        assert_eq!(
            m.request(RequestParams {
                id: 4,
                file_id: 2,
                process_id: 20,
                key: Some(key_a),
                kind: OplockKind::Granular(LEVEL_R),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Rejected(RejectReason::NotGranted)
        );

        // Shared request with different key breaks exclusive holder down to LEVEL_R.
        assert_eq!(
            m.request(RequestParams {
                id: 5,
                file_id: 3,
                process_id: 30,
                key: Some(key_b),
                kind: OplockKind::Level2,
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::BreakNeeded {
                breaks: alloc::vec![BreakCompletion {
                    id: 1,
                    original_level: LEVEL_RW,
                    new_level: LEVEL_R,
                    granular: false,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
            }
        );

        // Second shared request while exclusive is already breaking waits without duplicate break.
        assert_eq!(
            m.request(RequestParams {
                id: 6,
                file_id: 4,
                process_id: 40,
                key: None,
                kind: OplockKind::Granular(LEVEL_R),
                open_count: 3,
                all_keys_match: false,
            }),
            RequestOutcome::BreakNeeded {
                breaks: alloc::vec![],
                must_wait: true,
            }
        );
    }

    #[test]
    fn acknowledge_protocol_errors_and_completion_paths() {
        let mut m = OplockMachine::new();
        // Ack with no breaking holder -> InvalidProtocol.
        assert_eq!(
            m.acknowledge(1, AckKind::LegacyAck),
            AckOutcome::InvalidProtocol
        );
        // set_holder_id on unknown file_id is a no-op.
        m.set_holder_id(999, 123);

        // Legacy holder broken to None: GranularAck rejected, LegacyAck completes to None.
        assert_eq!(
            m.request(RequestParams {
                id: 1,
                file_id: 10,
                process_id: 1,
                key: None,
                kind: OplockKind::Level1,
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        let _ = m.check(CheckOp::Write, 20, None, 0);
        assert_eq!(
            m.acknowledge(
                10,
                AckKind::GranularAck {
                    new_id: 2,
                    requested_level: LEVEL_R,
                    complete_on_close: false,
                }
            ),
            AckOutcome::InvalidProtocol
        );
        assert_eq!(
            m.acknowledge(10, AckKind::LegacyAck),
            AckOutcome::CompletedToNone { wake_waiters: true }
        );
        assert!(!m.has_any());

        // LegacyAckNo2 and LegacyClosePending drop directly to None.
        for ack_kind in [AckKind::LegacyAckNo2, AckKind::LegacyClosePending] {
            assert_eq!(
                m.request(RequestParams {
                    id: 10,
                    file_id: 10,
                    process_id: 1,
                    key: None,
                    kind: OplockKind::Batch,
                    open_count: 1,
                    all_keys_match: false,
                }),
                RequestOutcome::Granted
            );
            let _ = m.check(CheckOp::Read, 20, None, 0);
            assert_eq!(
                m.acknowledge(10, ack_kind),
                AckOutcome::CompletedToNone { wake_waiters: true }
            );
            assert!(!m.has_any());
        }

        // Granular holder: LegacyAck rejected; GranularAck to LEVEL_NONE completes to None.
        assert_eq!(
            m.request(RequestParams {
                id: 20,
                file_id: 11,
                process_id: 2,
                key: None,
                kind: OplockKind::Granular(LEVEL_RWH),
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        let _ = m.check(CheckOp::BreakToNone, 22, None, 0);
        assert_eq!(
            m.acknowledge(11, AckKind::LegacyAck),
            AckOutcome::InvalidProtocol
        );
        assert_eq!(
            m.acknowledge(
                11,
                AckKind::GranularAck {
                    new_id: 21,
                    requested_level: LEVEL_R,
                    complete_on_close: true,
                }
            ),
            AckOutcome::CompletedToNone { wake_waiters: true }
        );
    }

    #[test]
    fn check_ops_cleanup_ignore_keys_tightening_and_uninitialize() {
        let mut m = OplockMachine::new();
        let key_a = [0xAA; 16];

        // Empty machine proceeds immediately.
        assert_eq!(m.check(CheckOp::Write, 1, None, 0), CheckOutcome::Proceed);

        // Granular RWH: FLAG_OPLOCK_KEY_CHECK_ONLY proceeds; Read breaks RWH -> RH;
        // Write while already breaking tightens target from RH to NONE.
        assert_eq!(
            m.request(RequestParams {
                id: 1,
                file_id: 1,
                process_id: 1,
                key: Some(key_a),
                kind: OplockKind::Granular(LEVEL_RWH),
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert_eq!(
            m.check(CheckOp::Write, 2, None, FLAG_OPLOCK_KEY_CHECK_ONLY),
            CheckOutcome::Proceed
        );
        assert_eq!(
            m.check(CheckOp::Read, 2, None, 0),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 1,
                    original_level: LEVEL_RWH,
                    new_level: LEVEL_RH,
                    granular: true,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        // Tightening break while already breaking produces empty breaks + must_wait.
        assert_eq!(
            m.check(CheckOp::Write, 3, None, 0),
            CheckOutcome::Broken {
                breaks: alloc::vec![],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        // Acking with LEVEL_RH now yields CompletedToNone because target was tightened to NONE.
        assert_eq!(
            m.acknowledge(
                1,
                AckKind::GranularAck {
                    new_id: 2,
                    requested_level: LEVEL_RH,
                    complete_on_close: false,
                }
            ),
            AckOutcome::CompletedToNone { wake_waiters: true }
        );

        // Create variants: overwrite/supersede, share_conflict/write_or_delete, and read-only create.
        assert_eq!(
            m.request(RequestParams {
                id: 10,
                file_id: 1,
                process_id: 1,
                key: Some(key_a),
                kind: OplockKind::Batch,
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        // Non-conflicting read create on Batch breaks to LEVEL_R even with same key when IGNORE_OPLOCK_KEYS is set.
        assert_eq!(
            m.check(
                CheckOp::Create {
                    is_write_or_delete: false,
                    is_overwrite_or_supersede: false,
                    is_share_conflict: false,
                },
                1,
                Some(key_a),
                FLAG_IGNORE_OPLOCK_KEYS,
            ),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 10,
                    original_level: LEVEL_RWH,
                    new_level: LEVEL_R,
                    granular: false,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        // Cleanup on a breaking holder removes it without emitting a duplicate break completion.
        assert_eq!(m.check(CheckOp::Cleanup, 1, None, 0), CheckOutcome::Proceed);
        assert!(!m.has_any());

        // Test Create on Granular(RWH): read create -> RH; share conflict -> R; overwrite -> NONE.
        assert_eq!(
            m.request(RequestParams {
                id: 11,
                file_id: 1,
                process_id: 1,
                key: None,
                kind: OplockKind::Granular(LEVEL_RWH),
                open_count: 1,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert_eq!(
            m.check(
                CheckOp::Create {
                    is_write_or_delete: false,
                    is_overwrite_or_supersede: false,
                    is_share_conflict: false,
                },
                2,
                None,
                0,
            ),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 11,
                    original_level: LEVEL_RWH,
                    new_level: LEVEL_RH,
                    granular: true,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        assert_eq!(
            m.acknowledge(
                1,
                AckKind::GranularAck {
                    new_id: 12,
                    requested_level: LEVEL_RH,
                    complete_on_close: false,
                }
            ),
            AckOutcome::ContinuedWithLevel {
                new_level: LEVEL_RH,
                wake_waiters: true,
            }
        );
        // Read-only create does not break RH -> Proceed.
        assert_eq!(
            m.check(
                CheckOp::Create {
                    is_write_or_delete: false,
                    is_overwrite_or_supersede: false,
                    is_share_conflict: false,
                },
                2,
                None,
                0,
            ),
            CheckOutcome::Proceed
        );
        // Share-conflict create strips H -> R.
        assert_eq!(
            m.check(
                CheckOp::Create {
                    is_write_or_delete: false,
                    is_overwrite_or_supersede: false,
                    is_share_conflict: true,
                },
                2,
                None,
                0,
            ),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 12,
                    original_level: LEVEL_RH,
                    new_level: LEVEL_R,
                    granular: true,
                    ack_required: true,
                    handle_closed: false,
                }],
                must_wait: true,
                complete_if_oplocked: false,
            }
        );
        assert_eq!(
            m.acknowledge(
                1,
                AckKind::GranularAck {
                    new_id: 13,
                    requested_level: LEVEL_R,
                    complete_on_close: false,
                }
            ),
            AckOutcome::ContinuedWithLevel {
                new_level: LEVEL_R,
                wake_waiters: true,
            }
        );
        // RenameOrDelete does not break pure R, whereas overwrite create breaks R -> NONE.
        assert_eq!(
            m.check(CheckOp::RenameOrDelete, 2, None, 0),
            CheckOutcome::Proceed
        );
        assert_eq!(
            m.check(
                CheckOp::Create {
                    is_write_or_delete: false,
                    is_overwrite_or_supersede: true,
                    is_share_conflict: false,
                },
                2,
                None,
                0,
            ),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 13,
                    original_level: LEVEL_R,
                    new_level: LEVEL_NONE,
                    granular: true,
                    ack_required: false,
                    handle_closed: false,
                }],
                must_wait: false,
                complete_if_oplocked: false,
            }
        );

        // Two shared RH holders: RenameOrDelete breaks non-matching, Cleanup removes own,
        // and uninitialize drains remaining unbroken holders.
        assert_eq!(
            m.request(RequestParams {
                id: 30,
                file_id: 10,
                process_id: 1,
                key: None,
                kind: OplockKind::Granular(LEVEL_RH),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        assert_eq!(
            m.request(RequestParams {
                id: 31,
                file_id: 20,
                process_id: 2,
                key: None,
                kind: OplockKind::Granular(LEVEL_RH),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        // Cleanup of file_id 20 skips file_id 10 and returns handle_closed completion for 20.
        assert_eq!(
            m.check(CheckOp::Cleanup, 20, None, 0),
            CheckOutcome::Broken {
                breaks: alloc::vec![BreakCompletion {
                    id: 31,
                    original_level: LEVEL_RH,
                    new_level: LEVEL_NONE,
                    granular: true,
                    ack_required: false,
                    handle_closed: true,
                }],
                must_wait: false,
                complete_if_oplocked: false,
            }
        );
        // Add another RH holder, break file_id 10 via RenameOrDelete, then uninitialize.
        assert_eq!(
            m.request(RequestParams {
                id: 32,
                file_id: 30,
                process_id: 3,
                key: None,
                kind: OplockKind::Granular(LEVEL_RH),
                open_count: 2,
                all_keys_match: false,
            }),
            RequestOutcome::Granted
        );
        let _ = m.check(CheckOp::RenameOrDelete, 30, None, 0);
        // file_id 10 is breaking, file_id 30 is unbroken -> uninitialize only emits completion for 30.
        assert_eq!(
            m.uninitialize(),
            alloc::vec![BreakCompletion {
                id: 32,
                original_level: LEVEL_RH,
                new_level: LEVEL_NONE,
                granular: true,
                ack_required: false,
                handle_closed: true,
            }]
        );
        assert!(!m.has_any());
    }
}
