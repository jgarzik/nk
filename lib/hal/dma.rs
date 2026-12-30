//! DMA arithmetic: what a device description asks for, how a buffer
//! falls into pages, and how pieces of it join into runs of bus
//! addresses.
//!
//! There is no I/O memory management unit on the machines NK runs on: a
//! bus address is a physical address. A device that cannot drive every
//! address bit cannot reach memory above what it drives; a transfer to
//! or from such memory goes through a page the device can reach (a
//! bounce page, which Windows counts in "map registers").

pub const PAGE: u64 = 4096;

/// What a `DEVICE_DESCRIPTION` says, as far as NK reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Description {
    pub version: u32,
    pub master: bool,
    pub scatter_gather: bool,
    pub dma32: bool,
    pub dma64: bool,
    pub maximum_length: u32,
    /// Version 3's `DmaAddressWidth`.
    pub address_width: u32,
}

/// What an adapter made for a description is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Address bits the device drives: 24 to 64.
    pub width: u8,
    /// Pages one transfer may span, plus one: what Windows reports as
    /// the number of map registers.
    pub map_registers: u32,
}

impl Limits {
    /// The highest physical address the device reaches.
    pub const fn highest(&self) -> u64 {
        if self.width >= 64 {
            u64::MAX
        } else {
            (1 << self.width) - 1
        }
    }
}

/// The limits of the adapter a description asks for. `None` for a
/// description NK makes no adapter for: a version above 3, a device
/// that is not a bus master (it needs a system DMA controller, and NK
/// drives none), or an address width that is no width.
///
/// A version 3 description may state the width outright; otherwise the
/// two flags do: 64 bits, else 32, else the 24 of an ISA device.
pub const fn limits(d: &Description) -> Option<Limits> {
    if d.version > 3 || !d.master {
        return None;
    }
    let width = if d.version == 3 && d.address_width != 0 {
        if d.address_width < 24 || d.address_width > 64 {
            return None;
        }
        d.address_width as u8
    } else if d.dma64 {
        64
    } else if d.dma32 {
        32
    } else {
        24
    };
    Some(Limits {
        width,
        map_registers: (d.maximum_length as u64).div_ceil(PAGE) as u32 + 1,
    })
}

/// One piece of a buffer that lies within one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    /// Which page of the buffer's span, from 0.
    pub page: usize,
    /// Where in that page the piece begins.
    pub offset: u32,
    pub length: u32,
}

/// Cut `length` bytes that begin `offset` bytes into a page into the
/// pieces that lie in each page.
pub fn pieces(offset: u32, length: u32) -> impl Iterator<Item = Piece> {
    let (mut at, end) = (u64::from(offset), u64::from(offset) + u64::from(length));
    core::iter::from_fn(move || {
        if at >= end {
            return None;
        }
        let stop = ((at / PAGE + 1) * PAGE).min(end);
        let piece = Piece {
            page: (at / PAGE) as usize,
            offset: (at % PAGE) as u32,
            length: (stop - at) as u32,
        };
        at = stop;
        Some(piece)
    })
}

/// How many pages `length` bytes span that begin `offset` bytes into a
/// page.
pub const fn span(offset: u32, length: u32) -> u32 {
    if length == 0 {
        return 0;
    }
    ((offset as u64 % PAGE + length as u64).div_ceil(PAGE)) as u32
}

/// Whether a device that reaches up to `highest` can reach all of the
/// `length` bytes at physical address `address`.
pub const fn reachable(address: u64, length: u32, highest: u64) -> bool {
    length == 0
        || match address.checked_add(length as u64 - 1) {
            Some(last) => last <= highest,
            None => false,
        }
}

/// One run of bus addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub address: u64,
    pub length: u32,
}

/// Joins pieces given in order into runs: a piece that begins where the
/// last one ended extends it, unless told to stand alone.
#[derive(Debug, Default)]
pub struct Runs {
    last: Option<Run>,
    /// Whether `last` may be extended.
    open: bool,
}

impl Runs {
    pub const fn new() -> Self {
        Self {
            last: None,
            open: false,
        }
    }

    /// Add a piece. `alone`: the piece is its own run whatever is next
    /// to it (a bounce page is not part of its neighbours' memory).
    /// Returns the run this completes, if the piece began a new one.
    pub fn add(&mut self, address: u64, length: u32, alone: bool) -> Option<Run> {
        if let Some(last) = &mut self.last
            && self.open
            && !alone
            && last.address.checked_add(u64::from(last.length)) == Some(address)
            && last.length.checked_add(length).is_some()
        {
            last.length += length;
            return None;
        }
        self.open = !alone;
        self.last.replace(Run { address, length })
    }

    /// The last run, when every piece has been added.
    pub fn finish(self) -> Option<Run> {
        self.last
    }
}

use alloc::collections::VecDeque;

/// Monotonic lease token for an active DMA adapter channel owner, paired with
/// the channel's `release_epoch` observed when the lease was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelLease {
    pub id: u64,
    pub release_epoch: u64,
}

/// Disposition returned by [`ChannelQueue::on_alloc_failed`] when a queued
/// waiter could not allocate map registers outside the channel lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocFailDisposition<W> {
    /// Resources were released while the allocation was in flight; keep the
    /// channel lease and retry allocation immediately with the refreshed lease.
    Retry(ChannelLease, W),
    /// No release raced with the failed allocation; the waiter has been parked
    /// at the head of the queue on an idle channel (or the lease was already
    /// superseded) and a subsequent release will wake it.
    Parked,
}

/// Pure DMA adapter channel ownership and waiter-queue state machine.
///
/// Coordinates `AllocateAdapterChannel`, `FreeAdapterChannel`,
/// `FreeMapRegisters`, and `run_channel_waiter` across the lock-drop window
/// where map registers are allocated outside the channel spinlock.
pub struct ChannelQueue<W> {
    busy: bool,
    lease_id: u64,
    next_lease_id: u64,
    release_epoch: u64,
    waiters: VecDeque<W>,
}

impl<W> Default for ChannelQueue<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W> ChannelQueue<W> {
    /// Empty, idle channel queue.
    pub const fn new() -> Self {
        Self {
            busy: false,
            lease_id: 0,
            next_lease_id: 1,
            release_epoch: 0,
            waiters: VecDeque::new(),
        }
    }

    /// True if a caller currently owns the channel lease.
    pub const fn is_busy(&self) -> bool {
        self.busy
    }

    /// Active lease id (`0` when idle).
    pub const fn lease_id(&self) -> u64 {
        self.lease_id
    }

    /// Waiters currently parked behind the active owner (or waiting for
    /// map-register availability).
    pub fn waiters_mut(&mut self) -> &mut VecDeque<W> {
        &mut self.waiters
    }

    /// Fallibly enqueue `waiter` at the back of the queue.
    ///
    /// While `self.busy` is true, reserves an extra spare slot so that if the
    /// active lease holder's out-of-lock map-register allocation fails and
    /// [`Self::on_alloc_failed`] re-queues it at the front under the channel
    /// spinlock, `push_front` never allocates.
    pub fn try_push_waiter(
        &mut self,
        waiter: W,
    ) -> Result<(), alloc::collections::TryReserveError> {
        let need = if self.busy { 2 } else { 1 };
        self.waiters.try_reserve(need)?;
        self.waiters.push_back(waiter);
        Ok(())
    }

    /// True if no waiters are queued.
    pub fn is_empty(&self) -> bool {
        self.waiters.is_empty()
    }

    /// Claim a fresh channel ownership lease.
    pub fn claim_lease(&mut self) -> ChannelLease {
        self.busy = true;
        let id = self.next_lease_id;
        self.next_lease_id = self.next_lease_id.wrapping_add(1).max(1);
        self.lease_id = id;
        ChannelLease {
            id,
            release_epoch: self.release_epoch,
        }
    }

    /// Release `lease_id` if still active and hand the channel to the next
    /// queued waiter, or mark the channel idle.
    pub fn release_lease(&mut self, lease_id: u64) -> Option<(W, ChannelLease)> {
        if !self.busy || self.lease_id != lease_id {
            return None;
        }
        if let Some(w) = self.waiters.pop_front() {
            let next = self.claim_lease();
            Some((w, next))
        } else {
            self.busy = false;
            self.lease_id = 0;
            None
        }
    }

    /// Clear all queued waiters and mark the channel idle (used on adapter teardown).
    pub fn reset(&mut self) {
        self.busy = false;
        self.lease_id = 0;
        self.waiters.clear();
    }

    /// Settle a failed map-register allocation for `lease` on `waiter`.
    ///
    /// If resources were released while `registers()` ran outside the channel
    /// lock (either on this channel via `on_resources_released` or globally via
    /// `external_released`), returns [`AllocFailDisposition::Retry`] so the
    /// caller retries immediately instead of stranding `waiter` on an idle
    /// channel.
    pub fn on_alloc_failed(
        &mut self,
        lease: ChannelLease,
        waiter: W,
        external_released: bool,
    ) -> AllocFailDisposition<W> {
        if self.lease_id != lease.id {
            return AllocFailDisposition::Parked;
        }
        if self.release_epoch != lease.release_epoch || external_released {
            return AllocFailDisposition::Retry(
                ChannelLease {
                    id: lease.id,
                    release_epoch: self.release_epoch,
                },
                waiter,
            );
        }
        self.waiters.push_front(waiter);
        self.busy = false;
        self.lease_id = 0;
        AllocFailDisposition::Parked
    }

    /// Record that map registers were released; if the channel is idle, pop
    /// the head waiter and grant it a fresh lease to retry immediately.
    pub fn on_resources_released(&mut self) -> Option<(W, ChannelLease)> {
        self.release_epoch = self.release_epoch.wrapping_add(1);
        if !self.busy {
            self.waiters.pop_front().map(|w| {
                let lease = self.claim_lease();
                (w, lease)
            })
        } else {
            None
        }
    }

    /// Handle `FreeAdapterChannel` / `FreeAdapterObject(DEALLOCATE_OBJECT)`:
    /// advance `release_epoch` and grant the channel to the next queued waiter
    /// if any, or mark it idle.
    pub fn free_channel(&mut self) -> Option<(W, ChannelLease)> {
        self.release_epoch = self.release_epoch.wrapping_add(1);
        if let Some(w) = self.waiters.pop_front() {
            let lease = self.claim_lease();
            Some((w, lease))
        } else {
            self.busy = false;
            self.lease_id = 0;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn description() -> Description {
        Description {
            version: 2,
            master: true,
            scatter_gather: true,
            dma32: true,
            dma64: false,
            maximum_length: 0x1_0000,
            address_width: 0,
        }
    }

    #[test]
    fn an_adapter_s_width_comes_from_the_flags_or_the_stated_width() {
        let width = |d: Description| limits(&d).map(|l| l.width);
        assert_eq!(width(description()), Some(32));
        assert_eq!(
            width(Description {
                dma64: true,
                ..description()
            }),
            Some(64)
        );
        assert_eq!(
            width(Description {
                dma32: false,
                ..description()
            }),
            Some(24)
        );
        // A stated width is version 3's alone.
        let stated = Description {
            address_width: 40,
            ..description()
        };
        assert_eq!(width(stated), Some(32));
        let v3 = Description {
            version: 3,
            ..stated
        };
        assert_eq!(width(v3), Some(40));
        assert_eq!(
            width(Description {
                address_width: 0,
                ..v3
            }),
            Some(32)
        );
        for bad in [1, 23, 65, 200] {
            assert_eq!(
                width(Description {
                    address_width: bad,
                    ..v3
                }),
                None
            );
        }
        // Versions 0 to 3; bus masters only.
        for version in 0..=3 {
            assert!(
                limits(&Description {
                    version,
                    ..description()
                })
                .is_some()
            );
        }
        assert_eq!(
            width(Description {
                version: 4,
                ..description()
            }),
            None
        );
        assert_eq!(
            width(Description {
                master: false,
                ..description()
            }),
            None
        );
    }

    #[test]
    fn an_adapter_reaches_what_its_width_allows() {
        let highest = |width| {
            Limits {
                width,
                map_registers: 1,
            }
            .highest()
        };
        assert_eq!(highest(24), 0xFF_FFFF);
        assert_eq!(highest(32), 0xFFFF_FFFF);
        assert_eq!(highest(40), 0xFF_FFFF_FFFF);
        assert_eq!(highest(64), u64::MAX);
        assert!(reachable(0xFFFF_F000, 0x1000, 0xFFFF_FFFF));
        assert!(!reachable(0xFFFF_F000, 0x1001, 0xFFFF_FFFF));
        assert!(!reachable(0x1_0000_0000, 1, 0xFFFF_FFFF));
        assert!(reachable(0x1_0000_0000, 0, 0xFFFF_FFFF));
        assert!(reachable(u64::MAX, 1, u64::MAX));
        assert!(!reachable(u64::MAX, 2, u64::MAX));
    }

    #[test]
    fn map_registers_are_the_pages_of_the_longest_transfer_and_one() {
        let registers = |maximum_length| {
            limits(&Description {
                maximum_length,
                ..description()
            })
            .unwrap()
            .map_registers
        };
        assert_eq!(registers(0x1_0000), 17);
        assert_eq!(registers(0x1_0001), 18);
        assert_eq!(registers(1), 2);
        assert_eq!(registers(0), 1);
        assert_eq!(registers(u32::MAX), 0x10_0001);
    }

    #[test]
    fn a_buffer_falls_into_the_pieces_of_its_pages() {
        let cut = |offset, length| -> Vec<(usize, u32, u32)> {
            pieces(offset, length)
                .map(|p| (p.page, p.offset, p.length))
                .collect()
        };
        assert_eq!(cut(0, 0x1000), [(0, 0, 0x1000)]);
        assert_eq!(cut(0x10, 0x20), [(0, 0x10, 0x20)]);
        assert_eq!(
            cut(0xF00, 0x1200),
            [(0, 0xF00, 0x100), (1, 0, 0x1000), (2, 0, 0x100)]
        );
        assert_eq!(cut(0xFFF, 2), [(0, 0xFFF, 1), (1, 0, 1)]);
        assert_eq!(cut(5, 0), []);
        // An offset past the first page names a later page.
        assert_eq!(cut(0x2010, 0x10), [(2, 0x10, 0x10)]);
        assert_eq!(span(0, 0x1000), 1);
        assert_eq!(span(0xF00, 0x1200), 3);
        assert_eq!(span(0xFFF, 2), 2);
        assert_eq!(span(5, 0), 0);
        assert_eq!(span(0, u32::MAX), 0x10_0000);
        for (offset, length) in [(0, 1), (0xFFF, 0x3001), (0x800, 0x800), (1, 0x1FFF)] {
            let all: Vec<_> = pieces(offset, length).collect();
            assert_eq!(all.len() as u32, span(offset, length));
            assert_eq!(all.iter().map(|p| p.length).sum::<u32>(), length);
        }
    }

    #[test]
    fn adjacent_pieces_join_into_one_run() {
        let join = |pieces: &[(u64, u32, bool)]| -> Vec<(u64, u32)> {
            let mut runs = Runs::new();
            let mut out = Vec::new();
            for &(address, length, alone) in pieces {
                out.extend(runs.add(address, length, alone));
            }
            out.extend(runs.finish());
            out.iter().map(|r| (r.address, r.length)).collect()
        };
        // Three pages in a row are one run; a gap starts another.
        assert_eq!(
            join(&[
                (0x1F00, 0x100, false),
                (0x2000, 0x1000, false),
                (0x3000, 0x80, false),
                (0x9000, 0x1000, false),
            ]),
            [(0x1F00, 0x1180), (0x9000, 0x1000)]
        );
        // A piece that stands alone joins neither neighbour, even when
        // its address happens to follow or precede theirs.
        assert_eq!(
            join(&[
                (0x1000, 0x1000, false),
                (0x2000, 0x1000, true),
                (0x3000, 0x1000, false),
                (0x4000, 0x1000, false),
            ]),
            [(0x1000, 0x1000), (0x2000, 0x1000), (0x3000, 0x2000)]
        );
        assert_eq!(join(&[]), []);
        assert_eq!(join(&[(0x5000, 7, false)]), [(0x5000, 7)]);
        // A run's length stays within 32 bits, and its end within 64.
        assert_eq!(
            join(&[(0, u32::MAX, false), (u64::from(u32::MAX), 1, false)]),
            [(0, u32::MAX), (u64::from(u32::MAX), 1)]
        );
        assert_eq!(
            join(&[(u64::MAX - 1, 2, false), (0, 1, false)]),
            [(u64::MAX - 1, 2), (0, 1)]
        );
    }

    #[test]
    fn queued_waiter_retries_when_registers_released_during_failed_alloc() {
        let mut q: ChannelQueue<u32> = ChannelQueue::new();
        // Request 1 claims the channel; Request 2 queues behind it.
        let lease1 = q.claim_lease();
        q.waiters_mut().push_back(2);

        // Request 1 finishes -> Request 2 pops and takes lease2 (channel busy).
        let (req2, lease2) = q.release_lease(lease1.id).expect("req2 popped");
        assert_eq!(req2, 2);
        assert!(q.is_busy());

        // While Request 2's map-register allocation fails outside the lock, a
        // concurrent FreeMapRegisters replenishes registers while busy == true.
        assert!(q.on_resources_released().is_none());

        // When Request 2 reacquires the lock and reports allocation failure, it
        // must retry instead of parking stranded on an idle channel.
        let AllocFailDisposition::Retry(refreshed, returned_req) =
            q.on_alloc_failed(lease2, req2, false)
        else {
            unreachable!("waiter was parked on an idle channel after concurrent FreeMapRegisters");
        };
        assert_eq!(returned_req, 2);
        assert_eq!(refreshed.id, lease2.id);
        assert_ne!(refreshed.release_epoch, lease2.release_epoch);
        assert!(q.is_busy());
        // A second failure with a global/external bounce-frame release also retries immediately.
        let AllocFailDisposition::Retry(refreshed2, r2) =
            q.on_alloc_failed(refreshed, returned_req, true)
        else {
            unreachable!("waiter parked despite external bounce-frame release");
        };
        assert_eq!(r2, 2);
        // Without any concurrent release, the waiter parks on an idle channel
        // and the next FreeMapRegisters wakes it.
        assert_eq!(
            q.on_alloc_failed(refreshed2, r2, false),
            AllocFailDisposition::Parked
        );
        assert!(!q.is_busy());
        let (woken, lease3) = q.on_resources_released().expect("parked waiter woken");
        assert_eq!(woken, 2);
        assert!(q.is_busy());
        assert!(q.release_lease(lease3.id).is_none());
        assert!(!q.is_busy());
    }

    #[test]
    fn channel_queue_default_free_channel_reset_and_stale_lease_guards() {
        let mut q: ChannelQueue<u32> = ChannelQueue::default();
        assert!(q.is_empty());
        assert_eq!(q.lease_id(), 0);
        // Releasing an unknown/stale lease on an idle queue is a no-op.
        assert_eq!(q.release_lease(99), None);

        let lease1 = q.claim_lease();
        assert_eq!(q.lease_id(), lease1.id);
        q.try_push_waiter(10).unwrap();
        q.try_push_waiter(20).unwrap();
        assert!(!q.is_empty());
        // Stale lease cannot release or park a waiter.
        let stale = ChannelLease {
            id: lease1.id + 100,
            release_epoch: 0,
        };
        assert_eq!(q.release_lease(stale.id), None);
        assert_eq!(
            q.on_alloc_failed(stale, 77, false),
            AllocFailDisposition::Parked
        );

        // free_channel pops queued waiters one by one, then marks idle.
        let (w1, _l2) = q.free_channel().expect("first waiter");
        assert_eq!(w1, 10);
        let (w2, _l3) = q.free_channel().expect("second waiter");
        assert_eq!(w2, 20);
        assert!(q.is_empty());
        assert_eq!(q.free_channel(), None);
        assert!(!q.is_busy());
        assert_eq!(q.lease_id(), 0);

        // reset clears busy state and parked waiters.
        let _ = q.claim_lease();
        q.try_push_waiter(30).unwrap();
        q.reset();
        assert!(!q.is_busy());
        assert!(q.is_empty());
        assert_eq!(q.lease_id(), 0);
    }

    #[test]
    fn on_alloc_failed_never_reallocates_when_waiters_fill_queue() {
        let mut q: ChannelQueue<u32> = ChannelQueue::new();
        let lease1 = q.claim_lease();
        q.try_push_waiter(2).unwrap();
        let (req2, lease2) = q.release_lease(lease1.id).expect("req2 popped");
        assert!(q.is_busy());
        // Push enough new waiters while `req2` is running outside the lock to
        // hit the VecDeque's current capacity boundary.
        let initial_cap = q.waiters_mut().capacity().max(4);
        for id in 3..(3 + initial_cap as u32) {
            q.try_push_waiter(id).unwrap();
            assert!(
                q.waiters_mut().capacity() > q.waiters_mut().len(),
                "queue left no spare slot for active lease holder's on_alloc_failed (len={}, cap={})",
                q.waiters_mut().len(),
                q.waiters_mut().capacity(),
            );
        }
        let cap_before = q.waiters_mut().capacity();
        assert_eq!(
            q.on_alloc_failed(lease2, req2, false),
            AllocFailDisposition::Parked
        );
        assert_eq!(
            q.waiters_mut().capacity(),
            cap_before,
            "on_alloc_failed allocated under channel lock"
        );
    }
}
