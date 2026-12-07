//! Pure Plug and Play notification registration table and drain lifecycle
//! (`IoRegisterPlugPlayNotification` / `IoUnregisterPlugPlayNotificationEx`).
//!
//! Handles are monotonic non-zero identifiers (`id << 4`) that are never reused,
//! eliminating address-reuse ABA races. External unregistration attaches an
//! opaque waiter token `W` (an event reference in the kernel) so the caller
//! blocks on an event instead of polling when a callback is active on another
//! thread; self-unregistration from inside a running callback defers removal
//! and object-reference release until the last active callback returns.

use alloc::vec::Vec;

/// Parameters describing one PnP notification registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    /// `IO_NOTIFICATION_EVENT_CATEGORY` (`EVENT_CATEGORY_*`).
    pub category: u32,
    /// Interface class GUID (for `EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE`).
    pub class: [u8; 16],
    /// Target physical device object address (for target-device change).
    pub target: usize,
    /// File object pointer address (for target-device change).
    pub file: usize,
    /// Driver object pointer address (owned reference held until removal).
    pub driver: usize,
    /// Callback routine address.
    pub callback: usize,
    /// Opaque driver context passed to `callback`.
    pub context: usize,
}

/// Callback dispatch target returned by [`Registrations::begin_call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveCall {
    pub callback: usize,
    pub context: usize,
}

/// Driver and optional target PDO references owned by a removed registration,
/// returned to the caller so OB dereference runs outside the registration lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasedRefs {
    pub driver: usize,
    pub target: usize,
}

/// Outcome of [`Registrations::unregister`].
#[derive(Debug, PartialEq, Eq)]
pub enum Unregistered {
    /// No callback was running: registration removed immediately; caller must
    /// release [`ReleasedRefs`] outside the lock.
    Gone(ReleasedRefs),
    /// The calling thread is currently executing this registration's callback:
    /// removal and reference release are deferred to [`Registrations::finish_call`].
    WhenItReturns,
    /// A callback is running on another thread: waiter was registered and will
    /// be returned from [`Registrations::finish_call`] once the last active
    /// callback returns (after [`ReleasedRefs`] have been released).
    Wait,
    /// A callback is running on another thread, but no waiter token could be
    /// allocated (caller should fall back to a brief delay and retry drain).
    WaitFallback,
    /// Unknown handle or already claimed by another unregister call.
    Invalid,
}

/// Outcome of [`Registrations::finish_call`].
#[derive(Debug, PartialEq, Eq)]
pub enum Finished<W> {
    /// Registration remains active or still has another callback running.
    Continue,
    /// Last active callback returned on an unregistered entry: entry removed;
    /// caller must release `refs` and then wake `waiter` (if any) outside lock.
    Removed {
        refs: ReleasedRefs,
        waiter: Option<W>,
    },
}

struct Entry<W> {
    handle: u64,
    spec: Spec,
    calls: u32,
    active_callers: Vec<usize>,
    gone: bool,
    self_unregistered: bool,
    waiter: Option<W>,
}

/// Table of active and draining PnP notification registrations.
pub struct Registrations<W> {
    entries: Vec<Entry<W>>,
    next_seq: u64,
}

impl<W> Registrations<W> {
    /// Empty registration table.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 0,
        }
    }

    /// Number of entries currently tracked (active plus draining).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no registrations are tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a new registration, returning its unique non-zero handle.
    /// Returns `None` on allocation failure.
    pub fn register(&mut self, spec: Spec) -> Option<u64> {
        self.entries.try_reserve(1).ok()?;
        self.next_seq = self.next_seq.checked_add(1)?;
        // Shift left by 4 so handles are always non-zero, aligned, and never
        // collide with small integers or reused heap addresses.
        let handle = self.next_seq.checked_shl(4)?;
        self.entries.push(Entry {
            handle,
            spec,
            calls: 0,
            active_callers: Vec::new(),
            gone: false,
            self_unregistered: false,
            waiter: None,
        });
        Some(handle)
    }

    /// Snapshot handles of all active registrations matching `category` and
    /// interface `class`.
    pub fn matching_interface(&self, category: u32, class: &[u8; 16]) -> Vec<u64> {
        let mut out = Vec::new();
        for entry in &self.entries {
            if !entry.gone && entry.spec.category == category && entry.spec.class == *class {
                if out.try_reserve(1).is_err() {
                    break;
                }
                out.push(entry.handle);
            }
        }
        out
    }

    /// Snapshot `(handle, file)` pairs of all active registrations matching
    /// `category` and target PDO `target`.
    pub fn matching_target(&self, category: u32, target: usize) -> Vec<(u64, usize)> {
        let mut out = Vec::new();
        for entry in &self.entries {
            if !entry.gone && entry.spec.category == category && entry.spec.target == target {
                if out.try_reserve(1).is_err() {
                    break;
                }
                out.push((entry.handle, entry.spec.file));
            }
        }
        out
    }

    /// Begin a callback invocation for `handle` on `thread`.
    /// Returns `None` if unregistered, wrong category, or out of memory.
    pub fn begin_call(&mut self, handle: u64, category: u32, thread: usize) -> Option<ActiveCall> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.handle == handle && e.spec.category == category && !e.gone)?;
        entry.active_callers.try_reserve(1).ok()?;
        entry.calls = entry.calls.checked_add(1)?;
        entry.active_callers.push(thread);
        Some(ActiveCall {
            callback: entry.spec.callback,
            context: entry.spec.context,
        })
    }

    /// Complete one callback invocation for `handle` on `thread`.
    pub fn finish_call(&mut self, handle: u64, thread: usize) -> Finished<W> {
        let Some(at) = self.entries.iter().position(|e| e.handle == handle) else {
            return Finished::Continue;
        };
        let entry = &mut self.entries[at];
        entry.calls = entry.calls.saturating_sub(1);
        if let Some(pos) = entry.active_callers.iter().position(|&t| t == thread) {
            entry.active_callers.swap_remove(pos);
            if entry.active_callers.is_empty() {
                entry.active_callers = Vec::new();
            }
        }
        if entry.calls == 0 && entry.gone && (entry.self_unregistered || entry.waiter.is_some()) {
            let removed = self.remove_at(at);
            return Finished::Removed {
                refs: ReleasedRefs {
                    driver: removed.spec.driver,
                    target: removed.spec.target,
                },
                waiter: removed.waiter,
            };
        }
        Finished::Continue
    }

    /// Claim and unregister `handle` on behalf of `thread`.
    ///
    /// If another thread is currently executing the callback, `make_waiter` is
    /// invoked (under the caller's lock) to attach a waiter token that
    /// [`Self::finish_call`] will return when `calls` drops to zero.
    pub fn unregister(
        &mut self,
        handle: u64,
        thread: usize,
        make_waiter: impl FnOnce() -> Option<W>,
    ) -> Unregistered {
        let Some(at) = self.entries.iter().position(|e| e.handle == handle) else {
            return Unregistered::Invalid;
        };
        let entry = &mut self.entries[at];
        if entry.gone {
            return Unregistered::Invalid;
        }
        entry.gone = true;
        if entry.calls == 0 {
            let removed = self.remove_at(at);
            return Unregistered::Gone(ReleasedRefs {
                driver: removed.spec.driver,
                target: removed.spec.target,
            });
        }
        if entry.active_callers.contains(&thread) {
            entry.self_unregistered = true;
            return Unregistered::WhenItReturns;
        }
        if let Some(waiter) = make_waiter() {
            entry.waiter = Some(waiter);
            Unregistered::Wait
        } else {
            // Leave `gone = true` with `self_unregistered = false` and
            // `waiter = None` so fallback polling can finalize via `try_finalize`.
            Unregistered::WaitFallback
        }
    }

    /// Fallback finalizer used only when [`Self::unregister`] returned
    /// [`Unregistered::WaitFallback`] because a waiter event could not be
    /// allocated: returns `Some(refs)` once `calls == 0`.
    pub fn try_finalize_fallback(&mut self, handle: u64) -> Option<ReleasedRefs> {
        let at = self.entries.iter().position(|e| e.handle == handle)?;
        let entry = &self.entries[at];
        (entry.gone && entry.calls == 0 && !entry.self_unregistered && entry.waiter.is_none()).then(
            || {
                let removed = self.remove_at(at);
                ReleasedRefs {
                    driver: removed.spec.driver,
                    target: removed.spec.target,
                }
            },
        )
    }

    fn remove_at(&mut self, at: usize) -> Entry<W> {
        let removed = self.entries.swap_remove(at);
        if self.entries.is_empty() {
            self.entries = Vec::new();
        }
        removed
    }
}

impl<W> Default for Registrations<W> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAT_IFACE: u32 = 2;
    const CAT_TARGET: u32 = 3;

    fn sample_spec(category: u32) -> Spec {
        Spec {
            category,
            class: [0xAB; 16],
            target: if category == CAT_TARGET { 0x1000 } else { 0 },
            file: if category == CAT_TARGET { 0x2000 } else { 0 },
            driver: 0x3000,
            callback: 0x4000,
            context: 0x5000,
        }
    }

    #[test]
    fn register_match_and_immediate_unregister() {
        let mut table: Registrations<usize> = Registrations::new();
        let h1 = table.register(sample_spec(CAT_IFACE)).unwrap();
        let h2 = table.register(sample_spec(CAT_TARGET)).unwrap();
        assert_ne!(h1, 0);
        assert_ne!(h1, h2);
        assert_eq!(
            table.matching_interface(CAT_IFACE, &[0xAB; 16]),
            alloc::vec![h1]
        );
        assert_eq!(
            table.matching_target(CAT_TARGET, 0x1000),
            alloc::vec![(h2, 0x2000)]
        );

        assert_eq!(
            table.unregister(h1, 10, || Some(99)),
            Unregistered::Gone(ReleasedRefs {
                driver: 0x3000,
                target: 0
            })
        );
        // Double unregister and stale handle are rejected (no ABA reuse).
        assert_eq!(table.unregister(h1, 10, || Some(99)), Unregistered::Invalid);
        let h3 = table.register(sample_spec(CAT_IFACE)).unwrap();
        assert_ne!(h3, h1);
    }

    #[test]
    fn self_unregister_inside_callback_defers_cleanup_until_return() {
        let mut table: Registrations<usize> = Registrations::new();
        let h = table.register(sample_spec(CAT_TARGET)).unwrap();
        let call = table.begin_call(h, CAT_TARGET, 42).unwrap();
        assert_eq!(
            call,
            ActiveCall {
                callback: 0x4000,
                context: 0x5000
            }
        );

        assert_eq!(
            table.unregister(h, 42, || Some(77)),
            Unregistered::WhenItReturns
        );
        // Second unregister fails immediately; no new calls may start.
        assert_eq!(table.unregister(h, 99, || Some(88)), Unregistered::Invalid);
        assert_eq!(table.begin_call(h, CAT_TARGET, 99), None);

        assert_eq!(
            table.finish_call(h, 42),
            Finished::Removed {
                refs: ReleasedRefs {
                    driver: 0x3000,
                    target: 0x1000
                },
                waiter: None
            }
        );
        assert!(table.is_empty());
    }

    #[test]
    fn external_unregister_waits_for_active_callback_and_wakes_event() {
        let mut table: Registrations<usize> = Registrations::new();
        let h = table.register(sample_spec(CAT_IFACE)).unwrap();
        assert!(table.begin_call(h, CAT_IFACE, 10).is_some());
        assert!(table.begin_call(h, CAT_IFACE, 11).is_some());

        // Thread 20 unregisters while threads 10 & 11 are inside callbacks.
        assert_eq!(table.unregister(h, 20, || Some(0xBEEF)), Unregistered::Wait);
        assert_eq!(
            table.unregister(h, 21, || Some(0xCAFE)),
            Unregistered::Invalid
        );

        // First callback finishes -> still one active.
        assert_eq!(table.finish_call(h, 10), Finished::Continue);
        // Second callback finishes -> entry removed and waiter 0xBEEF woken.
        assert_eq!(
            table.finish_call(h, 11),
            Finished::Removed {
                refs: ReleasedRefs {
                    driver: 0x3000,
                    target: 0
                },
                waiter: Some(0xBEEF)
            }
        );
        assert!(table.is_empty());
    }

    #[test]
    fn fallback_drain_when_waiter_allocation_fails() {
        let mut table: Registrations<usize> = Registrations::new();
        let h = table.register(sample_spec(CAT_IFACE)).unwrap();
        assert!(table.begin_call(h, CAT_IFACE, 10).is_some());
        assert_eq!(table.unregister(h, 20, || None), Unregistered::WaitFallback);
        assert_eq!(table.try_finalize_fallback(h), None);
        assert_eq!(table.finish_call(h, 10), Finished::Continue);
        assert_eq!(
            table.try_finalize_fallback(h),
            Some(ReleasedRefs {
                driver: 0x3000,
                target: 0
            })
        );
        assert!(table.is_empty());
    }
}
