//! Abstract kernel diagnostic console hub and sink trait.
//!
//! Hardware output transports (early 16550/PL011 UART, UEFI GOP framebuffer
//! console, and future PCIe UART / netconsole sinks) implement [`ConsoleSink`]
//! and attach to [`ConsoleHub`] behind `kd::CONSOLE` (`Rank::Console`).
//!
//! Slot 0 is reserved exclusively for the zero-allocation boot UART attached
//! before `mm::init`; dynamic sinks attach into `1..MAX_SINKS` so `set_uart`
//! can never drop a `Box<dyn ConsoleSink>` under `Rank::Console`.
//!
//! No sink method may allocate memory or acquire any lock: `ConsoleHub` runs
//! under `Rank::Console` (Band 4, `HIGH_LEVEL`) and during fatal bugchecks.

#![deny(unsafe_code)]

use crate::arch::Uart;
use alloc::boxed::Box;
use core::fmt;

/// Maximum number of simultaneously attached diagnostic console sinks.
pub(crate) const MAX_SINKS: usize = 4;

/// Static pre-`mm::map` log buffer replayed into the GOP console once mapped.
const EARLY_LOG_CAP: usize = 4096;

/// A hardware or virtual sink attached to the kernel diagnostic console.
///
/// Implementations run under `Rank::Console` (`HIGH_LEVEL`) and must neither
/// allocate heap memory nor acquire any kernel lock.
pub(crate) trait ConsoleSink: Send {
    /// Emit UTF-8 text under the normal exclusive `Rank::Console` lock.
    fn write_str(&mut self, s: &str);

    /// Synchronized notification that a display driver claimed (`true`) or
    /// released (`false`) ownership of the boot framebuffer.
    fn on_display_ownership_change(&mut self, _owned: bool) {}

    /// Optional `(normal_writes, skipped_while_owned)` counters for diagnostics.
    #[allow(dead_code)]
    fn fb_stats(&self) -> Option<(u64, u64)> {
        None
    }

    /// Notification that the kernel has entered fatal bugcheck reporting
    /// (`kd::stop`) via `force_lock()` (`&self` only, avoiding aliasing UB if
    /// another CPU was halted while inside `write_str`). Must be idempotent
    /// and re-entrancy safe.
    fn on_bugcheck_forced(&self) {}

    /// Emit UTF-8 text during fatal bugcheck reporting via `force_lock()`.
    fn write_str_forced(&self, s: &str);
}

struct UartSink(Uart);

impl UartSink {
    fn put_str(&self, s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                self.0.put(b'\r');
            }
            self.0.put(b);
        }
    }
}

impl ConsoleSink for UartSink {
    fn write_str(&mut self, s: &str) {
        self.put_str(s);
    }

    fn write_str_forced(&self, s: &str) {
        self.put_str(s);
    }
}

enum Slot {
    Empty,
    /// Inline slot 0 for the early boot UART attached before `mm::init`.
    Uart(UartSink),
    /// Dynamically attached sink (allocated outside `Rank::Console`).
    Dyn(Box<dyn ConsoleSink>),
}

/// Fixed-capacity fan-out hub holding all attached diagnostic console sinks.
pub(crate) struct ConsoleHub {
    slots: [Slot; MAX_SINKS],
    early_buf: [u8; EARLY_LOG_CAP],
    early_len: usize,
    early_open: bool,
}

impl ConsoleHub {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [Slot::Empty, Slot::Empty, Slot::Empty, Slot::Empty],
            early_buf: [0; EARLY_LOG_CAP],
            early_len: 0,
            early_open: true,
        }
    }

    /// Attach the early boot UART in dedicated slot 0 without heap allocation.
    pub(crate) fn set_uart(&mut self, uart: Uart) {
        self.slots[0] = Slot::Uart(UartSink(uart));
    }

    /// True if a boot UART is attached in slot 0.
    pub(crate) fn has_uart(&self) -> bool {
        matches!(self.slots[0], Slot::Uart(_))
    }

    /// Stop recording early boot lines once late console init completes.
    pub(crate) fn close_early_log(&mut self) {
        self.early_open = false;
    }

    /// Attach a pre-allocated sink in the first free dynamic slot (`1..MAX_SINKS`),
    /// replaying any buffered early boot text into it. Returns `Err(sink)`
    /// without dropping it if all dynamic slots are occupied, so callers can
    /// drop `sink` outside `Rank::Console`.
    pub(crate) fn attach_with_early_replay(
        &mut self,
        mut sink: Box<dyn ConsoleSink>,
    ) -> Result<(), Box<dyn ConsoleSink>> {
        let Some(slot) = self.slots[1..]
            .iter_mut()
            .find(|s| matches!(s, Slot::Empty))
        else {
            return Err(sink);
        };
        if self.early_len > 0
            && let Ok(text) = core::str::from_utf8(&self.early_buf[..self.early_len])
        {
            sink.write_str(text);
        }
        self.early_open = false;
        *slot = Slot::Dyn(sink);
        Ok(())
    }

    /// Propagate a display ownership transition (`InbvNotifyDisplayOwnershipChange`)
    /// synchronously under `Rank::Console` so no in-flight VRAM writes survive.
    pub(crate) fn on_display_ownership_change(&mut self, owned: bool) {
        for slot in &mut self.slots[1..] {
            if let Slot::Dyn(d) = slot {
                d.on_display_ownership_change(owned);
            }
        }
    }

    /// Query framebuffer console `(normal_writes, skipped_while_owned)` counters.
    #[allow(dead_code)]
    pub(crate) fn fb_stats(&self) -> Option<(u64, u64)> {
        for slot in &self.slots[1..] {
            if let Slot::Dyn(d) = slot
                && let Some(stats) = d.fb_stats()
            {
                return Some(stats);
            }
        }
        None
    }

    /// Notify every attached sink that fatal bugcheck output is beginning.
    pub(crate) fn on_bugcheck_forced(&self) {
        for slot in &self.slots {
            match slot {
                Slot::Empty => {}
                Slot::Uart(u) => u.on_bugcheck_forced(),
                Slot::Dyn(d) => d.on_bugcheck_forced(),
            }
        }
    }

    /// Format `args` to every attached sink under the normal exclusive lock.
    pub(crate) fn write_fmt(&mut self, args: fmt::Arguments<'_>) {
        fmt::Write::write_fmt(self, args).ok();
    }

    /// Format `args` to the UART sink only (used for high-volume machine-parsed
    /// ledger dumps such as `NK-EXPORT` / `NK-SVC` so they do not flood the
    /// GOP framebuffer at `HIGH_LEVEL`).
    pub(crate) fn write_fmt_uart_only(&mut self, args: fmt::Arguments<'_>) {
        if let Slot::Uart(ref mut u) = self.slots[0] {
            let mut w = UartOnlyWriter(u);
            fmt::Write::write_fmt(&mut w, args).ok();
        }
    }

    /// Format `args` to every attached sink during fatal bugcheck (`&self`).
    pub(crate) fn write_fmt_forced(&self, args: fmt::Arguments<'_>) {
        let mut w = ForcedWriter(self);
        fmt::Write::write_fmt(&mut w, args).ok();
    }

    fn record_early(&mut self, s: &str) {
        if !self.early_open || self.early_len >= EARLY_LOG_CAP {
            return;
        }
        let avail = EARLY_LOG_CAP - self.early_len;
        let bytes = s.as_bytes();
        let mut take = bytes.len().min(avail);
        // Never split a multi-byte UTF-8 sequence at the buffer edge.
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        if take > 0 {
            self.early_buf[self.early_len..self.early_len + take].copy_from_slice(&bytes[..take]);
            self.early_len += take;
        }
    }
}

impl fmt::Write for ConsoleHub {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.record_early(s);
        for slot in &mut self.slots {
            match slot {
                Slot::Empty => {}
                Slot::Uart(u) => u.write_str(s),
                Slot::Dyn(d) => d.write_str(s),
            }
        }
        Ok(())
    }
}

struct UartOnlyWriter<'a>(&'a mut UartSink);

impl fmt::Write for UartOnlyWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(s);
        Ok(())
    }
}

struct ForcedWriter<'a>(&'a ConsoleHub);

impl fmt::Write for ForcedWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for slot in &self.0.slots {
            match slot {
                Slot::Empty => {}
                Slot::Uart(u) => u.write_str_forced(s),
                Slot::Dyn(d) => d.write_str_forced(s),
            }
        }
        Ok(())
    }
}
