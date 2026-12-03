//! Abstract kernel diagnostic console hub and sink trait.
//!
//! Hardware output transports (early 16550/PL011 UART, UEFI GOP framebuffer
//! console, and future PCIe UART / ring-buffer sinks) implement [`ConsoleSink`]
//! and attach to [`ConsoleHub`] behind `kd::CONSOLE` (`Rank::Console`).
//!
//! No sink method may allocate memory or acquire any lock: `ConsoleHub` runs
//! under `Rank::Console` (Band 4, `HIGH_LEVEL`) and during fatal bugchecks.

#![deny(unsafe_code)]

use crate::arch::Uart;
use alloc::boxed::Box;
use core::fmt;

/// Maximum number of simultaneously attached diagnostic console sinks.
pub const MAX_SINKS: usize = 4;

/// A hardware or virtual sink attached to the kernel diagnostic console.
///
/// Implementations run under `Rank::Console` (`HIGH_LEVEL`) and must neither
/// allocate heap memory nor acquire any kernel lock.
pub trait ConsoleSink: Send {
    /// Short human-readable sink name (for diagnostics).
    #[allow(dead_code)]
    fn name(&self) -> &'static str;

    /// Emit UTF-8 text under the normal exclusive `Rank::Console` lock.
    fn write_str(&mut self, s: &str);

    /// Notification that the kernel has entered fatal bugcheck reporting
    /// (`kd::stop`) via `force_lock()` (`&self` only, avoiding aliasing UB if
    /// another CPU was halted while inside `write_str`).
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
    fn name(&self) -> &'static str {
        "uart"
    }

    fn write_str(&mut self, s: &str) {
        self.put_str(s);
    }

    fn write_str_forced(&self, s: &str) {
        self.put_str(s);
    }
}

enum Slot {
    Empty,
    /// Inline slot for the early boot UART attached before `mm::init`.
    Uart(UartSink),
    /// Dynamically attached sink (allocated outside `Rank::Console`).
    Dyn(Box<dyn ConsoleSink>),
}

/// Fixed-capacity fan-out hub holding all attached diagnostic console sinks.
pub struct ConsoleHub {
    slots: [Slot; MAX_SINKS],
}

impl ConsoleHub {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::Empty, Slot::Empty, Slot::Empty, Slot::Empty],
        }
    }

    /// Attach the early boot UART without heap allocation.
    pub fn set_uart(&mut self, uart: Uart) {
        self.slots[0] = Slot::Uart(UartSink(uart));
    }

    /// True if a boot UART is attached.
    pub fn has_uart(&self) -> bool {
        self.slots.iter().any(|s| matches!(s, Slot::Uart(_)))
    }

    /// Attach a pre-allocated sink in the first free slot. Returns `Err(sink)`
    /// without dropping it if all [`MAX_SINKS`] slots are occupied, so callers
    /// can drop `sink` outside `Rank::Console`.
    pub fn attach(&mut self, sink: Box<dyn ConsoleSink>) -> Result<(), Box<dyn ConsoleSink>> {
        for slot in &mut self.slots {
            if matches!(slot, Slot::Empty) {
                *slot = Slot::Dyn(sink);
                return Ok(());
            }
        }
        Err(sink)
    }

    /// Notify every attached sink that fatal bugcheck output is beginning.
    pub fn on_bugcheck_forced(&self) {
        for slot in &self.slots {
            match slot {
                Slot::Empty => {}
                Slot::Uart(u) => u.on_bugcheck_forced(),
                Slot::Dyn(d) => d.on_bugcheck_forced(),
            }
        }
    }

    /// Format `args` to every attached sink under the normal exclusive lock.
    pub fn write_fmt(&mut self, args: fmt::Arguments<'_>) {
        let _ = fmt::Write::write_fmt(self, args);
    }

    /// Format `args` to every attached sink during fatal bugcheck (`&self`).
    pub fn write_fmt_forced(&self, args: fmt::Arguments<'_>) {
        let mut w = ForcedWriter(self);
        let _ = fmt::Write::write_fmt(&mut w, args);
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

impl fmt::Write for ConsoleHub {
    fn write_str(&mut self, s: &str) -> fmt::Result {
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
