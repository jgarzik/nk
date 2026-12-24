//! System and power information queries for `nkt.exe`: which lengths a class
//! accepts, what it reports back, and how much of the buffer it writes.

use super::{Handle, Log, NtStatus};
use core::ffi::c_void;
use core::fmt::Write as _;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        class: u32,
        information: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn NtPowerInformation(
        level: i32,
        input: *const c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
    ) -> NtStatus;
    fn NtSetThreadExecutionState(new_flags: u32, previous_flags: *mut u32) -> NtStatus;
}

/// What the buffer holds before a query, so that a byte left alone shows.
const UNTOUCHED: u8 = 0xEE;

#[repr(C, align(16))]
struct Buffer([u8; 256]);

impl Buffer {
    const fn new() -> Self {
        Self([UNTOUCHED; 256])
    }

    /// How many bytes from the start were written, up to the last one that
    /// changed.
    fn written(&self) -> usize {
        self.0
            .iter()
            .rposition(|&b| b != UNTOUCHED)
            .map_or(0, |last| last + 1)
    }
}

/// Query `class` with a buffer of `length`: status, reported length, bytes
/// written.
fn system(class: u32, length: u32) -> (u32, u32, usize) {
    let mut buffer = Buffer::new();
    let mut reported = 0xEEEE_EEEE;
    // SAFETY: the buffer is at least `length` bytes; both outlive the call.
    let status = unsafe {
        NtQuerySystemInformation(
            class,
            buffer.0.as_mut_ptr().cast(),
            length,
            &raw mut reported,
        )
    };
    (status as u32, reported, buffer.written())
}

/// Query power `level` with `input` bytes in and `output` bytes out: status,
/// the buffer.
fn power(level: i32, input: u32, output: u32) -> (u32, Buffer) {
    let zeros = Buffer([0; 256]);
    let mut buffer = Buffer::new();
    // SAFETY: both buffers are at least as long as the lengths given.
    let status = unsafe {
        NtPowerInformation(
            level,
            if input == 0 {
                core::ptr::null()
            } else {
                zeros.0.as_ptr().cast()
            },
            input,
            buffer.0.as_mut_ptr().cast(),
            output,
        )
    };
    (status as u32, buffer)
}

const _: () = assert!(size_of::<Handle>() == 8);

pub(super) fn run_info_tests(log: &mut Log) {
    for (class, lengths) in [
        (21, &[0u32, 36, 63, 64, 128][..]),
        (113, &[0, 16]),
        (158, &[0, 1, 16]),
        (185, &[0, 16]),
        (221, &[0, 3, 4, 5]),
    ] {
        write!(log, "NKT info.system: class={class}").ok();
        for &length in lengths {
            let (status, reported, written) = system(class, length);
            write!(log, " {length}:{status:#010x}/{reported}/{written}").ok();
        }
        writeln!(log).ok();
    }
    for level in [12, 16] {
        write!(log, "NKT info.power: level={level}").ok();
        for (input, output) in [(0, 0), (0, 3), (0, 4), (0, 15), (0, 16), (0, 32), (4, 16)] {
            let (status, buffer) = power(level, input, output);
            write!(log, " {input}+{output}:{status:#010x}/{}", buffer.written()).ok();
        }
        writeln!(log).ok();
    }
    // The execution state of the system is what its threads ask for.
    let mut previous = 0;
    // SAFETY: `previous` outlives both calls.
    let (set, seen, reset) = unsafe {
        let set = NtSetThreadExecutionState(0x8000_0003, &raw mut previous);
        let (_, buffer) = power(16, 0, 4);
        let reset = NtSetThreadExecutionState(0x8000_0000, &raw mut previous);
        (set, buffer.0[0] & 3, reset)
    };
    writeln!(
        log,
        "NKT info.execution: set={set:#010x} seen={seen} reset={reset:#010x}/{previous:#x}"
    )
    .ok();
    // A state that is not continuous leaves the continuous one in force.
    let mut seen = [0u32; 3];
    // SAFETY: `seen` outlives the calls.
    let held = unsafe {
        NtSetThreadExecutionState(0x8000_0002, &raw mut seen[0]);
        NtSetThreadExecutionState(0x0000_0001, &raw mut seen[1]);
        let (_, buffer) = power(16, 0, 4);
        NtSetThreadExecutionState(0x8000_0000, &raw mut seen[2]);
        buffer.0[0] & 2
    };
    writeln!(
        log,
        "NKT info.once: before={:#x}/{:#x} after={:#x} held={held}",
        seen[0], seen[1], seen[2]
    )
    .ok();
}
