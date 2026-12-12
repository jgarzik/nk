//! Walking a kernel stack by the images' function tables.
//!
//! A walk starts from a register set (`arch::unwind::capture`) and
//! undoes one frame at a time: find the image the program counter is
//! in, find the function's entry in that image's `.pdata`, and let
//! `nk_unwind` compute the registers of the frame beneath. It crosses
//! whatever the tables describe: compiled functions, the assembly
//! stubs, the change of stack around DPC routines, interrupt frames.
//!
//! The walk ends at a frame that returns to address zero: every stack
//! is entered as if called from address zero (`doc/design/image.md`, "Unwind
//! tables"). Code an interrupt stopped at address zero is not the end:
//! it was called through a null pointer, and is in no image.
//!
//! Three things make it fail instead of guess:
//!
//! - **Stack reads are bounded.** A slot is read only if it lies on the
//!   running thread's stack or, at `DISPATCH_LEVEL` and above, on this
//!   processor's DPC stack. Anything else ends the walk.
//! - **Images are read through their ref-pinned views** (`ldr::pin_module`), whole and
//!   constant, so unwind data that points anywhere in its image reads
//!   bytes, never a fault.
//! - **A function with no entry is a leaf only where a leaf can be.** A
//!   leaf calls nothing, so the only place for one is right beneath an
//!   interrupt frame: the code the interrupt stopped. Every other frame
//!   is waiting for a call to return, so its function made a frame and
//!   must have an entry: a missing one (the prebuilt `core` and `alloc`
//!   have none) ends the walk, naming the place. Beneath an interrupt
//!   frame the two cannot be told apart: an interrupted function without
//!   an entry is taken for a leaf, which a prebuilt one need not be.

use super::irql;
use crate::arch::unwind::{self, Regs};
use crate::memory::stack::StackBounds;
use crate::{arch, loader};
use core::fmt;
use nk_pe::modules::Module;
use nk_unwind::UnwindError;

/// Frames a walk visits before it gives up: more than fit on two stacks.
const MAX_FRAMES: usize = 4096;

/// One frame of a walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Frame {
    /// Where the frame resumes: a return address, or the instruction an
    /// interrupt stopped at.
    pub pc: u64,
    pub sp: u64,
    /// Address of the start of the function `pc` is in; `None` for a
    /// leaf, which has no entry to say.
    pub function: Option<u64>,
    /// `pc` is where an interrupt stopped the frame, not a return
    /// address.
    pub interrupted: bool,
}

/// Why a walk stopped before the end of the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkError {
    /// A program counter that is in no loaded image.
    NoImage { pc: u64 },
    /// Code that is waiting for a call to return and has no unwind
    /// entry.
    NoEntry { module: Module, offset: u64 },
    /// The frame could not be undone: bad unwind data, or a stack slot
    /// outside the stacks.
    Unwind {
        module: Module,
        offset: u64,
        error: UnwindError,
    },
    /// More frames than any stack holds.
    TooDeep,
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn name(module: &Module) -> &str {
            core::str::from_utf8(module.name()).unwrap_or("?")
        }
        match self {
            Self::NoImage { pc } => write!(f, "{pc:#x} is in no image"),
            Self::NoEntry { module, offset } => {
                write!(f, "{}+{offset:#x} has no unwind entry", name(module))
            }
            Self::Unwind {
                module,
                offset,
                error,
            } => write!(f, "{}+{offset:#x}: {error:?}", name(module)),
            Self::TooDeep => f.write_str("too many frames"),
        }
    }
}

/// The stacks code on this processor can be running on right now: the
/// thread's own, the segments it holds (`ke::expand`), and at
/// `DISPATCH_LEVEL` the processor's DPC stack.
pub(super) type Stacks = [Option<StackBounds>; 2 * super::thread::MAX_SEGMENTS + 3];

pub(super) fn stacks() -> Stacks {
    let mut stacks: Stacks = [None; 2 * super::thread::MAX_SEGMENTS + 3];
    for (slot, stack) in stacks.iter_mut().zip(super::thread::current_stacks()) {
        *slot = Some(stack);
    }
    // The DPC stack is the processor's, and a thread below
    // DISPATCH_LEVEL can change processors; but it is not on any DPC
    // stack either.
    if irql::current() >= irql::DISPATCH_LEVEL {
        stacks[2 * super::thread::MAX_SEGMENTS + 2] = Some(arch::percpu().dpcs().stack());
    }
    stacks
}

/// The stack `address` is on, if code on this processor can be
/// running on it right now. None before the processor has a thread: the
/// boot stack's bounds are recorded nowhere a stop could read them.
pub(crate) fn stack_holding(address: u64) -> Option<StackBounds> {
    if super::thread::current().is_null() {
        return None;
    }
    stacks()
        .into_iter()
        .flatten()
        .find(|stack| stack.base <= address && address < stack.top)
}

/// Read the stack slot at `address`, if it lies within `stacks`.
///
/// # Safety
/// Every stack range in `stacks` must be a live mapped kernel stack of the
/// running thread or processor that remains mapped for this call.
pub(super) unsafe fn read_slot(stacks: &Stacks, address: u64) -> Option<u64> {
    let on = |stack: &StackBounds| {
        address
            .checked_add(8)
            .is_some_and(|end| stack.base <= address && end <= stack.top)
    };
    if !address.is_multiple_of(8) || !stacks.iter().flatten().any(on) {
        return None;
    }
    // SAFETY: an aligned slot inside a kernel stack, which is mapped for
    // as long as its thread or processor exists; both are running this.
    Some(unsafe { (address as *const u64).read_volatile() })
}

/// Walk the current stack from `start`, calling `visit` with each frame,
/// innermost first. Returns the number of frames once the walk reaches
/// the end of the stack.
///
/// `start` is a capture, or the registers of code an interrupt stopped
/// (`interrupted`); the frames it describes must still be live: call
/// this from the function that captured, or from one it calls.
pub(crate) fn walk(
    start: &Regs,
    interrupted: bool,
    mut visit: impl FnMut(&Frame),
) -> Result<usize, WalkError> {
    let stacks = stacks();
    // SAFETY: `stacks` describes live kernel stacks of the running thread/CPU.
    let mut read = |address| unsafe { read_slot(&stacks, address) };
    let (mut regs, mut interrupted) = (*start, interrupted);
    for count in 0..MAX_FRAMES {
        let (pc, sp) = (unwind::pc(&regs), unwind::sp(&regs));
        if pc == 0 && !interrupted {
            return Ok(count);
        }
        let view = loader::pin_module(pc).ok_or(WalkError::NoImage { pc })?;
        let module = *view.module();
        let offset = pc - module.base;
        let Ok(rva) = u32::try_from(offset) else {
            return Err(WalkError::NoEntry { module, offset });
        };
        let step = unwind::step(
            view.bytes(),
            module.pdata,
            rva,
            &regs,
            !interrupted,
            &mut read,
        );
        drop(view);
        let failed = |error| WalkError::Unwind {
            module,
            offset,
            error,
        };
        let mut frame = Frame {
            pc,
            sp,
            function: None,
            interrupted,
        };
        match step.map_err(failed)? {
            Some(step) => {
                frame.function = Some(module.base + u64::from(step.function));
                (regs, interrupted) = (step.regs, step.interrupted);
            }
            // Only interrupted code can be a leaf.
            None if interrupted => {
                regs = unwind::leaf(&regs, &mut read).map_err(failed)?;
                interrupted = false;
            }
            None => return Err(WalkError::NoEntry { module, offset }),
        }
        visit(&frame);
    }
    Err(WalkError::TooDeep)
}

/// [`RtlCaptureStackBackTrace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcapturestackbacktrace):
/// walk the calling thread's stack, skipping `frames_to_skip` frames above
/// this call, and store up to `frames_to_capture` return addresses into
/// `back_trace`. Returns the number of frames captured.
///
/// # Safety
/// `back_trace` is writable for `frames_to_capture` pointers;
/// `back_trace_hash` is null or writable.
#[allow(non_snake_case)]
#[inline(never)]
pub(crate) unsafe extern "C" fn RtlCaptureStackBackTrace(
    frames_to_skip: u32,
    frames_to_capture: u32,
    back_trace: *mut *mut core::ffi::c_void,
    back_trace_hash: *mut u32,
) -> u16 {
    if back_trace.is_null() || frames_to_capture == 0 {
        if !back_trace_hash.is_null() {
            // SAFETY: per the contract.
            unsafe { back_trace_hash.write_unaligned(0) };
        }
        return 0;
    }
    let regs = unwind::capture();
    let skip = (frames_to_skip as usize).saturating_add(1);
    let max = (frames_to_capture as usize).min(usize::from(u16::MAX));
    let mut seen = 0usize;
    let mut captured = 0usize;
    let mut hash = 0u32;
    walk(&regs, false, |frame| {
        if seen >= skip && captured < max {
            let slot = back_trace.wrapping_add(captured);
            // SAFETY: `back_trace` has room for `frames_to_capture` pointers (`captured < max`).
            unsafe {
                slot.write_unaligned(crate::rt::usize_from_u64(frame.pc) as *mut core::ffi::c_void);
            }
            #[expect(
                clippy::cast_possible_truncation,
                reason = "back-trace hash intentionally sums low 32 bits of each frame PC"
            )]
            {
                hash = hash.wrapping_add(frame.pc as u32);
            }
            captured += 1;
        }
        seen += 1;
    })
    .ok();
    if !back_trace_hash.is_null() {
        // SAFETY: per the contract.
        unsafe { back_trace_hash.write_unaligned(hash) };
    }
    u16::try_from(captured).unwrap_or(u16::MAX)
}

/// `KeCapturePersistentThreadState` (undocumented): crash-dump triage helper
/// that serialises a minidump header for live kernel dump telemetry. NK writes
/// no crash dumps, so this returns 0 bytes captured.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) extern "C" fn KeCapturePersistentThreadState(
    _context: *mut core::ffi::c_void,
    _thread: *mut crate::kcore::thread::Thread,
    _bugcheck_code: u32,
    _param1: usize,
    _param2: usize,
    _param3: usize,
    _param4: usize,
    _virtual_address: *mut core::ffi::c_void,
) -> u32 {
    0
}
