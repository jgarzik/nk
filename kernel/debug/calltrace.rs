//! `trace-image=<name>`: what one image's processes wait in.
//!
//! With the option on the command line, each thread of a process of that
//! image has the system call it is in kept in memory: the service, its
//! first four arguments, and every word of the caller's user-mode stack
//! that points into a mapped image. A call that is still the thread's
//! after [`LONG`] writes one `sys-wait:` line with all of that, the stack
//! words as `image+offset`. The table of calls is `nk_kcore::calltrace`.
//!
//! So a process that stops making progress shows what each of its threads
//! waits in and which of its code asked, which the misses of `trace=miss`
//! cannot: a wait fails nothing. The words are a scan of the stack, not an
//! unwind. Whoever reads the line tells return addresses from the rest
//! with the images' symbols.
//!
//! Nothing is written for calls that return soon, so the boot keeps its
//! pace. The check for long calls rides on the system calls of every
//! process, the traced ones or not, at most once a second.

#![deny(unsafe_code)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::memory::user::{self, UserRange};
use crate::process::process::{self, CurrentProcess};
use nk_bootinfo::BootInfo;
use nk_kcore::calltrace::{Call, Calls, DEPTH, LONG};
use nk_memory::vad::VadKind;

/// The image name asked for, in lower case and NUL-padded: what
/// `EPROCESS.ImageFileName` holds of it is compared.
static IMAGE: nk_kcore::BootOnce<[u8; 32]> = nk_kcore::BootOnce::new();

/// Stack words read for a call.
const WORDS: usize = 512;

static CALLS: SpinLock<Calls> = SpinLock::new(Rank::TableLeaf, Calls::new());

/// Take the option from the command line.
pub(super) fn init(info: &BootInfo) {
    let Some(name) = info.option("trace-image") else {
        return;
    };
    let mut image = [0u8; 32];
    for (to, from) in image.iter_mut().zip(name.bytes()) {
        *to = from.to_ascii_lowercase();
    }
    IMAGE.init(image);
}

/// Whether the current process runs the traced image.
fn traced(image: &[u8; 32]) -> bool {
    CurrentProcess::get().is_some_and(|current| {
        let name = current.with(|process| process.image_file_name());
        name.iter()
            .zip(image)
            .all(|(have, want)| have.to_ascii_lowercase() == *want)
    })
}

/// The stack at `sp`, as far as it can be read: all of `bytes`, or the
/// first word. The count of bytes read.
fn stack(sp: u64, bytes: &mut [u8; WORDS * 8]) -> usize {
    let mut length = bytes.len();
    loop {
        let read = usize::try_from(sp)
            .ok()
            .and_then(|at| UserRange::new(at, length))
            .is_some_and(|range| user::copy_from_user(&mut bytes[..length], range).is_ok());
        if read {
            return length;
        }
        if length == 8 {
            return 0;
        }
        length = 8;
    }
}

/// The current thread's call, with the image words of its stack.
fn current_call(number: u32, arguments: [u64; 4], sp: u64, now: u64) -> Call {
    let mut call = Call {
        pid: process::current_pid(),
        tid: process::current_tid(),
        number,
        arguments,
        entered: now,
        ..Call::NONE
    };
    // Read before the address space is locked: the copy may fault.
    let mut bytes = [0u8; WORDS * 8];
    let have = stack(sp, &mut bytes);
    if let Some(current) = CurrentProcess::get() {
        current.with(|process| {
            let Some(space) = process.space() else {
                return;
            };
            let inner = space.read();
            for word in bytes[..have].as_chunks::<8>().0 {
                if call.depth == DEPTH {
                    break;
                }
                let word = u64::from_le_bytes(*word);
                let Some(vad) = inner.vad_containing(word) else {
                    continue;
                };
                if matches!(vad.kind, VadKind::Mapped { is_image: true, .. }) {
                    call.words[call.depth] = (word, vad.start);
                    call.depth += 1;
                }
            }
        });
    }
    call
}

/// A system call enters from user mode: service `number`, its first
/// arguments, the caller's stack pointer.
pub(crate) fn enter(number: u32, arguments: [u64; 4], sp: u64) {
    let Some(image) = IMAGE.try_get() else {
        return;
    };
    let now = crate::kcore::time::interrupt_time();
    let call = traced(image).then(|| current_call(number, arguments, sp, now));
    let (long, count) = {
        let mut calls = CALLS.lock();
        if let Some(call) = call {
            calls.keep(call);
        }
        calls.long(now)
    };
    for call in &long[..count] {
        write(call, now);
    }
}

/// One stack word of a `sys-wait:` line: the image's file name, cut to
/// fit, and the offset into it.
#[derive(Clone, Copy)]
struct Word {
    image: [u8; 24],
    length: usize,
    offset: u64,
}

/// The stack words of a `sys-wait:` line, written as one piece of the log.
struct Stack {
    words: [Word; DEPTH],
    depth: usize,
}

impl core::fmt::Display for Stack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for word in &self.words[..self.depth] {
            let image = core::str::from_utf8(&word.image[..word.length]).unwrap_or("?");
            write!(f, " {image}+{:#x}", word.offset)?;
        }
        Ok(())
    }
}

/// The `sys-wait:` line of a call that has lasted [`LONG`], unless its
/// thread or process is gone.
fn write(call: &Call, now: u64) {
    let gone = crate::process::cid::lookup_thread(call.tid as u64).is_err();
    let Some(owner) = crate::process::cid::lookup_process(call.pid as u64)
        .ok()
        .filter(|_| !gone)
    else {
        CALLS.lock().forget(call.tid);
        return;
    };
    let mut stack = Stack {
        words: [Word {
            image: [b'?'; 24],
            length: 1,
            offset: 0,
        }; DEPTH],
        depth: call.depth,
    };
    if let Some(space) = owner.space() {
        // Held across `mapped_filename`, so a view unmapped meanwhile does
        // not take its section away.
        let inner = space.read();
        for (to, &(word, start)) in stack.words.iter_mut().zip(&call.words[..call.depth]) {
            to.offset = word - start;
            let path = inner
                .vad_containing(word)
                .filter(|vad| vad.start == start)
                .and_then(|&vad| crate::memory::view::mapped_filename(&inner, vad));
            if let Some(path) = path {
                let leaf = path
                    .iter()
                    .rposition(|&unit| unit == u16::from(b'\\'))
                    .map_or(0, |at| at + 1);
                to.length = 0;
                for (byte, &unit) in to.image.iter_mut().zip(&path[leaf..]) {
                    *byte = u8::try_from(unit)
                        .ok()
                        .filter(u8::is_ascii_graphic)
                        .unwrap_or(b'?');
                    to.length += 1;
                }
            }
        }
    }
    let (pid, tid, number) = (call.pid, call.tid, call.number);
    let [a, b, c, d] = call.arguments;
    let seconds = now.wrapping_sub(call.entered) / (LONG / 5);
    match crate::syscall::meta(number) {
        Some(meta) if number < 0x1000 => super::print(format_args!(
            "sys-wait: pid={pid} tid={tid} {}({a:#x},{b:#x},{c:#x},{d:#x}) for {seconds}s from{stack}\n",
            meta.name
        )),
        _ => super::print(format_args!(
            "sys-wait: pid={pid} tid={tid} #{number:#x}({a:#x},{b:#x},{c:#x},{d:#x}) for {seconds}s from{stack}\n"
        )),
    }
}
