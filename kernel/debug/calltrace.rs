//! `trace-image=<name>`: what one image's processes wait in.
//!
//! With the option on the command line, each thread of a process of that
//! image has the system call it is in kept in memory: the service, its
//! first four arguments, and every word of the caller's user-mode stack
//! that points into a mapped image. A call that is still the thread's
//! after [`LONG`] writes one `sys-wait:` line with all of that, the stack
//! words as `image+offset`, and a `sys-wait-text:` line for each string of
//! text that its stack points to then: what a thread that waits in a
//! message box is saying. The table of calls is `crate::lib::kcore::calltrace`.
//!
//! So a process that stops making progress shows what each of its threads
//! waits in and which of its code asked, which the misses of `trace=miss`
//! cannot: a wait fails nothing. The words are a scan of the stack, not an
//! unwind. Whoever reads the line tells return addresses from the rest
//! with the images' symbols.
//!
//! A few services say what a process is about to do and are called
//! seldom ([`TOLD`]: a thread created, the process ended, a hard error or
//! an exception raised): each call of one by the image writes a
//! `sys-call:` line of the same shape as it enters, and the thread's next
//! few calls write `sys-next:` lines: what it did about it. Each of those
//! lines is followed by a `sys-ret:` line when the call returns, with what
//! it returned. With
//! `trace=miss`, an
//! exception raised in any user thread writes the stack it was raised on
//! as a `user-exc-stack:` line ([`exception`]), and, if it was raised at
//! an address in no image, where the process's images are mapped as
//! `user-exc-images:` lines: a stray pointer shows by its offset which
//! image it was meant for.
//!
//! Nothing else is written for calls that return soon, so the boot keeps
//! its pace. The check for long calls rides on the system calls of every
//! process, the traced ones or not, at most once a second.

#![deny(unsafe_code)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::calltrace::{Call, Calls, DEPTH, FOLLOW, LONG, same_image};
use crate::lib::memory::vad::VadKind;
use crate::process::process::{self, CurrentProcess};
use crate::syscall::capture::UserHalf;

/// The image name asked for, in lower case and NUL-padded: what
/// `EPROCESS.ImageFileName` holds of it is compared (`same_image`), so a
/// name longer than the field is known by the characters the field keeps.
static IMAGE: crate::lib::kcore::BootOnce<[u8; 32]> = crate::lib::kcore::BootOnce::new();

/// Stack words read for a call.
const WORDS: usize = 512;
/// The services whose every call by the traced image is written.
const TOLD: [&str; 4] = [
    "NtCreateThreadEx",
    "NtTerminateProcess",
    "NtRaiseHardError",
    "NtRaiseException",
];
/// One more such service, named on the command line (`trace-call=`): its
/// length and name.
static ASKED: crate::lib::kcore::BootOnce<(usize, [u8; 48])> = crate::lib::kcore::BootOnce::new();
/// Strings of text written for a long call.
const TEXTS: usize = 8;
/// The most characters of each, and the fewest that make one.
const TEXT: usize = 120;
const LEAST: usize = 6;
/// How far below a stack pointer a stack's guard page is looked for.
const GUARD: u64 = 1 << 20;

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
    if let Some(service) = info.option("trace-call") {
        let mut name = [0u8; 48];
        let length = service.len().min(name.len());
        name[..length].copy_from_slice(&service.as_bytes()[..length]);
        ASKED.init((length, name));
    }
}

/// Whether every call of the service `name` by the traced image is written.
fn told(name: &str) -> bool {
    TOLD.contains(&name)
        || ASKED
            .try_get()
            .is_some_and(|(length, asked)| name.as_bytes() == &asked[..*length])
}

/// Whether the current process runs the traced image.
fn traced(image: &[u8; 32]) -> bool {
    CurrentProcess::get().is_some_and(|current| {
        let name = current.with(|process| process.image_file_name());
        same_image(&name, image)
    })
}

/// The stack at `sp`, as far as it can be read: all of `bytes`, or the
/// first word. The count of bytes read.
fn stack(sp: u64, bytes: &mut [u8; WORDS * 8]) -> usize {
    let mut length = bytes.len();
    loop {
        let read = usize::try_from(sp).ok().is_some_and(|at| {
            UserHalf::new()
                .user_in_buf(at, length)
                .copy_to_slice(&mut bytes[..length])
                .is_ok()
        });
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
// Never inlined, for the same reason as [`exception`]: the system call
// path of an image that is not traced stays shallow.
#[inline(never)]
fn current_call(number: u32, arguments: [u64; 4], sp: u64, now: u64) -> Call {
    let mut call = Call {
        pid: process::current_pid(),
        tid: process::current_tid(),
        number,
        arguments,
        sp,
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
    if super::trace_miss() {
        enter_fatal_miss(number, arguments, sp);
    }
    if let Some(image) = IMAGE.try_get() {
        enter_traced(image, number, arguments, sp);
    }
}

/// Under `trace=miss`, record the user stack of any process that calls
/// `NtRaiseHardError` or terminates with an error status so fail-fast and
/// stowed-exception exits name their caller without a dedicated `trace-image=`
/// rerun. Never inlined so the fast syscall path stays shallow.
#[inline(never)]
fn enter_fatal_miss(number: u32, arguments: [u64; 4], sp: u64) {
    let Some(meta) = crate::syscall::meta(number) else {
        return;
    };
    let interesting = meta.name == "NtRaiseHardError"
        || (meta.name == "NtTerminateProcess" && (arguments[1] & 0x8000_0000) != 0);
    if !interesting {
        return;
    }
    write(&current_call(number, arguments, sp, 0), Line::Call);
}

/// [`enter`] with the option given. Never inlined: the calls it holds
/// make a frame of kilobytes, which the system call path of a boot that
/// traces nothing must not carry on every call.
#[inline(never)]
fn enter_traced(image: &[u8; 32], number: u32, arguments: [u64; 4], sp: u64) {
    let now = crate::kcore::time::interrupt_time();
    let mut call = traced(image).then(|| current_call(number, arguments, sp, now));
    let told = crate::syscall::meta(number).is_some_and(|meta| told(meta.name));
    if let Some(call) = &mut call
        && told
    {
        call.follow = FOLLOW;
    }
    let (following, (long, count)) = {
        let mut calls = CALLS.lock();
        let following = call.is_some_and(|call| calls.keep(call));
        (following, calls.long(now))
    };
    if let Some(call) = &call {
        if told {
            write(call, Line::Call);
        } else if following {
            write(call, Line::Next);
        }
    }
    for call in &long[..count] {
        write(
            call,
            Line::Wait(now.wrapping_sub(call.entered) / (LONG / 5)),
        );
    }
}

/// A system call returns `result` to user mode: write it as a `sys-ret:`
/// line if the call's entry was written.
pub(crate) fn leave(result: u64) {
    let Some(image) = IMAGE.try_get() else {
        return;
    };
    if !traced(image) {
        return;
    }
    let (pid, tid) = (process::current_pid(), process::current_tid());
    if CALLS.lock().shown(tid) {
        super::print(format_args!(
            "sys-ret: pid={pid} tid={tid} -> {result:#x}\n"
        ));
    }
}

/// An exception was raised in the current user thread at `pc`, with the
/// stack pointer `sp`: write the stack as a `user-exc-stack:` line, and
/// the process's images if `pc` is in none of them.
// Never inlined: the stack words read here are a frame of several
// kilobytes, which an exception handler that does not trace must not carry.
#[inline(never)]
pub(crate) fn exception(pc: u64, sp: u64) {
    let now = crate::kcore::time::interrupt_time();
    write(&current_call(0, [0; 4], sp, now), Line::Exception);
    write_images(pc);
}

/// Images of a process written for an exception, and how many a line.
const IMAGES: usize = 128;
const IMAGE_LINE: usize = 6;

/// An image as a `user-exc-images:` line names it: its file name, cut to
/// fit, and where it is mapped.
#[derive(Clone, Copy)]
struct Image {
    name: Word,
    base: u64,
}

impl core::fmt::Display for Image {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = core::str::from_utf8(&self.name.image[..self.name.length]).unwrap_or("?");
        write!(f, " {name}@{:#x}", self.base)
    }
}

/// The `user-exc-images:` lines of the current process, unless `pc` is in
/// one of its images.
fn write_images(pc: u64) {
    let mut images = [Image {
        name: Word::UNNAMED,
        base: 0,
    }; IMAGES];
    let mut count = 0;
    let Some(current) = CurrentProcess::get() else {
        return;
    };
    let stray = current.with(|process| {
        let Some(space) = process.space() else {
            return false;
        };
        // Held across `mapped_filename`, as in `write`.
        let inner = space.read();
        let is_image = |vad: &crate::lib::memory::vad::Vad| {
            matches!(vad.kind, VadKind::Mapped { is_image: true, .. })
        };
        if inner.vad_containing(pc).is_some_and(is_image) {
            return false;
        }
        let mut next = 0;
        while count < IMAGES
            && let Some(&vad) = inner.vad_next(next)
        {
            next = vad.end;
            if is_image(&vad) {
                images[count].base = vad.start;
                if let Some(path) = crate::memory::view::mapped_filename(&inner, vad) {
                    images[count].name.name(&path);
                }
                count += 1;
            }
        }
        true
    });
    if !stray {
        return;
    }
    let (pid, tid) = (process::current_pid(), process::current_tid());
    for line in images[..count].chunks(IMAGE_LINE) {
        super::print(format_args!(
            "user-exc-images: pid={pid} tid={tid}{}\n",
            Images(line)
        ));
    }
}

/// Some images of a `user-exc-images:` line, written as one piece of the
/// log.
struct Images<'a>(&'a [Image]);

impl core::fmt::Display for Images<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|image| image.fmt(f))
    }
}

/// What a line says of its call.
enum Line {
    /// `sys-wait:`: it has lasted this many seconds.
    Wait(u64),
    /// `sys-call:`: it enters one of the [`TOLD`] services.
    Call,
    /// `sys-next:`: it is one of the thread's next calls after that.
    Next,
    /// `user-exc-stack:`: no call, the stack an exception was raised on.
    Exception,
}

/// The UTF-16 text at `at` in the current address space, as ASCII in
/// `to`: [`LEAST`] printable characters or more, up to a NUL or [`TEXT`]
/// of them. The count of characters, zero if that is not text.
fn text_at(at: u64, to: &mut [u8; TEXT]) -> usize {
    let mut units = [0u8; TEXT * 2];
    // To the end of its page if all of it cannot be read: the next page
    // need not be there.
    let in_page = (0x1000 - (at & 0xFFF)).min(TEXT as u64 * 2) & !1;
    let mut have = 0;
    for length in [units.len(), usize::try_from(in_page).unwrap_or(0)] {
        let read = usize::try_from(at).ok().is_some_and(|at| {
            UserHalf::new()
                .user_in_buf(at, length)
                .copy_to_slice(&mut units[..length])
                .is_ok()
        });
        if read {
            have = length;
            break;
        }
    }
    let mut count = 0;
    for unit in units[..have].as_chunks::<2>().0 {
        let byte = match u16::from_le_bytes(*unit) {
            0 => break,
            0x09 | 0x0A | 0x0D => b' ',
            printable @ 0x20..=0x7E => u8::try_from(printable).unwrap_or(b'?'),
            _ => return 0,
        };
        to[count] = byte;
        count += 1;
    }
    if count >= LEAST { count } else { 0 }
}

/// The `sys-wait-text:` lines of a long call: the text that the words of
/// its thread's stack point to now, read in `owner`'s address space.
fn write_texts(call: &Call, owner: &process::Process) {
    let mut texts = [[0u8; TEXT]; TEXTS];
    let mut lengths = [0usize; TEXTS];
    let mut count = 0;
    process::with_attached_process(owner, |_| {
        let mut bytes = [0u8; WORDS * 8];
        let have = stack(call.sp, &mut bytes);
        for word in bytes[..have].as_chunks::<8>().0 {
            if count == TEXTS {
                break;
            }
            let at = u64::from_le_bytes(*word);
            // Nothing just below a stack pointer is read: a stack's guard
            // page is there, and a read would take it from its thread.
            let guard = at < call.sp && call.sp - at < GUARD;
            if at < 0x1_0000 || !at.is_multiple_of(2) || guard {
                continue;
            }
            let mut text = [0u8; TEXT];
            let length = text_at(at, &mut text);
            let known = texts[..count]
                .iter()
                .zip(&lengths)
                .any(|(known, &known_length)| known[..known_length] == text[..length]);
            if length != 0 && !known {
                texts[count] = text;
                lengths[count] = length;
                count += 1;
            }
        }
    });
    let (pid, tid) = (call.pid, call.tid);
    for (text, &length) in texts[..count].iter().zip(&lengths) {
        let text = core::str::from_utf8(&text[..length]).unwrap_or("?");
        super::print(format_args!(
            "sys-wait-text: pid={pid} tid={tid} \"{text}\"\n"
        ));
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

impl Word {
    /// In an image whose file name is not known.
    const UNNAMED: Self = Self {
        image: [b'?'; 24],
        length: 1,
        offset: 0,
    };

    /// Take the image's name from the path of its file.
    fn name(&mut self, path: &[u16]) {
        let leaf = path
            .iter()
            .rposition(|&unit| unit == u16::from(b'\\'))
            .map_or(0, |at| at + 1);
        self.length = 0;
        for (byte, &unit) in self.image.iter_mut().zip(&path[leaf..]) {
            *byte = u8::try_from(unit)
                .ok()
                .filter(u8::is_ascii_graphic)
                .unwrap_or(b'?');
            self.length += 1;
        }
    }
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

/// The line of a call, unless its thread or process is gone; for a call
/// that has lasted [`LONG`], the text its stack points to as well.
fn write(call: &Call, line: Line) {
    let gone = crate::process::cid::lookup_thread(call.tid as u64).is_err();
    let Some(owner) = crate::process::cid::lookup_process(call.pid as u64)
        .ok()
        .filter(|_| !gone)
    else {
        CALLS.lock().forget(call.tid);
        return;
    };
    let mut stack = Stack {
        words: [Word::UNNAMED; DEPTH],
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
                to.name(&path);
            }
        }
    }
    let (pid, tid, number) = (call.pid, call.tid, call.number);
    let [a, b, c, d] = call.arguments;
    let service = Service(number);
    match line {
        Line::Wait(seconds) => {
            super::print(format_args!(
                "sys-wait: pid={pid} tid={tid} {service}({a:#x},{b:#x},{c:#x},{d:#x}) for \
                 {seconds}s from{stack}\n"
            ));
            write_texts(call, &owner);
        }
        Line::Call | Line::Next => {
            let kind = if matches!(line, Line::Call) {
                "call"
            } else {
                "next"
            };
            super::print(format_args!(
                "sys-{kind}: pid={pid} tid={tid} {service}({a:#x},{b:#x},{c:#x},{d:#x}) \
                 from{stack}\n"
            ));
        }
        Line::Exception => super::print(format_args!(
            "user-exc-stack: pid={pid} tid={tid} from{stack}\n"
        )),
    }
}

/// A service as a line names it: by name, or by number if it is one of
/// win32k's.
struct Service(u32);

impl core::fmt::Display for Service {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match crate::syscall::meta(self.0) {
            Some(meta) if self.0 < 0x1000 => f.write_str(meta.name),
            _ => write!(f, "#{:#x}", self.0),
        }
    }
}
