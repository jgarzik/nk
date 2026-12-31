//! Hard errors: `NtRaiseHardError` and the kernel-mode calls that raise one.
//!
//! An error goes to the exception port of the process that raises it, or
//! else to the default hard-error port, which is `csrss.exe`'s, and the
//! raising thread waits for the answer; `alpc::harderror` is that leg, and
//! [`crate::lib::executive::harderror`] holds the rules. An error raised to
//! shut the system down stops it here, whatever the process's error mode is and
//! before any port is asked.

use crate::alpc::harderror as ports;
use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::executive::harderror::{HardError, Refused, check, response};
use crate::lib::memory::protect::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
use crate::memory::vm;
use crate::object::object::Opaque;
use crate::process::process;
use crate::syscall::capture::{
    HardErrorStrings, PreviousMode, Requestor, current_thread_error_mode,
};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::ex::{DELAYED_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::harderror::{
    MAXIMUM_HARDERROR_PARAMETERS, OPTION_OK_NO_WAIT, OPTION_SHUTDOWN_SYSTEM,
    RESPONSE_RETURN_TO_CALLER,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

/// The arguments of a hard error whose parameters are still to be captured,
/// or the status that refuses them.
pub(super) fn judge(
    status: NTSTATUS,
    count: u32,
    string_mask: u32,
    has_parameters: bool,
    options: u32,
) -> Result<HardError, NtError> {
    check(count, has_parameters, options).map_err(|refused| match refused {
        Refused::Parameters => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2),
        Refused::Options => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4),
    })?;
    Ok(HardError {
        status: status.cast_unsigned(),
        count,
        string_mask,
        parameters: [0; MAXIMUM_HARDERROR_PARAMETERS],
        options,
    })
}

/// Raise `error`: what the call returns, and the answer it hands back,
/// which is there to write even when the call fails.
pub(super) fn raise(
    rq: &Requestor<'_>,
    error: &HardError,
    strings: &HardErrorStrings,
) -> (NtResult, u32) {
    let unanswered = |outcome| (outcome, RESPONSE_RETURN_TO_CALLER);
    if error.options == OPTION_SHUTDOWN_SYSTEM
        && let Err(refused) =
            rq.require_privilege(crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE)
    {
        return unanswered(Err(refused));
    }
    if error.stops_the_system() {
        stop(error, strings);
    }
    let mode =
        process::with_active_address_space(process::Process::default_hard_error_mode).unwrap_or(0);
    let reported = error.is_reported(mode, current_thread_error_mode());
    log(error, strings, reported);
    if !reported {
        return unanswered(Ok(NtSuccess::SUCCESS));
    }
    let port = match process::current_exception_port() {
        Some(port) => port,
        None => match ports::default_port() {
            // Do not send the default hard-error port owner's own error back
            // to the port it serves, which would deadlock its server thread.
            Some(port) if !ports::is_owner(&port, process::current_pid()) => port,
            _ => return unanswered(Ok(NtSuccess::SUCCESS)),
        },
    };
    let mut told = *error;
    let copies = match rq.mode() {
        PreviousMode::User => Ok(None),
        PreviousMode::Kernel if strings.iter().all(Option::is_none) => Ok(None),
        PreviousMode::Kernel => UserStrings::new(&mut told, strings).map(Some),
    };
    let body = told.body(crate::kcore::time::system_time().cast_signed());
    let answer = copies.and_then(|_copies| ports::ask(&port, rq.mode(), &body));
    match answer {
        Ok(reply) => (Ok(NtSuccess::SUCCESS), response(&reply)),
        Err(failed) => unanswered(Err(failed)),
    }
}

/// Stop the system with the error's status as the bugcheck code and its
/// first four parameters as the bugcheck's; one that is a string becomes
/// the address of a copy the kernel holds.
fn stop(error: &HardError, strings: &HardErrorStrings) -> ! {
    let copies: [Option<UNICODE_STRING>; MAXIMUM_HARDERROR_PARAMETERS] =
        core::array::from_fn(|index| {
            let text = strings[index].as_ref()?;
            let length = u16::try_from(text.len() * 2).ok()?;
            Some(UNICODE_STRING {
                Length: length,
                MaximumLength: length,
                Buffer: text.as_ptr().cast_mut(),
            })
        });
    let mut data = [0usize; 5];
    data[0] = error.status as usize;
    for (index, slot) in data[1..].iter_mut().enumerate() {
        *slot = match &copies[index] {
            Some(copy) => core::ptr::from_ref(copy).addr(),
            None => error.parameters[index],
        };
    }
    crate::debug::bugcheck_with(
        data,
        format_args!(
            "0x{:08X} a hard error shut the system down ({:#x}, {:#x}, {:#x}, {:#x}) {}",
            error.status,
            data[1],
            data[2],
            data[3],
            data[4],
            texts(strings)
        ),
    )
}

/// Say on the console that `error` was raised. NK's own: Windows leaves the
/// telling to the port's owner.
fn log(error: &HardError, strings: &HardErrorStrings, reported: bool) {
    kprintln!(
        "ex: hard error {:#010x} in pid {}, {} parameters {:x?} {}{}",
        error.status,
        process::current_pid(),
        error.count,
        &error.parameters[..error.count as usize],
        texts(strings),
        if reported { "" } else { "(not reported)" },
    );
}

/// The strings among the parameters, for people, with control characters
/// escaped so a program cannot forge console or bugcheck lines.
fn texts(strings: &HardErrorStrings) -> String {
    let mut all = String::new();
    for text in strings.iter().flatten() {
        let head = &text[..text.len().min(256)];
        if crate::lib::executive::harderror::append_escaped_log(head, &mut all).is_err() {
            break;
        }
    }
    all
}

/// The strings of an error a kernel-mode caller raises, copied into the
/// memory of the current process, where the port's owner can read them.
/// They go when the error has been answered.
struct UserStrings(u64);

impl UserStrings {
    /// Copy the texts of `strings` and make `error` name the copies.
    fn new(error: &mut HardError, strings: &HardErrorStrings) -> Result<Self, NtError> {
        const HEADER: usize = core::mem::size_of::<UNICODE_STRING>();
        const HEADERS: usize = HEADER * MAXIMUM_HARDERROR_PARAMETERS;
        let texts = strings.iter().flatten().map(|text| text.len() * 2);
        let mut image = crate::rt::try_vec_with_capacity(HEADERS + texts.sum::<usize>())?;
        image.resize(HEADERS, 0u8);
        let (base, _) = vm::allocate_in_current_process(
            0,
            image.capacity() as u64,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )?;
        let copies = Self(base);
        let at = |offset: usize| base + offset as u64;
        for (index, text) in strings.iter().enumerate() {
            let Some(text) = text else { continue };
            let length = u16::try_from(text.len() * 2)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
            let header = &mut image[index * HEADER..][..HEADER];
            header[..2].copy_from_slice(&length.to_le_bytes());
            header[2..4].copy_from_slice(&length.to_le_bytes());
            let buffer = at(image.len());
            image[index * HEADER + 8..][..8].copy_from_slice(&buffer.to_le_bytes());
            image.extend(text.iter().flat_map(|unit| unit.to_le_bytes()));
            error.parameters[index] = crate::rt::usize_from_u64(at(index * HEADER));
        }
        process::with_active_address_space(|process| {
            vm::write_process_bytes(process, base, &image)
        })
        .unwrap_or(Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE)))?;
        Ok(copies)
    }
}

impl Drop for UserStrings {
    fn drop(&mut self) {
        // The process may have unmapped the copies itself.
        vm::free_in_current_process(self.0, 0, MEM_RELEASE).ok();
    }
}

/// An error a driver has the system tell the user of.
pub(crate) struct Notice {
    status: u32,
    text: Option<Vec<u16>>,
}

/// The errors still to be told, oldest first, and whether a worker is
/// telling them: one at a time, since each waits for its answer.
pub(crate) struct Notices {
    waiting: VecDeque<Notice>,
    pub(crate) telling: bool,
}

pub(crate) static NOTICES: SpinLock<Notices> = SpinLock::new(
    Rank::TableLeaf,
    Notices {
        waiting: VecDeque::new(),
        telling: false,
    },
);

/// The most errors that wait to be told. NK's own bound: a driver that
/// raises more while the user looks at the first is refused.
const MOST_NOTICES: usize = 32;

static WORKER: Opaque<WORK_QUEUE_ITEM> = Opaque::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: crate::kcore::seh::DriverFn::some(tell),
    Parameter: core::ptr::null_mut(),
});

/// Have a system worker raise `status`, about `text`, in the System
/// process. False if that cannot be done: while no default port is
/// registered, as on Windows, or with too many errors waiting already.
pub(crate) fn inform(status: u32, text: Option<Vec<u16>>) -> bool {
    if ports::default_port().is_none() {
        return false;
    }
    let start = {
        let mut notices = NOTICES.lock();
        if notices.waiting.len() >= MOST_NOTICES || notices.waiting.try_reserve(1).is_err() {
            return false;
        }
        notices.waiting.push_back(Notice { status, text });
        !core::mem::replace(&mut notices.telling, true)
    };
    if start {
        // SAFETY: the static item is on no queue: `telling` was clear, which
        // the worker makes it last of all.
        unsafe { super::work::queue_raw(WORKER.as_ptr(), DELAYED_WORK_QUEUE) };
    }
    true
}

/// Raise the waiting errors, one after another.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn tell(_: *mut c_void) {
    loop {
        let next = {
            let mut notices = NOTICES.lock();
            let next = notices.waiting.pop_front();
            notices.telling = next.is_some();
            next
        };
        let Some(Notice { status, text }) = next else {
            return;
        };
        let mut strings = HardErrorStrings::default();
        let count = u32::from(text.is_some());
        strings[0] = text;
        let error = HardError {
            status,
            count,
            string_mask: count,
            parameters: [0; MAXIMUM_HARDERROR_PARAMETERS],
            options: OPTION_OK_NO_WAIT,
        };
        // SAFETY: a system worker raises an error the kernel made up.
        let rq = unsafe { Requestor::kernel() };
        // Nobody waits for the outcome.
        raise(&rq, &error, &strings).0.ok();
    }
}
