//! The objects that are there to be waited at: keyed events, debug objects and
//! registry transactions, and what a wait on a handle to one, or to an
//! object that has no state, comes to. What Windows 10 19045 answered to the
//! same calls.

use super::dos_devices::{Handles, expect, named};
use crate::syscall::nt::{
    NtCommitRegistryTransaction, NtCommitTransaction, NtCreateDebugObject, NtCreateDirectoryObject,
    NtCreateKeyedEvent, NtCreateRegistryTransaction, NtCreateSymbolicLinkObject, NtDuplicateObject,
    NtOpenKeyedEvent, NtOpenRegistryTransaction, NtReleaseKeyedEvent,
    NtRollbackRegistryTransaction, NtSetInformationDebugObject, NtWaitForDebugEvent,
    NtWaitForKeyedEvent, NtWaitForSingleObject,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_OPENIF};
use nk_ntabi::status::*;

const NONE: Handle = Handle::NULL;
/// A handle value that names nothing.
const NOTHING: Handle = Handle::from_u64(0x7_7774);
const MYSELF: Handle = Handle::from_u64(u64::MAX);
static NO_WAIT: i64 = 0;
/// Two seconds.
static SOON: i64 = -20_000_000;

fn wait_on(handle: Handle) -> NTSTATUS {
    // SAFETY: the time limit is static.
    unsafe { NtWaitForSingleObject(handle, 0, &raw const NO_WAIT) }
}

/// A key: an address, of which the last bit has to be clear.
fn key(value: usize) -> *mut c_void {
    core::ptr::without_provenance_mut(value)
}

fn wait_at(event: Handle, at: usize, timeout: &'static i64) -> NTSTATUS {
    // SAFETY: the time limit is static, and a key is only compared.
    unsafe { NtWaitForKeyedEvent(event, key(at), 0, timeout) }
}

fn release_at(event: Handle, at: usize, timeout: &'static i64) -> NTSTATUS {
    // SAFETY: the time limit is static, and a key is only compared.
    unsafe { NtReleaseKeyedEvent(event, key(at), 0, timeout) }
}

fn keyed(path: &str, access: u32, attributes: u32, flags: u32) -> Result<Handle, NTSTATUS> {
    named(NONE, path, attributes, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtCreateKeyedEvent(handle, access, oa, flags) }
    })
}

/// Another handle to what `handle` is to, with `access` alone.
fn narrowed(made: &mut Handles, handle: Handle, access: u32) -> Result<Handle, &'static str> {
    let mut copy = NONE;
    // SAFETY: the handle is written to this stack.
    let status = unsafe { NtDuplicateObject(MYSELF, handle, MYSELF, &raw mut copy, access, 0, 0) };
    made.keep(if status == STATUS_SUCCESS {
        Ok(copy)
    } else {
        Err(status)
    })
}

/// The key the threads of the test meet at.
const MEETING: usize = 0x1_0000;

/// # Safety
/// A system thread's start routine; `context` is a keyed event's handle.
unsafe extern "C" fn wait_there(context: *mut c_void) {
    let _ = wait_at(Handle::from_raw(context), MEETING, &SOON);
}

pub(super) fn keyed_event() -> Result<(), &'static str> {
    let mut made = Handles(Vec::new());
    let refused = keyed("", 0x001F_0003, 0, 1).err().unwrap_or(0);
    expect("a flag", refused, STATUS_INVALID_PARAMETER_4)?;
    let event = made.keep(keyed("\\NkKeyed", 0x001F_0003, OBJ_CASE_INSENSITIVE, 0))?;
    let again = named(NONE, "\\NkKeyed", OBJ_CASE_INSENSITIVE, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtOpenKeyedEvent(handle, 0x0002_0003, oa) }
    });
    made.keep(again)?;
    let taken = keyed("\\NkKeyed", 0x0002_0003, OBJ_CASE_INSENSITIVE, 0).err();
    expect(
        "a name twice",
        taken.unwrap_or(0),
        STATUS_OBJECT_NAME_COLLISION,
    )?;
    let mut there = NONE;
    let status = named(
        NONE,
        "\\NkKeyed",
        OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
        |handle, oa| {
            // SAFETY: the handles and the attributes outlive the call.
            let status = unsafe { NtCreateKeyedEvent(&raw mut there, 0x0002_0003, oa, 0) };
            // SAFETY: `handle` is the one `named` returns.
            unsafe { handle.write(there) };
            // `named` keeps no status but a refusal.
            if status == STATUS_OBJECT_NAME_EXISTS {
                STATUS_SUCCESS
            } else {
                STATUS_UNSUCCESSFUL
            }
        },
    );
    made.keep(status)?;

    expect("a handle to it", wait_on(event), STATUS_SUCCESS)?;
    for call in [wait_at, release_at] {
        expect("nobody there", call(event, 8, &NO_WAIT), STATUS_TIMEOUT)?;
        expect("key 0", call(event, 0, &NO_WAIT), STATUS_TIMEOUT)?;
        expect(
            "an odd key and no handle",
            call(NOTHING, 9, &NO_WAIT),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "no handle",
            call(NOTHING, 8, &NO_WAIT),
            STATUS_INVALID_HANDLE,
        )?;
        expect("the common one", call(NONE, 8, &NO_WAIT), STATUS_TIMEOUT)?;
    }
    let common = named(
        NONE,
        "\\KernelObjects\\CritSecOutOfMemoryEvent",
        OBJ_CASE_INSENSITIVE,
        |handle, oa| {
            // SAFETY: the handle and the attributes outlive the call.
            unsafe { NtOpenKeyedEvent(handle, 0x0002_0003, oa) }
        },
    );
    made.keep(common)?;

    // Without memory for the wait it is refused.
    let mut refused = 0;
    for number in 1..=16 {
        crate::testhooks::watch(number);
        let status = wait_at(event, 8, &NO_WAIT);
        if crate::testhooks::unwatch() < number {
            expect("with memory", status, STATUS_TIMEOUT)?;
            break;
        }
        expect("without memory", status, STATUS_INSUFFICIENT_RESOURCES)?;
        refused += 1;
    }
    if refused == 0 {
        return Err("a wait asked for no memory");
    }

    // Of a thread that waits and one that releases, whoever comes second
    // goes on at once, and so does the first.
    let mut thread = null_mut();
    // SAFETY: the handle is written to this stack; the routine takes the
    // event's handle, which stays open until the thread has ended.
    let status = unsafe {
        crate::process::exports::PsCreateSystemThread(
            &raw mut thread,
            0x001F_FFFF,
            null_mut(),
            null_mut(),
            null_mut(),
            Some(wait_there),
            event.as_raw(),
        )
    };
    expect("a thread", status, STATUS_SUCCESS)?;
    let thread = made.keep(Ok(Handle::from_raw(thread)))?;
    let elsewhere = release_at(event, MEETING + 2, &NO_WAIT);
    let met = release_at(event, MEETING, &SOON);
    // SAFETY: the time limit is static.
    let ended = unsafe { NtWaitForSingleObject(thread, 0, &raw const SOON) };
    expect("the thread's end", ended, STATUS_SUCCESS)?;
    expect("another key", elsewhere, STATUS_TIMEOUT)?;
    expect("the thread's key", met, STATUS_SUCCESS)?;
    expect(
        "nobody left",
        release_at(event, MEETING, &NO_WAIT),
        STATUS_TIMEOUT,
    )
}

pub(super) fn debug_object() -> Result<(), &'static str> {
    let mut made = Handles(Vec::new());
    let mut create = |flags: u32| {
        let mut debug = NONE;
        // SAFETY: the handle is written to this stack.
        let status = unsafe { NtCreateDebugObject(&raw mut debug, 0x001F_000F, null(), flags) };
        if status == STATUS_SUCCESS {
            made.0.push(debug);
        }
        (status, debug)
    };
    expect("flag 2", create(2).0, STATUS_INVALID_PARAMETER)?;
    expect("flag 1", create(1).0, STATUS_SUCCESS)?;
    let (status, debug) = create(0);
    expect("no flags", status, STATUS_SUCCESS)?;
    expect("a handle to it", wait_on(debug), STATUS_TIMEOUT)?;
    let mut change = [0u64; crate::process::debug::STATE_CHANGE_SIZE / 8];
    // SAFETY: the buffer is on this stack and the time limit is static.
    let waited =
        unsafe { NtWaitForDebugEvent(debug, 0, &raw const NO_WAIT, change.as_mut_ptr().cast()) };
    expect("no event", waited, STATUS_TIMEOUT)?;
    let mut value = [1u32, 0];
    for (class, first, length, want, wrote) in [
        (0, 1, 4, STATUS_INVALID_PARAMETER, 0),
        (1, 1, 0, STATUS_INFO_LENGTH_MISMATCH, 4),
        (1, 1, 8, STATUS_INFO_LENGTH_MISMATCH, 4),
        (1, 1, 4, STATUS_SUCCESS, 0),
        (1, 2, 4, STATUS_INVALID_PARAMETER, 0),
    ] {
        value[0] = first;
        let mut needed = 0;
        // SAFETY: the value and the length are on this stack.
        let status = unsafe {
            NtSetInformationDebugObject(
                debug,
                class,
                value.as_mut_ptr().cast(),
                length,
                &raw mut needed,
            )
        };
        expect("NtSetInformationDebugObject", status, want)?;
        if needed != wrote {
            return Err("NtSetInformationDebugObject gave the wrong length");
        }
    }
    Ok(())
}

pub(super) fn registry_transaction() -> Result<(), &'static str> {
    let mut made = Handles(Vec::new());
    let create = |path: &str, attributes: u32, options: u32| {
        named(NONE, path, attributes, |handle, oa| {
            // SAFETY: the handle and the attributes outlive the call.
            unsafe { NtCreateRegistryTransaction(handle, 0x001F_003F, oa, options) }
        })
    };
    let refused = create("", 0, 1).err().unwrap_or(0);
    expect("an option", refused, STATUS_INVALID_PARAMETER)?;
    let first = made.keep(create("\\NkRegTx", OBJ_CASE_INSENSITIVE, 0))?;
    // No news that it was there.
    made.keep(create("\\NkRegTx", OBJ_CASE_INSENSITIVE | OBJ_OPENIF, 0))?;
    let opened = named(NONE, "\\NkRegTx", OBJ_CASE_INSENSITIVE, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtOpenRegistryTransaction(handle, 0x001F_003F, oa) }
    });
    let opened = made.keep(opened)?;
    expect("a handle to it", wait_on(first), STATUS_SUCCESS)?;
    expect(
        "as a transaction of the manager's",
        NtCommitTransaction(first, 1),
        STATUS_OBJECT_TYPE_MISMATCH,
    )?;
    expect(
        "a flag",
        NtCommitRegistryTransaction(first, 1),
        STATUS_INVALID_PARAMETER,
    )?;
    expect(
        "a commit",
        NtCommitRegistryTransaction(first, 0),
        STATUS_SUCCESS,
    )?;
    for end in [NtCommitRegistryTransaction, NtRollbackRegistryTransaction] {
        expect(
            "a second end",
            end(opened, 0),
            STATUS_TRANSACTION_NOT_ACTIVE,
        )?;
    }
    expect("a wait after its end", wait_on(first), STATUS_SUCCESS)
}

/// A wait on what has no state is over at once, with a handle that may be
/// waited on: the kernel's own always may.
pub(super) fn stateless() -> Result<(), &'static str> {
    let mut made = Handles(Vec::new());
    let directory = named(NONE, "", 0, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtCreateDirectoryObject(handle, 0x000F_000F, oa) }
    });
    let directory = made.keep(directory)?;
    let target: Vec<u16> = "\\x".encode_utf16().collect();
    let target = nk_ntabi::io::UNICODE_STRING {
        Length: 4,
        MaximumLength: 4,
        Buffer: target.as_ptr().cast_mut(),
    };
    let link = named(NONE, "", 0, |handle, oa| {
        // SAFETY: the handle, the attributes and the target outlive the call.
        unsafe { NtCreateSymbolicLinkObject(handle, 0x000F_0001, oa, &raw const target) }
    });
    let link = made.keep(link)?;
    expect("a directory", wait_on(directory), STATUS_SUCCESS)?;
    expect("a symbolic link", wait_on(link), STATUS_SUCCESS)?;
    let event = made.keep(keyed("", 0x001F_0003, 0, 0))?;
    // A keyed event's handle with no right but to wait at a key.
    let wait_only = narrowed(&mut made, event, 1)?;
    expect("a key", wait_at(wait_only, 8, &NO_WAIT), STATUS_TIMEOUT)?;
    Ok(())
}
