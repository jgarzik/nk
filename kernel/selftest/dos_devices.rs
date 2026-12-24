//! Shadow directories (`NtCreateDirectoryObjectEx`): what Windows 10 19045
//! answered to the same calls.

use crate::syscall::nt::{
    NtClose, NtCreateDirectoryObject, NtCreateDirectoryObjectEx, NtCreateEvent, NtOpenEvent,
};
use alloc::vec::Vec;
use core::ptr::null_mut;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_OPENIF, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

const DIRECTORY_ALL: u32 = 0x000F_000F;
const EVENT_ALL: u32 = 0x001F_0003;

/// Handles closed, the last opened first, when it goes.
struct Handles(Vec<Handle>);

impl Drop for Handles {
    fn drop(&mut self) {
        while let Some(handle) = self.0.pop() {
            let _ = NtClose(handle);
        }
    }
}

impl Handles {
    fn keep(&mut self, made: Result<Handle, NTSTATUS>) -> Result<Handle, &'static str> {
        let handle = made.map_err(|status| {
            kprintln!("selftest: refused with {status:#x}");
            "an object the test needs was refused"
        })?;
        self.0.push(handle);
        Ok(handle)
    }
}

/// Call `f` with attributes that name `path` relative to `root`, or with
/// ones that name nothing if it is empty.
fn named(
    root: Handle,
    path: &str,
    attributes: u32,
    f: impl FnOnce(*mut Handle, *const OBJECT_ATTRIBUTES) -> NTSTATUS,
) -> Result<Handle, NTSTATUS> {
    let text: Vec<u16> = path.encode_utf16().collect();
    let bytes = u16::try_from(text.len() * 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: text.as_ptr().cast_mut(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.as_raw(),
        ObjectName: if path.is_empty() {
            core::ptr::null()
        } else {
            &raw const name
        },
        Attributes: attributes | OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    let mut handle = Handle::NULL;
    let status = f(&raw mut handle, &raw const oa);
    if status < 0 { Err(status) } else { Ok(handle) }
}

fn directory(path: &str) -> Result<Handle, NTSTATUS> {
    named(Handle::NULL, path, 0, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtCreateDirectoryObject(handle, DIRECTORY_ALL, oa) }
    })
}

fn over(path: &str, attributes: u32, shadow: Handle, flags: u32) -> Result<Handle, NTSTATUS> {
    named(Handle::NULL, path, attributes, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtCreateDirectoryObjectEx(handle, DIRECTORY_ALL, oa, shadow, flags) }
    })
}

fn event(root: Handle, path: &str) -> Result<Handle, NTSTATUS> {
    named(root, path, 0, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtCreateEvent(handle, EVENT_ALL, oa, 0, 0) }
    })
}

/// What opening the event `path` answers.
fn opened(root: Handle, path: &str) -> NTSTATUS {
    let opened = named(root, path, 0, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtOpenEvent(handle, EVENT_ALL, oa) }
    });
    match opened {
        Ok(handle) => {
            let _ = NtClose(handle);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
    if got == want {
        return Ok(());
    }
    kprintln!("selftest: {what}: {got:#x}, not {want:#x}");
    Err(what)
}

pub(super) fn shadow_directories() -> Result<(), &'static str> {
    const NONE: Handle = Handle::NULL;
    let before = crate::object::count();
    {
        let mut kept = Handles(Vec::new());
        let shadow = kept.keep(directory("\\NkShadow"))?;
        kept.keep(directory("\\NkShadow\\only"))?;
        kept.keep(event(shadow, "a"))?;
        kept.keep(event(shadow, "only\\y"))?;

        // The flags are looked at first, then the shadow's handle.
        let refused = |shadow, flags| {
            over("\\NkOver", 0, shadow, flags).map_or_else(
                |status| status,
                |handle| {
                    let _ = NtClose(handle);
                    STATUS_SUCCESS
                },
            )
        };
        let not_one = Handle::from_u64(0x7FFC);
        let wrong = kept.keep(event(NONE, ""))?;
        expect("flags", refused(not_one, 2), STATUS_INVALID_PARAMETER_5)?;
        expect("no handle", refused(not_one, 0), STATUS_INVALID_HANDLE)?;
        expect("an event", refused(wrong, 0), STATUS_OBJECT_TYPE_MISMATCH)?;
        expect("flag 1", refused(shadow, 1), STATUS_SUCCESS)?;

        let over_it = kept.keep(over("\\NkOver", 0, shadow, 0))?;
        for (path, want) in [
            ("a", STATUS_SUCCESS),
            ("only\\y", STATUS_SUCCESS),
            ("b", STATUS_OBJECT_NAME_NOT_FOUND),
            ("b\\y", STATUS_OBJECT_PATH_NOT_FOUND),
        ] {
            expect("a name of the shadow's", opened(over_it, path), want)?;
        }
        expect(
            "a name of the shadow's, by its whole path",
            opened(NONE, "\\NkOver\\a"),
            STATUS_SUCCESS,
        )?;

        // A new entry goes into the directory itself, and hides.
        let below = event(over_it, "only\\new").err().unwrap_or(STATUS_SUCCESS);
        expect("through the shadow", below, STATUS_OBJECT_PATH_NOT_FOUND)?;
        kept.keep(event(over_it, "c"))?;
        expect(
            "a name of the directory's in the shadow",
            opened(shadow, "c"),
            STATUS_OBJECT_NAME_NOT_FOUND,
        )?;

        // `OBJ_OPENIF` leaves an existing directory the shadow it has.
        let empty = kept.keep(directory(""))?;
        kept.keep(over("\\NkOver", OBJ_OPENIF, empty, 0))?;
        expect("after OPENIF", opened(over_it, "a"), STATUS_SUCCESS)?;

        // The shadow lives as long as the directory, and so do its own.
        let mut chain = kept.keep(over("", 0, shadow, 0))?;
        for _ in 0..2000 {
            let next = over("", 0, chain, 0).map_err(|_| "no link of a chain of shadows")?;
            // The chain's end stays in `kept`'s last place.
            kept.0.pop();
            let _ = NtClose(chain);
            chain = kept.keep(Ok(next))?;
        }
        expect("a chain of shadows", opened(chain, "a"), STATUS_SUCCESS)?;
    }
    if crate::object::count() != before {
        return Err("shadow directories left entries in the namespace");
    }
    Ok(())
}
