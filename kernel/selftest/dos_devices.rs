//! Shadow directories (`NtCreateDirectoryObjectEx`) and what `\??` is to whom:
//! what Windows 10 19045 answered to the same calls.

use crate::syscall::nt::{
    NtClose, NtCreateDirectoryObject, NtCreateDirectoryObjectEx, NtCreateEvent,
    NtCreateSymbolicLinkObject, NtMakeTemporaryObject, NtOpenDirectoryObject, NtOpenEvent,
    NtOpenFile, NtQueryInformationProcess, NtSetInformationProcess,
};
use alloc::vec::Vec;
use core::ptr::null_mut;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{
    Handle, OBJ_CASE_INSENSITIVE, OBJ_IGNORE_IMPERSONATED_DEVICEMAP, OBJ_OPENIF, OBJECT_ATTRIBUTES,
};
use nk_ntabi::status::*;

const NONE: Handle = Handle::NULL;
const DIRECTORY_ALL: u32 = 0x000F_000F;
const EVENT_ALL: u32 = 0x001F_0003;

/// Handles closed, the last opened first, when it goes.
pub(super) struct Handles(pub(super) Vec<Handle>);

impl Drop for Handles {
    fn drop(&mut self) {
        while let Some(handle) = self.0.pop() {
            let _ = NtClose(handle);
        }
    }
}

impl Handles {
    pub(super) fn keep(&mut self, made: Result<Handle, NTSTATUS>) -> Result<Handle, &'static str> {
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
pub(super) fn named(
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

pub(super) fn expect(
    what: &'static str,
    got: NTSTATUS,
    want: NTSTATUS,
) -> Result<(), &'static str> {
    if got == want {
        return Ok(());
    }
    kprintln!("selftest: {what}: {got:#x}, not {want:#x}");
    Err(what)
}

pub(super) fn shadow_directories() -> Result<(), &'static str> {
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

pub(super) fn link(path: &str, target: &str) -> Result<Handle, NTSTATUS> {
    let text: Vec<u16> = target.encode_utf16().collect();
    let bytes = u16::try_from(text.len() * 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
    let target = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: text.as_ptr().cast_mut(),
    };
    named(Handle::NULL, path, 0, |handle, oa| {
        // SAFETY: the handle, the attributes and the target outlive the call.
        unsafe { NtCreateSymbolicLinkObject(handle, 0x000F_0001, oa, &raw const target) }
    })
}

/// What opening the directory `path` with `attributes` answers.
fn directory_there(path: &str, attributes: u32) -> NTSTATUS {
    let opened = named(Handle::NULL, path, attributes, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtOpenDirectoryObject(handle, 3, oa) }
    });
    match opened {
        Ok(handle) => {
            let _ = NtClose(handle);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// Run `f` as a token of the logon session `session`, worn at `level`.
fn as_session<R>(session: u32, level: u32, f: impl FnOnce() -> R) -> Result<R, &'static str> {
    let mut token = crate::lib::security::token::Token::system();
    token.authentication_id = u64::from(session);
    let token = crate::security::token::create(token).ok_or("no memory for a token")?;
    let thread = crate::kcore::thread::CurrentThread::current();
    crate::security::impersonate::set(
        &thread,
        Some(crate::security::impersonate::Worn {
            token,
            level,
            effective_only: false,
            copy_on_open: false,
        }),
    );
    let answer = f();
    crate::security::impersonate::set(&thread, None);
    Ok(answer)
}

/// What a port made below `\??` inherits is of the directory it is made in, the
/// session's or, with the token's map ignored, the process's. Only the
/// session's has something to inherit, an entry for guests.
fn inherited() -> Result<(), &'static str> {
    const GUESTS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 2, 0, 0];
    let (directory, _) =
        crate::object::lookup_for_caller(None, &"\\??".encode_utf16().collect::<Vec<u16>>())
            .map_err(|_| "no directory of the session's")?;
    let before = directory.security_descriptor();
    let sddl = "O:SYG:SYD:(A;;0xF000F;;;SY)(A;OICIIO;0x1;;;BG)";
    let access = crate::lib::security::sddl::parse(sddl).map_err(|_| "a bad descriptor")?;
    if !directory.set_security(&access) {
        return Err("no memory for a descriptor");
    }
    let has_it = |attributes: u32| {
        let mut made = Handles(Vec::new());
        let port = made.keep(named(NONE, "\\??\\NkPort", attributes, |handle, oa| {
            // SAFETY: the handle and the attributes outlive the call.
            unsafe { crate::syscall::nt::NtAlpcCreatePort(handle, oa, core::ptr::null()) }
        }))?;
        // SAFETY: the test runs in kernel mode, and made the handle.
        let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        let (port, _) = crate::object::handle::reference_for(port.as_u64(), None, 0, &rq)
            .map_err(|_| "no port at its handle")?;
        let access = port.security_descriptor().ok_or("a port without access")?;
        Ok::<_, &'static str>(access.bytes().windows(16).any(|sid| sid == GUESTS))
    };
    let answers = (has_it(0), has_it(OBJ_IGNORE_IMPERSONATED_DEVICEMAP));
    if !before.is_some_and(|before| directory.set_security(before.bytes())) {
        return Err("the directory's access could not be put back");
    }
    if !answers.0? {
        return Err("a port inherits nothing of its directory");
    }
    if answers.1? {
        return Err("a port inherits of a directory it is not in");
    }
    Ok(())
}

/// The process the test runs in.
fn myself() -> Handle {
    Handle::from_raw(core::ptr::without_provenance_mut(usize::MAX))
}

/// The drives this thread has, bit 0 for `A:`.
fn drives() -> Result<u32, &'static str> {
    let mut out = [0u32; 9];
    let mut length = 0;
    // SAFETY: the buffer and the length outlive the call.
    let status = unsafe {
        NtQueryInformationProcess(myself(), 23, out.as_mut_ptr().cast(), 36, &raw mut length)
    };
    expect("ProcessDeviceMap", status, STATUS_SUCCESS)?;
    Ok(out[0])
}

/// `\??\NkImage` is the directory `\Device` to everybody and nothing at all in
/// the session this runs in: which of them a file is looked for in. What the
/// kernel opens for itself is never the session's.
fn whose_file() -> Result<(), &'static str> {
    use crate::io::file::{KernelFile, OpenRequest, read_kernel_file_bytes};
    const NAME: &str = "\\??\\NkImage";
    let request = OpenRequest::new(NAME);
    let refused = |opened: Result<(), NtError>| opened.err().map_or(0, NtError::as_raw);
    expect(
        "an image the kernel reads",
        refused(read_kernel_file_bytes(NAME).map(drop)),
        STATUS_OBJECT_TYPE_MISMATCH,
    )?;
    expect(
        "a file the kernel opens",
        refused(KernelFile::open_kernel(&request).map(drop)),
        STATUS_OBJECT_TYPE_MISMATCH,
    )?;
    expect(
        "a file a driver names",
        refused(KernelFile::open_for_driver(&request).map(drop)),
        STATUS_OBJECT_NAME_NOT_FOUND,
    )?;
    for (attributes, want) in [
        (0, STATUS_OBJECT_NAME_NOT_FOUND),
        (
            OBJ_IGNORE_IMPERSONATED_DEVICEMAP,
            STATUS_OBJECT_TYPE_MISMATCH,
        ),
    ] {
        let opened = named(NONE, NAME, attributes, |handle, oa| {
            let mut done = nk_ntabi::io::IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: everything pointed at outlives the call.
            unsafe { NtOpenFile(handle, 0x0010_0080, oa, &raw mut done, 7, 0x20) }
        });
        expect("a file a caller names", opened.err().unwrap_or(0), want)?;
    }
    Ok(())
}

/// A logon session's `\??` is its own, with the global one behind it.
pub(super) fn device_maps() -> Result<(), &'static str> {
    const SESSION: u32 = 0x004E_4B01;
    const MAP: &str = "\\Sessions\\0\\DosDevices\\00000000-004e4b01";
    const IMPERSONATION: u32 = crate::lib::security::token::SECURITY_IMPERSONATION;
    let luid = nk_ntabi::se::LUID {
        LowPart: SESSION,
        HighPart: 0,
    };
    for (path, want) in [
        ("\\??", STATUS_SUCCESS),
        ("\\??\\Global", STATUS_SUCCESS),
        ("\\??\\GLOBALROOT", STATUS_OBJECT_NAME_INVALID),
        ("\\??\\GLOBALROOT\\??", STATUS_SUCCESS),
        ("\\??\\", STATUS_OBJECT_NAME_INVALID),
        (MAP, STATUS_OBJECT_NAME_NOT_FOUND),
    ] {
        let got = match directory_there(path, 0) {
            // Nobody has logged on before the first map is made.
            STATUS_OBJECT_PATH_NOT_FOUND if path == MAP => want,
            got => got,
        };
        expect("a path as SYSTEM", got, want)?;
    }

    // A token of a session that nobody announced sees the global directory.
    let unknown = as_session(SESSION, IMPERSONATION, || directory_there("\\??", 0))?;
    expect("an unknown session", unknown, STATUS_SUCCESS)?;
    if directory_there(MAP, 0) == STATUS_SUCCESS {
        return Err("a session nobody announced has a directory");
    }

    let sessions = directory_there("\\Sessions", 0) == STATUS_SUCCESS;
    let mut kept = Handles(Vec::new());
    kept.keep(event(NONE, "\\GLOBAL??\\NkGlobal"))?;
    kept.keep(event(NONE, "\\GLOBAL??\\NkBoth"))?;
    kept.keep(link("\\GLOBAL??\\NkImage", "\\Device"))?;
    let created = crate::security::rm::create_logon_session(luid);
    expect("a logon session", created, STATUS_SUCCESS)?;
    let checked = (|| {
        let mine = as_session(SESSION, IMPERSONATION, || {
            expect(
                "the global name",
                opened(NONE, "\\??\\NkGlobal"),
                STATUS_SUCCESS,
            )?;
            let mut mine = Handles(Vec::new());
            mine.keep(event(NONE, "\\??\\NkMine"))?;
            mine.keep(event(NONE, "\\DosDevices\\NkBoth"))?;
            for (path, want) in [
                ("\\??\\NkMine", STATUS_SUCCESS),
                ("\\??\\Global\\NkMine", STATUS_OBJECT_NAME_NOT_FOUND),
                ("\\??\\Global\\NkBoth", STATUS_SUCCESS),
                ("\\??\\GLOBALROOT\\??\\NkMine", STATUS_SUCCESS),
            ] {
                expect("a name of the session's", opened(NONE, path), want)?;
            }
            // The map of the process, which is SYSTEM's.
            expect(
                "with the token's map ignored",
                named(
                    NONE,
                    "\\??\\NkMine",
                    OBJ_IGNORE_IMPERSONATED_DEVICEMAP,
                    |handle, oa| {
                        // SAFETY: the handle and the attributes outlive the call.
                        unsafe { NtOpenEvent(handle, EVENT_ALL, oa) }
                    },
                )
                .err()
                .unwrap_or(STATUS_SUCCESS),
                STATUS_OBJECT_NAME_NOT_FOUND,
            )?;
            inherited()?;
            mine.keep(link("\\??\\NkImage", "\\Device\\NkNoSuch"))?;
            whose_file()?;
            mine.keep(link("\\??\\G:", "\\Device\\NkNoSuch"))?;
            mine.keep(link("\\??\\H:", "\\Device"))?;
            for (index, want) in [(7, 1u8), (8, 0), (9, 0)] {
                let mut mapped = 0xEE;
                // SAFETY: the output outlives the call.
                let status = unsafe {
                    crate::object::exports::ObIsDosDeviceLocallyMapped(index, &raw mut mapped)
                };
                expect("ObIsDosDeviceLocallyMapped", status, STATUS_SUCCESS)?;
                if mapped != want {
                    return Err("ObIsDosDeviceLocallyMapped is wrong of a drive");
                }
            }
            Ok(mine)
        })??;
        // Seen by nobody else, but by its whole path.
        for (path, want) in [
            ("\\??\\NkMine", STATUS_OBJECT_NAME_NOT_FOUND),
            ("\\GLOBAL??\\NkMine", STATUS_OBJECT_NAME_NOT_FOUND),
        ] {
            expect("a name of another's", opened(NONE, path), want)?;
        }
        // It can be a process's as well.
        let mut maps = Handles(Vec::new());
        for path in [MAP, "\\GLOBAL??"] {
            let mut map = maps.keep(named(NONE, path, 0, |handle, oa| {
                // SAFETY: the handle and the attributes outlive the call.
                unsafe { NtOpenDirectoryObject(handle, DIRECTORY_ALL, oa) }
            }))?;
            // SAFETY: the buffer is of 8 bytes and outlives the call.
            let set = unsafe { NtSetInformationProcess(myself(), 23, (&raw mut map).cast(), 8) };
            expect("a session's map for a process", set, STATUS_SUCCESS)?;
        }
        drop(maps);
        let whole = alloc::format!("{MAP}\\NkMine");
        expect("the whole path", opened(NONE, &whole), STATUS_SUCCESS)?;
        let whole = alloc::format!("{MAP}\\NkGlobal");
        expect(
            "the shadow's by the whole path",
            opened(NONE, &whole),
            STATUS_SUCCESS,
        )?;
        drop(mine);

        let identification = crate::lib::security::token::SECURITY_IMPERSONATION - 1;
        let refused = as_session(SESSION, identification, || directory_there("\\??", 0))?;
        expect(
            "a token worn to identify",
            refused,
            STATUS_BAD_IMPERSONATION_LEVEL,
        )
    })();
    expect("the map", directory_there(MAP, 0), STATUS_SUCCESS)?;
    let deleted = crate::security::rm::delete_logon_session(luid);
    let left = directory_there(MAP, 0);
    if !sessions {
        // `\Sessions` is permanent, and what follows counts what there is.
        let made = kept.keep(named(NONE, "\\Sessions", 0, |handle, oa| {
            // SAFETY: the handle and the attributes outlive the call.
            unsafe { NtOpenDirectoryObject(handle, DIRECTORY_ALL, oa) }
        }))?;
        expect(
            "\\Sessions made temporary",
            NtMakeTemporaryObject(made),
            STATUS_SUCCESS,
        )?;
    }
    checked?;
    expect("the session's end", deleted, STATUS_SUCCESS)?;
    // Without a session manager the session was all that kept the directories
    // its own is in.
    let gone = if sessions {
        STATUS_OBJECT_NAME_NOT_FOUND
    } else {
        STATUS_OBJECT_PATH_NOT_FOUND
    };
    expect("the map of a session that ended", left, gone)?;
    drop(kept);
    map_of_a_process()
}

/// `ProcessDeviceMap`: a directory in place of the session's.
fn map_of_a_process() -> Result<(), &'static str> {
    use crate::process::process;
    let mut kept = Handles(Vec::new());
    let target = process::create_minimal(b"dosdev.exe", process::system_ref(), false)
        .map_err(|_| "no process")?;
    let other = kept.keep(
        crate::object::handle::KernelHandle::open(
            &target,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::default(),
        )
        .map(crate::object::handle::KernelHandle::into_handle)
        .map_err(NtError::as_raw),
    )?;
    let global = kept.keep(named(NONE, "\\GLOBAL??", 0, |handle, oa| {
        // SAFETY: the handle and the attributes outlive the call.
        unsafe { NtOpenDirectoryObject(handle, DIRECTORY_ALL, oa) }
    }))?;
    let map = kept.keep(directory("\\NkMap"))?;
    let shadow = kept.keep(directory("\\NkShadow"))?;
    let shadowed = kept.keep(over("\\NkShadowed", 0, shadow, 0))?;
    let over_global = kept.keep(over("\\NkOverGlobal", 0, global, 0))?;
    kept.keep(link("\\NkMap\\q:", "\\Device\\NkNoSuch"))?;
    kept.keep(link("\\NkMap\\r:", "\\Device"))?;
    let mine = kept.keep(event(map, "F:"))?;
    let set = |of: Handle, handle: Handle, length| {
        let mut raw = [handle, NONE];
        // SAFETY: the buffer is of 16 bytes and outlives the call.
        unsafe { NtSetInformationProcess(of, 23, raw.as_mut_ptr().cast(), length) }
    };
    for (what, handle, length, want) in [
        ("a length", map, 16, STATUS_INFO_LENGTH_MISMATCH),
        ("no handle", NONE, 8, STATUS_INVALID_HANDLE),
        ("an event", mine, 8, STATUS_OBJECT_TYPE_MISMATCH),
        ("another's shadow", shadowed, 8, STATUS_INVALID_PARAMETER),
        (
            "the global shadow",
            over_global,
            8,
            STATUS_INVALID_PARAMETER,
        ),
        ("a directory", map, 8, STATUS_SUCCESS),
        ("the directory again", map, 8, STATUS_SUCCESS),
    ] {
        expect(what, set(other, handle, length), want)?;
    }
    // A process made by one that was given a map has its session's.
    let child = process::create_minimal(b"dosdev2.exe", &target, false).map_err(|_| "no child")?;
    if target.device_map().is_none() || child.device_map().is_some() {
        return Err("a process has the map its parent was given");
    }
    drop(child);
    // The global names are behind it, by any way that leads there.
    expect(
        "the global directory's names",
        directory_there("\\NkMap\\Global", 0),
        STATUS_SUCCESS,
    )?;
    let mut answer = [0u32; 9];
    // SAFETY: the buffer is of the length given and outlives the call.
    let asked =
        unsafe { NtQueryInformationProcess(other, 23, answer.as_mut_ptr().cast(), 36, null_mut()) };
    expect("another's drives", asked, STATUS_INVALID_PARAMETER)?;

    let before = drives()?;
    expect("my own map", set(myself(), map, 8), STATUS_SUCCESS)?;
    let seen = drives();
    let own_event = opened(NONE, "\\??\\F:");
    expect(
        "the global map again",
        set(myself(), global, 8),
        STATUS_SUCCESS,
    )?;
    expect("a name in my map", own_event, STATUS_SUCCESS)?;
    // The event is no drive and nor is a link to a directory; the link to
    // nowhere is one, and has no root.
    let after = seen?;
    if after != before | 1 << (b'q' - b'a') {
        kprintln!("selftest: drives {before:#x}, then {after:#x}");
        return Err("ProcessDeviceMap is not the directory's drives and the global ones");
    }
    expect(
        "a name no longer in my map",
        opened(NONE, "\\??\\F:"),
        STATUS_OBJECT_NAME_NOT_FOUND,
    )
}
