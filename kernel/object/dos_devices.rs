//! What `\??` is to whom: DOS device maps.
//!
//! `\??` is the DOS device directory of whoever asks. For SYSTEM that is
//! `\GLOBAL??`. Every other logon session has one of its own, called
//! `\Sessions\0\DosDevices\<logon id>`, made when it is first needed and
//! gone with the session; its shadow is `\GLOBAL??`, so a global name is
//! found through it, and what is made in `\??` is made in it and seen by that
//! session alone. The link `Global` in it leads around it. A process can be
//! given another directory in place of its session's
//! (`ProcessDeviceMap`).
//!
//! A thread that impersonates sees the map of the token it wears, unless the
//! caller says otherwise (`OBJ_IGNORE_IMPERSONATED_DEVICEMAP`).

#![deny(unsafe_code)]

use super::handle::KernelHandle;
use super::object::{self, DirectoryBody, ObRef};
use super::{NAMESPACE, Namespace};
use crate::lib::object::handles::Attributes;
use crate::lib::object::tree::{self, Found, Options};
use crate::process::process::{CurrentProcess, Process};
use crate::security::rm;
use crate::security::token::TokenBody;
use alloc::vec::Vec;
use nk_ntabi::ob::{OBJ_IGNORE_IMPERSONATED_DEVICEMAP, OBJ_OPENIF};
use nk_ntabi::status::*;

/// Whose `\??` a path is read with.
#[derive(Clone, Copy)]
pub(crate) enum Whose {
    /// The running thread's, or, if its token is to be ignored, its
    /// process's.
    Caller { ignore_impersonation: bool },
    /// `\GLOBAL??`: for what the kernel opens for itself, such as a driver's
    /// image. A caller could otherwise lead the kernel to a file of its own
    /// choice, by a link in its own directory.
    Kernel,
}

impl Whose {
    /// The caller's, as its `OBJECT_ATTRIBUTES` say.
    pub(crate) fn caller(attributes: u32) -> Self {
        Self::Caller {
            ignore_impersonation: attributes & OBJ_IGNORE_IMPERSONATED_DEVICEMAP != 0,
        }
    }
}

impl Default for Whose {
    fn default() -> Self {
        Self::caller(0)
    }
}

/// What an operation on a path knows of `\??`.
#[derive(Clone, Copy)]
pub(super) enum DosDevices<'a> {
    /// Nothing: it is refused if its path comes there.
    Unsaid,
    /// It is this directory, or `\GLOBAL??`.
    Said(Option<&'a ObRef<DirectoryBody>>),
}

impl DosDevices<'_> {
    /// `options`, with what `\??` is.
    pub(super) fn options(self, ns: &Namespace, options: Options) -> Options {
        let dos_devices = match self {
            Self::Unsaid => tree::DosDevices::Unsaid,
            Self::Said(directory) => directory
                .and_then(|directory| super::dir_of(ns, directory.as_ptr().addr()))
                .map_or(tree::DosDevices::Global, tree::DosDevices::At),
        };
        Options {
            dos_devices,
            ..options
        }
    }
}

/// Why an operation on a path did nothing.
pub(super) enum Refused {
    /// Its path came to `\??`, of which it was told nothing.
    DosDevicesUnsaid,
    With(NtError),
}

impl From<NtError> for Refused {
    fn from(error: NtError) -> Self {
        Self::With(error)
    }
}

impl From<tree::Error> for Refused {
    fn from(error: tree::Error) -> Self {
        match error {
            tree::Error::DosDevicesUnsaid => Self::DosDevicesUnsaid,
            error => Self::With(super::status(error)),
        }
    }
}

/// Do `operation`, which reads a path under the namespace's lock and changes
/// nothing if it refuses. Most paths never come to `\??`; what that is to the
/// caller is found out, outside the lock, for one that does, and the
/// operation is done again.
pub(super) fn with_dos_devices<R>(
    whose: Whose,
    mut operation: impl FnMut(DosDevices<'_>) -> Result<R, Refused>,
) -> Result<R, NtError> {
    let mine = match whose {
        Whose::Kernel => None,
        Whose::Caller {
            ignore_impersonation,
        } => {
            match operation(DosDevices::Unsaid) {
                Ok(done) => return Ok(done),
                Err(Refused::With(error)) => return Err(error),
                Err(Refused::DosDevicesUnsaid) => {}
            }
            of_caller(ignore_impersonation)?
        }
    };
    operation(DosDevices::Said(mine.as_ref())).map_err(|refused| match refused {
        Refused::With(error) => error,
        Refused::DosDevicesUnsaid => super::status(tree::Error::DosDevicesUnsaid),
    })
}

/// The DOS device directory of a logon session.
pub(super) struct SessionMap {
    /// The session's id.
    session: u64,
    directory: ObRef<DirectoryBody>,
    /// The kernel's handles to the directory, to the link in it and to the
    /// directories it is in, without which they would lose their names with a
    /// program's last one.
    _handles: Vec<KernelHandle>,
}

/// The directory a process was given for its `\??`.
pub(crate) struct ProcessMap {
    directory: ObRef<DirectoryBody>,
    /// Keeps its name, if that is not `\GLOBAL??`, which is permanent.
    _handle: Option<KernelHandle>,
}

impl ProcessMap {
    pub(crate) fn directory(&self) -> &ObRef<DirectoryBody> {
        &self.directory
    }
}

/// SYSTEM's logon session, whose `\??` is `\GLOBAL??`.
const SYSTEM_SESSION: u64 = 0x3E7;

/// The running thread's `\??`: `None` for `\GLOBAL??`.
fn of_caller(ignore_impersonation: bool) -> Result<Option<ObRef<DirectoryBody>>, NtError> {
    let worn = crate::kcore::thread::CurrentThread::get()
        .filter(|_| !ignore_impersonation)
        .and_then(crate::kcore::thread::CurrentThread::impersonation_token);
    if let Some((token, level)) = worn {
        if level < crate::lib::security::token::SECURITY_IMPERSONATION {
            return Err(nk_ntabi::nt_err!(STATUS_BAD_IMPERSONATION_LEVEL));
        }
        return of_session(&token);
    }
    // There is no process before the first.
    CurrentProcess::get().map_or(Ok(None), |process| process.with(of_process))
}

/// `process`'s `\??`: `None` for `\GLOBAL??`.
fn of_process(process: &Process) -> Result<Option<ObRef<DirectoryBody>>, NtError> {
    if let Some(own) = process.device_map() {
        return Ok(Some(own));
    }
    process
        .primary_token()
        .map_or(Ok(None), |token| of_session(&token))
}

/// The DOS device directory of the logon session `token` is of, made if it is
/// not there: `None` for `\GLOBAL??`, which is SYSTEM's, and serves a session
/// that nobody told the kernel of or that has ended.
fn of_session(token: &TokenBody) -> Result<Option<ObRef<DirectoryBody>>, NtError> {
    let session = token.authentication_id();
    if session == SYSTEM_SESSION {
        return Ok(None);
    }
    if let Some(map) = find(&NAMESPACE.read(), session) {
        return Ok(Some(map));
    }
    if !rm::is_logon_session(session) {
        return Ok(None);
    }
    let made = make(session, token)?;
    let found = {
        let mut ns = NAMESPACE.lock();
        match find(&ns, session) {
            // Another thread was quicker. `OBJ_OPENIF` gave both the same
            // directory; its handles are enough.
            Some(map) => {
                drop(ns);
                drop(made);
                map
            }
            None => {
                ns.dos_maps
                    .try_reserve_exact(1)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                let map = made.directory.clone();
                ns.dos_maps.push(made);
                map
            }
        }
    };
    // The session may have ended while its directory was made.
    if !rm::is_logon_session(session) {
        forget_session(session);
        return Ok(None);
    }
    Ok(Some(found))
}

fn find(ns: &Namespace, session: u64) -> Option<ObRef<DirectoryBody>> {
    let map = ns.dos_maps.iter().find(|map| map.session == session)?;
    Some(map.directory.clone())
}

/// The logon session `session` has ended, and its DOS device directory goes,
/// name and all, as soon as nobody has it open. Until then it is an ordinary
/// directory with nothing behind it, and what was in it goes at once: that
/// may be permanent, and would keep the directory.
pub(crate) fn forget_session(session: u64) {
    let map = {
        let mut ns = NAMESPACE.lock();
        let Some(at) = ns.dos_maps.iter().position(|map| map.session == session) else {
            return;
        };
        let map = ns.dos_maps.swap_remove(at);
        ns.dos_maps.shrink_to_fit();
        map
    };
    // All of this takes the namespace's lock.
    let shadow = super::take_shadow(&map.directory);
    drop(shadow);
    for entry in super::entries_of(&map.directory) {
        if entry.has_name() {
            entry.make_temporary();
        }
    }
    drop(map);
}

/// Where the sessions' directories are: whether each directory on the way is
/// permanent on Windows, and the access list it has. The session manager
/// makes them, if it runs.
const ON_THE_WAY: [(&str, bool, &str); 3] = [
    (
        "\\Sessions",
        true,
        "O:BAG:SYD:(A;;0x20003;;;WD)(A;;0x20003;;;RC)(A;;0xF000F;;;BA)\
         (A;OICIIO;GXGR;;;WD)(A;OICIIO;GXGR;;;RC)(A;OICIIO;GA;;;BA)(A;OICIIO;GA;;;CO)",
    ),
    ("\\Sessions\\0", false, SESSION_0),
    ("\\Sessions\\0\\DosDevices", false, SESSION_0),
];
const SESSION_0: &str = "O:BAG:SYD:(A;OICI;0xF000F;;;SY)(A;OICI;0xF000F;;;BA)(A;OICIIO;GA;;;CO)";

const DIRECTORY_ALL_ACCESS: u32 = 0x000F_000F;
const SYMBOLIC_LINK_ALL_ACCESS: u32 = 0x000F_0001;

/// Make the directory of `session`, which `token` is of, and the link in it.
fn make(session: u64, token: &TokenBody) -> Result<SessionMap, NtError> {
    let mut above = None;
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(ON_THE_WAY.len() + 2)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let mut keep = |handle| handles.push(handle);
    for (path, permanent, access) in ON_THE_WAY {
        let access = crate::lib::security::sddl::parse(access)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_SECURITY_DESCR))?;
        let (directory, _) = super::create_kernel_directory_with_sd_ref(
            None,
            &super::wide(path),
            permanent,
            true,
            Some(&access),
        )?;
        keep(KernelHandle::open(
            &directory,
            DIRECTORY_ALL_ACCESS,
            Attributes::default(),
        )?);
        above = Some(directory.into_untyped());
    }
    let name = alloc::format!(
        "\\Sessions\\0\\DosDevices\\{:08x}-{:08x}",
        session >> 32,
        session & 0xFFFF_FFFF
    );
    let access = crate::security::assign_created_sd_for_token(
        above.as_ref(),
        true,
        &object::DIRECTORY_TYPE.generic_mapping_copy(),
        token,
    )?;
    let (directory, _) = super::create_directory_with_sd_inner(
        None,
        &super::wide(&name),
        OBJ_OPENIF,
        Some(&access),
        None,
        crate::syscall::capture::PreviousMode::Kernel,
    )?;
    super::set_device_map_shadow(&directory, &global()?)?;
    keep(KernelHandle::open(
        &directory,
        DIRECTORY_ALL_ACCESS,
        Attributes::default(),
    )?);
    let link = global_link(&directory, token)?;
    keep(KernelHandle::open(
        &link,
        SYMBOLIC_LINK_ALL_ACCESS,
        Attributes::default(),
    )?);
    Ok(SessionMap {
        session,
        directory,
        _handles: handles,
    })
}

/// The link `Global` in a session's directory.
fn global_link(
    directory: &ObRef<DirectoryBody>,
    token: &TokenBody,
) -> Result<ObRef<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>, NtError> {
    let access = crate::security::assign_created_sd_for_token(
        Some(&directory.clone().into_untyped()),
        false,
        &object::SYMBOLIC_LINK_TYPE.generic_mapping_copy(),
        token,
    )?;
    let name = super::wide("Global");
    let target = super::wide("\\Global??");
    let room = u16::try_from((target.len() + 1) * 2)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
    let made = super::create_link_as(
        Some(directory),
        &name,
        &target,
        room,
        0,
        Some(&access),
        crate::syscall::capture::PreviousMode::Kernel,
    );
    match made {
        // Another thread is making the same directory.
        Err(error) if error == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION) => {
            super::lookup_with(Some(directory), &name, super::THE_LINK, Whose::Kernel)?
                .0
                .downcast()
                .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
        }
        made => made,
    }
}

/// The directory `\GLOBAL??`.
fn global() -> Result<ObRef<DirectoryBody>, NtError> {
    let (global, _) = super::lookup(None, &super::wide("\\GLOBAL??"))?;
    global
        .downcast::<DirectoryBody>()
        .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
}

/// `NtSetInformationProcess(ProcessDeviceMap)`: `directory` is `process`'s
/// `\??` from now on. What it lacks is looked for in `\GLOBAL??`, unless it is
/// that one; a directory that was made with a shadow is refused, whichever
/// that is.
pub(crate) fn set_for_process(
    process: &Process,
    directory: ObRef<DirectoryBody>,
) -> Result<(), NtError> {
    let global = global()?;
    let handle = if directory.as_ptr() == global.as_ptr() {
        None
    } else {
        super::set_device_map_shadow(&directory, &global)?;
        Some(KernelHandle::open(
            &directory,
            DIRECTORY_ALL_ACCESS,
            Attributes::default(),
        )?)
    };
    // What the process had goes outside the lock.
    drop(process.set_device_map(ProcessMap {
        directory,
        _handle: handle,
    }));
    Ok(())
}

/// The letters of a DOS device directory's own drives, `A:` first, and what
/// each leads to. Anything but a symbolic link is no drive.
fn letters_of(directory: &ObRef<DirectoryBody>, letters: &mut [Option<Vec<u16>>; 26]) {
    let ns = NAMESPACE.read();
    let Some(entries) =
        super::dir_of(&ns, directory.as_ptr().addr()).and_then(|dir| ns.tree.entries(dir))
    else {
        return;
    };
    for (name, found) in entries {
        let Some(index) = crate::lib::object::drives::letter(name) else {
            continue;
        };
        if let (Found::SymbolicLink(target, _), None) = (found, &letters[index]) {
            letters[index] = crate::rt::try_clone_slice(target).ok();
        }
    }
}

/// `NtQueryInformationProcess(ProcessDeviceMap)`: which drive letters the
/// running thread has, bit 0 for `A:`, and the `DRIVE_*` type of each.
pub(crate) fn drives() -> Result<(u32, [u8; 32]), NtError> {
    let mut letters = [const { None }; 26];
    if let Some(own) = of_caller(false)? {
        letters_of(&own, &mut letters);
    }
    letters_of(&global()?, &mut letters);
    let mut map = 0u32;
    let mut types = [0u8; 32];
    for (index, target) in letters.iter().enumerate() {
        let Some(target) = target else { continue };
        if let Some(drive) = drive_type(target) {
            map |= 1 << index;
            types[index] = drive;
        }
    }
    Ok((map, types))
}

/// The `DRIVE_*` type of a drive that is a link to `target`, or `None` if
/// that makes it no drive, as a directory does. The target is read to the
/// letter, and no other link on the way is followed: a drive that is a name
/// for another has no root directory.
fn drive_type(target: &[u16]) -> Option<u8> {
    use crate::lib::object::drives;
    if target.is_empty() {
        return None;
    }
    let ns = NAMESPACE.read();
    let options = Options {
        open_link: true,
        ..Options::new(false)
    };
    let mut links = Vec::new();
    let found = ns
        .tree
        .lookup_with_trace(None, target, options, None, Some(&mut links));
    // A backslash at the end of a directory's path is no matter here.
    let found = match (found, target) {
        (Err(tree::Error::NameInvalid), [directory @ .., 0x5C]) if !directory.is_empty() => ns
            .tree
            .lookup_with_trace(None, directory, options, None, Some(&mut links)),
        (found, _) => found,
    };
    match found.map(|outcome| outcome.found) {
        _ if !links.is_empty() => Some(drives::DRIVE_NO_ROOT_DIR),
        Ok(Found::Directory(_)) => None,
        Ok(Found::Object(object)) => Some(
            super::device_of(&ns, object)
                .map_or(drives::DRIVE_NO_ROOT_DIR, |(kind, characteristics)| {
                    drives::drive_type(kind, characteristics)
                }),
        ),
        Ok(Found::SymbolicLink(..)) | Err(_) => Some(drives::DRIVE_NO_ROOT_DIR),
    }
}

/// What `ObIsDosDeviceLocallyMapped` says of the drive at `index`, 0 for
/// `A:`: whether the caller's own directory makes it a drive.
pub(super) fn is_locally_mapped(index: usize) -> Result<bool, NtError> {
    let mut letters = [const { None }; 26];
    if let Some(own) = of_caller(false)? {
        letters_of(&own, &mut letters);
    }
    let target = letters.get(index).and_then(Option::as_deref);
    Ok(target.and_then(drive_type).is_some())
}
