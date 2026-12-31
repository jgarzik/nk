//! The object namespace: the directories every Windows system has, and
//! in them the named objects and the symbolic links.
//!
//! The tree and its rules for paths are `crate::lib::object::tree`, tested on
//! the host; here are the lock around it, the objects and the references. Names
//! compare case-insensitively, whatever the caller asks: Windows does the same
//! unless it is configured otherwise.
//!
//! An entry does not keep its object alive, except a symbolic link's
//! and a directory's, which nothing else holds. Whoever names an
//! object takes the name away again ([`remove`]) before giving up the
//! reference it made the object with, so under the namespace's lock a
//! name leads to a live object.
//!
//! A directory is permanent or temporary, as on Windows. A temporary
//! one loses its name when its last handle closes; a permanent one
//! keeps it until it is made temporary ([`make_temporary`]). The boot
//! directories are permanent. What is in a directory holds a reference
//! to it, so a directory that lost its name lives on, reachable by
//! handle alone, until it is empty.
//!
//! What `\??` is depends on who asks: [`dos_devices`].

pub(crate) mod directory;
pub(crate) mod dos_devices;
pub(crate) mod event;
pub(crate) mod exports;
pub(crate) mod handle;
pub(crate) mod keyed_event;
pub(crate) mod named;
#[expect(
    clippy::module_inception,
    reason = "inner module retains pre-rename filename"
)]
pub(crate) mod object;
pub(crate) mod private;
pub(crate) mod security;
pub(crate) mod syscalls;

use crate::executive::pushlock::PushLock;
use crate::lib::object::tree::{DirId, Error, Found, Options, Removed, Tree};
use alloc::vec::Vec;
pub(crate) use dos_devices::Whose;
use dos_devices::{Refused, with_dos_devices};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{OBJ_CASE_INSENSITIVE, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_SYMBOLIC_LINK};
use nk_ntabi::status::*;
use object::ObRef;

/// An object as the namespace holds it: `(body, owns_ref)`.
///
/// `owns_ref` is `true` for namespace entries that hold a counted reference on
/// `body` (`insert_named_ref`, `create_event_with_sd_ref`, `create_link_as`,
/// `insert_link`), and `false` for borrowed entries (`ob::insert`, `ob::insert_alias`).
#[derive(Clone, Copy)]
struct Entry(*mut u8, bool);

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

// SAFETY: the pointer is an identity here, and is used only under the
// namespace's lock or with a reference taken there. Shared readers only read
// the pointer identity and bump the atomic reference count.
unsafe impl Send for Entry {}
// SAFETY: as above.
unsafe impl Sync for Entry {}

/// A directory of the tree, and what goes with it.
struct Listed {
    id: DirId,
    /// Its object. Null once that is gone, while `shadow` is still to be
    /// let go of.
    object: Entry,
    /// Its shadow directory, which lives as long as it does.
    shadow: Option<ObRef<object::DirectoryBody>>,
    /// Whether it got the shadow as the DOS device map of a session or a
    /// process, and not from whoever made it.
    is_device_map: bool,
}

struct Namespace {
    tree: Tree<Entry>,
    /// The root directory's object.
    root: Entry,
    /// Every other directory.
    directories: Vec<Listed>,
    /// A thread is letting go of the shadows of directories that are gone
    /// ([`directory_deleted`]).
    letting_go: bool,
    /// The DOS device directories of logon sessions.
    dos_maps: Vec<dos_devices::SessionMap>,
    /// The private namespaces: the key of the boundary descriptor each
    /// is known by (`crate::lib::object::boundary`), and its directory, on
    /// which the list holds a reference.
    private: Vec<(Vec<u8>, ObRef<object::DirectoryBody>)>,
}

static NAMESPACE: PushLock<Namespace> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::Namespace,
    Namespace {
        tree: Tree::new(),
        root: Entry(core::ptr::null_mut(), false),
        directories: Vec::new(),
        letting_go: false,
        dos_maps: Vec::new(),
        private: Vec::new(),
    },
);

/// `bit` if `set`.
const fn flag(set: bool, bit: u32) -> u32 {
    if set { bit } else { 0 }
}

/// How kernel-internal paths (without caller attributes) are read: any case,
/// links followed, `\??` being `\GLOBAL??` unless said otherwise.
const OPTIONS: Options = Options::new(true);
/// The same, stopping at a symbolic link the path ends on.
const THE_LINK: Options = Options {
    open_link: true,
    ..OPTIONS
};

/// Construct tree lookup/insert options from explicit flags. What `\??` is
/// remains to be said ([`dos_devices::DosDevices::options`]).
#[inline]
const fn tree_options(case_insensitive: bool, open_link: bool) -> Options {
    Options {
        case_insensitive,
        open_link,
        dos_devices: crate::lib::object::tree::DosDevices::Unsaid,
        own_entries: false,
    }
}

/// The same, looking in no directory's shadow: how a path is read that an
/// entry is to be added at.
const fn own(options: Options) -> Options {
    Options {
        own_entries: true,
        ..options
    }
}

/// The directories in the root, as on Windows. (`\KnownDlls` is created by
/// `smss.exe`, not `ntoskrnl.exe`.) `\GLOBAL??` is the first, since a
/// shadow has to be older than the directory it is behind, and any other
/// directory may be made a process's DOS device map.
const DIRECTORIES: [&str; 10] = [
    "GLOBAL??",
    "ArcName",
    "Device",
    "Driver",
    "DriverStores",
    "FileSystem",
    "BaseNamedObjects",
    "KernelObjects",
    "Callback",
    "Security",
];

/// Windows 10 19045.2006 SDDL measured on `\Security`:
/// SYSTEM gets `DIRECTORY_ALL_ACCESS` (`0xF000F`), Built-in Administrators get
/// `READ_CONTROL | DIRECTORY_QUERY | DIRECTORY_TRAVERSE` (`0x20003`), and
/// Everyone gets `DIRECTORY_TRAVERSE` (`0x2`).
const SECURITY_DIRECTORY_SDDL: &str = "O:BAG:SYD:(A;;0xf000f;;;SY)(A;;0x20003;;;BA)(A;;0x2;;;WD)";

fn status(error: Error) -> NtError {
    match error {
        Error::PathSyntaxBad => nk_ntabi::nt_err!(STATUS_OBJECT_PATH_SYNTAX_BAD),
        Error::NameInvalid => nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID),
        Error::PathNotFound => nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND),
        Error::NameNotFound | Error::TooManyLinks => {
            nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
        }
        Error::Collision => nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION),
        Error::TypeMismatch => nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH),
        Error::NotEmpty => nk_ntabi::nt_err!(STATUS_DIRECTORY_NOT_EMPTY),
        Error::NoMemory | Error::TooManyShadows => {
            nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
        }
        // Whoever left it unsaid asks again (`with_dos_devices`).
        Error::DosDevicesUnsaid => nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The name an object called `path` has in its directory: what follows
/// the last backslash.
pub(crate) fn leaf(path: &[u16]) -> &[u16] {
    let start = path
        .iter()
        .rposition(|&c| c == u16::from(b'\\'))
        .map_or(0, |i| i + 1);
    &path[start..]
}

/// The directory that a new object of type `ty` made as `path` goes into, for
/// what it inherits of that one's security. The path is read as
/// [`insert_named_ref`] reads it with the same `attributes`, so that both come
/// to one directory. An object without a name has none. A path that leads
/// nowhere is refused here as it would be there.
pub(crate) fn resolve_parent_dir_ref(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    attributes: u32,
    ty: &object::ObjectType,
) -> Result<Option<ObRef>, NtError> {
    if path.is_empty() {
        return Ok(None);
    }
    let options = tree_options(is_case_insensitive(attributes, Some(ty)), false);
    with_dos_devices(Whose::caller(attributes), |dos| {
        let ns = NAMESPACE.read();
        let options = dos.options(&ns, options);
        let to = destination(&ns, start_of(&ns, start)?, path, options)?;
        if let Some(error) = to.nowhere {
            return Err(error.into());
        }
        // SAFETY: a directory of the tree is live while the lock is held.
        Ok(Some(unsafe { ObRef::new(directory(&ns, to.parent)) }))
    })
}

/// The object of directory `dir`.
fn directory(ns: &Namespace, dir: DirId) -> *mut u8 {
    if dir == DirId::ROOT {
        return ns.root.0;
    }
    ns.directories
        .iter()
        .find(|listed| listed.id == dir)
        .map_or(core::ptr::null_mut(), |listed| listed.object.0)
}

/// The directory the object at `object_addr` is, if it is one of the tree's.
fn dir_of(ns: &Namespace, object_addr: usize) -> Option<DirId> {
    if object_addr == ns.root.0.addr() {
        return Some(DirId::ROOT);
    }
    ns.directories
        .iter()
        .find(|listed| listed.object.0.addr() == object_addr)
        .map(|listed| listed.id)
}

/// Record that `object` is the new directory `dir`, whose shadow is
/// `shadow`. The table holds what it needs and no more, so that a directory
/// made and removed leaves the memory in use as it was. Without memory
/// nothing is recorded, and `dir` is for the caller to release.
fn record(
    ns: &mut Namespace,
    dir: DirId,
    object: *mut u8,
    shadow: Option<&ObRef<object::DirectoryBody>>,
) -> Result<(), NtError> {
    if ns.directories.try_reserve_exact(1).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    if let Some(shadow) = shadow {
        let id = dir_of(ns, shadow.as_ptr().addr())
            .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))?;
        ns.tree.set_shadow(dir, Some(id)).map_err(status)?;
    }
    ns.directories.push(Listed {
        id: dir,
        object: Entry(object, false),
        shadow: shadow.cloned(),
        is_device_map: false,
    });
    Ok(())
}

/// The `DeviceType` and `Characteristics` of `entry`, found under the lock,
/// if it is a device.
fn device_of(_: &Namespace, entry: &Entry) -> Option<(u32, u32)> {
    // SAFETY: what has a name is alive while the lock is held.
    let object = unsafe { ObRef::new(entry.0) };
    let device = object.downcast::<nk_ntabi::io::DEVICE_OBJECT>().ok()?;
    let device = device.as_ptr();
    // SAFETY: `device` is a live device object, which its driver may write.
    let kind = unsafe { (*device).DeviceType };
    // SAFETY: as above.
    let characteristics = unsafe { (*device).Characteristics };
    Some((kind, characteristics))
}

/// Take `directory`'s shadow from it. What is returned is for the caller to
/// drop once the lock is released.
#[must_use]
fn take_shadow(directory: &ObRef<object::DirectoryBody>) -> Option<ObRef<object::DirectoryBody>> {
    let mut ns = NAMESPACE.lock();
    let at = ns
        .directories
        .iter()
        .position(|listed| listed.object.0.addr() == directory.as_ptr().addr())?;
    let id = ns.directories[at].id;
    ns.tree.set_shadow(id, None).ok()?;
    ns.directories[at].shadow.take()
}

/// `directory` is to be a session's or a process's DOS device map, and gets the shadow
/// `shadow` unless it was one before. One that was made with a shadow is
/// refused with `STATUS_INVALID_PARAMETER`, even if that is the same; the
/// root goes without.
fn set_device_map_shadow(
    directory: &ObRef<object::DirectoryBody>,
    shadow: &ObRef<object::DirectoryBody>,
) -> Result<(), NtError> {
    let mut ns = NAMESPACE.lock();
    let of = shadow.as_ptr().addr();
    let to = dir_of(&ns, of).ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))?;
    let Some(at) = ns
        .directories
        .iter()
        .position(|listed| listed.object.0.addr() == directory.as_ptr().addr())
    else {
        return Ok(());
    };
    if ns.directories[at].shadow.is_some() {
        if !ns.directories[at].is_device_map {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
    } else {
        let id = ns.directories[at].id;
        ns.tree.set_shadow(id, Some(to)).map_err(status)?;
        ns.directories[at].shadow = Some(shadow.clone());
        ns.directories[at].is_device_map = true;
    }
    Ok(())
}

/// The objects in `directory`, as many as there is memory to list.
fn entries_of(directory: &ObRef<object::DirectoryBody>) -> Vec<ObRef> {
    let ns = NAMESPACE.read();
    let mut objects = Vec::new();
    let Some(entries) = dir_of(&ns, directory.as_ptr().addr()).and_then(|dir| ns.tree.entries(dir))
    else {
        return objects;
    };
    for (_, found) in entries {
        let object = match found {
            Found::Object(object) | Found::SymbolicLink(_, object) => object.0,
            Found::Directory(dir) => self::directory(&ns, dir),
        };
        if objects.try_reserve(1).is_ok() {
            // SAFETY: what has a name is alive while the lock is held.
            objects.push(unsafe { ObRef::new(object) });
        }
    }
    objects
}

/// Make `directory` the private namespace that the boundary descriptor
/// with the key `key` names. The list takes a reference on it, which it
/// gives up when the namespace is deleted or its last handle closes; the
/// caller holds a handle to it already, so that the second will happen.
/// `STATUS_OBJECT_NAME_COLLISION` if the key names one already.
pub(super) fn register_private(
    key: Vec<u8>,
    directory: &ObRef<object::DirectoryBody>,
) -> Result<(), NtError> {
    let mut ns = NAMESPACE.lock();
    if ns.private.iter().any(|(taken, _)| *taken == key) {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION));
    }
    if ns.private.try_reserve_exact(1).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    ns.private.push((key, directory.clone()));
    Ok(())
}

/// The directory of the private namespace that `key` names.
pub(super) fn find_private(key: &[u8]) -> Option<ObRef<object::DirectoryBody>> {
    let ns = NAMESPACE.read();
    let (_, directory) = ns.private.iter().find(|(taken, _)| taken == key)?;
    Some(directory.clone())
}

/// Take the directory at `object_addr` off the list of private
/// namespaces, if it is on it. What is returned is the list's reference,
/// for the caller to drop once the namespace's lock is released: a
/// directory's last reference going takes that lock.
#[must_use]
fn forget_private(ns: &mut Namespace, object_addr: usize) -> Option<ObRef<object::DirectoryBody>> {
    let at = ns
        .private
        .iter()
        .position(|(_, directory)| directory.as_ptr().addr() == object_addr)?;
    let (_, directory) = ns.private.swap_remove(at);
    ns.private.shrink_to_fit();
    Some(directory)
}

/// End the private namespace whose directory is `directory`: no boundary
/// descriptor finds it any more. What is in it stays, and its handles go
/// on working. `false` if the directory is no private namespace's.
pub(super) fn unregister_private(directory: &ObRef<object::DirectoryBody>) -> bool {
    let listed = forget_private(&mut NAMESPACE.lock(), directory.as_ptr().addr());
    listed.is_some()
}

/// Make the root directory, the directories in it, and the links there are
/// from the start: `\DosDevices`, which is `\??`, and two in `\GLOBAL??`.
pub(crate) fn init() -> Result<(), &'static str> {
    const NO_MEMORY: &str = "no memory for the object namespace";
    let public_sd = crate::security::public_directory_sd().ok_or(NO_MEMORY)?;
    let bno_sd = crate::security::base_named_objects_sd().ok_or(NO_MEMORY)?;
    let security_sd =
        crate::lib::security::sddl::parse(SECURITY_DIRECTORY_SDDL).map_err(|_| NO_MEMORY)?;
    let root = object::create_in_place(object::InitValue(object::DirectoryBody::zeroed()))
        .ok_or(NO_MEMORY)?
        .into_typed_raw()
        .cast::<u8>();
    // SAFETY: `root` is a freshly created directory object.
    unsafe { object::set_permanent(root, true) };
    // SAFETY: `root` is a freshly created directory object.
    if !unsafe { security::set(root, &public_sd) } {
        return Err(NO_MEMORY);
    }
    NAMESPACE.lock().root = Entry(root, false);
    for dir_name in DIRECTORIES {
        let name = wide(dir_name);
        let path: Vec<u16> = core::iter::once(u16::from(b'\\'))
            .chain(name.iter().copied())
            .collect();
        let body = object::create_named_in_place(
            &name,
            object::InitValue(object::DirectoryBody::zeroed()),
        )
        .ok_or(NO_MEMORY)?
        .into_typed_raw()
        .cast::<u8>();
        let sd = if dir_name == "BaseNamedObjects" {
            &bno_sd
        } else if dir_name == "Security" {
            &security_sd
        } else {
            &public_sd
        };
        // SAFETY: `body` is a fresh directory object.
        if !unsafe { security::set(body, sd) } {
            return Err(NO_MEMORY);
        }
        let mut ns = NAMESPACE.lock();
        let dir = ns
            .tree
            .create_directory(None, &path, OPTIONS)
            .map_err(|_| NO_MEMORY)?;
        record(&mut ns, dir, body, None).map_err(|_| NO_MEMORY)?;
        // SAFETY: `body` is a newly created named directory object.
        unsafe { object::set_permanent(body, true) };
        // SAFETY: `body` is a named directory object just inserted into `root`.
        unsafe { object::entered(body, root) };
    }
    // `\FileSystem\Filters` is created by Windows' `IoInitSystem` before
    // boot-start drivers run (`fltmgr.sys` creates `\FileSystem\Filters\FltMgr`).
    {
        let leaf_name = wide("Filters");
        let path = wide("\\FileSystem\\Filters");
        let body = object::create_named_in_place(
            &leaf_name,
            object::InitValue(object::DirectoryBody::zeroed()),
        )
        .ok_or(NO_MEMORY)?
        .into_typed_raw()
        .cast::<u8>();
        // SAFETY: `body` is a fresh directory object.
        if !unsafe { security::set(body, &public_sd) } {
            return Err(NO_MEMORY);
        }
        let mut ns = NAMESPACE.lock();
        let parent_dir = ns
            .tree
            .lookup(None, &wide("\\FileSystem"), OPTIONS)
            .ok()
            .and_then(|outcome| match outcome.found {
                Found::Directory(d) => Some(directory(&ns, d)),
                _ => None,
            })
            .unwrap_or(root);
        let dir = ns
            .tree
            .create_directory(None, &path, OPTIONS)
            .map_err(|_| NO_MEMORY)?;
        record(&mut ns, dir, body, None).map_err(|_| NO_MEMORY)?;
        // SAFETY: `body` is a newly created directory object.
        unsafe { object::set_permanent(body, true) };
        // SAFETY: `body` is a named directory object just inserted under `\FileSystem`.
        unsafe { object::entered(body, parent_dir) };
    }
    let memory_sd = crate::lib::security::sddl::parse(MEMORY_EVENT_SDDL).map_err(|_| NO_MEMORY)?;
    // The memory manager's notification events in `\KernelObjects`, all of
    // `MiMemoryEventNames` (`MiInitializeMemoryEvents`), opened by name by
    // `tcpip.sys`, services and `CreateMemoryResourceNotification`. They
    // stand in the state of a machine with memory and commit to spare, and
    // no memory errors or hot-added memory.
    for (path, signaled) in [
        ("\\KernelObjects\\LowPagedPoolCondition", 0u8),
        ("\\KernelObjects\\HighPagedPoolCondition", 1u8),
        ("\\KernelObjects\\LowNonPagedPoolCondition", 0u8),
        ("\\KernelObjects\\HighNonPagedPoolCondition", 1u8),
        ("\\KernelObjects\\LowMemoryCondition", 0u8),
        ("\\KernelObjects\\HighMemoryCondition", 1u8),
        ("\\KernelObjects\\LowCommitCondition", 1u8),
        ("\\KernelObjects\\HighCommitCondition", 0u8),
        ("\\KernelObjects\\MaximumCommitCondition", 0u8),
        ("\\KernelObjects\\MemoryErrors", 0u8),
        ("\\KernelObjects\\PhysicalMemoryChange", 0u8),
    ] {
        let _ = create_event_with_sd_inner(
            None,
            &wide(path),
            OBJ_PERMANENT | OBJ_CASE_INSENSITIVE,
            0,
            signaled,
            Some(&memory_sd),
            crate::syscall::capture::PreviousMode::Kernel,
        )
        .map_err(|_| NO_MEMORY)?;
    }
    // The event the debugger subsystem signals once an error port (WER's)
    // is registered (`DbgkpInitializePhase1SiloState`): permanent, not
    // signalled, with `DbgkpCreateNotificationEvent`'s access list.
    let error_port_sd =
        crate::lib::security::sddl::parse(&error_port_ready_sddl()).map_err(|_| NO_MEMORY)?;
    create_event_with_sd_inner(
        None,
        &wide("\\KernelObjects\\SystemErrorPortReady"),
        OBJ_PERMANENT | OBJ_CASE_INSENSITIVE,
        0,
        0,
        Some(&error_port_sd),
        crate::syscall::capture::PreviousMode::Kernel,
    )
    .map_err(|_| NO_MEMORY)?;
    // `\Security\TRKWKS_EVENT`: permanent notification event seeded by
    // Windows' kernel at boot for the Distributed Link Tracking Client
    // (`trkwks.dll`), which opens and signals it once `\Security\TRKWKS_PORT`
    // is listening (SDDL measured on Windows 10 19045.2006).
    let trkwks_sd = crate::lib::security::sddl::parse(TRKWKS_EVENT_SDDL).map_err(|_| NO_MEMORY)?;
    create_event_with_sd_inner(
        None,
        &wide("\\Security\\TRKWKS_EVENT"),
        OBJ_PERMANENT | OBJ_CASE_INSENSITIVE,
        0,
        0,
        Some(&trkwks_sd),
        crate::syscall::capture::PreviousMode::Kernel,
    )
    .map_err(|_| NO_MEMORY)?;
    keyed_event::init().map_err(|_| NO_MEMORY)?;
    // `Global` is the way from a session's own `\??` to the global names, and
    // `GLOBALROOT`, which leads to nothing, the way from it to every name
    // there is: what follows it is read as a path of its own.
    for (path, target) in [
        ("\\DosDevices", "\\??"),
        ("\\GLOBAL??\\Global", "\\GLOBAL??"),
        ("\\GLOBAL??\\GLOBALROOT", ""),
    ] {
        if insert_link(&wide(path), &wide(target)) != STATUS_SUCCESS {
            return Err(NO_MEMORY);
        }
    }
    Ok(())
}

/// The access list Windows 10 19045.2006 gives `\Security\TRKWKS_EVENT`:
/// SYSTEM gets `EVENT_ALL_ACCESS` (`0x1F0003`) and Built-in Administrators get
/// `READ_CONTROL | SYNCHRONIZE | EVENT_QUERY_STATE` (`0x120001`).
const TRKWKS_EVENT_SDDL: &str = "O:BAG:SYD:(A;;0x1f0003;;;SY)(A;;0x120001;;;BA)";

/// The access list Windows gives the memory manager's notification events
/// (`MiCreateMemoryEventSD`): anyone, app containers included, may wait
/// on and query them; only SYSTEM and administrators may set them.
pub(crate) const MEMORY_EVENT_SDDL: &str = "D:(A;;0x120001;;;WD)(A;;0x1F0003;;;BA)(A;;0x1F0003;;;SY)\
     (A;;0x120001;;;AC)(A;;0x120001;;;S-1-15-2-2)";

/// The access list Windows gives `\\KernelObjects\\SystemErrorPortReady`
/// (`DbgkpCreateNotificationEvent`), in its order: LOCAL, app containers,
/// the `lpacInstrumentation` capability and everyone may wait on and query
/// it; only SYSTEM may set it.
pub(crate) fn error_port_ready_sddl() -> alloc::string::String {
    let name: Vec<u16> = "lpacInstrumentation"
        .encode_utf16()
        .map(crate::lib::rtl::upcase::upcase_char)
        .collect();
    let (_, capability) = crate::lib::security::capability::derive(&name);
    let capability = crate::lib::security::sddl::sid_string(&capability).unwrap_or_default();
    alloc::format!(
        "D:(A;;0x120001;;;S-1-2-0)(A;;0x120001;;;AC)(A;;0x120001;;;{capability})\
         (A;;0x1F0003;;;SY)(A;;0x120001;;;WD)"
    )
}

/// Give `body` the name `path`. Fails if the path is malformed, leads
/// through something that is not there, or is taken.
///
/// # Safety
/// `body` is an object from `object::create_named`, made with the last
/// component of `path` as its name. The caller holds a reference to it
/// and calls [`remove`] before giving that reference up.
pub(crate) unsafe fn insert(path: &[u16], body: *mut u8) -> NTSTATUS {
    let inserted = with_dos_devices(Whose::default(), |dos| {
        let mut ns = NAMESPACE.lock();
        let options = dos.options(&ns, OPTIONS);
        let dir = ns
            .tree
            .insert_object(None, path, options, Entry(body, false))?;
        // SAFETY: `body` is a live named kernel-managed object; mark permanent so
        // handle close does not strip its name before the caller's `ob::remove`.
        unsafe { object::set_permanent(body, true) };
        let parent = directory(&ns, dir);
        // SAFETY: `body` is a live named object just inserted into `parent`.
        unsafe { object::entered(body, parent) };
        Ok(())
    });
    inserted.map_or_else(NtError::as_raw, |()| STATUS_SUCCESS)
}

/// Take every name of `body` out of the namespace. Links that led to
/// them stay, and lead nowhere. Releases the directory reference (if any)
/// and every namespace-owned reference on `body` outside the lock. Returns
/// `true` if at least one namespace entry was removed.
///
/// # Safety
/// `body` is an object the caller holds a reference to.
pub(crate) unsafe fn remove(body: *mut u8) -> bool {
    let (directory, owned_refs) = {
        let mut ns = NAMESPACE.lock();
        let mut owned_refs = 0usize;
        let removed = ns.tree.remove_object_matching(|e| {
            if e.0 == body {
                if e.1 {
                    owned_refs += 1;
                }
                true
            } else {
                false
            }
        });
        if removed == 0 {
            return false;
        }
        // SAFETY: `body` is a live object; `left` returns `None` if unnamed
        // (e.g. removed via an alias) or not linked to a directory.
        (unsafe { object::left(body) }, owned_refs)
    };
    if let Some(dir) = directory {
        // SAFETY: releases the directory reference held by the removed object outside the lock.
        unsafe { object::dereference(dir) };
    }
    for _ in 0..owned_refs {
        // SAFETY: releases one namespace-owned reference while caller's reference keeps `body` alive.
        unsafe { object::dereference(body) };
    }
    true
}

/// Insert an alias namespace entry for an existing object (including unnamed
/// `DEVICE_OBJECT`s registered via `FsRtlRegisterUncProviderEx2`) without
/// mutating `OBJECT_HEADER_NAME_INFO`.
///
/// # Safety
/// `body` is a live referenced object kept alive until [`remove_alias`].
pub(crate) unsafe fn insert_alias(path: &[u16], body: *mut u8) -> NTSTATUS {
    let inserted = with_dos_devices(Whose::default(), |dos| {
        let mut ns = NAMESPACE.lock();
        let options = dos.options(&ns, OPTIONS);
        ns.tree
            .insert_object(None, path, options, Entry(body, false))?;
        Ok(())
    });
    inserted.map_or_else(NtError::as_raw, |()| STATUS_SUCCESS)
}

/// Remove the specific alias namespace entry at `path` previously installed
/// with [`insert_alias`], without disturbing any primary or ref-owning name of
/// `body`.
///
/// # Safety
/// `body` is a live referenced object.
pub(crate) unsafe fn remove_alias(path: &[u16], body: *mut u8) {
    with_dos_devices(Whose::default(), |dos| {
        let mut ns = NAMESPACE.lock();
        let options = dos.options(&ns, OPTIONS);
        let outcome = ns.tree.lookup(None, path, options)?;
        if outcome.remainder.is_empty()
            && matches!(outcome.found, Found::Object(e) if e.0 == body && !e.1)
        {
            ns.tree.remove(None, path, options)?;
        }
        Ok(())
    })
    .ok();
}

/// A symbolic-link object (named if `name` is `Some`, unnamed if `None`) that
/// leads to `target`, preserving `max_length` in `LinkTarget.MaximumLength`.
fn new_link(name: Option<&[u16]>, target: &[u16], max_length: u16) -> Option<*mut u8> {
    let bytes = u16::try_from(target.len() * 2).ok()?;
    let stored_max = max_length.max(bytes);
    let size = size_of::<OBJECT_SYMBOLIC_LINK>() + usize::from(stored_max);
    let body = match name {
        Some(n) => object::create_named(&object::SYMBOLIC_LINK_TYPE, size, n)?,
        None => object::create(&object::SYMBOLIC_LINK_TYPE, size)?,
    };
    let link = body.cast::<OBJECT_SYMBOLIC_LINK>();
    let characters = link.wrapping_add(1).cast::<u16>();
    if !target.is_empty() {
        // SAFETY: `body` is a fresh zeroed allocation of
        // `size_of::<OBJECT_SYMBOLIC_LINK>() + stored_max` and `bytes <= stored_max`.
        unsafe { characters.copy_from_nonoverlapping(target.as_ptr(), target.len()) };
    }
    let creation_time = crate::kcore::time::system_time() as i64;
    // SAFETY: `link` is a fresh 16-byte-aligned `OBJECT_SYMBOLIC_LINK` exclusively owned here.
    unsafe { (*link).CreationTime = creation_time };
    // SAFETY: `link` is a fresh 16-byte-aligned `OBJECT_SYMBOLIC_LINK` exclusively owned here.
    unsafe {
        (*link).LinkTarget = UNICODE_STRING {
            Length: bytes,
            MaximumLength: stored_max,
            Buffer: characters,
        };
    }
    Some(body)
}

/// Windows' `ObCaseInsensitive` boot policy (`Control\Session Manager\kernel\ObCaseInsensitive`),
/// published once by `registry::init` so `object` stays decoupled from `registry`.
static OB_CASE_INSENSITIVE: crate::lib::kcore::BootOnce<bool> = crate::lib::kcore::BootOnce::new();

/// Record the boot-time `ObCaseInsensitive` policy read from the registry hive.
pub(crate) fn set_case_insensitive_policy(enabled: bool) {
    OB_CASE_INSENSITIVE.init(enabled);
}

/// Whether `ObCaseInsensitive` boot policy is enabled (defaults to `false`
/// before `registry::init`).
#[inline]
pub(crate) fn ob_case_insensitive_policy() -> bool {
    OB_CASE_INSENSITIVE.try_get().copied().unwrap_or(false)
}

/// Whether an object-manager lookup or named insertion should match names
/// case-insensitively: true when the caller sets `OBJ_CASE_INSENSITIVE`, when
/// `expected_type` carries `OB_TYPE_CASE_INSENSITIVE` (such as `Directory`,
/// `SymbolicLink`, `Key`, `Device`, `Driver`, `File`), or on an untyped lookup
/// when Windows' `ObCaseInsensitive` boot policy is enabled.
#[inline]
pub(crate) fn is_case_insensitive(
    attributes: u32,
    expected_type: Option<&object::ObjectType>,
) -> bool {
    (attributes & nk_ntabi::ob::OBJ_CASE_INSENSITIVE) != 0
        || expected_type.map_or_else(
            ob_case_insensitive_policy,
            object::ObjectType::case_insensitive,
        )
}

/// Make the symbolic link `path` (absolute, relative to `start`, or unnamed
/// when `path` is empty), leading to `target` with preserved `target_max_len`.
/// Attaches `sd` before publishing the link in `NAMESPACE` (failing closed on
/// OOM) and enforces `OBJ_PERMANENT` privilege, `OBJ_EXCLUSIVE`,
/// `OBJ_CASE_INSENSITIVE`, and parent directory `DIRECTORY_CREATE_OBJECT` /
/// `DIRECTORY_TRAVERSE` checks for `UserMode` callers.
pub(super) fn create_link_as(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    target: &[u16],
    target_max_len: u16,
    attributes: u32,
    sd: Option<&[u8]>,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<ObRef<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>, NtError> {
    let permanent = (attributes & nk_ntabi::ob::OBJ_PERMANENT) != 0;
    let exclusive = (attributes & nk_ntabi::ob::OBJ_EXCLUSIVE) != 0;
    let case_insensitive = is_case_insensitive(attributes, Some(&object::SYMBOLIC_LINK_TYPE));
    let creation = Creation::check(
        start,
        path,
        false,
        attributes & !nk_ntabi::ob::OBJ_OPENIF,
        case_insensitive,
        mode,
    )?;
    let link_name = (!path.is_empty()).then(|| leaf(path));
    let Some(raw) = new_link(link_name, target, target_max_len) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    // SAFETY: `raw` starts with 1 reference; RAII `ObRef` prevents leaking on
    // any early error path.
    let link = unsafe { ObRef::<nk_ntabi::ob::OBJECT_SYMBOLIC_LINK>::adopt_typed(raw.cast()) };
    let link_raw = link.as_ptr().cast::<u8>();
    if let Some(bytes) = sd {
        // SAFETY: `link` is not yet published in `NAMESPACE`; attach its SD
        // atomically before insertion so no concurrent opener observes a null SD.
        if !unsafe { security::set(link_raw, bytes) } {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    }
    if exclusive {
        let seq = crate::process::process::current_process_seq();
        // SAFETY: `link_raw` is a newly created symbolic link not yet visible.
        unsafe { object::set_exclusive(link_raw, seq) };
    }
    if path.is_empty() {
        if permanent {
            // SAFETY: `link_raw` is a newly created unnamed symbolic link.
            unsafe { object::set_permanent(link_raw, true) };
        }
        return Ok(link);
    }
    creation.insert(|ns, start, options| {
        let dir = ns
            .tree
            .insert_link(start, path, options, target, Entry(link_raw, true))?;
        // SAFETY: `link_raw` is a newly created named symbolic link object.
        unsafe { object::set_permanent(link_raw, permanent) };
        let parent = directory(ns, dir);
        // SAFETY: `link_raw` is a named symbolic link just inserted into `parent`.
        unsafe { object::entered(link_raw, parent) };
        let _ns_ref = link.clone().into_typed_raw();
        Ok(())
    })?;
    Ok(link)
}

/// One entry returned by [`list_directory`] for `NtQueryDirectoryObject`.
pub(crate) struct DirectoryEntry {
    pub name: Vec<u16>,
    pub type_name: Vec<u16>,
}

/// One page of `(entry_name_utf16, type_name_utf16)` entries from the
/// namespace directory `dir_body`, enumerated strictly from `start_idx` and
/// bounded by `avail_bytes` (or 1 entry when `single_entry` is true) so
/// `NtQueryDirectoryObject(ReturnSingleEntry)` never snapshots the entire
/// directory or allocates infallibly.
pub(crate) struct DirectoryPage {
    pub entries: Vec<DirectoryEntry>,
    pub has_more: bool,
    pub needed_if_empty: Option<u32>,
}

/// Enumerate directory `dir` starting at index `start_idx`, collecting
/// only the entries that fit in `avail_bytes` (with per-record overhead
/// `rec_size`, stopping after 1 entry when `single_entry` is true).
pub(crate) fn list_directory_page(
    dir: &ObRef<object::DirectoryBody>,
    start_idx: usize,
    rec_size: usize,
    avail_bytes: usize,
    single_entry: bool,
) -> Result<DirectoryPage, NtError> {
    let ns = NAMESPACE.read();
    let Some(dir_id) = dir_of(&ns, dir.as_ptr().addr()) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    let Some(iter) = ns.tree.entries(dir_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    let mut entries = Vec::new();
    let mut str_bytes = 0usize;
    let mut has_more = false;
    let mut needed_if_empty = None;
    let mut seen_at_start = false;
    for (name, found) in iter.skip(start_idx) {
        seen_at_start = true;
        let type_slice: &[u16] = match found {
            Found::Directory(_) => object::DIRECTORY_TYPE.name(),
            Found::SymbolicLink(_, _) => object::SYMBOLIC_LINK_TYPE.name(),
            Found::Object(Entry(ptr, _)) => {
                // SAFETY: namespace lock keeps the named object alive.
                unsafe { object::type_of(*ptr).name() }
            }
        };
        let entry_str = (name.len() + 1) * 2 + (type_slice.len() + 1) * 2;
        let next_total = (entries.len() + 2) * rec_size + str_bytes + entry_str;
        if next_total > avail_bytes {
            if entries.is_empty() {
                needed_if_empty = Some(u32::try_from(next_total).unwrap_or(u32::MAX));
            } else {
                has_more = true;
            }
            break;
        }
        if single_entry && !entries.is_empty() {
            has_more = true;
            break;
        }
        let name_vec = crate::rt::try_clone_slice(name)?;
        let type_vec = crate::rt::try_clone_slice(type_slice)?;
        crate::rt::try_push(
            &mut entries,
            DirectoryEntry {
                name: name_vec,
                type_name: type_vec,
            },
        )?;
        str_bytes += entry_str;
    }
    if !seen_at_start {
        return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
    }
    Ok(DirectoryPage {
        entries,
        has_more,
        needed_if_empty,
    })
}

/// Snapshot `(entry_name_utf16, type_name_utf16)` for every entry currently in
/// the namespace directory object `dir` (fallible).
pub(crate) fn list_directory(
    dir: &ObRef<object::DirectoryBody>,
) -> Result<Vec<DirectoryEntry>, NtError> {
    match list_directory_page(dir, 0, 0, usize::MAX, false) {
        Ok(page) => Ok(page.entries),
        Err(e) if e == nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES) => Ok(Vec::new()),
        Err(st) => Err(st),
    }
}

/// Make the symbolic link `path`, which leads to `target`. The target
/// is not looked at until the link is followed.
pub(crate) fn insert_link(path: &[u16], target: &[u16]) -> NTSTATUS {
    let Ok(bytes) = u16::try_from(target.len() * 2) else {
        return STATUS_NAME_TOO_LONG;
    };
    let max_len = bytes.checked_add(2).unwrap_or(bytes);
    let Some(link) = new_link(Some(leaf(path)), target, max_len) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let inserted = with_dos_devices(Whose::default(), |dos| {
        let mut ns = NAMESPACE.lock();
        let options = dos.options(&ns, OPTIONS);
        let dir = ns
            .tree
            .insert_link(None, path, options, target, Entry(link, true))?;
        // SAFETY: `link` is a newly created named symbolic link; kernel-created
        // symlinks are permanent until explicitly removed or made temporary.
        unsafe { object::set_permanent(link, true) };
        let parent = directory(&ns, dir);
        // SAFETY: `link` is a named symbolic link just inserted into `parent`.
        unsafe { object::entered(link, parent) };
        Ok(())
    });
    match inserted {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => {
            // SAFETY: the link never got its name: this is its only
            // reference.
            unsafe { object::dereference(link) };
            error.as_raw()
        }
    }
}

/// Remove the symbolic link called `path`. Anything else of that name
/// stays, and the caller is told it is no link.
pub(crate) fn remove_link(path: &[u16]) -> NTSTATUS {
    let removed = with_dos_devices(Whose::default(), |dos| {
        const NO_LINK: NtError = nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH);
        let mut ns = NAMESPACE.lock();
        let options = dos.options(&ns, THE_LINK);
        if !matches!(
            ns.tree.lookup(None, path, options)?.found,
            Found::SymbolicLink(..)
        ) {
            return Err(NO_LINK.into());
        }
        let Removed::SymbolicLink(_, Entry(link, _)) = ns.tree.remove(None, path, options)? else {
            return Err(NO_LINK.into());
        };
        // SAFETY: a link object, still held by the reference its entry had.
        Ok((link, unsafe { object::left(link) }))
    });
    let (link, directory) = match removed {
        Ok(removed) => removed,
        Err(error) => return error.as_raw(),
    };
    // SAFETY: releases the reference the removed link entry held, outside the lock.
    unsafe { object::dereference(link) };
    if let Some(dir) = directory {
        // SAFETY: releases the reference the link held on its directory, outside the lock.
        unsafe { object::dereference(dir) };
    }
    STATUS_SUCCESS
}

/// What `path` leads to, following symbolic links: the object, with a
/// reference for the caller, and what
/// is left of the path if it goes on below the object, starting with
/// its backslash. The rest is the business of the object's type: the
/// lock is dropped before anything is done with it.
///
/// The path is absolute, or relative to the directory object `start`
/// (the `RootDirectory` of `OBJECT_ATTRIBUTES`). It is one of the kernel's
/// own: `\??` is `\GLOBAL??` in it, whichever thread this runs on.
pub(crate) fn lookup(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
) -> Result<(ObRef, Vec<u16>), NtError> {
    lookup_with(start, path, OPTIONS, Whose::Kernel)
}

/// As [`lookup`], for a path that a caller gave.
pub(crate) fn lookup_for_caller(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
) -> Result<(ObRef, Vec<u16>), NtError> {
    lookup_with(start, path, OPTIONS, Whose::default())
}

fn lookup_with(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    options: Options,
    whose: Whose,
) -> Result<(ObRef, Vec<u16>), NtError> {
    with_dos_devices(whose, |dos| {
        let ns = NAMESPACE.read();
        let start = match start {
            None => None,
            Some(dir) => Some(
                dir_of(&ns, dir.as_ptr().addr())
                    .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))?,
            ),
        };
        let outcome = ns.tree.lookup(start, path, dos.options(&ns, options))?;
        let body = match outcome.found {
            Found::Object(object) | Found::SymbolicLink(_, object) => object.0,
            Found::Directory(dir) => directory(&ns, dir),
        };
        // SAFETY: an object loses its names, under this lock, before it
        // gives up the reference it was made with; so one that still has a
        // name is alive. Pin the name while `NAMESPACE` is held so a concurrent
        // last-handle close cannot strip a temporary object's name before the
        // caller finishes opening its handle.
        Ok((unsafe { ObRef::new_name_pinned(body) }, outcome.remainder))
    })
}

/// As [`lookup`], enforcing `DIRECTORY_TRAVERSE` (`0x0002`) on
/// every object directory `path` goes through, but as on Windows not on the
/// shadows a name is looked for in, when `mode` is
/// `UserMode` or `force_access_check` is set (unless the caller holds
/// `SeChangeNotifyPrivilege`), and returning the effective
/// `SymbolicLinkAccessMask` cap (if any traversed symbolic link set one).
/// `attributes` are the caller's, of which `OBJ_FORCE_ACCESS_CHECK` is looked
/// at.
fn lookup_with_access(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    open_link: bool,
    case_insensitive: bool,
    mode: crate::syscall::capture::PreviousMode,
    attributes: u32,
    whose: Whose,
) -> Result<(ObRef, Vec<u16>, Option<u32>), NtError> {
    const DIRECTORY_TRAVERSE: u32 = 0x0002;
    let force_access_check = attributes & OBJ_FORCE_ACCESS_CHECK != 0;
    let options = tree_options(case_insensitive, open_link);
    let check_security = mode.is_user() || force_access_check;
    let need_traverse = check_security && !crate::security::subject_has_traverse_privilege();
    let (lookup_res, visited_dirs, traversed_links) = with_dos_devices(whose, |dos| {
        let ns = NAMESPACE.read();
        let start = match start {
            None => None,
            Some(dir) => Some(
                dir_of(&ns, dir.as_ptr().addr())
                    .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))?,
            ),
        };
        let mut visited_ids = Vec::new();
        let mut link_entries = Vec::new();
        let outcome = ns.tree.lookup_with_trace(
            start,
            path,
            dos.options(&ns, options),
            need_traverse.then_some(&mut visited_ids),
            check_security.then_some(&mut link_entries),
        );
        let mut visited_refs = Vec::new();
        if visited_refs.try_reserve(visited_ids.len()).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES).into());
        }
        for dir_id in visited_ids {
            let dir_body = directory(&ns, dir_id);
            // SAFETY: directory is live in `NAMESPACE` while `ns` read lock is held.
            visited_refs.push(unsafe { ObRef::new(dir_body) });
        }
        let mut link_refs = Vec::new();
        if check_security && !link_entries.is_empty() {
            if link_refs.try_reserve(link_entries.len()).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES).into());
            }
            for entry in link_entries {
                // SAFETY: symbolic link is live in `NAMESPACE` while `ns` read lock is held.
                link_refs.push(unsafe { ObRef::new(entry.0) });
            }
        }
        let found = match outcome {
            Ok(out) => {
                let body = match out.found {
                    Found::Object(object) | Found::SymbolicLink(_, object) => object.0,
                    Found::Directory(dir) => directory(&ns, dir),
                };
                // SAFETY: object is live while `ns` read lock is held; pin its
                // namespace entry until the caller finishes opening or drops it.
                Ok((unsafe { ObRef::new_name_pinned(body) }, out.remainder))
            }
            Err(Error::DosDevicesUnsaid) => return Err(Refused::DosDevicesUnsaid),
            Err(e) => Err(status(e)),
        };
        Ok((found, visited_refs, link_refs))
    })?;
    for dir_ref in &visited_dirs {
        dir_ref.check_access_with_prev(DIRECTORY_TRAVERSE, 0, mode, force_access_check)?;
    }
    let mut access_cap: Option<u32> = None;
    for link_ref in &traversed_links {
        // SAFETY: `link_ref` owns a live reference to a `SYMBOLIC_LINK_TYPE` object.
        let mask = unsafe { directory::symlink_access_mask(link_ref.raw_body()) };
        if mask != 0 {
            access_cap = Some(match access_cap {
                Some(prev) => prev & mask,
                None => mask,
            });
        }
    }
    let (obj, rest) = lookup_res?;
    Ok((obj, rest, access_cap))
}

/// Pre-check explicit requested rights against any `SymbolicLinkAccessMask`
/// cap collected during link traversal so disallowed opens fail *before*
/// `ParseProcedure` or `TypedParser` can perform create/truncate side effects.
fn check_symlink_access_cap_pre(
    ty: &object::ObjectType,
    desired: u32,
    cap: Option<u32>,
) -> Result<(), NtError> {
    let Some(cap) = cap else {
        return Ok(());
    };
    let mapped = ty.map_generic(desired);
    let explicit = mapped & !crate::lib::security::access::MAXIMUM_ALLOWED;
    if (explicit & !cap) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    Ok(())
}

/// Apply any `SymbolicLinkAccessMask` cap collected during link traversal
/// against the requested rights and granted access mask.
fn apply_symlink_access_cap(
    ty: &object::ObjectType,
    desired: u32,
    granted: u32,
    cap: Option<u32>,
) -> Result<u32, NtError> {
    check_symlink_access_cap_pre(ty, desired, cap)?;
    let Some(cap) = cap else {
        return Ok(granted);
    };
    let capped = granted & cap;
    if capped == 0 && (desired != 0 || granted != 0) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    Ok(capped)
}

/// Resolve an `OBJECT_ATTRIBUTES.RootDirectory` handle for creating a named
/// namespace object (directory, event, symbolic link, section). A handle to a
/// non-directory object fails with `STATUS_OBJECT_TYPE_MISMATCH` if that type
/// has a `ParseProcedure` (device, file, key), or `STATUS_INVALID_HANDLE`
/// otherwise.
pub(crate) fn resolve_namespace_root(
    root: nk_ntabi::ob::Handle,
    name_empty: bool,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Option<ObRef<object::DirectoryBody>>, NtError> {
    if root.is_null() || name_empty {
        return Ok(None);
    }
    let (start, _) = handle::reference_for(root.as_u64(), None, 0, rq)?;
    match start.downcast::<object::DirectoryBody>() {
        Ok(dir) => Ok(Some(dir)),
        Err(other) => {
            if other.object_type().parse_procedure().is_some() {
                Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
            } else {
                Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))
            }
        }
    }
}

/// Check whether the current thread's subject may be granted `desired` access
/// to `body` on behalf of `mode`. For `KernelMode` without
/// `force_access_check`, grants the generic-mapped `desired` rights directly.
///
/// # Safety
/// `body` is a live object the caller holds a reference to.
pub(crate) unsafe fn check_access(
    body: *mut u8,
    desired: u32,
    mode: crate::syscall::capture::PreviousMode,
    force_access_check: bool,
) -> Result<u32, NtError> {
    // SAFETY: per the contract.
    unsafe { check_access_with_prev(body, desired, 0, mode, force_access_check) }
}

/// Safe typed wrapper around [`check_access_for_open`] for an owned
/// [`object::ObRef<T>`], enforcing both `OBJ_EXCLUSIVE` and `SeAccessCheck`
/// (honoring `OBJ_FORCE_ACCESS_CHECK`).
pub(crate) fn check_access_typed<T: object::TypedBody>(
    obj: &object::ObRef<T>,
    desired: u32,
    attributes: u32,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<u32, NtError> {
    // SAFETY: `obj` owns a live OB reference to a `T::TYPE` object.
    unsafe { check_access_for_open(obj.as_ptr().cast(), desired, 0, attributes, rq.mode()) }
}

/// Like [`check_access`], carrying `previously_granted` rights forward from a
/// `ParseProcedure` (`ACCESS_STATE.PreviouslyGrantedAccess`). Evaluates the
/// security descriptor without `OBJ_EXCLUSIVE` re-open enforcement (suitable
/// for directory traverse, create-child, and handle-duplication DACL checks).
///
/// # Safety
/// `body` is a live object the caller holds a reference to.
pub(crate) unsafe fn check_access_with_prev(
    body: *mut u8,
    desired: u32,
    previously_granted: u32,
    mode: crate::syscall::capture::PreviousMode,
    force_access_check: bool,
) -> Result<u32, NtError> {
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    if mode.is_kernel() && !force_access_check {
        return Ok(ty.resolve_access(desired) | previously_granted);
    }
    // When a `ParseProcedure` (such as `IopParseDevice`) has already evaluated
    // access and granted every requested right (`desired == 0` with non-zero
    // `previously_granted`), no additional security-descriptor query is needed.
    if desired == 0 && previously_granted != 0 {
        return Ok(previously_granted);
    }
    // SAFETY: per the contract.
    unsafe {
        security::with_object_sd(body, |sd| {
            crate::security::access::check_current_subject_with_prev(
                sd,
                ty.generic_mapping_copy(),
                desired,
                previously_granted,
                mode,
                force_access_check,
            )
        })?
    }
}

/// Evaluate access checks for opening a handle to `body`: runs
/// [`check_access_with_prev`] and then enforces `OBJ_EXCLUSIVE`
/// ([`object::check_exclusive`]).
///
/// # Safety
/// `body` is a live object the caller holds a reference to.
pub(crate) unsafe fn check_access_for_open(
    body: *mut u8,
    desired: u32,
    previously_granted: u32,
    attributes: u32,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<u32, NtError> {
    // SAFETY: per the contract.
    let granted = unsafe {
        check_access_with_prev(
            body,
            desired,
            previously_granted,
            mode,
            (attributes & OBJ_FORCE_ACCESS_CHECK) != 0,
        )
    }?;
    // SAFETY: per the contract.
    unsafe { object::check_exclusive(body, attributes, mode) }?;
    Ok(granted)
}

/// `OBJ_OPENLINK` and `OBJ_FORCE_ACCESS_CHECK` (`ntdef.h`).
use nk_ntabi::ob::{OBJ_FORCE_ACCESS_CHECK, OBJ_OPENLINK};

/// Opaque driver-supplied `ParseContext` forwarded at the `ObOpenObjectByName`
/// / `ObReferenceObjectByName` C ABI edge.
///
/// # Invariants
/// - `self.0` is null or points to the parse context expected by the target
///   object type's `ParseProcedure` per the driver's WDK contract.
pub(crate) struct DriverParseContext(*mut core::ffi::c_void);

impl DriverParseContext {
    /// Wrap a raw driver-supplied parse context pointer.
    ///
    /// # Safety
    /// `ptr` must be null or match the parse context contract of the target
    /// `ObjectType`'s `ParseProcedure`.
    #[inline(always)]
    pub(crate) unsafe fn new(ptr: *mut core::ffi::c_void) -> Self {
        Self(ptr)
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }
}

/// Typed parser for NK-internal namespace sub-trees (such as registry keys),
/// eliminating erased `*mut c_void` context casts while keeping `ob` decoupled
/// from upper subsystems.
pub(crate) trait TypedParser {
    /// Expected object type at the namespace parse boundary.
    fn target_type(&self) -> &'static object::ObjectType;

    /// Parse `remaining` below `found` (verified to match [`Self::target_type`]),
    /// returning `(opened_object, previously_granted, remaining_desired)`.
    fn parse(
        &mut self,
        found: ObRef,
        remaining: &[u16],
        desired_access: u32,
        prev_mode: crate::syscall::capture::PreviousMode,
    ) -> Result<(ObRef, u32, u32), NtError>;
}

/// Typed parse context passed into [`open_by_name`] and
/// [`open_by_name_with_state`], replacing erased `*mut c_void` casts across
/// NK's own namespace parsers.
pub(crate) enum ParseContext<'a, 'b> {
    /// No custom parse context (null).
    None,
    /// Typed NK-internal namespace parser (e.g. registry key open/create).
    Typed(&'a mut dyn TypedParser),
    /// Stack-pinned file/device open packet for `DEVICE_TYPE` / `FILE_TYPE`.
    /// Wrapped in `UnsafeCell` so the thread-linked `open_packet_head` raw
    /// pointer and `ParseProcedure`'s `*mut OpenPacket` alias soundly.
    Io(&'a core::cell::UnsafeCell<crate::io::file::OpenPacket<'b>>),
    /// Foreign driver-supplied context from `ObOpenObjectByName` /
    /// `ObReferenceObjectByName`.
    Driver(DriverParseContext),
}

/// Outcome of [`open_by_name_with_state`], keeping `STATUS_REPARSE` (`0x104`,
/// numerically `NT_SUCCESS`) distinct from negative [`NtError`] failures.
pub(crate) enum OpenOutcome {
    Opened(ObRef, u32, NtSuccess, bool),
    Reparse,
}

/// Unified namespace lookup, `ParseProcedure` dispatch, type check, and
/// `SeAccessCheck` (`ObOpenObjectByName` / `ObpLookupObjectName`).
///
/// Returns the opened object (referenced) and the granted access mask.
pub(crate) fn open_by_name(
    root: nk_ntabi::ob::Handle,
    path: &[u16],
    attributes: u32,
    expected_type: Option<&'static object::ObjectType>,
    desired_access: u32,
    rq: &crate::syscall::capture::Requestor<'_>,
    parse_context: ParseContext<'_, '_>,
) -> Result<(ObRef, u32), NtError> {
    // SAFETY: `access_state` is null (creates a local `ACCESS_STATE` when
    // invoking a `ParseProcedure`); `parse_context` is typed.
    match unsafe {
        open_by_name_with_state(
            root.as_raw(),
            path,
            attributes,
            Whose::caller(attributes),
            expected_type,
            desired_access,
            rq.mode(),
            Some(rq),
            core::ptr::null_mut(),
            parse_context,
        )
    }? {
        OpenOutcome::Opened(obj, granted, _st, _parsed) => Ok((obj, granted)),
        OpenOutcome::Reparse => Err(nk_ntabi::nt_err!(STATUS_REPARSE_POINT_NOT_RESOLVED)),
    }
}

/// Kernel-internal namespace lookup by absolute path (no root handle, no
/// custom parse context, `PreviousMode::Kernel`).
pub(crate) fn open_kernel_by_name_typed<T: object::TypedBody>(
    path: &[u16],
    attributes: u32,
) -> Result<ObRef<T>, NtError> {
    if (attributes & T::TYPE.invalid_attributes()) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let open_link = (attributes & OBJ_OPENLINK) != 0
        || core::ptr::eq(T::TYPE, &raw const object::SYMBOLIC_LINK_TYPE);
    let case_insensitive = is_case_insensitive(attributes, Some(T::TYPE));
    let (found, rest, _) = lookup_with_access(
        None,
        path,
        open_link,
        case_insensitive,
        crate::syscall::capture::PreviousMode::Kernel,
        attributes & !OBJ_FORCE_ACCESS_CHECK,
        Whose::Kernel,
    )?;
    if !rest.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
    }
    found
        .downcast::<T>()
        .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
}

/// Safe typed wrapper around [`open_by_name`] for objects without a custom
/// parse context.
pub(crate) fn open_by_name_typed<T: object::TypedBody>(
    root: nk_ntabi::ob::Handle,
    path: &[u16],
    attributes: u32,
    desired_access: u32,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<(ObRef<T>, u32), NtError> {
    let (obj, granted) = open_by_name(
        root,
        path,
        attributes,
        Some(T::TYPE),
        desired_access,
        rq,
        ParseContext::None,
    )?;
    let typed = obj
        .downcast::<T>()
        .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))?;
    Ok((typed, granted))
}

/// Like [`open_by_name`], forwarding a caller-provided `ACCESS_STATE` (or
/// creating a temporary one via `SeCreateAccessState` when null) into any
/// `ParseProcedure` invoked during namespace traversal, and returning the
/// informational success status (such as `STATUS_OBJECT_NAME_EXISTS`) and
/// whether a `ParseProcedure` ran alongside the resolved object and granted
/// access mask.
///
/// `whose` says what `\??` is in the path.
///
/// # Safety
/// `access_state` is null or points to a valid `ACCESS_STATE`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn open_by_name_with_state(
    root: *mut core::ffi::c_void,
    path: &[u16],
    attributes: u32,
    whose: Whose,
    expected_type: Option<&'static object::ObjectType>,
    desired_access: u32,
    prev_mode: crate::syscall::capture::PreviousMode,
    rq: Option<&crate::syscall::capture::Requestor<'_>>,
    access_state: *mut core::ffi::c_void,
    parse_context: ParseContext<'_, '_>,
) -> Result<OpenOutcome, NtError> {
    if let Some(expected) = expected_type
        && (attributes & expected.invalid_attributes()) != 0
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if prev_mode.is_user() && (desired_access & 0x00E0_0000) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    let open_link = (attributes & OBJ_OPENLINK) != 0
        || expected_type.is_some_and(|t| core::ptr::eq(t, &raw const object::SYMBOLIC_LINK_TYPE));
    let case_insensitive = is_case_insensitive(attributes, expected_type);
    let force_access_check = attributes & OBJ_FORCE_ACCESS_CHECK != 0;

    let (found, rest, symlink_cap) = if root.is_null() {
        match lookup_with_access(
            None,
            path,
            open_link,
            case_insensitive,
            prev_mode,
            attributes,
            whose,
        ) {
            Ok(v) => v,
            Err(st) => {
                if crate::debug::trace_miss() && prev_mode.is_kernel() {
                    kprintln!(
                        "ob-miss: pid={} open_by_name({:?}) -> {:#x}",
                        crate::process::process::current_pid(),
                        alloc::string::String::from_utf16_lossy(path),
                        st.as_raw().cast_unsigned()
                    );
                }
                return Err(st);
            }
        }
    } else {
        let Some(rq) = rq else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        };
        let (root_ref, _) = handle::reference_for(root as u64, None, 0, rq)?;
        match root_ref.downcast::<object::DirectoryBody>() {
            Ok(dir_ref) => lookup_with_access(
                Some(&dir_ref),
                path,
                open_link,
                case_insensitive,
                prev_mode,
                attributes,
                whose,
            )?,
            Err(root_ref) => {
                let root_ty = root_ref.object_type();
                if root_ty.parse_procedure().is_some() {
                    // `FILE_TYPE` roots delegate leading-backslash validation to
                    // `IopParseFile` (`io::file::parse_file`), matching Windows'
                    // `ObpLookupObjectName`.
                    let is_file = core::ptr::eq(root_ty, &raw const object::FILE_TYPE);
                    if path.first() == Some(&u16::from(b'\\')) && !is_file {
                        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_PATH_SYNTAX_BAD));
                    }
                    (root_ref, crate::rt::try_clone_slice(path)?, None)
                } else {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
                }
            }
        }
    };

    let found_ty = found.object_type();
    // Pre-check explicit requested rights against any `SymbolicLinkAccessMask`
    // cap before invoking `TypedParser` or `ParseProcedure` so disallowed
    // opens fail before creating/truncating files or registry keys.
    check_symlink_access_cap_pre(
        expected_type.unwrap_or(found_ty),
        desired_access,
        symlink_cap,
    )?;
    // Typed fast path for NK-internal parsers (`ParseContext::Typed`):
    // avoids raw `*mut c_void` context casts and prevents cross-parser type confusion.
    if let ParseContext::Typed(parser) = parse_context {
        debug_assert!(access_state.is_null());
        let target = parser.target_type();
        if !core::ptr::eq(found_ty, target) {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
        }
        if let Some(expected) = expected_type
            && !core::ptr::eq(expected, target)
        {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
        }
        // As Windows' `ObpLookupObjectName`: a forced access check parses
        // as `UserMode`, so the parser checks what it creates as well.
        let parse_mode = if force_access_check {
            crate::syscall::capture::PreviousMode::User
        } else {
            prev_mode
        };
        let (parsed, extra_prev, rem) = parser.parse(found, &rest, desired_access, parse_mode)?;
        if let Some(expected) = expected_type
            && !core::ptr::eq(parsed.object_type(), expected)
        {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
        }
        let granted = if rem != 0 || extra_prev != 0 || force_access_check {
            parsed.check_access_for_open(rem, extra_prev, attributes, prev_mode)?
        } else {
            0
        };
        let granted =
            apply_symlink_access_cap(parsed.object_type(), desired_access, granted, symlink_cap)?;
        return Ok(OpenOutcome::Opened(
            parsed,
            granted,
            NtSuccess::SUCCESS,
            true,
        ));
    }

    let parse = found_ty.parse_procedure();
    if parse.is_some() {
        let raw_parse_ctx = match parse_context {
            ParseContext::None => core::ptr::null_mut(),
            ParseContext::Io(pkt) => {
                if core::ptr::eq(found_ty, &raw const object::DEVICE_TYPE)
                    || core::ptr::eq(found_ty, &raw const object::FILE_TYPE)
                {
                    pkt.get().cast()
                } else {
                    return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
                }
            }
            ParseContext::Driver(d) => d.as_ptr(),
            ParseContext::Typed(_) => unreachable!(),
        };
        let complete_buf = crate::rt::try_clone_slice(path)?;
        let remaining_buf = rest;
        let complete_len = u16::try_from(complete_buf.len() * 2)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID))?;
        let remaining_len = u16::try_from(remaining_buf.len() * 2)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID))?;
        let expected_ptr = expected_type.map_or(core::ptr::null_mut(), |t| {
            core::ptr::from_ref(t).cast_mut().cast()
        });
        // Supply a live `ACCESS_STATE` to `ParseProcedure`: Windows parsers
        // (such as `win32kfull!ParseDesktop`) read and update
        // `AccessState->RemainingDesiredAccess`.
        let mut local_state = core::mem::MaybeUninit::<nk_ntabi::se::ACCESS_STATE>::uninit();
        let mut local_aux = core::mem::MaybeUninit::<nk_ntabi::se::AUX_ACCESS_DATA>::uninit();
        let created_local = access_state.is_null();
        let state_ptr = if created_local {
            let mapping = expected_type.unwrap_or(found_ty).generic_mapping_copy();
            let cst = crate::security::token::create_access_state(
                &mut local_state,
                &mut local_aux,
                desired_access,
                Some(mapping),
            );
            NtSuccess::from_status(cst)?;
            local_state.as_mut_ptr().cast::<core::ffi::c_void>()
        } else {
            access_state
        };
        struct LocalAccessState(Option<*mut nk_ntabi::se::ACCESS_STATE>);
        impl Drop for LocalAccessState {
            fn drop(&mut self) {
                if let Some(ptr) = self.0.take() {
                    // SAFETY: `ptr` points to the live stack `local_state` initialized by `create_access_state`.
                    let st = unsafe { &mut *ptr };
                    // SAFETY: initialized by `create_access_state` above and not deleted since.
                    unsafe { crate::security::token::delete_access_state(st) };
                }
            }
        }
        let local_guard = LocalAccessState(created_local.then_some(local_state.as_mut_ptr()));
        let mut complete_buf = complete_buf;
        let mut remaining_buf = remaining_buf;
        let complete_ptr = complete_buf.as_mut_ptr();
        let remaining_ptr = remaining_buf.as_mut_ptr();
        // Order pure-kernel cleanups before `found` so `Vec` buffers and
        // `LocalAccessState` drop before `ObRef::drop(found)` (which may
        // dispatch `IRP_MJ_CLOSE` into a filesystem driver).
        let (st, out_obj, parsed_remaining, parsed_prev) = crate::kcore::seh::drop_on_unwind(
            (complete_buf, remaining_buf, local_guard, found),
            |(_, _, _, found)| {
                let mut complete_us = UNICODE_STRING {
                    Length: complete_len,
                    MaximumLength: complete_len,
                    Buffer: complete_ptr,
                };
                let mut remaining_us = UNICODE_STRING {
                    Length: remaining_len,
                    MaximumLength: remaining_len,
                    Buffer: remaining_ptr,
                };
                let mut out_obj = core::ptr::null_mut();
                // SAFETY: `found` is live, counted strings point to live buffers
                // owned by `drop_on_unwind`, `state_ptr` is a valid `ACCESS_STATE`,
                // and `raw_parse_ctx` was validated above.
                let st = unsafe {
                    use crate::kcore::seh::{DriverCall, Guard};
                    parse
                        .call(
                            (
                                found.cast(),
                                expected_ptr,
                                state_ptr,
                                prev_mode.as_i8(),
                                attributes,
                                &raw mut complete_us,
                                &raw mut remaining_us,
                                raw_parse_ctx,
                                core::ptr::null_mut(),
                                &raw mut out_obj,
                            ),
                            found_ty.procedure_guard(parse, &Guard::Nothing),
                        )
                        .unwrap_or(STATUS_OBJECT_NAME_NOT_FOUND)
                };
                let as_ptr = state_ptr.cast::<nk_ntabi::se::ACCESS_STATE>();
                let rem_ptr = as_ptr
                    .wrapping_byte_add(core::mem::offset_of!(
                        nk_ntabi::se::ACCESS_STATE,
                        RemainingDesiredAccess
                    ))
                    .cast::<u32>();
                // SAFETY: `state_ptr` is a live `ACCESS_STATE`; raw unaligned read avoids aliasing driver memory.
                let parsed_remaining = unsafe { rem_ptr.read_unaligned() };
                let prev_ptr = as_ptr
                    .wrapping_byte_add(core::mem::offset_of!(
                        nk_ntabi::se::ACCESS_STATE,
                        PreviouslyGrantedAccess
                    ))
                    .cast::<u32>();
                // SAFETY: `state_ptr` is a live `ACCESS_STATE`; raw unaligned read avoids aliasing driver memory.
                let parsed_prev = unsafe { prev_ptr.read_unaligned() };
                (st, out_obj, parsed_remaining, parsed_prev)
            },
        );
        // `STATUS_REPARSE` (`0x104`) is numerically non-negative (`nt_success`),
        // so check it before `nt_success(st)` and propagate it to the caller's
        // reparse loop.
        if st == STATUS_REPARSE {
            return Ok(OpenOutcome::Reparse);
        }
        let ok_st = NtSuccess::from_status(st)?;
        if out_obj.is_null() {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
        }
        // SAFETY: `ParseProcedure` returns a referenced object in `out_obj`.
        let parsed = unsafe { ObRef::adopt(out_obj.cast()) };
        if let Some(expected) = expected_type
            && !parsed.is(expected)
        {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
        }
        let eff_desired = if parsed_remaining != 0 {
            parsed_remaining
        } else if parsed_prev != 0 {
            0
        } else {
            desired_access
        };
        let granted = if eff_desired != 0 || parsed_prev != 0 || force_access_check {
            parsed.check_access_for_open(eff_desired, parsed_prev, attributes, prev_mode)?
        } else {
            0
        };
        let granted =
            apply_symlink_access_cap(parsed.object_type(), desired_access, granted, symlink_cap)?;
        return Ok(OpenOutcome::Opened(parsed, granted, ok_st, true));
    }

    if let Some(expected) = expected_type
        && !core::ptr::eq(found_ty, expected)
    {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
    }
    if !rest.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
    }
    let prev = if access_state.is_null() {
        0
    } else {
        // SAFETY: `access_state` is a valid caller-supplied `ACCESS_STATE`.
        unsafe { (*access_state.cast::<nk_ntabi::se::ACCESS_STATE>()).PreviouslyGrantedAccess }
    };
    let granted = found.check_access_for_open(desired_access, prev, attributes, prev_mode)?;
    let granted = apply_symlink_access_cap(found_ty, desired_access, granted, symlink_cap)?;
    Ok(OpenOutcome::Opened(
        found,
        granted,
        NtSuccess::SUCCESS,
        false,
    ))
}

/// An entry about to be made in the namespace, which the caller has been
/// allowed to make.
///
/// Where a path leads can change between the access checks, which may not be
/// made under the namespace's lock, and the insertion: another thread can
/// give a symbolic link on the way or the process's DOS device map to another
/// directory. So [`Creation::insert`] goes by the directories that were
/// checked, and has the checks made anew for a path that leads elsewhere by
/// then.
struct Creation<'a> {
    start: Option<&'a ObRef<object::DirectoryBody>>,
    path: &'a [u16],
    is_directory: bool,
    attributes: u32,
    case_insensitive: bool,
    mode: crate::syscall::capture::PreviousMode,
    /// `None` if there was nothing to check.
    allowed: Option<Allowed>,
}

/// Where a path led when its creation was allowed. The references keep the
/// directories' addresses theirs.
struct Allowed {
    /// The directories that `DIRECTORY_TRAVERSE` was checked on, if it was.
    through: Option<Vec<ObRef>>,
    /// The one the new entry goes into.
    parent: ObRef,
    /// Whether an entry may be made there. If not, the name was taken, and
    /// what has it may be opened.
    create: bool,
}

/// Where a path to be created leads.
struct Destination {
    through: Vec<DirId>,
    parent: DirId,
    exists: bool,
    /// Why there is no such place, if there is none.
    nowhere: Option<Error>,
}

/// `start` as a directory of the tree.
fn start_of(
    ns: &Namespace,
    start: Option<&ObRef<object::DirectoryBody>>,
) -> Result<Option<DirId>, NtError> {
    start
        .map(|dir| {
            dir_of(ns, dir.as_ptr().addr()).ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
        })
        .transpose()
}

fn destination(
    ns: &Namespace,
    start: Option<DirId>,
    path: &[u16],
    options: Options,
) -> Result<Destination, Refused> {
    let mut through = Vec::new();
    let outcome = ns
        .tree
        .lookup_with_visited(start, path, own(options), &mut through);
    if matches!(outcome, Err(Error::DosDevicesUnsaid)) {
        return Err(Refused::DosDevicesUnsaid);
    }
    Ok(Destination {
        exists: matches!(&outcome, Ok(found) if found.remainder.is_empty()),
        nowhere: outcome.err().filter(|&error| error != Error::NameNotFound),
        parent: through.last().copied().or(start).unwrap_or(DirId::ROOT),
        through,
    })
}

impl Allowed {
    /// Whether `to` is what was allowed.
    fn covers(&self, ns: &Namespace, to: &Destination) -> bool {
        let same = |held: &ObRef, dir: DirId| held.raw_body() == directory(ns, dir);
        same(&self.parent, to.parent)
            && self.through.as_ref().is_none_or(|held| {
                held.len() == to.through.len()
                    && held
                        .iter()
                        .zip(&to.through)
                        .all(|(held, &dir)| same(held, dir))
            })
            && (to.exists || self.create)
    }
}

/// How many times the checks of one creation are made before a path that
/// leads elsewhere each time is refused.
const CREATE_TRIES: usize = 16;

impl<'a> Creation<'a> {
    /// Enforce `OBJ_PERMANENT` (`SeCreatePermanentPrivilege`), intermediate
    /// `DIRECTORY_TRAVERSE`, and parent `DIRECTORY_CREATE_OBJECT` /
    /// `DIRECTORY_CREATE_SUBDIRECTORY` rights for a `UserMode` caller.
    fn check(
        start: Option<&'a ObRef<object::DirectoryBody>>,
        path: &'a [u16],
        is_directory: bool,
        attributes: u32,
        case_insensitive: bool,
        mode: crate::syscall::capture::PreviousMode,
    ) -> Result<Self, NtError> {
        if mode.is_user()
            && attributes & nk_ntabi::ob::OBJ_PERMANENT != 0
            && !crate::security::access::single_privilege_check(
                nk_ntabi::se::LUID {
                    LowPart: u32::try_from(
                        crate::lib::security::token::SE_CREATE_PERMANENT_PRIVILEGE,
                    )
                    .unwrap_or(u32::MAX),
                    HighPart: 0,
                },
                mode,
            )
        {
            return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
        }
        let mut creation = Self {
            start,
            path,
            is_directory,
            attributes,
            case_insensitive,
            mode,
            allowed: None,
        };
        creation.allow()?;
        Ok(creation)
    }

    /// Check the directories the path leads through now.
    fn allow(&mut self) -> Result<(), NtError> {
        const DIRECTORY_TRAVERSE: u32 = 0x0002;
        const DIRECTORY_CREATE_OBJECT: u32 = 0x0004;
        const DIRECTORY_CREATE_SUBDIRECTORY: u32 = 0x0008;
        if !self.mode.is_user() || self.path.is_empty() {
            return Ok(());
        }
        let need_traverse = !crate::security::subject_has_traverse_privilege();
        let allowed = with_dos_devices(Whose::caller(self.attributes), |dos| {
            let ns = NAMESPACE.read();
            let options = dos.options(&ns, tree_options(self.case_insensitive, false));
            let to = destination(&ns, start_of(&ns, self.start)?, self.path, options)?;
            // SAFETY: a directory of the tree is live while the lock is held.
            let hold = |dir: DirId| unsafe { ObRef::new(directory(&ns, dir)) };
            let through = if need_traverse {
                let mut held = Vec::new();
                held.try_reserve_exact(to.through.len())
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                held.extend(to.through.iter().copied().map(hold));
                Some(held)
            } else {
                None
            };
            Ok(Allowed {
                through,
                parent: hold(to.parent),
                create: self.attributes & nk_ntabi::ob::OBJ_OPENIF == 0 || !to.exists,
            })
        })?;
        for dir in allowed.through.iter().flatten() {
            dir.check_access(DIRECTORY_TRAVERSE, self.mode, false)?;
        }
        if allowed.create {
            let right = if self.is_directory {
                DIRECTORY_CREATE_SUBDIRECTORY
            } else {
                DIRECTORY_CREATE_OBJECT
            };
            allowed.parent.check_access(right, self.mode, false)?;
        }
        self.allowed = Some(allowed);
        Ok(())
    }

    /// Do `insert` with the namespace locked, given the directory the path is
    /// relative to and how to read it, once the path leads to where the
    /// checks were made.
    fn insert<R>(
        mut self,
        mut insert: impl FnMut(&mut Namespace, Option<DirId>, Options) -> Result<R, Refused>,
    ) -> Result<R, NtError> {
        for _ in 0..CREATE_TRIES {
            let done = with_dos_devices(Whose::caller(self.attributes), |dos| {
                let mut ns = NAMESPACE.lock();
                let start = start_of(&ns, self.start)?;
                let options = dos.options(&ns, tree_options(self.case_insensitive, false));
                if let Some(allowed) = &self.allowed
                    && !allowed.covers(&ns, &destination(&ns, start, self.path, options)?)
                {
                    return Ok(None);
                }
                insert(&mut ns, start, options).map(Some)
            })?;
            if let Some(done) = done {
                return Ok(done);
            }
            self.allow()?;
        }
        Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED))
    }
}

/// Create a directory object and return a typed [`ObRef`] (name-pinned when
/// `open_if` matched an existing entry), honoring `OBJ_PERMANENT`,
/// `OBJ_EXCLUSIVE`, `OBJ_OPENIF`, and `OBJ_CASE_INSENSITIVE` in `attributes`
/// and enforcing `OBJ_PERMANENT` privilege and parent
/// `DIRECTORY_CREATE_SUBDIRECTORY` / `DIRECTORY_TRAVERSE` checks for
/// `UserMode` callers. A directory that existed keeps the shadow it has:
/// `shadow` is a new one's.
pub(crate) fn create_directory_with_sd_ref(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    attributes: u32,
    sd: Option<&[u8]>,
    shadow: Option<&ObRef<object::DirectoryBody>>,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<(ObRef<object::DirectoryBody>, bool), NtError> {
    create_directory_with_sd_inner(start, path, attributes, sd, shadow, rq.mode())
}

/// Kernel-internal counterpart of [`create_directory_with_sd_ref`] for boot/system
/// directory creation (`PreviousMode::Kernel`, no caller handle).
pub(crate) fn create_kernel_directory_with_sd_ref(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    permanent: bool,
    open_if: bool,
    sd: Option<&[u8]>,
) -> Result<(ObRef<object::DirectoryBody>, bool), NtError> {
    create_directory_with_sd_inner(
        start,
        path,
        flag(permanent, OBJ_PERMANENT) | flag(open_if, OBJ_OPENIF),
        sd,
        None,
        crate::syscall::capture::PreviousMode::Kernel,
    )
}

/// Make the permanent directory `path` as the kernel itself would with
/// `NtCreateDirectoryObject` in kernel mode: `explicit` is the descriptor
/// asked for, completed by `SeAssignSecurity` from the current token.
pub(crate) fn create_kernel_directory(
    path: &[u16],
    explicit: &crate::security::Copies,
) -> Result<(), NtError> {
    let mapping = object::DIRECTORY_TYPE.generic_mapping_copy();
    let sd = crate::security::assign_created_sd_for_kernel(Some(explicit), true, &mapping)?;
    create_directory_with_sd_inner(
        None,
        path,
        OBJ_PERMANENT,
        sd.as_deref(),
        None,
        crate::syscall::capture::PreviousMode::Kernel,
    )
    .map(drop)
}

/// Make a directory called `path` (absolute, or relative to `start`), or one
/// without a name if `path` is empty, with the self-relative security
/// descriptor `sd` before anybody can find it. If the name is taken the
/// creation fails, unless `attributes` have `OBJ_OPENIF` and a directory has
/// it: that directory is then the result. Returns the directory with a
/// reference for the caller, and whether it existed already.
fn create_directory_with_sd_inner(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    attributes: u32,
    sd: Option<&[u8]>,
    shadow: Option<&ObRef<object::DirectoryBody>>,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<(ObRef<object::DirectoryBody>, bool), NtError> {
    let permanent = attributes & OBJ_PERMANENT != 0;
    let case_insensitive = is_case_insensitive(attributes, Some(&object::DIRECTORY_TYPE));
    let creation = Creation::check(start, path, true, attributes, case_insensitive, mode)?;
    // A directory made with no name has the room for one all the same,
    // with no name in it. The check its last handle's close asks for,
    // which ends a private namespace, waits in that room for a worker
    // when the close cannot take the namespace's lock
    // (`object::defer_name_check`).
    let name = if path.is_empty() { &[] } else { leaf(path) };
    let created =
        object::create_named_in_place(name, object::InitValue(object::DirectoryBody::zeroed()))
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let body = created.as_ptr().cast::<u8>();
    if let Some(bytes) = sd {
        // SAFETY: `created` is a freshly created directory object not yet visible
        // in the namespace; attach its security descriptor before insertion.
        if !unsafe { security::set(created.as_ptr().cast(), bytes) } {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    }
    if attributes & nk_ntabi::ob::OBJ_EXCLUSIVE != 0 {
        let seq = crate::process::process::current_process_seq();
        // SAFETY: `body` is a freshly created directory object not yet visible.
        unsafe { object::set_exclusive(body, seq) };
    }
    if path.is_empty() {
        let mut ns = NAMESPACE.lock();
        let dir = ns.tree.new_directory().map_err(status)?;
        if let Err(status) = record(&mut ns, dir, body, shadow) {
            ns.tree.release(dir).ok();
            return Err(status);
        }
        // SAFETY: the object made above.
        unsafe { object::set_permanent(body, permanent) };
        return Ok((created, false));
    }
    let existing = creation.insert(|ns, start, options| {
        match ns.tree.create_directory(start, path, options) {
            Ok(dir) => {
                if let Err(status) = record(ns, dir, body, shadow) {
                    ns.tree.detach(dir);
                    ns.tree.release(dir).ok();
                    return Err(status.into());
                }
                let parent = ns
                    .tree
                    .parent(dir)
                    .map_or(core::ptr::null_mut(), |parent| directory(ns, parent));
                // SAFETY: `body` is the live named directory object created above.
                unsafe { object::set_permanent(body, permanent) };
                // SAFETY: the namespace takes its own reference on `body`.
                unsafe { object::reference(body) };
                // SAFETY: `body` was just inserted into `parent`.
                unsafe { object::entered(body, parent) };
                Ok(None)
            }
            Err(Error::Collision) if attributes & OBJ_OPENIF != 0 => {
                let outcome = ns.tree.lookup(start, path, own(options))?;
                match outcome.found {
                    Found::Directory(dir) if outcome.remainder.is_empty() => {
                        // SAFETY: a directory in the namespace is live under
                        // `NAMESPACE.lock()`; pin its name until the caller opens a
                        // handle or drops the reference.
                        Ok(Some(unsafe { ObRef::new_name_pinned(directory(ns, dir)) }))
                    }
                    _ => Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH).into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    })?;
    let Some(existing) = existing else {
        return Ok((created, false));
    };
    drop(created);
    existing
        .downcast::<object::DirectoryBody>()
        .map(|existing| (existing, true))
        .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
}

/// Pre-existing named object returned by [`insert_named_typed`] when
/// `OBJ_OPENIF` matches an existing namespace entry.
///
/// The inner [`ObRef`] is private so callers cannot open a handle to an
/// existing object without authorising access via [`Self::authorize`].
pub(crate) struct UncheckedExisting<T: object::TypedBody>(ObRef<T>);

impl<T: object::TypedBody> UncheckedExisting<T> {
    /// Check caller access against the existing object's security descriptor
    /// and `OBJ_EXCLUSIVE` state, returning the referenced object and granted
    /// access mask.
    pub(crate) fn authorize(
        self,
        desired: u32,
        attributes: u32,
        rq: &crate::syscall::capture::Requestor<'_>,
    ) -> Result<(ObRef<T>, u32), NtError> {
        let granted = check_access_typed(&self.0, desired, attributes, rq)?;
        Ok((self.0, granted))
    }
}

/// RAII guard for a typed object reference that may have just been inserted
/// into the OB namespace. Dropping an uncommitted `PendingName` whose
/// `rollback_name` flag is set calls [`make_temporary_ref`] so a failed handle
/// reservation or copy-out never leaves an orphan namespace entry behind.
#[must_use = "commit a PendingName after publishing its handle, or drop it to roll back"]
pub(crate) struct PendingName<T: object::TypedBody> {
    obj: ObRef<T>,
    rollback_name: bool,
}

impl<T: object::TypedBody> PendingName<T> {
    /// Wrap an unnamed or pre-existing object (no namespace rollback on drop).
    #[inline]
    pub(crate) fn untracked(obj: ObRef<T>) -> Self {
        Self {
            obj,
            rollback_name: false,
        }
    }

    /// Wrap a newly named object whose namespace entry must be rolled back if
    /// dropped before [`Self::commit`].
    #[inline]
    pub(super) fn named(obj: ObRef<T>) -> Self {
        Self {
            obj,
            rollback_name: true,
        }
    }

    /// Disarm namespace rollback after the object's handle has been published.
    #[inline]
    pub(crate) fn commit(mut self) {
        self.rollback_name = false;
    }
}

impl<T: object::TypedBody> core::ops::Deref for PendingName<T> {
    type Target = ObRef<T>;

    #[inline]
    fn deref(&self) -> &ObRef<T> {
        &self.obj
    }
}

impl<T: object::TypedBody> Drop for PendingName<T> {
    fn drop(&mut self) {
        if self.rollback_name {
            make_temporary_ref(&self.obj);
        }
    }
}

/// Outcome of [`insert_named_typed`], distinguishing a newly inserted object
/// from a pre-existing `OBJ_OPENIF` match that still requires an access check.
pub(crate) enum Inserted<T: object::TypedBody> {
    /// The newly created object (named or unnamed).
    Created(PendingName<T>),
    /// An object of type `T` already existed under the requested name.
    Existing(UncheckedExisting<T>),
}

impl<T: object::TypedBody> Inserted<T> {
    /// Construct an [`Inserted::Created`] for an unnamed object that needs no
    /// namespace rollback on failure.
    #[inline]
    pub(crate) fn unnamed(obj: ObRef<T>) -> Self {
        Self::Created(PendingName::untracked(obj))
    }

    /// Resolve generic access for a newly created object or authorise access
    /// against a pre-existing `OBJ_OPENIF` object.
    ///
    /// Returns `(pending_name, granted_access, existed)`. Callers must invoke
    /// [`PendingName::commit`] once the handle is published; dropping it before
    /// commit rolls back any newly inserted namespace entry automatically.
    pub(crate) fn authorize_or_resolve(
        self,
        desired: u32,
        attributes: u32,
        rq: &crate::syscall::capture::Requestor<'_>,
    ) -> Result<(PendingName<T>, u32, bool), NtError> {
        match self {
            Self::Created(pending) => {
                rq.check_desired_access(desired)?;
                Ok((pending, T::TYPE.resolve_access(desired), false))
            }
            Self::Existing(existing) => {
                let (obj, granted) = existing.authorize(desired, attributes, rq)?;
                Ok((PendingName::untracked(obj), granted, true))
            }
        }
    }
}

/// Safe typed wrapper around [`insert_named_ref`].
///
/// Inserts `obj` into the object namespace (honoring `OBJ_PERMANENT`,
/// `OBJ_OPENIF`, and `OBJ_CASE_INSENSITIVE` in `attributes`, checking
/// `T::TYPE` on `OBJ_OPENIF` collisions) and returns [`Inserted::Created`]
/// (armed to roll back the new namespace entry on drop until
/// [`PendingName::commit`]) or [`Inserted::Existing`]. When an object already
/// exists, `obj` is dropped and callers must authorise access before opening a
/// handle to the pre-existing object.
pub(crate) fn insert_named_typed<T: object::TypedBody>(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    obj: ObRef<T>,
    attributes: u32,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<Inserted<T>, NtError> {
    insert_named_typed_mode(start, path, obj, attributes, rq.mode())
}

/// Kernel-internal counterpart of [`insert_named_typed`] (`PreviousMode::Kernel`,
/// no caller handle).
pub(crate) fn insert_kernel_named_typed<T: object::TypedBody>(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    obj: ObRef<T>,
    permanent: bool,
    open_if: bool,
) -> Result<Inserted<T>, NtError> {
    insert_named_typed_mode(
        start,
        path,
        obj,
        flag(permanent, OBJ_PERMANENT) | flag(open_if, OBJ_OPENIF) | OBJ_CASE_INSENSITIVE,
        crate::syscall::capture::PreviousMode::Kernel,
    )
}

fn insert_named_typed_mode<T: object::TypedBody>(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    obj: ObRef<T>,
    attributes: u32,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<Inserted<T>, NtError> {
    // SAFETY: `obj` is a live `T::TYPE` object; `insert_named_ref` enforces `T::TYPE`
    // and pins existing entries.
    match unsafe { insert_named_ref(start, path, obj.as_ptr().cast(), T::TYPE, attributes, mode) } {
        Ok(Some(found)) => match found.downcast::<T>() {
            Ok(typed) => Ok(Inserted::Existing(UncheckedExisting(typed))),
            Err(_) => Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH)),
        },
        Ok(None) => Ok(Inserted::Created(PendingName::named(obj))),
        Err(st) => Err(st),
    }
}

/// Insert `body` into the object namespace or, on `OBJ_OPENIF` collision,
/// return a name-pinned [`ObRef`] to the existing entry while `NAMESPACE` is
/// still held so a concurrent last-handle close cannot unlink it before the
/// caller completes access checking and handle insertion.
///
/// # Safety
/// `body` is a live object of type `ty` allocated via `object::create` or
/// `object::create_named`.
pub(super) unsafe fn insert_named_ref(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    body: *mut u8,
    ty: &object::ObjectType,
    attributes: u32,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<Option<ObRef>, NtError> {
    // Fail closed if the object was not created with `OBJECT_HEADER_NAME_INFO`,
    // preventing a null dereference in `object::entered`.
    // SAFETY: `body` is a live OB object.
    if !unsafe { object::has_name_info(body) } {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let case_insensitive = is_case_insensitive(attributes, Some(ty));
    let creation = Creation::check(start, path, false, attributes, case_insensitive, mode)?;
    creation.insert(|ns, start, options| {
        match ns
            .tree
            .insert_object(start, path, options, Entry(body, true))
        {
            Ok(dir) => {
                let parent = directory(ns, dir);
                // SAFETY: `body` is a live named object.
                unsafe { object::set_permanent(body, attributes & OBJ_PERMANENT != 0) };
                // SAFETY: the namespace takes its own reference on `body`.
                unsafe { object::reference(body) };
                // SAFETY: `body` was just inserted into `parent`.
                unsafe { object::entered(body, parent) };
                Ok(None)
            }
            Err(Error::Collision) if attributes & OBJ_OPENIF != 0 => {
                let outcome = ns.tree.lookup(start, path, own(options))?;
                match outcome.found {
                    Found::Object(&Entry(existing, _)) if outcome.remainder.is_empty() => {
                        // SAFETY: `existing` is live under `NAMESPACE.lock()`.
                        if core::ptr::eq(unsafe { object::type_of(existing) }, ty) {
                            // SAFETY: live under the namespace lock; pin its name while
                            // `NAMESPACE` is held so a concurrent last-handle close
                            // cannot unlink it before the caller opens a handle.
                            Ok(Some(unsafe { ObRef::new_name_pinned(existing) }))
                        } else {
                            Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH).into())
                        }
                    }
                    _ => Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH).into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    })
}

/// If the name is taken the creation fails, unless `open_if`
/// (`OBJ_OPENIF`) and an event has it: that event is then the result.
/// Returns the event with a reference for the caller, and whether it
/// existed already.
/// Create an event object and return a typed [`ObRef`] (name-pinned when
/// `open_if` matched an existing entry), honoring `OBJ_PERMANENT`,
/// `OBJ_EXCLUSIVE`, `OBJ_OPENIF`, and `OBJ_CASE_INSENSITIVE` in `attributes`
/// and enforcing `SeCreatePermanentPrivilege` and parent directory DACL checks
/// when `rq.is_user()`.
pub(crate) fn create_event_with_sd_ref(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    attributes: u32,
    event_type: u32,
    initial_state: u8,
    sd: Option<&[u8]>,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<(ObRef<KEVENT>, bool), NtError> {
    create_event_with_sd_inner(
        start,
        path,
        attributes,
        event_type,
        initial_state,
        sd,
        rq.mode(),
    )
}

/// Create the permanent notification event `path`, not signalled, with the
/// kernel's default security (or open it, if it is there), as a kernel
/// component makes an event for user mode to signal. Returns the event with
/// a reference for the caller.
pub(crate) fn create_permanent_event(path: &str) -> Result<ObRef<KEVENT>, NtError> {
    create_event_with_sd_inner(
        None,
        &wide(path),
        OBJ_PERMANENT | OBJ_OPENIF | OBJ_CASE_INSENSITIVE,
        0,
        0,
        None,
        crate::syscall::capture::PreviousMode::Kernel,
    )
    .map(|(event, _)| event)
}

/// Create an unnamed kernel `NotificationEvent` (initially unsignaled) owned
/// by an [`ObRef`].
pub(crate) fn create_notification_event_ref() -> Option<ObRef<KEVENT>> {
    create_event_with_sd_inner(
        None,
        &[],
        OBJ_CASE_INSENSITIVE,
        0,
        0,
        None,
        crate::syscall::capture::PreviousMode::Kernel,
    )
    .ok()
    .map(|(ev, _)| ev)
}

fn create_event_with_sd_inner(
    start: Option<&ObRef<object::DirectoryBody>>,
    path: &[u16],
    attributes: u32,
    event_type: u32,
    initial_state: u8,
    sd: Option<&[u8]>,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<(ObRef<KEVENT>, bool), NtError> {
    let body = if path.is_empty() {
        object::create(&object::EVENT_TYPE, size_of::<KEVENT>())
    } else {
        object::create_named(&object::EVENT_TYPE, size_of::<KEVENT>(), leaf(path))
    }
    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let kind = if event_type == 0 {
        crate::kcore::EventKind::Notification
    } else {
        crate::kcore::EventKind::Synchronization
    };
    // SAFETY: `body` is fresh zeroed storage of `size_of::<KEVENT>()`, exclusively owned here.
    unsafe { crate::kcore::wait::init_event_raw(body.cast(), kind, initial_state != 0) };
    if attributes & nk_ntabi::ob::OBJ_EXCLUSIVE != 0 {
        let seq = crate::process::process::current_process_seq();
        // SAFETY: `body` is a live event object not yet published.
        unsafe { object::set_exclusive(body, seq) };
    }
    // SAFETY: adopts the creation reference on `body` into `ObRef<KEVENT>`.
    let created = unsafe { ObRef::<KEVENT>::adopt_typed(body.cast()) };
    if let Some(bytes) = sd {
        // SAFETY: `created` is a freshly created event not yet visible in the
        // namespace; attach its security descriptor before insertion.
        if !unsafe { security::set(created.as_ptr().cast(), bytes) } {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    }
    if path.is_empty() {
        return Ok((created, false));
    }
    // SAFETY: `body` is `created`'s event, made to be named `path`.
    let existing =
        unsafe { insert_named_ref(start, path, body, &object::EVENT_TYPE, attributes, mode) }?;
    let Some(existing) = existing else {
        return Ok((created, false));
    };
    drop(created);
    existing
        .downcast::<KEVENT>()
        .map(|existing| (existing, true))
        .map_err(|_| nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH))
}

/// A temporary directory with no handle open loses its name: no path
/// leads to it any more, and the name's reference goes. What is in it
/// stays in it.
///
/// # Safety
/// `body` is a directory object the caller holds a reference to.
unsafe fn delete_name_check(body: *mut u8) {
    let (private, parent) = {
        let mut ns = NAMESPACE.lock();
        // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
        let is_perm = unsafe { object::permanent(body) };
        // SAFETY: `body` is a live named object referenced by the caller.
        let has_handles =
            unsafe { object::handle_count(body) }.load(core::sync::atomic::Ordering::Acquire) != 0;
        let keeps = if is_perm || has_handles {
            // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
            unsafe { object::name_pin_op(body, object::NamePinOp::ClearDeletePending) };
            true
        } else {
            // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
            unsafe { object::name_pin_op(body, object::NamePinOp::TryDeferDelete) }
        };
        if keeps {
            return;
        }
        // A private namespace ends when its directory's last handle
        // closes, as on Windows.
        let private = forget_private(&mut ns, body.addr());
        let detached = dir_of(&ns, body.addr()).is_some_and(|dir| ns.tree.detach(dir));
        // SAFETY: `body` is a live directory object; `left` handles absent name info.
        let parent = detached.then(|| unsafe { object::left(body) });
        (private, parent)
    };
    // The reference the list of private namespaces held goes outside the
    // lock; the caller's keeps `body` alive.
    drop(private);
    // Without a parent to leave it has no name: never had one, or lost
    // it already.
    let Some(parent) = parent else {
        return;
    };
    if let Some(parent) = parent {
        // SAFETY: releases the reference the directory held on its parent outside the lock.
        unsafe { object::dereference(parent) };
    }
    // SAFETY: releases the name's reference on `body` while caller's reference keeps it alive.
    unsafe { object::dereference(body) };
}

/// A temporary named non-directory object (such as an event) with no
/// handle open loses its name: no path leads to it any more, and the
/// name's reference goes.
///
/// # Safety
/// `body` is a named object made through the namespace (whose name
/// holds a reference to it), and the caller holds a reference to it.
unsafe fn delete_object_name_check(body: *mut u8) {
    let (parent, owned_refs) = {
        let mut ns = NAMESPACE.lock();
        // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
        let is_perm = unsafe { object::permanent(body) };
        // SAFETY: `body` is a live named object referenced by the caller.
        let has_handles =
            unsafe { object::handle_count(body) }.load(core::sync::atomic::Ordering::Acquire) != 0;
        let keeps = if is_perm || has_handles {
            // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
            unsafe { object::name_pin_op(body, object::NamePinOp::ClearDeletePending) };
            true
        } else {
            // SAFETY: `body` is a live named object checked under `NAMESPACE.lock()`.
            unsafe { object::name_pin_op(body, object::NamePinOp::TryDeferDelete) }
        };
        if keeps {
            return;
        }
        let mut owned_refs = 0usize;
        let removed = if core::ptr::eq(
            // SAFETY: per the contract.
            unsafe { object::type_of(body) },
            &raw const object::SYMBOLIC_LINK_TYPE,
        ) {
            ns.tree.remove_link_matching(|e| {
                if e.0 == body {
                    if e.1 {
                        owned_refs += 1;
                    }
                    true
                } else {
                    false
                }
            })
        } else {
            ns.tree.remove_object_matching(|e| {
                if e.0 == body {
                    if e.1 {
                        owned_refs += 1;
                    }
                    true
                } else {
                    false
                }
            })
        };
        if removed == 0 {
            // It has no name: never had one, or lost it already.
            return;
        }
        // SAFETY: `body` is a live object; `left` returns `None` for unnamed
        // objects that only had alias entries.
        (unsafe { object::left(body) }, owned_refs)
    };
    if let Some(parent) = parent {
        // SAFETY: releases the reference the object held on its parent directory outside the lock.
        unsafe { object::dereference(parent) };
    }
    for _ in 0..owned_refs {
        // SAFETY: releases one namespace-owned reference while caller's reference keeps `body` alive.
        unsafe { object::dereference(body) };
    }
}

/// Run the appropriate namespace delete check immediately at `< DISPATCH_LEVEL`
/// with no spinlocks or `>= Namespace` passive locks held.
///
/// # Safety
/// `body` is a live referenced OB object; caller is at `< DISPATCH_LEVEL` with
/// `held_depth() == 0` and passive rank `< PassiveRank::Namespace`.
pub(super) unsafe fn check_deferred_name_delete_inline(body: *mut u8) {
    // SAFETY: `body` is a live referenced OB object.
    let is_dir = core::ptr::eq(
        unsafe { object::type_of(body) },
        &raw const object::DIRECTORY_TYPE,
    );
    if is_dir {
        // SAFETY: `body` is a live referenced directory object at `< DISPATCH_LEVEL`.
        unsafe { delete_name_check(body) };
    } else {
        // SAFETY: `body` is a live referenced non-directory object at `< DISPATCH_LEVEL`.
        unsafe { delete_object_name_check(body) };
    }
}

/// Run the appropriate namespace delete check after the last in-flight lookup
/// pin drops with `NAME_DELETE_PENDING` set, deferring to a `PASSIVE_LEVEL`
/// worker if called at `>= DISPATCH_LEVEL`, under a spinlock, or while holding
/// a passive lock at or above `PassiveRank::Namespace`.
///
/// # Safety
/// `body` is a live referenced OB object.
pub(super) unsafe fn check_deferred_name_delete(body: *mut u8) {
    let can_inline = crate::kcore::spinlock::held_depth() == 0
        && crate::kcore::irql::current() < crate::kcore::irql::DISPATCH_LEVEL
        && crate::kcore::thread::passive_ranks_max_rank()
            < crate::executive::pushlock::PassiveRank::Namespace as u8;
    if can_inline {
        // SAFETY: `body` is a live referenced OB object and inline preconditions hold.
        unsafe { check_deferred_name_delete_inline(body) };
    } else {
        // SAFETY: `body` is a live referenced OB object.
        unsafe { object::defer_name_check(body) };
    }
}

/// Mark a named object temporary: it loses its permanent flag and loses its
/// name now if no handle is open to it, or else when the last one closes.
///
/// # Safety
/// `body` is a directory or event object the caller holds a reference
/// to.
pub(crate) unsafe fn make_temporary(body: *mut u8) {
    {
        let _ns = NAMESPACE.lock();
        // SAFETY: `body` is live and `NAMESPACE.lock()` serializes permanence.
        unsafe { object::set_permanent(body, false) };
    }
    // SAFETY: `body` is live and referenced by the caller.
    unsafe { check_deferred_name_delete(body) };
}

/// Safe wrapper over [`make_temporary`] for callers holding a typed [`ObRef`].
pub(super) fn make_temporary_ref<T: object::TypedBody>(obj: &ObRef<T>) {
    // SAFETY: `obj` keeps the object alive and referenced.
    unsafe { make_temporary(obj.as_ptr().cast()) };
}

/// Mark a named object permanent under `NAMESPACE.lock()`.
pub(crate) fn make_permanent(held: &ObRef) {
    let _ns = NAMESPACE.lock();
    if held.has_name() {
        held.set_permanent(true);
    }
}

/// Build the full namespace path of `body` (e.g. `\Device\Foo`), or `None` if
/// `body` is unnamed.
///
/// # Safety
/// `body` is a live referenced object.
pub(crate) unsafe fn query_name(body: *mut u8) -> Option<Vec<u16>> {
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    if core::ptr::eq(ty, &raw const object::FILE_TYPE) {
        let fo = body.cast::<nk_ntabi::io::FILE_OBJECT>();
        // SAFETY: `body` is a live `FILE_OBJECT`.
        let dev = unsafe { (*fo).DeviceObject }.cast::<u8>();
        let fname_ptr = fo
            .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::FILE_OBJECT, FileName))
            .cast::<UNICODE_STRING>();
        // SAFETY: `body` is a live `FILE_OBJECT` whose `FileName` is valid.
        let file_name = unsafe { crate::rtl::copy_unicode(fname_ptr) };
        let mut out = if !dev.is_null() {
            // SAFETY: `DeviceObject` is kept alive by the `FILE_OBJECT`.
            unsafe { query_name(dev) }.unwrap_or_default()
        } else {
            Vec::new()
        };
        if !file_name.is_empty() {
            if !out.is_empty() && file_name.first() != Some(&u16::from(b'\\')) {
                crate::rt::try_push(&mut out, u16::from(b'\\')).ok()?;
            }
            crate::rt::try_extend_from_slice(&mut out, &file_name).ok()?;
        }
        return (!out.is_empty()).then_some(out);
    }

    let ns = NAMESPACE.read();
    if body == ns.root.0 {
        return crate::rt::try_clone_slice(&[u16::from(b'\\')]).ok();
    }
    // Walk `OBJECT_HEADER_NAME_INFO.Directory` up to the root directory.
    let mut parts: Vec<Vec<u16>> = Vec::new();
    let mut cur = body;
    let mut depth = 0usize;
    // Whether the walk ended at a directory with no name: one never
    // given a name (a private namespace's) or one that has lost it.
    let mut nowhere = false;
    while depth < 64 {
        depth += 1;
        // SAFETY: `cur` is live (initially caller's ref, then directory refs held under namespace lock).
        let info = unsafe { object::name_info(cur) };
        if info.is_null() {
            nowhere = cur != body;
            break;
        }
        // SAFETY: `info` is valid for named objects.
        let dir = unsafe {
            (*info)
                .Directory
                .load(core::sync::atomic::Ordering::Acquire)
        }
        .cast::<u8>();
        let name_ptr = info
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::ob::OBJECT_HEADER_NAME_INFO,
                Name
            ))
            .cast::<UNICODE_STRING>();
        // SAFETY: `info` is valid for named objects.
        let comp = unsafe { crate::rtl::copy_unicode(name_ptr) };
        if comp.is_empty() {
            nowhere = cur != body;
            break;
        }
        crate::rt::try_push(&mut parts, comp).ok()?;
        // As Windows' `ObQueryNameString`, the walk ends at the root or at
        // an object in no directory (a desktop, named by its window
        // station's parse procedure), which is then named below the root.
        if dir.is_null() || dir == ns.root.0 {
            break;
        }
        cur = dir;
    }
    if parts.is_empty() {
        return None;
    }
    // Windows names what is in a directory no path leads to as if the
    // directory were called `...` and stood in the root.
    const NOWHERE: [u16; 4] = [b'\\' as u16, b'.' as u16, b'.' as u16, b'.' as u16];
    let total: usize = parts.iter().map(|c| 1 + c.len()).sum::<usize>() + NOWHERE.len();
    let mut full = crate::rt::try_vec_with_capacity::<u16>(total).ok()?;
    if nowhere {
        full.extend_from_slice(&NOWHERE);
    }
    for comp in parts.iter().rev() {
        full.push(u16::from(b'\\'));
        full.extend_from_slice(comp);
    }
    Some(full)
}

/// Query an object's name as UTF-16 units for `NtQueryObject(ObjectNameInformation)`,
/// honoring `ObjectType::query_name_procedure` via a kernel staging buffer when
/// registered, and falling back to [`query_name`] otherwise.
pub(super) fn query_name_for_info(held: &ObRef) -> Result<Option<Vec<u16>>, NtError> {
    let body = held.cast::<u8>();
    let ty = held.object_type();
    let query_proc = ty.query_name_procedure();
    if !query_proc.is_some() {
        return Ok(held.query_name());
    }
    let has_name = u8::from(held.has_name());
    let guard = ty.procedure_guard(query_proc, &crate::kcore::seh::Guard::Nothing);
    use crate::kcore::seh::DriverCall;
    let hdr_size = size_of::<UNICODE_STRING>();
    let mut cap = 512usize;
    for _ in 0..3 {
        let mut buf = crate::rt::try_zeroed_bytes(cap)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        let buf_ptr = buf.as_mut_ptr();
        let req_len =
            u32::try_from(cap).map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        let (st, ret_len, maybe_buf) =
            crate::kcore::seh::drop_on_unwind(core::cell::Cell::new(Some(buf)), |buf_slot| {
                let mut ret_len = 0u32;
                // SAFETY: `buf_slot` owns `req_len` writable kernel bytes freed on SEH unwind.
                let st = unsafe {
                    query_proc
                        .call(
                            (
                                body.cast(),
                                has_name,
                                buf_ptr.cast(),
                                req_len,
                                &raw mut ret_len,
                                nk_ntabi::io::KERNEL_MODE,
                            ),
                            guard,
                        )
                        .unwrap_or(STATUS_NOT_SUPPORTED)
                };
                let out = nt_success(st).then(|| buf_slot.take()).flatten();
                (st, ret_len, out)
            });
        if matches!(
            st,
            STATUS_INFO_LENGTH_MISMATCH
                | STATUS_BUFFER_OVERFLOW
                | nk_ntabi::status::STATUS_BUFFER_TOO_SMALL
        ) && (ret_len as usize) > cap
            && (ret_len as usize) <= 65_536
        {
            cap = ret_len as usize;
            continue;
        }
        if st == STATUS_OBJECT_NAME_NOT_FOUND {
            return Ok(None);
        }
        NtSuccess::from_status(st)?;
        let Some(buf) = maybe_buf else {
            return Ok(None);
        };
        if buf.len() < hdr_size {
            return Ok(None);
        }
        // SAFETY: `buf` is at least `size_of::<UNICODE_STRING>()` bytes.
        let us = unsafe { buf.as_ptr().cast::<UNICODE_STRING>().read_unaligned() };
        if us.Length == 0 || us.Buffer.is_null() {
            return Ok(None);
        }
        // SAFETY: `query_proc` wrote `us` into `buf`.
        let units = unsafe { crate::rtl::copy_unicode(&raw const us) };
        return Ok((!units.is_empty()).then_some(units));
    }
    Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
}

/// The directory type's delete procedure: the last reference to a
/// directory has gone, so it has no name (which held one) and nothing
/// in it (each entry held one). The tree forgets it.
///
/// # Safety
/// `object` is a directory object nothing refers to any more.
pub(crate) unsafe extern "C" fn directory_deleted(object: *mut core::ffi::c_void) {
    let mut ns = NAMESPACE.lock();
    let Some(at) = ns
        .directories
        .iter()
        .position(|listed| listed.object.0 == object.cast())
    else {
        // It never became a directory of the tree.
        return;
    };
    let dir = ns.directories[at].id;
    if ns.tree.release(dir).is_err() {
        crate::debug::bugcheck(format_args!(
            "a directory object was deleted while it had a name or entries"
        ));
    }
    if ns.directories[at].shadow.is_none() {
        ns.directories.swap_remove(at);
        ns.directories.shrink_to_fit();
        return;
    }
    // Its shadow goes with it, and that one's shadow with it in turn, as
    // far as nothing else holds them. A program can make that chain as long
    // as it likes, so it is followed here and not by the calls to this
    // routine that dropping each makes.
    ns.directories[at].object = Entry(core::ptr::null_mut(), false);
    if ns.letting_go {
        return;
    }
    ns.letting_go = true;
    while let Some(at) = ns
        .directories
        .iter()
        .position(|listed| listed.object.0.is_null())
    {
        let gone = ns.directories.swap_remove(at);
        ns.directories.shrink_to_fit();
        drop(ns);
        drop(gone);
        ns = NAMESPACE.lock();
    }
    ns.letting_go = false;
}

#[cfg(feature = "selftest")]
/// Number of entries in the namespace, the boot directories included
/// (for leak checks, which compare).
pub(crate) fn count() -> usize {
    NAMESPACE.read().tree.counts().total()
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A path that leads elsewhere once its creation has been allowed is
    /// checked anew, and nothing is made in a directory that denies it.
    pub(crate) fn creation_test() -> Result<(), &'static str> {
        const WAY: &str = "\\NkCreation\\Way";
        const USER: crate::syscall::capture::PreviousMode =
            crate::syscall::capture::PreviousMode::User;
        let lead_to = |target: &str| {
            let _ = remove_link(&wide(WAY));
            if insert_link(&wide(WAY), &wide(target)) == STATUS_SUCCESS {
                Ok(())
            } else {
                Err("a link could not be made")
            }
        };
        let mut handles: Vec<_> = ["", "\\Open", "\\Other", "\\Closed", "\\Closed\\There"]
            .map(|name| {
                let access = if name == "\\Closed" {
                    "D:P(A;;0x3;;;WD)"
                } else {
                    "D:P(A;;0xF000F;;;WD)"
                };
                let access = crate::lib::security::sddl::parse(access).ok()?;
                let path = wide(&alloc::format!("\\NkCreation{name}"));
                let (made, _) =
                    create_kernel_directory_with_sd_ref(None, &path, false, false, Some(&access))
                        .ok()?;
                handle::KernelHandle::open(&made, 0x000F_000F, Default::default()).ok()
            })
            .into_iter()
            .collect();
        let result = (|handles: &mut Vec<Option<handle::KernelHandle>>| {
            if handles.iter().any(Option::is_none) {
                return Err("the directories could not be made");
            }
            let path = wide("\\NkCreation\\Way\\There");
            // Where the creation went: the parent and whether the name was
            // there.
            let went = |attributes, between: &str| {
                let creation = Creation::check(None, &path, true, attributes, true, USER)
                    .map_err(|_| "a creation was refused at once")?;
                lead_to(between)?;
                Ok::<_, &'static str>(creation.insert(|ns, start, options| {
                    let to = destination(ns, start, &path, options)?;
                    Ok((directory(ns, to.parent).addr(), to.exists))
                }))
            };
            let at = |name: &str| {
                lookup(None, &wide(name))
                    .map(|(found, _)| found.raw_body().addr())
                    .map_err(|_| "a directory is gone")
            };
            const DENIED: NtError = nk_ntabi::nt_err!(STATUS_ACCESS_DENIED);
            for (from, to, attributes, want) in [
                ("Open", "Open", 0, Ok(("Open", false))),
                ("Open", "Other", 0, Ok(("Other", false))),
                ("Open", "Closed", 0, Err(DENIED)),
                // What is there may be opened, but nothing made in its place.
                ("Closed", "Closed", OBJ_OPENIF, Ok(("Closed", true))),
                ("Open", "Closed", OBJ_OPENIF, Ok(("Closed", true))),
            ] {
                lead_to(&alloc::format!("\\NkCreation\\{from}"))?;
                let got = went(attributes, &alloc::format!("\\NkCreation\\{to}"))?;
                let want = match want {
                    Ok((name, exists)) => {
                        Ok((at(&alloc::format!("\\NkCreation\\{name}"))?, exists))
                    }
                    Err(error) => Err(error),
                };
                if got != want {
                    kprintln!("selftest: {from}, then {to}: {got:x?}, not {want:x?}");
                    return Err("a creation went where it was not allowed");
                }
            }
            // The name goes after the check that found it.
            lead_to("\\NkCreation\\Closed")?;
            let creation = Creation::check(None, &path, true, OBJ_OPENIF, true, USER)
                .map_err(|_| "a name that is there was refused")?;
            // Its last handle: it is temporary.
            drop(handles.pop());
            let made = creation.insert(|_, _, _| Ok(()));
            if made != Err(DENIED) {
                return Err("a creation was allowed because of a name that has gone");
            }
            Ok(())
        })(&mut handles);
        let _ = remove_link(&wide(WAY));
        // What is below goes before what it is in.
        while let Some(handle) = handles.pop() {
            drop(handle);
        }
        result
    }

    use crate::memory::pool;
    use nk_ntabi::ke::KEVENT;
    use nk_ntabi::ob::{OB_INFOMASK_NAME, OBJECT_BODY, OBJECT_HEADER, OBJECT_HEADER_NAME_INFO};

    /// An event object made to be called `path`.
    fn named_event(path: &str) -> Result<*mut u8, &'static str> {
        object::create_named(&object::EVENT_TYPE, size_of::<KEVENT>(), leaf(&wide(path)))
            .ok_or("no memory")
    }

    /// What `path` leads to and the rest of the path, as text; the
    /// look-up's reference is dropped at once, so the pointer is only an
    /// identity.
    fn find(path: &str) -> Result<(*mut u8, alloc::string::String), NtError> {
        let (body, rest) = lookup(None, &wide(path))?;
        Ok((body.cast(), alloc::string::String::from_utf16_lossy(&rest)))
    }

    fn found(body: *mut u8, rest: &str) -> Result<(*mut u8, alloc::string::String), NtError> {
        Ok((body, rest.into()))
    }

    /// Paths: what is missing where, what is malformed, case, collisions
    /// and the remainder below an object. Returns the look-ups made.
    pub(crate) fn paths_test() -> Result<u32, &'static str> {
        const AT: &str = "\\BaseNamedObjects\\NkPaths";
        let before = (count(), pool::usage().blocks);
        let (first, second) = (named_event(AT)?, named_event(AT)?);
        let verdict = (|| {
            let missing = [
                ("\\Device\\NkNone", STATUS_OBJECT_NAME_NOT_FOUND),
                ("\\BaseNamedObjects\\NkPaths", STATUS_OBJECT_NAME_NOT_FOUND),
                ("\\NkNoDirectory\\X", STATUS_OBJECT_PATH_NOT_FOUND),
                ("\\Device\\NkNone\\X", STATUS_OBJECT_PATH_NOT_FOUND),
                ("Device\\Null", STATUS_OBJECT_PATH_SYNTAX_BAD),
                ("", STATUS_OBJECT_PATH_SYNTAX_BAD),
                ("\\Device\\\\X", STATUS_OBJECT_NAME_INVALID),
                ("\\Device\\", STATUS_OBJECT_NAME_INVALID),
            ];
            for (path, expected) in missing {
                if find(path).map_err(NtError::as_raw) != Err(expected) {
                    return Err("a path that leads nowhere did not fail with its own status");
                }
            }
            let (root, device) = (find("\\"), find("\\Device"));
            let is_directory = |found: &Result<(*mut u8, alloc::string::String), NtError>| {
                found.as_ref().is_ok_and(|(body, rest)| {
                    // SAFETY: `*body` is a live permanent boot directory found by `find`.
                    let ty = unsafe { object::type_of(*body) };
                    rest.is_empty() && core::ptr::eq(ty, &raw const object::DIRECTORY_TYPE)
                })
            };
            if !is_directory(&root) || !is_directory(&device) || root == device {
                return Err("the root and \\Device are not two directory objects");
            }
            if !is_directory(&find("\\Security")) {
                return Err("\\Security boot directory is missing");
            }
            if find("\\Security\\TRKWKS_EVENT").is_err() {
                return Err("\\Security\\TRKWKS_EVENT boot event is missing");
            }
            if find("\\DEVICE") != device || find("\\device") != device {
                return Err("a directory was not found whatever the case of its name");
            }

            // SAFETY: `first` is a live named object created above.
            if unsafe { insert(&wide(AT), first) } != STATUS_SUCCESS {
                return Err("an object could not be given a name");
            }
            // SAFETY: `second` is a live named object created above.
            let t1 = unsafe { insert(&wide(AT), second) };
            // SAFETY: `second` is a live named object created above.
            let t2 = unsafe { insert(&wide("\\BASENAMEDOBJECTS\\nkpaths"), second) };
            let taken = [t1, t2, insert_link(&wide(AT), &wide("\\Device"))];
            if taken != [STATUS_OBJECT_NAME_COLLISION; 3] {
                return Err("a name that is taken was given out again");
            }
            // SAFETY: `second` is a live named object created above.
            let r1 = unsafe { insert(&wide("\\NkNoDirectory\\X"), second) };
            // SAFETY: `second` is a live named object created above.
            let r2 = unsafe { insert(&wide("\\BaseNamedObjects\\NkPaths\\X"), second) };
            // SAFETY: `second` is a live named object created above.
            let r3 = unsafe { insert(&wide("BaseNamedObjects\\X"), second) };
            // SAFETY: `second` is a live named object created above.
            let r4 = unsafe { insert(&wide("\\"), second) };
            let refused = [
                (r1, STATUS_OBJECT_PATH_NOT_FOUND),
                (r2, STATUS_OBJECT_TYPE_MISMATCH),
                (r3, STATUS_OBJECT_PATH_SYNTAX_BAD),
                (r4, STATUS_OBJECT_NAME_COLLISION),
            ];
            if refused.iter().any(|(status, expected)| status != expected) {
                return Err("a name that cannot be was not refused with its own status");
            }
            let leads = [
                (AT, ""),
                ("\\basenamedobjects\\NKPATHS", ""),
                ("\\BaseNamedObjects\\NkPaths\\", "\\"),
                ("\\BaseNamedObjects\\nkpaths\\Rest\\Of It", "\\Rest\\Of It"),
            ];
            for (path, rest) in leads {
                if find(path) != found(first, rest) {
                    return Err("a path did not lead to its object and the rest of the path");
                }
            }
            // SAFETY: `first` is a live named object created above.
            unsafe { remove(first) };
            if find(AT) != Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)) {
                return Err("a name taken away still leads to its object");
            }
            Ok(missing.len() + leads.len() + 5)
        })();
        // SAFETY: ensures `first` has no remaining namespace entry before dereferencing.
        unsafe { remove(first) };
        // SAFETY: releases the creating reference on `first`.
        unsafe { object::dereference(first) };
        // SAFETY: releases the creating reference on `second`.
        unsafe { object::dereference(second) };
        let looked = verdict?;
        if (count(), pool::usage().blocks) != before {
            return Err("names or memory were left behind");
        }
        Ok(u32::try_from(looked).unwrap_or(u32::MAX))
    }

    /// Symbolic links: followed in the middle of a path and at its end,
    /// through the three names of the DOS-devices directory; rings and
    /// links to nothing lead nowhere. Returns the look-ups made.
    pub(crate) fn links_test() -> Result<u32, &'static str> {
        const TARGET: &str = "\\BaseNamedObjects\\NkTarget";
        let before = (count(), pool::usage().blocks);
        let target = named_event(TARGET)?;
        let link = |path: &str, to: &str| insert_link(&wide(path), &wide(to));
        let unlink = |path: &str| remove_link(&wide(path));
        // SAFETY: a live named object this test holds a reference to until
        // the end, where it takes the name away first.
        let verdict = unsafe {
            (|| {
                if insert(&wide(TARGET), target) != STATUS_SUCCESS {
                    return Err("an object could not be given a name");
                }
                let made = [
                    link("\\??\\NkLink", TARGET),
                    link("\\DosDevices\\NkSecond", "\\??\\NkLink"),
                    link("\\GLOBAL??\\NkDirectory", "\\BaseNamedObjects"),
                    link("\\??\\NkRingA", "\\??\\NkRingB"),
                    link("\\??\\NkRingB", "\\??\\NkRingA"),
                    link("\\??\\NkNowhere", "\\Device\\NkNone"),
                ];
                if made != [STATUS_SUCCESS; 6] {
                    return Err("a symbolic link could not be made");
                }
                if link("\\DosDevices\\nklink", "\\Device") != STATUS_OBJECT_NAME_COLLISION
                    || link("\\GLOBAL??\\NKLINK", "\\Device") != STATUS_OBJECT_NAME_COLLISION
                {
                    return Err("a link's name was given out again under another spelling");
                }
                let leads = [
                    ("\\??\\NkLink", ""),
                    ("\\DosDevices\\NKLINK", ""),
                    ("\\GLOBAL??\\nklink", ""),
                    ("\\??\\NkLink\\Below", "\\Below"),
                    ("\\??\\NkSecond", ""),
                    ("\\DosDevices\\NkSecond\\a\\b", "\\a\\b"),
                    ("\\??\\NkDirectory\\NkTarget", ""),
                    ("\\??\\NkDirectory\\nktarget\\", "\\"),
                ];
                for (path, rest) in leads {
                    if find(path) != found(target, rest) {
                        return Err("a symbolic link did not lead to its target");
                    }
                }
                let nowhere = [
                    ("\\??\\NkRingA", STATUS_OBJECT_NAME_NOT_FOUND),
                    ("\\??\\NkRingB\\x", STATUS_OBJECT_NAME_NOT_FOUND),
                    ("\\??\\NkNowhere", STATUS_OBJECT_NAME_NOT_FOUND),
                    ("\\??\\NkNowhere\\x", STATUS_OBJECT_PATH_NOT_FOUND),
                    ("\\??\\NkNoLink", STATUS_OBJECT_NAME_NOT_FOUND),
                ];
                for (path, expected) in nowhere {
                    if find(path).map_err(NtError::as_raw) != Err(expected) {
                        return Err("a ring of links, or a link to nothing, led somewhere");
                    }
                }
                // Only a link is removed as one.
                if unlink(TARGET) != STATUS_OBJECT_TYPE_MISMATCH
                    || unlink("\\Device") != STATUS_OBJECT_TYPE_MISMATCH
                    || unlink("\\??\\NkNoLink") != STATUS_OBJECT_NAME_NOT_FOUND
                    || find(TARGET) != found(target, "")
                {
                    return Err("something that is not a link was removed as one, or not refused");
                }
                // The link goes; what it led to stays.
                if unlink("\\DosDevices\\nklink") != STATUS_SUCCESS
                    || unlink("\\??\\NkLink") != STATUS_OBJECT_NAME_NOT_FOUND
                    || find("\\??\\NkLink") != Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))
                    || find("\\??\\NkSecond")
                        != Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))
                    || find(TARGET) != found(target, "")
                {
                    return Err("removing a link did not remove the link alone");
                }
                Ok(leads.len() + nowhere.len() + 5)
            })()
        };
        for path in [
            "\\??\\NkLink",
            "\\??\\NkSecond",
            "\\??\\NkDirectory",
            "\\??\\NkRingA",
            "\\??\\NkRingB",
            "\\??\\NkNowhere",
        ] {
            unlink(path);
        }
        // SAFETY: removes `target` from the namespace before dropping its reference.
        unsafe { remove(target) };
        // SAFETY: releases the creating reference on `target`.
        unsafe { object::dereference(target) };
        let looked = verdict?;
        if (count(), pool::usage().blocks) != before {
            return Err("names or memory were left behind");
        }
        Ok(u32::try_from(looked).unwrap_or(u32::MAX))
    }

    /// What a binary reading an object's header finds about its name.
    ///
    /// # Safety
    /// `body` is a live object.
    unsafe fn read_name(body: *mut u8) -> Option<(*mut u8, alloc::string::String, i32)> {
        let header = body.wrapping_sub(OBJECT_BODY).cast::<OBJECT_HEADER>();
        // SAFETY: `body` is a live object whose preceding `OBJECT_HEADER` is valid.
        let info_mask = unsafe {
            (*header)
                .InfoMask
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        if info_mask & OB_INFOMASK_NAME == 0 {
            return None;
        }
        let info = header.cast::<OBJECT_HEADER_NAME_INFO>().wrapping_sub(1);
        // SAFETY: `OB_INFOMASK_NAME` is set, so `info` is a valid `OBJECT_HEADER_NAME_INFO`.
        let name = unsafe { (*info).Name };
        let text = if name.Buffer.is_null() {
            alloc::string::String::new()
        } else if let Some(units) =
            // SAFETY: `name.Buffer` points to `name.Length / 2` UTF-16 code units.
            unsafe {
                crate::foreign::ForeignSlice::from_raw(name.Buffer, usize::from(name.Length) / 2)
            }
        {
            char::decode_utf16(units.iter())
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect()
        } else {
            alloc::string::String::new()
        };
        // SAFETY: `info` is a valid `OBJECT_HEADER_NAME_INFO`.
        let dir = unsafe {
            (*info)
                .Directory
                .load(core::sync::atomic::Ordering::Acquire)
        }
        .cast();
        // SAFETY: `info` is a valid `OBJECT_HEADER_NAME_INFO`.
        let ref_count = unsafe { (*info).ReferenceCount };
        Some((dir, text, ref_count))
    }

    /// A named object's header leads to its name and its directory, as on
    /// Windows; an unnamed object's says it has neither; and both kinds
    /// are freed whole.
    pub(crate) fn name_info_test() -> Result<(), &'static str> {
        const AT: &str = "\\KernelObjects\\NkNamed";
        let before = (count(), pool::usage().blocks);
        let (root, directory) = (find("\\"), find("\\KernelObjects"));
        let (Ok((root, _)), Ok((directory, _))) = (root, directory) else {
            return Err("a boot directory is missing");
        };
        let named = named_event(AT)?;
        let Some(plain) = object::create(&object::EVENT_TYPE, size_of::<KEVENT>()) else {
            // SAFETY: the creating reference.
            unsafe { object::dereference(named) };
            return Err("no memory");
        };
        let verdict = (|| {
            if pool::usage().blocks != before.1 + 2 {
                return Err("a named object is not one pool block");
            }
            // SAFETY: `plain` is a live unnamed object held by this test.
            if unsafe { read_name(plain) }.is_some() {
                return Err("an object made without a name says it has name information");
            }
            // SAFETY: `named` is a live named object held by this test.
            if unsafe { read_name(named) } != Some((core::ptr::null_mut(), "NkNamed".into(), 1)) {
                return Err("a named object not yet in a directory does not say so");
            }
            // As Windows' `ObQueryNameString`: the name of an object in no
            // directory is its own, below the root (a desktop's is `\Default`).
            // SAFETY: `named` is a live named object held by this test.
            if unsafe { query_name(named) } != Some(wide("\\NkNamed")) {
                return Err("a named object in no directory has no name to query");
            }
            // SAFETY: `named` is a live named object held by this test.
            if unsafe { insert(&wide(AT), named) } != STATUS_SUCCESS {
                return Err("an object could not be given a name");
            }
            // SAFETY: `named` is a live named object held by this test.
            if unsafe { read_name(named) } != Some((directory, "NkNamed".into(), 1)) {
                return Err("a named object's header does not lead to its directory and name");
            }
            // SAFETY: `directory` is a permanent boot directory.
            let dir_name = unsafe { read_name(directory) };
            // SAFETY: `root` is the permanent root directory.
            let root_name = unsafe { read_name(root) };
            if dir_name != Some((root, "KernelObjects".into(), 1)) || root_name.is_some() {
                return Err("a directory's header does not lead to the root");
            }
            // SAFETY: `named` is a live event object held by this test.
            let ty = unsafe { object::type_of(named) };
            if !core::ptr::eq(ty, &raw const object::EVENT_TYPE) {
                return Err("a named object does not know its type");
            }
            // SAFETY: `named` is a live named object held by this test.
            unsafe { remove(named) };
            // SAFETY: `named` is still alive until dereferenced below.
            if unsafe { read_name(named) } != Some((core::ptr::null_mut(), "".into(), 1)) {
                return Err("an object that lost its name still says where it was");
            }
            Ok(())
        })();
        // SAFETY: ensures `named` has no remaining namespace entry.
        unsafe { remove(named) };
        // SAFETY: releases the creating reference on `named`.
        unsafe { object::dereference(named) };
        // SAFETY: releases the creating reference on `plain`.
        unsafe { object::dereference(plain) };
        verdict?;
        if (count(), pool::usage().blocks) != before {
            return Err("a named or an unnamed object was not freed whole");
        }

        // Regression test: `make_temporary` on an object named via
        // `ob::insert` (where the namespace does NOT own a reference) must not
        // drop the caller's own reference.
        {
            const TEMP_AT: &str = "\\KernelObjects\\NkInsertTemp";
            let obj = named_event(TEMP_AT)?;
            // SAFETY: `obj` is a freshly created named event; take an extra guard reference.
            unsafe { object::reference(obj) };
            // SAFETY: `obj` is a live named event held by this test.
            let insert_st = unsafe { insert(&wide(TEMP_AT), obj) };
            if insert_st != STATUS_SUCCESS {
                // SAFETY: releases the guard reference acquired above.
                unsafe { object::dereference(obj) };
                // SAFETY: releases the creating reference.
                unsafe { object::dereference(obj) };
                return Err("borrowed insert temp setup: insert failed");
            }
            // SAFETY: `obj` is a live object held by this test.
            let before_refs =
                unsafe { object::pointer_count(obj) }.load(core::sync::atomic::Ordering::Acquire);
            // SAFETY: `obj` is a live named event held by this test.
            unsafe { make_temporary(obj) };
            // SAFETY: `obj` is still alive via the guard reference.
            let after_refs =
                unsafe { object::pointer_count(obj) }.load(core::sync::atomic::Ordering::Acquire);
            // SAFETY: removes any remaining name on `obj`.
            unsafe { remove(obj) };
            // SAFETY: releases the guard reference.
            unsafe { object::dereference(obj) };
            // SAFETY: releases the creating reference.
            unsafe { object::dereference(obj) };
            let _ = insert_st;
            if after_refs != before_refs {
                return Err("make_temporary dropped a caller reference on an ob::insert object");
            }
        }

        // Regression test: `remove` and `make_temporary` on an unnamed object
        // whose only namespace entry is an alias (`insert_alias`) must not
        // dereference a null `name_info`, and `remove` on a ref-owning named
        // object must release the namespace-owned reference itself.
        {
            const ALIAS_AT: &str = "\\KernelObjects\\NkUnnamedAlias";
            const OWNED_AT: &str = "\\KernelObjects\\NkOwnedRemove";
            const OWNED_ALIAS_AT: &str = "\\KernelObjects\\NkOwnedRemoveAlias";
            let Some(unnamed) = object::create(&object::EVENT_TYPE, size_of::<KEVENT>()) else {
                return Err("unnamed alias test: create failed");
            };
            // SAFETY: `unnamed` is a freshly created event held by this test.
            let st1 = unsafe { insert_alias(&wide(ALIAS_AT), unnamed) };
            if st1 != STATUS_SUCCESS {
                // SAFETY: releases the creating reference on failure.
                unsafe { object::dereference(unnamed) };
                return Err("unnamed alias test: first insert_alias failed");
            }
            // SAFETY: `unnamed` is a live referenced event.
            if !unsafe { remove(unnamed) } {
                // SAFETY: releases the creating reference on failure.
                unsafe { object::dereference(unnamed) };
                return Err("unnamed alias test: remove did not remove alias");
            }
            // SAFETY: `unnamed` is a live referenced event.
            let st2 = unsafe { insert_alias(&wide(ALIAS_AT), unnamed) };
            if st2 != STATUS_SUCCESS {
                // SAFETY: releases the creating reference on failure.
                unsafe { object::dereference(unnamed) };
                return Err("unnamed alias test: second insert_alias failed");
            }
            // SAFETY: `unnamed` is a live referenced event.
            unsafe { make_temporary(unnamed) };
            // SAFETY: `unnamed` is a live referenced event.
            if unsafe { remove(unnamed) } {
                // SAFETY: releases the creating reference on failure.
                unsafe { object::dereference(unnamed) };
                return Err("unnamed alias test: make_temporary left alias behind");
            }
            // SAFETY: releases the creating reference on `unnamed`.
            unsafe { object::dereference(unnamed) };

            let (owned_ref, existed) = create_event_with_sd_inner(
                None,
                &wide(OWNED_AT),
                OBJ_CASE_INSENSITIVE,
                0,
                0,
                None,
                crate::syscall::capture::PreviousMode::Kernel,
            )
            .map_err(|_| "owned remove test: create_event_with_sd_inner failed")?;
            if existed {
                return Err("owned remove test: event unexpectedly existed");
            }
            let owned = owned_ref.as_ptr().cast();
            // SAFETY: `owned_ref` keeps `owned` alive.
            let st = unsafe { insert_alias(&wide(OWNED_ALIAS_AT), owned) };
            // SAFETY: `owned_ref` keeps `owned` alive while removing its namespace entries.
            let removed = unsafe { remove(owned) };
            // SAFETY: `owned_ref` keeps `owned` alive.
            let refs_after =
                unsafe { object::pointer_count(owned) }.load(core::sync::atomic::Ordering::Acquire);
            let owned_ok = st == STATUS_SUCCESS && removed && refs_after == 1;
            drop(owned_ref);
            if !owned_ok {
                return Err("remove did not release namespace-owned reference cleanly");
            }
        }

        // Regression test: `open_by_name_typed::<T>` must reject a
        // ParseProcedure that ignores `ObjectType` and returns a different type.
        {
            /// Test `ParseProcedure` that ignores `ObjectType` and returns an Event.
            ///
            /// # Safety
            /// `out_object` is writable per the NT `ParseProcedure` ABI.
            unsafe extern "C" fn mismatch_parse(
                _parse_obj: *mut core::ffi::c_void,
                _object_type: *mut core::ffi::c_void,
                _access_state: *mut core::ffi::c_void,
                _access_mode: i8,
                _attrs: u32,
                _complete_name: *mut UNICODE_STRING,
                _remaining_name: *mut UNICODE_STRING,
                _context: *mut core::ffi::c_void,
                _qos: *mut core::ffi::c_void,
                out_object: *mut *mut core::ffi::c_void,
            ) -> NTSTATUS {
                let Some(ev) = object::create(&object::EVENT_TYPE, size_of::<KEVENT>()) else {
                    return STATUS_INSUFFICIENT_RESOURCES;
                };
                // SAFETY: `out_object` is writable per ParseProcedure ABI.
                unsafe { out_object.write(ev.cast()) };
                STATUS_SUCCESS
            }

            object::with_test_parse_type(mismatch_parse, |custom_ty| {
                const PARSE_AT: &str = "\\KernelObjects\\NkOb1Parser";
                let Some(host) = object::create_named(custom_ty, 8, leaf(&wide(PARSE_AT))) else {
                    return Err("ob-1 setup: create_named failed");
                };
                // SAFETY: `host` is a freshly created named object.
                let ins_st = unsafe { insert(&wide(PARSE_AT), host) };
                if ins_st != STATUS_SUCCESS {
                    // SAFETY: releasing creation reference on failure.
                    unsafe { object::dereference(host) };
                    return Err("ob-1 setup: insert failed");
                }
                // SAFETY: kernel selftest opening a test directory in `KernelMode`.
                let kern_rq = unsafe { crate::syscall::capture::Requestor::kernel() };
                let open_res = open_by_name_typed::<object::DirectoryBody>(
                    nk_ntabi::ob::Handle::NULL,
                    &wide("\\KernelObjects\\NkOb1Parser\\child"),
                    0,
                    0,
                    &kern_rq,
                );
                // SAFETY: removes `host` from the namespace before releasing its reference.
                unsafe { remove(host) };
                // SAFETY: releases the creation reference on `host`.
                unsafe { object::dereference(host) };
                match open_res {
                    Err(e) if e == nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH) => Ok(()),
                    Ok(_) => Err("open_by_name_typed accepted mismatched type from ParseProcedure"),
                    Err(_) => {
                        Err("open_by_name_typed returned unexpected status on parse mismatch")
                    }
                }
            })?;
        }
        // Closing the last handle while a by-name lookup is still in flight
        // must not strip a temporary object's name until the lookup finishes;
        // once the lookup drops without opening a handle, the name is removed.
        {
            const RACE_AT: &str = "\\KernelObjects\\NkLookupPinRace";
            let (ev_ref, existed) = create_event_with_sd_inner(
                None,
                &wide(RACE_AT),
                OBJ_CASE_INSENSITIVE,
                0,
                0,
                None,
                crate::syscall::capture::PreviousMode::Kernel,
            )
            .map_err(|_| "lookup-pin test: create_event_with_sd_inner failed")?;
            if existed {
                return Err("lookup-pin test: event unexpectedly already existed");
            }
            let ev = ev_ref.into_typed_raw().cast();
            // SAFETY: `ev` is a live event owned by this test.
            let Ok(h1) = (unsafe { handle::open(ev, 0) }) else {
                // SAFETY: removes `ev` from the namespace on failure.
                unsafe { remove(ev) };
                // SAFETY: releases the creating reference on `ev`.
                unsafe { object::dereference(ev) };
                return Err("lookup-pin test: handle::open failed");
            };
            // SAFETY: transfers ownership to `h1`.
            unsafe { object::dereference(ev) };
            let Ok((in_flight, _)) = lookup(None, &wide(RACE_AT)) else {
                let _ = handle::close(h1);
                return Err("lookup-pin test: initial lookup failed");
            };
            // Close the last handle while `in_flight` is still held.
            let _ = handle::close(h1);
            let still_visible = lookup(None, &wide(RACE_AT)).is_ok();
            drop(in_flight);
            let gone_after_drop = lookup(None, &wide(RACE_AT)).is_err();
            let race_res = if !still_visible {
                Err("temporary object lost its name while a by-name lookup was in flight")
            } else if !gone_after_drop {
                Err(
                    "temporary object kept its name after in-flight lookup dropped with zero handles",
                )
            } else {
                // Dropping >64 lookup-pinned temporary objects while
                // `NAMESPACE` is held (preventing passive workers on other
                // CPUs from completing `check_deferred_name_delete_inline`)
                // must not drop any deferred name-cleanup checks.
                const BURST: usize = 96;
                let mut paths = Vec::new();
                let mut pins = Vec::new();
                for i in 0..BURST {
                    let p = wide(&alloc::format!("\\KernelObjects\\NkDeferPin{i}"));
                    let Ok((e_ref, ex)) = create_event_with_sd_inner(
                        None,
                        &p,
                        OBJ_CASE_INSENSITIVE,
                        0,
                        0,
                        None,
                        crate::syscall::capture::PreviousMode::Kernel,
                    ) else {
                        return Err("deferred-pin burst: create_event_with_sd_inner failed");
                    };
                    if ex {
                        return Err("deferred-pin burst: event unexpectedly already existed");
                    }
                    let e = e_ref.into_typed_raw().cast();
                    // SAFETY: `e` is a live event owned by this loop iteration.
                    let Ok(h) = (unsafe { handle::open(e, 0) }) else {
                        // SAFETY: removes `e` from the namespace on failure.
                        unsafe { remove(e) };
                        // SAFETY: releases the creating reference on `e`.
                        unsafe { object::dereference(e) };
                        return Err("deferred-pin burst: handle::open failed");
                    };
                    // SAFETY: transfers ownership to `h`.
                    unsafe { object::dereference(e) };
                    let Ok((pin, _)) = lookup(None, &p) else {
                        let _ = handle::close(h);
                        return Err("deferred-pin burst: lookup failed");
                    };
                    let _ = handle::close(h);
                    paths.push(p);
                    pins.push(pin);
                }
                {
                    let _ns_hold = NAMESPACE.lock();
                    drop(pins);
                }
                // Wait for the passive deferred worker to drain all queued checks.
                // Inspect `NAMESPACE.tree` directly so checking does not
                // take/drop a new lookup pin (which would itself re-trigger
                // `check_deferred_name_delete`). Sleep briefly between polls
                // rather than spinning on `NAMESPACE.lock()`.
                let mut leaked = 0usize;
                let delay: i64 = -20_000; // 2 ms relative
                for _ in 0..250 {
                    {
                        let ns = NAMESPACE.lock();
                        leaked = paths
                            .iter()
                            .filter(|p| ns.tree.lookup(None, p, OPTIONS).is_ok())
                            .count();
                    }
                    if leaked == 0 {
                        break;
                    }
                    // SAFETY: `delay` is a local stack variable.
                    let _ = unsafe {
                        crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw const delay)
                    };
                }
                if leaked != 0 {
                    for p in &paths {
                        if let Ok((held, _)) = lookup(None, p) {
                            let raw = held.into_raw();
                            // SAFETY: `raw` is a live referenced object returned by `lookup`.
                            unsafe { remove(raw) };
                            // SAFETY: releases the reference returned by `lookup`.
                            unsafe { object::dereference(raw) };
                        }
                    }
                    Err("deferred name-cleanup queue dropped pending checks under burst")
                } else {
                    // Verify `create_event_with_sd_ref` and `insert_named_ref`
                    // keep existing temporary objects name-pinned on `OBJ_OPENIF`
                    // collisions until the returned `ObRef` drops.
                    let p_ev = wide("\\KernelObjects\\NkOpenIfPinEv");
                    // SAFETY: kernel selftest running in kernel mode.
                    let kern_rq = unsafe { crate::syscall::capture::Requestor::kernel() };
                    let Ok((ev1, false)) =
                        create_event_with_sd_ref(None, &p_ev, 0, 0, 0, None, &kern_rq)
                    else {
                        return Err("openif-pin test: create_event_with_sd_ref failed");
                    };
                    // SAFETY: `ev1` is a live `ObRef<KEVENT>`.
                    let Ok(h_ev) = (unsafe { handle::open(ev1.as_ptr().cast(), 0) }) else {
                        // SAFETY: `ev1` is a live named object.
                        unsafe { remove(ev1.as_ptr().cast()) };
                        return Err("openif-pin test: handle::open failed");
                    };
                    drop(ev1);
                    let Ok((ev_pin, true)) = create_event_with_sd_ref(
                        None,
                        &p_ev,
                        nk_ntabi::ob::OBJ_OPENIF,
                        0,
                        0,
                        None,
                        &kern_rq,
                    ) else {
                        let _ = handle::close(h_ev);
                        return Err("openif-pin test: OBJ_OPENIF event collision failed");
                    };
                    let _ = handle::close(h_ev);
                    let still_ev = NAMESPACE.lock().tree.lookup(None, &p_ev, OPTIONS).is_ok();
                    drop(ev_pin);
                    let gone_ev = NAMESPACE.lock().tree.lookup(None, &p_ev, OPTIONS).is_err();
                    if !still_ev || !gone_ev {
                        return Err(
                            "create_event_with_sd_ref OBJ_OPENIF did not pin existing name",
                        );
                    }

                    // Same check for `insert_named_ref` (used by Mutant / ObInsertObject).
                    let p_ins = wide("\\KernelObjects\\NkOpenIfPinIns");
                    let Some(raw1) = object::create_named(
                        &object::EVENT_TYPE,
                        size_of::<KEVENT>(),
                        leaf(&p_ins),
                    ) else {
                        return Err("openif-pin test: create_named 1 failed");
                    };
                    // SAFETY: `raw1` is fresh `KEVENT`-sized storage exclusively owned here.
                    unsafe {
                        crate::kcore::wait::init_event_raw(
                            raw1.cast(),
                            crate::kcore::EventKind::Notification,
                            false,
                        );
                    }
                    // SAFETY: `raw1` is a live initialized named event held by this test.
                    let Ok(None) = (unsafe {
                        insert_named_ref(
                            None,
                            &p_ins,
                            raw1,
                            &object::EVENT_TYPE,
                            OBJ_CASE_INSENSITIVE,
                            crate::syscall::capture::PreviousMode::Kernel,
                        )
                    }) else {
                        // SAFETY: releases the creating reference on failure.
                        unsafe { object::dereference(raw1) };
                        return Err("openif-pin test: initial insert_named_ref failed");
                    };
                    // SAFETY: `raw1` is a live referenced event.
                    let Ok(h_ins) = (unsafe { handle::open(raw1, 0) }) else {
                        // SAFETY: removes `raw1` from the namespace on failure.
                        unsafe { remove(raw1) };
                        // SAFETY: releases the creating reference on `raw1`.
                        unsafe { object::dereference(raw1) };
                        return Err("openif-pin test: handle::open 2 failed");
                    };
                    // SAFETY: transfers ownership to `h_ins`.
                    unsafe { object::dereference(raw1) };
                    let Some(raw2) = object::create_named(
                        &object::EVENT_TYPE,
                        size_of::<KEVENT>(),
                        leaf(&p_ins),
                    ) else {
                        let _ = handle::close(h_ins);
                        return Err("openif-pin test: create_named 2 failed");
                    };
                    // SAFETY: `raw2` is fresh `KEVENT`-sized storage exclusively owned here.
                    unsafe {
                        crate::kcore::wait::init_event_raw(
                            raw2.cast(),
                            crate::kcore::EventKind::Notification,
                            false,
                        );
                    }
                    // SAFETY: `raw2` is a live initialized named event held by this test.
                    let Ok(Some(ins_pin)) = (unsafe {
                        insert_named_ref(
                            None,
                            &p_ins,
                            raw2,
                            &object::EVENT_TYPE,
                            OBJ_OPENIF | OBJ_CASE_INSENSITIVE,
                            crate::syscall::capture::PreviousMode::Kernel,
                        )
                    }) else {
                        // SAFETY: releases the creating reference on failure.
                        unsafe { object::dereference(raw2) };
                        let _ = handle::close(h_ins);
                        return Err("openif-pin test: OBJ_OPENIF insert_named_ref failed");
                    };
                    // SAFETY: releases the creating reference on unused `raw2`.
                    unsafe { object::dereference(raw2) };
                    let _ = handle::close(h_ins);
                    let still_ins = NAMESPACE.lock().tree.lookup(None, &p_ins, OPTIONS).is_ok();
                    drop(ins_pin);
                    let gone_ins = NAMESPACE.lock().tree.lookup(None, &p_ins, OPTIONS).is_err();
                    if !still_ins || !gone_ins {
                        Err("insert_named_ref OBJ_OPENIF did not pin existing name")
                    } else {
                        Ok(())
                    }
                }
            };
            race_res?;
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
