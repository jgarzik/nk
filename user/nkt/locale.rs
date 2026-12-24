//! Ring 3 locale and UI-language services: what they answer, which registry
//! values they write and read back, and what `NtGetMUIRegistryInfo` makes of
//! the installed languages.
//!
//! Run as SYSTEM (`--locale`): it changes the machine's registry, and
//! confirming the install language takes SeTcbPrivilege. Everything it
//! changes it puts back.

use super::alpc::spawn_and_run;
use super::harderror::{SE_TCB, privilege};
use super::{
    CURRENT_THREAD, Handle, Log, NtClose, NtOpenKey, NtSetValueKey, NtStatus, NtTerminateThread,
    NtWaitForSingleObject, OBJ_CASE_INSENSITIVE, ObjectAttributes, STATUS_SUCCESS, UnicodeString,
    wide_buf,
};
use core::ffi::c_void;
use core::fmt::Write as _;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

const KERNEL_ADDRESS: usize = 0xFFFF_F800_0000_0000;
const UNWRITTEN: u32 = 0xEEEE_EEEE;

/// `TEB.CurrentLocale`.
const TEB_CURRENT_LOCALE: usize = 0x108;

const LANGUAGE: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Language";
const LANGUAGES: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\MUI\\UILanguages";
const INTERNATIONAL: &str = "\\Registry\\User\\.DEFAULT\\Control Panel\\International";
const DESKTOP: &str = "\\Registry\\User\\.DEFAULT\\Control Panel\\Desktop";
const CACHED: &str = "\\Registry\\User\\.DEFAULT\\Control Panel\\Desktop\\MuiCached";

/// Where a symbolic link put at [`CACHED`] leads: keys only administrators
/// may write, in the hive of the link and in another.
const TARGETS: [&str; 2] = [
    "\\Registry\\User\\.DEFAULT\\Control Panel\\NktTarget",
    "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\MUI\\NktTarget",
];

const OBJ_OPENLINK: u32 = 0x100;
const REG_OPTION_CREATE_LINK: u32 = 2;

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_LINK: u32 = 6;
const REG_MULTI_SZ: u32 = 7;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryDefaultLocale(user: u8, locale: usize) -> NtStatus;
    fn NtSetDefaultLocale(user: u8, locale: u32) -> NtStatus;
    fn NtQueryDefaultUILanguage(language: usize) -> NtStatus;
    // Declared with the whole register the services look at: a `u16` leaves
    // what the register held before in its upper half.
    fn NtSetDefaultUILanguage(language: u32) -> NtStatus;
    fn NtQueryInstallUILanguage(language: usize) -> NtStatus;
    fn NtFlushInstallUILanguage(language: u32, committed: u32) -> NtStatus;
    fn NtIsUILanguageComitted() -> NtStatus;
    fn NtGetMUIRegistryInfo(flags: u32, size: usize, data: usize) -> NtStatus;
    fn NtCreateKey(
        key: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        title: u32,
        class: *const UnicodeString,
        options: u32,
        disposition: *mut u32,
    ) -> NtStatus;
    fn NtDeleteKey(key: Handle) -> NtStatus;
    fn NtDeleteValueKey(key: Handle, name: *const UnicodeString) -> NtStatus;
    fn NtQueryValueKey(
        key: Handle,
        name: *const UnicodeString,
        class: u32,
        info: *mut c_void,
        length: u32,
        result: *mut u32,
    ) -> NtStatus;
    fn NtQuerySecurityObject(
        object: Handle,
        information: u32,
        descriptor: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> NtStatus;
    fn NtSetSecurityObject(object: Handle, information: u32, descriptor: *const c_void)
    -> NtStatus;
    fn NtOpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> NtStatus;
    fn NtFilterToken(
        token: Handle,
        flags: u32,
        disable: *const TokenGroups,
        delete: *const c_void,
        restrict: *const c_void,
        filtered: *mut Handle,
    ) -> NtStatus;
    fn NtDuplicateToken(
        token: Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        effective_only: u8,
        kind: u32,
        duplicate: *mut Handle,
    ) -> NtStatus;
    fn NtSetInformationThread(
        thread: Handle,
        class: u32,
        information: *const c_void,
        length: u32,
    ) -> NtStatus;
}

/// `TOKEN_GROUPS` of two.
#[repr(C)]
struct TokenGroups {
    count: u32,
    groups: [SidAndAttributes; 2],
}

#[repr(C)]
struct SidAndAttributes {
    sid: *const u32,
    attributes: u32,
}

/// Run `f` with a token that has no privileges and may use neither SYSTEM's
/// nor the administrators' access.
fn unprivileged(log: &mut Log, f: impl FnOnce(&mut Log)) {
    const TOKEN_ALL_ACCESS: u32 = 0xF01FF;
    const DISABLE_MAX_PRIVILEGE: u32 = 1;
    const THREAD_IMPERSONATION_TOKEN: u32 = 5;
    // S-1-5-18 and S-1-5-32-544.
    let system = [0x0101u32, 0x0500_0000, 18];
    let administrators = [0x0201u32, 0x0500_0000, 32, 544];
    let disable = TokenGroups {
        count: 2,
        groups: [system.as_ptr(), administrators.as_ptr()]
            .map(|sid| SidAndAttributes { sid, attributes: 0 }),
    };
    // `SECURITY_QUALITY_OF_SERVICE`: impersonation level.
    let qos = [12u32, 2, 0];
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: core::ptr::null(),
        attributes: 0,
        security_descriptor: core::ptr::null_mut(),
        security_qos: qos.as_ptr().cast_mut().cast(),
    };
    let none: Handle = core::ptr::null_mut();
    let (mut token, mut filtered, mut worn) = (none, none, none);
    let wear = |token: &Handle| {
        // SAFETY: a live token handle, or null to take it off.
        unsafe {
            NtSetInformationThread(
                CURRENT_THREAD,
                THREAD_IMPERSONATION_TOKEN,
                (&raw const *token).cast(),
                size_of::<Handle>() as u32,
            )
        }
    };
    // SAFETY: every argument is live.
    let made = unsafe {
        [
            NtOpenProcessToken(super::CURRENT_PROCESS, TOKEN_ALL_ACCESS, &raw mut token),
            NtFilterToken(
                token,
                DISABLE_MAX_PRIVILEGE,
                &raw const disable,
                core::ptr::null(),
                core::ptr::null(),
                &raw mut filtered,
            ),
            NtDuplicateToken(
                filtered,
                TOKEN_ALL_ACCESS,
                &raw const attributes,
                0,
                2,
                &raw mut worn,
            ),
            wear(&worn),
        ]
    };
    writeln!(log, "NKT lc.unprivileged {made:x?}").ok();
    f(log);
    wear(&none);
    for handle in [token, filtered, worn] {
        close(handle);
    }
}

/// `path`, or its subkey `below`, opened or (`create`) made. Null if it
/// cannot be.
fn key(path: &str, below: &str, create: bool) -> Handle {
    key_with(path, below, create.then_some(0), 0)
}

/// [`key`], made with the options `create` if there are any, and with
/// `attributes` besides the usual one.
fn key_with(path: &str, below: &str, create: Option<u32>, attributes: u32) -> Handle {
    let (mut name, length) = wide_buf::<160>(path);
    let mut length = length;
    if !below.is_empty() {
        for unit in core::iter::once(b'\\').chain(below.bytes()) {
            name[length] = u16::from(unit);
            length += 1;
        }
    }
    let name = UnicodeString {
        length: (length * 2) as u16,
        maximum_length: (length * 2) as u16,
        buffer: name.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const name,
        attributes: OBJ_CASE_INSENSITIVE | attributes,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut key: Handle = core::ptr::null_mut();
    // SAFETY: every argument is live.
    let _ = unsafe {
        if let Some(options) = create {
            NtCreateKey(
                &raw mut key,
                KEY_ALL_ACCESS,
                &raw const attributes,
                0,
                core::ptr::null(),
                options,
                core::ptr::null_mut(),
            )
        } else {
            NtOpenKey(&raw mut key, KEY_ALL_ACCESS, &raw const attributes)
        }
    };
    key
}

fn close(handle: Handle) {
    // SAFETY: closes a handle its caller is done with.
    let _ = unsafe { NtClose(handle) };
}

/// Call `f` with `name` as a `UNICODE_STRING`.
fn named<R>(name: &str, f: impl FnOnce(*const UnicodeString) -> R) -> R {
    let (mut buffer, length) = wide_buf::<48>(name);
    let name = UnicodeString {
        length: (length * 2) as u16,
        maximum_length: (length * 2) as u16,
        buffer: buffer.as_mut_ptr(),
    };
    f(&raw const name)
}

fn set(path: &str, name: &str, kind: u32, data: &[u8]) {
    let key = key(path, "", true);
    // SAFETY: the name and the data are live.
    let _ = named(name, |name| unsafe {
        NtSetValueKey(key, name, 0, kind, data.as_ptr(), data.len() as u32)
    });
    close(key);
}

/// Set a string value; with `REG_MULTI_SZ`, a list of one string.
fn set_text(path: &str, name: &str, kind: u32, text: &str) {
    let (buffer, length) = wide_buf::<32>(text);
    let mut bytes = [0u8; 64];
    for (to, unit) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(buffer) {
        *to = unit.to_le_bytes();
    }
    let ends = if kind == REG_MULTI_SZ { 2 } else { 1 };
    set(path, name, kind, &bytes[..(length + ends) * 2]);
}

fn unset(path: &str, name: &str) {
    let key = key(path, "", false);
    // SAFETY: the name is live.
    let _ = named(name, |name| unsafe { NtDeleteValueKey(key, name) });
    close(key);
}

/// Write down the text of a value, `none` if it is not there.
fn show(log: &mut Log, label: &str, path: &str, name: &str) {
    let key = key(path, "", false);
    // `KEY_VALUE_PARTIAL_INFORMATION`: title index, type, length, data.
    let mut info = [0u32; 32];
    let mut length = 0u32;
    // SAFETY: the name and the buffer are live.
    let status = named(name, |name| unsafe {
        NtQueryValueKey(
            key,
            name,
            2,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            &raw mut length,
        )
    });
    close(key);
    if status != STATUS_SUCCESS {
        write!(log, " {label}=none").ok();
        return;
    }
    write!(log, " {label}={}:", info[1]).ok();
    for index in 0..(info[2] as usize / 2).min(40) {
        let word = info[3 + index / 2];
        let unit = if index % 2 == 0 { word } else { word >> 16 } as u8;
        write!(log, "{}", if unit == 0 { '.' } else { char::from(unit) }).ok();
    }
}

/// `TEB.CurrentLocale` as a new thread finds it.
static NEW_THREAD: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// Started as a thread of this process by `spawn_and_run`.
unsafe extern "system" fn new_thread(_: *mut c_void) -> u32 {
    // SAFETY: the TEB is this thread's.
    unsafe {
        let locale: u32;
        core::arch::asm!("mov {:e}, gs:[{}]", out(reg) locale, const TEB_CURRENT_LOCALE,
            options(nostack, readonly));
        NEW_THREAD.store(locale, SeqCst);
        let _ = NtTerminateThread(CURRENT_THREAD, 0);
    }
    0
}

/// Write down what every query answers.
fn state(log: &mut Log, label: &str) {
    let ask = |query: &dyn Fn(usize) -> NtStatus| {
        let mut value = UNWRITTEN;
        let status = query((&raw mut value).expose_provenance());
        if status == STATUS_SUCCESS {
            value
        } else {
            status as u32
        }
    };
    // SAFETY: each writes to `ask`'s variable.
    let (system, user, ui, install) = unsafe {
        (
            ask(&|at| NtQueryDefaultLocale(0, at)),
            ask(&|at| NtQueryDefaultLocale(1, at)),
            ask(&|at| NtQueryDefaultUILanguage(at)),
            ask(&|at| NtQueryInstallUILanguage(at)),
        )
    };
    let thread = spawn_and_run(new_thread, 0);
    // SAFETY: a live thread handle.
    let _ = unsafe { NtWaitForSingleObject(thread, 0, core::ptr::null()) };
    close(thread);
    writeln!(
        log,
        "NKT lc.{label} system={system:x} user={user:x} ui={ui:x} install={install:x} thread={:x}",
        NEW_THREAD.load(SeqCst)
    )
    .ok();
}

fn pointers(log: &mut Log) {
    for (name, at) in [("null", 0), ("kernel", KERNEL_ADDRESS)] {
        // SAFETY: the services check their pointers.
        let answers = unsafe {
            [
                NtQueryDefaultLocale(0, at),
                NtQueryDefaultUILanguage(at),
                NtQueryInstallUILanguage(at),
            ]
        };
        writeln!(log, "NKT lc.pointer-{name} {answers:x?}").ok();
    }
    // SAFETY: takes no argument.
    let committed = unsafe { NtIsUILanguageComitted() };
    writeln!(log, "NKT lc.committed {committed:#x}").ok();
}

fn install(log: &mut Log) {
    for tcb in [false, true] {
        privilege(SE_TCB, tcb);
        // SAFETY: plain numbers.
        let answers = [(0x409, 0), (0x409, 1), (0x407, 0), (0, 0), (0x1_0409, 0)]
            .map(|(language, committed)| unsafe { NtFlushInstallUILanguage(language, committed) });
        writeln!(log, "NKT lc.flush tcb={tcb} {answers:x?}").ok();
    }
    state(log, "flushed");
}

/// Set a locale with the service, and have the service read it from the
/// registry value it keeps it in.
fn locale(log: &mut Log, user: u8, path: &str, name: &str, normal: &str) {
    // SAFETY: plain numbers.
    let set_to = |locale| unsafe { NtSetDefaultLocale(user, locale) };
    for value in [0x407, 0x1_0407, 0xFFFF_FFFF] {
        write!(
            log,
            "NKT lc.set user={user} {value:x} ret={:x}",
            set_to(value)
        )
        .ok();
        show(log, "value", path, name);
        writeln!(log).ok();
        state(log, "set");
    }
    for text in [
        "zz",
        "",
        "407",
        " 407",
        "0x407",
        "+407",
        "00010407",
        "040C,x",
        "1234567890",
    ] {
        set_text(path, name, REG_SZ, text);
        writeln!(log, "NKT lc.read user={user} [{text}] ret={:x}", set_to(0)).ok();
        state(log, "read");
    }
    set(path, name, REG_DWORD, &0x40Cu32.to_le_bytes());
    writeln!(log, "NKT lc.read user={user} dword ret={:x}", set_to(0)).ok();
    state(log, "read");
    set_text(path, name, REG_MULTI_SZ, "0410");
    writeln!(log, "NKT lc.read user={user} multi ret={:x}", set_to(0)).ok();
    state(log, "read");
    unset(path, name);
    writeln!(log, "NKT lc.read user={user} none ret={:x}", set_to(0)).ok();
    state(log, "read");
    write!(log, "NKT lc.restore ret={:x}", set_to(0x409)).ok();
    show(log, "value", path, name);
    writeln!(log).ok();
    set_text(path, name, REG_SZ, normal);
}

fn ui_language(log: &mut Log) {
    // SAFETY: plain numbers.
    let set_to = |language| unsafe { NtSetDefaultUILanguage(language) };
    writeln!(
        log,
        "NKT lc.ui-set {:x} {:x} {:x}",
        set_to(0x407),
        set_to(0x409),
        set_to(0x1_0000)
    )
    .ok();
    state(log, "ui");
    let show_all = |log: &mut Log| {
        show(log, "preferred", DESKTOP, "PreferredUILanguages");
        show(log, "pending", DESKTOP, "PreferredUILanguagesPending");
        show(log, "machine", CACHED, "MachinePreferredUILanguages");
        writeln!(log).ok();
    };
    unset(CACHED, "MachinePreferredUILanguages");
    write!(log, "NKT lc.ui-commit {:x}", set_to(0)).ok();
    show_all(log);
    set_text(
        DESKTOP,
        "PreferredUILanguagesPending",
        REG_MULTI_SZ,
        "de-DE",
    );
    write!(log, "NKT lc.ui-commit {:x}", set_to(0)).ok();
    show_all(log);
    unset(DESKTOP, "PreferredUILanguages");
    state(log, "ui-committed");
}

/// The services as a user who may write neither value.
fn refused(log: &mut Log) {
    let mut answers = [0; 5];
    unprivileged(log, |_| {
        // SAFETY: plain numbers.
        answers = unsafe {
            [
                NtSetDefaultLocale(0, 0x407),
                NtSetDefaultLocale(1, 0x407),
                NtSetDefaultLocale(0, 0),
                NtSetDefaultLocale(1, 0),
                NtSetDefaultUILanguage(0),
            ]
        };
    });
    write!(log, "NKT lc.refused {answers:x?}").ok();
    show(log, "system", LANGUAGE, "Default");
    show(log, "user", INTERNATIONAL, "Locale");
    writeln!(log).ok();
    state(log, "refused");
    // SAFETY: plain numbers.
    let _ = unsafe { [NtSetDefaultLocale(0, 0x409), NtSetDefaultLocale(1, 0x409)] };
}

/// `NtSetDefaultUILanguage(0)` with a symbolic link where the user keeps the
/// copy of the machine's languages. The caller may write everything of the
/// user's, but not where the link leads.
fn linked(log: &mut Log) {
    const DACL: u32 = 4;
    /// `SECURITY_DESCRIPTOR` with a null DACL, which lets everybody in.
    #[repr(C)]
    struct Open {
        revision: u16,
        control: u16,
        parts: [usize; 4],
    }
    let open = Open {
        revision: 1,
        control: 4,
        parts: [0; 4],
    };
    let mut before = [0u64; 64];
    let desktop = key(DESKTOP, "", true);
    let mut needed = 0u32;
    // SAFETY: the handle and the buffers are live.
    let opened = unsafe {
        [
            NtQuerySecurityObject(
                desktop,
                DACL,
                (&raw mut before).cast(),
                size_of_val(&before) as u32,
                &raw mut needed,
            ),
            NtSetSecurityObject(desktop, DACL, (&raw const open).cast()),
        ]
    };
    for below in ["MuiCached\\MachineLanguageConfiguration", "MuiCached"] {
        delete(key(DESKTOP, below, false));
    }
    writeln!(log, "NKT lc.link {opened:x?}").ok();
    // SAFETY: a plain number.
    let commit = || unsafe { NtSetDefaultUILanguage(0) };
    let mut refused = 0;
    for target in TARGETS {
        close(key(target, "", true));
        let link = key_with(CACHED, "", Some(REG_OPTION_CREATE_LINK), 0);
        let (to, length) = wide_buf::<96>(target);
        // SAFETY: the name and the text are live.
        let linked = named("SymbolicLinkValue", |name| unsafe {
            NtSetValueKey(
                link,
                name,
                0,
                REG_LINK,
                to.as_ptr().cast(),
                (length * 2) as u32,
            )
        });
        close(link);
        let through = [false, true].map(|create| {
            let key = key(CACHED, "", create);
            let followed = !key.is_null();
            close(key);
            followed
        });
        unprivileged(log, |_| refused = commit());
        write!(
            log,
            "NKT lc.linked {linked:x} through={through:?} refused={refused:x}"
        )
        .ok();
        show(log, "target", target, "MachinePreferredUILanguages");
        write!(log, " allowed={:x}", commit()).ok();
        show(log, "target", target, "MachinePreferredUILanguages");
        writeln!(log).ok();
        delete(key_with(CACHED, "", None, OBJ_OPENLINK));
        delete(key(target, "", false));
    }
    // No key is there now, so that one has to be made.
    unprivileged(log, |_| refused = commit());
    write!(log, "NKT lc.unlinked {refused:x}").ok();
    show(log, "machine", CACHED, "MachinePreferredUILanguages");
    writeln!(log).ok();
    // SAFETY: the handle and what the query wrote are live.
    let _ = unsafe { NtSetSecurityObject(desktop, DACL, (&raw const before).cast()) };
    close(desktop);
}

/// Room for the registry information; the services want it aligned.
#[repr(C, align(8))]
struct Info([u8; 2048]);

fn number(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default()) as usize
}

fn short(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]))
}

/// Write down the installed languages as the service lays them out.
fn languages(log: &mut Log, label: &str) {
    let mut info = Info([0xEE; 2048]);
    let mut size = size_of::<Info>() as u32;
    // SAFETY: the size and the buffer are live, or null.
    let (refresh, status) = unsafe {
        let mut none = 0u32;
        (
            NtGetMUIRegistryInfo(2, (&raw mut none).expose_provenance(), 0),
            NtGetMUIRegistryInfo(
                0,
                (&raw mut size).expose_provenance(),
                (&raw mut info).expose_provenance(),
            ),
        )
    };
    let info = &mut info.0[..(size as usize).min(2048)];
    if refresh != 0 || status != 0 || info.len() < 0x200 {
        writeln!(log, "NKT lc.mui {label} {refresh:x} {status:x} {size}").ok();
        return;
    }
    // The count of refreshes is the boot's, not this test's.
    info[12..16].fill(0);
    let sum = info.iter().fold(0xCBF2_9CE4_8422_2325u64, |sum, &byte| {
        (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
    });
    let table = number(info, 0x18);
    write!(
        log,
        "NKT lc.mui {label} size={size} sum={sum:016x} at={table:x},{:x},{:x},{:x}",
        number(info, 0x20),
        number(info, 0x28),
        number(info, 0x88)
    )
    .ok();
    for entry in 0..short(info, table + 6).min(16) {
        let at = table + 24 + 28 * entry;
        write!(log, " {:x}:{:x}", short(info, at + 4), number(info, at)).ok();
    }
    writeln!(log).ok();
}

fn mui_arguments(log: &mut Log) {
    let mut info = Info([0xEE; 2048]);
    let data = (&raw mut info).expose_provenance();
    for (flags, size, data) in [
        (0, 0, 0),
        (1, 0, 0),
        (4, 0, 0),
        (0x10, 0, 0),
        (3, 0, 0),
        (9, 0, 0),
        (0, 0, data),
        (0, 2048, 0),
        (0, 100, data),
        (0, 2048, KERNEL_ADDRESS),
    ] {
        let mut answer = size;
        // SAFETY: the size is live, and the service checks the buffer.
        let status =
            unsafe { NtGetMUIRegistryInfo(flags, (&raw mut answer).expose_provenance(), data) };
        writeln!(
            log,
            "NKT lc.mui-ask flags={flags:x} size={size} data={} ret={status:x} answer={answer}",
            data != 0
        )
        .ok();
    }
    // SAFETY: the service checks its pointers.
    let bad = unsafe {
        [
            NtGetMUIRegistryInfo(0, 0, 0),
            NtGetMUIRegistryInfo(0, KERNEL_ADDRESS, 0),
        ]
    };
    writeln!(log, "NKT lc.mui-size {bad:x?}").ok();
}

/// Install a language, as far as the registry goes.
fn add(name: &str, lcid: u32, kind: Option<u32>) {
    close(key(LANGUAGES, name, true));
    let (mut path, length) = ([0u8; 128], LANGUAGES.len() + 1 + name.len());
    path[..LANGUAGES.len()].copy_from_slice(LANGUAGES.as_bytes());
    path[LANGUAGES.len()] = b'\\';
    path[LANGUAGES.len() + 1..length].copy_from_slice(name.as_bytes());
    let path = core::str::from_utf8(&path[..length]).unwrap_or_default();
    set(path, "LCID", REG_DWORD, &lcid.to_le_bytes());
    match kind {
        Some(kind) => set(path, "Type", REG_DWORD, &kind.to_le_bytes()),
        None => unset(path, "Type"),
    }
}

fn remove(name: &str) {
    delete(key(LANGUAGES, name, false));
}

/// Delete the key `key` is open to, and close it.
fn delete(key: Handle) {
    // SAFETY: a live key handle or null.
    let _ = unsafe { NtDeleteKey(key) };
    close(key);
}

fn installed(log: &mut Log) {
    languages(log, "en-US");
    for kind in [
        0x11, 0x12, 0x14, 0x31, 0x51, 0x91, 0x92, 0x93, 0x94, 0x101, 0x103, 0x110, 0x111, 0x112,
        0x113, 0x114, 0x115, 0x118, 0x131, 0x151, 0x191, 0x211, 0x311, 0x1111,
    ] {
        add("de-DE", 0x407, Some(kind));
        write!(log, "NKT lc.type {kind:x}: ").ok();
        languages(log, "de-DE");
    }
    remove("de-DE");
    // The name decides what a language is, not the value `LCID`.
    for (name, lcid) in [
        ("DE-de", 0x407),
        ("de-DE", 0x40C),
        ("xx-YY", 0x407),
        ("sr-Latn-RS", 0x241A),
        ("sr-Latn-CS", 0x81A),
        ("ca-ES", 0x403),
        ("ca-ES-valencia", 0x803),
        ("qps-ploc", 0x501),
    ] {
        add(name, lcid, Some(0x111));
        languages(log, name);
        remove(name);
    }
    add("en-US", 0x409, None);
    languages(log, "untyped-en-US");
    remove("en-US");
    languages(log, "no-en-US");
    add("fr-FR", 0x40C, Some(0x111));
    languages(log, "only-fr-FR");
    remove("fr-FR");
    add("de-DE", 0x407, Some(0x111));
    languages(log, "only-de-DE");
    add("en-US", 0x409, Some(0x111));
    // The tables grow.
    let more = [
        ("fr-FR", 0x40C),
        ("it-IT", 0x410),
        ("ja-JP", 0x411),
        ("ko-KR", 0x412),
        ("pl-PL", 0x415),
    ];
    for (name, lcid) in more {
        add(name, lcid, Some(0x111));
        languages(log, name);
    }
    for (name, _) in more {
        remove(name);
    }
    remove("de-DE");
    // A language that covers a part, and one named to cover the rest.
    for (name, lcid, kind) in [
        ("ca-ES", 0x403, 0x114),
        ("eu-ES", 0x42D, 0x114),
        ("de-DE", 0x407, 0x112),
    ] {
        add(name, lcid, Some(kind));
        languages(log, name);
        let (mut path, length) = ([0u8; 128], LANGUAGES.len() + 1 + name.len());
        path[..LANGUAGES.len()].copy_from_slice(LANGUAGES.as_bytes());
        path[LANGUAGES.len()] = b'\\';
        path[LANGUAGES.len() + 1..length].copy_from_slice(name.as_bytes());
        let path = core::str::from_utf8(&path[..length]).unwrap_or_default();
        for base in ["DefaultFallback", "fr-FR", "en-US"] {
            set_text(path, base, REG_SZ, "en-US");
            write!(log, "NKT lc.base {base}: ").ok();
            languages(log, name);
        }
        remove(name);
    }
    languages(log, "restored");
}

pub(super) fn run(log: &mut Log) {
    state(log, "start");
    pointers(log);
    install(log);
    locale(log, 0, LANGUAGE, "Default", "0409");
    locale(log, 1, INTERNATIONAL, "Locale", "00000409");
    ui_language(log);
    refused(log);
    linked(log);
    mui_arguments(log);
    installed(log);
    state(log, "end");
}
