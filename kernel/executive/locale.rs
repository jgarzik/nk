//! The locales and the UI languages of the system and its users.
//!
//! As in Windows, the registry is their home and the kernel answers from
//! what it last read or wrote there: the system locale is one for the
//! machine, a user's is one for the session. [`nk_executive::locale`] reads
//! the values and lays out what `NtGetMUIRegistryInfo` returns.

#![deny(unsafe_code)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::process::session;
use crate::registry;
use crate::syscall::capture::Requestor;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use nk_executive::locale::{self, EN_US, Installed};
use nk_ntabi::status::*;

const LANGUAGE: &str = "Machine\\System\\CurrentControlSet\\Control\\Nls\\Language";
const LANGUAGES: &str = "Machine\\System\\CurrentControlSet\\Control\\MUI\\UILanguages";
const SETTINGS: &str = "Machine\\System\\CurrentControlSet\\Control\\MUI\\Settings";

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

struct Locales {
    system: u32,
    /// The language Windows was installed in, which is also the one its
    /// user interface is in.
    interface: u16,
    /// What `NtGetMUIRegistryInfo` returns, made when it is first asked for.
    info: Option<Arc<[u8]>>,
    /// The times the information was called out of date.
    generation: u32,
}

static LOCALES: SpinLock<Locales> = SpinLock::new(
    Rank::TableLeaf,
    Locales {
        system: EN_US as u32,
        interface: EN_US,
        info: None,
        generation: 1,
    },
);

/// Read the system's locale and its language from the registry.
pub(crate) fn init() {
    let system = read(LANGUAGE, "Default").unwrap_or_else(|_| EN_US.into());
    let install = read(LANGUAGE, "InstallLanguage").map_or(EN_US, low);
    let interface = with_installed(|installed| locale::interface_language(installed, install));
    let mut locales = LOCALES.lock();
    locales.system = system;
    locales.interface = interface;
}

/// The language identifier of a locale.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a locale's language identifier is its low half"
)]
fn low(locale: u32) -> u16 {
    locale as u16
}

/// The system's default locale.
pub(crate) fn system() -> u32 {
    LOCALES.lock().system
}

/// The language identifier of the system's default locale.
pub(crate) fn system_language() -> u16 {
    low(system())
}

/// The language of the system's user interface, which is the one it was
/// installed in.
pub(crate) fn interface_language() -> u16 {
    LOCALES.lock().interface
}

/// The locale of the user of the current process's session: what was last
/// set there, or else what the registry has for the caller.
pub(crate) fn user() -> u32 {
    let Some(session) = session::current_session_ref().or_else(|| session::session_ref(0)) else {
        return system();
    };
    let known = *session.user_locale.lock();
    known.unwrap_or_else(|| {
        let locale = read(&user_key("Control Panel\\International"), "Locale")
            .unwrap_or_else(|_| EN_US.into());
        *session.user_locale.lock().get_or_insert(locale)
    })
}

/// `below` in the calling user's part of the registry.
fn user_key(below: &str) -> String {
    let mut path = registry::current_user_path();
    path.push('\\');
    path.push_str(below);
    path
}

/// The locale that the value `name` of the key at `path` names.
fn read(path: &str, name: &str) -> Result<u32, NtError> {
    match registry::read(path, name)? {
        (REG_SZ, text) => Ok(locale::parse(&units(&text))),
        (REG_DWORD, number) => number
            .first_chunk()
            .map(|&number| u32::from_le_bytes(number))
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL)),
        _ => Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL)),
    }
}

fn units(text: &[u8]) -> Vec<u16> {
    let pairs = text.as_chunks::<2>().0;
    pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect()
}

fn until_nul(mut text: Vec<u16>) -> Vec<u16> {
    let end = text.iter().position(|&unit| unit == 0);
    text.truncate(end.unwrap_or(text.len()));
    text
}

/// `NtSetDefaultLocale`: make `wanted` the locale of the user or of the
/// system, here and in the registry; 0 takes the one the registry has.
pub(super) fn set(rq: &Requestor<'_>, for_user: bool, wanted: u32) -> NtResult {
    let (path, name, digits) = if for_user {
        (user_key("Control Panel\\International"), "Locale", 8)
    } else {
        (LANGUAGE.into(), "Default", 4)
    };
    // Windows asks for the right to write the system's even to read it.
    if wanted != 0 || !for_user {
        may_write(rq, &path)?;
    }
    let locale = if wanted == 0 {
        read(&path, name)?
    } else {
        registry::write(&path, &[(name, REG_SZ, &locale::format(wanted, digits))])?;
        wanted
    };
    if !for_user {
        LOCALES.lock().system = locale;
    } else if let Some(session) = session::current_session_ref().or_else(|| session::session_ref(0))
    {
        *session.user_locale.lock() = Some(locale);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetDefaultUILanguage`. A language is taken without effect, as on
/// Windows 10. 0, which says that the user's profile is in place, makes the
/// languages the user chose last the ones in use, and leaves a copy of the
/// machine's in the profile.
pub(super) fn set_ui_language(rq: &Requestor<'_>, language: u16) -> NtResult {
    if language != 0 {
        return Ok(NtSuccess::SUCCESS);
    }
    let desktop = user_key("Control Panel\\Desktop");
    may_write(rq, &desktop)?;
    if let Ok((kind, chosen)) = registry::read(&desktop, "PreferredUILanguagesPending") {
        registry::write(&desktop, &[("PreferredUILanguages", kind, &chosen)])?;
        registry::delete_value(&desktop, "PreferredUILanguagesPending");
    }
    if let Ok((kind, machine)) = registry::read(SETTINGS, "PreferredUILanguages") {
        registry::write_path(
            &user_key("Control Panel\\Desktop\\MuiCached"),
            &[("MachinePreferredUILanguages", kind, &machine)],
        )?;
    }
    Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))
}

/// Refuse a caller who may not set the values of the key at `path`.
fn may_write(rq: &Requestor<'_>, path: &str) -> Result<(), NtError> {
    const KEY_SET_VALUE: u32 = 2;
    let mut full = String::from("\\Registry\\");
    full.push_str(path);
    registry::open_for_caller(rq, &full, KEY_SET_VALUE, false).map(drop)
}

/// `NtFlushInstallUILanguage`: confirm the language the system is installed
/// in, the only one that can be. The whole of the argument counts.
pub(super) fn confirm(rq: &Requestor<'_>, language: u32) -> NtResult {
    if !rq.has_privilege(nk_security::token::SE_TCB_PRIVILEGE) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    if language != u32::from(interface_language()) {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    Ok(NtSuccess::SUCCESS)
}

/// Run `f` over the languages the registry says are installed.
fn with_installed<R>(f: impl FnOnce(&[Installed<'_>]) -> R) -> R {
    type Language = (Vec<u16>, Option<u32>, Vec<Vec<u16>>, Vec<u16>);
    let languages: Vec<Language> = registry::subkeys(LANGUAGES)
        .into_iter()
        .map(|name| {
            let mut path = String::from(LANGUAGES);
            path.push('\\');
            path.push_str(&name);
            let values = registry::values(&path);
            let kind = values.iter().find_map(|(name, kind, data)| {
                let number = data.first_chunk().map(|&data| u32::from_le_bytes(data))?;
                (*kind == REG_DWORD && name.eq_ignore_ascii_case("Type")).then_some(number)
            });
            let names = values
                .iter()
                .filter(|(_, kind, _)| matches!(*kind, REG_SZ | REG_MULTI_SZ))
                .map(|(name, ..)| name.encode_utf16().collect());
            let default = values.iter().find_map(|(name, kind, data)| {
                (*kind == REG_SZ && name.eq_ignore_ascii_case("DefaultFallback"))
                    .then(|| until_nul(units(data)))
            });
            (
                name.encode_utf16().collect(),
                kind,
                names.collect(),
                default.unwrap_or_default(),
            )
        })
        .collect();
    let installed: Vec<Installed<'_>> = languages
        .iter()
        .map(|(name, kind, values, default)| Installed {
            name,
            kind: *kind,
            values,
            default,
        })
        .collect();
    f(&installed)
}

/// Read the installed languages from the registry again. With `out_of_date`
/// the information also tells processes that what they have of it is old.
pub(super) fn refresh(out_of_date: bool) -> Result<Arc<[u8]>, NtError> {
    let (interface, generation) = {
        let mut locales = LOCALES.lock();
        locales.generation = locales.generation.wrapping_add(out_of_date.into());
        (locales.interface, locales.generation)
    };
    let info = with_installed(|installed| locale::registry_info(installed, interface, generation))
        .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
    let info: Arc<[u8]> = info.into();
    let mut locales = LOCALES.lock();
    // One made since for a later generation stays.
    let old = if locales.generation == generation {
        locales.info.replace(info.clone())
    } else {
        None
    };
    drop(locales);
    drop(old);
    Ok(info)
}

/// What `NtGetMUIRegistryInfo` returns: the installed languages, laid out as
/// every process shares them.
pub(super) fn information() -> Result<Arc<[u8]>, NtError> {
    let known = LOCALES.lock().info.clone();
    known.map_or_else(|| refresh(false), Ok)
}
