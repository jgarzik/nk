//! The locales and the UI languages of the system and its users.
//!
//! As in Windows, the registry is their home and the kernel answers from
//! what it last read or wrote there: the system locale is one for the
//! machine, a user's is one for the session. [`crate::lib::executive::locale`]
//! reads the values and lays out what `NtGetMUIRegistryInfo` returns.

#![deny(unsafe_code)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::executive::locale::{self, EN_US, InfoError, Installed, NlsIndex};
use crate::process::session;
use crate::registry::{self, CallerKey, KEY_QUERY_VALUE, KEY_SET_VALUE};
use crate::rt::TryArc;
use crate::syscall::capture::Requestor;
use alloc::string::String;
use alloc::vec::Vec;
use nk_ntabi::status::*;

const LANGUAGE: &str = "Machine\\System\\CurrentControlSet\\Control\\Nls\\Language";
const LANGUAGES: &str = "Machine\\System\\CurrentControlSet\\Control\\MUI\\UILanguages";
/// Below the user's part of the registry, which the user may change at will,
/// symbolic links included: these are only opened as a [`CallerKey`].
const INTERNATIONAL: &str = "Control Panel\\International";
const DESKTOP: &str = "Control Panel\\Desktop";
const CACHED: &str = "Control Panel\\Desktop\\MuiCached";
const SETTINGS: &str = "Machine\\System\\CurrentControlSet\\Control\\MUI\\Settings";

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

pub(crate) struct Locales {
    system: u32,
    /// The language Windows was installed in, which is also the one its
    /// user interface is in.
    interface: u16,
    /// What `NtGetMUIRegistryInfo` returns, made when it is first asked for.
    pub(crate) info: Option<TryArc<Vec<u8>>>,
    /// Locale lookup table parsed from `\SystemRoot\System32\locale.nls` once
    /// that file is loaded.
    pub(crate) nls: Option<TryArc<NlsIndex>>,
    /// The times the information was called out of date.
    generation: u32,
    /// Monotonic ticket assigned when a `refresh` begins reading the registry,
    /// so overlapping refreshes publish in start order and an older slow
    /// refresh cannot block a newer one.
    next_refresh_ticket: u64,
    /// Ticket of the `refresh` whose buffer is currently cached.
    published_ticket: u64,
    /// Monotonic counter bumped whenever `nls` is installed (`register_nls`),
    /// so an in-flight pre-NLS refresh cannot overwrite the post-NLS cache.
    nls_epoch: u64,
}

pub(crate) static LOCALES: SpinLock<Locales> = SpinLock::new(
    Rank::TableLeaf,
    Locales {
        system: EN_US as u32,
        interface: EN_US,
        info: None,
        nls: None,
        generation: 1,
        next_refresh_ticket: 0,
        published_ticket: 0,
        nls_epoch: 1,
    },
);

/// Parse and cache the locale-name index from `\SystemRoot\System32\locale.nls`
/// so `NtGetMUIRegistryInfo` resolves neutral and regional locale names.
///
/// Returns `Err(STATUS_INSUFFICIENT_RESOURCES)` on OOM so callers do not cache
/// the `locale.nls` section permanently without registering the index.
pub(crate) fn register_nls(blob: &[u8]) -> Result<(), NtError> {
    if LOCALES.lock().nls.is_some() {
        return Ok(());
    }
    let index = match NlsIndex::try_parse(blob) {
        Ok(Some(index)) => index,
        Ok(None) => return Ok(()),
        Err(_) => return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
    };
    let shared = TryArc::try_new(index)?;
    let stale = {
        let mut locales = LOCALES.lock();
        if locales.nls.is_none() {
            locales.nls = Some(shared);
            locales.nls_epoch = locales.nls_epoch.wrapping_add(1);
            locales.info.take()
        } else {
            None
        }
    };
    drop(stale);
    Ok(())
}

/// Read the system's locale and its language from the registry.
pub(crate) fn init() {
    let system = registry::read(LANGUAGE, "Default")
        .and_then(locale_in)
        .unwrap_or_else(|_| EN_US.into());
    let install = registry::read(LANGUAGE, "InstallLanguage")
        .and_then(locale_in)
        .map_or(EN_US, low);
    let interface = with_installed(|installed| Ok(locale::interface_language(installed, install)))
        .unwrap_or(EN_US);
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
/// set there, or else what the registry has for the process's own user.
///
/// Only caches a value that was actually read from the registry once
/// `NtInitializeRegistry` has loaded the hives, so early boot queries (before
/// the DEFAULT hive is mounted) and failed reads never pin the session to
/// `en-US`, and an impersonating thread cannot pollute the session's locale.
pub(crate) fn user() -> u32 {
    let Some(session) = session::current_session_ref().or_else(|| session::session_ref(0)) else {
        return system();
    };
    if let Some(known) = *session.user_locale.lock() {
        return known;
    }
    let read = process_user_key(INTERNATIONAL)
        .and_then(|path| CallerKey::open_as_process(&path, KEY_QUERY_VALUE, false))
        .and_then(|key| key.read("Locale"))
        .and_then(locale_in);
    match read {
        Ok(locale) => {
            if registry::is_initialized() {
                *session.user_locale.lock().get_or_insert(locale)
            } else {
                locale
            }
        }
        Err(_) => EN_US.into(),
    }
}

/// `below` in the calling process's own user registry hive (ignoring thread
/// impersonation).
fn process_user_key(below: &str) -> Result<String, NtError> {
    let base = registry::try_process_user_path()?;
    crate::rt::try_join_str(&base, "\\", below)
}

/// `below` in the calling user's part of the registry.
fn user_key(below: &str) -> Result<String, NtError> {
    let base = registry::try_current_user_path()?;
    crate::rt::try_join_str(&base, "\\", below)
}

/// The locale that a registry value names.
fn locale_in(value: (u32, Vec<u8>)) -> Result<u32, NtError> {
    match value {
        (REG_SZ, text) => Ok(locale::parse(&units(&text)?)),
        (REG_DWORD, number) => number
            .first_chunk()
            .map(|&number| u32::from_le_bytes(number))
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL)),
        _ => Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL)),
    }
}

fn units(text: &[u8]) -> Result<Vec<u16>, NtError> {
    let pairs = text.as_chunks::<2>().0;
    let mut out = crate::rt::try_vec_with_capacity(pairs.len())?;
    for &pair in pairs {
        out.push(u16::from_le_bytes(pair));
    }
    Ok(out)
}

fn encode_utf16(text: &str) -> Result<Vec<u16>, NtError> {
    let mut out = crate::rt::try_vec_with_capacity(text.len())?;
    for unit in text.encode_utf16() {
        crate::rt::try_push(&mut out, unit)?;
    }
    Ok(out)
}

fn until_nul(mut text: Vec<u16>) -> Vec<u16> {
    let end = text.iter().position(|&unit| unit == 0);
    text.truncate(end.unwrap_or(text.len()));
    text
}

/// `NtSetDefaultLocale`: make `wanted` the locale of the user or of the
/// system, here and in the registry; 0 takes the one the registry has.
pub(super) fn set(for_user: bool, wanted: u32) -> NtResult {
    let (user_path, name, digits) = if for_user {
        (Some(user_key(INTERNATIONAL)?), "Locale", 8)
    } else {
        (None, "Default", 4)
    };
    let path = user_path.as_deref().unwrap_or(LANGUAGE);
    let access = match (wanted, for_user) {
        (0, true) => KEY_QUERY_VALUE,
        // Windows asks for the right to write the system's even to read it.
        (0, false) => KEY_QUERY_VALUE | KEY_SET_VALUE,
        _ => KEY_SET_VALUE,
    };
    let key = CallerKey::open(path, access, false)?;
    let locale = if wanted == 0 {
        key.read(name).and_then(locale_in)?
    } else {
        let (buf, len) = locale::format_buf(wanted, digits);
        key.write(name, REG_SZ, &buf[..len])?;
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
pub(super) fn set_ui_language(language: u16) -> NtResult {
    const PENDING: &str = "PreferredUILanguagesPending";
    if language != 0 {
        return Ok(NtSuccess::SUCCESS);
    }
    let desktop = CallerKey::open(&user_key(DESKTOP)?, KEY_QUERY_VALUE | KEY_SET_VALUE, false)?;
    if let Ok((kind, chosen)) = desktop.read(PENDING) {
        desktop.write("PreferredUILanguages", kind, &chosen)?;
        desktop.delete_value(PENDING)?;
    }
    if let Ok((kind, machine)) = registry::read(SETTINGS, "PreferredUILanguages") {
        CallerKey::open(&user_key(CACHED)?, KEY_SET_VALUE, true)?.write(
            "MachinePreferredUILanguages",
            kind,
            &machine,
        )?;
    }
    Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))
}

/// `NtFlushInstallUILanguage`: confirm the language the system is installed
/// in, the only one that can be. The whole of the argument counts.
pub(super) fn confirm(rq: &Requestor<'_>, language: u32) -> NtResult {
    if !rq.has_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    if language != u32::from(interface_language()) {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    Ok(NtSuccess::SUCCESS)
}

/// Run `f` over the languages the registry says are installed.
fn with_installed<R>(f: impl FnOnce(&[Installed<'_>]) -> Result<R, NtError>) -> Result<R, NtError> {
    type Language = (Vec<u16>, Option<u32>, Vec<Vec<u16>>, Vec<u16>);
    let subkeys = registry::try_subkeys(LANGUAGES)?;
    let mut languages: Vec<Language> = crate::rt::try_vec_with_capacity(subkeys.len())?;
    for name in subkeys {
        let path = crate::rt::try_join_str(LANGUAGES, "\\", &name)?;
        let values = registry::try_values(&path)?;
        let kind = values.iter().find_map(|(name, kind, data)| {
            let number = data.first_chunk().map(|&data| u32::from_le_bytes(data))?;
            (*kind == REG_DWORD && name.eq_ignore_ascii_case("Type")).then_some(number)
        });
        let mut names = Vec::new();
        let mut default = None;
        for (val_name, val_kind, data) in &values {
            if matches!(*val_kind, REG_SZ | REG_MULTI_SZ) {
                crate::rt::try_push(&mut names, encode_utf16(val_name)?)?;
            }
            if default.is_none()
                && *val_kind == REG_SZ
                && val_name.eq_ignore_ascii_case("DefaultFallback")
            {
                default = Some(until_nul(units(data)?));
            }
        }
        languages.push((
            encode_utf16(&name)?,
            kind,
            names,
            default.unwrap_or_default(),
        ));
    }
    let mut installed: Vec<Installed<'_>> = crate::rt::try_vec_with_capacity(languages.len())?;
    for (name, kind, values, default) in &languages {
        installed.push(Installed {
            name,
            kind: *kind,
            values,
            default,
        });
    }
    f(&installed)
}

/// Advance the MUI generation (`NtGetMUIRegistryInfo` flag 8 without flag 2)
/// without re-reading the registry, matching Windows 10 19045.2006.
pub(super) fn mark_out_of_date() -> NtResult {
    let (existing, generation, snap_ticket, snap_nls) = {
        let mut locales = LOCALES.lock();
        locales.generation = locales.generation.wrapping_add(1);
        (
            locales.info.clone(),
            locales.generation,
            locales.published_ticket,
            locales.nls_epoch,
        )
    };
    if let Some(existing) = existing {
        let updated = crate::rt::try_clone_slice(&existing).and_then(|mut copy| {
            locale::set_generation(&mut copy, generation);
            TryArc::try_new(copy)
        });
        match updated {
            Ok(updated) => {
                let old = {
                    let mut locales = LOCALES.lock();
                    if locales.generation == generation
                        && locales.published_ticket == snap_ticket
                        && locales.nls_epoch == snap_nls
                    {
                        locales.info.replace(updated)
                    } else {
                        None
                    }
                };
                drop(old);
            }
            Err(err) => {
                // Drop the stale cached buffer outside the lock so subsequent
                // calls rebuild with the new generation instead of serving the old one.
                let stale = {
                    let mut locales = LOCALES.lock();
                    if locales.generation == generation
                        && locales.published_ticket == snap_ticket
                        && locales.nls_epoch == snap_nls
                    {
                        locales.info.take()
                    } else {
                        None
                    }
                };
                drop(stale);
                return Err(err);
            }
        }
    }
    Ok(NtSuccess::SUCCESS)
}

/// Read the installed languages from the registry again. With `out_of_date`
/// the information also tells processes that what they have of it is old.
pub(super) fn refresh(out_of_date: bool) -> Result<TryArc<Vec<u8>>, NtError> {
    let (interface, generation, nls, ticket, nls_epoch) = {
        let mut locales = LOCALES.lock();
        locales.generation = locales.generation.wrapping_add(out_of_date.into());
        locales.next_refresh_ticket = locales.next_refresh_ticket.wrapping_add(1);
        (
            locales.interface,
            locales.generation,
            locales.nls.clone(),
            locales.next_refresh_ticket,
            locales.nls_epoch,
        )
    };
    let info = with_installed(|installed| {
        locale::registry_info_with_nls(installed, interface, generation, nls.as_deref()).map_err(
            |err| match err {
                InfoError::NoMemory => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
                InfoError::Overflow => nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL),
            },
        )
    })?;
    let mut info = TryArc::try_new(info)?;
    let mut locales = LOCALES.lock();
    // Publish only if the NLS index has not changed since we started reading
    // and no refresh that started after us has already published. If a
    // concurrent flag-8 `mark_out_of_date` advanced `generation` in the
    // meantime, stamp the latest generation into our buffer before publishing.
    let old = if locales.nls_epoch == nls_epoch && ticket > locales.published_ticket {
        if locales.generation != generation
            && let Some(buf) = TryArc::get_mut(&mut info)
        {
            locale::set_generation(buf, locales.generation);
        }
        locales.published_ticket = ticket;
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
pub(super) fn information() -> Result<TryArc<Vec<u8>>, NtError> {
    let known = LOCALES.lock().info.clone();
    known.map_or_else(|| refresh(false), Ok)
}
