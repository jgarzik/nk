//! Locales and UI languages: how Windows reads and writes the registry
//! values that name them, and the table `NtGetMUIRegistryInfo` answers with.
//!
//! What is here was measured on Windows 10 19045 (`oracle/user/nkt-locale.txt`
//! is the record). The locale names and their identifiers are those of
//! [MS-LCID](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lcid/).

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

/// Why [`registry_info`] could not build its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoError {
    /// More languages or characters than the table's integer fields hold.
    Overflow,
    /// Pool memory ran out while building the table.
    NoMemory,
}

impl From<TryReserveError> for InfoError {
    fn from(_: TryReserveError) -> Self {
        Self::NoMemory
    }
}

/// US English, the language of a system whose registry names no other.
pub const EN_US: u16 = 0x0409;

/// The locale a registry string stands for: its leading hexadecimal digits,
/// of which the last eight count. A string with none is locale 0.
pub fn parse(text: &[u16]) -> u32 {
    text.iter()
        .map_while(|&unit| char::from_u32(u32::from(unit))?.to_digit(16))
        .fold(0, |value, digit| value << 4 | digit)
}

/// `value` as `digits` (at most 8) capital hexadecimal digits with a NUL
/// terminator in UTF-16, written into a stack buffer: how a locale is
/// written to the registry without heap allocation.
pub fn format_buf(value: u32, digits: usize) -> ([u8; 18], usize) {
    let digits = digits.min(8);
    let mut buf = [0u8; 18];
    for (idx, place) in (0..digits).rev().enumerate() {
        let digit = (value >> (4 * place)) & 0xF;
        buf[idx * 2] = b"0123456789ABCDEF"[digit as usize];
    }
    (buf, (digits + 1) * 2)
}

/// `value` as `digits` capital hexadecimal digits with a terminator, in
/// UTF-16: how a locale is written to the registry.
pub fn format(value: u32, digits: usize) -> Vec<u8> {
    let digit = |place: usize| {
        let digit = value >> (4 * place) & 0xF;
        b"0123456789ABCDEF"[digit as usize]
    };
    let mut text: Vec<u8> = (0..digits).rev().flat_map(|at| [digit(at), 0]).collect();
    text.extend([0, 0]);
    text
}

/// The languages Windows can be displayed in whole, as the table of
/// `NtGetMUIRegistryInfo` lists them, whatever is installed.
const WHOLE: [(&str, u16); 60] = [
    ("en-US", EN_US),
    ("en-AU", 0x0C09),
    ("en-CA", 0x1009),
    ("en-GB", 0x0809),
    ("en-HK", 0x3C09),
    ("en-IE", 0x1809),
    ("en-NZ", 0x1409),
    ("en-SG", 0x4809),
    ("ar-SA", 0x0401),
    ("pt-BR", 0x0416),
    ("zh-TW", 0x0404),
    ("zh-CN", 0x0804),
    ("zh-HK", 0x0C04),
    ("zh-SG", 0x1004),
    ("cs-CZ", 0x0405),
    ("da-DK", 0x0406),
    ("el-GR", 0x0408),
    ("es-AR", 0x2C0A),
    ("es-CL", 0x340A),
    ("es-CO", 0x240A),
    ("es-ES", 0x0C0A),
    ("es-MX", 0x080A),
    ("es-US", 0x540A),
    ("fi-FI", 0x040B),
    ("fr-BE", 0x080C),
    ("fr-CA", 0x0C0C),
    ("fr-CH", 0x100C),
    ("fr-FR", 0x040C),
    ("de-AT", 0x0C07),
    ("de-CH", 0x0807),
    ("de-DE", 0x0407),
    ("he-IL", 0x040D),
    ("hu-HU", 0x040E),
    ("it-IT", 0x0410),
    ("ja-JP", 0x0411),
    ("ko-KR", 0x0412),
    ("nl-BE", 0x0813),
    ("nl-NL", 0x0413),
    ("nb-NO", 0x0414),
    ("pl-PL", 0x0415),
    ("pt-PT", 0x0816),
    ("ru-RU", 0x0419),
    ("sv-SE", 0x041D),
    ("tr-TR", 0x041F),
    ("bg-BG", 0x0402),
    ("hr-HR", 0x041A),
    ("et-EE", 0x0425),
    ("lv-LV", 0x0426),
    ("lt-LT", 0x0427),
    ("ro-RO", 0x0418),
    ("sr-Latn-CS", 0x081A),
    ("sr-Latn-RS", 0x241A),
    ("sk-SK", 0x041B),
    ("sl-SI", 0x0424),
    ("th-TH", 0x041E),
    ("uk-UA", 0x0422),
    ("fy-NL", 0x0462),
    ("qps-ploc", 0x0501),
    ("qps-plocm", 0x09FF),
    ("qps-Latn-x-sh", 0x0901),
];

/// The languages Windows 10 is offered in as language interface packs,
/// which cover part of it and lean on another language for the rest. Of the
/// names that are neither here nor in [`WHOLE`] NK knows no identifier.
const PARTIAL: [(&str, u16); 68] = [
    ("af-ZA", 0x0436),
    ("am-ET", 0x045E),
    ("as-IN", 0x044D),
    ("az-Latn-AZ", 0x042C),
    ("be-BY", 0x0423),
    ("bn-BD", 0x0845),
    ("bn-IN", 0x0445),
    ("bs-Latn-BA", 0x141A),
    ("ca-ES", 0x0403),
    ("ca-ES-valencia", 0x0803),
    ("chr-Cher-US", 0x045C),
    ("cy-GB", 0x0452),
    ("eu-ES", 0x042D),
    ("fa-IR", 0x0429),
    ("fil-PH", 0x0464),
    ("ga-IE", 0x083C),
    ("gd-GB", 0x0491),
    ("gl-ES", 0x0456),
    ("gu-IN", 0x0447),
    ("ha-Latn-NG", 0x0468),
    ("hi-IN", 0x0439),
    ("hy-AM", 0x042B),
    ("id-ID", 0x0421),
    ("ig-NG", 0x0470),
    ("is-IS", 0x040F),
    ("ka-GE", 0x0437),
    ("kk-KZ", 0x043F),
    ("km-KH", 0x0453),
    ("kn-IN", 0x044B),
    ("kok-IN", 0x0457),
    ("ku-Arab-IQ", 0x0492),
    ("ky-KG", 0x0440),
    ("lb-LU", 0x046E),
    ("lo-LA", 0x0454),
    ("mi-NZ", 0x0481),
    ("mk-MK", 0x042F),
    ("ml-IN", 0x044C),
    ("mn-MN", 0x0450),
    ("mr-IN", 0x044E),
    ("ms-MY", 0x043E),
    ("mt-MT", 0x043A),
    ("ne-NP", 0x0461),
    ("nn-NO", 0x0814),
    ("nso-ZA", 0x046C),
    ("or-IN", 0x0448),
    ("pa-Arab-PK", 0x0846),
    ("pa-IN", 0x0446),
    ("prs-AF", 0x048C),
    ("quz-PE", 0x0C6B),
    ("rw-RW", 0x0487),
    ("sd-Arab-PK", 0x0859),
    ("si-LK", 0x045B),
    ("sq-AL", 0x041C),
    ("sr-Cyrl-BA", 0x1C1A),
    ("sr-Cyrl-RS", 0x281A),
    ("sw-KE", 0x0441),
    ("ta-IN", 0x0449),
    ("te-IN", 0x044A),
    ("ti-ET", 0x0473),
    ("tk-TM", 0x0442),
    ("tn-ZA", 0x0432),
    ("tt-RU", 0x0444),
    ("ug-CN", 0x0480),
    ("ur-PK", 0x0420),
    ("vi-VN", 0x042A),
    ("wo-SN", 0x0488),
    ("xh-ZA", 0x0434),
    ("zu-ZA", 0x0435),
];

/// The bits of an installed language's `Type` value.
pub mod kind {
    /// The language covers Windows whole, in part, or is an interface pack:
    /// exactly one of the three.
    pub const FULL: u32 = 0x1;
    pub const PART: u32 = 0x2;
    pub const INTERFACE: u32 = 0x4;
    pub const COVERAGE: u32 = 0xF;
    /// Its files are in directories named for the language.
    pub const BY_NAME: u32 = 0x10;
    /// The two kinds of `.mui` files, at most one: the second is Windows
    /// Vista's and later's, the first is taken when none is given.
    pub const OLDER: u32 = 0x80;
    pub const NEWER: u32 = 0x100;
    /// Not combined with a partial coverage.
    pub const BIT_9: u32 = 0x200;
    /// Not combined with [`FULL`]; set in the answer for a language that
    /// does not cover Windows whole and names no installed one that does.
    pub const NO_BASE: u32 = 0x1000;
    /// Passed through.
    pub const BIT_14: u32 = 0x4000;
    /// Set in the answer for each language, and for each that has a `Type`.
    pub const LISTED: u32 = 0x20;
    pub const TYPED: u32 = 0x800;
}

/// An installed language as the registry has it: a subkey of
/// `Control\MUI\UILanguages`.
pub struct Installed<'a> {
    /// The key's name.
    pub name: &'a [u16],
    /// Its `Type` value, if there is one.
    pub kind: Option<u32>,
    /// The names of its string values: one that is a language's name says
    /// that this language leans on that one, whatever the string.
    pub values: &'a [Vec<u16>],
    /// The string of its `DefaultFallback` value: of the languages it leans
    /// on, the one that comes first.
    pub default: &'a [u16],
}

fn same(units: &[u16], name: &str) -> bool {
    units.len() == name.len()
        && units
            .iter()
            .zip(name.bytes())
            .all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|u| u.eq_ignore_ascii_case(&byte)))
}

fn known(name: &[u16], among: &[(&str, u16)]) -> Option<u16> {
    let (_, language) = among.iter().find(|(known, _)| same(name, known))?;
    Some(*language)
}

/// Compact `(lowercase UTF-16 name -> LCID)` lookup table parsed from
/// `\SystemRoot\System32\locale.nls`, covering every Windows locale name
/// (including neutral and regional locales outside [`WHOLE`] and [`PARTIAL`]).
pub struct NlsIndex {
    names: Vec<u16>,
    entries: Vec<(u32, u16, u16)>,
}

impl NlsIndex {
    /// Parse a Windows 10 `locale.nls` binary into a compact lookup table.
    ///
    /// Returns `Ok(None)` if `blob` is not a recognized `locale.nls` image, or
    /// `Err(TryReserveError)` on allocation failure.
    pub fn try_parse(blob: &[u8]) -> Result<Option<Self>, TryReserveError> {
        const LOCALE_CUSTOM_UNSPECIFIED: u16 = 0x1000;
        let read_u16 = |at: usize| -> Option<u16> {
            let end = at.checked_add(2)?;
            let chunk = blob.get(at..end)?;
            Some(u16::from_le_bytes([chunk[0], chunk[1]]))
        };
        let read_u32 = |at: usize| -> Option<u32> {
            let end = at.checked_add(4)?;
            let chunk = blob.get(at..end)?;
            Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        };
        let Some(hdr_size) = read_u32(0) else {
            return Ok(None);
        };
        if hdr_size != 0x20 {
            return Ok(None);
        }
        let Some(base) = read_u32(0x10).map(|v| v as usize) else {
            return Ok(None);
        };
        if base.checked_add(0x0C).and_then(read_u32) != Some(0x5344_534E) {
            return Ok(None);
        }
        let Some(num_locales) = base.checked_add(0x20).and_then(read_u16).map(usize::from) else {
            return Ok(None);
        };
        let Some(rec_size) = base.checked_add(0x22).and_then(read_u16).map(usize::from) else {
            return Ok(None);
        };
        if rec_size < 12 {
            return Ok(None);
        }
        let Some(loc_off) = base
            .checked_add(0x24)
            .and_then(read_u32)
            .map(|v| v as usize)
        else {
            return Ok(None);
        };
        let Some(str_off) = base
            .checked_add(0x40)
            .and_then(read_u32)
            .map(|v| v as usize)
        else {
            return Ok(None);
        };
        let Some(loc_start) = base.checked_add(loc_off) else {
            return Ok(None);
        };
        let Some(str_start) = base.checked_add(str_off) else {
            return Ok(None);
        };

        let mut names = Vec::new();
        let mut entries = Vec::new();
        entries.try_reserve(num_locales)?;
        for i in 0..num_locales {
            let Some(rec) = i
                .checked_mul(rec_size)
                .and_then(|off| loc_start.checked_add(off))
            else {
                break;
            };
            let Some(name_words) = read_u32(rec).map(|v| v as usize) else {
                break;
            };
            let Some(lcid) = rec.checked_add(8).and_then(read_u16) else {
                break;
            };
            if lcid == 0 || lcid == LOCALE_CUSTOM_UNSPECIFIED {
                continue;
            }
            let Some(p) = name_words
                .checked_mul(2)
                .and_then(|off| str_start.checked_add(off))
            else {
                continue;
            };
            let Some(len) = read_u16(p).map(usize::from) else {
                continue;
            };
            if len == 0 || len > 128 {
                continue;
            }
            let Some(raw) = p
                .checked_add(2)
                .and_then(|start| {
                    len.checked_mul(2)
                        .and_then(|bytes| start.checked_add(bytes))
                        .map(|end| (start, end))
                })
                .and_then(|(start, end)| blob.get(start..end))
            else {
                continue;
            };
            let Ok(offset) = u32::try_from(names.len()) else {
                break;
            };
            let Ok(len_u16) = u16::try_from(len) else {
                continue;
            };
            names.try_reserve(len)?;
            for pair in raw.as_chunks::<2>().0 {
                let unit = u16::from_le_bytes(*pair);
                let lowered =
                    u8::try_from(unit).map_or(unit, |b| u16::from(b.to_ascii_lowercase()));
                names.push(lowered);
            }
            entries.try_reserve(1)?;
            entries.push((offset, len_u16, lcid));
        }
        Ok(Some(Self { names, entries }))
    }

    /// Look up `name` (case-insensitive UTF-16) and return its LCID.
    pub fn lookup(&self, name: &[u16]) -> Option<u16> {
        let len = u16::try_from(name.len()).ok()?;
        let lower = |&u: &u16| u8::try_from(u).map_or(u, |b| u16::from(b.to_ascii_lowercase()));
        for &(off, entry_len, lcid) in &self.entries {
            if entry_len != len {
                continue;
            }
            let slice = &self.names[off as usize..off as usize + usize::from(entry_len)];
            if slice.iter().copied().eq(name.iter().map(lower)) {
                return Some(lcid);
            }
        }
        None
    }

    /// Heap `(blocks, bytes)` owned by this index (for kernel leak accounting).
    pub fn storage(&self) -> (usize, usize) {
        let blocks =
            usize::from(self.names.capacity() != 0) + usize::from(self.entries.capacity() != 0);
        let bytes = self.names.capacity() * core::mem::size_of::<u16>()
            + self.entries.capacity() * core::mem::size_of::<(u32, u16, u16)>();
        (blocks, bytes)
    }
}

/// Update the generation field (`0x0C..0x10`) in a built MUI info buffer.
pub fn set_generation(info: &mut [u8], generation: u32) {
    if let Some(slot) = info.get_mut(0x0C..0x10) {
        slot.copy_from_slice(&generation.to_le_bytes());
    }
}

/// The identifier of the language called `name`, checking [`WHOLE`],
/// [`PARTIAL`], and optionally `nls` (`locale.nls`).
fn identifier(name: &[u16], nls: Option<&NlsIndex>) -> Option<u16> {
    known(name, &WHOLE)
        .or_else(|| known(name, &PARTIAL))
        .or_else(|| nls.and_then(|index| index.lookup(name)))
}

/// The flags a `Type` value gives a language, or `None` if Windows takes no
/// notice of a language with that value.
fn flags(kind: u32) -> Option<u32> {
    let coverage = kind & kind::COVERAGE;
    let whole = coverage == kind::FULL;
    let files = match kind & (kind::OLDER | kind::NEWER) {
        0 => kind::OLDER,
        both if both == kind::OLDER | kind::NEWER => return None,
        one => one,
    };
    let refused = !matches!(coverage, kind::FULL | kind::PART | kind::INTERFACE)
        || kind & kind::BY_NAME == 0
        || kind & kind::BIT_9 != 0 && !whole
        || kind & kind::NO_BASE != 0 && whole;
    (!refused).then_some(
        coverage | kind::BY_NAME | files | kind & kind::BIT_14 | kind::LISTED | kind::TYPED,
    )
}

/// A row of the language table.
struct Row {
    flags: u32,
    language: u16,
    /// The number of its name in the string table, whose first is empty.
    name: u16,
    bases: Vec<Base>,
}

/// A language that another leans on.
enum Base {
    /// Its row, if it is installed.
    Row(u16),
    /// Its identifier, if it is not.
    Language(u16),
}

/// The offset of the language table, which follows the header.
const LANGUAGES: usize = 0xA8;
const ROW: usize = 28;
/// The bases a row has room for.
const BASES: usize = 8;
const TABLE_HEADER: usize = 24;
const STRINGS_HEADER: usize = 32;

/// The rows and the names of the languages in `installed`, a system
/// installed in `install` having that one whatever the registry says.
fn try_rows(
    installed: &[Installed<'_>],
    install: u16,
    nls: Option<&NlsIndex>,
) -> Result<(Vec<Row>, Vec<Vec<u16>>), TryReserveError> {
    let mut rows: Vec<Row> = Vec::new();
    let mut names: Vec<Vec<u16>> = Vec::new();
    for language in installed {
        let whole = known(language.name, &WHOLE).is_some();
        let Some(number) = identifier(language.name, nls) else {
            continue;
        };
        let Some(flags) = language.kind.and_then(flags) else {
            continue;
        };
        let name = try_number_in(&mut names, language.name)?;
        // An interface pack for a language offered whole, or a non-interface
        // pack for any other language (LIP or `locale.nls` locale), leaves
        // only its name in the string table.
        let is_interface = flags & kind::INTERFACE != 0;
        if is_interface == whole {
            continue;
        }
        let mut bases = Vec::new();
        if is_interface {
            let default = |value: &&Vec<u16>| same_units(value, language.default);
            let first = language.values.iter().filter(default);
            let others = language.values.iter().filter(|value| !default(value));
            for value in first.chain(others) {
                if let Some(base) = identifier(value, nls)
                    && bases.len() < BASES
                {
                    try_number_in(&mut names, value)?;
                    bases.try_reserve(1)?;
                    bases.push(Base::Language(base));
                }
            }
        }
        rows.try_reserve(1)?;
        rows.push(Row {
            flags,
            language: number,
            name,
            bases,
        });
    }
    if !rows.iter().any(|row| row.language == install)
        && let Some((name, _)) = WHOLE.iter().find(|(_, language)| *language == install)
    {
        let mut units = Vec::new();
        units.try_reserve_exact(name.len())?;
        for unit in name.encode_utf16() {
            units.try_reserve(1)?;
            units.push(unit);
        }
        let name_idx = try_number_in(&mut names, &units)?;
        rows.try_reserve(1)?;
        rows.push(Row {
            flags: kind::FULL | kind::BY_NAME | kind::LISTED,
            language: install,
            name: name_idx,
            bases: Vec::new(),
        });
    }
    let mut listed = Vec::new();
    listed.try_reserve_exact(rows.len())?;
    for row in &rows {
        listed.push(row.language);
    }
    for row in &mut rows {
        let itself = row.language;
        let mut installed = false;
        for base in &mut row.bases {
            if let Base::Language(language) = *base
                && language != itself
                && let Some(at) = listed.iter().position(|&listed| listed == language)
            {
                *base = Base::Row(number_of(at));
                installed = true;
            }
        }
        if row.flags & kind::FULL == 0 && !installed {
            row.flags |= kind::NO_BASE;
        }
    }
    Ok((rows, names))
}

/// The number of `name` among `names`, where it is put if it is new.
fn try_number_in(names: &mut Vec<Vec<u16>>, name: &[u16]) -> Result<u16, TryReserveError> {
    if let Some(at) = names.iter().position(|known| same_units(known, name)) {
        return Ok(number_of(at + 1));
    }
    let mut copy = Vec::new();
    copy.try_reserve_exact(name.len())?;
    copy.extend_from_slice(name);
    names.try_reserve(1)?;
    names.push(copy);
    Ok(number_of(names.len()))
}

fn same_units(a: &[u16], b: &[u16]) -> bool {
    let lower = |&unit: &u16| u8::try_from(unit).map_or(unit, |u| u.to_ascii_lowercase().into());
    a.iter().map(lower).eq(b.iter().map(lower))
}

/// A count of languages, of which a registry never has 65536: more would be
/// numbered 65535.
fn number_of(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}

/// `install` if it is among the languages of `installed`, else US English:
/// the language of the system's own user interface.
pub fn interface_language(installed: &[Installed<'_>], install: u16) -> u16 {
    let Ok((rows, _)) = try_rows(installed, 0, None) else {
        return EN_US;
    };
    if rows.iter().any(|row| row.language == install) {
        install
    } else {
        EN_US
    }
}

/// What `NtGetMUIRegistryInfo` returns for the languages of `installed` on a
/// system whose interface is in `install`, the information having been made
/// `generation` times.
pub fn registry_info(
    installed: &[Installed<'_>],
    install: u16,
    generation: u32,
) -> Result<Vec<u8>, InfoError> {
    registry_info_with_nls(installed, install, generation, None)
}

/// As [`registry_info`], also resolving neutral and regional locale names from
/// `nls` (`locale.nls`).
pub fn registry_info_with_nls(
    installed: &[Installed<'_>],
    install: u16,
    generation: u32,
    nls: Option<&NlsIndex>,
) -> Result<Vec<u8>, InfoError> {
    let (rows, names) = try_rows(installed, install, nls)?;
    let capacity = rows.len().next_power_of_two().max(4);
    let table = TABLE_HEADER
        .checked_add(ROW.checked_mul(capacity).ok_or(InfoError::Overflow)?)
        .ok_or(InfoError::Overflow)?;
    let strings = LANGUAGES
        .checked_add(table)
        .and_then(|v| v.checked_next_multiple_of(8))
        .ok_or(InfoError::Overflow)?;
    // One offset per string, the empty one first; and the characters, each
    // name with two terminators.
    let count = names.len().checked_add(1).ok_or(InfoError::Overflow)?;
    let mut used = 1usize;
    for name in &names {
        used = used
            .checked_add(name.len())
            .and_then(|v| v.checked_add(2))
            .ok_or(InfoError::Overflow)?;
    }
    let offsets = count.max(4);
    let characters = (used - 1).max(40);
    let char_bytes = 2usize.checked_mul(characters).ok_or(InfoError::Overflow)?;
    let offset_bytes = 2usize.checked_mul(offsets).ok_or(InfoError::Overflow)?;
    let strings_length = STRINGS_HEADER
        .checked_add(offset_bytes)
        .and_then(|v| v.checked_add(char_bytes))
        .ok_or(InfoError::Overflow)?;
    let last = strings
        .checked_add(strings_length)
        .and_then(|v| v.checked_next_multiple_of(8))
        .ok_or(InfoError::Overflow)?;
    let list = last.checked_add(0x20).ok_or(InfoError::Overflow)?;
    // A terminator after each name and two after the last one's.
    let list_length = 2 * (WHOLE.iter().map(|(name, _)| name.len() + 1).sum::<usize>() + 2);
    let total = list
        .checked_add(list_length)
        .and_then(|v| v.checked_next_multiple_of(8))
        .ok_or(InfoError::Overflow)?;

    let mut info = Vec::new();
    info.try_reserve_exact(total)?;
    info.resize(total, 0);
    let mut put = |at: usize, bytes: &[u8]| info[at..at + bytes.len()].copy_from_slice(bytes);
    let long = |value: usize| {
        u32::try_from(value)
            .map(u32::to_le_bytes)
            .map_err(|_| InfoError::Overflow)
    };
    let short = |value: usize| {
        u16::try_from(value)
            .map(u16::to_le_bytes)
            .map_err(|_| InfoError::Overflow)
    };

    put(0x00, &0x400u32.to_le_bytes());
    put(0x04, &u32::from(install).to_le_bytes());
    put(0x0C, &generation.to_le_bytes());
    put(0x18, &long(LANGUAGES)?);
    put(0x20, &long(strings)?);
    put(0x28, &long(last)?);
    put(0x78, &1000u32.to_le_bytes());
    put(0x88, &long(list)?);
    put(0x90, &long(list_length)?);

    put(LANGUAGES, &long(table)?);
    put(LANGUAGES + 4, &short(capacity)?);
    put(LANGUAGES + 6, &short(rows.len())?);
    for (index, row) in rows.iter().enumerate() {
        let at = LANGUAGES + TABLE_HEADER + ROW * index;
        put(at, &row.flags.to_le_bytes());
        put(at + 4, &row.language.to_le_bytes());
        put(at + 6, &row.name.to_le_bytes());
        // Two bits for each base say whether its place holds a row.
        let mut kinds = 0u32;
        for (place, base) in row.bases.iter().enumerate() {
            let value = match *base {
                Base::Row(row) => {
                    kinds |= 2 << (2 * place);
                    row
                }
                Base::Language(language) => language,
            };
            put(at + 12 + 2 * place, &value.to_le_bytes());
        }
        put(at + 8, &kinds.to_le_bytes());
    }

    put(strings, &long(strings_length)?);
    put(strings + 4, &short(offsets)?);
    put(strings + 6, &short(count)?);
    put(strings + 8, &short(characters)?);
    put(strings + 10, &short(used)?);
    let first = strings + STRINGS_HEADER + 2 * offsets;
    let mut offset = 1;
    for (index, name) in names.iter().enumerate() {
        put(strings + STRINGS_HEADER + 2 * (index + 1), &short(offset)?);
        for (at, unit) in name.iter().enumerate() {
            put(first + 2 * (offset + at), &unit.to_le_bytes());
        }
        offset += name.len() + 2;
    }

    put(last, &0x1Cu32.to_le_bytes());
    put(last + 6, &1u16.to_le_bytes());
    let mut at = list;
    for (name, _) in WHOLE {
        for byte in name.bytes() {
            put(at, &[byte, 0]);
            at += 2;
        }
        at += 2;
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_locale_is_the_leading_hexadecimal_digits() {
        for (text, locale) in [
            ("0409", 0x409),
            ("00010407", 0x1_0407),
            ("040C,x", 0x40C),
            ("1234567890", 0x3456_7890),
            ("", 0),
            ("zz", 0),
            (" 407", 0),
            ("0x407", 0),
            ("+407", 0),
        ] {
            assert_eq!(parse(&units(text)), locale, "{text}");
        }
    }

    #[test]
    fn a_locale_is_written_with_its_lowest_digits() {
        assert_eq!(format(0x1_0407, 4), b"0\x004\x000\x007\0\0\0");
        assert_eq!(
            format(0x40C, 8),
            b"0\x000\x000\x000\x000\x004\x000\x00C\0\0\0"
        );
        let (buf4, len4) = format_buf(0x1_0407, 4);
        assert_eq!(&buf4[..len4], b"0\x004\x000\x007\0\0\0");
        let (buf8, len8) = format_buf(0x40C, 8);
        assert_eq!(&buf8[..len8], b"0\x000\x000\x000\x000\x004\x000\x00C\0\0\0");
    }

    /// The information about `(name, Type)`s, and its FNV-1a sum with the
    /// generation left out, as `nkt.exe` prints it.
    fn sum(languages: &[(&str, Option<u32>)]) -> (usize, u64) {
        let names: Vec<_> = languages.iter().map(|(name, _)| units(name)).collect();
        let installed: Vec<_> = names
            .iter()
            .zip(languages)
            .map(|(name, &(_, kind))| Installed {
                name,
                kind,
                values: &[],
                default: &[],
            })
            .collect();
        let info = registry_info(&installed, EN_US, 0).unwrap();
        (info.len(), fnv(&info))
    }

    fn fnv(info: &[u8]) -> u64 {
        info.iter().fold(0xCBF2_9CE4_8422_2325, |sum, &byte| {
            (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
        })
    }

    /// Lengths and sums taken on Windows 10 19045.
    #[test]
    fn the_information_is_byte_for_byte_that_of_windows() {
        const US: (&str, Option<u32>) = ("en-US", Some(0x111));
        let typed = |kind| [("de-DE", Some(kind)), US];
        let base = (1232, 0x4023_9520_D9FF_A796);
        let full = (1232, 0x26EF_EC4A_0B8F_13C9);
        let older = (1232, 0xBC4D_7EC0_A0B2_C67E);
        let named = (1232, 0x5048_E0DA_5799_929E);
        assert_eq!(sum(&[US]), base);
        for (kinds, expected) in [
            (&[0x11, 0x31, 0x51, 0x91, 0x211][..], older),
            (&[0x12, 0x92], (1232, 0x5481_DF5A_0CBA_D1BD)),
            (&[0x111, 0x131, 0x151, 0x311], full),
            (&[0x112], (1232, 0x08CA_6152_7796_36C2)),
            (&[0x14, 0x94, 0x114], named),
            (
                &[
                    0, 0x93, 0x101, 0x103, 0x110, 0x113, 0x115, 0x118, 0x191, 0x1111,
                ],
                base,
            ),
        ] {
            for &kind in kinds {
                assert_eq!(sum(&typed(kind)), expected, "{kind:#x}");
            }
        }
        for (languages, expected) in [
            (vec![("DE-de", Some(0x111)), US], 0x93F4_C20A_2282_1389),
            (vec![US, ("xx-YY", Some(0x111))], base.1),
            (vec![US, ("sr-Latn-RS", Some(0x111))], 0x9B4F_141F_F8A6_C679),
            (vec![("ca-ES", Some(0x111)), US], 0x141F_E8A0_BD52_F312),
            (vec![US, ("qps-ploc", Some(0x111))], 0xEE15_4327_637E_2E73),
            (vec![("en-US", None)], 0x187E_B9C3_8322_9A49),
            (vec![], 0x187E_B9C3_8322_9A49),
            (vec![("de-DE", Some(0x111))], 0x327F_501F_B526_5F96),
            (vec![("fr-FR", Some(0x111))], 0x599A_4316_DEC3_294D),
        ] {
            assert_eq!(sum(&languages), (1232, expected), "{languages:?}");
        }
    }

    #[test]
    fn the_tables_grow_as_those_of_windows() {
        let all = [
            "de-DE", "en-US", "fr-FR", "it-IT", "ja-JP", "ko-KR", "pl-PL",
        ]
        .map(|name| (name, Some(0x111)));
        for (count, expected) in [
            (3, (1232, 0xC283_79C3_5FFE_FDC9)),
            (4, (1240, 0xDE62_6FD4_4DF2_FBBE)),
            (5, (1352, 0xA5F8_6666_2608_1977)),
            (6, (1360, 0x46E2_8F27_B9F2_5F0D)),
            (7, (1376, 0x263B_39E4_499E_8D40)),
        ] {
            assert_eq!(sum(&all[..count]), expected, "{count}");
        }
    }

    #[test]
    fn an_interface_pack_names_the_language_it_leans_on() {
        let all = ["LCID", "Type", "DefaultFallback", "fr-FR", "en-US"].map(units);
        let default = units("en-US");
        // The pack sorts before en-US or after it.
        for (name, kind, first, sums) in [
            (
                "ca-ES",
                0x114,
                true,
                [
                    0xD620_D6A8_6CB0_8B44,
                    0x0399_6583_54AD_F9A1,
                    0xE813_69B0_72FD_3213,
                ],
            ),
            (
                "eu-ES",
                0x114,
                false,
                [
                    0xAA4D_16BA_9B82_D510,
                    0x7299_21B3_D47A_7DBC,
                    0x905D_6CE3_8D88_00BE,
                ],
            ),
            ("de-DE", 0x112, true, [0x08CA_6152_7796_36C2; 3]),
        ] {
            for (count, expected) in [(3, sums[0]), (4, sums[1]), (5, sums[2])] {
                let (name, us) = (units(name), units("en-US"));
                let pack = Installed {
                    name: &name,
                    kind: Some(kind),
                    values: &all[..count],
                    default: &default,
                };
                let whole = Installed {
                    name: &us,
                    kind: Some(0x111),
                    values: &all[..2],
                    default: &[],
                };
                let installed = if first { [pack, whole] } else { [whole, pack] };
                assert_eq!(
                    fnv(&registry_info(&installed, EN_US, 0).unwrap()),
                    expected,
                    "{count}"
                );
            }
        }
    }

    #[test]
    fn a_base_is_its_row_or_else_its_identifier() {
        let (pack, us) = (units("ca-ES"), units("en-US"));
        let row = |values: &[&str]| -> Vec<u16> {
            let values: Vec<_> = values.iter().map(|value| units(value)).collect();
            let installed = [(&pack, 0x114, &values[..]), (&us, 0x111, &[])];
            let installed = installed.map(|(name, kind, values)| Installed {
                name,
                kind: Some(kind),
                values,
                default: &[],
            });
            let info = registry_info(&installed, EN_US, 1).unwrap();
            let row = info[0xC0..0xDC].as_chunks::<2>().0.iter();
            row.map(|&unit| u16::from_le_bytes(unit)).collect()
        };
        for (values, expected) in [
            (&[][..], [0x1934, 0, 0x403, 1, 0, 0, 0, 0, 0, 0]),
            (&["xx-YY"], [0x1934, 0, 0x403, 1, 0, 0, 0, 0, 0, 0]),
            (&["ca-ES"], [0x1934, 0, 0x403, 1, 0, 0, 0x403, 0, 0, 0]),
            (&["eu-ES"], [0x1934, 0, 0x403, 1, 0, 0, 0x42D, 0, 0, 0]),
            (&["en-us"], [0x934, 0, 0x403, 1, 2, 0, 1, 0, 0, 0]),
            (
                &["fr-FR", "en-US"],
                [0x934, 0, 0x403, 1, 8, 0, 0x40C, 1, 0, 0],
            ),
            (
                &["ja-JP", "fr-FR", "en-US", "it-IT"],
                [0x934, 0, 0x403, 1, 0x20, 0, 0x411, 0x40C, 1, 0x410],
            ),
        ] {
            assert_eq!(row(values)[..10], expected, "{values:?}");
        }
    }

    #[test]
    fn the_interface_is_in_the_install_language_if_that_is_installed() {
        let german = units("de-DE");
        let installed = [Installed {
            name: &german,
            kind: Some(0x111),
            values: &[],
            default: &[],
        }];
        assert_eq!(interface_language(&installed, 0x407), 0x407);
        assert_eq!(interface_language(&installed, 0x40C), EN_US);
        assert_eq!(interface_language(&[], 0x407), EN_US);
    }

    /// Build a minimal synthetic `locale.nls` image for host unit tests.
    fn synthetic_nls(entries: &[(&str, u16)]) -> Vec<u8> {
        let base = 0x20usize;
        let rec_size = 16usize;
        let loc_off = 0x48usize;
        let str_off = loc_off + entries.len() * rec_size;
        let mut strings: Vec<u16> = alloc::vec![0];
        let mut offsets = Vec::new();
        for &(name, _) in entries {
            let word_off = strings.len();
            let wide: Vec<u16> = name.encode_utf16().collect();
            strings.push(u16::try_from(wide.len()).unwrap());
            strings.extend_from_slice(&wide);
            strings.push(0);
            offsets.push(word_off);
        }
        let total = base + str_off + strings.len() * 2;
        let mut blob = alloc::vec![0u8; total];
        blob[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        blob[0x10..0x14].copy_from_slice(&(base as u32).to_le_bytes());
        blob[base + 0x0C..base + 0x10].copy_from_slice(&0x5344_534Eu32.to_le_bytes());
        blob[base + 0x20..base + 0x22].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        blob[base + 0x22..base + 0x24].copy_from_slice(&(rec_size as u16).to_le_bytes());
        blob[base + 0x24..base + 0x28].copy_from_slice(&(loc_off as u32).to_le_bytes());
        blob[base + 0x40..base + 0x44].copy_from_slice(&(str_off as u32).to_le_bytes());
        for (i, &(_, lcid)) in entries.iter().enumerate() {
            let rec = base + loc_off + i * rec_size;
            blob[rec..rec + 4].copy_from_slice(&(offsets[i] as u32).to_le_bytes());
            blob[rec + 8..rec + 10].copy_from_slice(&lcid.to_le_bytes());
        }
        for (i, &w) in strings.iter().enumerate() {
            let at = base + str_off + i * 2;
            blob[at..at + 2].copy_from_slice(&w.to_le_bytes());
        }
        blob
    }

    /// Matches Windows 10 19045.2006 oracle measurements for `de`, `es-419`,
    /// `en-001` (`LOCALE_CUSTOM_UNSPECIFIED` 0x1000), and `set_generation`.
    #[test]
    fn nls_neutral_and_regional_locales_match_windows_oracle() {
        let blob = synthetic_nls(&[
            ("de", 0x0007),
            ("es-419", 0x580A),
            ("en-001", 0x1000),
            ("zh-Hans", 0x0004),
        ]);
        let nls = NlsIndex::try_parse(&blob).unwrap().unwrap();
        assert_eq!(nls.lookup(&units("DE")), Some(0x0007));
        assert_eq!(nls.lookup(&units("es-419")), Some(0x580A));
        assert_eq!(nls.lookup(&units("en-001")), None);

        let build = |langs: &[(&str, u32)]| {
            let w: Vec<Vec<u16>> = langs.iter().map(|(n, _)| units(n)).collect();
            let inst: Vec<Installed<'_>> = w
                .iter()
                .zip(langs)
                .map(|(name, &(_, k))| Installed {
                    name,
                    kind: Some(k),
                    values: &[],
                    default: &[],
                })
                .collect();
            registry_info_with_nls(&inst, EN_US, 0, Some(&nls)).unwrap()
        };
        let row_count = |buf: &[u8]| u16::from_le_bytes([buf[LANGUAGES + 6], buf[LANGUAGES + 7]]);
        let str_count = |buf: &[u8]| {
            let s = u32::from_le_bytes(buf[0x20..0x24].try_into().unwrap()) as usize;
            u16::from_le_bytes([buf[s + 6], buf[s + 7]])
        };

        // `de` Type=0x111: 1 row (en-US), 3 strings ('', 'de', 'en-US'), exact Win10 FNV!
        let de_full = build(&[("de", 0x111), ("en-US", 0x111)]);
        assert_eq!(row_count(&de_full), 1);
        assert_eq!(str_count(&de_full), 3);
        assert_eq!(fnv(&de_full), 0xF019_68FA_6D34_6774);

        // `de` Type=0x114: 2 rows (de=0x0007 flags=0x1934, en-US=0x0409)
        let de_lip = build(&[("de", 0x114), ("en-US", 0x111)]);
        assert_eq!(row_count(&de_lip), 2);
        assert_eq!(
            u32::from_le_bytes(de_lip[LANGUAGES + 24..LANGUAGES + 28].try_into().unwrap()),
            0x1934
        );
        assert_eq!(
            u16::from_le_bytes(de_lip[LANGUAGES + 28..LANGUAGES + 30].try_into().unwrap()),
            0x0007
        );

        // `es-419` Type=0x111: 1 row (en-US), 3 strings ('', 'en-US', 'es-419'), exact Win10 FNV!
        let es_full = build(&[("en-US", 0x111), ("es-419", 0x111)]);
        assert_eq!(row_count(&es_full), 1);
        assert_eq!(str_count(&es_full), 3);
        assert_eq!(fnv(&es_full), 0x17E7_3798_2145_97A8);

        // `es-419` Type=0x114: 2 rows (en-US, es-419=0x580A flags=0x1934)
        let es_lip = build(&[("en-US", 0x111), ("es-419", 0x114)]);
        assert_eq!(row_count(&es_lip), 2);
        assert_eq!(
            u16::from_le_bytes(
                es_lip[LANGUAGES + 24 + ROW + 4..LANGUAGES + 24 + ROW + 6]
                    .try_into()
                    .unwrap()
            ),
            0x580A
        );

        // `en-001` (0x1000 transient): ignored completely for both 0x111 and 0x114.
        let mut en001 = build(&[("en-001", 0x111), ("en-US", 0x111)]);
        assert_eq!(row_count(&en001), 1);
        assert_eq!(str_count(&en001), 2);
        assert_eq!(fnv(&en001), 0x4023_9520_D9FF_A796);
        set_generation(&mut en001, 42);
        assert_eq!(
            u32::from_le_bytes(en001[0x0C..0x10].try_into().unwrap()),
            42
        );
    }
}
