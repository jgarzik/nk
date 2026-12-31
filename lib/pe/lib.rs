//! PE32+ images: parse a file, lay it out in memory, relocate it, bind its
//! imports.
//!
//! One loader serves two users: `nkload` maps the kernel with it, and the
//! kernel maps Windows drivers with it. Input is untrusted: every offset is
//! bounds-checked and a malformed image is an `Err`, never a panic.
//!
//! No allocation and no `unsafe`. The caller owns the image memory and
//! passes it as a byte slice of `size_of_image` bytes.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

pub mod exports;
pub mod modules;
pub mod resources;

/// `IMAGE_FILE_MACHINE_AMD64`
pub const MACHINE_AMD64: u16 = 0x8664;
/// `IMAGE_FILE_MACHINE_ARM64`
pub const MACHINE_ARM64: u16 = 0xAA64;

/// The machine type of the architecture this crate was compiled for.
#[cfg(target_arch = "x86_64")]
pub const MACHINE_NATIVE: u16 = MACHINE_AMD64;
/// The machine type of the architecture this crate was compiled for.
#[cfg(target_arch = "aarch64")]
pub const MACHINE_NATIVE: u16 = MACHINE_ARM64;

pub const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_LOAD_CONFIG: usize = 10;

const REL_ABSOLUTE: u16 = 0;
const REL_DIR64: u16 = 10;
const ORDINAL_FLAG: u64 = 1 << 63;
const SECTION_HEADER_SIZE: usize = 40;
const IMPORT_DESC_SIZE: usize = 20;
/// Offset of `SecurityCookie` in `IMAGE_LOAD_CONFIG_DIRECTORY64`.
const LOAD_CONFIG_COOKIE: usize = 88;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    /// Not an MZ/PE image, or a header runs past the end of the file.
    BadHeader,
    /// A PE image, but not PE32+ (64-bit).
    NotPe32Plus,
    /// The image is for another machine; carries the machine it names.
    WrongMachine(u16),
    /// A section, directory or RVA lies outside the image.
    OutOfBounds,
    /// The destination buffer is smaller than `size_of_image`.
    BufferTooSmall,
    /// The image must move but carries no base relocations.
    NotRelocatable,
    /// A base relocation type this loader does not implement.
    UnsupportedReloc(u16),
    /// An import the resolver could not supply. `dll_rva` and `name_rva`
    /// point at NUL-terminated names inside the image (see [`cstr_at`]);
    /// an import by ordinal has `name_rva == 0` and the ordinal set.
    Unresolved {
        dll_rva: u32,
        name_rva: u32,
        ordinal: u16,
    },
}

fn u16_at(d: &[u8], off: usize) -> Result<u16, PeError> {
    let b = d
        .get(off..)
        .and_then(|s| s.first_chunk::<2>())
        .ok_or(PeError::OutOfBounds)?;
    Ok(u16::from_le_bytes(*b))
}

fn u32_at(d: &[u8], off: usize) -> Result<u32, PeError> {
    let b = d
        .get(off..)
        .and_then(|s| s.first_chunk::<4>())
        .ok_or(PeError::OutOfBounds)?;
    Ok(u32::from_le_bytes(*b))
}

fn u64_at(d: &[u8], off: usize) -> Result<u64, PeError> {
    let b = d
        .get(off..)
        .and_then(|s| s.first_chunk::<8>())
        .ok_or(PeError::OutOfBounds)?;
    Ok(u64::from_le_bytes(*b))
}

fn put_u64(d: &mut [u8], off: usize, v: u64) -> Result<(), PeError> {
    let end = off.checked_add(8).ok_or(PeError::OutOfBounds)?;
    d.get_mut(off..end)
        .ok_or(PeError::OutOfBounds)?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// A read past the end of the file while parsing headers is a bad header.
fn hdr<T>(r: Result<T, PeError>) -> Result<T, PeError> {
    r.map_err(|_| PeError::BadHeader)
}

/// The NUL-terminated byte string at `rva` in a mapped image, without the NUL.
pub fn cstr_at(image: &[u8], rva: u32) -> Result<&[u8], PeError> {
    let tail = image.get(rva as usize..).ok_or(PeError::OutOfBounds)?;
    let len = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(PeError::OutOfBounds)?;
    tail.get(..len).ok_or(PeError::OutOfBounds)
}

/// A data directory entry: where a table lives in the mapped image.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataDir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub name: [u8; 8],
    pub rva: u32,
    pub virt_size: u32,
    pub raw_off: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl Section {
    /// Bytes the section occupies in memory. A linker may leave `virt_size`
    /// zero, meaning "same as the raw data".
    pub fn mem_size(&self) -> u32 {
        if self.virt_size != 0 {
            self.virt_size
        } else {
            self.raw_size
        }
    }
}

/// What a loader needs to know about an image once the file is gone.
/// `Copy`, so it outlives the file buffer it was parsed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Headers {
    pub machine: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub checksum: u32,
    pub subsystem: u16,
    /// `IMAGE_DLLCHARACTERISTICS_*`.
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub loader_flags: u32,
    dirs: [DataDir; 16],
}

/// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`: the image is signed and
/// its signature must be checked (`/INTEGRITYCHECK`).
pub const DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x80;

impl Headers {
    pub fn dir(&self, index: usize) -> DataDir {
        self.dirs.get(index).copied().unwrap_or_default()
    }
}

/// The headers of a PE32+ image, from its first bytes: the file's, or
/// those of an image already laid out in memory. Returns them with the
/// offset of the section table and the number of sections.
fn read_headers(file: &[u8]) -> Result<(Headers, usize, usize), PeError> {
    if file.get(..2) != Some(b"MZ") {
        return Err(PeError::BadHeader);
    }
    let pe = hdr(u32_at(file, 0x3C))? as usize;
    let pe_end = pe.checked_add(4).ok_or(PeError::BadHeader)?;
    if file.get(pe..pe_end) != Some(b"PE\0\0") {
        return Err(PeError::BadHeader);
    }
    let coff = pe_end;
    let add = |base: usize, delta: usize| base.checked_add(delta).ok_or(PeError::BadHeader);
    let machine = hdr(u16_at(file, coff))?;
    let nsections = hdr(u16_at(file, add(coff, 2)?))? as usize;
    let timestamp = hdr(u32_at(file, add(coff, 4)?))?;
    let opt_size = hdr(u16_at(file, add(coff, 16)?))? as usize;
    let opt = add(coff, 20)?;
    if opt_size < 112 {
        return Err(PeError::BadHeader);
    }
    let sections_off = add(opt, opt_size)?;
    if hdr(u16_at(file, opt))? != 0x20B {
        return Err(PeError::NotPe32Plus);
    }
    let max_dirs = opt_size.saturating_sub(112) >> 3;
    let ndirs = (hdr(u32_at(file, add(opt, 108)?))? as usize)
        .min(16)
        .min(max_dirs);
    let mut dirs = [DataDir::default(); 16];
    for (i, d) in dirs.iter_mut().enumerate().take(ndirs) {
        let dir_off = add(opt, 112)?
            .checked_add(i.checked_mul(8).ok_or(PeError::BadHeader)?)
            .ok_or(PeError::BadHeader)?;
        d.rva = hdr(u32_at(file, dir_off))?;
        d.size = hdr(u32_at(file, add(dir_off, 4)?))?;
    }
    let headers = Headers {
        machine,
        timestamp,
        characteristics: hdr(u16_at(file, add(coff, 18)?))?,
        image_base: hdr(u64_at(file, add(opt, 24)?))?,
        entry_rva: hdr(u32_at(file, add(opt, 16)?))?,
        size_of_image: hdr(u32_at(file, add(opt, 56)?))?,
        size_of_headers: hdr(u32_at(file, add(opt, 60)?))?,
        section_alignment: hdr(u32_at(file, add(opt, 32)?))?,
        file_alignment: hdr(u32_at(file, add(opt, 36)?))?,
        major_os_version: hdr(u16_at(file, add(opt, 40)?))?,
        minor_os_version: hdr(u16_at(file, add(opt, 42)?))?,
        major_subsystem_version: hdr(u16_at(file, add(opt, 48)?))?,
        minor_subsystem_version: hdr(u16_at(file, add(opt, 50)?))?,
        checksum: hdr(u32_at(file, add(opt, 64)?))?,
        subsystem: hdr(u16_at(file, add(opt, 68)?))?,
        dll_characteristics: hdr(u16_at(file, add(opt, 70)?))?,
        size_of_stack_reserve: hdr(u64_at(file, add(opt, 72)?))?,
        size_of_stack_commit: hdr(u64_at(file, add(opt, 80)?))?,
        loader_flags: hdr(u32_at(file, add(opt, 104)?))?,
        dirs,
    };
    Ok((headers, sections_off, nsections))
}

/// The headers of an image laid out in memory, of which `image` is at
/// least the first page.
pub fn image_headers(image: &[u8]) -> Result<Headers, PeError> {
    read_headers(image).map(|(headers, ..)| headers)
}

/// Whether `section` is a discardable writable+executable initialization section
/// (such as `INIT` with `0xe2000020` in `e1g6032e.x64.sys`) that is permitted
/// during `DriverEntry` and immediately torn down / stripped of W+X once
/// `DriverEntry` returns `STATUS_SUCCESS`. Non-writable `R|X` `INIT` sections
/// (e.g. `ACPI.sys`, which places boot-time `AddDevice` in `R|X` `INIT`) are
/// already W^X-compliant and stay mapped read-execute.
pub fn is_discardable_init(section: &Section) -> bool {
    const DISCARD_WX: u32 = SCN_MEM_DISCARDABLE | SCN_MEM_WRITE | SCN_MEM_EXECUTE;
    section.characteristics & DISCARD_WX == DISCARD_WX
}

/// As [`Pe::page_flags`], for an image laid out in memory, of which
/// `image` is at least the headers.
pub fn image_page_flags(image: &[u8], rva: u32) -> Option<u32> {
    let (headers, off, count) = read_headers(image).ok()?;
    let table = image.get(off..off.checked_add(count.checked_mul(SECTION_HEADER_SIZE)?)?)?;
    let sections = table
        .as_chunks::<SECTION_HEADER_SIZE>()
        .0
        .iter()
        .map(section_at);
    page_flags_filtered(&headers, sections, rva, |_| true)
}

/// Coalesced half-open `[start_rva, end_rva)` executable section ranges
/// (`SCN_MEM_EXECUTE`) parsed from a mapped PE image's headers.
pub fn image_exec_ranges(image: &[u8]) -> [(u32, u32); modules::MAX_EXEC_RANGES] {
    let Ok((_headers, off, count)) = read_headers(image) else {
        return [(0, 0); modules::MAX_EXEC_RANGES];
    };
    let Some(end) = count
        .checked_mul(SECTION_HEADER_SIZE)
        .and_then(|n| off.checked_add(n))
    else {
        return [(0, 0); modules::MAX_EXEC_RANGES];
    };
    let Some(table) = image.get(off..end) else {
        return [(0, 0); modules::MAX_EXEC_RANGES];
    };
    let sections = table
        .as_chunks::<SECTION_HEADER_SIZE>()
        .0
        .iter()
        .map(section_at);
    collect_exec_ranges(sections)
}

fn collect_exec_ranges(
    sections: impl Iterator<Item = Section>,
) -> [(u32, u32); modules::MAX_EXEC_RANGES] {
    let mut raw = [(0u32, 0u32); 32];
    let mut n = 0usize;
    for s in sections {
        if s.characteristics & SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let size = s.mem_size();
        if size == 0 {
            continue;
        }
        let start = s.rva;
        let end = start.saturating_add(size);
        if start >= end {
            continue;
        }
        if let Some(slot) = raw.get_mut(n) {
            *slot = (start, end);
            n = n.saturating_add(1);
        } else if let Some(last) = raw.last_mut() {
            last.0 = last.0.min(start);
            last.1 = last.1.max(end);
        }
    }
    let Some(slice) = raw.get_mut(..n) else {
        return [(0, 0); modules::MAX_EXEC_RANGES];
    };
    slice.sort_unstable_by_key(|&(start, _)| start);
    let mut out = [(0u32, 0u32); modules::MAX_EXEC_RANGES];
    let mut out_len = 0usize;
    for &(start, end) in slice.iter() {
        if let Some(prev) = out_len.checked_sub(1).and_then(|idx| out.get_mut(idx))
            && start <= prev.1
        {
            prev.1 = prev.1.max(end);
            continue;
        }
        if let Some(slot) = out.get_mut(out_len) {
            *slot = (start, end);
            out_len = out_len.saturating_add(1);
        } else if let Some(last) = out.last_mut() {
            last.1 = last.1.max(end);
        }
    }
    out
}

/// As [`image_page_flags`], excluding discardable initialization sections
/// ([`is_discardable_init`]). Used after `DriverEntry` to re-protect shared
/// pages or unmap pure-`INIT` pages.
pub fn image_page_flags_without_discardable_init(image: &[u8], rva: u32) -> Option<u32> {
    let (headers, off, count) = read_headers(image).ok()?;
    let table = image.get(off..off.checked_add(count.checked_mul(SECTION_HEADER_SIZE)?)?)?;
    let sections = table
        .as_chunks::<SECTION_HEADER_SIZE>()
        .0
        .iter()
        .map(section_at);
    page_flags_filtered(&headers, sections, rva, |s| !is_discardable_init(s))
}

/// Whether the 4 KiB page containing `rva` in the mapped image `image`
/// overlaps any discardable initialization section ([`is_discardable_init`]).
pub fn image_page_has_discardable_init(image: &[u8], rva: u32) -> bool {
    let Ok((_headers, off, count)) = read_headers(image) else {
        return false;
    };
    let Some(end) = count
        .checked_mul(SECTION_HEADER_SIZE)
        .and_then(|n| off.checked_add(n))
    else {
        return false;
    };
    let Some(table) = image.get(off..end) else {
        return false;
    };
    let page_start = u64::from(rva & !0xFFF);
    let page_end = page_start.saturating_add(0x1000);
    table
        .as_chunks::<SECTION_HEADER_SIZE>()
        .0
        .iter()
        .map(section_at)
        .any(|s| {
            if !is_discardable_init(&s) {
                return false;
            }
            let s_start = u64::from(s.rva);
            let s_end = s_start.saturating_add(u64::from(s.mem_size()));
            s_start < page_end && s_end > page_start
        })
}

/// Decode one entry of the section table.
fn section_at(h: &[u8; SECTION_HEADER_SIZE]) -> Section {
    let w = |o: usize| u32_at(h, o).unwrap_or(0);
    let name = *h.first_chunk::<8>().unwrap_or(&[0; 8]);
    Section {
        name,
        virt_size: w(8),
        rva: w(12),
        raw_size: w(16),
        raw_off: w(20),
        characteristics: w(36),
    }
}

fn page_flags_filtered(
    headers: &Headers,
    sections: impl Iterator<Item = Section>,
    rva: u32,
    include: impl Fn(&Section) -> bool,
) -> Option<u32> {
    // Union the flags of every included region overlapping the 4 KiB page
    // containing `rva`. This handles both sub-page alignments (e.g. `/ALIGN:128`)
    // and any crafted image with overlapping sections on the same page.
    let page_start = u64::from(rva & !0xFFF);
    let page_end = page_start.saturating_add(0x1000);
    let mut flags = 0u32;
    let mut matched = false;
    if page_start < u64::from(headers.size_of_headers) {
        flags |= SCN_MEM_READ;
        matched = true;
    }
    for s in sections {
        if !include(&s) {
            continue;
        }
        let s_start = u64::from(s.rva);
        let s_end = s_start.saturating_add(u64::from(s.mem_size()));
        if s_start < page_end && s_end > page_start {
            flags |= s.characteristics;
            matched = true;
        }
    }
    matched.then_some(flags)
}

/// A PE32+ file, as read from disk.
#[derive(Debug, Clone, Copy)]
pub struct Pe<'a> {
    file: &'a [u8],
    headers: Headers,
    sections_off: usize,
    nsections: usize,
}

impl<'a> Pe<'a> {
    pub fn parse(file: &'a [u8]) -> Result<Self, PeError> {
        Self::parse_header_view(file, file.len() as u64)
    }

    /// Parse PE32+ headers and section table from a prefix slice `header_bytes`
    /// of a file whose total on-disk length is `file_len` bytes.
    ///
    /// Used by paging-I/O `SEC_IMAGE` creation so large executables/DLLs do
    /// not need to be buffered whole in kernel non-paged pool.
    pub fn parse_header_view(header_bytes: &'a [u8], file_len: u64) -> Result<Self, PeError> {
        let (headers, sections_off, nsections) = read_headers(header_bytes)?;
        let table_end = sections_off
            .checked_add(
                nsections
                    .checked_mul(SECTION_HEADER_SIZE)
                    .ok_or(PeError::BadHeader)?,
            )
            .ok_or(PeError::BadHeader)?;
        if table_end > header_bytes.len()
            || u64::from(headers.size_of_headers) > file_len
            || headers.size_of_headers > headers.size_of_image
        {
            return Err(PeError::BadHeader);
        }
        let pe = Self {
            file: header_bytes,
            headers,
            sections_off,
            nsections,
        };
        for s in pe.sections() {
            let mem_end = u64::from(s.rva).saturating_add(u64::from(s.mem_size()));
            let raw_end = u64::from(s.raw_off).saturating_add(u64::from(s.raw_size));
            if mem_end > u64::from(headers.size_of_image) || raw_end > file_len {
                return Err(PeError::OutOfBounds);
            }
        }
        if headers.entry_rva >= headers.size_of_image {
            return Err(PeError::OutOfBounds);
        }
        Ok(pe)
    }

    pub fn headers(&self) -> Headers {
        self.headers
    }

    /// Reject an image built for a machine other than `machine`.
    pub fn check_machine(&self, machine: u16) -> Result<(), PeError> {
        if self.headers.machine == machine {
            Ok(())
        } else {
            Err(PeError::WrongMachine(self.headers.machine))
        }
    }

    pub fn sections(&self) -> impl Iterator<Item = Section> + 'a {
        let table = self
            .nsections
            .checked_mul(SECTION_HEADER_SIZE)
            .and_then(|bytes| self.sections_off.checked_add(bytes))
            .and_then(|end| self.file.get(self.sections_off..end))
            .unwrap_or(&[]);
        table
            .as_chunks::<SECTION_HEADER_SIZE>()
            .0
            .iter()
            .map(section_at)
    }

    /// Section characteristics (`SCN_MEM_*`) governing the image page at
    /// `rva`: the sections that cover it, or read-only for the headers.
    /// `None` for a page no section covers, which should stay unmapped.
    pub fn page_flags(&self, rva: u32) -> Option<u32> {
        page_flags_filtered(&self.headers, self.sections(), rva, |_| true)
    }

    /// As [`page_flags`], excluding discardable initialization sections
    /// ([`is_discardable_init`]).
    pub fn page_flags_without_discardable_init(&self, rva: u32) -> Option<u32> {
        page_flags_filtered(&self.headers, self.sections(), rva, |s| {
            !is_discardable_init(s)
        })
    }

    /// Coalesced half-open `[start_rva, end_rva)` executable section ranges
    /// (`SCN_MEM_EXECUTE`) of this PE image.
    pub fn exec_ranges(&self) -> [(u32, u32); modules::MAX_EXEC_RANGES] {
        collect_exec_ranges(self.sections())
    }

    /// Lay the file out as it sits in memory: headers, then each section at
    /// its RVA, everything else zero. `image` must hold `size_of_image` bytes.
    pub fn map_into(&self, image: &mut [u8]) -> Result<(), PeError> {
        let size = self.headers.size_of_image as usize;
        let image = image.get_mut(..size).ok_or(PeError::BufferTooSmall)?;
        image.fill(0);
        let hdr = self.headers.size_of_headers as usize;
        let hdr_src = self.file.get(..hdr).ok_or(PeError::OutOfBounds)?;
        image
            .get_mut(..hdr)
            .ok_or(PeError::OutOfBounds)?
            .copy_from_slice(hdr_src);
        for s in self.sections() {
            let n = s.raw_size.min(s.mem_size()) as usize;
            let raw_off = s.raw_off as usize;
            let raw_end = raw_off.checked_add(n).ok_or(PeError::OutOfBounds)?;
            let src = self
                .file
                .get(raw_off..raw_end)
                .ok_or(PeError::OutOfBounds)?;
            let rva = s.rva as usize;
            let dst_end = rva.checked_add(n).ok_or(PeError::OutOfBounds)?;
            image
                .get_mut(rva..dst_end)
                .ok_or(PeError::OutOfBounds)?
                .copy_from_slice(src);
        }
        Ok(())
    }

    /// Translate an image RVA to a raw file offset within `self.file`.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.headers.size_of_headers {
            return Some(rva as usize);
        }
        for s in self.sections() {
            if let Some(delta) = rva.checked_sub(s.rva)
                && delta < s.raw_size
            {
                return s.raw_off.checked_add(delta).map(|o| o as usize);
            }
        }
        None
    }

    /// Call `f(dll_name)` for each imported DLL named in the raw PE file's
    /// import directory without mapping the image into memory.
    pub fn for_each_import_dll(&self, mut f: impl FnMut(&'a [u8])) -> Result<(), PeError> {
        let dir = self.headers.dir(DIR_IMPORT);
        if dir.rva == 0 || dir.size < 20 {
            return Ok(());
        }
        let mut rva = dir.rva;
        let end = dir.rva.checked_add(dir.size).ok_or(PeError::OutOfBounds)?;
        while end.saturating_sub(rva) >= 20 {
            let Some(off) = self.rva_to_offset(rva) else {
                break;
            };
            let desc_end = off.checked_add(20).ok_or(PeError::OutOfBounds)?;
            let desc = self.file.get(off..desc_end).ok_or(PeError::OutOfBounds)?;
            let name_rva = u32_at(desc, 12)?;
            let first_thunk = u32_at(desc, 16)?;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva != 0
                && let Some(noff) = self.rva_to_offset(name_rva)
                && let Some(tail) = self.file.get(noff..)
                && let Some(len) = tail.iter().position(|&b| b == 0)
                && len > 0
                && let Some(dll) = tail.get(..len)
            {
                f(dll);
            }
            rva = rva.checked_add(20).ok_or(PeError::OutOfBounds)?;
        }
        Ok(())
    }
}

/// Apply base relocations to a mapped image that will run at `new_base`.
pub fn relocate(image: &mut [u8], h: &Headers, new_base: u64) -> Result<(), PeError> {
    let delta = new_base.wrapping_sub(h.image_base);
    if delta == 0 {
        return Ok(());
    }
    let dir = h.dir(DIR_BASERELOC);
    if dir.size == 0 {
        return Err(PeError::NotRelocatable);
    }
    let mut off = dir.rva as usize;
    let end = off
        .checked_add(dir.size as usize)
        .ok_or(PeError::OutOfBounds)?;
    while off.checked_add(8).is_some_and(|n| n <= end) {
        let page = u32_at(image, off)? as usize;
        let block = u32_at(image, off.checked_add(4).ok_or(PeError::OutOfBounds)?)? as usize;
        let next_off = off.checked_add(block).ok_or(PeError::OutOfBounds)?;
        if block < 8 || !block.is_multiple_of(2) || next_off > end {
            return Err(PeError::OutOfBounds);
        }
        for i in (8..block).step_by(2) {
            let entry = u16_at(image, off.checked_add(i).ok_or(PeError::OutOfBounds)?)?;
            let at = page
                .checked_add((entry & 0xFFF) as usize)
                .ok_or(PeError::OutOfBounds)?;
            match entry >> 12 {
                REL_ABSOLUTE => {}
                REL_DIR64 => put_u64(image, at, u64_at(image, at)?.wrapping_add(delta))?,
                other => return Err(PeError::UnsupportedReloc(other)),
            }
        }
        off = next_off;
    }
    Ok(())
}

/// One imported symbol, as the resolver sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symbol<'a> {
    Name(&'a [u8]),
    Ordinal(u16),
}

/// Walks the import tables of a mapped image one symbol at a time. Holds
/// offsets only, so the image can be written between steps.
struct ImportCursor {
    desc: usize,
    index: usize,
}

/// One import: RVAs of the DLL name and of the IAT slot, plus the raw thunk.
struct RawImport {
    dll_rva: u32,
    thunk: u64,
    slot: u32,
}

impl ImportCursor {
    fn new(h: &Headers) -> Option<Self> {
        let dir = h.dir(DIR_IMPORT);
        (dir.size != 0).then_some(Self {
            desc: dir.rva as usize,
            index: 0,
        })
    }

    fn next(&mut self, image: &[u8]) -> Result<Option<RawImport>, PeError> {
        loop {
            let lookup = u32_at(image, self.desc)?;
            let dll_rva = u32_at(
                image,
                self.desc.checked_add(12).ok_or(PeError::OutOfBounds)?,
            )?;
            let iat = u32_at(
                image,
                self.desc.checked_add(16).ok_or(PeError::OutOfBounds)?,
            )?;
            if dll_rva == 0 {
                return Ok(None);
            }
            // The lookup table is optional; the unbound IAT holds the same data.
            let names = if lookup != 0 { lookup } else { iat } as usize;
            let thunk_off = self
                .index
                .checked_mul(8)
                .and_then(|o| names.checked_add(o))
                .ok_or(PeError::OutOfBounds)?;
            let thunk = u64_at(image, thunk_off)?;
            if thunk == 0 {
                self.desc = self
                    .desc
                    .checked_add(IMPORT_DESC_SIZE)
                    .ok_or(PeError::OutOfBounds)?;
                self.index = 0;
                continue;
            }
            let off = self
                .index
                .checked_mul(8)
                .and_then(|o| u32::try_from(o).ok())
                .and_then(|o| iat.checked_add(o));
            self.index = self.index.checked_add(1).ok_or(PeError::OutOfBounds)?;
            return Ok(Some(RawImport {
                dll_rva,
                thunk,
                slot: off.ok_or(PeError::OutOfBounds)?,
            }));
        }
    }
}

fn symbol(image: &[u8], thunk: u64) -> Result<Symbol<'_>, PeError> {
    if thunk & ORDINAL_FLAG != 0 {
        return Ok(Symbol::Ordinal(thunk as u16));
    }
    // Skip the 2-byte hint in front of the name.
    let rva = thunk
        .checked_add(2)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(PeError::OutOfBounds)?;
    Ok(Symbol::Name(cstr_at(image, rva)?))
}

/// Call `f(dll, symbol)` for every import of a mapped image.
pub fn for_each_import(
    image: &[u8],
    h: &Headers,
    mut f: impl FnMut(&[u8], Symbol<'_>),
) -> Result<(), PeError> {
    let Some(mut cur) = ImportCursor::new(h) else {
        return Ok(());
    };
    while let Some(imp) = cur.next(image)? {
        f(cstr_at(image, imp.dll_rva)?, symbol(image, imp.thunk)?);
    }
    Ok(())
}

/// What an import is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bind {
    /// This address.
    Address(u64),
    /// What the image itself put in the slot: a routine of its own,
    /// which the linker left there for a module that may not exist (an
    /// extension API set no module hosts). The slot must hold an address
    /// inside the image, not the import's name.
    Own,
}

/// Copy a NUL-terminated ASCII string at `rva` from any [`nk_pod::ByteSource`]
/// into `buf`, returning its byte length (excluding NUL).
pub fn read_cstr_at(
    image: &(impl nk_pod::ByteSource + ?Sized),
    rva: u32,
    buf: &mut [u8],
) -> Result<usize, PeError> {
    let start = rva as usize;
    if start >= image.len() {
        return Err(PeError::OutOfBounds);
    }
    let mut len = 0usize;
    while let Some(pos) = start.checked_add(len) {
        if pos >= image.len() {
            break;
        }
        let b = image.get_u8(pos).ok_or(PeError::OutOfBounds)?;
        if b == 0 {
            return Ok(len);
        }
        if let Some(slot) = buf.get_mut(len) {
            *slot = b;
        }
        len = len.checked_add(1).ok_or(PeError::OutOfBounds)?;
    }
    Err(PeError::OutOfBounds)
}

/// Fill the import address table of a mapped image through a
/// [`nk_pod::ByteSource`] + [`nk_pod::ByteSink`] view without forming
/// `&mut [u8]` over frames already mapped into a published read-only view.
pub fn bind_imports_foreign<M: nk_pod::ByteSource + nk_pod::ByteSink>(
    image: &mut M,
    h: &Headers,
    loaded_base: u64,
    mut resolve: impl FnMut(&[u8], Symbol<'_>) -> Option<Bind>,
) -> Result<(), PeError> {
    let mut dll_buf = [0u8; 256];
    let mut sym_buf = [0u8; 512];
    for bind in [false, true] {
        let Some(mut cur) = ImportCursor::new(h) else {
            return Ok(());
        };
        loop {
            let lookup = image.get_u32_le(cur.desc).ok_or(PeError::OutOfBounds)?;
            let dll_rva = image
                .get_u32_le(cur.desc.checked_add(12).ok_or(PeError::OutOfBounds)?)
                .ok_or(PeError::OutOfBounds)?;
            let iat = image
                .get_u32_le(cur.desc.checked_add(16).ok_or(PeError::OutOfBounds)?)
                .ok_or(PeError::OutOfBounds)?;
            if dll_rva == 0 {
                break;
            }
            let names = if lookup != 0 { lookup } else { iat } as usize;
            let thunk_off = cur
                .index
                .checked_mul(8)
                .and_then(|o| names.checked_add(o))
                .ok_or(PeError::OutOfBounds)?;
            let thunk = image.get_u64_le(thunk_off).ok_or(PeError::OutOfBounds)?;
            if thunk == 0 {
                cur.desc = cur
                    .desc
                    .checked_add(IMPORT_DESC_SIZE)
                    .ok_or(PeError::OutOfBounds)?;
                cur.index = 0;
                continue;
            }
            let slot = cur
                .index
                .checked_mul(8)
                .and_then(|o| u32::try_from(o).ok())
                .and_then(|o| iat.checked_add(o))
                .ok_or(PeError::OutOfBounds)?;
            cur.index = cur.index.checked_add(1).ok_or(PeError::OutOfBounds)?;

            let dll_len = read_cstr_at(image, dll_rva, &mut dll_buf)?;
            let dll = dll_buf
                .get(..dll_len.min(dll_buf.len()))
                .ok_or(PeError::OutOfBounds)?;
            let (sym, name_rva, ordinal) = if thunk & ORDINAL_FLAG != 0 {
                let ord = thunk as u16;
                (Symbol::Ordinal(ord), 0u32, ord)
            } else {
                let rva = thunk
                    .checked_add(2)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or(PeError::OutOfBounds)?;
                let sym_len = read_cstr_at(image, rva, &mut sym_buf)?;
                let sym_slice = sym_buf
                    .get(..sym_len.min(sym_buf.len()))
                    .ok_or(PeError::OutOfBounds)?;
                (Symbol::Name(sym_slice), rva, 0u16)
            };
            let err = || PeError::Unresolved {
                dll_rva,
                name_rva,
                ordinal,
            };
            match resolve(dll, sym).ok_or_else(err)? {
                Bind::Address(addr) => {
                    if bind && !image.put_u64_le(slot as usize, addr) {
                        return Err(PeError::OutOfBounds);
                    }
                }
                Bind::Own => {
                    let own = image
                        .get_u64_le(slot as usize)
                        .ok_or(PeError::OutOfBounds)?;
                    let inside = own
                        .checked_sub(loaded_base)
                        .is_some_and(|rva| rva < u64::from(h.size_of_image));
                    if own == thunk || !inside {
                        return Err(err());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Fill the import address table of a mapped image that has been
/// relocated to `loaded_base`. `resolve(dll, symbol)` says what to bind,
/// or `None`; the first `None` aborts with [`PeError::Unresolved`]
/// naming the symbol, and so does [`Bind::Own`] for a slot in which the
/// image left no routine of its own. Nothing is bound unless everything
/// resolves.
pub fn bind_imports(
    image: &mut [u8],
    h: &Headers,
    loaded_base: u64,
    mut resolve: impl FnMut(&[u8], Symbol<'_>) -> Option<Bind>,
) -> Result<(), PeError> {
    // Pass 1 checks every symbol, pass 2 writes: no half-bound image.
    for bind in [false, true] {
        let Some(mut cur) = ImportCursor::new(h) else {
            return Ok(());
        };
        while let Some(imp) = cur.next(image)? {
            let dll = cstr_at(image, imp.dll_rva)?;
            let sym = symbol(image, imp.thunk)?;
            match resolve(dll, sym).ok_or_else(|| unresolved(image, dll, sym))? {
                Bind::Address(addr) => {
                    if bind {
                        put_u64(image, imp.slot as usize, addr)?;
                    }
                }
                Bind::Own => {
                    let own = u64_at(image, imp.slot as usize)?;
                    let inside = own
                        .checked_sub(loaded_base)
                        .is_some_and(|rva| rva < u64::from(h.size_of_image));
                    if own == imp.thunk || !inside {
                        return Err(unresolved(image, dll, sym));
                    }
                }
            }
        }
    }
    Ok(())
}

fn unresolved(image: &[u8], dll: &[u8], sym: Symbol<'_>) -> PeError {
    // Both names are subslices of `image`: recover their RVAs.
    let rva = |s: &[u8]| (s.as_ptr() as usize).wrapping_sub(image.as_ptr() as usize) as u32;
    match sym {
        Symbol::Name(n) => PeError::Unresolved {
            dll_rva: rva(dll),
            name_rva: rva(n),
            ordinal: 0,
        },
        Symbol::Ordinal(o) => PeError::Unresolved {
            dll_rva: rva(dll),
            name_rva: 0,
            ordinal: o,
        },
    }
}

/// RVA of the stack-protector cookie (`__security_cookie`) named by the load
/// configuration directory, if the image has one. `loaded_base` is the base
/// the image was relocated to: the directory stores a virtual address.
pub fn security_cookie_rva(image: &[u8], h: &Headers, loaded_base: u64) -> Option<u32> {
    let dir = h.dir(DIR_LOAD_CONFIG);
    let size = u32_at(image, dir.rva as usize).ok()? as usize;
    let min_size = LOAD_CONFIG_COOKIE.checked_add(8)?;
    if dir.size == 0 || size < min_size {
        return None;
    }
    let va = u64_at(image, (dir.rva as usize).checked_add(LOAD_CONFIG_COOKIE)?).ok()?;
    let rva = va.checked_sub(loaded_base)?;
    let end = rva.checked_add(8)?;
    (va != 0 && end <= u64::from(h.size_of_image)).then_some(rva as u32)
}

/// The value MSVC leaves in `__security_cookie` for the loader to replace.
pub const DEFAULT_SECURITY_COOKIE: u64 = 0x2B99_2DDF_A232;

/// What an image gets when the mixing lands on a value it may not have.
const FALLBACK_SECURITY_COOKIE: u64 = 0x0000_1F2E_3D4C_5B6A;
const COOKIE_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const COOKIE_MULTIPLIER: u64 = 0xBF58_476D_1CE4_E5B9;

/// A stack-protector cookie for one image, mixed from `entropy`: never
/// zero, never the default, and with the top 16 bits clear, which the
/// x64 check routine requires.
pub const fn security_cookie(entropy: u64) -> u64 {
    let mut x = entropy ^ COOKIE_SEED;
    x ^= x >> 30;
    x = x.wrapping_mul(COOKIE_MULTIPLIER);
    x ^= x >> 27;
    let cookie = x & 0x0000_FFFF_FFFF_FFFF;
    if cookie == 0 || cookie == DEFAULT_SECURITY_COOKIE {
        FALLBACK_SECURITY_COOKIE
    } else {
        cookie
    }
}

/// The offset from which on `RtlImageNtHeader` looks for no headers.
pub const NT_HEADER_LIMIT: usize = 0x1000_0000;

/// Where `RtlImageNtHeaderEx` looks for the headers of an image of `size`
/// bytes (`None`: the caller asks for no range check) whose
/// `IMAGE_DOS_HEADER` is `dos`. The signature and the 20 bytes of
/// `IMAGE_FILE_HEADER` after it must end before the image does
/// (`oracle/user/rtl-more.txt`).
pub fn nt_header_place(dos: &[u8; 0x40], size: Option<u64>) -> Option<usize> {
    let lfanew = usize::try_from(u32_at(dos, 0x3C).ok()?).ok()?;
    let fits = size.is_none_or(|size| (lfanew as u64).saturating_add(0x18) < size);
    (dos.starts_with(b"MZ") && lfanew < NT_HEADER_LIMIT && fits).then_some(lfanew)
}

/// Validate DOS + `PE\0\0` signatures and return the byte offset of
/// `IMAGE_NT_HEADERS` (`e_lfanew`) inside `bytes`, matching
/// `RtlImageNtHeader` (`e_lfanew` < [`NT_HEADER_LIMIT`]).
pub fn nt_header_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.get(..2) != Some(b"MZ") {
        return None;
    }
    let lfanew = u32_at(bytes, 0x3C).ok()? as usize;
    if lfanew >= NT_HEADER_LIMIT {
        return None;
    }
    let end = lfanew.checked_add(4)?;
    if bytes.get(lfanew..end) != Some(b"PE\0\0") {
        return None;
    }
    Some(lfanew)
}

/// Locate data directory `directory_entry` inside a PE32 (`0x10B`) or PE32+
/// (`0x20B`) image `bytes`, returning `(byte_offset, dir_size)` (matching
/// `RtlImageDirectoryEntryToData` for both `mapped_as_image = true` and raw
/// file layout `mapped_as_image = false`).
pub fn directory_entry_offset(
    bytes: &[u8],
    mapped_as_image: bool,
    directory_entry: u16,
) -> Option<(usize, u32)> {
    let byte = |at: usize| bytes.get(at).copied();
    directory_entry_offset_in(byte, mapped_as_image, directory_entry)
}

/// [`directory_entry_offset`] of an image whose bytes `byte` gives by
/// offset, `None` past the end: for one that is read where it lies. As on
/// Windows, `SizeOfOptionalHeader` says only where the section headers are:
/// a directory is read past it if the image says it has that many (the
/// `directory` lines of `oracle/user/rtl-more.txt`).
pub fn directory_entry_offset_in(
    byte: impl Fn(usize) -> Option<u8>,
    mapped_as_image: bool,
    directory_entry: u16,
) -> Option<(usize, u32)> {
    let word = |at: usize| Some(u16::from_le_bytes([byte(at)?, byte(at.checked_add(1)?)?]));
    let long = |at: usize| {
        let high = word(at.checked_add(2)?)?;
        Some(u32::from(word(at)?) | u32::from(high) << 16)
    };
    if word(0)? != u16::from_le_bytes(*b"MZ") {
        return None;
    }
    let nt = usize::try_from(long(0x3C)?).ok()?;
    if nt >= NT_HEADER_LIMIT || long(nt)? != u32::from_le_bytes(*b"PE\0\0") {
        return None;
    }
    let num_sections = word(nt.checked_add(6)?)? as usize;
    let opt_size = word(nt.checked_add(20)?)? as usize;
    let opt = nt.checked_add(24)?;
    let magic = word(opt)?;
    let (count_off, dir_off) = match magic {
        0x10B => (92usize, 96usize),
        0x20B => (108usize, 112usize),
        _ => return None,
    };
    let num_dirs = long(opt.checked_add(count_off)?)?;
    if u32::from(directory_entry) >= num_dirs {
        return None;
    }
    let entry_off = opt
        .checked_add(dir_off)?
        .checked_add(usize::from(directory_entry).checked_mul(8)?)?;
    let rva = long(entry_off)?;
    let dir_size = long(entry_off.checked_add(4)?)?;
    if rva == 0 || dir_size == 0 {
        return None;
    }
    if mapped_as_image {
        return Some((rva as usize, dir_size));
    }
    // The headers lie in the file as they do in memory.
    if rva < long(opt.checked_add(60)?)? {
        return Some((rva as usize, dir_size));
    }
    // Raw file mapping: translate RVA via section headers.
    let sections = opt.checked_add(opt_size)?;
    for i in 0..num_sections {
        let sec = sections.checked_add(i.checked_mul(SECTION_HEADER_SIZE)?)?;
        let virt_addr = long(sec.checked_add(12)?)?;
        let raw_size = long(sec.checked_add(16)?)?;
        let raw_ptr = long(sec.checked_add(20)?)?;
        if rva >= virt_addr && rva < virt_addr.saturating_add(raw_size) {
            let offset = rva.checked_sub(virt_addr)?.checked_add(raw_ptr)?;
            return Some((offset as usize, dir_size));
        }
    }
    None
}

#[cfg(test)]
mod tests;
