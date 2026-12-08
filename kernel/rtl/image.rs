//! What a driver asks about loaded images: a message of an image's
//! message table (`RtlFindMessage`), and the image an address is in
//! (`RtlPcToFileName`). The images are the loader's (`ldr`); the
//! resource directory and the message table are read by `nk_pe`.

#![allow(non_snake_case)]

use crate::loader;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_pe::resources::{self, LANG_EN_US, ResourceError};

/// The machine's UI language, the language Windows was installed in
/// and the system's default locale, which the pinned kernel keeps in
/// `PsMachineUILanguageId`, `PsInstallUILanguageId` and
/// `PsDefaultSystemLocaleId`: NK is a US English system.
const SYSTEM_LANGUAGE: u16 = LANG_EN_US;

/// [`RtlFindMessage`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfindmessage):
/// the entry of message `message_id` in the message table of the
/// image loaded at `dll_handle`: the resource of type
/// `message_table_id` (`RT_MESSAGETABLE`), name 1, in the language
/// asked for or one Windows falls back to (`nk_pe::resources`). The
/// entry is in the image, and is the caller's to read while the image
/// is loaded.
///
/// What is missing has Windows' status: the image has no resources,
/// or `dll_handle` is no loaded image's base
/// (`STATUS_RESOURCE_DATA_NOT_FOUND`), no such type, no table of that
/// type, not in a language tried, no such message
/// (`STATUS_MESSAGE_NOT_FOUND`). A resource directory that leads
/// outside its image has no resource data.
///
/// The gaps the ledger's "partial" stands for: a language falls back
/// to its primary language, not to the parent Windows' locale data
/// names for the few languages that have another; and there are no
/// language files beside an image (MUI), so only the image itself is
/// searched.
///
/// # Safety
/// `message_entry` is writable; the image at `dll_handle` stays loaded
/// for the call.
pub(crate) unsafe extern "C" fn RtlFindMessage(
    dll_handle: *mut c_void,
    message_table_id: u32,
    message_language_id: u32,
    message_id: u32,
    message_entry: *mut *mut c_void,
) -> NTSTATUS {
    let base = dll_handle as u64;
    let found = loader::with_module_view(base, |module, image| {
        if module.base != base {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        }
        let Ok(headers) = nk_pe::image_headers(image) else {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "LANGID occupies the low 16 bits of message_language_id"
        )]
        let lang_id = message_language_id as u16;
        let languages =
            resources::languages(lang_id, SYSTEM_LANGUAGE, SYSTEM_LANGUAGE, SYSTEM_LANGUAGE);
        let data = match resources::find(
            image,
            headers.dir(resources::DIR_RESOURCE),
            message_table_id,
            1,
            &languages,
        ) {
            Ok(data) => data,
            Err(ResourceError::NoResources | ResourceError::Malformed) => {
                return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
            }
            Err(ResourceError::Type) => return Err(STATUS_RESOURCE_TYPE_NOT_FOUND),
            Err(ResourceError::Name) => return Err(STATUS_RESOURCE_NAME_NOT_FOUND),
            Err(ResourceError::Language) => return Err(STATUS_RESOURCE_LANG_NOT_FOUND),
        };
        let (start, end) = (data.rva as usize, data.rva as usize + data.size as usize);
        let Some(table) = image.get(start..end) else {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        };
        let Some(entry) = resources::find_message(table, message_id) else {
            return Err(STATUS_MESSAGE_NOT_FOUND);
        };
        Ok(base + start as u64 + entry as u64)
    });
    match found {
        Some(Ok(addr)) => {
            // SAFETY: per the contract. The entry is given by its address in
            // the image as the driver sees it, not in the kernel's view.
            unsafe { message_entry.write_unaligned(addr as *mut c_void) };
            STATUS_SUCCESS
        }
        Some(Err(st)) => st,
        None => STATUS_RESOURCE_DATA_NOT_FOUND,
    }
}

/// [`RtlFindExportedRoutineByName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/):
/// look up an exported symbol by NUL-terminated ASCII name in a loaded kernel
/// image rooted at `dll_base`.
///
/// # Safety
/// `dll_base` is a loaded image base; `routine_name` is a NUL-terminated ASCII C string.
pub(crate) unsafe extern "C" fn RtlFindExportedRoutineByName(
    dll_base: *mut c_void,
    routine_name: *const u8,
) -> *mut c_void {
    if dll_base.is_null() || routine_name.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let len = unsafe { crate::arch::bytes::scan8(routine_name, 0, 512) };
    let mut name_buf = [0u8; 512];
    // SAFETY: `len <= 512` bytes precede the NUL terminator.
    if let Some(view) = unsafe { crate::foreign::ForeignSlice::from_raw(routine_name, len) } {
        let _ = view.copy_elements_at(0, &mut name_buf[..len]);
    }
    let name = &name_buf[..len];
    let base = dll_base.addr() as u64;
    let found = loader::with_module_view(base, |module, image| {
        if module.base != base {
            return None;
        }
        let headers = nk_pe::image_headers(image).ok()?;
        let dir = headers.dir(nk_pe::DIR_EXPORT);
        let exports = nk_pe::exports::Exports::parse(image, dir).ok()??;
        match exports.by_name(name) {
            Ok(Some(nk_pe::exports::Export::Rva(rva))) => Some(base + u64::from(rva)),
            _ => None,
        }
    })
    .flatten();
    match found {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "kernel targets 64-bit UEFI only"
        )]
        Some(addr) => core::ptr::with_exposed_provenance_mut(addr as usize),
        None => core::ptr::null_mut(),
    }
}

/// `LdrResFindResource`: locate a resource by integer type/name/language inside
/// the loaded image at `dll_handle`.
///
/// # Safety
/// `dll_handle` is a loaded image base; `resource_buffer` and `resource_length`
/// are writable when non-null.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn LdrResFindResource(
    dll_handle: *mut c_void,
    type_: usize,
    name: usize,
    language: usize,
    resource_buffer: *mut *mut c_void,
    resource_length: *mut usize,
    _culture_name: *mut u16,
    _culture_name_length: *mut u32,
    _flags: u32,
) -> NTSTATUS {
    let base = dll_handle.addr() as u64;
    if type_ >= 0x10000 || name >= 0x10000 {
        return STATUS_RESOURCE_NAME_NOT_FOUND;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "type_ and name < 0x10000 checked above; LANGID occupies low 16 bits"
    )]
    let (lang_id, type_id, name_id) = (language as u16, type_ as u32, name as u32);
    let found = loader::with_module_view(base, |module, image| {
        if module.base != base {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        }
        let Ok(headers) = nk_pe::image_headers(image) else {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        };
        let languages =
            resources::languages(lang_id, SYSTEM_LANGUAGE, SYSTEM_LANGUAGE, SYSTEM_LANGUAGE);
        match resources::find(
            image,
            headers.dir(resources::DIR_RESOURCE),
            type_id,
            name_id,
            &languages,
        ) {
            Ok(d) => Ok(d),
            Err(ResourceError::NoResources | ResourceError::Malformed) => {
                Err(STATUS_RESOURCE_DATA_NOT_FOUND)
            }
            Err(ResourceError::Type) => Err(STATUS_RESOURCE_TYPE_NOT_FOUND),
            Err(ResourceError::Name) => Err(STATUS_RESOURCE_NAME_NOT_FOUND),
            Err(ResourceError::Language) => Err(STATUS_RESOURCE_LANG_NOT_FOUND),
        }
    });
    let data = match found {
        Some(Ok(d)) => d,
        Some(Err(st)) => return st,
        None => return STATUS_RESOURCE_DATA_NOT_FOUND,
    };
    if !resource_buffer.is_null() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "kernel targets 64-bit UEFI only"
        )]
        let ptr = core::ptr::with_exposed_provenance_mut((base + u64::from(data.rva)) as usize);
        // SAFETY: caller guarantees non-null `resource_buffer` is writable.
        unsafe { resource_buffer.write_unaligned(ptr) };
    }
    if !resource_length.is_null() {
        // SAFETY: caller guarantees non-null `resource_length` is writable.
        unsafe { resource_length.write_unaligned(data.size as usize) };
    }
    STATUS_SUCCESS
}

/// `LdrResFindResourceDirectory`: locate the root (or type/name sub-) resource
/// directory of a loaded image.
///
/// # Safety
/// Output pointers are null or writable per NT ABI.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn LdrResFindResourceDirectory(
    dll_handle: *mut c_void,
    type_: usize,
    name: usize,
    resource_directory: *mut *mut c_void,
    _culture_name: *mut u16,
    _culture_name_length: *mut u32,
    _flags: u32,
) -> NTSTATUS {
    let base = dll_handle.addr() as u64;
    if type_ >= 0x10000 || name >= 0x10000 {
        return STATUS_RESOURCE_NAME_NOT_FOUND;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "type_ and name < 0x10000 checked above"
    )]
    let (type_id, name_id) = (
        (type_ != 0).then_some(type_ as u32),
        (type_ != 0 && name != 0).then_some(name as u32),
    );
    let found = loader::with_module_view(base, |module, image| {
        if module.base != base {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        }
        let Ok(headers) = nk_pe::image_headers(image) else {
            return Err(STATUS_RESOURCE_DATA_NOT_FOUND);
        };
        match resources::find_directory(
            image,
            headers.dir(resources::DIR_RESOURCE),
            type_id,
            name_id,
        ) {
            Ok(rva) => Ok(rva),
            Err(ResourceError::NoResources | ResourceError::Malformed) => {
                Err(STATUS_RESOURCE_DATA_NOT_FOUND)
            }
            Err(ResourceError::Type) => Err(STATUS_RESOURCE_TYPE_NOT_FOUND),
            Err(ResourceError::Name) => Err(STATUS_RESOURCE_NAME_NOT_FOUND),
            Err(ResourceError::Language) => Err(STATUS_RESOURCE_LANG_NOT_FOUND),
        }
    });
    let dir_rva = match found {
        Some(Ok(rva)) => rva,
        Some(Err(st)) => return st,
        None => return STATUS_RESOURCE_DATA_NOT_FOUND,
    };
    if !resource_directory.is_null() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "kernel targets 64-bit UEFI only"
        )]
        let addr = (base + u64::from(dir_rva)) as usize;
        // SAFETY: per the contract.
        unsafe {
            resource_directory.write_unaligned(core::ptr::with_exposed_provenance_mut(addr));
        }
    }
    STATUS_SUCCESS
}

/// Maximum PE header span (`e_lfanew + COFF + Optional + section table`)
/// copied when parsing a caller-supplied non-module buffer.
const MAX_PE_HEADER_BYTES: usize = 1024 * 1024;

/// [`RtlImageNtHeader`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-rtlimagentheader):
/// locate the `IMAGE_NT_HEADERS` of a PE image mapped at `base`, or null.
///
/// # Safety
/// `base` is null or points to a readable PE image header.
pub(crate) unsafe extern "C" fn RtlImageNtHeader(base: *mut c_void) -> *mut c_void {
    if base.is_null() {
        return core::ptr::null_mut();
    }
    let base_addr = base.addr() as u64;
    if let Some(found) = loader::with_module_view(base_addr, |module, image| {
        if module.base != base_addr {
            return None;
        }
        nk_pe::nt_header_offset(image)
    }) {
        return match found {
            Some(off) => base.cast::<u8>().wrapping_add(off).cast(),
            None => core::ptr::null_mut(),
        };
    }
    let bytes = base.cast::<u8>();
    // SAFETY: per the contract, 64-byte DOS header is readable at `base`.
    let dos = unsafe { bytes.cast::<[u8; 0x40]>().read_unaligned() };
    if dos[0] != b'M' || dos[1] != b'Z' {
        return core::ptr::null_mut();
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
    if !(0x40..0x1000_0000).contains(&lfanew) {
        return core::ptr::null_mut();
    }
    let nt = bytes.wrapping_add(lfanew);
    // SAFETY: `lfanew` validated within caller's PE header.
    let sig = unsafe { nt.cast::<u32>().read_unaligned() };
    if sig != 0x0000_4550 {
        return core::ptr::null_mut();
    }
    nt.cast()
}

/// [`RtlImageDirectoryEntryToData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntimage/nf-ntimage-rtlimagedirectoryentrytodata):
/// return a pointer to data directory `directory_entry` inside PE image
/// `base` (either mapped at virtual RVA when `mapped_as_image != 0`, or raw
/// file layout when `0`) and write its byte size to `*size`.
///
/// # Safety
/// `base` points to a readable PE image; `size` is writable.
pub(crate) unsafe extern "C" fn RtlImageDirectoryEntryToData(
    base: *mut c_void,
    mapped_as_image: u8,
    directory_entry: u16,
    size: *mut u32,
) -> *mut c_void {
    if !size.is_null() {
        // SAFETY: per the contract.
        unsafe { size.write_unaligned(0) };
    }
    if base.is_null() {
        return core::ptr::null_mut();
    }
    let base_addr = base.addr() as u64;
    if let Some(found) = loader::with_module_view(base_addr, |module, image| {
        if module.base != base_addr {
            return None;
        }
        nk_pe::directory_entry_offset(image, mapped_as_image != 0, directory_entry)
    }) {
        return match found {
            Some((off, dir_size)) => {
                if !size.is_null() {
                    // SAFETY: per the contract.
                    unsafe { size.write_unaligned(dir_size) };
                }
                base.cast::<u8>().wrapping_add(off).cast()
            }
            None => core::ptr::null_mut(),
        };
    }
    // Caller-supplied non-module PE buffer: copy bounded headers into a local
    // buffer and delegate parsing + RVA translation to total `nk_pe`.
    let bytes = base.cast::<u8>();
    // SAFETY: per the contract, 64-byte DOS header is readable at `base`.
    let dos = unsafe { bytes.cast::<[u8; 0x40]>().read_unaligned() };
    if dos[0] != b'M' || dos[1] != b'Z' {
        return core::ptr::null_mut();
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
    if !(0x40..=MAX_PE_HEADER_BYTES).contains(&lfanew) {
        return core::ptr::null_mut();
    }
    // SAFETY: `lfanew` points to COFF header (`PE\0\0` + 20-byte file header).
    let coff = unsafe {
        bytes
            .wrapping_add(lfanew)
            .cast::<[u8; 24]>()
            .read_unaligned()
    };
    if &coff[..4] != b"PE\0\0" {
        return core::ptr::null_mut();
    }
    let num_sections = u16::from_le_bytes([coff[6], coff[7]]) as usize;
    let opt_size = u16::from_le_bytes([coff[20], coff[21]]) as usize;
    let Some(hdr_len) = lfanew
        .checked_add(24)
        .and_then(|v| v.checked_add(opt_size))
        .and_then(|v| v.checked_add(num_sections.checked_mul(40)?))
        .filter(|&len| len <= MAX_PE_HEADER_BYTES)
    else {
        return core::ptr::null_mut();
    };
    let Ok(mut hdrs) = crate::rt::try_zeroed_bytes(hdr_len) else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller's PE image has `hdr_len` readable header bytes.
    let Some(view) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(base.cast::<u8>(), hdr_len) })
    else {
        return core::ptr::null_mut();
    };
    let _ = view.copy_elements_at(0, &mut hdrs);
    match nk_pe::directory_entry_offset(&hdrs, mapped_as_image != 0, directory_entry) {
        Some((off, dir_size)) => {
            if !size.is_null() {
                // SAFETY: per the contract.
                unsafe { size.write_unaligned(dir_size) };
            }
            base.cast::<u8>().wrapping_add(off).cast()
        }
        None => core::ptr::null_mut(),
    }
}

/// `RtlPcToFileName`: the file name of the loaded image the address
/// `pc_value` is in (`ntoskrnl.exe`, `disk.sys`), copied into
/// `file_name` as `RtlCopyUnicodeString` copies: as much as the
/// buffer holds. `STATUS_NOT_FOUND` for an address in no image. The
/// pinned kernel's routine walks its list of loaded modules and does
/// the same.
///
/// # Safety
/// `file_name` is a counted string whose buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlPcToFileName(
    pc_value: *const c_void,
    file_name: *mut UNICODE_STRING,
) -> NTSTATUS {
    let Some(module) = loader::module_containing(pc_value as u64) else {
        return STATUS_NOT_FOUND;
    };
    // Image names are ASCII, and no longer than this.
    let mut wide = [0u16; nk_pe::modules::NAME_MAX];
    let name = module.name();
    for (to, from) in wide.iter_mut().zip(name) {
        *to = u16::from(*from);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "module name length is bounded by NAME_MAX"
    )]
    let byte_len = (name.len() * 2) as u16;
    let max_slot = file_name
        .wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `file_name` points to a valid `UNICODE_STRING`.
    let max_len = unsafe { max_slot.read_unaligned() };
    let (copy_bytes, terminate) = nk_rtl::counted::copy(byte_len, max_len);
    let buf_slot = file_name
        .wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    // SAFETY: caller guarantees `file_name` points to a valid `UNICODE_STRING`.
    let dst = unsafe { buf_slot.read_unaligned() };
    let len_slot = file_name
        .wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `file_name` is writable.
    unsafe { len_slot.write_unaligned(copy_bytes) };
    if !dst.is_null() {
        if copy_bytes > 0 {
            // SAFETY: caller guarantees `dst` is writable for `MaximumLength >= copy_bytes` bytes.
            unsafe {
                crate::arch::bytes::move_(
                    dst.cast::<u8>(),
                    wide.as_ptr().cast::<u8>(),
                    usize::from(copy_bytes),
                );
            }
        }
        if terminate {
            // SAFETY: `terminate` is true only when `copy_bytes + 2 <= MaximumLength`.
            unsafe {
                dst.wrapping_add(usize::from(copy_bytes) / 2)
                    .write_unaligned(0)
            };
        }
    }
    STATUS_SUCCESS
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A PE32+ image of two pages laid out in memory: headers that name a
    /// resource directory at the second page, holding a message table
    /// (type 11, name 1) in languages 0x0407 and 0x0409, each with
    /// messages 0x100 and 0x101. Returns it with the offsets, in the
    /// image, of the 0x0409 table's two entries and the 0x0407 table's
    /// first.
    fn message_image() -> (alloc::vec::Vec<u8>, [usize; 3]) {
        use alloc::vec::Vec;
        const RSRC_RVA: u32 = 0x1000;
        const RSRC: usize = RSRC_RVA as usize;
        let mut image = alloc::vec![0u8; 0x2000];
        let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"MZ");
        put(0x3C, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        put(0x84 + 16, &240u16.to_le_bytes());
        let opt = 0x80 + 4 + 20;
        put(opt, &0x20Bu16.to_le_bytes());
        put(opt + 60, &0x400u32.to_le_bytes());
        put(opt + 108, &16u32.to_le_bytes());
        put(opt + 112 + 8 * 2, &RSRC_RVA.to_le_bytes());
        put(opt + 116 + 8 * 2, &0x1000u32.to_le_bytes());
        // A directory of entries named by number.
        let directory = |entries: &[(u32, u32)]| -> Vec<u8> {
            let mut out = alloc::vec![0u8; 14];
            #[expect(
                clippy::cast_possible_truncation,
                reason = "test resource directory has at most 2 entries"
            )]
            out.extend((entries.len() as u16).to_le_bytes());
            for (id, leads) in entries {
                out.extend(id.to_le_bytes());
                out.extend(leads.to_le_bytes());
            }
            out
        };
        const SUB: u32 = 0x8000_0000;
        put(RSRC, &directory(&[(11, SUB | 0x20)]));
        put(RSRC + 0x20, &directory(&[(1, SUB | 0x40)]));
        put(RSRC + 0x40, &directory(&[(0x0407, 0x60), (0x0409, 0x70)]));
        // One table: a block for 0x100..=0x101, two entries.
        let table = |first: &[u8], second: &[u8]| -> Vec<u8> {
            let mut out = 1u32.to_le_bytes().to_vec();
            out.extend(0x100u32.to_le_bytes());
            out.extend(0x101u32.to_le_bytes());
            out.extend(16u32.to_le_bytes());
            for text in [first, second] {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "test message entry fits in u16"
                )]
                out.extend(((4 + text.len()) as u16).to_le_bytes());
                out.extend(0u16.to_le_bytes());
                out.extend(text);
            }
            out
        };
        let (german, english) = (
            table(b"Eins\0\0\0\0", b"Zwei\0\0\0\0"),
            table(b"One\0", b"Two\0"),
        );
        let (german_at, english_at) = (RSRC + 0x100, RSRC + 0x200);
        for (entry, at, bytes) in [(0x60, german_at, &german), (0x70, english_at, &english)] {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "test image offsets and sizes are < 0x2000"
            )]
            let (rva, len) = (at as u32, bytes.len() as u32);
            put(RSRC + entry, &rva.to_le_bytes());
            put(RSRC + entry + 4, &len.to_le_bytes());
            put(at, bytes);
        }
        (image, [english_at + 16, english_at + 24, german_at + 16])
    }

    /// `RtlFindMessage` on an image of the test's own, entered in the
    /// table of loaded images as a driver's is; and on what is no image.
    /// Returns the messages asked for.
    pub(crate) fn find_message_test() -> Result<u32, &'static str> {
        use crate::memory::map;
        let (image, [one, two, eins]) = message_image();
        let pages = image.len().div_ceil(crate::memory::PAGE_SIZE);
        let base = map::alloc_va(pages).ok_or("no address space")?;
        let find = |handle: u64, ty: u32, language: u32, id: u32| {
            let mut entry = 0x5A5A as *mut c_void;
            // SAFETY: a local for the entry; the test's image is entered
            // for as long as the closure below runs.
            let status =
                unsafe { RtlFindMessage(handle as *mut c_void, ty, language, id, &raw mut entry) };
            (status, entry as u64)
        };
        let at = |offset: usize| (STATUS_SUCCESS, base + offset as u64);
        let untouched = |status: NTSTATUS| (status, 0x5A5A);
        let before = find(base, 11, 0, 0x100);
        // SAFETY: address space reserved above for nothing else.
        let asked = unsafe {
            loader::with_image_for_test("nkt-messages.sys", base, &image, || {
                [
                    // No language asked for: the system's, not the first.
                    (find(base, 11, 0, 0x100), at(one)),
                    (find(base, 11, 0, 0x101), at(two)),
                    (find(base, 11, 0x0409, 0x101), at(two)),
                    (find(base, 11, 0x0407, 0x100), at(eins)),
                    // A language asked for falls back to its primary
                    // language alone, which this table is not in.
                    (
                        find(base, 11, 0x0C07, 0x100),
                        untouched(STATUS_RESOURCE_LANG_NOT_FOUND),
                    ),
                    (
                        find(base, 11, 0x040C, 0x100),
                        untouched(STATUS_RESOURCE_LANG_NOT_FOUND),
                    ),
                    (
                        find(base, 11, 0, 0x102),
                        untouched(STATUS_MESSAGE_NOT_FOUND),
                    ),
                    (find(base, 11, 0, 0xFF), untouched(STATUS_MESSAGE_NOT_FOUND)),
                    (
                        find(base, 16, 0, 0x100),
                        untouched(STATUS_RESOURCE_TYPE_NOT_FOUND),
                    ),
                    // Not an image's base.
                    (
                        find(base + 0x10, 11, 0, 0x100),
                        untouched(STATUS_RESOURCE_DATA_NOT_FOUND),
                    ),
                ]
            })
        };
        // SAFETY: address space the test reserved and never mapped.
        unsafe { map::free_va(base, pages) };
        let asked = asked.ok_or("the test's image could not be entered")?;
        if before != untouched(STATUS_RESOURCE_DATA_NOT_FOUND) {
            return Err("a message was found at an address where no image is loaded");
        }
        if asked.iter().any(|(got, expected)| got != expected) {
            return Err("a message was not found where its table has it, or not refused as it is");
        }
        // The kernel's own image has no resources.
        if find(nk_bootinfo::KERNEL_BASE, 11, 0, 1) != untouched(STATUS_RESOURCE_DATA_NOT_FOUND) {
            return Err("the kernel's image, which has no resources, had a message");
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "asked is a fixed 10-element test array"
        )]
        {
            Ok(asked.len() as u32 + 2)
        }
    }

    /// `RtlPcToFileName`: the kernel's own code is in `ntoskrnl.exe`; a
    /// short buffer takes what it holds; no image, no name.
    pub(crate) fn pc_to_file_name_test() -> Result<(), &'static str> {
        let name_of = |pc: u64, room: u16| {
            let mut buffer = [0xFFFFu16; 16];
            let mut name = UNICODE_STRING {
                Length: 0x7777,
                MaximumLength: room * 2,
                Buffer: buffer.as_mut_ptr(),
            };
            // SAFETY: a counted string over a local of sixteen units, of
            // which it claims `room`.
            let status = unsafe { RtlPcToFileName(pc as *const c_void, &raw mut name) };
            (status, name.Length, buffer)
        };
        let here = pc_to_file_name_test as *const () as u64;
        let (status, length, buffer) = name_of(here, 16);
        let expected: alloc::vec::Vec<u16> = "ntoskrnl.exe".encode_utf16().collect();
        if status != STATUS_SUCCESS
            || length != 24
            || buffer[..12] != expected[..]
            || buffer[12] != 0
            || buffer[13] != 0xFFFF
        {
            return Err("the kernel's own code is not in ntoskrnl.exe, terminated");
        }
        let (status, length, buffer) = name_of(here, 4);
        if status != STATUS_SUCCESS
            || length != 8
            || buffer[..4] != expected[..4]
            || buffer[4] != 0xFFFF
        {
            return Err("a short buffer was not given as much of the name as it holds");
        }
        let (status, length, buffer) = name_of(0x1000, 16);
        if status != STATUS_NOT_FOUND || length != 0x7777 || buffer[0] != 0xFFFF {
            return Err("an address in no image was given a file name");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
