//! WDK driver DDI exports extracted from `kernel/rtl/image.rs`.

#![allow(non_snake_case)]

use super::super::image::*;
use crate::executive::locale::{interface_language, system_language};
use crate::loader;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_pe::resources::{self, ResourceError};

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
        let languages = resources::languages(
            lang_id,
            interface_language(),
            interface_language(),
            system_language(),
        );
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
            Ok(Some(nk_pe::exports::Export::Rva(rva))) => Some(rva),
            _ => None,
        }
    })
    .flatten();
    match found {
        Some(rva) => dll_base.wrapping_byte_add(rva as usize),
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
        let languages = resources::languages(
            lang_id,
            interface_language(),
            interface_language(),
            system_language(),
        );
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
        let ptr = dll_handle.wrapping_byte_add(data.rva as usize);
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
        let ptr = dll_handle.wrapping_byte_add(dir_rva as usize);
        // SAFETY: per the contract.
        unsafe {
            resource_directory.write_unaligned(ptr);
        }
    }
    STATUS_SUCCESS
}

/// The headers of the image at `base`, in its first `size` bytes if that
/// is given, or null.
///
/// # Safety
/// `base` points to a DOS header, and the headers it leads to are readable.
unsafe fn nt_header(base: *mut c_void, size: Option<u64>) -> *mut c_void {
    // SAFETY: per the contract.
    let dos = unsafe { base.cast::<[u8; 0x40]>().read_unaligned() };
    let Some(place) = nk_pe::nt_header_place(&dos, size) else {
        return core::ptr::null_mut();
    };
    let header = base.wrapping_byte_add(place);
    // SAFETY: per the contract.
    let signature = unsafe { header.cast::<[u8; 4]>().read_unaligned() };
    if signature == *b"PE\0\0" {
        header
    } else {
        core::ptr::null_mut()
    }
}

/// `RtlImageNtHeaderEx` (imported by `ci.dll`): [`RtlImageNtHeader`] in an
/// image of `size` bytes. Flag 1 asks for no range check; flag 2 changes
/// nothing that was seen, and there is no other
/// (`oracle/user/rtl-more.txt`).
///
/// # Safety
/// `base` is null, -1, or an image readable for `size` bytes (with flag 1,
/// to the end of its headers); `header` is null or writable.
pub(crate) unsafe extern "C" fn RtlImageNtHeaderEx(
    flags: u32,
    base: *mut c_void,
    size: u64,
    header: *mut *mut c_void,
) -> NTSTATUS {
    if header.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: not null, so writable per the contract.
    unsafe { header.write_unaligned(core::ptr::null_mut()) };
    if flags & !3 != 0 || base.is_null() || base.addr() == usize::MAX {
        return STATUS_INVALID_PARAMETER;
    }
    let checked = (flags & 1 == 0).then_some(size);
    if checked.is_some_and(|size| size < 0x40) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // SAFETY: per the contract; a checked image has its DOS header, and
    // headers are only looked for within `size`.
    let found = unsafe { nt_header(base, checked) };
    if found.is_null() {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // SAFETY: as above.
    unsafe { header.write_unaligned(found) };
    STATUS_SUCCESS
}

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
    // SAFETY: per the contract.
    unsafe { nt_header(base, None) }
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
/// buffer holds. `STATUS_NOT_FOUND` for an address in no image (walks the
/// loaded module list; driver-observed contract, see `doc/BUGS.md`).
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
