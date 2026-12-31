//! WDK driver DDI exports extracted from `kernel/memory/cache.rs`.

#![allow(non_snake_case)]

use super::super::PAGE_SIZE;
use super::super::cache::*;
use super::super::pfn::{self};
use super::super::section::{self};
use crate::arch;
use crate::lib::memory::pt::Arch;

/// [`MmSetAddressRangeModified`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmsetaddressrangemodified):
/// mark currently valid pages in `[address, address + length)` as modified in
/// the PFN database so the next flush writes them back to disk.
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmSetAddressRangeModified(
    address: *mut core::ffi::c_void,
    length: usize,
) -> u8 {
    if address.is_null() || length == 0 {
        return 0;
    }
    let va = address.addr();
    if is_cache_va(va as u64) {
        return u8::from(set_range_modified(va, length));
    }
    // Also support user-space mapped views in the current process; reject
    // non-cache kernel addresses and any wraparound before walking user PTEs.
    let user_limit = crate::lib::memory::probe::USER_PROBE_ADDRESS;
    let va_u64 = va as u64;
    let Some(raw_end) = va_u64.checked_add(length as u64) else {
        return 0;
    };
    let Some(end) = raw_end.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return 0;
    };
    if va_u64 >= user_limit || end > user_limit {
        return 0;
    }
    crate::process::process::with_active_address_space(|proc| {
        let Some(space) = proc.space() else {
            return 0;
        };
        let start = va_u64 & !(PAGE_SIZE as u64 - 1);
        let a = arch::pt_arch();
        let guard = space.read();
        let mut marked = false;
        let mut g = pfn::lock();
        let mut page = start;
        while page < end {
            let e = guard.read_pte(page);
            if a.present(e) {
                let pfn = a.addr(e).pfn();
                let db = &mut pfn::frames(&mut g).db;
                if pfn.raw() < db.len().raw() {
                    db.mark_modified(pfn);
                    marked = true;
                }
            }
            page += PAGE_SIZE as u64;
        }
        u8::from(marked)
    })
    .unwrap_or(0)
}

/// [`MmPrefetchPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmprefetchpages):
/// read the listed pages of each file's data section into memory, onto
/// standby, for later views and faults to find; read before returning.
/// A failed read is not the caller's concern, as it is not on Windows: a
/// fault on the page later reads it again. Image sections, which NK does
/// not yet have, stop the system by name; a file with no data section,
/// which Windows does not check for, is `STATUS_INVALID_PARAMETER_2`.
///
/// # Safety
/// `lists` holds `count` pointers to read lists whose files are live.
/// Called at `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmPrefetchPages(count: u32, lists: *const *const u8) -> NTSTATUS {
    for i in 0..count as usize {
        // SAFETY: `lists` holds `count` valid read-list pointers per caller contract.
        let list = unsafe { lists.wrapping_add(i).read() };
        // SAFETY: each read list begins with a `ReadList` header.
        let header = unsafe { list.cast::<ReadList>().read_unaligned() };
        // SAFETY: elements immediately follow the `ReadList` header.
        let elements = unsafe { list.add(size_of::<ReadList>()) }.cast::<u64>();
        if header.file.is_null() {
            return STATUS_INVALID_PARAMETER_2;
        }
        // SAFETY: `header.file` is a live `FILE_OBJECT` per caller contract.
        let file_ref = unsafe {
            crate::object::object::ObRef::<nk_ntabi::io::FILE_OBJECT>::new_typed(header.file)
        };
        if header.is_image != 0 {
            let Some(img) = section::clone_image_backing(&file_ref) else {
                return STATUS_INVALID_PARAMETER_2;
            };
            for e in 0..header.entries as usize {
                // SAFETY: `elements` holds `header.entries` valid `u64` offsets.
                let offset = unsafe { elements.wrapping_add(e).read_unaligned() };
                img.prefetch_page(crate::rt::usize_from_u64(offset / PAGE_SIZE as u64));
            }
            continue;
        }
        let s = match section::existing_section(&file_ref) {
            Some(Ok(s)) => s,
            Some(Err(status)) => return status.as_raw(),
            None => return STATUS_INVALID_PARAMETER_2,
        };
        for e in 0..header.entries as usize {
            // SAFETY: `elements` holds `header.entries` valid `u64` offsets.
            let offset = unsafe { elements.wrapping_add(e).read_unaligned() };
            const { assert!(PAGE_SIZE <= u32::MAX as usize) };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "PAGE_SIZE (4096) fits in u32 (compile-time asserted)"
            )]
            let page_bytes = PAGE_SIZE as u32;
            if let Ok(p) = prefetch_for_cc(&s, offset, page_bytes, 0) {
                let _ = wait_prefetch(p);
            }
        }
    }
    STATUS_SUCCESS
}
