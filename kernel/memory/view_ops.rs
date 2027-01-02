//! Safe user-mode section and view operations extracted from
//! `kernel/memory/view.rs`: section creation/open/query, view mapping and
//! generation-checked unmapping, mapped-file identity comparison, and
//! `NtFlushVirtualMemory`.

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use super::PAGE_SIZE;
use super::pfn;
use super::section;
use super::space::AddressSpace;
use super::view::{
    PAGE_MASK, PendingProcessView, PendingView, UserSection, adjust_data_view_counts,
    create_file_section_from_object, create_pagefile_section_named, section_commit_page,
};
use super::vm::resolve_target_process;
use crate::arch;
use crate::lib::memory::protect::{
    MEM_LARGE_PAGES, MEM_TOP_DOWN, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE, valid_section_protect, view_protect_compatible,
};
use crate::lib::memory::pt::Arch;
use crate::lib::memory::vad::{ALLOC_GRANULARITY, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind};
use crate::lib::object::handles::Attributes;
use crate::object::{handle, object};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor, UserVa};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::mm::{
    SEC_BASED, SEC_COMMIT, SEC_FILE, SEC_IMAGE, SEC_IMAGE_NO_EXECUTE, SEC_LARGE_PAGES,
    SEC_NO_CHANGE, SEC_NOCACHE, SEC_PROTECTED_IMAGE, SEC_RESERVE, SEC_WRITECOMBINE,
    SECTION_BASIC_INFORMATION, SECTION_BASIC_INFORMATION_CLASS, SECTION_IMAGE_INFORMATION,
    SECTION_IMAGE_INFORMATION_CLASS, VIEW_SHARE, VIEW_UNMAP,
};
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_OPENIF};
use nk_ntabi::status::*;

/// Map a view of `section` into the current process's address space, returning
/// an owned [`PendingProcessView`] whose [`Drop`] performs a generation-checked
/// rollback unless [`PendingProcessView::commit`] is called.
pub(crate) fn map_view_in_current_pending(
    section: &object::ObRef<section::Section>,
    section_offset: u64,
    req_view_size: u64,
    win32_protect: u32,
) -> Result<PendingProcessView, NtError> {
    let proc_ref = crate::process::process::active_address_space_ref()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let Some(space) = proc_ref.space() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    let (pending, _) = map_view_in_space_pending(
        section,
        space,
        0,
        section_offset,
        req_view_size,
        0,
        0,
        win32_protect,
        USER_PROBE_VA,
    )?;
    let generation = pending.generation();
    let (base, size) = pending.commit();
    Ok(PendingProcessView {
        process: proc_ref,
        base,
        size,
        generation,
        committed: false,
    })
}

/// Core view mapping returning a generation-guarded [`PendingView`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn map_view_in_space_pending<'a>(
    section: &object::ObRef<section::Section>,
    space: &'a AddressSpace,
    req_base: u64,
    section_offset: u64,
    req_view_size: u64,
    commit_size: u64,
    alloc_type: u32,
    win32_protect: u32,
    max_va: u64,
) -> Result<(PendingView<'a>, NTSTATUS), NtError> {
    let section_body = section.as_ptr();
    let Some(user_sec) = section.user_section() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    let sec_size = section.size();
    let is_image = user_sec.is_image();

    let (section_offset, req_view_size) = if !is_image {
        if !valid_section_protect(win32_protect) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PAGE_PROTECTION));
        }
        if !view_protect_compatible(user_sec.section_protect(), win32_protect) {
            return Err(nk_ntabi::nt_err!(STATUS_SECTION_PROTECTION));
        }
        if req_base != 0 && !req_base.is_multiple_of(ALLOC_GRANULARITY) {
            return Err(nk_ntabi::nt_err!(STATUS_MAPPED_ALIGNMENT));
        }
        // Windows rounds non-image `SectionOffset` down to 64 KiB allocation
        // granularity and grows a non-zero `ViewSize` by the rounding delta
        // (`win32k` maps shared-section views at sub-64 KiB offsets).
        let aligned = section_offset & !(ALLOC_GRANULARITY - 1);
        let delta = section_offset - aligned;
        let adj_size = if req_view_size == 0 {
            0
        } else {
            req_view_size
                .checked_add(delta)
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_VIEW_SIZE))?
        };
        (aligned, adj_size)
    } else {
        if section_offset != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_6));
        }
        (0, req_view_size)
    };

    if section_offset >= sec_size {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_VIEW_SIZE));
    }
    let max_view = sec_size - section_offset;
    let Some(max_view_aligned) = max_view.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_VIEW_SIZE));
    };
    let view_size = if req_view_size == 0 {
        max_view_aligned
    } else {
        let Some(rounded) = req_view_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_VIEW_SIZE));
        };
        if rounded > max_view_aligned {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_VIEW_SIZE));
        }
        rounded
    };

    let share_write = !is_image
        && matches!(
            win32_protect & 0xFF,
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE
        );

    let is_reserve_pf =
        matches!(user_sec, UserSection::Pagefile(pf) if (pf.alloc_attrs & SEC_RESERVE) != 0);
    if is_reserve_pf && commit_size > 0 {
        let to_commit = commit_size.min(view_size).div_ceil(PAGE_SIZE as u64);
        let first_pg = section_offset / PAGE_SIZE as u64;
        for i in 0..to_commit {
            section_commit_page(section, first_pg + i)?;
        }
    }

    let mut inner = space.lock();
    if inner.is_closing() {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    if inner.vad_len() >= super::vm::MAX_VADS_PER_PROCESS {
        return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
    }
    let (base, status) = if is_image {
        let UserSection::Image(img, _) = user_sec else {
            unreachable!();
        };
        const MEM_DIFFERENT_IMAGE_BASE_OK: u32 = 0x0080_0000;
        let relocated_status = if (alloc_type & MEM_DIFFERENT_IMAGE_BASE_OK) != 0 {
            // `fault_image_page` relocates pages on demand in the kernel; tell
            // `ntdll!LdrpCompleteMapModule` not to double-relocate in user mode.
            STATUS_SUCCESS
        } else {
            STATUS_IMAGE_NOT_AT_BASE
        };
        if req_base != 0 {
            let aligned = req_base & !(ALLOC_GRANULARITY - 1);
            if aligned < MIN_USER_VA
                || aligned
                    .checked_add(view_size)
                    .is_none_or(|e| e > USER_PROBE_VA)
                || inner.vad_overlaps(aligned, aligned + view_size)
            {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            let st = if aligned == img.preferred_base {
                STATUS_SUCCESS
            } else {
                relocated_status
            };
            (aligned, st)
        } else if img.preferred_base >= MIN_USER_VA
            && img
                .preferred_base
                .checked_add(view_size)
                .is_some_and(|e| e <= max_va && !inner.vad_overlaps(img.preferred_base, e))
        {
            // Deterministic base: prefer the PE image's own `ImageBase` when free!
            (img.preferred_base, STATUS_SUCCESS)
        } else {
            let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
            let pref_min = if max_va > 0x0001_8000_0000u64 {
                0x0001_8000_0000u64
            } else {
                MIN_USER_VA
            };
            let found = inner
                .vad_find_gap(view_size, ALLOC_GRANULARITY, top_down, pref_min, max_va)
                .or_else(|| {
                    inner.vad_find_gap(view_size, ALLOC_GRANULARITY, top_down, MIN_USER_VA, max_va)
                });
            let Some(found) = found else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_MEMORY));
            };
            (found, relocated_status)
        }
    } else if req_base != 0 {
        let aligned = req_base & !(ALLOC_GRANULARITY - 1);
        if aligned < MIN_USER_VA
            || aligned
                .checked_add(view_size)
                .is_none_or(|e| e > USER_PROBE_VA)
            || inner.vad_overlaps(aligned, aligned + view_size)
        {
            return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
        }
        (aligned, STATUS_SUCCESS)
    } else {
        let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
        let Some(found) =
            inner.vad_find_gap(view_size, ALLOC_GRANULARITY, top_down, MIN_USER_VA, max_va)
        else {
            return Err(nk_ntabi::nt_err!(STATUS_NO_MEMORY));
        };
        (found, STATUS_SUCCESS)
    };

    let end = base + view_size;

    // Take a counted `ObRef<Section>` owned by this VAD (stored in
    // `AddressSpaceInner::mapped_sections` and released when `DetachedView` is
    // consumed by `DetachedView::finish`).
    let sec_ref = section.clone();

    // Increment `ControlArea` / `ImageControlArea` view counts BEFORE inserting
    // the VAD so a concurrent `MmPurgeSection` cannot observe a published user
    // view while `user_refs == 0`.
    if let Some(ca) = sec_ref.ca()
        && let Err(st) = adjust_data_view_counts(ca, section_offset, view_size, share_write, true)
    {
        drop(inner);
        section::reap();
        drop(sec_ref);
        return Err(st);
    }
    if let Some(ica) = sec_ref.ica() {
        section::adjust_image_view_counts(ica, true);
    }

    // Untouched (`0`) leaf PTEs inside a mapped VAD lazily behave as
    // `UserSwPte::Prototype { proto_va: 0, mm_prot: 0 }`, avoiding eager
    // page-table allocation across large mapped views (`M-01`).
    // `SEC_RESERVE` pagefile sections default to uncommitted (`default_committed: false`);
    // pages must be explicitly committed via `MEM_COMMIT`, `CommitSize`, or
    // `MmCommitSessionMappedView` (paying global commit charge) before faulting in.
    let vad = Vad {
        start: base,
        end,
        protect: if is_image {
            PAGE_EXECUTE_WRITECOPY
        } else {
            win32_protect
        },
        kind: VadKind::Mapped {
            section: section_body.addr(),
            offset: section_offset,
            is_image,
            share_write,
        },
        committed_pages: if is_reserve_pf {
            commit_size.min(view_size).div_ceil(PAGE_SIZE as u64)
        } else {
            view_size / PAGE_SIZE as u64
        },
        write_watch: false,
        default_committed: !is_reserve_pf,
        generation: 0,
    };
    let Ok(generation) = inner.insert_mapped(vad, sec_ref) else {
        drop(inner);
        if let Some(ca) = section.ca() {
            adjust_data_view_counts(ca, section_offset, view_size, share_write, false).ok();
        }
        if let Some(ica) = section.ica() {
            section::adjust_image_view_counts(ica, false);
        }
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    };
    drop(inner);

    Ok((
        PendingView {
            space,
            base,
            size: view_size,
            generation,
            committed: false,
        },
        status,
    ))
}

/// Core of `NtCreateSection` / `NtCreateSectionEx` on already-captured
/// object attributes and optional maximum size.
pub(super) fn create_section_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    max_size_opt: Option<u64>,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
) -> Result<
    (
        handle::PendingHandle,
        crate::object::PendingName<section::Section>,
        bool,
    ),
    NtError,
> {
    let attrs = oa.as_ref().map_or(0, |o| o.attributes());
    let (final_ob, granted_access, existed) = create_section_object(
        rq,
        oa,
        max_size_opt,
        desired_access,
        section_page_protection,
        allocation_attributes,
        file_handle,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &final_ob,
        granted_access,
        Attributes::inheritable(attrs & OBJ_INHERIT != 0),
        kernel_handle,
    )?;
    Ok((pending, final_ob, existed))
}

/// Core section creation returning the authorized (uncommitted) section object,
/// granted access mask, and whether an existing named object was opened.
pub(super) fn create_section_object(
    rq: &Requestor<'_>,
    oa: Option<crate::syscall::capture::CapturedObjectAttributes>,
    max_size_opt: Option<u64>,
    desired_access: u32,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
) -> Result<(crate::object::PendingName<section::Section>, u32, bool), NtError> {
    const SEC_PARTITION_OWNER_HANDLE: u32 = 0x0004_0000;
    const SEC_64K_PAGES: u32 = 0x0008_0000;
    let valid_alloc = SEC_BASED
        | SEC_NO_CHANGE
        | SEC_COMMIT
        | SEC_RESERVE
        | SEC_IMAGE
        | SEC_NOCACHE
        | SEC_FILE
        | SEC_PROTECTED_IMAGE
        | SEC_WRITECOMBINE
        | SEC_LARGE_PAGES
        | SEC_PARTITION_OWNER_HANDLE
        | SEC_64K_PAGES
        | MEM_LARGE_PAGES;
    if (allocation_attributes & !valid_alloc) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_6));
    }
    if (allocation_attributes & (SEC_LARGE_PAGES | MEM_LARGE_PAGES)) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    let is_image = (allocation_attributes & SEC_IMAGE) != 0
        || (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
    let is_partition_owner = (allocation_attributes & SEC_PARTITION_OWNER_HANDLE) != 0;

    let (root, name, attrs) = match oa.as_ref() {
        Some(oa) => {
            oa.validate_for(&object::SECTION_TYPE)?;
            let n = match oa.name() {
                Some(slice) => crate::rt::try_clone_slice(slice)?,
                None => Vec::new(),
            };
            (oa.root(), n, oa.attributes())
        }
        None => (core::ptr::null_mut(), Vec::new(), 0),
    };
    rq.check_desired_access(desired_access)?;
    let assigned_sd =
        crate::security::assign_created_sd_for_type(oa.as_ref(), &object::SECTION_TYPE, false, rq);
    let assigned_sd = match assigned_sd {
        Ok(sd) => sd,
        Err(sd_err) if attrs & OBJ_OPENIF != 0 && !name.is_empty() => {
            match crate::object::open_by_name_typed::<section::Section>(
                nk_ntabi::ob::Handle::from_raw(root),
                &name,
                attrs,
                desired_access,
                rq,
            ) {
                Ok((found, granted)) => {
                    return Ok((crate::object::PendingName::untracked(found), granted, true));
                }
                Err(e)
                    if e == nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)
                        || e == nk_ntabi::nt_err!(STATUS_OBJECT_PATH_NOT_FOUND) =>
                {
                    return Err(sd_err);
                }
                Err(st) => return Err(st),
            }
        }
        Err(st) => return Err(st),
    };

    // Resolve optional namespace root directory before allocating the section.
    let ns_root = if !name.is_empty() {
        crate::object::resolve_namespace_root(nk_ntabi::ob::Handle::from_raw(root), false, rq)?
    } else {
        None
    };

    let leaf_name = (!name.is_empty()).then(|| crate::object::leaf(&name));
    let sec_ref: object::ObRef<section::Section> = if file_handle.is_null() || is_partition_owner {
        if is_image {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_FILE_FOR_SECTION));
        }
        let Some(sz) = max_size_opt.filter(|&s| s > 0) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
        };
        let committed = (allocation_attributes & SEC_RESERVE) == 0;
        create_pagefile_section_named(sz, section_page_protection, committed, leaf_name)?
    } else {
        let is_image_no_execute =
            (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
        // Per Windows `NtCreateSection` contract: `SEC_IMAGE` requires only
        // `FILE_EXECUTE` on `FileHandle` (e.g. `smss.exe` opens KnownDLLs with
        // `FILE_EXECUTE | SYNCHRONIZE` without `FILE_READ_DATA`);
        // `SEC_IMAGE_NO_EXECUTE` requires `FILE_READ_DATA`.
        let file_base = handle::lookup::<FILE_OBJECT, handle::NoAccess>(file_handle, rq)?;
        let file_checked = if is_image {
            if is_image_no_execute {
                file_base
                    .check::<crate::io::file::FileReadData>(rq)?
                    .into_inner()
            } else {
                file_base
                    .check::<crate::io::file::FileExecute>(rq)?
                    .into_inner()
            }
        } else {
            let need_exec = matches!(
                section_page_protection & 0xFF,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            );
            let need_write = matches!(
                section_page_protection & 0xFF,
                PAGE_READWRITE | PAGE_EXECUTE_READWRITE
            );
            let f = file_base.check::<crate::io::file::FileReadData>(rq)?;
            let f = if need_exec {
                f.check::<crate::io::file::FileExecute>(rq)?
                    .check::<handle::NoAccess>(rq)?
            } else {
                f.check::<handle::NoAccess>(rq)?
            };
            if need_write {
                f.check::<crate::io::file::FileWriteData>(rq)?.into_inner()
            } else {
                f.into_inner()
            }
        };
        create_file_section_from_object(
            &file_checked,
            max_size_opt,
            section_page_protection,
            allocation_attributes,
            is_image,
            leaf_name,
        )?
    };

    // Attach any explicit creation security descriptor before inserting into
    // the namespace so concurrent opens never observe the new section without
    // its DACL.
    if let Some(ref bytes) = assigned_sd
        && !crate::object::security::set_typed(&sec_ref, bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }

    // Enter into OB namespace if named.
    let inserted = if !name.is_empty() {
        crate::object::insert_named_typed(ns_root.as_ref(), &name, sec_ref, attrs, rq)?
    } else {
        crate::object::Inserted::unnamed(sec_ref)
    };
    drop(ns_root);

    inserted.authorize_or_resolve(desired_access, attrs, rq)
}

/// Core of `NtOpenSection` on already-captured object attributes.
pub(super) fn open_section_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<handle::PendingHandle, NtError> {
    oa.validate_for(&object::SECTION_TYPE)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let (found, granted) = crate::object::open_by_name_typed::<section::Section>(
        nk_ntabi::ob::Handle::from_raw(root),
        &name,
        oa_attrs,
        desired_access,
        rq,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes::inheritable(oa_attrs & OBJ_INHERIT != 0),
        kernel_handle,
    )?;
    Ok(pending)
}

/// Result of querying a section object for `NtQuerySection`.
pub(super) enum SectionQueryResult {
    Basic(SECTION_BASIC_INFORMATION),
    Image(SECTION_IMAGE_INFORMATION),
}

/// Core of `NtQuerySection`: look up the section and return the requested struct.
pub(super) fn query_section_core(
    rq: &Requestor<'_>,
    section_handle: nk_ntabi::ob::Handle,
    section_information_class: u32,
) -> Result<SectionQueryResult, NtError> {
    let sec_ob = handle::lookup::<section::Section, section::SectionQuery>(section_handle, rq)?;
    let Some(user_sec) = sec_ob.user_section() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };

    match section_information_class {
        SECTION_BASIC_INFORMATION_CLASS => {
            let size = sec_ob.size();
            Ok(SectionQueryResult::Basic(SECTION_BASIC_INFORMATION {
                BaseAddress: match user_sec {
                    UserSection::Image(img, _) => img.preferred_base,
                    _ => 0,
                },
                AllocationAttributes: user_sec.alloc_attrs(),
                _pad0: 0,
                MaximumSize: size as i64,
            }))
        }
        SECTION_IMAGE_INFORMATION_CLASS => {
            let UserSection::Image(img, _) = user_sec else {
                return Err(nk_ntabi::nt_err!(STATUS_SECTION_NOT_IMAGE));
            };
            Ok(SectionQueryResult::Image(img.info))
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// Notify registered image-load callbacks after a mapped section view commits.
pub(super) fn notify_mapped_image(
    section: &object::ObRef<section::Section>,
    target_pid: u64,
    base: u64,
    size: u64,
) {
    if crate::process::notify::has_image_callbacks()
        && let Some(UserSection::Image(img, _)) = section.user_section()
    {
        crate::process::notify::notify_image_load(crate::process::notify::ImageLoadInfo {
            name_utf16: &img.file_name,
            pid: target_pid,
            base,
            size: crate::rt::usize_from_u64(size),
            system_mode: false,
        });
    }
}

/// Core of `NtMapViewOfSection` / `NtMapViewOfSectionEx`: validate section and
/// target process handles, invoke `read_inputs` to capture caller in/out args,
/// map the view, invoke `write_outputs`, and commit + notify on success.
#[allow(clippy::too_many_arguments)]
pub(super) fn map_view_of_section_core<W>(
    rq: &Requestor<'_>,
    section_handle: nk_ntabi::ob::Handle,
    process_handle: nk_ntabi::ob::Handle,
    zero_bits: usize,
    commit_size: usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
    read_inputs: impl FnOnce() -> Result<(u64, u64, Option<i64>, W), NtError>,
    write_outputs: impl FnOnce(W, u64, u64, Option<i64>) -> Result<(), NtError>,
) -> NtResult {
    if inherit_disposition != VIEW_SHARE && inherit_disposition != VIEW_UNMAP {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_8));
    }
    let sec_base = handle::lookup::<section::Section, section::SectionMapRead>(section_handle, rq)?;
    let sec_ob = match win32_protect & 0xFF {
        PAGE_READWRITE => sec_base.check::<section::SectionMapWrite>(rq)?.into_inner(),
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY => sec_base
            .check::<section::SectionMapExecute>(rq)?
            .into_inner(),
        PAGE_EXECUTE_READWRITE => sec_base
            .check::<section::SectionMapWrite>(rq)?
            .check::<section::SectionMapExecute>(rq)?
            .into_inner(),
        _ => sec_base.into_inner(),
    };
    let target =
        resolve_target_process::<crate::process::process::ProcessVmOperation>(rq, process_handle)?;
    let space = target.space()?;
    let target_pid = target.pid();
    let (req_base, req_view_size, req_offset_opt, wb) = read_inputs()?;
    let req_offset = match req_offset_opt {
        None => 0u64,
        Some(v) => u64::try_from(v).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_6))?,
    };
    let max_va = super::vm::zero_bits_ceiling(zero_bits)?;

    let (pending, status) = map_view_in_space_pending(
        &sec_ob,
        space,
        req_base,
        req_offset,
        req_view_size,
        commit_size as u64,
        allocation_type,
        win32_protect,
        max_va,
    )?;
    let out_base = pending.base();
    let out_size = pending.size();
    let aligned_off = req_offset_opt.map(|_| (req_offset & !(ALLOC_GRANULARITY - 1)) as i64);
    write_outputs(wb, out_base, out_size, aligned_off)?;
    let _ = pending.commit();
    notify_mapped_image(&sec_ob, target_pid, out_base, out_size);
    NtSuccess::from_status(status)
}

/// Unmap the mapped view containing `base_va` from `space`.
pub(crate) fn unmap_view_in_space(space: &AddressSpace, base_va: u64) -> NTSTATUS {
    unmap_view_in_space_checked(space, base_va, None)
}

/// Unmap the mapped view starting at `base_va` from `space` ONLY if its
/// [`Vad::generation`] matches `expected_gen`.
pub(crate) fn unmap_view_if_generation(
    space: &AddressSpace,
    base_va: u64,
    expected_gen: u64,
) -> NTSTATUS {
    unmap_view_in_space_checked(space, base_va, Some(expected_gen))
}

fn unmap_view_in_space_checked(
    space: &AddressSpace,
    base_va: u64,
    expected_gen: Option<u64>,
) -> NTSTATUS {
    let va = base_va & !PAGE_MASK;
    let detached = {
        let mut inner = space.lock();
        if inner.torn_down {
            return STATUS_PROCESS_IS_TERMINATING;
        }
        let Some(found) = inner.vad_containing(va).copied() else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        if !matches!(found.kind, VadKind::Mapped { .. }) {
            return STATUS_NOT_MAPPED_VIEW;
        }
        if let Some(gen_id) = expected_gen
            && (found.start != va || found.generation != gen_id)
        {
            return STATUS_NOT_MAPPED_VIEW;
        }
        if inner.is_secured(found.start, found.end) {
            return STATUS_CONFLICTING_ADDRESSES;
        }
        // Detach the VAD, clear all PTEs, flush TLBs, and prune emptied page
        // tables BEFORE dropping `space.lock()`, preventing any concurrent
        // map/allocate from reusing this VA range while old PTEs are still
        // being torn down.
        let Some(detached) = inner.detach_mapped(found.start, true) else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        inner.prune_empty_tables(found.start, found.end, true);
        inner.clear_locks_in(found.start, found.end);
        detached
    };
    detached.finish();
    STATUS_SUCCESS
}

/// [`NtUnmapViewOfSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection).
pub(crate) fn unmap_view_of_section(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
) -> NtResult {
    unmap_view_of_section_ex(rq, process_handle, base_address, 0)
}

/// [`NtUnmapViewOfSectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection).
pub(crate) fn unmap_view_of_section_ex(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
    _flags: u32,
) -> NtResult {
    let target =
        resolve_target_process::<crate::process::process::ProcessVmOperation>(rq, process_handle)?;
    let space = target.space()?;
    let st = unmap_view_in_space(space, base_address.addr() as u64);
    NtSuccess::from_status(st)
}

/// [`NtAreMappedFilesTheSame`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// compare whether two mapped user addresses in the current process refer to
/// the same backing file (`STATUS_SUCCESS`), different files
/// (`STATUS_NOT_SAME_DEVICE`), or are not both file-backed mapped views
/// (`STATUS_INVALID_ADDRESS`).
pub(crate) fn are_mapped_files_the_same(
    _rq: &Requestor<'_>,
    file1_mapped_as_an_image: UserVa,
    file2_mapped_as_file: UserVa,
) -> NtResult {
    let va1 = (file1_mapped_as_an_image.addr() as u64) & !PAGE_MASK;
    let va2 = (file2_mapped_as_file.addr() as u64) & !PAGE_MASK;
    if !(MIN_USER_VA..USER_PROBE_VA).contains(&va1) || !(MIN_USER_VA..USER_PROBE_VA).contains(&va2)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    }
    let proc_ref = crate::process::process::active_address_space_ref()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS))?;
    let Some(space) = proc_ref.space() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    let inner = space.read();
    let (Some(v1), Some(v2)) = (inner.vad_containing(va1), inner.vad_containing(va2)) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    let (Some(b1), Some(b2)) = (inner.section_of(v1.start), inner.section_of(v2.start)) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };

    // Extract `(sop_addr, Option<&[u16]>)` for each file-backed section.
    fn file_identity(body: &section::Section) -> Option<(usize, Option<&[u16]>)> {
        let usec = body.user_section()?;
        match usec {
            UserSection::DataFile(d) => {
                let sop = body
                    .ca()
                    .and_then(|ca| ca.as_ref().sop)
                    .map_or(0, |s| s.as_ptr().addr());
                Some((
                    sop,
                    (!d.file_name.is_empty()).then_some(d.file_name.as_slice()),
                ))
            }
            UserSection::Image(img, _) => {
                let sop = body.ica().map_or(0, |ica| ica.as_ref().sop.as_ptr().addr());
                Some((
                    sop,
                    (!img.file_name.is_empty()).then_some(img.file_name.as_slice()),
                ))
            }
            UserSection::Pagefile(_) | UserSection::PhysicalMemory => None,
        }
    }

    let (Some((sop1, name1)), Some((sop2, name2))) = (file_identity(b1), file_identity(b2)) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    if sop1 != 0 && sop2 != 0 {
        if sop1 == sop2 {
            Ok(NtSuccess::SUCCESS)
        } else {
            Err(nk_ntabi::nt_err!(STATUS_NOT_SAME_DEVICE))
        }
    } else if core::ptr::eq(b1, b2) || (name1.is_some() && name1 == name2) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_NOT_SAME_DEVICE))
    }
}

/// Core of `NtFlushVirtualMemory`: flush dirty pages in `[req_base, req_base + req_size)`
/// and return `(flush_start, flush_len, iosb)`.
pub(super) fn flush_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
) -> Result<(u64, u64, IO_STATUS_BLOCK), NtError> {
    let target =
        resolve_target_process::<crate::process::process::ProcessVmOperation>(rq, process_handle)?;
    let space = target.space()?;
    let start = req_base & !PAGE_MASK;
    let (flush_start, flush_len, ca_and_off) = {
        let inner = space.lock();
        if inner.torn_down {
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }
        let Some(vad) = inner.vad_containing(start).copied() else {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_MAPPED_VIEW));
        };
        let end = if req_size == 0 {
            vad.end
        } else {
            req_base
                .checked_add(req_size)
                .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
                .map_or(vad.end, |e| e.min(vad.end))
        };
        let ca_info = if let VadKind::Mapped {
            offset,
            share_write: true,
            ..
        } = vad.kind
        {
            let sec_ref = inner.section_ref_of(vad.start);
            let sop = sec_ref
                .as_ref()
                .and_then(|s| s.ca())
                .and_then(|ca| ca.as_ref().sop);
            if let (Some(sec_ref), Some(sop)) = (sec_ref, sop) {
                // Transfer hardware dirty bits to PFN database and atomically clear
                // the hardware dirty bit without racing against Accessed updates.
                let arch_pt = arch::pt_arch();
                let mut tlb = super::TlbBatch::for_space(inner.root());
                inner.walk_ptes(start, end, |va, slot| {
                    let pte = slot.load(Ordering::Relaxed);
                    if arch_pt.present(pte) && arch_pt.dirty(pte) {
                        let clear_bits = pte ^ arch_pt.clean(pte);
                        let observed = if clear_bits != 0 {
                            slot.fetch_and(!clear_bits, Ordering::AcqRel)
                        } else {
                            pte
                        };
                        if arch_pt.present(observed) && arch_pt.dirty(observed) {
                            let frame = arch_pt.addr(observed).pfn();
                            let mut g = pfn::lock();
                            pfn::frames(&mut g).db.mark_modified(frame);
                            tlb.note_page(va);
                        }
                    }
                    true
                });
                drop(tlb);
                // `sec_ref` holds a counted `ObRef<Section>` across the flush so a
                // concurrent `NtUnmapViewOfSection` cannot tear down `ca`/`sop`
                // while `flush_section` runs outside `space.lock()`.
                Some((sec_ref, sop, offset + (start - vad.start)))
            } else {
                None
            }
        } else {
            None
        };
        (start, end - start, ca_info)
    };

    let iosb = if let Some((_sec_ref, sop, file_off)) = ca_and_off {
        // Chunk lengths > 16 MiB so `flush_section`'s `u32` byte-length
        // parameter never truncates large views.
        const FLUSH_CHUNK: u64 = 16 * 1024 * 1024;
        let mut done = 0u64;
        let mut last = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        while done < flush_len {
            let part = (flush_len - done).min(FLUSH_CHUNK) as u32;
            let chunk_iosb = super::flush::flush_section(
                sop,
                Some((file_off + done, part)),
                Some(crate::fsrtl::acquire::CC_FLUSH),
            );
            last.Information = last.Information.saturating_add(chunk_iosb.Information);
            if nt_error(chunk_iosb.Status) {
                last.Status = chunk_iosb.Status;
                break;
            }
            done += u64::from(part);
        }
        last
    } else {
        IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: crate::rt::usize_from_u64(flush_len),
        }
    };

    Ok((flush_start, flush_len, iosb))
}
