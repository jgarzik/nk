//! The driver image loader: PE file in, relocated and bound image mapped
//! with per-section protections out.
//!
//! The PE work is `lib/pe`, the same code nkload maps the kernel with.
//! This module supplies memory and the import resolver.
//!
//! An import from `ntoskrnl.exe` or `hal.dll` is bound to the kernel's
//! export table. An import from any other module is bound to that
//! module's export directory: the module is an export driver, a library,
//! loaded when the first image that imports from it is loaded and
//! unloaded when the last one goes
//! ([Creating Export Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/creating-export-drivers)).
//! Loading and unloading are one at a time, under a mutex a thread can
//! sleep on: a load calls a library's `DllInitialize`, and loads another
//! image from inside itself.

#![allow(non_snake_case)]

use crate::executive::pushlock::{PassiveRank, PushLock, RankedMutex};
use crate::kcore::seh::{self, Guard, Unhandled};
use crate::kcore::{Rank, SpinLock};
use crate::memory::{self, PAGE_SIZE, map};
use crate::{arch, export};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_bootinfo::BootInfo;
use nk_kcore::BootOnce;
use nk_memory::pt::Prot;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_pe::exports::{Export, Exports, forward_target};
use nk_pe::modules::{Module, Modules};
use nk_pe::{Bind, Pe, PeError, Symbol};

/// The loader's hand-off block, for the files it read from the boot
/// volume.
static BOOT: BootOnce<&'static BootInfo> = BootOnce::new();

/// The name Windows' own module list gives the kernel image.
const KERNEL_NAME: &[u8] = b"ntoskrnl.exe";

/// A frame of zeros, mapped wherever an image's view has nothing to
/// show. Never written.
static ZERO_FRAME: BootOnce<memory::Pa> = BootOnce::new();

/// Map the view of an image of `pages` pages laid out in the frames at
/// `phys`: a second mapping of the whole image, read-only, through which
/// the kernel reads its function table and code.
///
/// A page of a section the image cannot write shows that page. Every
/// other page (writable data, a gap between sections) shows zeros. So
/// no byte of the view changes or faults, and a slice over all of it is
/// sound whatever the image's own code is doing. `flags` gives the
/// section characteristics of the page at an RVA.
fn map_view(phys: memory::Pa, pages: usize, flags: impl Fn(u32) -> Option<u32>) -> Option<u64> {
    let mut mapping = map::KernelMapping::reserve(pages)?;
    for page in 0..pages {
        let rva = u32::try_from(page * PAGE_SIZE).ok()?;
        let constant = flags(rva).is_some_and(|f| f & nk_pe::SCN_MEM_WRITE == 0);
        let frame = if constant {
            phys.saturating_add(u64::from(rva))
        } else {
            *ZERO_FRAME.get()
        };
        mapping.map_page(page, frame, Prot::RO).ok()?;
    }
    Some(mapping.into_raw())
}

fn unmap_view(view: u64, pages: usize) {
    // SAFETY: the loader's own temporary view, which it is done with.
    drop(unsafe { map::KernelMapping::from_raw(view, pages, true) });
}

/// Ref-pinned read-only view of a loaded image registered in [`MODULES`].
///
/// Holding a `ModuleView` increments the image's `view_users` count in
/// `MODULES`, preventing [`drain_remove_module`] from removing the module or
/// unmapping its read-only view until the `ModuleView` is dropped. Therefore
/// [`ModuleView::bytes`] yields a safe slice whose lifetime is bounded by
/// `&self`.
pub(crate) struct ModuleView {
    module: Module,
}

impl ModuleView {
    /// Metadata for the pinned image.
    #[inline]
    pub(crate) fn module(&self) -> &Module {
        &self.module
    }

    /// The entire read-only view of this image, safe for the borrow of `self`.
    #[inline]
    pub(crate) fn bytes(&self) -> &[u8] {
        #[expect(
            clippy::disallowed_methods,
            reason = "ModuleView pins immutable NK-mapped PE image view"
        )]
        // SAFETY: `self` owns one `view_users` pin in `MODULES`, preventing
        // `drain_remove_module` / `unmap_view` from unmapping `self.module.view`
        // while `self` is borrowed; `map_view` mapped `size` immutable bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.module.view as *const u8,
                crate::rt::usize_from_u64(self.module.size),
            )
        }
    }
}

impl Drop for ModuleView {
    fn drop(&mut self) {
        MODULES.lock().unpin_view(self.module.base);
    }
}

/// Pin the loaded image containing `address` so its read-only view cannot be
/// unmapped while the returned [`ModuleView`] is alive.
pub(crate) fn pin_module(address: u64) -> Option<ModuleView> {
    MODULES
        .lock()
        .pin_view(address)
        .map(|module| ModuleView { module })
}

/// Mark the module at `base` as closing its view and wait until every active
/// [`ModuleView`] reader drops before removing it from [`MODULES`].
fn drain_remove_module(base: u64) -> Option<Module> {
    loop {
        match MODULES.lock().try_remove_for_unmap(base)? {
            Ok(module) => return Some(module),
            Err(()) => {
                // Sleep briefly rather than `yield_now()` so a higher-priority
                // unloader cannot starve a lower-priority `ModuleView` holder
                // on a single-CPU system.
                // SAFETY: relative delay wait at PASSIVE_LEVEL with no object.
                unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
            }
        }
    }
}

/// Remember where the boot files are, and enter the kernel's own image
/// in the table of loaded images.
pub(crate) fn init(info: &'static BootInfo) -> Result<(), &'static str> {
    BOOT.init(info);
    LOADER.mutex.init();
    let zero = memory::OwnedFrame::alloc().ok_or("no memory for the frame of zeros")?;
    map::set_direct_writable_range(zero.pa(), 1, false)
        .map_err(|_| "cannot write-protect zero frame")?;
    let zero_pa = zero.into_pa();
    crate::testhooks::note_zero_frame(zero_pa.raw());
    ZERO_FRAME.init(zero_pa);
    let kernel_phys = memory::Pa::new(info.kernel_phys);
    #[expect(
        clippy::disallowed_methods,
        reason = "immutable boot-time kernel PE header page mapped by nkload"
    )]
    // SAFETY: the loader laid the kernel image out in `kernel_size`
    // bytes at `kernel_phys`, whose first page holds its headers.
    let first = unsafe {
        core::slice::from_raw_parts(
            memory::phys_to_virt(kernel_phys),
            crate::rt::usize_from_u64(info.kernel_size).min(PAGE_SIZE),
        )
    };
    let headers = nk_pe::image_headers(first).map_err(|_| "the kernel image has no headers")?;
    let pages = crate::rt::usize_from_u64(info.kernel_size).div_ceil(PAGE_SIZE);
    let view = map_view(kernel_phys, pages, |rva| {
        nk_pe::image_page_flags(first, rva)
    })
    .ok_or("no memory for the view of the kernel image")?;
    let kernel = Module::new(
        KERNEL_NAME,
        nk_bootinfo::KERNEL_BASE,
        info.kernel_size,
        headers.dir(nk_pe::DIR_EXCEPTION),
        view,
    )
    .ok_or("the kernel image cannot be described")?;
    MODULES
        .lock()
        .insert(kernel)
        .map_err(|_| "the kernel image could not be entered")
}

/// The contents of the boot file called `name` (`sioctl.sys`), if the
/// loader read one of that name from `\NK\drivers`. This is NK's
/// `System32\drivers` until there is a file system to read.
///
/// The command-line word `without=<file>[,<file>...]` takes files out
/// of that directory for the boot: a scenario that shares its image
/// with others boots as if they had not been provided.
/// Return the immutable hand-off [`BootInfo`] recorded by [`init`], if any.
fn boot_info() -> Option<&'static BootInfo> {
    BOOT.try_get().copied()
}

/// Read an immutable RO+NX boot buffer handed off by `nkload` in reserved RAM.
fn boot_ro_slice(phys: memory::Pa, size: u64) -> &'static [u8] {
    if phys.raw() == 0 || size == 0 {
        return &[];
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "immutable boot buffer in reserved loader RAM"
    )]
    // SAFETY: the loader placed this buffer into reserved RO+NX memory that stays
    // mapped and unmodified for the life of the kernel.
    unsafe {
        core::slice::from_raw_parts(memory::phys_to_virt(phys), crate::rt::usize_from_u64(size))
    }
}

/// Return the immutable UEFI Secure Boot `(db, dbx)` snapshots handed off by
/// `nkload`, or empty slices when absent.
pub(crate) fn secure_boot_databases() -> (&'static [u8], &'static [u8]) {
    let Some(info) = boot_info() else {
        return (&[], &[]);
    };
    let sb = info.secure_boot;
    (
        boot_ro_slice(memory::Pa::new(sb.db_phys), sb.db_size),
        boot_ro_slice(memory::Pa::new(sb.dbx_phys), sb.dbx_size),
    )
}

pub(crate) fn boot_file(name: &str) -> Option<&'static [u8]> {
    let info = boot_info()?;
    if info.option("without").is_some_and(|without| {
        without
            .split(',')
            .any(|file| file.eq_ignore_ascii_case(name))
    }) {
        return None;
    }
    let m = info
        .modules()
        .iter()
        .find(|m| m.name().eq_ignore_ascii_case(name.as_bytes()))?;
    Some(boot_ro_slice(memory::Pa::new(m.phys), m.size))
}

/// `IMAGE_SUBSYSTEM_NATIVE`: what a kernel driver is linked as.
const SUBSYSTEM_NATIVE: u16 = 1;

/// A driver image in memory, as its loader holds it.
///
/// Non-shared images own their mapped virtual range, physical frames,
/// `MODULES` registration, and library importer references; they MUST be
/// disposed of via [`unload`] or explicitly kept for the lifetime of the
/// kernel via [`Image::keep_resident`]. Dropping a live non-shared `Image`
/// without doing so bugchecks so image frames and VA ranges can never silently
/// leak.
#[must_use = "Image must be unloaded via ldr::unload or marked permanent via Image::keep_resident"]
pub(crate) struct Image {
    pub base: u64,
    pub size: usize,
    pub entry: u64,
    phys: memory::Pa,
    pages: usize,
    mapping: Option<map::KernelMapping>,
    /// The libraries it imports from, by base address: it counts as one
    /// importer of each until it is unloaded.
    libraries: Vec<u64>,
    /// A library's image, which a driver was started from: the library
    /// keeps it, and unloading the driver leaves it loaded.
    pub shared: bool,
    /// Cleared while this non-shared `Image` still owns live mappings/frames;
    /// set by [`release`] or [`Self::keep_resident`].
    disarmed: bool,
}

impl Image {
    /// Explicitly keep this loaded image resident for the lifetime of the
    /// kernel (e.g. `MmLoadSystemImage` called with a null `SectionObject`
    /// handle) so dropping `self` does not trigger the leaked-image bugcheck.
    pub(crate) fn keep_resident(mut self) {
        if let Some(m) = self.mapping.take() {
            let _ = m.into_raw();
        }
        self.disarmed = true;
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if !self.shared && !self.disarmed {
            crate::debug::bugcheck(format_args!(
                "0x0000001A MEMORY_MANAGEMENT: Image dropped without unload or keep_resident ({:#x}, {} pages)",
                self.base, self.pages
            ));
        }
    }
}

/// A library: an image loaded because another imports from it.
struct Library {
    image: Image,
    /// Its `DllUnload`, if it exports one.
    unload: Option<u64>,
}

/// Maximum accepted PE `SizeOfImage` for a kernel driver or library (256 MiB).
pub(crate) const MAX_IMAGE_SIZE: usize = 256 << 20;

/// Number of recently unloaded driver VA ranges kept unmapped in quarantine
/// before their virtual addresses are returned to `mm::map` for reuse.
/// Fixed-size inline ring (zero pool allocations).
const VA_QUARANTINE_SLOTS: usize = 8;

/// Fixed-size ring of quarantined driver VA ranges (unmapped `KernelMapping`s).
struct VaQuarantine {
    slots: [Option<map::KernelMapping>; VA_QUARANTINE_SLOTS],
    next: usize,
}

impl VaQuarantine {
    const fn new() -> Self {
        Self {
            slots: [const { None }; VA_QUARANTINE_SLOTS],
            next: 0,
        }
    }

    /// Quarantine an unmapped `KernelMapping`, returning the oldest evicted
    /// range (if any) to drop outside `LOADER.state`.
    fn push(&mut self, mapping: map::KernelMapping) -> Option<map::KernelMapping> {
        let evicted = self.slots[self.next].replace(mapping);
        self.next = (self.next + 1) % VA_QUARANTINE_SLOTS;
        evicted
    }
}

/// Internal mutable loader tables protected by a non-reentrant leaf
/// [`PushLock`] (`PassiveRank::LdrState`).
struct LoaderState {
    libraries: Vec<Library>,
    quarantine: VaQuarantine,
}

/// What serialises loading and unloading (`mutex`, re-entrant across nested
/// imports) and the loader's internal tables (`state`, non-reentrant leaf lock).
struct Loader {
    mutex: RankedMutex,
    state: PushLock<LoaderState>,
}

static LOADER: Loader = Loader {
    mutex: RankedMutex::new_uninit(PassiveRank::LdrLoader),
    state: PushLock::ranked(
        PassiveRank::LdrState,
        LoaderState {
            libraries: Vec::new(),
            quarantine: VaQuarantine::new(),
        },
    ),
};

/// Run `f` as the one load or unload in progress. The mutex is taken
/// again by the same thread without waiting: a library is loaded from
/// inside the load of the image that imports from it. Covered by
/// `seh::drop_on_unwind` so a filesystem driver exception while reading an
/// imported image cannot unwind past and leak `LOADER.mutex`.
fn serialised<R>(f: impl FnOnce() -> R) -> R {
    crate::kcore::seh::drop_on_unwind(LOADER.mutex.lock(), |_| f())
}

/// Run `f` on the list of libraries under the non-reentrant `LOADER.state`
/// lock. `f` neither loads nor unloads, enforcing exclusive `&mut` access at
/// runtime even across re-entrant `LOADER.mutex` acquisitions.
fn with_libraries<R>(f: impl FnOnce(&mut Vec<Library>) -> R) -> R {
    let mut state = LOADER.state.lock();
    f(&mut state.libraries)
}

/// How deep nested library imports may go. Mutual/circular imports (such
/// as `ndis.sys` <-> `netio.sys`) resolve against the already-published
/// in-flight module and do not recurse.
const MAX_NESTING: usize = 8;

/// How many forwarders in a row lead from an import to an address.
const MAX_FORWARDS: usize = 8;

#[derive(Debug)]
#[expect(dead_code, reason = "fields are read through Debug in test reports")]
pub(crate) enum LoadError {
    /// Not a loadable PE32+ image for this machine.
    Pe(PeError),
    /// Not linked as a native (kernel-mode) image.
    NotNative(u16),
    /// Sections are not validly aligned (power-of-two, and matching
    /// `FileAlignment` when sub-page).
    Unaligned,
    /// `SizeOfImage` is zero or exceeds [`MAX_IMAGE_SIZE`].
    ImageTooLarge,
    NoMemory,
    /// Its name is too long to keep, or too many images are loaded.
    TooMany,
    /// The module the image imports from has no such export: the
    /// kernel's table, or a library's export directory.
    Unresolved {
        module: String,
        symbol: String,
    },
    /// An image of this file name is loaded already.
    AlreadyLoaded,
    /// The image imports from a library that is not among the boot
    /// files.
    NoLibrary {
        module: String,
    },
    /// The library's `DllInitialize` refused.
    LibraryFailed {
        module: String,
        status: NTSTATUS,
    },
    /// The image imports from one that runs as a driver. Not handled.
    NotALibrary {
        module: String,
    },
    /// Libraries import from libraries deeper than [`MAX_NESTING`], or
    /// in a circle.
    TooDeep {
        module: String,
    },
    /// Rejected by Code Integrity / Authenticode verification.
    CodeIntegrity(nk_security::ci::CiError),
}

impl LoadError {
    /// What Windows' `ZwLoadDriver` reports for it. Observed on the
    /// reference Windows (`doc/design/image.md`, Exports): a library that
    /// lacks a name its importer asks for, and a library that is
    /// nowhere. The rest follow the status codes' own meanings.
    pub(crate) fn status(&self) -> NTSTATUS {
        match self {
            Self::Pe(_) | Self::NotNative(_) | Self::Unaligned | Self::ImageTooLarge => {
                STATUS_INVALID_IMAGE_FORMAT
            }
            Self::NoMemory | Self::TooMany | Self::TooDeep { .. } => STATUS_INSUFFICIENT_RESOURCES,
            Self::Unresolved { symbol, .. } if symbol.starts_with('#') => {
                STATUS_DRIVER_ORDINAL_NOT_FOUND
            }
            Self::Unresolved { .. } => STATUS_DRIVER_ENTRYPOINT_NOT_FOUND,
            Self::AlreadyLoaded => STATUS_IMAGE_ALREADY_LOADED,
            Self::NoLibrary { .. } => STATUS_OBJECT_NAME_NOT_FOUND,
            Self::LibraryFailed { status, .. } => *status,
            Self::NotALibrary { .. } => STATUS_NOT_SUPPORTED,
            Self::CodeIntegrity(_) => STATUS_INVALID_IMAGE_HASH,
        }
    }
}

/// How many images can be loaded at once.
const MAX_MODULES: usize = 256;

/// The images in memory, the kernel's own first: which image an address
/// is in, and where that image's function table is. Held at
/// `HIGH_LEVEL` and holding no memory, so any context may search it.
static MODULES: SpinLock<Modules<MAX_MODULES>> = SpinLock::new(Rank::Modules, Modules::new());

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A stack-protector cookie for one image, drawn from the kernel CSPRNG
/// seeded from boot entropy.
fn security_cookie() -> u64 {
    nk_pe::security_cookie(crate::executive::entropy::random_u64())
}

/// The address of the export `symbol` of the loaded image `module`,
/// following forwarders: to the kernel (`NTOSKRNL.Name`), or to another
/// library, of which the importer then holds a reference too (`held`).
/// A forwarder does not load its target. `None` if there is no such
/// export or the chain leads nowhere.
fn export_address(
    module: &Module,
    symbol: Symbol<'_>,
    held: &mut Vec<u64>,
    hops: usize,
) -> Option<u64> {
    let view = pin_module(module.base)?;
    let exports = Exports::parse(view.bytes(), module.exports).ok()??;
    let export = match symbol {
        Symbol::Name(name) => exports.by_name(name),
        Symbol::Ordinal(ordinal) => exports.by_ordinal(u32::from(ordinal)),
    };
    match export.ok()?? {
        Export::Rva(rva) => Some(module.base + u64::from(rva)),
        Export::Forward(forward) => {
            if hops == MAX_FORWARDS {
                return None;
            }
            let (stem, target) = forward_target(forward)?;
            let symbol = match target.strip_prefix(b"#") {
                Some(digits) => Symbol::Ordinal(core::str::from_utf8(digits).ok()?.parse().ok()?),
                None => Symbol::Name(target),
            };
            if [&b"ntoskrnl"[..], b"hal"]
                .iter()
                .any(|kernel| kernel.eq_ignore_ascii_case(stem))
            {
                return match symbol {
                    Symbol::Name(name) => export::resolve(KERNEL_NAME, name),
                    Symbol::Ordinal(ordinal) => export::resolve_ordinal(KERNEL_NAME, ordinal),
                };
            }
            let next = if export::is_api_set(stem) {
                let contract = core::str::from_utf8(stem).ok()?;
                let nk_apiset::Resolution::Host(host) = nk_apiset::resolve_default(contract, None)
                else {
                    return None;
                };
                if export::is_kernel(host.as_bytes()) {
                    return match symbol {
                        Symbol::Name(name) => export::resolve(KERNEL_NAME, name),
                        Symbol::Ordinal(ordinal) => export::resolve_ordinal(KERNEL_NAME, ordinal),
                    };
                }
                MODULES
                    .lock()
                    .named(host.as_bytes())
                    .filter(|m| !m.unloading && (m.library || m.exports.size != 0))?
            } else {
                MODULES
                    .lock()
                    .with_stem(stem)
                    .filter(|m| !m.unloading && (m.library || m.exports.size != 0))?
            };
            hold(next.base, held).ok()?;
            export_address(&next, symbol, held, hops + 1)
        }
    }
}

/// Count the image being loaded as an importer of the library at
/// `base`, once however many of its imports lead there.
fn hold(base: u64, held: &mut Vec<u64>) -> Result<(), LoadError> {
    if held.contains(&base) {
        return Ok(());
    }
    held.try_reserve_exact(1).map_err(|_| LoadError::NoMemory)?;
    if MODULES.lock().count_importer(base, 1).is_none() {
        return Err(LoadError::NotALibrary {
            module: String::from("(unloading)"),
        });
    }
    held.push(base);
    Ok(())
}

/// A library mapped and bound during a load transaction whose
/// `DllInitialize` is deferred until every image in the transaction
/// (including any mutual-import cycle) has bound its imports.
struct PendingInit {
    module: Module,
    image: Image,
}

/// Read a kernel driver or library image by filename: first from the boot
/// loader's handoff modules, then from `\SystemRoot\System32\drivers\` and
/// `\SystemRoot\System32\` once the system volume is mounted.
pub(crate) fn read_driver_image_bytes(name: &str) -> Option<alloc::borrow::Cow<'static, [u8]>> {
    read_service_image_bytes(None, name)
}

/// Read an image file from `\SystemRoot` / kernel driver path under `KernelMode`.
fn read_image_file(path: &str) -> Result<Vec<u8>, NTSTATUS> {
    // SAFETY: kernel image / driver loader reading a system image path.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    crate::io::file::read_file_bytes_as(path, &rq)
}

/// Read a service driver image, honoring an explicit `ImagePath` (such as
/// `\SystemRoot\System32\DriverStore\FileRepository\...\BasicDisplay.sys`)
/// before falling back to standard `System32\drivers` / `System32` lookup.
/// Boot-handoff modules from `nkload` are checked first by basename.
pub(crate) fn read_service_image_bytes(
    full_nt_path: Option<&str>,
    name: &str,
) -> Option<alloc::borrow::Cow<'static, [u8]>> {
    if let Some(data) = boot_file(name) {
        return Some(alloc::borrow::Cow::Borrowed(data));
    }
    let sysroot: Vec<u16> = "\\SystemRoot".encode_utf16().collect();
    if crate::object::lookup(None, &sysroot).is_err() {
        return None;
    }
    if let Some(path) = full_nt_path
        && let Ok(bytes) = read_image_file(path)
    {
        return Some(alloc::borrow::Cow::Owned(bytes));
    }
    for prefix in [
        "\\SystemRoot\\System32\\drivers\\",
        "\\SystemRoot\\System32\\",
    ] {
        let path = alloc::format!("{prefix}{name}");
        if let Ok(bytes) = read_image_file(&path) {
            return Some(alloc::borrow::Cow::Owned(bytes));
        }
    }
    None
}

fn read_library_bytes(name: &str) -> Option<alloc::borrow::Cow<'static, [u8]>> {
    read_driver_image_bytes(name)
}

/// Whether `full_path` refers to a standard System32 location (or a bare
/// filename) for which boot-handoff fixtures in `\NK\drivers` may stand in.
fn is_standard_system_image_path(full_path: &str) -> bool {
    if !full_path.contains('\\') {
        return true;
    }
    const SYSROOT_PREFIX: &str = "\\SystemRoot\\System32\\";
    if full_path
        .get(..SYSROOT_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(SYSROOT_PREFIX))
    {
        return true;
    }
    // `\??\<letter>:\Windows\System32\` for any ASCII drive letter.
    let bytes = full_path.as_bytes();
    if bytes.len() >= 24
        && bytes[..4] == *b"\\??\\"
        && bytes[4].is_ascii_alphabetic()
        && full_path
            .get(5..24)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(":\\Windows\\System32\\"))
    {
        return true;
    }
    // `<resolved \Device\BootDevice>\Windows\System32\` (dynamic, never hardcoded).
    let boot_dev: Vec<u16> = "\\Device\\BootDevice".encode_utf16().collect();
    if let Ok((obj, rest)) = crate::object::lookup(None, &boot_dev)
        && rest.is_empty()
        && let Some(target_w) = obj.query_name()
    {
        let prefix = alloc::format!(
            "{}\\Windows\\System32\\",
            String::from_utf16_lossy(&target_w)
        );
        if full_path
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        {
            return true;
        }
    }
    false
}

/// Read a kernel image's raw PE bytes for `MmLoadSystemImage`: try the exact
/// caller-supplied `full_path` first, and only fall back to boot-handoff
/// fixtures and standard System32 directories when `full_path` targets a
/// standard System32 location (or bare filename).
pub(crate) fn read_system_image_bytes(
    full_path: &str,
) -> Option<alloc::borrow::Cow<'static, [u8]>> {
    if full_path.is_empty() {
        return None;
    }
    if full_path.contains('\\')
        && let Ok(bytes) = read_image_file(full_path)
    {
        return Some(alloc::borrow::Cow::Owned(bytes));
    }
    if is_standard_system_image_path(full_path) {
        let leaf = full_path.rsplit('\\').next().unwrap_or(full_path);
        if !leaf.is_empty()
            && let Some(found) = read_library_bytes(leaf)
        {
            return Some(found);
        }
    }
    None
}

/// Extension API-set contracts whose mapped host is required whenever imported
/// (never silently degraded to the importer's fallback stub).
fn is_mandatory_ext_set(contract: &str) -> bool {
    const MANDATORY: &[&str] = &["ext-ms-win-core-win32k-", "ext-ms-win-fs-clfs-"];
    MANDATORY.iter().any(|p| {
        contract
            .get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
    })
}

/// The library called `name`, with the image being loaded counted as
/// one of its importers: the loaded (or currently initializing) one, or
/// else the boot/system file of that name, mapped and bound now with its
/// `DllInitialize` queued in `pending`.
fn library(
    name: &[u8],
    depth: usize,
    held: &mut Vec<u64>,
    pending: &mut Vec<PendingInit>,
) -> Result<Module, LoadError> {
    let found = MODULES.lock().named(name);
    let module = match found {
        Some(module) if !module.unloading && (module.library || module.exports.size != 0) => module,
        Some(_) => {
            return Err(LoadError::NotALibrary {
                module: lossy(name),
            });
        }
        None if depth == MAX_NESTING => {
            return Err(LoadError::TooDeep {
                module: lossy(name),
            });
        }
        None => {
            let file = core::str::from_utf8(name)
                .ok()
                .and_then(|name| Some((name, read_library_bytes(name)?)));
            let Some((name, file)) = file else {
                return Err(LoadError::NoLibrary {
                    module: lossy(name),
                });
            };
            // Room to count the importer and record the pending library
            // before loading: one loaded and then not recorded would have
            // nobody to initialise or roll it back.
            held.try_reserve_exact(1).map_err(|_| LoadError::NoMemory)?;
            pending
                .try_reserve_exact(1)
                .map_err(|_| LoadError::NoMemory)?;
            let image = load_image(name, &file, true, depth + 1, pending)
                .inspect_err(|error| refused(name, error))?;
            let Some(module) = MODULES.lock().named(name.as_bytes()) else {
                unreachable!("an image just loaded is in the table of images");
            };
            pending.push(PendingInit { module, image });
            module
        }
    };
    hold(module.base, held)?;
    Ok(module)
}

/// The address of `name` among the exports of the library `module`
/// itself: a routine the loader calls.
fn own_export(module: &Module, name: &[u8]) -> Option<u64> {
    let view = pin_module(module.base)?;
    match Exports::parse(view.bytes(), module.exports)
        .ok()??
        .by_name(name)
    {
        Ok(Some(Export::Rva(rva))) => Some(module.base + u64::from(rva)),
        _ => None,
    }
}

/// Tear down uninitialised libraries from a failed load transaction.
/// Removing every rolled-back module from `MODULES` first ensures mutual
/// references inside a cycle do not stall cleanup; references to
/// pre-existing libraries are released via [`drop_importer`].
fn rollback_pending(pending: Vec<PendingInit>) {
    for entry in &pending {
        drain_remove_module(entry.image.base);
    }
    for entry in pending {
        let pages = entry.image.pages;
        release(entry.image, false);
        unmap_view(entry.module.view, pages);
    }
    with_libraries(Vec::shrink_to_fit);
}

/// Tear down already-initialised libraries (calling `DllUnload` in reverse
/// order while every image in the transaction is still mapped so circular-import
/// IATs remain valid) together with the failed and remaining uninitialised
/// entries. Performs no heap allocation.
fn rollback_transaction(
    initialized: Vec<(PendingInit, Option<u64>)>,
    failed: PendingInit,
    remaining: impl Iterator<Item = PendingInit>,
) {
    for (_, unload) in initialized.iter().rev() {
        if let Some(unload) = *unload {
            // SAFETY: `DllInitialize` succeeded for this library and every
            // image in the transaction is still mapped.
            unsafe {
                seh::call_base(
                    crate::rt::usize_from_u64(unload),
                    [0; 4],
                    Unhandled::SystemThread,
                );
            }
        }
    }
    let mut rem_list: Vec<PendingInit> = Vec::new();
    for entry in &initialized {
        drain_remove_module(entry.0.image.base);
    }
    drain_remove_module(failed.image.base);
    for entry in remaining {
        drain_remove_module(entry.image.base);
        if rem_list.try_reserve(1).is_ok() {
            rem_list.push(entry);
        } else {
            let pages = entry.image.pages;
            release(entry.image, false);
            unmap_view(entry.module.view, pages);
        }
    }
    for (entry, _) in initialized {
        let pages = entry.image.pages;
        release(entry.image, false);
        unmap_view(entry.module.view, pages);
    }
    let failed_pages = failed.image.pages;
    release(failed.image, false);
    unmap_view(failed.module.view, failed_pages);
    for entry in rem_list {
        let pages = entry.image.pages;
        release(entry.image, false);
        unmap_view(entry.module.view, pages);
    }
    with_libraries(Vec::shrink_to_fit);
}

/// Run `DllInitialize` for every library mapped during a load transaction,
/// in dependency order, once every image's imports are bound. On error,
/// unloads already-initialised libraries in reverse order while every image in
/// the transaction is still mapped, then removes and unmaps all of them.
fn commit_pending(pending: Vec<PendingInit>) -> Result<(), LoadError> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut initialized: Vec<(PendingInit, Option<u64>)> = Vec::new();
    if initialized.try_reserve_exact(pending.len()).is_err()
        || with_libraries(|libraries| libraries.try_reserve_exact(pending.len())).is_err()
    {
        rollback_pending(pending);
        return Err(LoadError::NoMemory);
    }
    let mut iter = pending.into_iter();
    while let Some(entry) = iter.next() {
        if let Some(initialize) = own_export(&entry.module, b"DllInitialize") {
            const SERVICES: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";
            let name = core::str::from_utf8(entry.module.name()).unwrap_or("");
            let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
            let mut path: Vec<u16> = Vec::new();
            if path
                .try_reserve_exact(SERVICES.len() + stem.len() + 1)
                .is_err()
            {
                rollback_transaction(initialized, entry, iter);
                return Err(LoadError::NoMemory);
            }
            path.extend(SERVICES.encode_utf16().chain(stem.encode_utf16()));
            path.push(0);
            let bytes = (path.len() - 1) * 2;
            let (Ok(length), Ok(max_length)) = (u16::try_from(bytes), u16::try_from(bytes + 2))
            else {
                rollback_transaction(initialized, entry, iter);
                return Err(LoadError::NoMemory);
            };
            let mut registry = UNICODE_STRING {
                Length: length,
                MaximumLength: max_length,
                Buffer: path.as_mut_ptr(),
            };
            // SAFETY: the export of that name of an image just mapped,
            // relocated and bound, which has the signature every library's
            // `DllInitialize` has; the string outlives the call. The load
            // mutex is held, so nothing may be unwound through the call:
            // an exception the library lets out is unhandled, in the system
            // thread that loads images.
            let raw_status = unsafe {
                seh::call_base(
                    crate::rt::usize_from_u64(initialize),
                    [(&raw mut registry).addr(), 0, 0, 0],
                    Unhandled::SystemThread,
                )
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "NTSTATUS is returned in the low 32 bits of the ABI return register"
            )]
            let status = (raw_status as u32).cast_signed();
            if !nt_success(status) {
                let err = LoadError::LibraryFailed {
                    module: name.into(),
                    status,
                };
                refused(name, &err);
                rollback_transaction(initialized, entry, iter);
                return Err(err);
            }
        }
        let unload = own_export(&entry.module, b"DllUnload");
        initialized.push((entry, unload));
    }
    // Every `DllInitialize` succeeded; commit all libraries atomically in the
    // room reserved above.
    with_libraries(|libraries| {
        for (entry, unload) in initialized {
            libraries.push(Library {
                image: entry.image,
                unload,
            });
        }
    });
    Ok(())
}

/// Say in the log why an image was not loaded, with Windows' status.
fn refused(name: &str, error: &LoadError) {
    kprintln!(
        "ldr: {name} not loaded, status {:#010x}: {error:?}",
        error.status()
    );
}

/// Load a driver image from the bytes of its file, called `name`. A
/// refusal is logged, naming the module and symbol where an import is
/// the reason. An image loaded already, as a driver or as a library, is
/// refused (`STATUS_IMAGE_ALREADY_LOADED`), as Windows refuses to load a
/// driver whose image is in memory.
pub(crate) fn load(name: &str, file: &[u8]) -> Result<Image, LoadError> {
    let image = serialised(|| load_top(name, file)).inspect_err(|error| refused(name, error))?;
    if crate::process::notify::has_image_callbacks() {
        let full = if name.starts_with('\\') {
            alloc::string::String::from(name)
        } else {
            alloc::format!("\\SystemRoot\\System32\\drivers\\{name}")
        };
        let wide: Vec<u16> = full.encode_utf16().collect();
        crate::process::notify::notify_image_load(crate::process::notify::ImageLoadInfo {
            name_utf16: &wide,
            pid: 0,
            base: image.base,
            size: image.size,
            system_mode: true,
        });
    }
    Ok(image)
}

/// Load a top-level driver image and initialise every library loaded on
/// its behalf once all imports (including mutual-import cycles) are bound.
fn load_top(name: &str, file: &[u8]) -> Result<Image, LoadError> {
    let mut pending = Vec::new();
    let image = match load_image(name, file, false, 0, &mut pending) {
        Ok(image) => image,
        Err(err) => {
            rollback_pending(pending);
            return Err(err);
        }
    };
    if let Err(err) = commit_pending(pending) {
        unload_image(image);
        return Err(err);
    }
    Ok(image)
}

/// As [`load`], for a boot driver: an image already loaded as a library,
/// because a boot driver loaded before imports from it, is this driver's
/// image too. Windows' boot loader loads each image once, and the boot
/// driver that others import from (`ksecdd.sys`, which `fastfat.sys`
/// imports from) still has its entry point called as its turn comes.
/// The library keeps that image.
pub(crate) fn load_boot(name: &str, file: &[u8]) -> Result<Image, LoadError> {
    let image = serialised(|| {
        let module = MODULES.lock().named(name.as_bytes());
        if let Some(module) = module.filter(|m| m.library && !m.unloading) {
            let entry = with_libraries(|libraries| {
                libraries
                    .iter()
                    .find(|l| l.image.base == module.base)
                    .map(|l| l.image.entry)
            });
            if let Some(entry) = entry {
                return Ok(Image {
                    base: module.base,
                    size: crate::rt::usize_from_u64(module.size),
                    entry,
                    phys: memory::Pa::ZERO,
                    pages: 0,
                    mapping: None,
                    libraries: Vec::new(),
                    shared: true,
                    disarmed: true,
                });
            }
        }
        load_top(name, file)
    })
    .inspect_err(|error| refused(name, error))?;
    if !image.shared && crate::process::notify::has_image_callbacks() {
        let full = if name.starts_with('\\') {
            alloc::string::String::from(name)
        } else {
            alloc::format!("\\SystemRoot\\System32\\drivers\\{name}")
        };
        let wide: Vec<u16> = full.encode_utf16().collect();
        crate::process::notify::notify_image_load(crate::process::notify::ImageLoadInfo {
            name_utf16: &wide,
            pid: 0,
            base: image.base,
            size: image.size,
            system_mode: true,
        });
    }
    Ok(image)
}

/// Validate PE headers, section alignment, and image size cap.
/// Mirrors Windows 10 (without HVCI): valid sub-page-aligned (`/ALIGN:128`)
/// and writable+executable driver images load normally, while discardable
/// `INIT` pages are unmapped/reprotected post-`DriverEntry` by [`discard_init`].
fn validate_headers(pe: &Pe<'_>) -> Result<nk_pe::Headers, LoadError> {
    let h = pe.headers();
    if h.subsystem != SUBSYSTEM_NATIVE {
        return Err(LoadError::NotNative(h.subsystem));
    }
    if h.section_alignment == 0 || !h.section_alignment.is_power_of_two() {
        return Err(LoadError::Unaligned);
    }
    if (h.section_alignment as usize) < PAGE_SIZE {
        if h.section_alignment != h.file_alignment {
            return Err(LoadError::Unaligned);
        }
    } else if h.file_alignment != 0
        && (!h.file_alignment.is_power_of_two() || h.file_alignment > h.section_alignment)
    {
        return Err(LoadError::Unaligned);
    }
    let size = h.size_of_image as usize;
    if size == 0 || size > MAX_IMAGE_SIZE {
        return Err(LoadError::ImageTooLarge);
    }
    Ok(h)
}

/// Discard or re-protect every page of `image` that overlaps a discardable
/// initialization section (`INIT` or discardable W+X) once `DriverEntry`
/// returns `STATUS_SUCCESS`, mirroring Windows' `MmFreeDriverInitialization`
/// so no writable+executable `INIT` pages survive initialization.
pub(crate) fn discard_init(image: &Image) {
    if image.shared || image.pages == 0 {
        return;
    }
    serialised(|| {
        let Some(view) = pin_module(image.base) else {
            return;
        };
        let module = view.module();
        if module.base != image.base || module.unloading {
            return;
        }
        let view_bytes = view.bytes();
        let Ok(image_size) = u32::try_from(image.size) else {
            return;
        };
        for rva in (0..image_size).step_by(PAGE_SIZE) {
            if !nk_pe::image_page_has_discardable_init(view_bytes, rva) {
                continue;
            }
            let va = image.base + u64::from(rva);
            let pa = image.phys.saturating_add(u64::from(rva));
            match nk_pe::image_page_flags_without_discardable_init(view_bytes, rva) {
                Some(flags) => {
                    let prot = Prot {
                        write: flags & nk_pe::SCN_MEM_WRITE != 0,
                        exec: flags & nk_pe::SCN_MEM_EXECUTE != 0,
                        user: false,
                        cache: nk_memory::pt::Cache::Cached,
                    };
                    // SAFETY: `va` is a page of this loaded image being protected before use.
                    unsafe { map::remap(va, 1, |_| pa, Some(prot)) }.ok();
                }
                None => {
                    // SAFETY: `DriverEntry` has completed; pure-`INIT` pages
                    // are no longer executable or accessible. Their backing
                    // frames remain part of `image.phys` and are freed on
                    // unload.
                    drop(unsafe { map::KernelMapping::from_raw(va, 1, false) });
                }
            }
        }
    });
}

/// Load an image, as a driver or as a `library`, `depth` libraries deep
/// in the imports of the image whose load began it. For the holder of
/// the loader's mutex.
///
/// The image is entered into `MODULES` (with `initializing = true` and its
/// read-only view and export directory live) before binding its imports so
/// mutually importing images (such as `ndis.sys` and `netio.sys`) can
/// resolve each other's exports without recursing.
fn load_image(
    name: &str,
    file: &[u8],
    library: bool,
    depth: usize,
    pending: &mut Vec<PendingInit>,
) -> Result<Image, LoadError> {
    if MODULES.lock().named(name.as_bytes()).is_some() {
        return Err(LoadError::AlreadyLoaded);
    }
    let pe = Pe::parse(file).map_err(LoadError::Pe)?;
    pe.check_machine(nk_pe::MACHINE_NATIVE)
        .map_err(LoadError::Pe)?;
    let h = validate_headers(&pe)?;
    crate::security::ci::enforce_driver_image(name, file).map_err(LoadError::CodeIntegrity)?;
    let size = h.size_of_image as usize;
    let pages = size.div_ceil(PAGE_SIZE);
    let phys_owned = memory::OwnedFrames::alloc(pages).ok_or(LoadError::NoMemory)?;
    let mapping = map::KernelMapping::reserve(pages).ok_or(LoadError::NoMemory)?;
    let base = mapping.va();
    let phys = phys_owned.into_pa();
    let mut image = Image {
        base,
        size,
        entry: base + u64::from(h.entry_rva),
        phys,
        pages,
        mapping: Some(mapping),
        libraries: Vec::new(),
        shared: false,
        disarmed: false,
    };

    // Build, relocate, and seed `__security_cookie` through the direct map
    // while the frames are exclusively owned and not yet mapped into any
    // published view.
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "exclusively owned fresh image frames before publishing view"
        )]
        // SAFETY: the frames were just allocated for this image and nothing
        // else references them until `map_view` below.
        let mem = unsafe {
            core::slice::from_raw_parts_mut(memory::phys_to_virt(phys), pages * PAGE_SIZE)
        };
        if let Err(e) = pe
            .map_into(mem)
            .and_then(|()| nk_pe::relocate(mem, &h, base))
        {
            release(image, false);
            return Err(LoadError::Pe(e));
        }
        if let Some(rva) = nk_pe::security_cookie_rva(mem, &h, base) {
            mem[rva as usize..rva as usize + 8].copy_from_slice(&security_cookie().to_le_bytes());
        }
    }
    let Some(view) = map_view(phys, pages, |rva| pe.page_flags(rva)) else {
        release(image, false);
        return Err(LoadError::NoMemory);
    };
    let entered = Module::new(
        name.as_bytes(),
        base,
        size as u64,
        h.dir(nk_pe::DIR_EXCEPTION),
        view,
    )
    .is_some_and(|mut module| {
        module.exports = h.dir(nk_pe::DIR_EXPORT);
        module.library = library;
        MODULES.lock().insert(module).is_ok()
    });
    if !entered {
        unmap_view(view, pages);
        release(image, false);
        return Err(LoadError::TooMany);
    }

    let held = &mut image.libraries;
    let built = (|| {
        // Why a module could not be imported from at all; an import the
        // module simply lacks is named from the image's own tables.
        let mut unusable = None;
        let resolver = |module: &[u8], sym: Symbol<'_>| {
            if export::is_kernel(module) {
                return match sym {
                    Symbol::Name(name) => export::resolve(module, name),
                    Symbol::Ordinal(ordinal) => export::resolve_ordinal(module, ordinal),
                }
                .map(Bind::Address);
            }
            if export::is_api_set(module) {
                let is_ext = export::is_extension_api_set(module);
                let contract = core::str::from_utf8(module).unwrap_or("");
                match nk_apiset::resolve_default(contract, Some(name)) {
                    nk_apiset::Resolution::Host(host) => {
                        if export::is_kernel(host.as_bytes()) {
                            return match sym {
                                Symbol::Name(n) => export::resolve(host.as_bytes(), n),
                                Symbol::Ordinal(o) => export::resolve_ordinal(host.as_bytes(), o),
                            }
                            .map(Bind::Address);
                        }
                        match self::library(host.as_bytes(), depth, held, pending) {
                            Ok(library) => {
                                return export_address(&library, sym, held, 0).map(Bind::Address);
                            }
                            Err(LoadError::NoLibrary { .. })
                                if is_ext && !is_mandatory_ext_set(contract) =>
                            {
                                return Some(Bind::Own);
                            }
                            Err(LoadError::NoLibrary { .. }) => {
                                unusable.get_or_insert(LoadError::NoLibrary {
                                    module: alloc::format!("{contract} -> {host}"),
                                });
                                return None;
                            }
                            Err(error) => {
                                unusable.get_or_insert(error);
                                return None;
                            }
                        }
                    }
                    nk_apiset::Resolution::EmptyHost | nk_apiset::Resolution::Unknown => {
                        if is_ext {
                            return Some(Bind::Own);
                        }
                        unusable.get_or_insert(LoadError::NoLibrary {
                            module: lossy(module),
                        });
                        return None;
                    }
                }
            }
            match self::library(module, depth, held, pending) {
                Ok(library) => export_address(&library, sym, held, 0).map(Bind::Address),
                Err(error) => {
                    unusable.get_or_insert(error);
                    None
                }
            }
        };
        // SAFETY: `phys` holds `pages * PAGE_SIZE` direct-mapped bytes for this
        // image; `ForeignSliceMut` binds IAT slots without forming `&mut [u8]`
        // over frames already mapped in `view`.
        let Some(mut img_rw) = (unsafe {
            crate::foreign::ForeignSliceMut::from_raw(memory::phys_to_virt(phys), pages * PAGE_SIZE)
        }) else {
            return Err(LoadError::NoMemory);
        };
        let bound = nk_pe::bind_imports_foreign(&mut img_rw, &h, base, resolver);
        bound.map_err(|e| match (e, unusable) {
            (PeError::Unresolved { .. }, Some(unusable)) => unusable,
            (
                PeError::Unresolved {
                    dll_rva,
                    name_rva,
                    ordinal,
                },
                None,
            ) => {
                let mut dll_buf = [0u8; 256];
                let mut sym_buf = [0u8; 512];
                let module = nk_pe::read_cstr_at(&img_rw, dll_rva, &mut dll_buf)
                    .map(|n| lossy(&dll_buf[..n.min(dll_buf.len())]))
                    .unwrap_or_default();
                let symbol = if name_rva != 0 {
                    nk_pe::read_cstr_at(&img_rw, name_rva, &mut sym_buf)
                        .map(|n| lossy(&sym_buf[..n.min(sym_buf.len())]))
                        .unwrap_or_else(|_| alloc::format!("#{ordinal}"))
                } else {
                    alloc::format!("#{ordinal}")
                };
                LoadError::Unresolved { module, symbol }
            }
            (other, _) => LoadError::Pe(other),
        })?;
        let mapping = image
            .mapping
            .as_mut()
            .expect("non-shared image owns mapping");
        for (page_idx, rva) in (0..h.size_of_image).step_by(PAGE_SIZE).enumerate() {
            if let Some(flags) = pe.page_flags(rva) {
                let prot = Prot {
                    write: flags & nk_pe::SCN_MEM_WRITE != 0,
                    exec: flags & nk_pe::SCN_MEM_EXECUTE != 0,
                    user: false,
                    cache: nk_memory::pt::Cache::Cached,
                };
                mapping
                    .map_page(page_idx, phys.saturating_add(u64::from(rva)), prot)
                    .map_err(|_| LoadError::NoMemory)?;
            }
        }
        arch::sync_icache(memory::phys_to_virt(phys).addr(), pages * PAGE_SIZE);
        // Write-protect direct-map aliases of non-writable driver pages
        // (.text, .rdata, PE headers, .pdata) in coalesced contiguous runs;
        // `release` restores the entire physical span to RW+NX before freeing.
        let mut ro_run_start: Option<usize> = None;
        for page in 0..=pages {
            let is_ro = page < pages
                && u32::try_from(page * PAGE_SIZE)
                    .ok()
                    .and_then(|rva| pe.page_flags(rva))
                    .is_some_and(|flags| flags & nk_pe::SCN_MEM_WRITE == 0);
            match (ro_run_start, is_ro) {
                (None, true) => ro_run_start = Some(page),
                (Some(start), false) => {
                    let run_pa = phys.saturating_add((start * PAGE_SIZE) as u64);
                    map::set_direct_writable_range(run_pa, page - start, false)
                        .map_err(|_| LoadError::NoMemory)?;
                    ro_run_start = None;
                }
                _ => {}
            }
        }
        Ok(())
    })();
    if let Err(e) = built {
        drain_remove_module(base);
        release(image, false);
        unmap_view(view, pages);
        return Err(e);
    }
    Ok(image)
}

/// One page in a session-space PE image template (`win32k*.sys`, `cdd.dll`).
enum SessionPage {
    /// Read-only or execute-only page whose physical frame is shared across
    /// all sessions at the same virtual address.
    Shared { pa: memory::Pa, prot: Prot },
    /// Writable page (`.data`, `.bss`, writable `.idata`/`INIT`/`PAGE`) storing
    /// its clean post-relocation, post-IAT initial contents so every session
    /// gets its own private physical frame.
    Private {
        init: alloc::boxed::Box<[u8]>,
        prot: Prot,
    },
    /// Unmapped gap page inside the PE image.
    Empty,
}

/// Per-session mapping record for a [`SessionImage`].
struct SessionMapping {
    session_id: u32,
    _private_frames: Vec<memory::OwnedFrame>,
}

/// Template and per-session mapping state for one session-space driver image.
struct SessionImage {
    name: String,
    base: u64,
    size: usize,
    entry: u64,
    pages: usize,
    template: Vec<SessionPage>,
    mapped_sessions: Vec<SessionMapping>,
    /// Export-driver library references held by this session image template.
    _libraries: Vec<u64>,
}

/// Session-space images loaded into `SESSION_IMAGE_BASE..SESSION_IMAGE_END`.
static SESSION_IMAGES: crate::executive::pushlock::PushLock<Vec<SessionImage>> =
    crate::executive::pushlock::PushLock::ranked(
        crate::executive::pushlock::PassiveRank::SessionImages,
        Vec::new(),
    );

/// Whether `name` is already registered as a session-space driver image.
pub(crate) fn is_session_image(name: &str) -> bool {
    SESSION_IMAGES
        .read()
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case(name))
}

/// Whether session-space driver `name` is currently mapped in `session_id`.
pub(crate) fn is_session_image_mapped(name: &str, session_id: u32) -> bool {
    SESSION_IMAGES.read().iter().any(|s| {
        s.name.eq_ignore_ascii_case(name)
            && s.mapped_sessions.iter().any(|m| m.session_id == session_id)
    })
}

/// Unmap session-space image `name` from `sess_id`/`pdpt` and free its
/// per-session private writable frames (used when `DriverEntry` fails so a
/// subsequent load/reinit gets clean `.data` from the template).
pub(crate) fn unmap_session_image(name: &str, sess_id: u32, pdpt: memory::Pa) {
    serialised(|| {
        let mut list = SESSION_IMAGES.lock();
        let Some(rec) = list.iter_mut().find(|s| s.name.eq_ignore_ascii_case(name)) else {
            return;
        };
        let Some(pos) = rec
            .mapped_sessions
            .iter()
            .position(|m| m.session_id == sess_id)
        else {
            return;
        };
        let mapping = rec.mapped_sessions.swap_remove(pos);
        memory::session::unmap_session_image_range(pdpt, rec.base, rec.pages);
        memory::session::flush_session_image_range(rec.base, rec.pages);
        drop(mapping);
    });
}

/// Prune all session-space image mappings belonging to an exiting session.
#[allow(dead_code)]
pub(crate) fn on_session_exit(sess_id: u32, pdpt: memory::Pa) {
    serialised(|| {
        let mut list = SESSION_IMAGES.lock();
        for rec in list.iter_mut() {
            if let Some(pos) = rec
                .mapped_sessions
                .iter()
                .position(|m| m.session_id == sess_id)
            {
                let mapping = rec.mapped_sessions.swap_remove(pos);
                memory::session::unmap_session_image_range(pdpt, rec.base, rec.pages);
                memory::session::flush_session_image_range(rec.base, rec.pages);
                drop(mapping);
            }
        }
    });
}

/// Load a session-space driver image (`win32k.sys`, `win32kbase.sys`,
/// `win32kfull.sys`, `cdd.dll`) into the calling process's session address
/// space (`0xFFFF_F940_0000_0000..`, PML4 slot 498).
///
/// Every session maps a given image at the exact same virtual address with
/// shared read-only code/data frames and fresh per-session writable frames
/// initialized from the clean post-relocation, post-IAT snapshot.
///
/// Returns `(image, already_mapped_in_this_session)`. When called outside any
/// session (e.g. `System` process), falls back to global [`load`].
pub(crate) fn load_session(name: &str, file: &[u8]) -> Result<(Image, bool), LoadError> {
    let Some(sess) = crate::process::session::current_session_ref() else {
        return load(name, file).map(|img| (img, false));
    };
    let (sess_id, pdpt) = (sess.session_id, sess.pdpt);
    serialised(|| load_session_inner(name, file, sess_id, pdpt))
        .inspect_err(|error| refused(name, error))
}

/// Map an already-templated session image into `sess_id`/`pdpt`, or build the
/// initial template and map it into the first session. Caller holds `LOADER`.
fn load_session_inner(
    name: &str,
    file: &[u8],
    sess_id: u32,
    pdpt: memory::Pa,
) -> Result<(Image, bool), LoadError> {
    // Fast path: image already templated by an earlier session.
    {
        let mut list = SESSION_IMAGES.lock();
        if let Some(rec) = list.iter_mut().find(|s| s.name.eq_ignore_ascii_case(name)) {
            let img = Image {
                base: rec.base,
                size: rec.size,
                entry: rec.entry,
                phys: memory::Pa::ZERO,
                pages: 0,
                mapping: None,
                libraries: Vec::new(),
                shared: true,
                disarmed: true,
            };
            if rec.mapped_sessions.iter().any(|m| m.session_id == sess_id) {
                return Ok((img, true));
            }
            let mut allocated_priv: Vec<memory::OwnedFrame> = Vec::new();
            for (i, page) in rec.template.iter().enumerate() {
                let va = rec.base + (i * PAGE_SIZE) as u64;
                match page {
                    SessionPage::Shared { pa, prot } => {
                        if memory::session::map_session_image_page(pdpt, va, *pa, *prot).is_err() {
                            memory::session::unmap_session_image_range(pdpt, rec.base, i);
                            return Err(LoadError::NoMemory);
                        }
                    }
                    SessionPage::Private { init, prot } => {
                        let Some(new_frame) = memory::OwnedFrame::alloc() else {
                            memory::session::unmap_session_image_range(pdpt, rec.base, i);
                            return Err(LoadError::NoMemory);
                        };
                        let new_pa = new_frame.pa();
                        // SAFETY: `new_pa` is a freshly allocated 4 KiB frame.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                init.as_ptr(),
                                memory::phys_to_virt(new_pa),
                                PAGE_SIZE,
                            );
                        }
                        if memory::session::map_session_image_page(pdpt, va, new_pa, *prot).is_err()
                        {
                            memory::session::unmap_session_image_range(pdpt, rec.base, i);
                            return Err(LoadError::NoMemory);
                        }
                        allocated_priv.push(new_frame);
                    }
                    SessionPage::Empty => {}
                }
            }
            memory::session::flush_session_image_range(rec.base, rec.pages);
            rec.mapped_sessions.push(SessionMapping {
                session_id: sess_id,
                _private_frames: allocated_priv,
            });
            return Ok((img, false));
        }
    }

    // First session: load, relocate, bind imports, snapshot writable pages,
    // and map into this session's PDPT at the fixed session-image VA.
    if MODULES.lock().named(name.as_bytes()).is_some() {
        return Err(LoadError::AlreadyLoaded);
    }
    let pe = Pe::parse(file).map_err(LoadError::Pe)?;
    pe.check_machine(nk_pe::MACHINE_NATIVE)
        .map_err(LoadError::Pe)?;
    let h = validate_headers(&pe)?;
    crate::security::ci::enforce_driver_image(name, file).map_err(LoadError::CodeIntegrity)?;
    let size = h.size_of_image as usize;
    let pages = size.div_ceil(PAGE_SIZE);
    let phys_owned = memory::OwnedFrames::alloc(pages).ok_or(LoadError::NoMemory)?;
    let phys = phys_owned.pa();
    let base = memory::session::alloc_session_image_va(pages).ok_or(LoadError::NoMemory)?;
    let entry = base + u64::from(h.entry_rva);

    // Build, relocate, and seed `__security_cookie` while the session template
    // frames are exclusively owned and not yet mapped into `view`.
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "exclusively owned fresh image frames before publishing view"
        )]
        // SAFETY: freshly allocated frames for the initial session template.
        let mem = unsafe {
            core::slice::from_raw_parts_mut(memory::phys_to_virt(phys), pages * PAGE_SIZE)
        };
        if let Err(e) = pe
            .map_into(mem)
            .and_then(|()| nk_pe::relocate(mem, &h, base))
        {
            memory::session::free_session_image_va(base, pages);
            return Err(LoadError::Pe(e));
        }
        if let Some(rva) = nk_pe::security_cookie_rva(mem, &h, base) {
            mem[rva as usize..rva as usize + 8].copy_from_slice(&security_cookie().to_le_bytes());
        }
    }
    let Some(view) = map_view(phys, pages, |rva| pe.page_flags(rva)) else {
        memory::session::free_session_image_va(base, pages);
        return Err(LoadError::NoMemory);
    };
    let entered = Module::new(
        name.as_bytes(),
        base,
        size as u64,
        h.dir(nk_pe::DIR_EXCEPTION),
        view,
    )
    .is_some_and(|mut module| {
        module.exports = h.dir(nk_pe::DIR_EXPORT);
        module.library = false;
        MODULES.lock().insert(module).is_ok()
    });
    if !entered {
        unmap_view(view, pages);
        memory::session::free_session_image_va(base, pages);
        return Err(LoadError::TooMany);
    }

    let mut held: Vec<u64> = Vec::new();
    let mut pending: Vec<PendingInit> = Vec::new();
    let mut first_priv_frames: Vec<memory::OwnedFrame> = Vec::new();
    let built: Result<Vec<SessionPage>, LoadError> = (|| {
        let mut unusable = None;
        let resolver = |module: &[u8], sym: Symbol<'_>| {
            if export::is_kernel(module) {
                return match sym {
                    Symbol::Name(n) => export::resolve(module, n),
                    Symbol::Ordinal(o) => export::resolve_ordinal(module, o),
                }
                .map(Bind::Address);
            }
            if export::is_api_set(module) {
                let is_ext = export::is_extension_api_set(module);
                let contract = core::str::from_utf8(module).unwrap_or("");
                match nk_apiset::resolve_default(contract, Some(name)) {
                    nk_apiset::Resolution::Host(host) => {
                        if export::is_kernel(host.as_bytes()) {
                            return match sym {
                                Symbol::Name(n) => export::resolve(host.as_bytes(), n),
                                Symbol::Ordinal(o) => export::resolve_ordinal(host.as_bytes(), o),
                            }
                            .map(Bind::Address);
                        }
                        match self::library(host.as_bytes(), 0, &mut held, &mut pending) {
                            Ok(library) => {
                                return export_address(&library, sym, &mut held, 0)
                                    .map(Bind::Address);
                            }
                            Err(LoadError::NoLibrary { .. })
                                if is_ext && !is_mandatory_ext_set(contract) =>
                            {
                                return Some(Bind::Own);
                            }
                            Err(LoadError::NoLibrary { .. }) => {
                                unusable.get_or_insert(LoadError::NoLibrary {
                                    module: alloc::format!("{contract} -> {host}"),
                                });
                                return None;
                            }
                            Err(error) => {
                                unusable.get_or_insert(error);
                                return None;
                            }
                        }
                    }
                    nk_apiset::Resolution::EmptyHost | nk_apiset::Resolution::Unknown => {
                        if is_ext {
                            return Some(Bind::Own);
                        }
                        unusable.get_or_insert(LoadError::NoLibrary {
                            module: lossy(module),
                        });
                        return None;
                    }
                }
            }
            match self::library(module, 0, &mut held, &mut pending) {
                Ok(library) => export_address(&library, sym, &mut held, 0).map(Bind::Address),
                Err(error) => {
                    unusable.get_or_insert(error);
                    None
                }
            }
        };
        // SAFETY: `phys` holds `pages * PAGE_SIZE` direct-mapped bytes for this
        // session template; `ForeignSliceMut` avoids `&mut [u8]` over frames
        // already mapped in `view`.
        let Some(mut img_rw) = (unsafe {
            crate::foreign::ForeignSliceMut::from_raw(memory::phys_to_virt(phys), pages * PAGE_SIZE)
        }) else {
            return Err(LoadError::NoMemory);
        };
        let bound = nk_pe::bind_imports_foreign(&mut img_rw, &h, base, resolver);
        bound.map_err(|e| match (e, unusable) {
            (PeError::Unresolved { .. }, Some(unusable)) => unusable,
            (
                PeError::Unresolved {
                    dll_rva,
                    name_rva,
                    ordinal,
                },
                None,
            ) => {
                let mut dll_buf = [0u8; 256];
                let mut sym_buf = [0u8; 512];
                let module = nk_pe::read_cstr_at(&img_rw, dll_rva, &mut dll_buf)
                    .map(|n| lossy(&dll_buf[..n.min(dll_buf.len())]))
                    .unwrap_or_default();
                let symbol = if name_rva != 0 {
                    nk_pe::read_cstr_at(&img_rw, name_rva, &mut sym_buf)
                        .map(|n| lossy(&sym_buf[..n.min(sym_buf.len())]))
                        .unwrap_or_else(|_| alloc::format!("#{ordinal}"))
                } else {
                    alloc::format!("#{ordinal}")
                };
                LoadError::Unresolved { module, symbol }
            }
            (other, _) => LoadError::Pe(other),
        })?;

        let Ok(mut template) = crate::rt::try_vec_with_capacity(pages) else {
            return Err(LoadError::NoMemory);
        };
        for i in 0..pages {
            let Ok(rva) = u32::try_from(i * PAGE_SIZE) else {
                memory::session::unmap_session_image_range(pdpt, base, i);
                return Err(LoadError::ImageTooLarge);
            };
            if let Some(flags) = pe.page_flags(rva) {
                let prot = Prot {
                    write: flags & nk_pe::SCN_MEM_WRITE != 0,
                    exec: flags & nk_pe::SCN_MEM_EXECUTE != 0,
                    user: false,
                    cache: nk_memory::pt::Cache::Cached,
                };
                let pa = phys.saturating_add(u64::from(rva));
                let map_pa = if prot.write {
                    use nk_pod::ByteSource;
                    let mut init = alloc::vec![0u8; PAGE_SIZE].into_boxed_slice();
                    let _ = img_rw.copy_at(i * PAGE_SIZE, &mut init);
                    let Some(priv_frame) = memory::OwnedFrame::alloc() else {
                        memory::session::unmap_session_image_range(pdpt, base, i);
                        return Err(LoadError::NoMemory);
                    };
                    let priv_pa = priv_frame.pa();
                    // SAFETY: `priv_pa` is a freshly allocated 4 KiB frame.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            init.as_ptr(),
                            memory::phys_to_virt(priv_pa),
                            PAGE_SIZE,
                        );
                    }
                    first_priv_frames.push(priv_frame);
                    template.push(SessionPage::Private { init, prot });
                    priv_pa
                } else {
                    template.push(SessionPage::Shared { pa, prot });
                    pa
                };
                if memory::session::map_session_image_page(
                    pdpt,
                    base + u64::from(rva),
                    map_pa,
                    prot,
                )
                .is_err()
                {
                    memory::session::unmap_session_image_range(pdpt, base, i);
                    return Err(LoadError::NoMemory);
                }
            } else {
                template.push(SessionPage::Empty);
            }
        }
        Ok(template)
    })();

    let template = match built {
        Ok(t) => t,
        Err(e) => {
            rollback_pending(pending);
            drop(first_priv_frames);
            drain_remove_module(base);
            unmap_view(view, pages);
            memory::session::free_session_image_va(base, pages);
            for &lib in &held {
                drop_importer(lib);
            }
            return Err(e);
        }
    };
    arch::sync_icache(memory::phys_to_virt(phys).addr(), pages * PAGE_SIZE);
    // Write-protect direct-map aliases of shared read-only / executable
    // session image pages (headers, .text, .rdata) in coalesced contiguous
    // runs before committing dependent libraries.
    let mut ro_run: Option<(memory::Pa, usize)> = None;
    let mut protect_err = false;
    for page in template.iter().map(Some).chain(core::iter::once(None)) {
        let next_pa = match page {
            Some(SessionPage::Shared { pa, prot }) if !prot.write => Some(*pa),
            _ => None,
        };
        match (ro_run, next_pa) {
            (None, Some(pa)) => ro_run = Some((pa, 1)),
            (Some((start, len)), Some(pa))
                if pa == start.saturating_add((len * PAGE_SIZE) as u64) =>
            {
                ro_run = Some((start, len + 1));
            }
            (Some((start, len)), next) => {
                if map::set_direct_writable_range(start, len, false).is_err() {
                    protect_err = true;
                    break;
                }
                ro_run = next.map(|pa| (pa, 1));
            }
            (None, None) => {}
        }
    }
    if protect_err {
        if let Err(e) = map::set_direct_writable_range(phys, pages, true) {
            crate::debug::bugcheck(format_args!(
                "0x0000001A MEMORY_MANAGEMENT: failed to restore direct-map RW for session image {:#x} ({pages} pages): {e:?}",
                phys.raw(),
            ));
        }
        rollback_pending(pending);
        memory::session::unmap_session_image_range(pdpt, base, pages);
        drop(first_priv_frames);
        drain_remove_module(base);
        unmap_view(view, pages);
        memory::session::free_session_image_va(base, pages);
        for &lib in &held {
            drop_importer(lib);
        }
        return Err(LoadError::NoMemory);
    }
    if let Err(err) = commit_pending(pending) {
        if let Err(e) = map::set_direct_writable_range(phys, pages, true) {
            crate::debug::bugcheck(format_args!(
                "0x0000001A MEMORY_MANAGEMENT: failed to restore direct-map RW for session image {:#x} ({pages} pages): {e:?}",
                phys.raw(),
            ));
        }
        memory::session::unmap_session_image_range(pdpt, base, pages);
        drop(first_priv_frames);
        drain_remove_module(base);
        unmap_view(view, pages);
        memory::session::free_session_image_va(base, pages);
        for &lib in &held {
            drop_importer(lib);
        }
        return Err(err);
    }

    memory::session::flush_session_image_range(base, pages);
    phys_owned.into_pa();
    SESSION_IMAGES.lock().push(SessionImage {
        name: String::from(name),
        base,
        size,
        entry,
        pages,
        template,
        mapped_sessions: alloc::vec![SessionMapping {
            session_id: sess_id,
            _private_frames: first_priv_frames,
        }],
        _libraries: held,
    });
    Ok((
        Image {
            base,
            size,
            entry,
            phys: memory::Pa::ZERO,
            pages: 0,
            mapping: None,
            libraries: Vec::new(),
            shared: true,
            disarmed: true,
        },
        false,
    ))
}

/// Give back an image's memory and addresses, and its place among the
/// importers of the libraries it had bound to. When `quarantine_va` is true
/// (real unload of a driver that ran), the VA range is held unmapped in the
/// quarantine ring before being returned to `mm::map` for reuse. Consumes
/// `image` and disarms its drop guard.
fn release(mut image: Image, quarantine_va: bool) {
    if let Some(mapping) = image.mapping.take() {
        if quarantine_va && image.pages != 0 {
            let unmapped = mapping.unmap_keep_va();
            let evicted = LOADER.state.lock().quarantine.push(unmapped);
            drop(evicted);
        } else {
            drop(mapping);
        }
    }
    // Restore RW+NX on all direct-map aliases before returning physical frames
    // to the frame allocator for reuse.
    if image.pages != 0
        && let Err(e) = map::set_direct_writable_range(image.phys, image.pages, true)
    {
        crate::debug::bugcheck(format_args!(
            "0x0000001A MEMORY_MANAGEMENT: failed to restore direct-map RW for unloaded image {:#x} ({} pages): {e:?}",
            image.phys.raw(),
            image.pages
        ));
    }
    // SAFETY: physical frames are unmapped and no longer referenced.
    drop(unsafe { memory::OwnedFrames::adopt(image.phys, image.pages) });
    for &library in &image.libraries {
        drop_importer(library);
    }
    image.disarmed = true;
}

/// Atomically claim unload of the image at `base` under the loader's mutex:
/// succeeds only if it has zero active importers and is not already unloading,
/// preventing any concurrent load from binding new imports to it. Shared
/// library images stay mapped for importers and always succeed here.
pub(crate) fn begin_unload_at(base: u64, shared: bool) -> bool {
    if shared {
        return true;
    }
    serialised(|| MODULES.lock().begin_unload(base))
}

/// Undo [`begin_unload_at`] if an unload claim is aborted before unmapping so
/// future importers may bind to the module again.
pub(crate) fn cancel_unload_at(base: u64, shared: bool) {
    if shared {
        return;
    }
    serialised(|| MODULES.lock().cancel_unload(base));
}

/// Unmap an image and free its memory, consuming ownership of `image` so it
/// cannot be unloaded twice. The libraries it imported from lose an importer;
/// one that has none left is unloaded after it.
///
/// # Safety
/// No processor may be executing code from `image`, and no lingering callbacks,
/// timers, DPCs, or pointers into `image`'s mapped sections may remain live.
pub(crate) unsafe fn unload(image: Image) {
    if image.shared {
        return;
    }
    serialised(|| unload_image(image));
}

/// As [`unload`], for the holder of the loader's mutex.
fn unload_image(image: Image) {
    let pages = image.pages;
    let module = drain_remove_module(image.base);
    // The image's addresses go back first, so that the next image of
    // this size is given them again and its view the view's.
    release(image, true);
    if let Some(module) = module {
        unmap_view(module.view, pages);
    }
}

/// The library at `base` has one importer fewer. With none left its
/// `DllUnload` is called, at `PASSIVE_LEVEL`, and it is unloaded. As
/// [Microsoft documents](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/creating-export-drivers),
/// a library that exports no `DllUnload` stays loaded; so does one
/// whose `DllUnload` fails.
fn drop_importer(base: u64) {
    if MODULES.lock().count_importer(base, -1) != Some(0) {
        return;
    }
    let routine = with_libraries(|libraries| {
        libraries
            .iter()
            .find(|l| l.image.base == base)
            .and_then(|l| l.unload)
    });
    let Some(routine) = routine else {
        return;
    };
    // Claim unload BEFORE invoking `DllUnload` so no concurrent importer can
    // bind to `base` while `DllUnload` is tearing down library state.
    if !MODULES.lock().begin_unload(base) {
        return;
    }
    // SAFETY: the export called `DllUnload` of a loaded library, which
    // has the signature every library's `DllUnload` has. As for
    // `DllInitialize`, the load mutex is held and the call is a base.
    let raw_status = unsafe {
        seh::call(
            crate::rt::usize_from_u64(routine),
            [0; 4],
            &Guard::Base(Unhandled::SystemThread),
        )
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NTSTATUS is returned in the low 32 bits of the ABI return register"
    )]
    let status = (raw_status as u32).cast_signed();
    if !nt_success(status) {
        MODULES.lock().cancel_unload(base);
        kprintln!("ldr: a library's DllUnload failed, status {status:#010x}: it stays loaded");
        return;
    }
    // Re-locate `base` after `DllUnload` because `DllUnload` may have loaded or
    // unloaded other libraries while the recursive loader mutex was held.
    let library = with_libraries(|libraries| {
        let pos = libraries.iter().position(|l| l.image.base == base)?;
        let library = libraries.remove(pos);
        // An empty list holds no memory, so leak checks see none.
        libraries.shrink_to_fit();
        Some(library)
    });
    if let Some(library) = library {
        unload_image(library.image);
    }
}

/// Every image in memory, the kernel's own first and the rest in the
/// order they were loaded; `None` without memory for the list.
pub(crate) fn modules() -> Option<Vec<Module>> {
    let mut list = Vec::new();
    loop {
        // Nothing is allocated under the lock: the list takes what it
        // has room for, and room for all of them is made outside. More
        // may be loaded by the time the lock is taken again.
        let count = MODULES.lock().in_load_order(|module| {
            let fits = list.len() < list.capacity();
            if fits {
                list.push(module);
            }
            fits
        });
        if count == list.len() {
            return Some(list);
        }
        list.clear();
        list.try_reserve_exact(count).ok()?;
    }
}

/// The loaded image whose file name is `name`.
pub(crate) fn module_named(name: &str) -> Option<Module> {
    MODULES.lock().named(name.as_bytes())
}

#[cfg(feature = "selftest")]
/// Resolve an exported symbol by name from a loaded driver/library image
/// (following forwarders to already-loaded modules or the kernel).
pub(crate) fn module_export(module_name: &str, name: &[u8]) -> Option<u64> {
    fn walk(module: &Module, symbol: Symbol<'_>, hops: usize) -> Option<u64> {
        let view = pin_module(module.base)?;
        let exports = Exports::parse(view.bytes(), module.exports).ok()??;
        let entry = match symbol {
            Symbol::Name(n) => exports.by_name(n),
            Symbol::Ordinal(o) => exports.by_ordinal(u32::from(o)),
        };
        match entry.ok()?? {
            Export::Rva(rva) => Some(module.base + u64::from(rva)),
            Export::Forward(forward) => {
                if hops == MAX_FORWARDS {
                    return None;
                }
                let (stem, target) = forward_target(forward)?;
                let next_sym = match target.strip_prefix(b"#") {
                    Some(digits) => {
                        Symbol::Ordinal(core::str::from_utf8(digits).ok()?.parse().ok()?)
                    }
                    None => Symbol::Name(target),
                };
                if [&b"ntoskrnl"[..], b"hal"]
                    .iter()
                    .any(|kernel| kernel.eq_ignore_ascii_case(stem))
                {
                    return match next_sym {
                        Symbol::Name(n) => export::resolve(KERNEL_NAME, n),
                        Symbol::Ordinal(o) => export::resolve_ordinal(KERNEL_NAME, o),
                    };
                }
                let next = MODULES
                    .lock()
                    .with_stem(stem)
                    .filter(|m| !m.unloading && (m.library || m.exports.size != 0))?;
                walk(&next, next_sym, hops + 1)
            }
        }
    }

    serialised(|| {
        let module = MODULES.lock().named(module_name.as_bytes())?;
        walk(&module, Symbol::Name(name), 0)
    })
}

/// Whether `address` lies outside `ntoskrnl.exe`'s own image range once the
/// loader has been initialized (returns `false` during early boot before
/// [`init`], when no external drivers are loaded). Lock-free and safe at any
/// IRQL.
pub(crate) fn is_external_address(address: u64) -> bool {
    let Some(info) = boot_info() else {
        return false;
    };
    let base = nk_bootinfo::KERNEL_BASE;
    address < base || address >= base.saturating_add(info.kernel_size)
}

/// The image `address` is in: the kernel's own or a loaded driver's.
pub(crate) fn module_containing(address: u64) -> Option<Module> {
    MODULES.lock().containing(address)
}

/// Inspect the read-only view of the loaded image containing `address` while
/// pinned against concurrent image unloads.
pub(crate) fn with_module_view<R>(address: u64, f: impl FnOnce(&Module, &[u8]) -> R) -> Option<R> {
    let view = pin_module(address)?;
    let module = view.module();
    if module.unloading {
        return None;
    }
    Some(f(module, view.bytes()))
}

/// Where `address` is, for the report of a fatal error: prints as
/// `sioctl.sys+0x1234`, or as `no image`. Takes the table whoever holds
/// it, so only the path that stops the system may ask.
///
/// # Safety
/// Every other online processor must be stopped (`kd::stopping()`).
pub(crate) unsafe fn locate_fatal(address: u64) -> Located {
    // SAFETY: per caller contract.
    Located(
        unsafe { MODULES.force_lock() }
            .containing(address)
            .map(|module| (module, address - module.base)),
    )
}

/// Like [`locate_fatal`], returning `None` when `address` does not lie inside
/// any loaded image.
///
/// # Safety
/// Every other online processor must be stopped (`kd::stopping()`).
pub(crate) unsafe fn try_locate_fatal(address: u64) -> Option<Located> {
    // SAFETY: per caller contract.
    unsafe { MODULES.force_lock() }
        .containing(address)
        .map(|module| Located(Some((module, address - module.base))))
}

/// Deferred [`locate_fatal`] formatter so fatal trap paths do not call
/// `MODULES.force_lock()` before `kd::stop()` has confirmed every other online
/// CPU is halted.
pub(crate) struct FatalLocation(u64);

impl FatalLocation {
    /// Wrap a raw instruction address for deferred module formatting.
    pub(crate) const fn new(address: u64) -> Self {
        Self(address)
    }
}

impl core::fmt::Display for FatalLocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if crate::debug::peers_settled_here() {
            // SAFETY: `peers_settled_here()` proves this CPU is the sole
            // stopping processor and all other online CPUs have acknowledged stop.
            let loc = unsafe { locate_fatal(self.0) };
            core::fmt::Display::fmt(&loc, f)
        } else if crate::debug::stopping() {
            // Stopping is in progress but peer CPUs have not settled (or we
            // are not the stopper): never call `force_lock` or `MODULES.lock`.
            write!(f, "{:#x}", self.0)
        } else {
            let loc = Located(module_containing(self.0).map(|m| (m, self.0 - m.base)));
            core::fmt::Display::fmt(&loc, f)
        }
    }
}

/// An address as an image and an offset into it.
pub(crate) struct Located(Option<(Module, u64)>);

impl core::fmt::Display for Located {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            Some((module, offset)) => {
                let name = core::str::from_utf8(module.name()).unwrap_or("?");
                write!(f, "{name}+{offset:#x}")
            }
            None => f.write_str("no image"),
        }
    }
}

/// `MmPageEntireDriver`: make a driver's whole image pageable and return
/// its base address, or null if the address is in no driver.
///
/// NK never pages kernel memory out, so only the lookup has an effect.
/// That is within the contract: pageable memory may always stay resident.
///
/// # Safety
/// Callable with any pointer value; it is only compared.
pub(crate) unsafe extern "C" fn MmPageEntireDriver(
    address_within_section: *mut c_void,
) -> *mut c_void {
    module_containing(address_within_section as u64)
        .map_or(core::ptr::null_mut(), |module| module.base as *mut c_void)
}

/// [`MmResetDriverPaging`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmresetdriverpaging):
/// undo `MmPageEntireDriver` for the image the address is in: its
/// sections are again pageable or not as the image was built, and what
/// is not pageable is resident when this returns. It returns nothing.
///
/// NK never pages kernel memory out, and `MmPageEntireDriver` changed
/// nothing, so every section of every image is resident already: what
/// the routine promises holds without anything being done. Windows
/// looks the address up and does nothing either for one that is in no
/// driver; so no address has anything to be looked up for.
///
/// # Safety
/// Callable with any pointer value; it is not used.
pub(crate) unsafe extern "C" fn MmResetDriverPaging(_address_within_section: *mut c_void) {}

/// [`MmLockPagableDataSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagabledatasection):
/// lock the image section holding `address_within_section` into memory and
/// return an opaque handle to it. NK keeps every kernel and driver image
/// resident for its entire lifetime, so returning the containing image's
/// base address (or null if the address belongs to no loaded image) fulfills
/// the contract honestly.
///
/// # Safety
/// Callable with any pointer value; it is only compared against loaded
/// image ranges.
pub(crate) unsafe extern "C" fn MmLockPagableDataSection(
    address_within_section: *mut c_void,
) -> *mut c_void {
    module_containing(address_within_section as u64)
        .map_or(core::ptr::null_mut(), |module| module.base as *mut c_void)
}

/// [`MmLockPagableSectionByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagablesectionbyhandle):
/// increment the lock count on a section previously locked with
/// [`MmLockPagableDataSection`]. NK never pages kernel images out, so every
/// section is already resident.
///
/// # Safety
/// `image_section_handle` came from `MmLockPagableDataSection`.
pub(crate) unsafe extern "C" fn MmLockPagableSectionByHandle(_image_section_handle: *mut c_void) {}

/// [`MmUnlockPagableImageSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunlockpagableimagesection):
/// release a lock obtained from [`MmLockPagableDataSection`] or
/// [`MmLockPagableSectionByHandle`]. NK keeps kernel images resident.
///
/// # Safety
/// `image_section_handle` came from `MmLockPagableDataSection`.
pub(crate) unsafe extern "C" fn MmUnlockPagableImageSection(_image_section_handle: *mut c_void) {}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A place among a library's importers, held by a test as a second
    /// importer would hold it: taken with the library loaded if it was not,
    /// given up when dropped.
    pub(crate) struct TestImporter(Vec<u64>);

    impl TestImporter {
        /// Import from the library called `name`, as an image whose import
        /// table names it would.
        pub(crate) fn of(name: &str) -> Result<Self, LoadError> {
            serialised(|| {
                let mut held = Vec::new();
                let mut pending = Vec::new();
                if let Err(err) = library(name.as_bytes(), 0, &mut held, &mut pending) {
                    rollback_pending(pending);
                    for &lib in &held {
                        drop_importer(lib);
                    }
                    return Err(err);
                }
                if let Err(err) = commit_pending(pending) {
                    for &lib in &held {
                        drop_importer(lib);
                    }
                    return Err(err);
                }
                Ok(Self(held))
            })
        }
    }

    impl Drop for TestImporter {
        fn drop(&mut self) {
            serialised(|| {
                for &library in &self.0 {
                    drop_importer(library);
                }
            });
        }
    }

    /// Run `f` with a test's own image in the table of images: one that
    /// exists only as `image`, laid out as in memory, standing there as
    /// `name` at `base` for as long as `f` takes. `None` if the table has
    /// no room.
    ///
    /// # Safety
    /// `base` is the start of `image.len()` bytes of address space that are
    /// nothing else's.
    pub(crate) unsafe fn with_image_for_test<R>(
        name: &str,
        base: u64,
        image: &[u8],
        f: impl FnOnce() -> R,
    ) -> Option<R> {
        let module = Module::new(
            name.as_bytes(),
            base,
            image.len() as u64,
            nk_pe::DataDir::default(),
            image.as_ptr() as u64,
        )?;
        serialised(|| {
            MODULES.lock().insert(module).ok()?;
            let result = f();
            MODULES.lock().remove(base);
            Some(result)
        })
    }

    /// What an import of `symbol` from an image is bound to, for a test's
    /// own image: one that exists only as `image`, the bytes of its export
    /// directory `exports`, standing in the table of images as the library
    /// `name` at `base` for as long as this takes.
    ///
    /// # Safety
    /// `base` is the start of `image.len()` bytes of address space that are
    /// nothing else's.
    pub(crate) unsafe fn bind_for_test(
        name: &str,
        base: u64,
        image: &[u8],
        exports: nk_pe::DataDir,
        symbols: &[Symbol<'_>],
    ) -> Option<Vec<Option<u64>>> {
        let mut module = Module::new(
            name.as_bytes(),
            base,
            image.len() as u64,
            nk_pe::DataDir::default(),
            image.as_ptr() as u64,
        )?;
        module.exports = exports;
        module.library = true;
        serialised(|| {
            MODULES.lock().insert(module).ok()?;
            let mut held = Vec::new();
            let bound = symbols
                .iter()
                .map(|&symbol| export_address(&module, symbol, &mut held, 0))
                .collect();
            MODULES.lock().remove(base);
            Some(bound)
        })
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
