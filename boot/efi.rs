//! The slice of UEFI that nkload uses: just enough tables and protocols to
//! print, read files, allocate memory and leave boot services.
//!
//! Layouts follow the UEFI specification. Table members nkload never calls
//! are kept as opaque `usize` padding so the offsets of the ones it does
//! call stay right.

use core::ffi::c_void;
use core::fmt;
use core::sync::atomic::{AtomicPtr, Ordering};

pub type Handle = *mut c_void;
pub type Status = usize;

pub const SUCCESS: Status = 0;

/// `EfiLoaderData`: memory the kernel must treat as in use.
const LOADER_DATA: u32 = 2;
const ALLOCATE_ANY_PAGES: u32 = 0;
const FILE_MODE_READ: u64 = 1;
/// `EfiResetShutdown`
pub const RESET_SHUTDOWN: u32 = 2;

#[repr(C)]
pub struct Guid(u32, u16, u16, [u8; 8]);

const LOADED_IMAGE: Guid = Guid(
    0x5B1B31A1,
    0x9562,
    0x11D2,
    [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
);
const SIMPLE_FILE_SYSTEM: Guid = Guid(
    0x964E5B22,
    0x6459,
    0x11D2,
    [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
);
const DEVICE_PATH: Guid = Guid(
    0x09576E91,
    0x6D3F,
    0x11D2,
    [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
);
const FILE_INFO: Guid = Guid(
    0x09576E92,
    0x6D3F,
    0x11D2,
    [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
);
/// `EFI_RNG_PROTOCOL_GUID`.
const RNG: Guid = Guid(
    0x3152BCA5,
    0xEADE,
    0x433D,
    [0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44],
);
/// `EFI_TCG2_PROTOCOL_GUID` and `EFI_TCG_PROTOCOL_GUID`: a TPM 2.0 and
/// a TPM 1.2, as firmware offers them.
pub const TCG2: Guid = Guid(
    0x607F766C,
    0x7455,
    0x42BE,
    [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
);
pub const TCG: Guid = Guid(
    0xF541796D,
    0xA62E,
    0x4954,
    [0xA7, 0x75, 0x95, 0x84, 0xF6, 0x1B, 0x9C, 0xDD],
);
const ACPI_20_TABLE: Guid = Guid(
    0x8868E871,
    0xE4F1,
    0x11D3,
    [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
);
/// ACPI 1.0 `EFI_ACPI_TABLE_GUID` fallback when firmware exposes only an
/// ACPI 1.0 RSDP (BOOT-7).
const ACPI_10_TABLE: Guid = Guid(
    0xEB9D2D30,
    0x2D88,
    0x11D3,
    [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
);
/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID`.
const GRAPHICS_OUTPUT: Guid = Guid(
    0x9042A9DE,
    0x23DC,
    0x4A38,
    [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
);

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    size: u32,
    crc: u32,
    reserved: u32,
}

#[repr(C)]
pub struct SystemTable {
    hdr: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    console_in: *mut c_void,
    console_out_handle: Handle,
    console_out: *mut TextOutput,
    stderr_handle: Handle,
    stderr: *mut c_void,
    pub runtime: *mut RuntimeServices,
    boot: *mut BootServices,
    nconfig: usize,
    config: *const ConfigTable,
}

#[repr(C)]
struct ConfigTable {
    guid: Guid,
    table: *const c_void,
}

#[repr(C)]
struct TextOutput {
    reset: usize,
    output_string: unsafe extern "efiapi" fn(*mut TextOutput, *const u16) -> Status,
}

#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    tpl: [usize; 2],
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free_pages: usize,
    get_memory_map:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status,
    free_pool: unsafe extern "efiapi" fn(*mut u8) -> Status,
    events: [usize; 6],
    protocol_install: [usize; 3],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    protocol_misc: [usize; 5],
    image: [usize; 4],
    exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    get_next_monotonic_count: usize,
    stall: unsafe extern "efiapi" fn(usize) -> Status,
    watchdog_and_drivers: [usize; 3],
    open_protocols: [usize; 3],
    protocols_per_handle: usize,
    locate_handle_buffer: unsafe extern "efiapi" fn(
        u32,
        *const Guid,
        *mut c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
    locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

/// `EFI_RNG_PROTOCOL`.
#[repr(C)]
struct RngProto {
    get_info: usize,
    get_rng: unsafe extern "efiapi" fn(*mut RngProto, *const Guid, usize, *mut u8) -> Status,
}

#[repr(C)]
pub struct RuntimeServices {
    hdr: TableHeader,
    time_and_variables: [usize; 10],
    pub reset_system: Option<unsafe extern "efiapi" fn(u32, Status, usize, *const c_void)>,
}

#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent: Handle,
    system_table: *mut SystemTable,
    device: Handle,
}

#[repr(C)]
struct FileSystem {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut FileSystem, *mut *mut FileProto) -> Status,
}

#[repr(C)]
struct FileProto {
    revision: u64,
    open: unsafe extern "efiapi" fn(
        *mut FileProto,
        *mut *mut FileProto,
        *const u16,
        u64,
        u64,
    ) -> Status,
    close: unsafe extern "efiapi" fn(*mut FileProto) -> Status,
    delete: usize,
    read: unsafe extern "efiapi" fn(*mut FileProto, *mut usize, *mut u8) -> Status,
    write: usize,
    get_position: usize,
    set_position: usize,
    get_info: unsafe extern "efiapi" fn(*mut FileProto, *const Guid, *mut usize, *mut u8) -> Status,
}

/// Offsets in `EFI_FILE_INFO`.
const INFO_FILE_SIZE: usize = 8;

static SYSTEM_TABLE: AtomicPtr<SystemTable> = AtomicPtr::new(core::ptr::null_mut());

/// Record the system table firmware passed to the entry point.
///
/// # Safety
/// `st` must be the valid `EFI_SYSTEM_TABLE` pointer for this image, and
/// boot services must still be active.
pub unsafe fn init(st: *mut SystemTable) {
    SYSTEM_TABLE.store(st, Ordering::Relaxed);
}

fn st() -> &'static SystemTable {
    // SAFETY: `init` stored the firmware's system table, which stays valid
    // and unmoved for the life of the image.
    unsafe { &*SYSTEM_TABLE.load(Ordering::Relaxed) }
}

fn bs() -> &'static BootServices {
    // SAFETY: the system table's boot services pointer is valid until
    // ExitBootServices, after which nkload calls nothing here.
    unsafe { &*st().boot }
}

/// The firmware's runtime services table (stays valid after boot services).
pub fn runtime() -> *mut RuntimeServices {
    st().runtime
}

/// `EFI_TIME`, as `GetTime` fills it.
#[repr(C)]
#[derive(Default)]
struct Time {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad1: u8,
    nanosecond: u32,
    time_zone: i16,
    daylight: u8,
    pad2: u8,
}

/// The firmware clock as `(year, month, day, hour, minute, second)`, if
/// it has one. Taken as UTC, which is what firmware clocks under QEMU
/// keep and what Windows expects of a UEFI machine's clock.
pub fn time() -> Option<[u32; 6]> {
    clock().map(|(fields, _, _)| fields.map(u32::from))
}

/// The firmware clock as `(year, month, day, hour, minute, second)`,
/// its nanoseconds and its time zone in minutes, if it has one.
pub fn clock() -> Option<([u16; 6], u32, i16)> {
    type GetTime = unsafe extern "efiapi" fn(*mut Time, *mut c_void) -> Status;
    let mut t = Time::default();
    // SAFETY: GetTime is the first runtime service after the table
    // header; it fills the structure passed and takes an optional second
    // pointer.
    let status = unsafe {
        let get: GetTime = core::mem::transmute((*runtime()).time_and_variables[0]);
        get(&raw mut t, core::ptr::null_mut())
    };
    (status == SUCCESS).then(|| {
        (
            [
                t.year,
                t.month.into(),
                t.day.into(),
                t.hour.into(),
                t.minute.into(),
                t.second.into(),
            ],
            t.nanosecond,
            t.time_zone,
        )
    })
}

/// Wait `microseconds`.
pub fn stall(microseconds: usize) {
    // SAFETY: Stall takes a count and nothing else.
    unsafe { (bs().stall)(microseconds) };
}

/// Whether firmware offers the protocol `guid`.
pub fn has_protocol(guid: &Guid) -> bool {
    let mut interface: *mut c_void = core::ptr::null_mut();
    // SAFETY: LocateProtocol writes one interface pointer.
    unsafe { (bs().locate_protocol)(guid, core::ptr::null_mut(), &raw mut interface) == SUCCESS }
}

/// What firmware's random number generator did.
pub enum Rng {
    /// There is none: the status of looking for it.
    Absent(Status),
    /// It failed with this status.
    Failed(Status),
    Filled,
}

/// Fill `out` from firmware's `EFI_RNG_PROTOCOL`, with its default
/// algorithm.
pub fn rng(out: &mut [u8]) -> Rng {
    let mut interface: *mut c_void = core::ptr::null_mut();
    // SAFETY: LocateProtocol writes one interface pointer; GetRNG fills
    // `out.len()` bytes of `out`, and a null algorithm is its default.
    unsafe {
        let s = (bs().locate_protocol)(&RNG, core::ptr::null_mut(), &raw mut interface);
        if s != SUCCESS {
            return Rng::Absent(s);
        }
        let rng = interface.cast::<RngProto>();
        match ((*rng).get_rng)(rng, core::ptr::null(), out.len(), out.as_mut_ptr()) {
            SUCCESS => Rng::Filled,
            s => Rng::Failed(s),
        }
    }
}

/// Power the machine off. Works before and after `ExitBootServices`.
pub fn shutdown() -> ! {
    // SAFETY: the runtime table is valid for the life of the system, and
    // ResetSystem takes no pointers with EfiResetShutdown.
    unsafe {
        if let Some(reset) = (*runtime()).reset_system {
            reset(RESET_SHUTDOWN, SUCCESS, 0, core::ptr::null());
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Encode `s` as NUL-terminated UCS-2 for firmware calls.
fn ucs2<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (o, c) in out[..N - 1].iter_mut().zip(s.encode_utf16()) {
        *o = c;
    }
    out
}

pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let out = st().console_out;
        if out.is_null() {
            return Ok(());
        }
        let mut buf = [0u16; 65];
        let mut n = 0;
        let flush = |buf: &mut [u16; 65], n: &mut usize| {
            buf[*n] = 0;
            // SAFETY: `out` is the firmware's text protocol and `buf` is a
            // NUL-terminated string that outlives the call.
            unsafe { ((*out).output_string)(out, buf.as_ptr()) };
            *n = 0;
        };
        for c in s.chars() {
            // Firmware consoles want CR LF.
            let units: &[u16] = if c == '\n' { &[13, 10] } else { &[c as u16] };
            if n + units.len() > 64 {
                flush(&mut buf, &mut n);
            }
            buf[n..n + units.len()].copy_from_slice(units);
            n += units.len();
        }
        flush(&mut buf, &mut n);
        Ok(())
    }
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!($crate::efi::Console, $($arg)*);
    }};
}

/// `AllocateMaxAddress` mode for `BootServices::AllocatePages`.
const ALLOCATE_MAX_ADDRESS: u32 = 1;

/// Allocate `pages` zeroed 4 KiB pages. Returns the physical address.
pub fn alloc_pages(pages: usize) -> Option<u64> {
    let mut addr = 0u64;
    // SAFETY: AllocatePages writes one address through the out pointer.
    let s = unsafe { (bs().allocate_pages)(ALLOCATE_ANY_PAGES, LOADER_DATA, pages, &raw mut addr) };
    if s != SUCCESS {
        return None;
    }
    // SAFETY: firmware just gave us `pages` pages at `addr`, identity mapped.
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, pages * 4096) };
    Some(addr)
}

/// Allocate `pages` zeroed 4 KiB pages at or below physical address `max_addr`
/// (BOOT-1: guarantees x86-64 AP bootstrap CR3 lies below 4 GiB).
pub fn alloc_pages_below(pages: usize, max_addr: u64) -> Option<u64> {
    let mut addr = max_addr;
    // SAFETY: AllocatePages writes one address through the out pointer.
    let s =
        unsafe { (bs().allocate_pages)(ALLOCATE_MAX_ADDRESS, LOADER_DATA, pages, &raw mut addr) };
    if s != SUCCESS {
        return None;
    }
    // SAFETY: firmware just gave us `pages` pages at `addr`, identity mapped.
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, pages * 4096) };
    Some(addr)
}

/// Pool memory from firmware, for the library code nkload shares with
/// the kernel (the registry reader) that is built against `alloc`.
/// Usable only while boot services are, as everything in nkload is.
/// Firmware's pool is 8-byte aligned; stricter alignments are satisfied by
/// over-allocating and stashing the raw `AllocatePool` pointer immediately
/// before the aligned block (`PORT-7`).
pub struct Pool;

/// The alignment `AllocatePool` gives.
const POOL_ALIGN: usize = 8;

// SAFETY: AllocatePool returns fresh memory of the size asked for, aligned to
// `layout.align()` (directly for <=8-byte alignment, or via an over-allocated
// block whose original pointer is stored immediately before the returned
// address), and FreePool takes the original pointer back.
unsafe impl core::alloc::GlobalAlloc for Pool {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if layout.align() <= POOL_ALIGN {
            let mut block = core::ptr::null_mut();
            // SAFETY: AllocatePool writes one pointer through the out pointer.
            return match unsafe { (bs().allocate_pool)(LOADER_DATA, layout.size(), &raw mut block) }
            {
                SUCCESS => block,
                _ => core::ptr::null_mut(),
            };
        }
        let align = layout.align();
        let Some(total) = layout.size().checked_add(align) else {
            return core::ptr::null_mut();
        };
        let mut raw = core::ptr::null_mut();
        // SAFETY: AllocatePool writes one pointer through the out pointer.
        if unsafe { (bs().allocate_pool)(LOADER_DATA, total, &raw mut raw) } != SUCCESS
            || raw.is_null()
        {
            return core::ptr::null_mut();
        }
        let min_addr = raw.addr() + core::mem::size_of::<*mut u8>();
        let aligned_addr = (min_addr + align - 1) & !(align - 1);
        let aligned = raw.with_addr(aligned_addr);
        // SAFETY: `align >= 16 >= size_of::<*mut u8>()`, so
        // `raw.addr() <= aligned_addr - size_of::<*mut u8>()` and
        // `aligned_addr + layout.size() <= raw.addr() + total`.
        unsafe { aligned.cast::<*mut u8>().sub(1).write(raw) };
        aligned
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: core::alloc::Layout) {
        if layout.align() <= POOL_ALIGN {
            // SAFETY: `block` came directly from `AllocatePool`, per contract.
            unsafe { (bs().free_pool)(block) };
        } else {
            // SAFETY: `alloc` stashed the raw `AllocatePool` pointer at `sub(1)`.
            let raw = unsafe { block.cast::<*mut u8>().sub(1).read() };
            // SAFETY: `raw` came from `AllocatePool`.
            unsafe { (bs().free_pool)(raw) };
        }
    }
}

/// A byte slice over memory from `alloc_pages`, which is never freed.
///
/// # Safety
/// `addr` must point to a uniquely owned `alloc_pages` allocation of at least
/// `len` bytes that has not been aliased by any other slice.
pub unsafe fn page_slice(addr: u64, len: usize) -> &'static mut [u8] {
    // SAFETY: per caller contract.
    unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) }
}

/// The ACPI RSDP from the configuration table (ACPI 2.0 preferred, ACPI 1.0
/// fallback), or 0.
pub fn rsdp() -> u64 {
    // SAFETY: firmware guarantees `nconfig` entries at `config`.
    let tables = unsafe { core::slice::from_raw_parts(st().config, st().nconfig) };
    let same = |a: &Guid, b: &Guid| (a.0, a.1, a.2, a.3) == (b.0, b.1, b.2, b.3);
    tables
        .iter()
        .find(|t| same(&t.guid, &ACPI_20_TABLE))
        .or_else(|| tables.iter().find(|t| same(&t.guid, &ACPI_10_TABLE)))
        .map_or(0, |t| t.table as u64)
}

/// Read the current memory map into `buf`. Returns (bytes, descriptor size, map key).
pub fn memory_map(buf: &mut [u8]) -> Option<(usize, usize, usize)> {
    let (mut size, mut key, mut desc, mut ver) = (buf.len(), 0, 0, 0);
    // SAFETY: the out pointers are valid and `size` bounds the buffer.
    let s = unsafe {
        (bs().get_memory_map)(
            &raw mut size,
            buf.as_mut_ptr(),
            &raw mut key,
            &raw mut desc,
            &raw mut ver,
        )
    };
    (s == SUCCESS).then_some((size, desc, key))
}

/// Leave boot services. After `true`, only runtime services may be called.
pub fn exit_boot_services(image: Handle, key: usize) -> bool {
    // SAFETY: `image` is this image's handle and `key` names a memory map.
    unsafe { (bs().exit_boot_services)(image, key) == SUCCESS }
}

/// Scan every UEFI `SimpleFileSystem` volume for `\Windows\System32\ntdll.dll`
/// and return the partition identity from its `EFI_DEVICE_PATH_PROTOCOL` Hard
/// Drive node, if present.
pub fn find_system_partition() -> Option<nk_bootinfo::SystemPartition> {
    const BY_PROTOCOL: u32 = 2;
    let mut count = 0usize;
    let mut handles: *mut Handle = core::ptr::null_mut();
    // SAFETY: LocateHandleBuffer allocates an array of `count` handles via
    // UEFI pool, which we free below.
    let s = unsafe {
        (bs().locate_handle_buffer)(
            BY_PROTOCOL,
            &SIMPLE_FILE_SYSTEM,
            core::ptr::null_mut(),
            &raw mut count,
            &raw mut handles,
        )
    };
    if s != SUCCESS || handles.is_null() {
        return None;
    }
    let mut found = None;
    // SAFETY: `handles` holds `count` valid UEFI handles until `free_pool`.
    unsafe {
        let list = core::slice::from_raw_parts(handles, count);
        for &handle in list {
            let mut fs: *mut c_void = core::ptr::null_mut();
            if (bs().handle_protocol)(handle, &SIMPLE_FILE_SYSTEM, &raw mut fs) != SUCCESS {
                continue;
            }
            let fs = fs.cast::<FileSystem>();
            let mut root_proto: *mut FileProto = core::ptr::null_mut();
            if ((*fs).open_volume)(fs, &raw mut root_proto) != SUCCESS {
                continue;
            }
            let root = File(root_proto);
            if root.open("\\Windows\\System32\\ntdll.dll").is_none() {
                continue;
            }
            let mut dp: *mut c_void = core::ptr::null_mut();
            if (bs().handle_protocol)(handle, &DEVICE_PATH, &raw mut dp) != SUCCESS || dp.is_null()
            {
                continue;
            }
            // Walk nodes up to End-of-Device-Path (0x7F/0xFF) to bound the slice.
            let base = dp.cast::<u8>();
            let mut total = 0usize;
            while total + 4 <= 4096 {
                let kind = base.add(total).read();
                let sub = base.add(total + 1).read();
                let len =
                    u16::from_le_bytes([base.add(total + 2).read(), base.add(total + 3).read()])
                        as usize;
                if len < 4 || total + len > 4096 {
                    break;
                }
                total += len;
                if kind == 0x7F && sub == 0xFF {
                    break;
                }
            }
            let bytes = core::slice::from_raw_parts(base, total);
            if let Some(part) = nk_bootinfo::parse_hd_device_path(bytes) {
                found = Some(part);
                break;
            }
        }
        (bs().free_pool)(handles.cast());
    }
    found
}

/// An open file or directory on the boot volume.
pub struct File(*mut FileProto);

impl File {
    /// The root directory of the volume nkload was started from.
    pub fn boot_volume(image: Handle) -> Option<File> {
        let mut li: *mut c_void = core::ptr::null_mut();
        let mut fs: *mut c_void = core::ptr::null_mut();
        let mut root: *mut FileProto = core::ptr::null_mut();
        // SAFETY: each call writes one interface pointer on success; the
        // interfaces are firmware objects valid during boot services.
        unsafe {
            if (bs().handle_protocol)(image, &LOADED_IMAGE, &raw mut li) != SUCCESS {
                return None;
            }
            let device = (*li.cast::<LoadedImage>()).device;
            if (bs().handle_protocol)(device, &SIMPLE_FILE_SYSTEM, &raw mut fs) != SUCCESS {
                return None;
            }
            let fs = fs.cast::<FileSystem>();
            if ((*fs).open_volume)(fs, &raw mut root) != SUCCESS {
                return None;
            }
        }
        Some(File(root))
    }

    /// Open `path` (backslash separated) relative to this directory.
    pub fn open(&self, path: &str) -> Option<File> {
        let name: [u16; 128] = ucs2(path);
        let mut out: *mut FileProto = core::ptr::null_mut();
        // SAFETY: `self.0` is an open file protocol; `name` is NUL terminated.
        let s = unsafe { ((*self.0).open)(self.0, &raw mut out, name.as_ptr(), FILE_MODE_READ, 0) };
        // Lazily: a `File` built around the null pointer of a failed open
        // would be closed when dropped.
        (s == SUCCESS).then(|| File(out))
    }

    /// Size in bytes.
    pub fn size(&self) -> Option<usize> {
        let mut info = [0u64; 64];
        let mut len = size_of_val(&info);
        // SAFETY: `info` is an aligned buffer of `len` bytes.
        let s = unsafe {
            ((*self.0).get_info)(self.0, &FILE_INFO, &raw mut len, info.as_mut_ptr().cast())
        };
        (s == SUCCESS).then_some(info[INFO_FILE_SIZE / 8] as usize)
    }

    /// Read up to `buf.len()` bytes. Returns the count read.
    pub fn read(&self, buf: &mut [u8]) -> Option<usize> {
        let mut len = buf.len();
        // SAFETY: `buf` is valid for `len` bytes.
        let s = unsafe { ((*self.0).read)(self.0, &raw mut len, buf.as_mut_ptr()) };
        (s == SUCCESS).then_some(len)
    }

    /// Read exactly `buf.len()` bytes in chunks (safe for multi-hundred-MiB files).
    pub fn read_exact(&self, mut buf: &mut [u8]) -> Option<()> {
        const CHUNK: usize = 4 << 20;
        while !buf.is_empty() {
            let want = buf.len().min(CHUNK);
            let got = self.read(&mut buf[..want])?;
            if got == 0 || got > want {
                return None;
            }
            buf = &mut buf[got..];
        }
        Some(())
    }

    /// Read the whole file into freshly allocated pages.
    pub fn read_all(&self) -> Option<&'static mut [u8]> {
        let size = self.size()?;
        let phys = alloc_pages(size.div_ceil(4096).max(1))?;
        // SAFETY: `phys` is a freshly allocated unique buffer of `size` bytes.
        let buf = unsafe { page_slice(phys, size) };
        self.read_exact(buf)?;
        Some(buf)
    }

    /// Next entry of a directory: `(name, is_directory)`. The name is ASCII
    /// in `name`; returns its length, or `None` at the end.
    pub fn next_entry(&self, name: &mut [u8]) -> Option<(usize, bool)> {
        let mut info = [0u64; 64];
        // SAFETY: `info` is plain data; viewing it as bytes is always valid.
        let bytes = unsafe { core::slice::from_raw_parts_mut(info.as_mut_ptr().cast::<u8>(), 512) };
        if self.read(bytes)? == 0 {
            return None;
        }
        nk_bootinfo::directory_entry(bytes, name)
    }
}

/// `EFI_PIXEL_BITMASK`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PixelBitmask {
    red: u32,
    green: u32,
    blue: u32,
    reserved: u32,
}

/// `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy)]
struct GopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_info: PixelBitmask,
    pixels_per_scan_line: u32,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE`.
#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *const GopModeInfo,
    size_of_info: usize,
    framebuffer_base: u64,
    framebuffer_size: usize,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
#[repr(C)]
struct GraphicsOutput {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *const GopMode,
}

/// Query the active UEFI Graphics Output Protocol linear framebuffer before
/// `ExitBootServices`. Returns `None` on headless systems, BLT-only modes, or
/// unsupported pixel formats.
pub fn find_framebuffer() -> Option<nk_bootinfo::Framebuffer> {
    let mut proto: *mut c_void = core::ptr::null_mut();
    // SAFETY: `GRAPHICS_OUTPUT` is a valid protocol GUID; `proto` is writable.
    let s =
        unsafe { (bs().locate_protocol)(&GRAPHICS_OUTPUT, core::ptr::null_mut(), &raw mut proto) };
    if s != SUCCESS || proto.is_null() {
        return None;
    }
    // SAFETY: `proto` points to firmware's live `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
    let gop = unsafe { &*proto.cast::<GraphicsOutput>() };
    if gop.mode.is_null() {
        return None;
    }
    // SAFETY: `gop.mode` is non-null per check above.
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() {
        return None;
    }
    // SAFETY: `mode.info` is non-null per check above.
    let info = unsafe { *mode.info };
    let format = match info.pixel_format {
        0 => nk_bootinfo::Framebuffer::PIXEL_FORMAT_RGBX,
        1 => nk_bootinfo::Framebuffer::PIXEL_FORMAT_BGRX,
        2 => {
            // `PixelBitMask`: accept 32-bpp BGRX or RGBX masks only.
            let m = info.pixel_info;
            if m.red == 0x00FF_0000 && m.green == 0x0000_FF00 && m.blue == 0x0000_00FF {
                nk_bootinfo::Framebuffer::PIXEL_FORMAT_BGRX
            } else if m.red == 0x0000_00FF && m.green == 0x0000_FF00 && m.blue == 0x00FF_0000 {
                nk_bootinfo::Framebuffer::PIXEL_FORMAT_RGBX
            } else {
                return None;
            }
        }
        // `PixelBltOnly` (3) or unknown: no linear framebuffer.
        _ => return None,
    };
    nk_bootinfo::Framebuffer::validate(
        mode.framebuffer_base,
        mode.framebuffer_size as u64,
        info.horizontal_resolution,
        info.vertical_resolution,
        info.pixels_per_scan_line,
        format,
    )
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file protocol, closed exactly once.
        unsafe { ((*self.0).close)(self.0) };
    }
}
