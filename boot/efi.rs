//! The slice of UEFI that nkload uses: just enough tables and protocols to
//! print, read files, allocate memory and leave boot services.
//!
//! Layouts follow the UEFI specification. Table members nkload never calls
//! are kept as opaque `usize` padding so the offsets of the ones it does
//! call stay right.

use core::ffi::c_void;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

pub(crate) type Handle = *mut c_void;
pub(crate) type Status = usize;

pub(crate) const SUCCESS: Status = 0;
/// `EFI_BUFFER_TOO_SMALL` (top bit set | 5).
const BUFFER_TOO_SMALL: Status = (1usize << (usize::BITS - 1)) | 5;
/// `EFI_NOT_FOUND` (top bit set | 14).
const NOT_FOUND: Status = (1usize << (usize::BITS - 1)) | 14;

/// `EfiLoaderData`: memory the kernel must treat as in use.
const LOADER_DATA: u32 = 2;
const ALLOCATE_ANY_PAGES: u32 = 0;
const FILE_MODE_READ: u64 = 1;
/// `EfiResetShutdown`
pub(crate) const RESET_SHUTDOWN: u32 = 2;

#[repr(C)]
pub(crate) struct Guid(u32, u16, u16, [u8; 8]);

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
pub(crate) const TCG2: Guid = Guid(
    0x607F766C,
    0x7455,
    0x42BE,
    [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
);
pub(crate) const TCG: Guid = Guid(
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
/// `EFI_GLOBAL_VARIABLE` (`{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}`).
const EFI_GLOBAL_VARIABLE: Guid = Guid(
    0x8BE4DF61,
    0x93CA,
    0x11D2,
    [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
);
/// `EFI_IMAGE_SECURITY_DATABASE_GUID` (`{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}`).
const EFI_IMAGE_SECURITY_DATABASE: Guid = Guid(
    0xD719B2CB,
    0x3D3A,
    0x4596,
    [0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F],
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
pub(crate) struct SystemTable {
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
    free_pages: unsafe extern "efiapi" fn(u64, usize) -> Status,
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
pub(crate) struct RuntimeServices {
    hdr: TableHeader,
    get_time: unsafe extern "efiapi" fn(*mut Time, *mut c_void) -> Status,
    time_and_vm: [usize; 5],
    get_variable: Option<
        unsafe extern "efiapi" fn(
            *const u16,
            *const Guid,
            *mut u32,
            *mut usize,
            *mut c_void,
        ) -> Status,
    >,
    var_and_mono: [usize; 3],
    pub reset_system: Option<unsafe extern "efiapi" fn(u32, Status, usize, *const c_void)>,
}

const _: () = {
    assert!(core::mem::offset_of!(RuntimeServices, get_variable) == 0x48);
    assert!(core::mem::offset_of!(RuntimeServices, reset_system) == 0x68);
};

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

static BOOT_ACTIVE: AtomicBool = AtomicBool::new(false);
static BOOT_SERVICES: AtomicPtr<BootServices> = AtomicPtr::new(core::ptr::null_mut());
static CONSOLE_OUT: AtomicPtr<TextOutput> = AtomicPtr::new(core::ptr::null_mut());
static RUNTIME_TABLE: AtomicPtr<RuntimeServices> = AtomicPtr::new(core::ptr::null_mut());

/// Non-`Copy` typestate capability representing active UEFI boot services.
///
/// Consumed by [`Boot::exit_boot_services`], which transitions to [`Runtime`]
/// so no boot-services routine or firmware console call can compile after
/// `ExitBootServices`.
///
/// # Invariants
/// - `st` and `bs` are valid firmware table pointers for as long as this
///   `Boot` value is alive (boot services have not been exited).
/// - No `&'static` references are formed to firmware memory; table fields are
///   read through raw pointers only.
pub(crate) struct Boot {
    st: *mut SystemTable,
    bs: *mut BootServices,
}

/// Typestate token witnessing that UEFI `ExitBootServices` has succeeded and
/// only runtime services remain valid.
pub(crate) struct Runtime {
    _private: (),
}

/// Record firmware's system table and mint the unique [`Boot`] capability.
///
/// # Safety
/// Must be called once at image entry with the valid `EFI_SYSTEM_TABLE`
/// pointer firmware passed, while boot services are active.
pub(crate) unsafe fn init(st: *mut SystemTable) -> Boot {
    assert!(!st.is_null(), "UEFI passed a null EFI_SYSTEM_TABLE");
    // SAFETY: caller guarantees non-null `st` is the live `EFI_SYSTEM_TABLE`.
    let bs = unsafe { (*st).boot };
    assert!(!bs.is_null(), "UEFI EFI_SYSTEM_TABLE has null BootServices");
    // SAFETY: caller guarantees non-null `st` is the live `EFI_SYSTEM_TABLE`.
    let rt = unsafe { (*st).runtime };
    // SAFETY: caller guarantees non-null `st` is the live `EFI_SYSTEM_TABLE`.
    let con = unsafe { (*st).console_out };
    BOOT_SERVICES.store(bs, Ordering::Release);
    CONSOLE_OUT.store(con, Ordering::Release);
    RUNTIME_TABLE.store(rt, Ordering::Release);
    BOOT_ACTIVE.store(true, Ordering::Release);
    Boot { st, bs }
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

/// What firmware's random number generator did.
pub(crate) enum Rng {
    /// There is none: the status of looking for it.
    Absent(Status),
    /// It failed with this status.
    Failed(Status),
    Filled,
}

/// Power the machine off. Works before and after `ExitBootServices`.
pub(crate) fn shutdown() -> ! {
    let rt = RUNTIME_TABLE.load(Ordering::Acquire);
    if !rt.is_null() {
        // SAFETY: `RUNTIME_TABLE` is valid for the life of the system.
        let reset = unsafe { (*rt).reset_system };
        if let Some(reset) = reset {
            // SAFETY: `ResetSystem` takes no pointers with `EfiResetShutdown`.
            unsafe { reset(RESET_SHUTDOWN, SUCCESS, 0, core::ptr::null()) };
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Encode `s` as NUL-terminated UTF-16 for firmware calls without truncating.
fn encode_utf16_nul(s: &str) -> Option<alloc::vec::Vec<u16>> {
    if s.contains('\0') {
        return None;
    }
    let mut out = alloc::vec::Vec::new();
    let count = s.encode_utf16().count();
    out.try_reserve_exact(count.checked_add(1)?).ok()?;
    out.extend(s.encode_utf16());
    out.push(0);
    Some(out)
}

/// Write UTF-8 text to a live UEFI `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`.
///
/// # Safety
/// `out` must be a live `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` pointer while boot
/// services are active.
unsafe fn write_text_output(out: *mut TextOutput, s: &str) {
    if out.is_null() {
        return;
    }
    // SAFETY: caller guarantees `out` is a live `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`.
    let output_string = unsafe { (*out).output_string };
    let mut buf = [0u16; 65];
    let mut n = 0;
    let flush = |buf: &mut [u16; 65], n: &mut usize| {
        if *n == 0 {
            return;
        }
        buf[*n] = 0;
        // SAFETY: `out` is live while boot services are active and `buf` is NUL-terminated.
        unsafe { output_string(out, buf.as_ptr()) };
        *n = 0;
    };
    let mut tmp = [0u16; 2];
    for c in s.chars() {
        // Firmware consoles want CR LF and treat NUL as string terminator.
        let units: &[u16] = if c == '\n' {
            &[13, 10]
        } else if c == '\0' {
            &[u16::from(b' ')]
        } else {
            c.encode_utf16(&mut tmp)
        };
        if n + units.len() > 64 {
            flush(&mut buf, &mut n);
        }
        buf[n..n + units.len()].copy_from_slice(units);
        n += units.len();
    }
    flush(&mut buf, &mut n);
}

pub(crate) struct Console<'a>(pub &'a Boot);

impl fmt::Write for Console<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // SAFETY: `&Boot` proves boot services are active and `st` is valid.
        let out = unsafe { (*self.0.st).console_out };
        // SAFETY: `out` is firmware's text output protocol while boot services are active.
        unsafe { write_text_output(out, s) };
        Ok(())
    }
}

/// Write a panic message to UEFI `ConOut` if boot services are still active.
/// Returns `false` after `ExitBootServices` so the panic handler falls back
/// to direct serial UART output without touching freed boot-services memory.
pub(crate) fn write_panic_console(args: fmt::Arguments<'_>) -> bool {
    if !BOOT_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let out = CONSOLE_OUT.load(Ordering::Acquire);
    if out.is_null() {
        return false;
    }
    struct RawCon(*mut TextOutput);
    impl fmt::Write for RawCon {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            // SAFETY: `BOOT_ACTIVE` was observed true and loader is single-threaded.
            unsafe { write_text_output(self.0, s) };
            Ok(())
        }
    }
    fmt::Write::write_fmt(&mut RawCon(out), args).ok();
    true
}

#[macro_export]
macro_rules! println {
    ($boot:expr, $($arg:tt)*) => {{
        use core::fmt::Write as _;
        writeln!($crate::efi::Console($boot), $($arg)*).ok();
    }};
}

/// `AllocateMaxAddress` mode for `BootServices::AllocatePages`.
const ALLOCATE_MAX_ADDRESS: u32 = 1;

impl Boot {
    /// The firmware's runtime services table (stays valid after boot services).
    pub(crate) fn runtime(&self) -> *mut RuntimeServices {
        // SAFETY: per `Boot` invariants, `self.st` is valid.
        unsafe { (*self.st).runtime }
    }

    /// The firmware clock as `(year, month, day, hour, minute, second)`, if
    /// it has one. Taken as UTC, which is what firmware clocks under QEMU
    /// keep and what Windows expects of a UEFI machine's clock.
    pub(crate) fn time(&self) -> Option<[u32; 6]> {
        self.clock().map(|(fields, _, _)| fields.map(u32::from))
    }

    /// The firmware clock as `(year, month, day, hour, minute, second)`,
    /// its nanoseconds and its time zone in minutes, if it has one.
    pub(crate) fn clock(&self) -> Option<([u16; 6], u32, i16)> {
        let mut t = Time::default();
        let rt = self.runtime();
        if rt.is_null() {
            return None;
        }
        // SAFETY: `rt` is firmware's live `EFI_RUNTIME_SERVICES` table.
        let get = unsafe { (*rt).get_time };
        // SAFETY: `GetTime` fills the `Time` structure passed and accepts a
        // null capabilities pointer.
        let status = unsafe { get(&raw mut t, core::ptr::null_mut()) };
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

    /// Read a 1-byte UEFI variable, distinguishing `EFI_NOT_FOUND` (`Ok(None)`)
    /// from firmware/size errors (`Err(())`) so security-critical queries fail closed.
    fn get_variable_u8(&self, name: &[u16], guid: &Guid) -> Result<Option<u8>, ()> {
        let rt = self.runtime();
        if rt.is_null() {
            return Err(());
        }
        // SAFETY: `rt` is firmware's live `EFI_RUNTIME_SERVICES` table.
        let hdr_size = unsafe { (*rt).hdr.size } as usize;
        if core::mem::offset_of!(RuntimeServices, get_variable) + size_of::<usize>() > hdr_size {
            return Err(());
        }
        // SAFETY: `get_variable` lies within `rt.hdr.size`.
        let Some(get_var) = (unsafe { (*rt).get_variable }) else {
            return Err(());
        };
        let mut val = 0u8;
        let mut size = 1usize;
        // SAFETY: `name` is NUL-terminated UTF-16, `guid` is valid, and `val` is 1 writable byte.
        let st = unsafe {
            get_var(
                name.as_ptr(),
                guid,
                core::ptr::null_mut(),
                &raw mut size,
                (&raw mut val).cast(),
            )
        };
        if st == NOT_FOUND {
            return Ok(None);
        }
        if st == SUCCESS && size == 1 {
            return Ok(Some(val));
        }
        Err(())
    }

    /// Outcome of reading a UEFI variable into `EfiLoaderData` pages.
    fn read_variable_pages(
        &self,
        name: &[u16],
        guid: &Guid,
        max_bytes: usize,
    ) -> Result<Option<(u64, u64)>, ()> {
        let rt = self.runtime();
        if rt.is_null() {
            return Ok(None);
        }
        // SAFETY: `rt` is firmware's live `EFI_RUNTIME_SERVICES` table.
        let hdr_size = unsafe { (*rt).hdr.size } as usize;
        if core::mem::offset_of!(RuntimeServices, get_variable) + size_of::<usize>() > hdr_size {
            return Ok(None);
        }
        // SAFETY: `get_variable` lies within `rt.hdr.size`.
        let Some(get_var) = (unsafe { (*rt).get_variable }) else {
            return Ok(None);
        };
        let mut size = 0usize;
        // SAFETY: size-probe call with null data buffer and zero size per UEFI spec.
        let probe = unsafe {
            get_var(
                name.as_ptr(),
                guid,
                core::ptr::null_mut(),
                &raw mut size,
                core::ptr::null_mut(),
            )
        };
        if probe == NOT_FOUND || (probe == SUCCESS && size == 0) {
            return Ok(None);
        }
        if probe != BUFFER_TOO_SMALL || size == 0 || size > max_bytes {
            return Err(());
        }
        let pages = size.div_ceil(4096);
        let Some(phys) = self.alloc_pages(pages) else {
            return Err(());
        };
        let mut out_size = size;
        // SAFETY: `phys` points to `pages * 4096 >= size` writable identity-mapped bytes.
        let st = unsafe {
            get_var(
                name.as_ptr(),
                guid,
                core::ptr::null_mut(),
                &raw mut out_size,
                phys as *mut c_void,
            )
        };
        if st != SUCCESS || out_size == 0 || out_size > size {
            // SAFETY: `phys` was just allocated with `self.alloc_pages(pages)`
            // and is unused after this failed read.
            unsafe { self.free_pages(phys, pages) };
            return Err(());
        }
        Ok(Some((phys, out_size as u64)))
    }

    /// Snapshot UEFI Secure Boot state (`SecureBoot`, `SetupMode`) and bounded
    /// immutable copies of `db` / `dbx` while boot services are active.
    pub(crate) fn read_secure_boot(&self) -> nk_lib::bootinfo::SecureBootInfo {
        const NAME_SECURE_BOOT: [u16; 11] = [
            b'S' as u16,
            b'e' as u16,
            b'c' as u16,
            b'u' as u16,
            b'r' as u16,
            b'e' as u16,
            b'B' as u16,
            b'o' as u16,
            b'o' as u16,
            b't' as u16,
            0,
        ];
        const NAME_SETUP_MODE: [u16; 10] = [
            b'S' as u16,
            b'e' as u16,
            b't' as u16,
            b'u' as u16,
            b'p' as u16,
            b'M' as u16,
            b'o' as u16,
            b'd' as u16,
            b'e' as u16,
            0,
        ];
        const NAME_DB: [u16; 3] = [b'd' as u16, b'b' as u16, 0];
        const NAME_DBX: [u16; 4] = [b'd' as u16, b'b' as u16, b'x' as u16, 0];

        let mut sb = nk_lib::bootinfo::SecureBootInfo::NONE;
        match self.get_variable_u8(&NAME_SECURE_BOOT, &EFI_GLOBAL_VARIABLE) {
            Ok(Some(val)) => {
                sb.capable = 1;
                sb.secure_boot = u8::from(val != 0);
            }
            Ok(None) => return sb,
            Err(()) => {
                // Fail-closed: firmware returned an error (not `EFI_NOT_FOUND`)
                // when querying `SecureBoot`. Treat Secure Boot as active with
                // `dbx_failed = 1` so `nkload` refuses to boot an unverified kernel.
                sb.capable = 1;
                sb.secure_boot = 1;
                sb.dbx_failed = 1;
                return sb;
            }
        }
        if let Ok(Some(setup)) = self.get_variable_u8(&NAME_SETUP_MODE, &EFI_GLOBAL_VARIABLE) {
            sb.setup_mode = u8::from(setup != 0);
        }
        let max_db = usize::try_from(nk_lib::bootinfo::SECURE_BOOT_DB_MAX).unwrap_or(usize::MAX);
        if let Ok(Some((phys, size))) =
            self.read_variable_pages(&NAME_DB, &EFI_IMAGE_SECURITY_DATABASE, max_db)
        {
            sb.db_phys = phys;
            sb.db_size = size;
        }
        match self.read_variable_pages(&NAME_DBX, &EFI_IMAGE_SECURITY_DATABASE, max_db) {
            Ok(Some((phys, size))) => {
                sb.dbx_phys = phys;
                sb.dbx_size = size;
            }
            Ok(None) => {}
            Err(()) => {
                // Fail-closed: `dbx` exists in firmware but could not be captured
                // (e.g. exceeded `SECURE_BOOT_DB_MAX` or read error). Signal the
                // kernel so Code Integrity never verifies without revocations.
                sb.dbx_failed = 1;
            }
        }
        sb
    }

    /// Wait `microseconds`.
    pub(crate) fn stall(&self, microseconds: usize) {
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let stall = unsafe { (*self.bs).stall };
        // SAFETY: Stall takes a count and nothing else while boot services live.
        unsafe { stall(microseconds) };
    }

    /// Whether firmware offers the protocol `guid`.
    pub(crate) fn has_protocol(&self, guid: &Guid) -> bool {
        let mut interface: *mut c_void = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let locate_protocol = unsafe { (*self.bs).locate_protocol };
        // SAFETY: LocateProtocol writes one interface pointer into `interface`.
        let s = unsafe { locate_protocol(guid, core::ptr::null_mut(), &raw mut interface) };
        s == SUCCESS
    }

    /// Fill `out` from firmware's `EFI_RNG_PROTOCOL`, with its default
    /// algorithm.
    pub(crate) fn rng(&self, out: &mut [u8]) -> Rng {
        let mut interface: *mut c_void = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let locate_protocol = unsafe { (*self.bs).locate_protocol };
        // SAFETY: LocateProtocol writes one interface pointer into `interface`.
        let s = unsafe { locate_protocol(&RNG, core::ptr::null_mut(), &raw mut interface) };
        if s != SUCCESS || interface.is_null() {
            return Rng::Absent(s);
        }
        let rng = interface.cast::<RngProto>();
        // SAFETY: LocateProtocol succeeded for `RNG`, so `rng` points to a live
        // `EFI_RNG_PROTOCOL`.
        let get_rng = unsafe { (*rng).get_rng };
        // SAFETY: GetRNG fills `out.len()` bytes of `out`, and a null algorithm
        // requests its default algorithm.
        match unsafe { get_rng(rng, core::ptr::null(), out.len(), out.as_mut_ptr()) } {
            SUCCESS => Rng::Filled,
            s => Rng::Failed(s),
        }
    }

    /// Allocate `pages` zeroed 4 KiB pages. Returns the physical address.
    pub(crate) fn alloc_pages(&self, pages: usize) -> Option<u64> {
        let byte_len = pages.checked_mul(4096)?;
        if pages == 0 {
            return None;
        }
        let mut addr = 0u64;
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let allocate_pages = unsafe { (*self.bs).allocate_pages };
        // SAFETY: AllocatePages writes one address through the out pointer.
        let s = unsafe { allocate_pages(ALLOCATE_ANY_PAGES, LOADER_DATA, pages, &raw mut addr) };
        if s != SUCCESS || addr == 0 {
            return None;
        }
        // SAFETY: firmware just gave us `pages` non-null pages at `addr`, identity mapped.
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, byte_len) };
        Some(addr)
    }

    /// Free `pages` 4 KiB pages previously returned by [`Self::alloc_pages`].
    ///
    /// # Safety
    /// `phys` must be a live allocation of `pages` pages from `AllocatePages`
    /// that is no longer referenced.
    unsafe fn free_pages(&self, phys: u64, pages: usize) {
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let free_pages = unsafe { (*self.bs).free_pages };
        // SAFETY: per caller contract, `phys..phys + pages*4096` is uniquely owned.
        let _ = unsafe { free_pages(phys, pages) };
    }

    /// Allocate `pages` zeroed 4 KiB pages at or below physical address `max_addr`
    /// (guarantees x86-64 AP bootstrap CR3 lies below 4 GiB).
    pub(crate) fn alloc_pages_below(&self, pages: usize, max_addr: u64) -> Option<u64> {
        let byte_len = pages.checked_mul(4096)?;
        if pages == 0 {
            return None;
        }
        let mut addr = max_addr;
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let allocate_pages = unsafe { (*self.bs).allocate_pages };
        // SAFETY: AllocatePages writes one address through the out pointer.
        let s = unsafe { allocate_pages(ALLOCATE_MAX_ADDRESS, LOADER_DATA, pages, &raw mut addr) };
        if s != SUCCESS || addr == 0 {
            return None;
        }
        // SAFETY: firmware just gave us `pages` non-null pages at `addr`, identity mapped.
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, byte_len) };
        Some(addr)
    }

    /// The ACPI RSDP from the configuration table (ACPI 2.0 preferred, ACPI 1.0
    /// fallback), or 0.
    pub(crate) fn rsdp(&self) -> u64 {
        // SAFETY: per `Boot` invariants, `self.st` is live `EFI_SYSTEM_TABLE`.
        let config = unsafe { (*self.st).config };
        // SAFETY: per `Boot` invariants, `self.st` is live `EFI_SYSTEM_TABLE`.
        let nconfig = unsafe { (*self.st).nconfig };
        if config.is_null() {
            return 0;
        }
        let same = |a: &Guid, b: &Guid| (a.0, a.1, a.2, a.3) == (b.0, b.1, b.2, b.3);
        let mut v1 = 0u64;
        for i in 0..nconfig {
            let slot = config.wrapping_add(i);
            // SAFETY: `i < nconfig` within firmware's configuration table array.
            let entry = unsafe { slot.read() };
            if same(&entry.guid, &ACPI_20_TABLE) {
                return entry.table as u64;
            }
            if v1 == 0 && same(&entry.guid, &ACPI_10_TABLE) {
                v1 = entry.table as u64;
            }
        }
        v1
    }

    /// Read the current memory map into `buf`. Returns (bytes, descriptor size, map key).
    pub(crate) fn memory_map(&self, buf: &mut [u8]) -> Option<(usize, usize, usize)> {
        let (mut size, mut key, mut desc, mut ver) = (buf.len(), 0, 0, 0);
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let get_memory_map = unsafe { (*self.bs).get_memory_map };
        // SAFETY: the out pointers are valid and `size` bounds the buffer.
        let s = unsafe {
            get_memory_map(
                &raw mut size,
                buf.as_mut_ptr(),
                &raw mut key,
                &raw mut desc,
                &raw mut ver,
            )
        };
        (s == SUCCESS).then_some((size, desc, key))
    }

    /// Leave boot services, consuming `self`. On success, transitions to
    /// [`Runtime`] and disables pool/console boot-service hooks; on failure,
    /// returns `Err(self)` so the caller may refresh the memory map and retry.
    pub(crate) fn exit_boot_services(self, image: Handle, key: usize) -> Result<Runtime, Self> {
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let exit_boot_services = unsafe { (*self.bs).exit_boot_services };
        // SAFETY: `image` is this image's handle and `key` names a memory map.
        let s = unsafe { exit_boot_services(image, key) };
        if s == SUCCESS {
            BOOT_ACTIVE.store(false, Ordering::Release);
            BOOT_SERVICES.store(core::ptr::null_mut(), Ordering::Release);
            CONSOLE_OUT.store(core::ptr::null_mut(), Ordering::Release);
            Ok(Runtime { _private: () })
        } else {
            Err(self)
        }
    }

    /// Extract the Hard Drive partition identity from `handle`'s
    /// `EFI_DEVICE_PATH_PROTOCOL`, if present.
    fn partition_of_handle(&self, handle: Handle) -> Option<nk_lib::bootinfo::SystemPartition> {
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let handle_protocol = unsafe { (*self.bs).handle_protocol };
        let mut dp: *mut c_void = core::ptr::null_mut();
        // SAFETY: `handle` is a live UEFI handle; HandleProtocol writes one
        // interface pointer into `dp`.
        if unsafe { handle_protocol(handle, &DEVICE_PATH, &raw mut dp) } != SUCCESS || dp.is_null()
        {
            return None;
        }
        // Walk nodes up to End-of-Device-Path (0x7F/0xFF) to bound the slice.
        let base = dp.cast::<u8>();
        let mut total = 0usize;
        while total + 4 <= 4096 {
            let hdr_ptr = base.wrapping_add(total).cast::<[u8; 4]>();
            // SAFETY: `dp` is firmware's live `EFI_DEVICE_PATH_PROTOCOL`;
            // every node starts with a 4-byte header before End-of-Device-Path.
            let hdr = unsafe { hdr_ptr.read_unaligned() };
            let kind = hdr[0];
            let sub = hdr[1];
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            if len < 4 || total + len > 4096 {
                break;
            }
            total += len;
            if kind == 0x7F && sub == 0xFF {
                break;
            }
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "single-threaded UEFI boot loader reading firmware-allocated device path"
        )]
        // SAFETY: the walk above bounded `total` bytes within firmware's
        // live device path ending at End-of-Device-Path.
        let bytes = unsafe { core::slice::from_raw_parts(base, total) };
        crate::logic::firmware::parse_hd_device_path(bytes)
    }

    /// Return the EFI System Partition (Windows "system partition") from which
    /// `nkload` (`image`) was loaded, via `EFI_LOADED_IMAGE_PROTOCOL.DeviceHandle`.
    pub(crate) fn find_system_partition(
        &self,
        image: Handle,
    ) -> Option<nk_lib::bootinfo::SystemPartition> {
        let mut li: *mut c_void = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let handle_protocol = unsafe { (*self.bs).handle_protocol };
        // SAFETY: `image` is this image's handle; HandleProtocol writes one
        // interface pointer into `li`.
        if unsafe { handle_protocol(image, &LOADED_IMAGE, &raw mut li) } != SUCCESS || li.is_null()
        {
            return None;
        }
        // SAFETY: HandleProtocol succeeded for `LOADED_IMAGE`, so `li` points to
        // firmware's live `EFI_LOADED_IMAGE_PROTOCOL`.
        let device = unsafe { (*li.cast::<LoadedImage>()).device };
        self.partition_of_handle(device)
    }

    /// Scan every UEFI `SimpleFileSystem` volume for `\Windows\System32\ntdll.dll`
    /// and return the partition identity of the Windows OS volume ("boot
    /// partition" in Windows terminology), if present.
    pub(crate) fn find_windows_partition(&self) -> Option<nk_lib::bootinfo::SystemPartition> {
        const BY_PROTOCOL: u32 = 2;
        let mut count = 0usize;
        let mut handles: *mut Handle = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let locate_handle_buffer = unsafe { (*self.bs).locate_handle_buffer };
        // SAFETY: LocateHandleBuffer allocates an array of `count` handles via
        // UEFI pool, which we free below.
        let s = unsafe {
            locate_handle_buffer(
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
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let handle_protocol = unsafe { (*self.bs).handle_protocol };
        for i in 0..count {
            let handle_slot = handles.wrapping_add(i);
            // SAFETY: `LocateHandleBuffer` returned `count` valid handles at
            // `handles`, and `i < count`.
            let handle = unsafe { handle_slot.read() };
            let mut fs: *mut c_void = core::ptr::null_mut();
            // SAFETY: `handle` is a live UEFI handle; HandleProtocol writes one
            // interface pointer into `fs`.
            if unsafe { handle_protocol(handle, &SIMPLE_FILE_SYSTEM, &raw mut fs) } != SUCCESS
                || fs.is_null()
            {
                continue;
            }
            let fs = fs.cast::<FileSystem>();
            // SAFETY: HandleProtocol succeeded for `SIMPLE_FILE_SYSTEM`, so `fs`
            // points to a live `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
            let open_volume = unsafe { (*fs).open_volume };
            let mut root_proto: *mut FileProto = core::ptr::null_mut();
            // SAFETY: `fs` is a live `SimpleFileSystem` and `root_proto` is writable.
            if unsafe { open_volume(fs, &raw mut root_proto) } != SUCCESS || root_proto.is_null() {
                continue;
            }
            let root = File {
                proto: root_proto,
                boot: self,
            };
            if root.open("\\Windows\\System32\\ntdll.dll").is_none() {
                continue;
            }
            if let Some(part) = self.partition_of_handle(handle) {
                found = Some(part);
                break;
            }
        }
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let free_pool = unsafe { (*self.bs).free_pool };
        // SAFETY: `handles` was allocated by `LocateHandleBuffer` above.
        unsafe { free_pool(handles.cast()) };
        found
    }

    /// The root directory of the volume nkload was started from.
    pub(crate) fn boot_volume(&self, image: Handle) -> Option<File<'_>> {
        let mut li: *mut c_void = core::ptr::null_mut();
        let mut fs: *mut c_void = core::ptr::null_mut();
        let mut root: *mut FileProto = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let handle_protocol = unsafe { (*self.bs).handle_protocol };
        // SAFETY: `image` is this image's handle; HandleProtocol writes one
        // interface pointer into `li`.
        if unsafe { handle_protocol(image, &LOADED_IMAGE, &raw mut li) } != SUCCESS || li.is_null()
        {
            return None;
        }
        // SAFETY: HandleProtocol succeeded for `LOADED_IMAGE`, so `li` points to
        // firmware's live `EFI_LOADED_IMAGE_PROTOCOL`.
        let device = unsafe { (*li.cast::<LoadedImage>()).device };
        // SAFETY: `device` is the boot device handle; HandleProtocol writes one
        // interface pointer into `fs`.
        if unsafe { handle_protocol(device, &SIMPLE_FILE_SYSTEM, &raw mut fs) } != SUCCESS
            || fs.is_null()
        {
            return None;
        }
        let fs = fs.cast::<FileSystem>();
        // SAFETY: HandleProtocol succeeded for `SIMPLE_FILE_SYSTEM`, so `fs`
        // points to firmware's live `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
        let open_volume = unsafe { (*fs).open_volume };
        // SAFETY: `fs` is a live `SimpleFileSystem` and `root` is writable.
        if unsafe { open_volume(fs, &raw mut root) } != SUCCESS || root.is_null() {
            return None;
        }
        Some(File {
            proto: root,
            boot: self,
        })
    }

    /// Query the active UEFI Graphics Output Protocol linear framebuffer before
    /// `ExitBootServices`. Returns `None` on headless systems, BLT-only modes, or
    /// unsupported pixel formats.
    pub(crate) fn find_framebuffer(&self) -> Option<nk_lib::bootinfo::Framebuffer> {
        let mut proto: *mut c_void = core::ptr::null_mut();
        // SAFETY: per `Boot` invariants, `self.bs` is live `EFI_BOOT_SERVICES`.
        let locate_protocol = unsafe { (*self.bs).locate_protocol };
        // SAFETY: `GRAPHICS_OUTPUT` is a valid protocol GUID; `proto` is writable.
        let s = unsafe { locate_protocol(&GRAPHICS_OUTPUT, core::ptr::null_mut(), &raw mut proto) };
        if s != SUCCESS || proto.is_null() {
            return None;
        }
        // SAFETY: `proto` points to firmware's live `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
        let mode_ptr = unsafe { (*proto.cast::<GraphicsOutput>()).mode };
        if mode_ptr.is_null() {
            return None;
        }
        // SAFETY: `mode_ptr` is a non-null `EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE`.
        let mode = unsafe { mode_ptr.read() };
        let (fb_base, fb_size, info_ptr) =
            (mode.framebuffer_base, mode.framebuffer_size, mode.info);
        if info_ptr.is_null() {
            return None;
        }
        // SAFETY: `info_ptr` is non-null per check above.
        let info = unsafe { info_ptr.read() };
        let format = match info.pixel_format {
            0 => nk_lib::bootinfo::Framebuffer::PIXEL_FORMAT_RGBX,
            1 => nk_lib::bootinfo::Framebuffer::PIXEL_FORMAT_BGRX,
            2 => {
                // `PixelBitMask`: accept 32-bpp BGRX or RGBX masks only.
                let m = info.pixel_info;
                if m.red == 0x00FF_0000 && m.green == 0x0000_FF00 && m.blue == 0x0000_00FF {
                    nk_lib::bootinfo::Framebuffer::PIXEL_FORMAT_BGRX
                } else if m.red == 0x0000_00FF && m.green == 0x0000_FF00 && m.blue == 0x00FF_0000 {
                    nk_lib::bootinfo::Framebuffer::PIXEL_FORMAT_RGBX
                } else {
                    return None;
                }
            }
            // `PixelBltOnly` (3) or unknown: no linear framebuffer.
            _ => return None,
        };
        nk_lib::bootinfo::Framebuffer::validate(
            fb_base,
            fb_size as u64,
            info.horizontal_resolution,
            info.vertical_resolution,
            info.pixels_per_scan_line,
            format,
        )
    }
}

/// Pool memory from firmware, for the library code nkload shares with
/// the kernel (the registry reader) that is built against `alloc`.
/// Usable only while boot services are active; post-exit calls fail safely
/// instead of dereferencing freed boot-services tables.
/// Firmware's pool is 8-byte aligned; stricter alignments are satisfied by
/// over-allocating and stashing the raw `AllocatePool` pointer immediately
/// before the aligned block.
pub(crate) struct Pool;

/// The alignment `AllocatePool` gives.
const POOL_ALIGN: usize = 8;

// SAFETY: AllocatePool returns fresh memory of the size asked for, aligned to
// `layout.align()` (directly for <=8-byte alignment, or via an over-allocated
// block whose original pointer is stored immediately before the returned
// address), and FreePool takes the original pointer back.
unsafe impl core::alloc::GlobalAlloc for Pool {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if !BOOT_ACTIVE.load(Ordering::Acquire) {
            return core::ptr::null_mut();
        }
        let bs = BOOT_SERVICES.load(Ordering::Acquire);
        if bs.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `BOOT_ACTIVE` was observed true and loader is single-threaded.
        let allocate_pool = unsafe { (*bs).allocate_pool };
        if layout.align() <= POOL_ALIGN {
            let mut block = core::ptr::null_mut();
            // SAFETY: AllocatePool writes one pointer through the out pointer.
            return match unsafe { allocate_pool(LOADER_DATA, layout.size(), &raw mut block) } {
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
        if unsafe { allocate_pool(LOADER_DATA, total, &raw mut raw) } != SUCCESS || raw.is_null() {
            return core::ptr::null_mut();
        }
        let min_addr = raw.addr() + core::mem::size_of::<*mut u8>();
        let aligned_addr = (min_addr + align - 1) & !(align - 1);
        let aligned = raw.with_addr(aligned_addr);
        let raw_slot = aligned.cast::<*mut u8>().wrapping_sub(1);
        // SAFETY: `align >= 16 >= size_of::<*mut u8>()`, so
        // `raw.addr() <= aligned_addr - size_of::<*mut u8>()` and
        // `aligned_addr + layout.size() <= raw.addr() + total`.
        unsafe { raw_slot.write(raw) };
        aligned
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: core::alloc::Layout) {
        if !BOOT_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        let bs = BOOT_SERVICES.load(Ordering::Acquire);
        if bs.is_null() {
            return;
        }
        // SAFETY: `BOOT_ACTIVE` was observed true and loader is single-threaded.
        let free_pool = unsafe { (*bs).free_pool };
        if layout.align() <= POOL_ALIGN {
            // SAFETY: `block` came directly from `AllocatePool`, per contract.
            unsafe { free_pool(block) };
        } else {
            let raw_slot = block.cast::<*mut u8>().wrapping_sub(1);
            // SAFETY: `alloc` stashed the raw `AllocatePool` pointer immediately
            // before `block` when `layout.align() > POOL_ALIGN`.
            let raw = unsafe { raw_slot.read() };
            // SAFETY: `raw` came from `AllocatePool`.
            unsafe { free_pool(raw) };
        }
    }
}

/// A mutable byte slice over freshly allocated memory from `Boot::alloc_pages`.
///
/// # Safety
/// `addr` must be non-null (unless `len == 0`) and point to a uniquely owned
/// `alloc_pages` allocation of at least `len` bytes that has not been aliased
/// by any other slice.
pub(crate) unsafe fn page_slice(addr: u64, len: usize) -> &'static mut [u8] {
    if len == 0 {
        return &mut [];
    }
    assert!(addr != 0, "efi::page_slice called with null address");
    #[expect(
        clippy::disallowed_methods,
        reason = "UEFI loader owns freshly allocated pages exclusively"
    )]
    // SAFETY: per caller contract.
    unsafe {
        core::slice::from_raw_parts_mut(addr as *mut u8, len)
    }
}

/// A shared read-only byte slice over immutable `Boot::alloc_pages` memory.
///
/// # Safety
/// `addr` must be non-null (unless `len == 0`) and point to an initialized,
/// no-longer-mutated `alloc_pages` allocation of at least `len` bytes.
pub(crate) unsafe fn page_bytes(addr: u64, len: usize) -> &'static [u8] {
    if len == 0 {
        return &[];
    }
    assert!(addr != 0, "efi::page_bytes called with null address");
    #[expect(
        clippy::disallowed_methods,
        reason = "UEFI loader hands immutable boot pages to read-only parsers"
    )]
    // SAFETY: per caller contract.
    unsafe {
        core::slice::from_raw_parts(addr as *const u8, len)
    }
}

/// An open file or directory on the boot volume, lifetime-bound to [`Boot`]
/// so it must be closed before [`Boot::exit_boot_services`] can be called.
pub(crate) struct File<'a> {
    proto: *mut FileProto,
    boot: &'a Boot,
}

impl<'a> File<'a> {
    /// Open `path` (backslash separated) relative to this directory.
    pub(crate) fn open(&self, path: &str) -> Option<File<'a>> {
        let name = encode_utf16_nul(path)?;
        let mut out: *mut FileProto = core::ptr::null_mut();
        // SAFETY: `self.proto` is an open `EFI_FILE_PROTOCOL` while `Boot` lives.
        let open = unsafe { (*self.proto).open };
        // SAFETY: `self.proto` is an open file protocol; `name` is NUL terminated.
        let s = unsafe { open(self.proto, &raw mut out, name.as_ptr(), FILE_MODE_READ, 0) };
        // Lazily: a `File` built around the null pointer of a failed open
        // would be closed when dropped.
        (s == SUCCESS && !out.is_null()).then(|| File {
            proto: out,
            boot: self.boot,
        })
    }

    /// Size in bytes.
    pub(crate) fn size(&self) -> Option<usize> {
        let mut info = [0u64; 64];
        let mut len = size_of_val(&info);
        // SAFETY: `self.proto` is an open `EFI_FILE_PROTOCOL` while `Boot` lives.
        let get_info = unsafe { (*self.proto).get_info };
        // SAFETY: `info` is an aligned buffer of `len` bytes.
        let s = unsafe {
            get_info(
                self.proto,
                &FILE_INFO,
                &raw mut len,
                info.as_mut_ptr().cast(),
            )
        };
        if s == SUCCESS && len >= INFO_FILE_SIZE + 8 {
            return Some(crate::usize_from_u64(info[INFO_FILE_SIZE / 8]));
        }
        if s == BUFFER_TOO_SMALL && len > size_of_val(&info) && len <= 65_536 {
            let words = len.div_ceil(8);
            let mut big = alloc::vec::Vec::<u64>::new();
            big.try_reserve_exact(words).ok()?;
            big.resize(words, 0);
            let mut big_len = words * 8;
            // SAFETY: `big` is an 8-byte-aligned buffer of `big_len` bytes.
            let s2 = unsafe {
                get_info(
                    self.proto,
                    &FILE_INFO,
                    &raw mut big_len,
                    big.as_mut_ptr().cast(),
                )
            };
            if s2 == SUCCESS && big_len >= INFO_FILE_SIZE + 8 {
                return Some(crate::usize_from_u64(big[INFO_FILE_SIZE / 8]));
            }
        }
        None
    }

    /// Read up to `buf.len()` bytes. Returns the count read.
    pub(crate) fn read(&self, buf: &mut [u8]) -> Option<usize> {
        let mut len = buf.len();
        // SAFETY: `self.proto` is an open `EFI_FILE_PROTOCOL` while `Boot` lives.
        let read = unsafe { (*self.proto).read };
        // SAFETY: `buf` is valid for `len` bytes.
        let s = unsafe { read(self.proto, &raw mut len, buf.as_mut_ptr()) };
        (s == SUCCESS).then_some(len)
    }

    /// Read exactly `buf.len()` bytes in chunks (safe for multi-hundred-MiB files).
    pub(crate) fn read_exact(&self, mut buf: &mut [u8]) -> Option<()> {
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
    pub(crate) fn read_all(&self) -> Option<&'static mut [u8]> {
        let size = self.size()?;
        let phys = self.boot.alloc_pages(size.div_ceil(4096).max(1))?;
        // SAFETY: `phys` is a freshly allocated unique buffer of `size` bytes.
        let buf = unsafe { page_slice(phys, size) };
        self.read_exact(buf)?;
        Some(buf)
    }

    /// Next entry of a directory: `(name, is_directory)`. The name is ASCII
    /// in `name`; returns its length, or `None` at the end.
    pub(crate) fn next_entry(&self, name: &mut [u8]) -> Option<(usize, bool)> {
        let mut info = [0u64; 64];
        let mut len = size_of_val(&info);
        // SAFETY: `self.proto` is an open `EFI_FILE_PROTOCOL` while `Boot` lives.
        let read = unsafe { (*self.proto).read };
        // SAFETY: `info` is an aligned buffer of `len` bytes.
        let s = unsafe { read(self.proto, &raw mut len, info.as_mut_ptr().cast()) };
        if s == SUCCESS {
            if len == 0 {
                return None;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "stack-local [u64; 64] buffer owned exclusively by next_entry"
            )]
            // SAFETY: `info` is plain data and `len <= size_of_val(&info)`.
            let bytes = unsafe {
                core::slice::from_raw_parts(info.as_ptr().cast::<u8>(), len.min(size_of_val(&info)))
            };
            return crate::logic::firmware::directory_entry(bytes, name);
        }
        if s == BUFFER_TOO_SMALL && len > size_of_val(&info) && len <= 65_536 {
            let words = len.div_ceil(8);
            let mut big = alloc::vec::Vec::<u64>::new();
            big.try_reserve_exact(words).ok()?;
            big.resize(words, 0);
            let mut big_len = words * 8;
            // SAFETY: `big` is an 8-byte-aligned buffer of `big_len` bytes.
            let s2 = unsafe { read(self.proto, &raw mut big_len, big.as_mut_ptr().cast()) };
            if s2 == SUCCESS && big_len > 0 {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "heap Vec<u64> owned exclusively by next_entry"
                )]
                // SAFETY: `big` is plain data and `big_len <= words * 8`.
                let bytes = unsafe {
                    core::slice::from_raw_parts(big.as_ptr().cast::<u8>(), big_len.min(words * 8))
                };
                return crate::logic::firmware::directory_entry(bytes, name);
            }
        }
        None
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

impl Drop for File<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.proto` is an open `EFI_FILE_PROTOCOL` while `Boot` lives.
        let close = unsafe { (*self.proto).close };
        // SAFETY: `self.proto` is an open file protocol, closed while `Boot`
        // is still alive (enforced by `&'a Boot`).
        unsafe { close(self.proto) };
    }
}
