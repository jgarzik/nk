//! NT system service table (SSDT), `Zw*` thunks, and dispatch.
//!
//! One table of 471 entries (`services.tsv`, generated into `OUT_DIR/svc_table.rs`
//! by `kernel/build.rs` and checked against `ntdll.dll` by `tools/svctable.py`)
//! defines every NT system-call slot for Windows 10 19045.2006 x86-64.
//!
//! Each implemented service lives as `NtXxx` in its owning subsystem and is
//! registered once below. From that single registration NK derives:
//! - the SSDT dispatch trampoline (`dispatch`) with a compile-time check that
//!   the Rust parameter count matches Windows' `KiArgumentTable` stack-arg count;
//! - the `ZwXxx` kernel-mode thunk (`svc::zw::ZwXxx`) that switches
//!   `KTHREAD.PreviousMode` to `KernelMode`, invokes `NtXxx`, and restores
//!   `PreviousMode` on return;
//! - the service's status for the ledger (`State::Implemented` / `Partial`).
//!
//! An absent service number within `0..SERVICE_COUNT` stops the system naming
//! the service (`BUGCHECK: NtXxx: NK does not implement this service`); an index
//! past `SERVICE_COUNT` returns `STATUS_INVALID_SYSTEM_SERVICE`.

#![allow(non_snake_case)]

pub mod capture;
pub mod pod;
pub mod shadow;

use crate::export::State;
use crate::kd;
use crate::ke::thread::with_kernel_previous_mode;
use capture::{
    CallerIn, CallerInBuf, CallerInOut, CallerInOutBuf, CallerOut, CallerOutBuf,
    CallerSelfDelimited, CountedSpec, KernelOnlyPtr, PrivilegeSetSpec, ProcessParamsSpec,
    PsAttrListSpec, Requestor, TokenGroupsSpec, TokenPrivilegesSpec, Unsupported, UserCounted,
    UserCountedInOut, UserIn, UserInBuf, UserInOut, UserInOutBuf, UserOut, UserOutBuf,
    UserSelfDelimited, UserVa,
};
use core::ffi::c_void;
use nk_ntabi::alpc::{
    ALPC_CONTEXT_ATTR, ALPC_DATA_VIEW_ATTR, ALPC_MESSAGE_ATTRIBUTES, ALPC_PORT_ATTRIBUTES,
    ALPC_SECURITY_ATTR, PORT_MESSAGE, PORT_VIEW, REMOTE_PORT_VIEW,
};
use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
use nk_ntabi::ob::{GENERIC_MAPPING, Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::{PRIVILEGE_SET, SECURITY_QUALITY_OF_SERVICE};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_INVALID_SYSTEM_SERVICE};

include!(concat!(env!("OUT_DIR"), "/svc_table.rs"));

/// Maximum total arguments of any Windows 10 19045.2006 NT system service
/// (4 register arguments + up to 13 stack arguments).
pub const MAX_SYSCALL_ARGS: usize = 17;

/// Converts a raw 64-bit system-call argument slot into a scalar or [`Handle`]
/// parameter (`SVC-9`: raw pointers are intentionally NOT `FromSyscallArg` so
/// neither `safe` nor unwrapped `typed` services can receive a raw pointer).
trait FromSyscallArg: Copy {
    fn from_arg(raw: usize) -> Self;
}

/// Converts a raw 64-bit system-call argument slot into any C-ABI parameter
/// (including raw pointers) for `typed` / `usermode_only` boundary thunks only.
trait FromRawSlot: Copy {
    fn from_slot(raw: usize) -> Self;
}

impl<T: FromSyscallArg> FromRawSlot for T {
    #[inline(always)]
    fn from_slot(raw: usize) -> Self {
        <T as FromSyscallArg>::from_arg(raw)
    }
}

impl<T> FromRawSlot for *const T {
    #[inline(always)]
    fn from_slot(raw: usize) -> Self {
        core::ptr::with_exposed_provenance(raw)
    }
}

impl<T> FromRawSlot for *mut T {
    #[inline(always)]
    fn from_slot(raw: usize) -> Self {
        core::ptr::with_exposed_provenance_mut(raw)
    }
}

/// Compile-time assertion that an unwrapped parameter in a `typed` service is a
/// scalar or [`Handle`], never a raw pointer (`SVC-9`).
#[inline(always)]
fn assert_scalar<T: FromSyscallArg>(val: T) -> T {
    val
}

impl FromSyscallArg for usize {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw
    }
}

impl FromSyscallArg for isize {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as isize
    }
}

impl FromSyscallArg for u64 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as u64
    }
}

impl FromSyscallArg for i64 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as i64
    }
}

impl FromSyscallArg for u32 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as u32
    }
}

impl FromSyscallArg for i32 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as i32
    }
}

impl FromSyscallArg for u16 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as u16
    }
}

impl FromSyscallArg for i16 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as i16
    }
}

impl FromSyscallArg for u8 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as u8
    }
}

impl FromSyscallArg for i8 {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        raw as i8
    }
}

impl FromSyscallArg for nk_ntabi::ob::Handle {
    #[inline(always)]
    fn from_arg(raw: usize) -> Self {
        nk_ntabi::ob::Handle::from_usize(raw)
    }
}

/// Converts a raw C ABI pointer parameter into a typed `Caller*` handle bound
/// to `PreviousMode`, isolating the raw-pointer boundary inside `svc::nt`.
trait FromRawParam<Raw>: Sized {
    /// # Safety
    /// For `KernelMode`, `raw` satisfies the NT system-service contract.
    unsafe fn from_raw(raw: Raw, mode: i8) -> Self;
}

impl<T> FromRawParam<*const T> for CallerIn<T> {
    #[inline(always)]
    unsafe fn from_raw(raw: *const T, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerIn::new(raw, mode) }
    }
}

impl<T> FromRawParam<*mut T> for CallerOut<T> {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut T, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerOut::new(raw, mode) }
    }
}

impl<T> FromRawParam<*mut T> for CallerInOut<T> {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut T, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerInOut::new(raw, mode) }
    }
}

impl<T> FromRawParam<*const T> for CallerSelfDelimited {
    #[inline(always)]
    unsafe fn from_raw(raw: *const T, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerSelfDelimited::new(raw.cast(), mode) }
    }
}

impl<T> FromRawParam<*mut T> for CallerSelfDelimited {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut T, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerSelfDelimited::new(raw.cast(), mode) }
    }
}

impl<T> FromRawParam<*const T> for UserVa {
    #[inline(always)]
    unsafe fn from_raw(raw: *const T, _mode: i8) -> Self {
        UserVa::from_usize(raw.addr())
    }
}

impl<T> FromRawParam<*mut T> for UserVa {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut T, _mode: i8) -> Self {
        UserVa::from_usize(raw.addr())
    }
}

impl<T> FromRawParam<*const T> for Unsupported {
    #[inline(always)]
    unsafe fn from_raw(raw: *const T, _mode: i8) -> Self {
        Unsupported::from_present(!raw.is_null())
    }
}

impl<T> FromRawParam<*mut T> for Unsupported {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut T, _mode: i8) -> Self {
        Unsupported::from_present(!raw.is_null())
    }
}

impl<T> FromRawParam<*mut c_void> for KernelOnlyPtr<T> {
    #[inline(always)]
    unsafe fn from_raw(raw: *mut c_void, mode: i8) -> Self {
        // SAFETY: per the contract; cleared to null for `UserMode`.
        unsafe { KernelOnlyPtr::new(raw.cast(), mode) }
    }
}

/// Dynamic (pointer-indirected) byte length specification for
/// `Caller*Buf[...]` parameters in `register_services!`.
enum DynLen {
    U32(*const u32),
    UsizeMul(*const usize, usize),
}

/// Resolves a `Caller*Buf[len]` expression into a byte length under `mode`.
///
/// Faults or arithmetic overflows while resolving dynamic lengths are returned
/// as `Err(NTSTATUS)` and deferred inside the `Caller*Buf` handle so they are
/// reported on buffer access without perturbing handle-before-buffer NT error
/// ordering.
trait BufLen {
    /// # Safety
    /// Any pointer carried by `self` satisfies the `mode` capture contract.
    unsafe fn resolve(self, mode: i8) -> Result<usize, NTSTATUS>;
}

impl BufLen for usize {
    #[inline(always)]
    unsafe fn resolve(self, _mode: i8) -> Result<usize, NTSTATUS> {
        Ok(self)
    }
}

impl BufLen for DynLen {
    #[inline(always)]
    unsafe fn resolve(self, mode: i8) -> Result<usize, NTSTATUS> {
        // SAFETY: per the contract.
        unsafe {
            match self {
                Self::U32(p) => capture::read_len_u32(p, mode),
                Self::UsizeMul(p, stride) => capture::read_len_usize(p, mode)?
                    .checked_mul(stride)
                    .ok_or(STATUS_INVALID_PARAMETER),
            }
        }
    }
}

/// Converts a raw C ABI buffer pointer + explicit byte length into a
/// length-bounded `Caller*Buf` handle bound to `PreviousMode`.
trait FromRawBuf<Raw>: Sized {
    /// # Safety
    /// For `KernelMode`, `raw` is null or valid for `len` bytes per the service contract.
    unsafe fn from_raw_buf<L: BufLen>(raw: Raw, len: L, mode: i8) -> Self;
}

impl<T> FromRawBuf<*const T> for CallerInBuf {
    #[inline(always)]
    unsafe fn from_raw_buf<L: BufLen>(raw: *const T, len: L, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerInBuf::new_result(raw.cast(), len.resolve(mode), mode) }
    }
}

impl<T> FromRawBuf<*mut T> for CallerInBuf {
    #[inline(always)]
    unsafe fn from_raw_buf<L: BufLen>(raw: *mut T, len: L, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerInBuf::new_result(raw.cast(), len.resolve(mode), mode) }
    }
}

impl<T> FromRawBuf<*mut T> for CallerOutBuf {
    #[inline(always)]
    unsafe fn from_raw_buf<L: BufLen>(raw: *mut T, len: L, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerOutBuf::new_result(raw.cast(), len.resolve(mode), mode) }
    }
}

impl<T> FromRawBuf<*mut T> for CallerInOutBuf {
    #[inline(always)]
    unsafe fn from_raw_buf<L: BufLen>(raw: *mut T, len: L, mode: i8) -> Self {
        // SAFETY: per the contract.
        unsafe { CallerInOutBuf::new_result(raw.cast(), len.resolve(mode), mode) }
    }
}

/// Converts a raw C ABI pointer parameter into its scoped, non-`Copy` `User*<'s>`
/// handle bound to `rq: &'s Requestor<'s>` (`SVC-6`, `SVC-15`).
#[allow(dead_code)]
trait FromReqParam<'s, Raw>: Sized {
    /// # Safety
    /// For `KernelMode`, `raw` satisfies the service's pointer contract.
    unsafe fn from_req(raw: Raw, rq: &'s Requestor<'s>) -> Self;
}

impl<'s, T> FromReqParam<'s, *const T> for UserIn<'s, T> {
    #[inline(always)]
    unsafe fn from_req(raw: *const T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserIn::new(raw, rq) }
    }
}

impl<'s, T> FromReqParam<'s, *mut T> for UserOut<'s, T> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserOut::new(raw, rq) }
    }
}

impl<'s, T> FromReqParam<'s, *mut T> for UserInOut<'s, T> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserInOut::new(raw, rq) }
    }
}

impl<'s, T> FromReqParam<'s, *const T> for UserSelfDelimited<'s> {
    #[inline(always)]
    unsafe fn from_req(raw: *const T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserSelfDelimited::new(raw.cast(), rq) }
    }
}

impl<'s, T> FromReqParam<'s, *mut T> for UserSelfDelimited<'s> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserSelfDelimited::new(raw.cast(), rq) }
    }
}

impl<'s, T, S: CountedSpec> FromReqParam<'s, *const T> for UserCounted<'s, S> {
    #[inline(always)]
    unsafe fn from_req(raw: *const T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserCounted::from_raw(raw.cast(), rq) }
    }
}

impl<'s, T, S: CountedSpec> FromReqParam<'s, *mut T> for UserCounted<'s, S> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserCounted::from_raw(raw.cast(), rq) }
    }
}

impl<'s, T, S: CountedSpec> FromReqParam<'s, *mut T> for UserCountedInOut<'s, S> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserCountedInOut::from_raw(raw.cast(), rq) }
    }
}

impl<'s, T> FromReqParam<'s, *const T> for UserVa {
    #[inline(always)]
    unsafe fn from_req(raw: *const T, _rq: &'s Requestor<'s>) -> Self {
        UserVa::from_usize(raw.addr())
    }
}

impl<'s, T> FromReqParam<'s, *mut T> for UserVa {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, _rq: &'s Requestor<'s>) -> Self {
        UserVa::from_usize(raw.addr())
    }
}

impl<'s, T> FromReqParam<'s, *const T> for Unsupported {
    #[inline(always)]
    unsafe fn from_req(raw: *const T, _rq: &'s Requestor<'s>) -> Self {
        Unsupported::from_present(!raw.is_null())
    }
}

impl<'s, T> FromReqParam<'s, *mut T> for Unsupported {
    #[inline(always)]
    unsafe fn from_req(raw: *mut T, _rq: &'s Requestor<'s>) -> Self {
        Unsupported::from_present(!raw.is_null())
    }
}

impl<'s, T> FromReqParam<'s, *mut c_void> for KernelOnlyPtr<T> {
    #[inline(always)]
    unsafe fn from_req(raw: *mut c_void, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract; cleared to null for `UserMode`.
        unsafe { KernelOnlyPtr::new(raw.cast(), rq.raw_mode()) }
    }
}

/// Converts a raw C ABI buffer pointer + byte length into a scoped, non-`Copy`
/// `User*Buf<'s>` handle bound to `rq: &'s Requestor<'s>`.
#[allow(dead_code)]
trait FromReqBuf<'s, Raw>: Sized {
    /// # Safety
    /// For `KernelMode`, `raw` is null or valid for `len` bytes per the service contract.
    unsafe fn from_req_buf<L: BufLen>(raw: Raw, len: L, rq: &'s Requestor<'s>) -> Self;
}

impl<'s, T> FromReqBuf<'s, *const T> for UserInBuf<'s> {
    #[inline(always)]
    unsafe fn from_req_buf<L: BufLen>(raw: *const T, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserInBuf::new_result(raw.cast(), len.resolve(rq.raw_mode()), rq) }
    }
}

impl<'s, T> FromReqBuf<'s, *mut T> for UserInBuf<'s> {
    #[inline(always)]
    unsafe fn from_req_buf<L: BufLen>(raw: *mut T, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserInBuf::new_result(raw.cast(), len.resolve(rq.raw_mode()), rq) }
    }
}

impl<'s, T> FromReqBuf<'s, *mut T> for UserOutBuf<'s> {
    #[inline(always)]
    unsafe fn from_req_buf<L: BufLen>(raw: *mut T, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserOutBuf::new_result(raw.cast(), len.resolve(rq.raw_mode()), rq) }
    }
}

impl<'s, T> FromReqBuf<'s, *mut T> for UserInOutBuf<'s> {
    #[inline(always)]
    unsafe fn from_req_buf<L: BufLen>(raw: *mut T, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserInOutBuf::new_result(raw.cast(), len.resolve(rq.raw_mode()), rq) }
    }
}

/// A registered system-service dispatch entry.
#[derive(Clone, Copy)]
pub struct ServiceSlot {
    pub trampoline: unsafe fn(&[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS,
    pub state: State,
}

/// Compile-time helper verifying that `argc` matches `SERVICE_META[number].stack_args`.
const fn check_arity(number: u16, argc: usize) {
    let expected = SERVICE_META[number as usize].stack_args as usize;
    let actual = argc.saturating_sub(4);
    assert!(
        actual == expected,
        "service parameter count does not match services.tsv stack_args"
    );
}

/// Build the dense `SERVICE_COUNT` dispatch table at compile time, rejecting
/// duplicate registrations.
const fn build_table(entries: &[(u16, ServiceSlot)]) -> [Option<ServiceSlot>; SERVICE_COUNT] {
    let mut table: [Option<ServiceSlot>; SERVICE_COUNT] = [None; SERVICE_COUNT];
    let mut i = 0;
    while i < entries.len() {
        let (num, slot) = entries[i];
        assert!(
            (num as usize) < SERVICE_COUNT,
            "service number out of range"
        );
        assert!(table[num as usize].is_none(), "duplicate service number");
        table[num as usize] = Some(slot);
        i += 1;
    }
    table
}

/// Count tokens in a comma-separated list of `ident: ty [=> safe_ty [len]]`.
macro_rules! count_args {
    () => { 0usize };
    ($head:ident : $hty:ty $(=> $hsafe:ty $([$hlen:expr])?)? $(, $tail:ident : $tty:ty $(=> $tsafe:ty $([$tlen:expr])?)?)*) => {
        1usize + count_args!($($tail : $tty $(=> $tsafe $([$tlen])?)?),*)
    };
}

/// Convert a raw C ABI parameter into its typed `Caller*` wrapper when annotated
/// with `=> SafeTy` (or `=> Caller*Buf[len_expr]`), or pass scalar/`Handle`
/// values through unchanged.
macro_rules! wrap_param {
    ($arg:ident, $raw:ty, $mode:ident) => {
        assert_scalar::<$raw>($arg)
    };
    ($arg:ident, $raw:ty => $safe:ty, $mode:ident) => {
        <$safe as FromRawParam<$raw>>::from_raw($arg, $mode)
    };
    ($arg:ident, $raw:ty => $safe:ty [$len:expr], $mode:ident) => {
        <$safe as FromRawBuf<$raw>>::from_raw_buf($arg, $len, $mode)
    };
}

/// Convert a raw C ABI parameter into its scoped `User*<'s>` wrapper bound to
/// `&$rq` (`Requestor`), or assert scalar/`Handle` pass-through.
#[allow(unused_macros)]
macro_rules! wrap_req_param {
    ($arg:ident, $raw:ty, $rq:ident) => {
        assert_scalar::<$raw>($arg)
    };
    ($arg:ident, $raw:ty => $safe:ty, $rq:ident) => {
        <$safe as FromReqParam<$raw>>::from_req($arg, &$rq)
    };
    ($arg:ident, $raw:ty => $safe:ty [$len:expr], $rq:ident) => {
        <$safe as FromReqBuf<$raw>>::from_req_buf($arg, $len, &$rq)
    };
}

/// Invoke a `safe`, `typed`, `req`, `req_scalar`, or `usermode_only` `Nt*` handler with sequentially indexed raw args.
macro_rules! call_from_args {
    (@step safe, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        $func($($acc),*)
    };
    (@step req_scalar, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        super::nt::$nt($($acc),*)
    };
    (@step typed, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        // SAFETY: caller guarantees `args` matches the NT service contract.
        unsafe { super::nt::$nt($($acc),*) }
    };
    (@step req, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        // SAFETY: caller guarantees `args` matches the NT service contract.
        unsafe { super::nt::$nt($($acc),*) }
    };
    (@step usermode_only, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        // SAFETY: reached only via the Ring 3 / EL0 SSDT dispatch path with no
        // intervening Rust drop or `seh::with_undo` guards on the syscall stack.
        unsafe { $func($($acc),*) }
    };
    (@step safe, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*), $name:ident : $ty:ty $(, $rest_n:ident : $rest_t:ty)*) => {
        call_from_args!(
            @step safe,
            $nt,
            $func,
            $args,
            $idx + 1usize,
            ($($acc,)* <$ty as FromSyscallArg>::from_arg($args[$idx]),)
            $(, $rest_n : $rest_t)*
        )
    };
    (@step req_scalar, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*), $name:ident : $ty:ty $(, $rest_n:ident : $rest_t:ty)*) => {
        call_from_args!(
            @step req_scalar,
            $nt,
            $func,
            $args,
            $idx + 1usize,
            ($($acc,)* <$ty as FromSyscallArg>::from_arg($args[$idx]),)
            $(, $rest_n : $rest_t)*
        )
    };
    (@step $safety:ident, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*), $name:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)? $(, $rest_n:ident : $rest_t:ty $(=> $rest_s:ty $([$rest_l:expr])?)?)*) => {
        call_from_args!(
            @step $safety,
            $nt,
            $func,
            $args,
            $idx + 1usize,
            ($($acc,)* <$ty as FromRawSlot>::from_slot($args[$idx]),)
            $(, $rest_n : $rest_t $(=> $rest_s $([$rest_l])?)?)*
        )
    };
}

/// Generate a C ABI `Nt*` boundary thunk inside `svc::nt` for `typed` / `req` / `req_scalar` services.
macro_rules! define_nt_fn {
    (safe, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {};
    (usermode_only, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {};
    (req_scalar, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty),* $(,)?)) => {
        #[doc = concat!("C ABI `", stringify!($nt), "` boundary thunk: mints a scoped `Requestor` and delegates to the safe `Result` Rust implementation.")]
        #[allow(clippy::too_many_arguments)]
        pub extern "C" fn $nt($($arg: $ty),*) -> NTSTATUS {
            let rq = Requestor::from_current_thread();
            match $impl_path(&rq, $($arg),*) {
                Ok(st) | Err(st) => st,
            }
        }
    };
    (req, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {
        #[doc = concat!("C ABI `", stringify!($nt), "` boundary thunk: mints a scoped `Requestor`, wraps raw caller pointers into non-`Copy` `User*` handles, and delegates to the safe `Result` Rust implementation.\n\n# Safety\nPointer parameters must satisfy `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $nt($($arg: $ty),*) -> NTSTATUS {
            let rq = Requestor::from_current_thread();
            // SAFETY: caller satisfies the NT system-service contract for `PreviousMode`.
            let ($($arg,)*) = unsafe {
                (
                    $(wrap_req_param!($arg, $ty $(=> $safe_ty $([$len])?)?, rq),)*
                )
            };
            match $impl_path(&rq, $($arg),*) {
                Ok(st) | Err(st) => st,
            }
        }
    };
    (typed, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {
        #[doc = concat!("C ABI `", stringify!($nt), "` boundary thunk: captures `PreviousMode`, wraps raw caller pointers into `Caller*` handles, and delegates to the safe Rust implementation.\n\n# Safety\nPointer parameters must satisfy `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $nt($($arg: $ty),*) -> NTSTATUS {
            let mode = capture::mode();
            // SAFETY: caller satisfies the NT system-service contract for `PreviousMode`.
            let ($($arg,)*) = unsafe {
                (
                    $(wrap_param!($arg, $ty $(=> $safe_ty $([$len])?)?, mode),)*
                )
            };
            $impl_path($($arg),*)
        }
    };
}

/// Generate a `Zw*` thunk for a `safe`, `req_scalar`, `req`, or `typed` `Nt*` implementation.
/// Uses `with_kernel_previous_mode` (`ke::seh::with_undo`) so an SEH unwind
/// across a `Zw*` call always restores `KTHREAD.PreviousMode` (SEC-2).
macro_rules! define_zw_fn {
    (usermode_only, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {};
    (safe, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: sets `PreviousMode` to `KernelMode`, calls the `Nt*` implementation behind an SEH undo guard, and restores `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub extern "C" fn $zw($($arg: $ty),*) -> NTSTATUS {
            with_kernel_previous_mode(|| $impl_path($($arg),*))
        }
    };
    (req_scalar, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: sets `PreviousMode` to `KernelMode`, calls the `Nt*` boundary thunk behind an SEH undo guard, and restores `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub extern "C" fn $zw($($arg: $ty),*) -> NTSTATUS {
            with_kernel_previous_mode(|| super::nt::$nt($($arg),*))
        }
    };
    (req, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: sets `PreviousMode` to `KernelMode`, calls the `Nt*` boundary thunk behind an SEH undo guard, and restores `PreviousMode`.\n\n# Safety\nPer the NT system-service contract for `", stringify!($zw), "`.")]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $zw($($arg: $ty),*) -> NTSTATUS {
            // SAFETY: caller satisfies the NT service contract; `PreviousMode` is `KernelMode`.
            with_kernel_previous_mode(|| unsafe { super::nt::$nt($($arg),*) })
        }
    };
    (typed, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: sets `PreviousMode` to `KernelMode`, calls the `Nt*` boundary thunk behind an SEH undo guard, and restores `PreviousMode`.\n\n# Safety\nPer the NT system-service contract for `", stringify!($zw), "`.")]
        #[allow(clippy::too_many_arguments)]
        pub unsafe extern "C" fn $zw($($arg: $ty),*) -> NTSTATUS {
            // SAFETY: caller satisfies the NT service contract; `PreviousMode` is `KernelMode`.
            with_kernel_previous_mode(|| unsafe { super::nt::$nt($($arg),*) })
        }
    };
}

/// Define all implemented system services from a single authoritative list.
macro_rules! register_services {
    (
        $(
            $safety:ident $state:ident, $nt:ident => $impl_path:path, $zw:ident($($arg:ident : $ty:ty $(=> $safe_ty:ty $([$len:expr])?)?),* $(,)?);
        )*
    ) => {
        /// Generated C ABI `Nt*` boundary thunks for `typed` services whose
        /// implementations are written in 100% safe Rust using `Caller*`.
        #[allow(dead_code)]
        pub mod nt {
            use super::*;
            $(
                define_nt_fn!($safety, $nt, $impl_path, ($($arg : $ty $(=> $safe_ty $([$len])?)?),*));
            )*
        }

        /// Generated `Zw*` thunks: each sets `KTHREAD.PreviousMode` to
        /// `KernelMode`, delegates to the `Nt*` implementation, and restores
        /// the caller's `PreviousMode`.
        #[allow(dead_code)]
        pub mod zw {
            use super::*;
            $(
                define_zw_fn!($safety, $nt, $zw, $impl_path, ($($arg : $ty $(=> $safe_ty $([$len])?)?),*));
            )*
        }

        mod trampolines {
            use super::*;
            $(
                /// # Safety
                /// Caller guarantees `args` satisfies the NT service contract.
                #[allow(unused_variables)]
                pub(super) unsafe fn $nt(args: &[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS {
                    const { check_arity(nr::$nt, count_args!($($arg : $ty $(=> $safe_ty $([$len])?)?),*)) };
                    call_from_args!(@step $safety, $nt, $impl_path, args, 0usize, () $(, $arg : $ty $(=> $safe_ty $([$len])?)?)*)
                }
            )*
        }

        static HANDLERS: [Option<ServiceSlot>; SERVICE_COUNT] = build_table(&[
            $(
                (
                    nr::$nt,
                    ServiceSlot {
                        trampoline: trampolines::$nt,
                        state: State::$state,
                    },
                ),
            )*
        ]);
    };
}

register_services! {
    // Registry (`kernel/cm`)
    req Implemented, NtCreateKey => crate::cm::create_key, ZwCreateKey(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        title_index: u32,
        class: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        disposition: *mut u32 => UserOut<'_, u32>,
    );
    req_scalar Implemented, NtDeleteKey => crate::cm::delete_key, ZwDeleteKey(
        key_handle: Handle,
    );
    req_scalar Implemented, NtFlushKey => crate::cm::hive::flush_key, ZwFlushKey(
        key_handle: Handle,
    );
    req_scalar Implemented, NtInitializeRegistry => crate::cm::hive::initialize_registry, ZwInitializeRegistry(
        boot_condition: u16,
    );
    req Implemented, NtLoadKey => crate::cm::hive::load_key, ZwLoadKey(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtLoadKey2 => crate::cm::hive::load_key2, ZwLoadKey2(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    req Implemented, NtLoadKeyEx => crate::cm::hive::load_key_ex, ZwLoadKeyEx(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
        trust_class_key: Handle,
        event: Handle,
        desired_access: u32,
        root_handle: *mut Handle => UserOut<'_, Handle>,
        io_status: *mut c_void => Unsupported,
    );
    req Implemented, NtLoadKey3 => crate::cm::hive::load_key3, ZwLoadKey3(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
        load_parameters: *const c_void => Unsupported,
        load_parameter_count: u32,
        desired_access: u32,
        root_handle: *mut Handle => UserOut<'_, Handle>,
        reserved: u32,
    );
    req_scalar Implemented, NtSaveKey => crate::cm::hive::save_key, ZwSaveKey(
        key_handle: Handle,
        file_handle: Handle,
    );
    req_scalar Implemented, NtSaveKeyEx => crate::cm::hive::save_key_ex, ZwSaveKeyEx(
        key_handle: Handle,
        file_handle: Handle,
        format: u32,
    );
    req Implemented, NtUnloadKey => crate::cm::hive::unload_key, ZwUnloadKey(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtUnloadKey2 => crate::cm::hive::unload_key2, ZwUnloadKey2(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    req Implemented, NtUnloadKeyEx => crate::cm::hive::unload_key_ex, ZwUnloadKeyEx(
        target_key: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        event: Handle,
    );
    req Implemented, NtDeleteValueKey => crate::cm::delete_value_key, ZwDeleteValueKey(
        key_handle: Handle,
        value_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Partial, NtNotifyChangeKey => crate::cm::notify::notify_change_key, ZwNotifyChangeKey(
        key_handle: Handle,
        event: Handle,
        work_item: *mut c_void => KernelOnlyPtr<nk_ntabi::ex::WORK_QUEUE_ITEM>,
        queue: *mut c_void => UserVa,
        status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        filter: u32,
        watch_tree: u8,
        buffer: *mut c_void => UserOutBuf<'_>[buffer_size as usize],
        buffer_size: u32,
        asynchronous: u8,
    );
    req Implemented, NtEnumerateKey => crate::cm::enumerate_key, ZwEnumerateKey(
        key_handle: Handle,
        index: u32,
        class: u32,
        information: *mut u8 => UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtEnumerateValueKey => crate::cm::enumerate_value_key, ZwEnumerateValueKey(
        key_handle: Handle,
        index: u32,
        class: u32,
        information: *mut u8 => UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtOpenKey => crate::cm::open_key, ZwOpenKey(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtOpenKeyEx => crate::cm::open_key_ex, ZwOpenKeyEx(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        open_options: u32,
    );
    req Partial, NtOpenKeyTransacted => crate::cm::open_key_transacted, ZwOpenKeyTransacted(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        transaction_handle: Handle,
    );
    req Partial, NtOpenKeyTransactedEx => crate::cm::open_key_transacted_ex, ZwOpenKeyTransactedEx(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        open_options: u32,
        transaction_handle: Handle,
    );
    req Partial, NtCreateKeyTransacted => crate::cm::create_key_transacted, ZwCreateKeyTransacted(
        key_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        title_index: u32,
        class: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        transaction_handle: Handle,
        disposition: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtQueryKey => crate::cm::query_key, ZwQueryKey(
        key_handle: Handle,
        class: u32,
        information: *mut u8 => UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtQueryValueKey => crate::cm::query_value_key, ZwQueryValueKey(
        key_handle: Handle,
        value_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        class: u32,
        information: *mut u8 => UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetValueKey => crate::cm::set_value_key, ZwSetValueKey(
        key_handle: Handle,
        value_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        title_index: u32,
        kind: u32,
        data: *const u8 => UserInBuf<'_>[data_size as usize],
        data_size: u32,
    );

    // Executive (`kernel/ex`)
    typed Partial, NtQueryWnfStateData => crate::ex::wnf::query_wnf_state_data, ZwQueryWnfStateData(
        state_name: *const u64 => CallerIn<u64>,
        type_id: *const c_void => CallerInBuf[16],
        explicit_scope: *const c_void => UserVa,
        change_stamp: *mut u32 => CallerOut<u32>,
        buffer: *mut c_void => CallerOutBuf[DynLen::U32(buffer_size)],
        buffer_size: *mut u32 => CallerInOut<u32>,
    );
    typed Partial, NtQueryWnfStateNameInformation => crate::ex::wnf::query_wnf_state_name_information, ZwQueryWnfStateNameInformation(
        state_name: *const u64 => CallerIn<u64>,
        name_info_class: u32,
        explicit_scope: *const c_void => UserVa,
        info_buffer: *mut c_void => CallerOutBuf[info_buffer_size as usize],
        info_buffer_size: u32,
    );
    typed Implemented, NtQueryLicenseValue => crate::ex::license::query_license_value, ZwQueryLicenseValue(
        name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        kind: *mut u32 => CallerOut<u32>,
        data: *mut c_void => CallerOutBuf[data_size as usize],
        data_size: u32,
        result_size: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtSetSystemInformation => crate::ex::sysinfo::set_system_information, ZwSetSystemInformation(
        class: u32,
        information: *mut c_void => CallerInOutBuf[length as usize],
        length: u32,
    );
    typed Partial, NtQuerySystemInformation => crate::ex::sysinfo::query_system_information, ZwQuerySystemInformation(
        class: u32,
        buffer: *mut c_void => CallerInOutBuf[length as usize],
        length: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtQuerySystemInformationEx => crate::ex::sysinfo_ex::query_system_information_ex, ZwQuerySystemInformationEx(
        class: u32,
        input: *const c_void => CallerInBuf[input_length as usize],
        input_length: u32,
        output: *mut c_void => CallerOutBuf[output_length as usize],
        output_length: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );

    // I/O (`kernel/io`)
    req Partial, NtCreateFile => crate::io::zwfile::create_file, ZwCreateFile(
        file_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        allocation_size: *const i64 => UserIn<'_, i64>,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void => UserInBuf<'_>[ea_length as usize],
        ea_length: u32,
    );
    req Partial, NtOpenFile => crate::io::zwfile::open_file, ZwOpenFile(
        file_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        share_access: u32,
        open_options: u32,
    );
    req Partial, NtQueryAttributesFile => crate::io::zwfile::query_attributes_file, ZwQueryAttributesFile(
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        file_information: *mut u8 => UserOutBuf<'_>[40],
    );
    req Partial, NtReadFile => crate::io::zwfile::read_file, ZwReadFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        byte_offset: *const i64 => UserIn<'_, i64>,
        key: *const u32 => UserIn<'_, u32>,
    );
    req Partial, NtWriteFile => crate::io::zwfile::write_file, ZwWriteFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
        byte_offset: *const i64 => UserIn<'_, i64>,
        key: *const u32 => UserIn<'_, u32>,
    );
    req Implemented, NtQueryVolumeInformationFile => crate::io::zwfile::query_volume_information_file, ZwQueryVolumeInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        fs_information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        fs_information_class: u32,
    );
    req Implemented, NtDeviceIoControlFile => crate::io::zwfile::device_io_control_file, ZwDeviceIoControlFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        io_control_code: u32,
        input_buffer: *const u8 => UserInBuf<'_>[input_buffer_length as usize],
        input_buffer_length: u32,
        output_buffer: *mut u8 => UserOutBuf<'_>[output_buffer_length as usize],
        output_buffer_length: u32,
    );
    req Implemented, NtFsControlFile => crate::io::zwfile::fs_control_file, ZwFsControlFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        fs_control_code: u32,
        input_buffer: *const u8 => UserInBuf<'_>[input_buffer_length as usize],
        input_buffer_length: u32,
        output_buffer: *mut u8 => UserOutBuf<'_>[output_buffer_length as usize],
        output_buffer_length: u32,
    );
    req Implemented, NtQueryInformationFile => crate::io::zwfile::query_information_file, ZwQueryInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        file_information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
    );
    req Implemented, NtSetInformationFile => crate::io::zwfile::set_information_file, ZwSetInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        file_information: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
    );
    req Implemented, NtQueryDirectoryFile => crate::io::zwfile::query_directory_file, ZwQueryDirectoryFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        file_information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
        return_single_entry: u8,
        file_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        restart_scan: u8,
    );
    req Implemented, NtQueryDirectoryFileEx => crate::io::zwfile::query_directory_file_ex, ZwQueryDirectoryFileEx(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        file_information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
        query_flags: u32,
        file_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Implemented, NtNotifyChangeDirectoryFile => crate::io::zwfile::notify_change_directory_file, ZwNotifyChangeDirectoryFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *mut c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        completion_filter: u32,
        watch_tree: u8,
    );
    req Implemented, NtNotifyChangeDirectoryFileEx => crate::io::zwfile::notify_change_directory_file_ex, ZwNotifyChangeDirectoryFileEx(
        file_handle: Handle,
        event: Handle,
        apc_routine: *mut c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        completion_filter: u32,
        watch_tree: u8,
        directory_notify_information_class: u32,
    );
    req Implemented, NtSetVolumeInformationFile => crate::io::zwfile::set_volume_information_file, ZwSetVolumeInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        fs_information: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
        fs_information_class: u32,
    );
    req Implemented, NtQueryEaFile => crate::io::zwfile::query_ea_file, ZwQueryEaFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        ea_list: *const u8 => UserInBuf<'_>[ea_list_length as usize],
        ea_list_length: u32,
        ea_index: *const u32 => UserIn<'_, u32>,
        restart_scan: u8,
    );
    req Implemented, NtSetEaFile => crate::io::zwfile::set_ea_file, ZwSetEaFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
    );
    req Implemented, NtQueryQuotaInformationFile => crate::io::zwfile::query_quota_information_file, ZwQueryQuotaInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        sid_list: *const u8 => UserInBuf<'_>[sid_list_length as usize],
        sid_list_length: u32,
        start_sid: *const u8 => UserSelfDelimited<'_>,
        restart_scan: u8,
    );
    req Implemented, NtSetQuotaInformationFile => crate::io::zwfile::set_quota_information_file, ZwSetQuotaInformationFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        buffer: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
    );
    req Implemented, NtReadFileScatter => crate::io::zwfile::read_file_scatter, ZwReadFileScatter(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        segment_array: *const u64 => UserInBuf<'_>[((length as usize).div_ceil(4096)).saturating_mul(core::mem::size_of::<u64>())],
        length: u32,
        byte_offset: *const i64 => UserIn<'_, i64>,
        key: *const u32 => UserIn<'_, u32>,
    );
    req Implemented, NtWriteFileGather => crate::io::zwfile::write_file_gather, ZwWriteFileGather(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        segment_array: *const u64 => UserInBuf<'_>[((length as usize).div_ceil(4096)).saturating_mul(core::mem::size_of::<u64>())],
        length: u32,
        byte_offset: *const i64 => UserIn<'_, i64>,
        key: *const u32 => UserIn<'_, u32>,
    );
    req Implemented, NtFlushBuffersFile => crate::io::zwfile::flush_buffers_file, ZwFlushBuffersFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
    );
    req Partial, NtFlushBuffersFileEx => crate::io::zwfile::flush_buffers_file_ex, ZwFlushBuffersFileEx(
        file_handle: Handle,
        flags: u32,
        parameters: *const c_void => UserInBuf<'_>[parameters_size as usize],
        parameters_size: u32,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
    );
    req Implemented, NtQueryFullAttributesFile => crate::io::zwfile::query_full_attributes_file, ZwQueryFullAttributesFile(
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        file_information: *mut u8 => UserOutBuf<'_>[56],
    );
    req Implemented, NtDeleteFile => crate::io::zwfile::delete_file, ZwDeleteFile(
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtCancelIoFile => crate::io::zwfile::cancel_io_file, ZwCancelIoFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
    );
    req Implemented, NtCancelIoFileEx => crate::io::zwfile::cancel_io_file_ex, ZwCancelIoFileEx(
        file_handle: Handle,
        io_request_to_cancel: *mut IO_STATUS_BLOCK => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
    );
    req Implemented, NtCancelSynchronousIoFile => crate::io::zwfile::cancel_synchronous_io_file, ZwCancelSynchronousIoFile(
        thread_handle: Handle,
        io_request_to_cancel: *mut IO_STATUS_BLOCK => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
    );
    req Implemented, NtCreateNamedPipeFile => crate::io::zwfile::create_named_pipe_file, ZwCreateNamedPipeFile(
        file_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        named_pipe_type: u32,
        read_mode: u32,
        completion_mode: u32,
        maximum_instances: u32,
        inbound_quota: u32,
        outbound_quota: u32,
        default_timeout: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtLockFile => crate::io::zwfile::lock_file, ZwLockFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        byte_offset: *const i64 => UserIn<'_, i64>,
        length: *const i64 => UserIn<'_, i64>,
        key: u32,
        fail_immediately: u8,
        exclusive_lock: u8,
    );
    req Implemented, NtUnlockFile => crate::io::zwfile::unlock_file, ZwUnlockFile(
        file_handle: Handle,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        byte_offset: *const i64 => UserIn<'_, i64>,
        length: *const i64 => UserIn<'_, i64>,
        key: u32,
    );
    req Implemented, NtCreateIoCompletion => crate::io::completion::create_io_completion, ZwCreateIoCompletion(
        io_completion_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        number_of_concurrent_threads: u32,
    );
    req Implemented, NtOpenIoCompletion => crate::io::completion::open_io_completion, ZwOpenIoCompletion(
        io_completion_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtSetIoCompletion => crate::io::completion::set_io_completion, ZwSetIoCompletion(
        io_completion_handle: Handle,
        key_context: *mut c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
    );
    req Partial, NtSetIoCompletionEx => crate::io::completion::set_io_completion_ex, ZwSetIoCompletionEx(
        io_completion_handle: Handle,
        io_completion_packet_handle: Handle,
        key_context: *mut c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
    );
    req Implemented, NtQueryIoCompletion => crate::io::completion::query_io_completion, ZwQueryIoCompletion(
        io_completion_handle: Handle,
        class: u32,
        information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtRemoveIoCompletion => crate::io::completion::remove_io_completion, ZwRemoveIoCompletion(
        io_completion_handle: Handle,
        key_context: *mut *mut c_void => UserOut<'_, *mut c_void>,
        apc_context: *mut *mut c_void => UserOut<'_, *mut c_void>,
        io_status_block: *mut IO_STATUS_BLOCK => UserOut<'_, IO_STATUS_BLOCK>,
        timeout: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtRemoveIoCompletionEx => crate::io::completion::remove_io_completion_ex, ZwRemoveIoCompletionEx(
        io_completion_handle: Handle,
        io_completion_information: *mut crate::io::completion::FileIoCompletionInformation => UserOutBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<crate::io::completion::FileIoCompletionInformation>())],
        count: u32,
        num_entries_removed: *mut u32 => UserOut<'_, u32>,
        timeout: *const i64 => UserIn<'_, i64>,
        alertable: u8,
    );
    typed Implemented, NtCreateWaitCompletionPacket => crate::ex::tp::create_wait_completion_packet, ZwCreateWaitCompletionPacket(
        wcp_handle: *mut Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtAssociateWaitCompletionPacket => crate::ex::tp::associate_wait_completion_packet, ZwAssociateWaitCompletionPacket(
        wcp_handle: Handle,
        iocp_handle: Handle,
        target_handle: Handle,
        key_context: *mut c_void => UserVa,
        apc_context: *mut c_void => UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
        already_signaled: *mut u8 => CallerOut<u8>,
    );
    safe Implemented, NtCancelWaitCompletionPacket => crate::ex::tp::NtCancelWaitCompletionPacket, ZwCancelWaitCompletionPacket(
        wcp_handle: Handle,
        remove_signaled_packet: u8,
    );
    typed Implemented, NtCreateTimer2 => crate::ex::tp::create_timer2, ZwCreateTimer2(
        timer_handle: *mut Handle => CallerOut<Handle>,
        reserved1: *mut c_void => UserVa,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        attributes: u32,
        desired_access: u32,
    );
    typed Implemented, NtSetTimer2 => crate::ex::tp::set_timer2, ZwSetTimer2(
        timer_handle: Handle,
        due_time: *const i64 => CallerIn<i64>,
        period: *const i64 => CallerIn<i64>,
        parameters: *const c_void => UserVa,
    );
    typed Implemented, NtCancelTimer2 => crate::ex::tp::cancel_timer2, ZwCancelTimer2(
        timer_handle: Handle,
        parameters: *mut c_void => UserVa,
    );
    typed Partial, NtCreateWorkerFactory => crate::ex::tp::create_worker_factory, ZwCreateWorkerFactory(
        wf_handle: *mut Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        iocp_handle: Handle,
        process_handle: Handle,
        start_routine: *mut c_void => UserVa,
        start_param: *mut c_void => UserVa,
        max_thread_count: u32,
        stack_reserve: usize,
        stack_commit: usize,
    );
    typed Partial, NtQueryInformationWorkerFactory => crate::ex::tp::query_information_worker_factory, ZwQueryInformationWorkerFactory(
        wf_handle: Handle,
        class: u32,
        information: *mut u8 => CallerOutBuf[length as usize],
        length: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtSetInformationWorkerFactory => crate::ex::tp::set_information_worker_factory, ZwSetInformationWorkerFactory(
        wf_handle: Handle,
        class: u32,
        information: *const c_void => CallerInBuf[length as usize],
        length: u32,
    );
    safe Partial, NtReleaseWorkerFactoryWorker => crate::ex::tp::NtReleaseWorkerFactoryWorker, ZwReleaseWorkerFactoryWorker(
        wf_handle: Handle,
    );
    safe Partial, NtWorkerFactoryWorkerReady => crate::ex::tp::NtWorkerFactoryWorkerReady, ZwWorkerFactoryWorkerReady(
        wf_handle: Handle,
    );
    typed Partial, NtWaitForWorkViaWorkerFactory => crate::ex::tp::wait_for_work_via_worker_factory, ZwWaitForWorkViaWorkerFactory(
        wf_handle: Handle,
        mini_packets: *mut crate::io::completion::FileIoCompletionInformation => CallerOutBuf[(count as usize).saturating_mul(core::mem::size_of::<crate::io::completion::FileIoCompletionInformation>())],
        count: u32,
        packets_returned: *mut u32 => CallerOut<u32>,
        deferred_work: *const c_void => CallerInBuf[24],
    );
    typed Partial, NtShutdownWorkerFactory => crate::ex::tp::shutdown_worker_factory, ZwShutdownWorkerFactory(
        wf_handle: Handle,
        pending_worker_count: *mut u32 => CallerOut<u32>,
    );
    req Partial, NtLoadDriver => crate::io::service::load_driver, ZwLoadDriver(
        driver_service_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Partial, NtUnloadDriver => crate::io::service::unload_driver, ZwUnloadDriver(
        driver_service_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );

    // Memory (`kernel/mm`)
    typed Implemented, NtAllocateVirtualMemory => crate::mm::vm::allocate_virtual_memory, ZwAllocateVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        zero_bits: usize,
        region_size: *mut usize => CallerInOut<usize>,
        allocation_type: u32,
        protect: u32,
    );
    typed Partial, NtAllocateVirtualMemoryEx => crate::mm::vm::allocate_virtual_memory_ex, ZwAllocateVirtualMemoryEx(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        allocation_type: u32,
        page_protection: u32,
        extended_parameters: *mut nk_ntabi::mm::MEM_EXTENDED_PARAMETER => CallerInBuf[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    typed Implemented, NtFreeVirtualMemory => crate::mm::vm::free_virtual_memory, ZwFreeVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        free_type: u32,
    );
    typed Implemented, NtProtectVirtualMemory => crate::mm::vm::protect_virtual_memory, ZwProtectVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        new_protect: u32,
        old_protect: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtQueryVirtualMemory => crate::mm::vm::query_virtual_memory, ZwQueryVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *const c_void => UserVa,
        memory_information_class: u32,
        memory_information: *mut c_void => CallerInOutBuf[memory_information_length],
        memory_information_length: usize,
        return_length: *mut usize => CallerOut<usize>,
    );
    typed Partial, NtSetInformationVirtualMemory => crate::mm::vm::set_information_virtual_memory, ZwSetInformationVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        vm_information_class: u32,
        number_of_entries: usize,
        virtual_addresses: *const nk_ntabi::mm::MEMORY_RANGE_ENTRY => CallerIn<nk_ntabi::mm::MEMORY_RANGE_ENTRY>,
        vm_information: *const c_void => CallerInBuf[vm_information_length],
        vm_information_length: usize,
    );
    typed Implemented, NtReadVirtualMemory => crate::mm::vm::read_virtual_memory, ZwReadVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *const c_void => UserVa,
        buffer: *mut c_void => CallerOutBuf[number_of_bytes_to_read],
        number_of_bytes_to_read: usize,
        number_of_bytes_read: *mut usize => CallerOut<usize>,
    );
    typed Implemented, NtWriteVirtualMemory => crate::mm::vm::write_virtual_memory, ZwWriteVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut c_void => UserVa,
        buffer: *const c_void => CallerInBuf[number_of_bytes_to_write],
        number_of_bytes_to_write: usize,
        number_of_bytes_written: *mut usize => CallerOut<usize>,
    );
    typed Partial, NtCreateSection => crate::mm::view::create_section, ZwCreateSection(
        section_handle: *mut nk_ntabi::ob::Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        maximum_size: *const i64 => CallerIn<i64>,
        section_page_protection: u32,
        allocation_attributes: u32,
        file_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtOpenSection => crate::mm::view::open_section, ZwOpenSection(
        section_handle: *mut nk_ntabi::ob::Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQuerySection => crate::mm::view::query_section, ZwQuerySection(
        section_handle: nk_ntabi::ob::Handle,
        section_information_class: u32,
        section_information: *mut c_void => CallerOutBuf[section_information_length],
        section_information_length: usize,
        return_length: *mut usize => CallerOut<usize>,
    );
    typed Partial, NtMapViewOfSection => crate::mm::view::map_view_of_section, ZwMapViewOfSection(
        section_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        zero_bits: usize,
        commit_size: usize,
        section_offset: *mut i64 => CallerInOut<i64>,
        view_size: *mut usize => CallerInOut<usize>,
        inherit_disposition: u32,
        allocation_type: u32,
        win32_protect: u32,
    );
    typed Implemented, NtUnmapViewOfSection => crate::mm::view::NtUnmapViewOfSection, ZwUnmapViewOfSection(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut c_void => UserVa,
    );
    typed Implemented, NtUnmapViewOfSectionEx => crate::mm::view::NtUnmapViewOfSectionEx, ZwUnmapViewOfSectionEx(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut c_void => UserVa,
        flags: u32,
    );
    typed Implemented, NtFlushVirtualMemory => crate::mm::view::flush_virtual_memory, ZwFlushVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        io_status: *mut IO_STATUS_BLOCK => CallerOut<IO_STATUS_BLOCK>,
    );
    typed Implemented, NtAreMappedFilesTheSame => crate::mm::view::NtAreMappedFilesTheSame, ZwAreMappedFilesTheSame(
        file1_mapped_as_an_image: *mut c_void => UserVa,
        file2_mapped_as_file: *mut c_void => UserVa,
    );
    typed Implemented, NtExtendSection => crate::mm::view::extend_section, ZwExtendSection(
        section_handle: nk_ntabi::ob::Handle,
        new_section_size: *mut i64 => CallerInOut<i64>,
    );

    // Object manager (`kernel/ob`)
    req Partial, NtCreateEvent => crate::ob::event::create_event, ZwCreateEvent(
        event_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        event_type: u32,
        initial_state: u8,
    );
    req Implemented, NtOpenEvent => crate::ob::event::open_event, ZwOpenEvent(
        event_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtSetEvent => crate::ob::event::set_event, ZwSetEvent(
        event_handle: Handle,
        previous_state: *mut i32 => UserOut<'_, i32>,
    );
    req_scalar Implemented, NtSetEventBoostPriority => crate::ob::event::set_event_boost_priority, ZwSetEventBoostPriority(
        event_handle: Handle,
    );
    req Implemented, NtResetEvent => crate::ob::event::reset_event, ZwResetEvent(
        event_handle: Handle,
        previous_state: *mut i32 => UserOut<'_, i32>,
    );
    req_scalar Implemented, NtClearEvent => crate::ob::event::clear_event, ZwClearEvent(
        event_handle: Handle,
    );
    req Partial, NtWaitForSingleObject => crate::ob::event::wait_for_single_object, ZwWaitForSingleObject(
        handle: Handle,
        alertable: u8,
        timeout: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtWaitForMultipleObjects => crate::ob::event::wait_for_multiple_objects, ZwWaitForMultipleObjects(
        count: u32,
        handles: *const Handle => UserInBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<Handle>())],
        wait_type: u32,
        alertable: u8,
        timeout: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtCreateMutant => crate::ob::event::create_mutant, ZwCreateMutant(
        mutant_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        initial_owner: u8,
    );
    req Implemented, NtOpenMutant => crate::ob::event::open_mutant, ZwOpenMutant(
        mutant_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtReleaseMutant => crate::ob::event::release_mutant, ZwReleaseMutant(
        mutant_handle: Handle,
        previous_count: *mut i32 => UserOut<'_, i32>,
    );
    req Implemented, NtCreateSemaphore => crate::ob::event::create_semaphore, ZwCreateSemaphore(
        semaphore_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        initial_count: i32,
        maximum_count: i32,
    );
    req Implemented, NtOpenSemaphore => crate::ob::event::open_semaphore, ZwOpenSemaphore(
        semaphore_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtReleaseSemaphore => crate::ob::event::release_semaphore, ZwReleaseSemaphore(
        semaphore_handle: Handle,
        release_count: i32,
        previous_count: *mut i32 => UserOut<'_, i32>,
    );
    req Partial, NtCreateDirectoryObject => crate::ob::directory::create_directory_object, ZwCreateDirectoryObject(
        directory_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtOpenDirectoryObject => crate::ob::directory::open_directory_object, ZwOpenDirectoryObject(
        directory_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtQueryDirectoryObject => crate::ob::directory::query_directory_object, ZwQueryDirectoryObject(
        directory_handle: Handle,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        restart_scan: u8,
        context: *mut u32 => UserInOut<'_, u32>,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtCreateSymbolicLinkObject => crate::ob::directory::create_symbolic_link_object, ZwCreateSymbolicLinkObject(
        link_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        link_target: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Implemented, NtOpenSymbolicLinkObject => crate::ob::directory::open_symbolic_link_object, ZwOpenSymbolicLinkObject(
        link_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtQuerySymbolicLinkObject => crate::ob::directory::query_symbolic_link_object, ZwQuerySymbolicLinkObject(
        link_handle: Handle,
        link_target: *mut UNICODE_STRING => UserInOut<'_, UNICODE_STRING>,
        returned_length: *mut u32 => UserOut<'_, u32>,
    );
    req Partial, NtDuplicateObject => crate::ob::directory::duplicate_object, ZwDuplicateObject(
        source_process_handle: Handle,
        source_handle: Handle,
        target_process_handle: Handle,
        target_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        handle_attributes: u32,
        options: u32,
    );
    req Partial, NtQueryObject => crate::ob::directory::query_object, ZwQueryObject(
        object_handle: Handle,
        class: u32,
        information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req_scalar Partial, NtMakeTemporaryObject => crate::ob::directory::make_temporary_object, ZwMakeTemporaryObject(
        handle: Handle,
    );

    // Power (`kernel/po`)
    safe Partial, NtInitiatePowerAction => crate::po::action::NtInitiatePowerAction, ZwInitiatePowerAction(
        action: i32,
        lightest_state: i32,
        flags: u32,
        asynchronous: u8,
    );
    typed Partial, NtPowerInformation => crate::po::power_information, ZwPowerInformation(
        level: i32,
        input: *mut c_void => CallerInBuf[input_length as usize],
        input_length: u32,
        output: *mut c_void => CallerOutBuf[output_length as usize],
        output_length: u32,
    );

    // Process, thread, APC, exception & delay (`kernel/ps`, `kernel/ke`, `kernel/arch`)
    req_scalar Implemented, NtAlertThread => crate::ps::alert_thread, ZwAlertThread(
        thread_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtAlertThreadByThreadId => crate::ke::thread::NtAlertThreadByThreadId, ZwAlertThreadByThreadId(
        thread_id: *mut c_void => UserVa,
    );
    typed Implemented, NtWaitForAlertByThreadId => crate::ke::thread::wait_for_alert_by_thread_id, ZwWaitForAlertByThreadId(
        address: *const c_void => UserVa,
        timeout: *const i64 => CallerIn<i64>,
    );
    req_scalar Implemented, NtClose => crate::ps::close, ZwClose(
        handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtContinue => crate::arch::continue_thread, ZwContinue(
        context_record: *const crate::arch::seh::Context => CallerIn<crate::arch::seh::Context>,
        test_alert: u8,
    );
    typed Implemented, NtContinueEx => crate::arch::continue_ex, ZwContinueEx(
        context_record: *const crate::arch::seh::Context => CallerIn<crate::arch::seh::Context>,
        continue_argument: *const c_void => CallerInBuf[24],
    );
    req Partial, NtCreateThreadEx => crate::ps::info::create_thread_ex, ZwCreateThreadEx(
        thread_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        process_handle: nk_ntabi::ob::Handle,
        start_routine: *mut c_void => UserVa,
        argument: *mut c_void => UserVa,
        create_flags: u32,
        zero_bits: usize,
        stack_size: usize,
        maximum_stack_size: usize,
        attribute_list: *mut c_void => UserCounted<'_, PsAttrListSpec>,
    );
    typed Implemented, NtDelayExecution => crate::ke::wait::delay_execution, ZwDelayExecution(
        alertable: u8,
        delay_interval: *const i64 => CallerIn<i64>,
    );
    typed Implemented, NtDisplayString => crate::kd::display_string, ZwDisplayString(
        string: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
    );
    typed Implemented, NtDrawText => crate::kd::draw_text, ZwDrawText(
        text: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
    );
    typed Implemented, NtSetThreadExecutionState => crate::po::set_thread_execution_state, ZwSetThreadExecutionState(
        new_flags: u32,
        previous_flags: *mut u32 => CallerOut<u32>,
    );
    safe Partial, NtShutdownSystem => crate::ex::misc::NtShutdownSystem, ZwShutdownSystem(
        action: u32,
    );
    req Implemented, NtOpenProcess => crate::ps::open_process, ZwOpenProcess(
        process_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        client_id: *const nk_ntabi::user::CLIENT_ID => UserIn<'_, nk_ntabi::user::CLIENT_ID>,
    );
    req Implemented, NtOpenThread => crate::ps::open_thread, ZwOpenThread(
        thread_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        client_id: *const nk_ntabi::user::CLIENT_ID => UserIn<'_, nk_ntabi::user::CLIENT_ID>,
    );
    req Partial, NtQueryInformationProcess => crate::ps::info::query_information_process, ZwQueryInformationProcess(
        process_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: *mut u8 => UserInOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Partial, NtQueryInformationThread => crate::ps::info::query_information_thread, ZwQueryInformationThread(
        thread_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    typed Implemented, NtQueueApcThread => crate::ke::apc::NtQueueApcThread, ZwQueueApcThread(
        thread_handle: nk_ntabi::ob::Handle,
        apc_routine: *mut c_void => UserVa,
        apc_arg1: *mut c_void => UserVa,
        apc_arg2: *mut c_void => UserVa,
        apc_arg3: *mut c_void => UserVa,
    );
    typed Partial, NtQueueApcThreadEx => crate::ke::apc::NtQueueApcThreadEx, ZwQueueApcThreadEx(
        thread_handle: nk_ntabi::ob::Handle,
        reserve_handle: nk_ntabi::ob::Handle,
        apc_routine: *mut c_void => UserVa,
        apc_arg1: *mut c_void => UserVa,
        apc_arg2: *mut c_void => UserVa,
        apc_arg3: *mut c_void => UserVa,
    );
    typed Implemented, NtRaiseException => crate::arch::raise_exception, ZwRaiseException(
        exception_record: *const nk_ntabi::seh::EXCEPTION_RECORD => CallerIn<nk_ntabi::seh::EXCEPTION_RECORD>,
        context_record: *const crate::arch::seh::Context => CallerIn<crate::arch::seh::Context>,
        first_chance: u8,
    );
    usermode_only Implemented, NtCallbackReturn => crate::arch::NtCallbackReturn, ZwCallbackReturn(
        output_buffer: *mut c_void,
        output_length: u32,
        status: NTSTATUS,
    );
    req Implemented, NtResumeThread => crate::ps::info::resume_thread, ZwResumeThread(
        thread_handle: nk_ntabi::ob::Handle,
        previous_suspend_count: *mut u32 => UserOut<'_, u32>,
    );
    req Partial, NtSetInformationProcess => crate::ps::info::set_information_process, ZwSetInformationProcess(
        process_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: *mut c_void => UserInOutBuf<'_>[length as usize],
        length: u32,
    );
    req Partial, NtSetInformationThread => crate::ps::set_information_thread, ZwSetInformationThread(
        thread_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: *const c_void => UserInBuf<'_>[length as usize],
        length: u32,
    );
    req Partial, NtSuspendThread => crate::ps::info::suspend_thread, ZwSuspendThread(
        thread_handle: nk_ntabi::ob::Handle,
        previous_suspend_count: *mut u32 => UserOut<'_, u32>,
    );
    req_scalar Partial, NtTerminateProcess => crate::ps::info::terminate_process, ZwTerminateProcess(
        process_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    req_scalar Partial, NtTerminateThread => crate::ps::terminate_thread, ZwTerminateThread(
        thread_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    safe Implemented, NtTestAlert => crate::ke::apc::NtTestAlert, ZwTestAlert();
    safe Implemented, NtYieldExecution => crate::ke::wait::NtYieldExecution, ZwYieldExecution();
    typed Implemented, NtQueryPerformanceCounter => crate::ke::time::query_performance_counter, ZwQueryPerformanceCounter(
        counter: *mut i64 => CallerOut<i64>,
        frequency: *mut i64 => CallerOut<i64>,
    );
    typed Implemented, NtQuerySystemTime => crate::ke::time::query_system_time, ZwQuerySystemTime(
        current_time: *mut i64 => CallerOut<i64>,
    );
    typed Implemented, NtSetSystemTime => crate::ke::time::set_system_time, ZwSetSystemTime(
        system_time: *const i64 => CallerIn<i64>,
        previous_time: *mut i64 => CallerOut<i64>,
    );
    typed Implemented, NtQueryDefaultLocale => crate::ex::misc::query_default_locale, ZwQueryDefaultLocale(
        user_profile: u8,
        default_locale_id: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtQueryDefaultUILanguage => crate::ex::misc::query_default_ui_language, ZwQueryDefaultUILanguage(
        language_id: *mut u16 => CallerOut<u16>,
    );
    safe Implemented, NtSetDefaultLocale => crate::ex::misc::NtSetDefaultLocale, ZwSetDefaultLocale(
        user_profile: u8,
        default_locale_id: u32,
    );
    safe Implemented, NtSetDefaultUILanguage => crate::ex::misc::NtSetDefaultUILanguage, ZwSetDefaultUILanguage(
        language_id: u16,
    );
    req Implemented, NtAllocateReserveObject => crate::ob::directory::allocate_reserve_object, ZwAllocateReserveObject(
        memory_reserve_handle: *mut Handle => UserOut<'_, Handle>,
        object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES => UserIn<'_, nk_ntabi::ob::OBJECT_ATTRIBUTES>,
        reserve_type: u32,
    );
    typed Implemented, NtSecureConnectPort => crate::alpc::secure_connect_port, ZwSecureConnectPort(
        port_handle: *mut Handle => CallerOut<Handle>,
        port_name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        security_qos: *const nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE => CallerIn<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>,
        client_view: *mut nk_ntabi::alpc::PORT_VIEW => CallerInOut<nk_ntabi::alpc::PORT_VIEW>,
        required_server_sid: *mut c_void => CallerSelfDelimited,
        server_view: *mut nk_ntabi::alpc::REMOTE_PORT_VIEW => CallerOut<nk_ntabi::alpc::REMOTE_PORT_VIEW>,
        max_message_length: *mut u32 => CallerOut<u32>,
        connection_information: *mut c_void => CallerInOutBuf[DynLen::U32(connection_information_length)],
        connection_information_length: *mut u32 => CallerInOut<u32>,
    );
    typed Implemented, NtQueryInstallUILanguage => crate::ex::misc::query_install_ui_language, ZwQueryInstallUILanguage(
        language_id: *mut u16 => CallerOut<u16>,
    );
    typed Partial, NtGetMUIRegistryInfo => crate::ex::misc::get_mui_registry_info, ZwGetMUIRegistryInfo(
        flags: u32,
        data_size: *mut u32 => CallerOut<u32>,
        data: *mut c_void => CallerOutBuf[DynLen::U32(data_size)],
    );
    safe Implemented, NtIsUILanguageComitted => crate::ex::misc::NtIsUILanguageComitted, ZwIsUILanguageComitted();
    typed Implemented, NtInitializeNlsFiles => crate::ex::misc::initialize_nls_files, ZwInitializeNlsFiles(
        base_address: *mut *mut c_void => CallerOut<*mut c_void>,
        default_locale_id: *mut u32 => CallerOut<u32>,
        default_casing_table_size: *mut i64 => CallerOut<i64>,
    );
    typed Implemented, NtGetNlsSectionPtr => crate::ex::misc::get_nls_section_ptr, ZwGetNlsSectionPtr(
        nls_type: u32,
        code_page: u32,
        context_data: *mut c_void => UserVa,
        section_pointer: *mut *mut c_void => CallerOut<*mut c_void>,
        section_size: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtFlushInstructionCache => crate::mm::vm::NtFlushInstructionCache, ZwFlushInstructionCache(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *const c_void => UserVa,
        length: usize,
    );
    typed Partial, NtTraceControl => crate::etw::trace::trace_control, ZwTraceControl(
        operation: u32,
        in_buf: *const c_void => CallerInBuf[in_len as usize],
        in_len: u32,
        out_buf: *mut c_void => CallerOutBuf[out_len as usize],
        out_len: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtApphelpCacheControl => crate::ex::misc::NtApphelpCacheControl, ZwApphelpCacheControl(
        command: u32,
        data: *mut c_void => Unsupported,
    );
    typed Partial, NtTraceEvent => crate::etw::trace::trace_event, ZwTraceEvent(
        trace_handle: *mut c_void => UserVa,
        flags: u32,
        field_size: u32,
        fields: *const c_void => CallerInBuf[field_size as usize],
    );
    safe Implemented, NtSerializeBoot => crate::ex::misc::NtSerializeBoot, ZwSerializeBoot();

    // ALPC and legacy LPC (`kernel/alpc`)
    typed Implemented, NtAlpcCreatePort => crate::alpc::alpc_create_port, ZwAlpcCreatePort(
        port_handle: *mut Handle => CallerOut<Handle>,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        port_attributes: *const ALPC_PORT_ATTRIBUTES => CallerIn<ALPC_PORT_ATTRIBUTES>,
    );
    typed Implemented, NtAlpcConnectPort => crate::alpc::alpc_connect_port, ZwAlpcConnectPort(
        port_handle: *mut Handle => CallerOut<Handle>,
        port_name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        port_attributes: *const ALPC_PORT_ATTRIBUTES => CallerIn<ALPC_PORT_ATTRIBUTES>,
        flags: u32,
        required_server_sid: *const c_void => CallerSelfDelimited,
        connection_message: *mut PORT_MESSAGE => CallerInOut<PORT_MESSAGE>,
        buffer_length: *mut usize => CallerInOut<usize>,
        out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        timeout: *const i64 => CallerIn<i64>,
    );
    typed Implemented, NtAlpcConnectPortEx => crate::alpc::alpc_connect_port_ex, ZwAlpcConnectPortEx(
        port_handle: *mut Handle => CallerOut<Handle>,
        connection_port_oa: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        client_port_oa: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        port_attributes: *const ALPC_PORT_ATTRIBUTES => CallerIn<ALPC_PORT_ATTRIBUTES>,
        flags: u32,
        server_security_requirements: *const c_void => CallerSelfDelimited,
        connection_message: *mut PORT_MESSAGE => CallerInOut<PORT_MESSAGE>,
        buffer_length: *mut usize => CallerInOut<usize>,
        out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        timeout: *const i64 => CallerIn<i64>,
    );
    typed Implemented, NtAlpcAcceptConnectPort => crate::alpc::alpc_accept_connect_port, ZwAlpcAcceptConnectPort(
        port_handle: *mut Handle => CallerOut<Handle>,
        connection_port_handle: Handle,
        flags: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        port_attributes: *const ALPC_PORT_ATTRIBUTES => CallerIn<ALPC_PORT_ATTRIBUTES>,
        port_context: *mut c_void => UserVa,
        connection_request: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        connection_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        accept_connection: u8,
    );
    typed Implemented, NtAlpcSendWaitReceivePort => crate::alpc::alpc_send_wait_receive_port, ZwAlpcSendWaitReceivePort(
        port_handle: Handle,
        flags: u32,
        send_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        send_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        receive_message: *mut PORT_MESSAGE => CallerOut<PORT_MESSAGE>,
        buffer_length: *mut usize => CallerInOut<usize>,
        receive_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES => CallerInOut<ALPC_MESSAGE_ATTRIBUTES>,
        timeout: *const i64 => CallerIn<i64>,
    );
    safe Implemented, NtAlpcDisconnectPort => crate::alpc::NtAlpcDisconnectPort, ZwAlpcDisconnectPort(
        port_handle: Handle,
        flags: u32,
    );
    typed Implemented, NtAlpcCancelMessage => crate::alpc::alpc_cancel_message, ZwAlpcCancelMessage(
        port_handle: Handle,
        flags: u32,
        message_context: *mut ALPC_CONTEXT_ATTR => CallerInOut<ALPC_CONTEXT_ATTR>,
    );
    typed Implemented, NtAlpcSetInformation => crate::alpc::alpc_set_information, ZwAlpcSetInformation(
        port_handle: Handle,
        port_information_class: u32,
        port_information: *const c_void => CallerInBuf[length as usize],
        length: u32,
    );
    typed Implemented, NtAlpcQueryInformation => crate::alpc::alpc_query_information, ZwAlpcQueryInformation(
        port_handle: Handle,
        port_information_class: u32,
        port_information: *mut c_void => CallerOutBuf[length as usize],
        length: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtAlpcQueryInformationMessage => crate::alpc::alpc_query_information_message, ZwAlpcQueryInformationMessage(
        port_handle: Handle,
        port_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        message_information_class: u32,
        message_information: *mut c_void => CallerInOutBuf[length as usize],
        length: u32,
        return_length: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtAlpcCreatePortSection => crate::alpc::alpc_create_port_section, ZwAlpcCreatePortSection(
        port_handle: Handle,
        flags: u32,
        section_handle: Handle,
        section_size: usize,
        alpc_section_handle: *mut *mut c_void => CallerOut<*mut c_void>,
        actual_section_size: *mut usize => CallerOut<usize>,
    );
    typed Implemented, NtAlpcDeletePortSection => crate::alpc::NtAlpcDeletePortSection, ZwAlpcDeletePortSection(
        port_handle: Handle,
        flags: u32,
        section_handle: *mut c_void => UserVa,
    );
    typed Implemented, NtAlpcCreateSectionView => crate::alpc::alpc_create_section_view, ZwAlpcCreateSectionView(
        port_handle: Handle,
        flags: u32,
        view_attributes: *mut ALPC_DATA_VIEW_ATTR => CallerInOut<ALPC_DATA_VIEW_ATTR>,
    );
    typed Implemented, NtAlpcDeleteSectionView => crate::alpc::NtAlpcDeleteSectionView, ZwAlpcDeleteSectionView(
        port_handle: Handle,
        flags: u32,
        view_base: *mut c_void => UserVa,
    );
    typed Implemented, NtAlpcCreateResourceReserve => crate::alpc::alpc_create_resource_reserve, ZwAlpcCreateResourceReserve(
        port_handle: Handle,
        flags: u32,
        message_size: usize,
        resource_id: *mut *mut c_void => CallerOut<*mut c_void>,
    );
    typed Implemented, NtAlpcDeleteResourceReserve => crate::alpc::NtAlpcDeleteResourceReserve, ZwAlpcDeleteResourceReserve(
        port_handle: Handle,
        flags: u32,
        resource_id: *mut c_void => UserVa,
    );
    typed Implemented, NtAlpcCreateSecurityContext => crate::alpc::alpc_create_security_context, ZwAlpcCreateSecurityContext(
        port_handle: Handle,
        flags: u32,
        security_attribute: *mut ALPC_SECURITY_ATTR => CallerInOut<ALPC_SECURITY_ATTR>,
    );
    typed Implemented, NtAlpcDeleteSecurityContext => crate::alpc::NtAlpcDeleteSecurityContext, ZwAlpcDeleteSecurityContext(
        port_handle: Handle,
        flags: u32,
        context_handle: *mut c_void => UserVa,
    );
    typed Implemented, NtAlpcRevokeSecurityContext => crate::alpc::NtAlpcRevokeSecurityContext, ZwAlpcRevokeSecurityContext(
        port_handle: Handle,
        flags: u32,
        context_handle: *mut c_void => UserVa,
    );
    typed Implemented, NtAlpcImpersonateClientOfPort => crate::alpc::alpc_impersonate_client_of_port, ZwAlpcImpersonateClientOfPort(
        port_handle: Handle,
        message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        flags: u32,
    );
    typed Implemented, NtAlpcImpersonateClientContainerOfPort => crate::alpc::alpc_impersonate_client_container_of_port, ZwAlpcImpersonateClientContainerOfPort(
        port_handle: Handle,
        message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        flags: u32,
    );
    typed Implemented, NtAlpcOpenSenderProcess => crate::alpc::alpc_open_sender_process, ZwAlpcOpenSenderProcess(
        process_handle: *mut Handle => CallerOut<Handle>,
        port_handle: Handle,
        port_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        flags: u32,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtAlpcOpenSenderThread => crate::alpc::alpc_open_sender_thread, ZwAlpcOpenSenderThread(
        thread_handle: *mut Handle => CallerOut<Handle>,
        port_handle: Handle,
        port_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        flags: u32,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtConnectPort => crate::alpc::connect_port, ZwConnectPort(
        port_handle: *mut Handle => CallerOut<Handle>,
        port_name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        security_qos: *const SECURITY_QUALITY_OF_SERVICE => CallerIn<SECURITY_QUALITY_OF_SERVICE>,
        client_view: *mut PORT_VIEW => CallerInOut<PORT_VIEW>,
        server_view: *mut REMOTE_PORT_VIEW => CallerOut<REMOTE_PORT_VIEW>,
        max_message_length: *mut u32 => CallerOut<u32>,
        connection_information: *mut u8 => CallerInOutBuf[DynLen::U32(connection_information_length)],
        connection_information_length: *mut u32 => CallerInOut<u32>,
    );
    typed Implemented, NtRequestWaitReplyPort => crate::alpc::request_wait_reply_port, ZwRequestWaitReplyPort(
        port_handle: Handle,
        request_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        reply_message: *mut PORT_MESSAGE => CallerOut<PORT_MESSAGE>,
    );
    typed Implemented, NtReplyWaitReceivePort => crate::alpc::reply_wait_receive_port, ZwReplyWaitReceivePort(
        port_handle: Handle,
        port_context: *mut *mut c_void => CallerOut<*mut c_void>,
        reply_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        receive_message: *mut PORT_MESSAGE => CallerOut<PORT_MESSAGE>,
    );
    typed Implemented, NtReplyWaitReceivePortEx => crate::alpc::reply_wait_receive_port_ex, ZwReplyWaitReceivePortEx(
        port_handle: Handle,
        port_context: *mut *mut c_void => CallerOut<*mut c_void>,
        reply_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        receive_message: *mut PORT_MESSAGE => CallerOut<PORT_MESSAGE>,
        timeout: *const i64 => CallerIn<i64>,
    );
    typed Implemented, NtAcceptConnectPort => crate::alpc::accept_connect_port, ZwAcceptConnectPort(
        port_handle: *mut Handle => CallerOut<Handle>,
        port_context: *mut c_void => UserVa,
        connection_request: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
        accept_connection: u8,
        server_view: *mut PORT_VIEW => CallerInOut<PORT_VIEW>,
        client_view: *mut REMOTE_PORT_VIEW => CallerOut<REMOTE_PORT_VIEW>,
    );
    safe Implemented, NtCompleteConnectPort => crate::alpc::NtCompleteConnectPort, ZwCompleteConnectPort(
        port_handle: Handle,
    );

    // Job objects (`kernel/ps/job.rs`) and token setters (`kernel/se/zwtoken.rs`)
    req Implemented, NtCreateJobObject => crate::ps::job::create_job_object, ZwCreateJobObject(
        job_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtOpenJobObject => crate::ps::job::open_job_object, ZwOpenJobObject(
        job_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req_scalar Implemented, NtAssignProcessToJobObject => crate::ps::job::assign_process_to_job_object, ZwAssignProcessToJobObject(
        job_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
    );
    req Implemented, NtQueryInformationJobObject => crate::ps::job::query_information_job_object, ZwQueryInformationJobObject(
        job_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetInformationJobObject => crate::ps::job::set_information_job_object, ZwSetInformationJobObject(
        job_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info: *const u8 => UserInBuf<'_>[length as usize],
        length: u32,
    );
    req_scalar Implemented, NtTerminateJobObject => crate::ps::job::terminate_job_object, ZwTerminateJobObject(
        job_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    req Partial, NtSetInformationToken => crate::se::zwtoken::set_information_token, ZwSetInformationToken(
        token_handle: Handle,
        token_information_class: u32,
        token_information: *const u8 => UserInBuf<'_>[token_information_length as usize],
        token_information_length: u32,
    );

    // User process creation and session-manager support syscalls
    req Implemented, NtCreateUserProcess => crate::ps::create::create_user_process, ZwCreateUserProcess(
        process_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        thread_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        process_desired_access: u32,
        thread_desired_access: u32,
        process_object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        thread_object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        process_flags: u32,
        thread_flags: u32,
        process_parameters: *const c_void => UserCounted<'_, ProcessParamsSpec>,
        create_info: *mut crate::ps::create::PsCreateInfo => UserOut<'_, crate::ps::create::PsCreateInfo>,
        attribute_list: *const c_void => UserCounted<'_, PsAttrListSpec>,
    );
    req Implemented, NtQueryEvent => crate::ob::event::query_event, ZwQueryEvent(
        event_handle: Handle,
        event_information_class: u32,
        event_information: *mut u8 => UserOutBuf<'_>[event_information_length as usize],
        event_information_length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    typed Implemented, NtCreatePagingFile => crate::mm::vm::create_paging_file, ZwCreatePagingFile(
        page_file_name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        minimum_size: *const i64 => CallerIn<i64>,
        maximum_size: *const i64 => CallerIn<i64>,
        priority: u32,
    );
    typed Implemented, NtSystemDebugControl => crate::kd::NtSystemDebugControl, ZwSystemDebugControl(
        command: u32,
        input_buffer: *const c_void => Unsupported,
        input_buffer_length: u32,
        output_buffer: *mut c_void => Unsupported,
        output_buffer_length: u32,
        return_length: *mut u32 => Unsupported,
    );
    typed Implemented, NtAllocateLocallyUniqueId => crate::ex::misc::allocate_locally_unique_id, ZwAllocateLocallyUniqueId(
        luid: *mut u64 => CallerOut<u64>,
    );
    typed Partial, NtRaiseHardError => crate::ex::misc::raise_hard_error, ZwRaiseHardError(
        error_status: NTSTATUS,
        number_of_parameters: u32,
        unicode_string_parameter_mask: u32,
        parameters: *const usize => CallerInBuf[(number_of_parameters as usize).saturating_mul(core::mem::size_of::<usize>())],
        valid_response_options: u32,
        response: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtUpdateWnfStateData => crate::ex::wnf::update_wnf_state_data, ZwUpdateWnfStateData(
        state_name: *const u64 => CallerIn<u64>,
        buffer: *const c_void => CallerInBuf[length as usize],
        length: u32,
        type_id: *const c_void => CallerInBuf[16],
        explicit_scope: *const c_void => UserVa,
        matching_change_stamp: u32,
        check_stamp: u32,
    );
    typed Implemented, NtCreateWnfStateName => crate::ex::wnf::create_wnf_state_name, ZwCreateWnfStateName(
        state_name: *mut u64 => CallerOut<u64>,
        name_lifetime: u32,
        data_scope: u32,
        persist_data: u8,
        type_id: *const c_void => CallerInBuf[16],
        maximum_state_size: u32,
        security_descriptor: *const c_void => CallerSelfDelimited,
    );
    typed Implemented, NtDeleteWnfStateData => crate::ex::wnf::delete_wnf_state_data, ZwDeleteWnfStateData(
        state_name: *const u64 => CallerIn<u64>,
        explicit_scope: *const c_void => UserVa,
    );
    typed Implemented, NtDeleteWnfStateName => crate::ex::wnf::delete_wnf_state_name, ZwDeleteWnfStateName(
        state_name: *const u64 => CallerIn<u64>,
    );
    typed Partial, NtSubscribeWnfStateChange => crate::ex::wnf::subscribe_wnf_state_change, ZwSubscribeWnfStateChange(
        state_name: *const u64 => CallerIn<u64>,
        change_stamp: u32,
        event_mask: u32,
        subscription_id: *mut u64 => CallerOut<u64>,
    );
    typed Partial, NtUnsubscribeWnfStateChange => crate::ex::wnf::unsubscribe_wnf_state_change, ZwUnsubscribeWnfStateChange(
        state_name: *const u64 => CallerIn<u64>,
    );
    typed Partial, NtGetCompleteWnfStateSubscription => crate::ex::wnf::get_complete_wnf_state_subscription, ZwGetCompleteWnfStateSubscription(
        old_descriptor_state_name: *const u64 => CallerIn<u64>,
        old_subscription_id: *const u64 => CallerIn<u64>,
        old_descriptor_event_mask: u32,
        old_descriptor_status: u32,
        new_delivery_descriptor: *mut c_void => CallerOutBuf[descriptor_size as usize],
        descriptor_size: u32,
    );
    safe Partial, NtSetWnfProcessNotificationEvent => crate::ex::wnf::NtSetWnfProcessNotificationEvent, ZwSetWnfProcessNotificationEvent(
        notification_event: Handle,
    );

    // Phase 9 Win32 / CSRSS subsystem syscalls
    req_scalar Implemented, NtMakePermanentObject => crate::ob::directory::make_permanent_object, ZwMakePermanentObject(
        handle: Handle,
    );
    req Implemented, NtSetInformationObject => crate::ob::directory::set_information_object, ZwSetInformationObject(
        handle: Handle,
        object_information_class: u32,
        object_information: *const c_void => UserInBuf<'_>[object_information_length as usize],
        object_information_length: u32,
    );
    typed Implemented, NtCreatePort => crate::alpc::create_port, ZwCreatePort(
        port_handle: *mut Handle => CallerOut<Handle>,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        max_connection_info_length: u32,
        max_message_length: u32,
        max_pool_usage: u32,
    );
    typed Implemented, NtListenPort => crate::alpc::listen_port, ZwListenPort(
        port_handle: Handle,
        connection_request: *mut nk_ntabi::alpc::PORT_MESSAGE => CallerOut<nk_ntabi::alpc::PORT_MESSAGE>,
    );
    safe Partial, NtRegisterThreadTerminatePort => crate::alpc::NtRegisterThreadTerminatePort, ZwRegisterThreadTerminatePort(
        port_handle: Handle,
    );
    safe Partial, NtSetDefaultHardErrorPort => crate::alpc::NtSetDefaultHardErrorPort, ZwSetDefaultHardErrorPort(
        default_hard_error_port: Handle,
    );
    typed Implemented, NtCreateTimer => crate::ex::tp::create_timer, ZwCreateTimer(
        timer_handle: *mut Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        timer_type: u32,
    );
    typed Implemented, NtOpenTimer => crate::ex::tp::open_timer, ZwOpenTimer(
        timer_handle: *mut Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtCancelTimer => crate::ex::tp::cancel_timer, ZwCancelTimer(
        timer_handle: Handle,
        current_state: *mut u8 => CallerOut<u8>,
    );
    typed Partial, NtSetTimer => crate::ex::tp::set_timer, ZwSetTimer(
        timer_handle: Handle,
        due_time: *const i64 => CallerIn<i64>,
        timer_apc_routine: *mut c_void => UserVa,
        timer_context: *mut c_void => UserVa,
        resume_timer: u8,
        period: i32,
        previous_state: *mut u8 => CallerOut<u8>,
    );
    typed Partial, NtSetTimerEx => crate::ex::tp::set_timer_ex, ZwSetTimerEx(
        timer_handle: Handle,
        timer_set_information_class: u32,
        timer_set_information: *mut c_void => CallerInBuf[timer_set_information_length as usize],
        timer_set_information_length: u32,
    );
    req Partial, NtSetInformationKey => crate::cm::set_information_key, ZwSetInformationKey(
        key_handle: Handle,
        key_set_information_class: u32,
        key_set_information: *const c_void => UserInBuf<'_>[key_set_information_length as usize],
        key_set_information_length: u32,
    );
    req Implemented, NtQueryMultipleValueKey => crate::cm::query_multiple_value_key, ZwQueryMultipleValueKey(
        key_handle: Handle,
        value_entries: *mut c_void => UserInOutBuf<'_>[(entry_count as usize).saturating_mul(24)],
        entry_count: u32,
        value_buffer: *mut u8 => UserOutBuf<'_>[DynLen::U32(buffer_length)],
        buffer_length: *mut u32 => UserOut<'_, u32>,
        required_buffer_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtOpenSession => crate::ps::session::open_session, ZwOpenSession(
        session_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtNotifyChangeSession => crate::ps::session::notify_change_session, ZwNotifyChangeSession(
        session_handle: nk_ntabi::ob::Handle,
        change_sequence_number: u32,
        change_time_stamp: *const i64 => UserIn<'_, i64>,
        event: u32,
        new_state: u32,
        previous_state: u32,
        payload: *const c_void => UserInBuf<'_>[payload_size as usize],
        payload_size: u32,
    );
    req Implemented, NtGetNextProcess => crate::ps::info::get_next_process, ZwGetNextProcess(
        process_handle: nk_ntabi::ob::Handle,
        desired_access: u32,
        handle_attributes: u32,
        flags: u32,
        new_process_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
    );
    req Implemented, NtGetNextThread => crate::ps::info::get_next_thread, ZwGetNextThread(
        process_handle: nk_ntabi::ob::Handle,
        thread_handle: nk_ntabi::ob::Handle,
        desired_access: u32,
        handle_attributes: u32,
        flags: u32,
        new_thread_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, nk_ntabi::ob::Handle>,
    );
    safe Implemented, NtQueryDebugFilterState => crate::kd::NtQueryDebugFilterState, ZwQueryDebugFilterState(
        component_id: u32,
        level: u32,
    );
    safe Implemented, NtSetDebugFilterState => crate::kd::NtSetDebugFilterState, ZwSetDebugFilterState(
        component_id: u32,
        level: u32,
        state: u8,
    );
    typed Partial, NtManagePartition => crate::mm::vm::manage_partition, ZwManagePartition(
        target_handle: nk_ntabi::ob::Handle,
        source_handle: nk_ntabi::ob::Handle,
        partition_information_class: u32,
        partition_information: *mut c_void => CallerOutBuf[partition_information_length as usize],
        partition_information_length: u32,
    );
    typed Partial, NtPlugPlayControl => crate::pnp::plug_play_control, ZwPlugPlayControl(
        pnp_control_class: u32,
        pnp_control_data: *mut c_void => CallerInOutBuf[pnp_control_data_length as usize],
        pnp_control_data_length: u32,
    );
    typed Implemented, NtVdmControl => crate::ex::misc::NtVdmControl, ZwVdmControl(
        service: u32,
        service_data: *mut c_void => Unsupported,
    );

    // Security (`kernel/se`)
    req Partial, NtQuerySecurityAttributesToken => crate::se::zwtoken::query_security_attributes_token, ZwQuerySecurityAttributesToken(
        token_handle: Handle,
        attributes: *const c_void => UserInBuf<'_>[(number_of_attributes as usize).saturating_mul(core::mem::size_of::<UNICODE_STRING>())],
        number_of_attributes: u32,
        buffer: *mut c_void => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtDuplicateToken => crate::se::zwtoken::duplicate_token, ZwDuplicateToken(
        existing_handle: Handle,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        effective_only: u8,
        token_type: u32,
        new_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req_scalar Implemented, NtImpersonateAnonymousToken => crate::se::impersonate::impersonate_anonymous_token, ZwImpersonateAnonymousToken(
        thread_handle: Handle,
    );
    req Implemented, NtOpenProcessToken => crate::se::zwtoken::open_process_token, ZwOpenProcessToken(
        process_handle: Handle,
        desired_access: u32,
        token_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req Implemented, NtOpenProcessTokenEx => crate::se::zwtoken::open_process_token_ex, ZwOpenProcessTokenEx(
        process_handle: Handle,
        desired_access: u32,
        handle_attributes: u32,
        token_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req Implemented, NtOpenThreadToken => crate::se::zwtoken::open_thread_token, ZwOpenThreadToken(
        thread_handle: Handle,
        desired_access: u32,
        open_as_self: u8,
        token_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req Implemented, NtOpenThreadTokenEx => crate::se::impersonate::open_thread_token_ex, ZwOpenThreadTokenEx(
        thread_handle: Handle,
        desired_access: u32,
        open_as_self: u8,
        handle_attributes: u32,
        token_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req Partial, NtAdjustPrivilegesToken => crate::se::zwtoken::adjust_privileges_token, ZwAdjustPrivilegesToken(
        token_handle: Handle,
        disable_all_privileges: u8,
        new_state: *const c_void => UserCounted<'_, TokenPrivilegesSpec>,
        buffer_length: u32,
        previous_state: *mut c_void => UserOutBuf<'_>[buffer_length as usize],
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtQueryInformationToken => crate::se::zwtoken::query_information_token, ZwQueryInformationToken(
        token_handle: Handle,
        class: u32,
        buffer: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtQuerySecurityObject => crate::se::query_security_object, ZwQuerySecurityObject(
        handle: Handle,
        security_information: u32,
        security_descriptor: *mut u8 => UserOutBuf<'_>[length as usize],
        length: u32,
        length_needed: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetSecurityObject => crate::se::set_security_object, ZwSetSecurityObject(
        handle: Handle,
        information: u32,
        descriptor: *const c_void => UserSelfDelimited<'_>,
    );
    req Implemented, NtAccessCheck => crate::se::access::nt_access_check, ZwAccessCheck(
        security_descriptor: *const c_void => UserSelfDelimited<'_>,
        client_token: Handle,
        desired_access: u32,
        generic_mapping: *const GENERIC_MAPPING => UserIn<'_, GENERIC_MAPPING>,
        privilege_set: *mut PRIVILEGE_SET => UserOutBuf<'_>[DynLen::U32(privilege_set_length)],
        privilege_set_length: *mut u32 => UserOut<'_, u32>,
        granted_access: *mut u32 => UserOut<'_, u32>,
        access_status: *mut NTSTATUS => UserOut<'_, NTSTATUS>,
    );
    req Partial, NtAccessCheckByType => crate::se::access::nt_access_check_by_type, ZwAccessCheckByType(
        security_descriptor: *const c_void => UserSelfDelimited<'_>,
        principal_self_sid: *const c_void => UserSelfDelimited<'_>,
        client_token: Handle,
        desired_access: u32,
        object_type_list: *const c_void => Unsupported,
        object_type_list_length: u32,
        generic_mapping: *const GENERIC_MAPPING => UserIn<'_, GENERIC_MAPPING>,
        privilege_set: *mut PRIVILEGE_SET => UserOutBuf<'_>[DynLen::U32(privilege_set_length)],
        privilege_set_length: *mut u32 => UserOut<'_, u32>,
        granted_access: *mut u32 => UserOut<'_, u32>,
        access_status: *mut NTSTATUS => UserOut<'_, NTSTATUS>,
    );
    req Partial, NtAccessCheckAndAuditAlarm => crate::se::access::nt_access_check_and_audit_alarm, ZwAccessCheckAndAuditAlarm(
        subsystem_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        handle_id: *mut c_void => UserVa,
        object_type_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        object_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        security_descriptor: *const c_void => UserSelfDelimited<'_>,
        desired_access: u32,
        generic_mapping: *const GENERIC_MAPPING => UserIn<'_, GENERIC_MAPPING>,
        object_creation: u8,
        granted_access: *mut u32 => UserOut<'_, u32>,
        access_status: *mut NTSTATUS => UserOut<'_, NTSTATUS>,
        generate_on_close: *mut u8 => UserOut<'_, u8>,
    );
    req Partial, NtAccessCheckByTypeAndAuditAlarm => crate::se::access::nt_access_check_by_type_and_audit_alarm, ZwAccessCheckByTypeAndAuditAlarm(
        subsystem_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        handle_id: *mut c_void => UserVa,
        object_type_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        object_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        security_descriptor: *const c_void => UserSelfDelimited<'_>,
        principal_self_sid: *const c_void => UserSelfDelimited<'_>,
        desired_access: u32,
        audit_type: u32,
        flags: u32,
        object_type_list: *const c_void => Unsupported,
        object_type_list_length: u32,
        generic_mapping: *const GENERIC_MAPPING => UserIn<'_, GENERIC_MAPPING>,
        object_creation: u8,
        granted_access: *mut u32 => UserOut<'_, u32>,
        access_status: *mut NTSTATUS => UserOut<'_, NTSTATUS>,
        generate_on_close: *mut u8 => UserOut<'_, u8>,
    );
    req Partial, NtCloseObjectAuditAlarm => crate::se::audit::close_object_audit_alarm, ZwCloseObjectAuditAlarm(
        subsystem_name: *const UNICODE_STRING => Unsupported,
        handle_id: *mut c_void => UserVa,
        generate_on_close: u8,
    );
    req Partial, NtDeleteObjectAuditAlarm => crate::se::audit::delete_object_audit_alarm, ZwDeleteObjectAuditAlarm(
        subsystem_name: *const UNICODE_STRING => Unsupported,
        handle_id: *mut c_void => UserVa,
        generate_on_close: u8,
    );
    req Partial, NtPrivilegeObjectAuditAlarm => crate::se::audit::privilege_object_audit_alarm, ZwPrivilegeObjectAuditAlarm(
        subsystem_name: *const UNICODE_STRING => Unsupported,
        handle_id: *mut c_void => UserVa,
        client_token: nk_ntabi::ob::Handle,
        desired_access: u32,
        privileges: *const PRIVILEGE_SET => Unsupported,
        access_granted: u8,
    );
    req Partial, NtPrivilegedServiceAuditAlarm => crate::se::audit::privileged_service_audit_alarm, ZwPrivilegedServiceAuditAlarm(
        subsystem_name: *const UNICODE_STRING => Unsupported,
        service_name: *const UNICODE_STRING => Unsupported,
        client_token: nk_ntabi::ob::Handle,
        privileges: *const PRIVILEGE_SET => Unsupported,
        access_granted: u8,
    );
    req Implemented, NtCompareTokens => crate::se::zwtoken::compare_tokens, ZwCompareTokens(
        first_token_handle: Handle,
        second_token_handle: Handle,
        equal: *mut u8 => UserOut<'_, u8>,
    );
    req Implemented, NtImpersonateThread => crate::se::impersonate::impersonate_thread, ZwImpersonateThread(
        server_thread_handle: Handle,
        client_thread_handle: Handle,
        security_qos: *const SECURITY_QUALITY_OF_SERVICE => UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
    );
    safe Implemented, NtFlushProcessWriteBuffers => crate::ke::NtFlushProcessWriteBuffers, ZwFlushProcessWriteBuffers();
    typed Implemented, NtQueryTimerResolution => crate::ke::time::query_timer_resolution, ZwQueryTimerResolution(
        maximum_time: *mut u32 => CallerOut<u32>,
        minimum_time: *mut u32 => CallerOut<u32>,
        current_time: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtSetTimerResolution => crate::ke::time::set_timer_resolution, ZwSetTimerResolution(
        desired_time: u32,
        set_resolution: u8,
        current_time: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtAllocateUuids => crate::ex::uuid::allocate_uuids, ZwAllocateUuids(
        time_out: *mut i64 => CallerOut<i64>,
        range_out: *mut u32 => CallerOut<u32>,
        sequence_out: *mut u32 => CallerOut<u32>,
        seed_out: *mut u8 => CallerOutBuf[6],
    );
    typed Implemented, NtSetUuidSeed => crate::ex::uuid::set_uuid_seed, ZwSetUuidSeed(
        seed: *const u8 => CallerInBuf[6],
    );
    typed Implemented, NtCreateIRTimer => crate::ex::tp::create_ir_timer, ZwCreateIRTimer(
        timer_handle: *mut Handle => CallerOut<Handle>,
        desired_access: u32,
    );
    typed Implemented, NtSetIRTimer => crate::ex::tp::set_ir_timer, ZwSetIRTimer(
        timer_handle: Handle,
        due_time: *const i64 => CallerIn<i64>,
    );
    req_scalar Implemented, NtIsProcessInJob => crate::ps::job::is_process_in_job, ZwIsProcessInJob(
        process_handle: nk_ntabi::ob::Handle,
        job_handle: nk_ntabi::ob::Handle,
    );
    req Implemented, NtCreateDirectoryObjectEx => crate::ob::directory::create_directory_object_ex, ZwCreateDirectoryObjectEx(
        directory_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        shadow_directory_handle: Handle,
        flags: u32,
    );
    req Implemented, NtPulseEvent => crate::ob::event::pulse_event, ZwPulseEvent(
        event_handle: Handle,
        previous_state: *mut i32 => UserOut<'_, i32>,
    );
    req Implemented, NtSignalAndWaitForSingleObject => crate::ob::event::signal_and_wait_for_single_object, ZwSignalAndWaitForSingleObject(
        signal_handle: Handle,
        wait_handle: Handle,
        alertable: u8,
        timeout: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtQueryMutant => crate::ob::event::query_mutant, ZwQueryMutant(
        mutant_handle: Handle,
        info_class: u32,
        info: *mut c_void => UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => UserOut<'_, u32>,
    );
    req_scalar Implemented, NtCompareObjects => crate::ob::object::compare_objects, ZwCompareObjects(
        first_handle: Handle,
        second_handle: Handle,
    );
    typed Implemented, NtCreateWaitablePort => crate::alpc::create_waitable_port, ZwCreateWaitablePort(
        port_handle: *mut Handle => CallerOut<Handle>,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        max_connection_info_length: u32,
        max_message_length: u32,
        max_pool_usage: u32,
    );
    typed Implemented, NtReplyPort => crate::alpc::reply_port, ZwReplyPort(
        port_handle: Handle,
        reply_message: *const PORT_MESSAGE => CallerIn<PORT_MESSAGE>,
    );
    typed Implemented, NtAddAtomEx => crate::rtl::atom::add_atom_ex, ZwAddAtomEx(
        atom_name: *const u16 => CallerInBuf[length as usize],
        length: u32,
        atom: *mut u16 => CallerOut<u16>,
        flags: u32,
    );
    typed Implemented, NtFindAtom => crate::rtl::atom::find_atom, ZwFindAtom(
        atom_name: *const u16 => CallerInBuf[length as usize],
        length: u32,
        atom: *mut u16 => CallerOut<u16>,
    );
    safe Implemented, NtDeleteAtom => crate::rtl::atom::NtDeleteAtom, ZwDeleteAtom(
        atom: u16,
    );
    typed Implemented, NtQueryInformationAtom => crate::rtl::atom::query_information_atom, ZwQueryInformationAtom(
        atom: u16,
        info_class: u32,
        info: *mut c_void => CallerOutBuf[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtCreateSectionEx => crate::mm::view::create_section_ex, ZwCreateSectionEx(
        section_handle: *mut nk_ntabi::ob::Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
        maximum_size: *const i64 => CallerIn<i64>,
        section_page_protection: u32,
        allocation_attributes: u32,
        file_handle: nk_ntabi::ob::Handle,
        extended_parameters: *mut c_void => CallerInBuf[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    typed Partial, NtMapViewOfSectionEx => crate::mm::view::map_view_of_section_ex, ZwMapViewOfSectionEx(
        section_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        section_offset: *mut i64 => CallerInOut<i64>,
        view_size: *mut usize => CallerInOut<usize>,
        allocation_type: u32,
        page_protection: u32,
        extended_parameters: *mut c_void => CallerInBuf[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    req Implemented, NtPrivilegeCheck => crate::se::zwtoken::privilege_check, ZwPrivilegeCheck(
        client_token: Handle,
        required_privileges: *mut PRIVILEGE_SET => UserCountedInOut<'_, PrivilegeSetSpec>,
        result: *mut u8 => UserOut<'_, u8>,
    );
    req Partial, NtFilterToken => crate::se::zwtoken::filter_token, ZwFilterToken(
        existing_token_handle: Handle,
        flags: u32,
        sids_to_disable: *mut c_void => UserCounted<'_, TokenGroupsSpec>,
        privileges_to_delete: *mut c_void => UserCounted<'_, TokenPrivilegesSpec>,
        restricted_sids: *mut c_void => UserCounted<'_, TokenGroupsSpec>,
        new_token_handle: *mut Handle => UserOut<'_, Handle>,
    );
    req Partial, NtCreateToken => crate::se::zwtoken::create_token, ZwCreateToken(
        token_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        token_type: u32,
        authentication_id: *const nk_ntabi::se::LUID => UserIn<'_, nk_ntabi::se::LUID>,
        expiration_time: *const i64 => UserIn<'_, i64>,
        user: *const c_void => UserInBuf<'_>[16],
        groups: *const c_void => UserCounted<'_, TokenGroupsSpec>,
        privileges: *const c_void => UserCounted<'_, TokenPrivilegesSpec>,
        owner: *const c_void => UserInBuf<'_>[8],
        primary_group: *const c_void => UserInBuf<'_>[8],
        default_dacl: *const c_void => UserInBuf<'_>[8],
        source: *const c_void => UserInBuf<'_>[16],
    );
    req Partial, NtCreateTokenEx => crate::se::zwtoken::create_token_ex, ZwCreateTokenEx(
        token_handle: *mut Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        token_type: u32,
        authentication_id: *const nk_ntabi::se::LUID => UserIn<'_, nk_ntabi::se::LUID>,
        expiration_time: *const i64 => UserIn<'_, i64>,
        user: *const c_void => UserInBuf<'_>[16],
        groups: *const c_void => UserCounted<'_, TokenGroupsSpec>,
        privileges: *const c_void => UserCounted<'_, TokenPrivilegesSpec>,
        user_attributes: *const c_void => Unsupported,
        device_attributes: *const c_void => Unsupported,
        device_groups: *const c_void => Unsupported,
        mandatory_policy: *const c_void => Unsupported,
        owner: *const c_void => UserInBuf<'_>[8],
        primary_group: *const c_void => UserInBuf<'_>[8],
        default_dacl: *const c_void => UserInBuf<'_>[8],
        source: *const c_void => UserInBuf<'_>[16],
    );
    req Partial, NtCreateLowBoxToken => crate::se::zwtoken::create_low_box_token, ZwCreateLowBoxToken(
        token_handle: *mut Handle => UserOut<'_, Handle>,
        existing_token_handle: Handle,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        package_sid: *const c_void => UserSelfDelimited<'_>,
        capability_count: u32,
        capabilities: *const c_void => Unsupported,
        handle_count: u32,
        handles: *const Handle => UserIn<'_, Handle>,
    );
    req Partial, NtAdjustGroupsToken => crate::se::zwtoken::adjust_groups_token, ZwAdjustGroupsToken(
        token_handle: Handle,
        reset_to_default: u8,
        new_state: *const c_void => UserCounted<'_, TokenGroupsSpec>,
        buffer_length: u32,
        previous_state: *mut c_void => UserOutBuf<'_>[buffer_length as usize],
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    typed Implemented, NtQuerySystemEnvironmentValueEx => crate::hal::variables::query_system_environment_value_ex, ZwQuerySystemEnvironmentValueEx(
        variable_name: *const UNICODE_STRING => CallerIn<UNICODE_STRING>,
        vendor_guid: *const [u8; 16] => CallerIn<[u8; 16]>,
        value: *mut c_void => CallerOutBuf[DynLen::U32(value_length)],
        value_length: *mut u32 => CallerInOut<u32>,
        attributes: *mut u32 => CallerOut<u32>,
    );
    typed Partial, NtSetSystemEnvironmentValue => crate::hal::variables::NtSetSystemEnvironmentValue, ZwSetSystemEnvironmentValue(
        variable_name: *const UNICODE_STRING => Unsupported,
        variable_value: *const UNICODE_STRING => Unsupported,
    );
    req Partial, NtGetCachedSigningLevel => crate::se::zwtoken::get_cached_signing_level, ZwGetCachedSigningLevel(
        file: Handle,
        flags: *mut u32 => UserOut<'_, u32>,
        signing_level: *mut u8 => UserOut<'_, u8>,
        thumbprint: *mut u8 => UserOut<'_, u8>,
        thumbprint_size: *mut u32 => UserOut<'_, u32>,
        thumbprint_algorithm: *mut u32 => UserOut<'_, u32>,
    );
    req Partial, NtSetCachedSigningLevel => crate::se::zwtoken::set_cached_signing_level, ZwSetCachedSigningLevel(
        flags: u32,
        input_signing_level: u8,
        source_files: *mut Handle => Unsupported,
        source_file_count: u32,
        target_file: Handle,
    );
    req_scalar Implemented, NtCompareSigningLevels => crate::se::zwtoken::compare_signing_levels, ZwCompareSigningLevels(
        first: u8,
        second: u8,
    );
    typed Implemented, NtLockVirtualMemory => crate::mm::vm::lock_virtual_memory, ZwLockVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        map_type: u32,
    );
    typed Implemented, NtUnlockVirtualMemory => crate::mm::vm::unlock_virtual_memory, ZwUnlockVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut *mut c_void => CallerInOut<*mut c_void>,
        region_size: *mut usize => CallerInOut<usize>,
        map_type: u32,
    );
    typed Implemented, NtGetWriteWatch => crate::mm::vm::get_write_watch, ZwGetWriteWatch(
        process_handle: nk_ntabi::ob::Handle,
        flags: u32,
        base_address: *mut c_void => UserVa,
        region_size: usize,
        user_address_array: *mut *mut c_void => CallerOutBuf[DynLen::UsizeMul(entries_in_user_address_array, core::mem::size_of::<*mut c_void>())],
        entries_in_user_address_array: *mut usize => CallerInOut<usize>,
        granularity: *mut u32 => CallerOut<u32>,
    );
    typed Implemented, NtResetWriteWatch => crate::mm::vm::NtResetWriteWatch, ZwResetWriteWatch(
        process_handle: nk_ntabi::ob::Handle,
        base_address: *mut c_void => UserVa,
        region_size: usize,
    );
    typed Partial, NtOpenPartition => crate::mm::vm::open_partition, ZwOpenPartition(
        partition_handle: *mut nk_ntabi::ob::Handle => CallerOut<Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => CallerIn<OBJECT_ATTRIBUTES>,
    );
    // ---- Kernel Transaction Manager (KTM) ----
    req Implemented, NtCreateTransactionManager => crate::tm::syscalls::create_transaction_manager, ZwCreateTransactionManager(
        tm_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        log_file_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        commit_strength: u32,
    );
    req Implemented, NtOpenTransactionManager => crate::tm::syscalls::open_transaction_manager, ZwOpenTransactionManager(
        tm_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        log_file_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        tm_identity: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        open_options: u32,
    );
    req Implemented, NtQueryInformationTransactionManager => crate::tm::syscalls::query_information_transaction_manager, ZwQueryInformationTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *mut u8 => UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetInformationTransactionManager => crate::tm::syscalls::set_information_transaction_manager, ZwSetInformationTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *const u8 => UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    req_scalar Implemented, NtRecoverTransactionManager => crate::tm::syscalls::recover_transaction_manager, ZwRecoverTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
    );
    req Implemented, NtRollforwardTransactionManager => crate::tm::syscalls::rollforward_transaction_manager, ZwRollforwardTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtRenameTransactionManager => crate::tm::syscalls::rename_transaction_manager, ZwRenameTransactionManager(
        log_file_name: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
        existing_tm_guid: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
    );
    req Implemented, NtCreateResourceManager => crate::tm::syscalls::create_resource_manager, ZwCreateResourceManager(
        rm_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        tm_handle: nk_ntabi::ob::Handle,
        rm_guid: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
        description: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Implemented, NtOpenResourceManager => crate::tm::syscalls::open_resource_manager, ZwOpenResourceManager(
        rm_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        tm_handle: nk_ntabi::ob::Handle,
        rm_guid: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtQueryInformationResourceManager => crate::tm::syscalls::query_information_resource_manager, ZwQueryInformationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *mut u8 => UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetInformationResourceManager => crate::tm::syscalls::set_information_resource_manager, ZwSetInformationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *const u8 => UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    req_scalar Implemented, NtRecoverResourceManager => crate::tm::syscalls::recover_resource_manager, ZwRecoverResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
    );
    req Implemented, NtGetNotificationResourceManager => crate::tm::syscalls::get_notification_resource_manager, ZwGetNotificationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        transaction_notification: *mut u8 => UserOutBuf<'_>[notification_length as usize],
        notification_length: u32,
        timeout: *const i64 => UserIn<'_, i64>,
        return_length: *mut u32 => UserOut<'_, u32>,
        async_flag: u32,
        async_context: usize,
    );
    req Implemented, NtCreateTransaction => crate::tm::syscalls::create_transaction, ZwCreateTransaction(
        tx_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        uow: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        tm_handle: nk_ntabi::ob::Handle,
        create_options: u32,
        isolation_level: u32,
        isolation_flags: u32,
        timeout: *const i64 => UserIn<'_, i64>,
        description: *const UNICODE_STRING => UserIn<'_, UNICODE_STRING>,
    );
    req Implemented, NtOpenTransaction => crate::tm::syscalls::open_transaction, ZwOpenTransaction(
        tx_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        uow: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        tm_handle: nk_ntabi::ob::Handle,
    );
    req_scalar Implemented, NtCommitTransaction => crate::tm::syscalls::commit_transaction, ZwCommitTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        wait: u8,
    );
    req_scalar Implemented, NtRollbackTransaction => crate::tm::syscalls::rollback_transaction, ZwRollbackTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        wait: u8,
    );
    req Partial, NtCreateRegistryTransaction => crate::tm::syscalls::create_registry_transaction, ZwCreateRegistryTransaction(
        tx_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
    );
    req Partial, NtOpenRegistryTransaction => crate::tm::syscalls::open_registry_transaction, ZwOpenRegistryTransaction(
        tx_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req_scalar Partial, NtCommitRegistryTransaction => crate::tm::syscalls::commit_registry_transaction, ZwCommitRegistryTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        flags: u32,
    );
    req_scalar Partial, NtRollbackRegistryTransaction => crate::tm::syscalls::rollback_registry_transaction, ZwRollbackRegistryTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        flags: u32,
    );
    req Implemented, NtQueryInformationTransaction => crate::tm::syscalls::query_information_transaction, ZwQueryInformationTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *mut u8 => UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetInformationTransaction => crate::tm::syscalls::set_information_transaction, ZwSetInformationTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *const u8 => UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    req Implemented, NtEnumerateTransactionObject => crate::tm::syscalls::enumerate_transaction_object, ZwEnumerateTransactionObject(
        root_object_handle: nk_ntabi::ob::Handle,
        query_type: u32,
        object_cursor: *mut u8 => UserOutBuf<'_>[cursor_length as usize],
        cursor_length: u32,
        return_length: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtFreezeTransactions => crate::tm::syscalls::freeze_transactions_svc, ZwFreezeTransactions(
        freeze_timeout: *const i64 => UserIn<'_, i64>,
        thaw_timeout: *const i64 => UserIn<'_, i64>,
    );
    req_scalar Implemented, NtThawTransactions => crate::tm::syscalls::thaw_transactions, ZwThawTransactions();
    req Implemented, NtCreateEnlistment => crate::tm::syscalls::create_enlistment, ZwCreateEnlistment(
        en_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        rm_handle: nk_ntabi::ob::Handle,
        tx_handle: nk_ntabi::ob::Handle,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
        notification_mask: u32,
        enlistment_key: *mut c_void => UserVa,
    );
    req Implemented, NtOpenEnlistment => crate::tm::syscalls::open_enlistment, ZwOpenEnlistment(
        en_handle: *mut nk_ntabi::ob::Handle => UserOut<'_, Handle>,
        desired_access: u32,
        rm_handle: nk_ntabi::ob::Handle,
        en_guid: *const nk_ntabi::etw::GUID => UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: *const OBJECT_ATTRIBUTES => UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    req Implemented, NtQueryInformationEnlistment => crate::tm::syscalls::query_information_enlistment, ZwQueryInformationEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *mut u8 => UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: *mut u32 => UserOut<'_, u32>,
    );
    req Implemented, NtSetInformationEnlistment => crate::tm::syscalls::set_information_enlistment, ZwSetInformationEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: *const u8 => UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    req Implemented, NtPrePrepareComplete => crate::tm::syscalls::pre_prepare_complete, ZwPrePrepareComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtPrepareComplete => crate::tm::syscalls::prepare_complete, ZwPrepareComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtCommitComplete => crate::tm::syscalls::commit_complete, ZwCommitComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtRollbackComplete => crate::tm::syscalls::rollback_complete, ZwRollbackComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtRollbackEnlistment => crate::tm::syscalls::rollback_enlistment, ZwRollbackEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtReadOnlyEnlistment => crate::tm::syscalls::read_only_enlistment, ZwReadOnlyEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtRecoverEnlistment => crate::tm::syscalls::recover_enlistment, ZwRecoverEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        enlistment_key: *mut c_void => UserVa,
    );
    req Implemented, NtSinglePhaseReject => crate::tm::syscalls::single_phase_reject, ZwSinglePhaseReject(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtPrePrepareEnlistment => crate::tm::syscalls::pre_prepare_enlistment, ZwPrePrepareEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtPrepareEnlistment => crate::tm::syscalls::prepare_enlistment, ZwPrepareEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
    req Implemented, NtCommitEnlistment => crate::tm::syscalls::commit_enlistment, ZwCommitEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: *const i64 => UserIn<'_, i64>,
    );
}

/// Print the SSDT service table for the ledger: `NK-SVC-TOTAL <count>` and
/// `NK-SVC <number> <name> <state>` for every registered service.
pub fn print_all() {
    crate::kd::print_serial(format_args!("NK-SVC-TOTAL {SERVICE_COUNT}\n"));
    for (num, slot) in HANDLERS.iter().enumerate() {
        if let Some(slot) = slot {
            crate::kd::print_serial(format_args!(
                "NK-SVC {num} {} {}\n",
                SERVICE_META[num].name,
                slot.state.name()
            ));
        }
    }
}

/// Metadata for NT service `index` (`0..SERVICE_COUNT`), if in range.
#[allow(dead_code)]
pub fn meta(index: u32) -> Option<&'static ServiceMeta> {
    SERVICE_META.get(index as usize)
}

/// Whether NT service `index` has a registered handler in `HANDLERS`.
#[cfg(feature = "selftest")]
pub fn is_registered(index: u32) -> bool {
    HANDLERS.get(index as usize).is_some_and(Option::is_some)
}

/// Dispatch NT service `index` with raw 64-bit argument slots.
///
/// - `index >= SERVICE_COUNT` returns `STATUS_INVALID_SYSTEM_SERVICE`.
/// - For `PreviousMode == UserMode` (unless `strict-svc=on`), an unimplemented
///   service within range logs the call and returns `STATUS_NOT_IMPLEMENTED`
///   (mirroring Windows, `SEC-3`).
/// - For `PreviousMode == KernelMode` (or `strict-svc=on`), an unimplemented
///   service bugchecks naming the service.
///
/// # Safety
/// `args` must satisfy the contract of the invoked service for the current
/// thread's `PreviousMode`.
pub unsafe fn dispatch(index: u32, args: &[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS {
    let Some(entry) = SERVICE_META.get(index as usize) else {
        return STATUS_INVALID_SYSTEM_SERVICE;
    };
    let Some(slot) = HANDLERS[index as usize] else {
        if capture::is_user(crate::ke::thread::ExGetPreviousMode()) && !kd::strict_svc() {
            let pid = crate::ps::process::PsGetCurrentProcessId().addr();
            kprintln!(
                "svc: pid={pid} unimplemented user service {} (#{:#x}) -> STATUS_NOT_IMPLEMENTED",
                entry.name,
                index
            );
            return nk_ntabi::status::STATUS_NOT_IMPLEMENTED;
        }
        kd::bugcheck(format_args!(
            "{}: NK does not implement this service (#{:#x}, args {:#x}, {:#x}, {:#x}, {:#x})",
            entry.name, index, args[0], args[1], args[2], args[3]
        ))
    };
    // SAFETY: per caller contract.
    let status = unsafe { (slot.trampoline)(args) };
    if kd::trace_miss()
        && status < 0
        && !matches!(
            status,
            nk_ntabi::status::STATUS_BUFFER_TOO_SMALL
                | nk_ntabi::status::STATUS_BUFFER_OVERFLOW
                | nk_ntabi::status::STATUS_INFO_LENGTH_MISMATCH
                | nk_ntabi::status::STATUS_NO_MORE_ENTRIES
                | nk_ntabi::status::STATUS_END_OF_FILE
                | nk_ntabi::status::STATUS_MORE_ENTRIES
        )
        && status != (0xC000_0353u32 as i32)
    {
        let pid = crate::ps::process::PsGetCurrentProcessId().addr();
        kprintln!(
            "svc-miss: pid={pid} {}({:#x},{:#x},{:#x}) -> {status:#x}",
            entry.name,
            args[0],
            args[1],
            args[2]
        );
    }
    status
}

#[cfg(feature = "selftest")]
/// Exercise `ExGetPreviousMode`, `PreviousModeGuard`, `Zw*` thunk mode
/// switching, and out-of-range SSDT dispatch.
pub fn self_test() -> Result<(), &'static str> {
    use crate::ke::thread::ExGetPreviousMode;
    use crate::testhooks::PreviousModeGuard;
    use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
    use nk_ntabi::status::STATUS_INVALID_HANDLE;

    if ExGetPreviousMode() != KERNEL_MODE {
        return Err("kernel thread PreviousMode did not start as KernelMode");
    }
    {
        let _u = PreviousModeGuard::enter(USER_MODE);
        if ExGetPreviousMode() != USER_MODE {
            return Err("PreviousModeGuard::enter(UserMode) did not switch mode");
        }
        // Calling a Zw* thunk from UserMode must enter Nt* with KernelMode and
        // restore UserMode on return.
        let status = zw::ZwClose(nk_ntabi::ob::Handle::from_usize(0x7FFC));
        if status != STATUS_INVALID_HANDLE {
            return Err("ZwClose on an invalid handle did not return STATUS_INVALID_HANDLE");
        }
        if ExGetPreviousMode() != USER_MODE {
            return Err("ZwClose did not restore PreviousMode on return");
        }
    }
    if ExGetPreviousMode() != KERNEL_MODE {
        return Err("PreviousModeGuard drop did not restore KernelMode");
    }
    let zeros = [0usize; MAX_SYSCALL_ARGS];
    // SAFETY: out-of-range index returns STATUS_INVALID_SYSTEM_SERVICE without
    // invoking any service handler.
    let oob = unsafe { dispatch(SERVICE_COUNT as u32, &zeros) };
    if oob != STATUS_INVALID_SYSTEM_SERVICE {
        return Err("out-of-range service index did not return STATUS_INVALID_SYSTEM_SERVICE");
    }
    capture::self_test()?;
    // Unified `ob::open_by_name` + `ob::check_access` on a boot device's default SD
    // (`\Device\RawDisk` exists on every boot on both x86-64 and arm64).
    {
        let path: alloc::vec::Vec<u16> = "\\Device\\RawDisk".encode_utf16().collect();
        let (dev, _) = crate::ob::lookup(None, &path)
            .map_err(|_| "\\Device\\RawDisk was not found in the namespace")?;
        // SAFETY: `dev` holds a reference to `\Device\RawDisk`.
        let allowed = unsafe { crate::ob::check_access(dev.body(), 0x8000_0000, USER_MODE, false) };
        if allowed != Ok(nk_ntabi::io::FILE_GENERIC_MAPPING.GenericRead) {
            return Err("SYSTEM user-mode check on default device SD did not grant GENERIC_READ");
        }
        // Impersonate anonymous token: not in SYSTEM/Admins/World, so denied.
        let current = nk_ntabi::ob::Handle::CURRENT_THREAD;
        if crate::se::impersonate::ZwImpersonateAnonymousToken(current) != 0 {
            return Err("ZwImpersonateAnonymousToken failed");
        }
        // SAFETY: `dev` holds a reference to `\Device\RawDisk`.
        let denied = unsafe { crate::ob::check_access(dev.body(), 0x8000_0000, USER_MODE, false) };
        let null_tok = nk_ntabi::ob::Handle::NULL;
        // SAFETY: clearing impersonation token on current thread.
        let _ = unsafe {
            crate::ps::ZwSetInformationThread(
                current,
                5, // ThreadImpersonationToken
                (&raw const null_tok).cast(),
                size_of::<nk_ntabi::ob::Handle>() as u32,
            )
        };
        if denied != Err(nk_ntabi::status::STATUS_ACCESS_DENIED) {
            return Err("anonymous user-mode check on default device SD was not denied");
        }
        // `MAXIMUM_ALLOWED` on an object without a security descriptor (such as
        // `\REGISTRY`) and in `KernelMode` must resolve to the type's `GenericAll`
        // rather than leaving the `MAXIMUM_ALLOWED` bit unexpanded.
        let reg_path: alloc::vec::Vec<u16> = "\\REGISTRY".encode_utf16().collect();
        let (reg, _) = crate::ob::lookup(None, &reg_path)
            .map_err(|_| "\\REGISTRY was not found in the namespace")?;
        let expected_all = crate::ob::object::KEY_TYPE.generic_all();
        // SAFETY: `reg` holds a reference to `\REGISTRY`.
        let max_user = unsafe {
            crate::ob::check_access(reg.body(), nk_se::access::MAXIMUM_ALLOWED, USER_MODE, false)
        };
        // SAFETY: `reg` holds a reference to `\REGISTRY`.
        let max_kern = unsafe {
            crate::ob::check_access(
                reg.body(),
                nk_se::access::MAXIMUM_ALLOWED,
                KERNEL_MODE,
                false,
            )
        };
        if max_user != Ok(expected_all) || max_kern != Ok(expected_all) {
            return Err("MAXIMUM_ALLOWED did not resolve to KEY_TYPE GenericAll");
        }
        // Regression test for `ob::insert_named` refcount handling: creating
        // and closing named ALPC port, Job, and IoCompletion objects must not
        // double-dereference or trigger REFERENCE_BY_POINTER.
        let make_oa = |buf: &mut [u16], us: &mut UNICODE_STRING| -> OBJECT_ATTRIBUTES {
            let bytes = (buf.len() * 2) as u16;
            *us = UNICODE_STRING {
                Length: bytes,
                MaximumLength: bytes,
                Buffer: buf.as_mut_ptr(),
            };
            OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: core::ptr::from_mut(us),
                Attributes: 0x40, // OBJ_CASE_INSENSITIVE
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            }
        };
        let mut us = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        let mut port_name: alloc::vec::Vec<u16> =
            "\\BaseNamedObjects\\NkSvcAlpcRef".encode_utf16().collect();
        let oa = make_oa(&mut port_name, &mut us);
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid local `OBJECT_ATTRIBUTES` and output slot.
        if unsafe { zw::ZwAlpcCreatePort(&raw mut h, &raw const oa, core::ptr::null_mut()) } != 0
            || zw::ZwClose(h) != 0
        {
            return Err("named ALPC port create+close failed");
        }
        let mut job_name: alloc::vec::Vec<u16> =
            "\\BaseNamedObjects\\NkSvcJobRef".encode_utf16().collect();
        let oa = make_oa(&mut job_name, &mut us);
        let mut job_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid local `OBJECT_ATTRIBUTES` and output slot.
        if unsafe { zw::ZwCreateJobObject(&raw mut job_h, 0x001F_001F, &raw const oa) } != 0
            || zw::ZwClose(job_h) != 0
        {
            return Err("named Job object create+close failed");
        }
        let mut iocp_name: alloc::vec::Vec<u16> =
            "\\BaseNamedObjects\\NkSvcIocpRef".encode_utf16().collect();
        let oa = make_oa(&mut iocp_name, &mut us);
        h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid local `OBJECT_ATTRIBUTES` and output slot.
        if unsafe { zw::ZwCreateIoCompletion(&raw mut h, 0x001F_0003, &raw const oa, 0) } != 0
            || zw::ZwClose(h) != 0
        {
            return Err("named IoCompletion create+close failed");
        }
    }
    Ok(())
}
