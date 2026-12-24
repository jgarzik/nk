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

pub(crate) mod capture;
pub(crate) mod pod;
pub(crate) mod shadow;

use crate::debug;
use crate::export::State;
use crate::kcore::thread::with_kernel_previous_mode;
use capture::{
    BoundarySpec, CountedSpec, KernelOnlyPtr, PrivilegeSetSpec, ProcessParamsSpec, PsAttrListSpec,
    Requestor, TokenGroupsSpec, TokenPrivilegesSpec, Unsupported, UserContinueArg, UserCounted,
    UserCountedInOut, UserIn, UserInBuf, UserInOut, UserInOutBuf, UserMsgOut, UserOut, UserOutBuf,
    UserSelfDelimited, UserVa,
};
use core::ffi::c_void;
use nk_ntabi::alpc::{
    ALPC_CONTEXT_ATTR, ALPC_DATA_VIEW_ATTR, ALPC_MESSAGE_ATTRIBUTES, ALPC_PORT_ATTRIBUTES,
    ALPC_SECURITY_ATTR, PORT_MESSAGE, PORT_VIEW, REMOTE_PORT_VIEW,
};
use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
use nk_ntabi::ob::{GENERIC_MAPPING, Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::{
    NTSTATUS, NtError, STATUS_INVALID_PARAMETER, STATUS_INVALID_SYSTEM_SERVICE,
};

include!(concat!(env!("OUT_DIR"), "/svc_table.rs"));

/// Maximum total arguments of any Windows 10 19045.2006 NT system service
/// (4 register arguments + up to 13 stack arguments).
pub(crate) const MAX_SYSCALL_ARGS: usize = 17;

// Compile-time proof that every `services.tsv` row's `stack_args` fits inside
// the `[usize; MAX_SYSCALL_ARGS]` argument array copied at syscall entry.
const _: () = {
    assert!(
        4 + MAX_SERVICE_STACK_ARGS <= MAX_SYSCALL_ARGS,
        "services.tsv MAX_SERVICE_STACK_ARGS exceeds MAX_SYSCALL_ARGS - 4"
    );
    let mut i = 0;
    while i < SERVICE_COUNT {
        assert!(
            4 + (SERVICE_META[i].stack_args as usize) <= MAX_SYSCALL_ARGS,
            "services.tsv stack_args exceeds MAX_SYSCALL_ARGS - 4"
        );
        i += 1;
    }
};

/// Converts a raw 64-bit system-call argument slot into a scalar or [`Handle`]
/// parameter (raw pointers are intentionally NOT `FromSyscallArg` so
/// neither `safe` nor unwrapped `typed` services can receive a raw pointer).
trait FromSyscallArg: Copy {
    fn from_arg(raw: usize) -> Self;
}

/// Converts a raw 64-bit system-call argument slot into any C-ABI parameter
/// (including raw pointers) for `typed` / `usermode_only` boundary thunks only.
pub(crate) trait FromRawSlot: Copy {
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
/// scalar or [`Handle`], never a raw pointer.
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
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 32-bit syscall arguments in the low 32 bits of a register"
    )]
    fn from_arg(raw: usize) -> Self {
        raw as u32
    }
}

impl FromSyscallArg for i32 {
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 32-bit syscall arguments in the low 32 bits of a register"
    )]
    fn from_arg(raw: usize) -> Self {
        raw as i32
    }
}

impl FromSyscallArg for u16 {
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 16-bit syscall arguments in the low 16 bits of a register"
    )]
    fn from_arg(raw: usize) -> Self {
        raw as u16
    }
}

impl FromSyscallArg for i16 {
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 16-bit syscall arguments in the low 16 bits of a register"
    )]
    fn from_arg(raw: usize) -> Self {
        raw as i16
    }
}

impl FromSyscallArg for u8 {
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 8-bit syscall arguments in the low 8 bits of a register"
    )]
    fn from_arg(raw: usize) -> Self {
        raw as u8
    }
}

impl FromSyscallArg for i8 {
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT x64/arm64 ABI passes 8-bit syscall arguments in the low 8 bits of a register"
    )]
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

/// Dynamic (pointer-indirected) byte length specification for
/// `User*Buf[...]` parameters in `register_services!`.
enum DynLen {
    U32(*const u32),
    UsizeMul(*const usize, usize),
}

/// Resolves a `User*Buf[len]` expression into a byte length under `mode`.
///
/// Faults or arithmetic overflows while resolving dynamic lengths are returned
/// as `Err(NTSTATUS)` and deferred inside the `User*Buf` handle so they are
/// reported on buffer access without perturbing handle-before-buffer NT error
/// ordering.
trait BufLen {
    /// # Safety
    /// Any pointer carried by `self` satisfies the `mode` capture contract.
    unsafe fn resolve(self, mode: capture::PreviousMode) -> Result<usize, NtError>;
}

impl BufLen for usize {
    #[inline(always)]
    unsafe fn resolve(self, _mode: capture::PreviousMode) -> Result<usize, NtError> {
        Ok(self)
    }
}

impl BufLen for DynLen {
    #[inline(always)]
    unsafe fn resolve(self, mode: capture::PreviousMode) -> Result<usize, NtError> {
        match self {
            Self::U32(p) => {
                if p.is_null() {
                    Ok(0)
                } else {
                    // SAFETY: caller length pointer satisfies the `mode` capture contract.
                    unsafe { capture::read(p, mode) }.map(|v| v as usize)
                }
            }
            Self::UsizeMul(p, stride) => {
                if p.is_null() {
                    Ok(0)
                } else {
                    // SAFETY: caller length pointer satisfies the `mode` capture contract.
                    unsafe { capture::read(p, mode) }?
                        .checked_mul(stride)
                        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
                }
            }
        }
    }
}

/// Associates each high-level service parameter type (`UserIn<'_, T>`,
/// `UserOut<'_, T>`, `UserInBuf<'_>`, `UserVa`, scalars, `Handle`, ...) with
/// the single C-ABI raw slot type used by the generated `Nt*`/`Zw*` thunks.
pub(crate) trait SyscallSlot {
    type Raw: FromRawSlot;
}

/// Maps the target type of `UserOut`/`UserInOut` to its C-ABI pointer slot:
/// `*mut T` for ordinary types and `*mut *mut c_void` for `UserVa`.
pub(crate) trait OutSlot: Sized {
    type Raw: FromRawSlot;
    fn into_out_ptr(raw: Self::Raw) -> *mut Self;
}

macro_rules! impl_direct_out_slot {
    ($($T:ty),* $(,)?) => {
        $(
            impl OutSlot for $T {
                type Raw = *mut Self;
                #[inline(always)]
                fn into_out_ptr(raw: Self::Raw) -> *mut Self {
                    raw
                }
            }
        )*
    };
}

impl_direct_out_slot!(
    u8,
    u16,
    u32,
    i32,
    u64,
    i64,
    usize,
    Handle,
    IO_STATUS_BLOCK,
    UNICODE_STRING,
    PORT_MESSAGE,
    PORT_VIEW,
    REMOTE_PORT_VIEW,
    ALPC_MESSAGE_ATTRIBUTES,
    ALPC_DATA_VIEW_ATTR,
    ALPC_SECURITY_ATTR,
    ALPC_CONTEXT_ATTR,
    crate::process::create::PsCreateInfo,
    crate::arch::seh::Context,
);

impl OutSlot for UserVa {
    type Raw = *mut *mut c_void;
    #[inline(always)]
    fn into_out_ptr(raw: Self::Raw) -> *mut Self {
        raw.cast()
    }
}

impl<T: FromSyscallArg> SyscallSlot for T {
    type Raw = T;
}

impl<T> SyscallSlot for UserIn<'_, T> {
    type Raw = *const T;
}

impl<T: OutSlot> SyscallSlot for UserOut<'_, T> {
    type Raw = T::Raw;
}

impl<T: OutSlot> SyscallSlot for UserInOut<'_, T> {
    type Raw = T::Raw;
}

impl SyscallSlot for UserMsgOut<'_> {
    type Raw = *mut PORT_MESSAGE;
}

impl SyscallSlot for UserSelfDelimited<'_> {
    type Raw = *const c_void;
}

impl<S: CountedSpec> SyscallSlot for UserCounted<'_, S> {
    type Raw = *const c_void;
}

impl<S: CountedSpec> SyscallSlot for UserCountedInOut<'_, S> {
    type Raw = *mut c_void;
}

impl SyscallSlot for UserContinueArg<'_> {
    type Raw = *const c_void;
}

impl SyscallSlot for UserVa {
    type Raw = *mut c_void;
}

impl SyscallSlot for Unsupported {
    type Raw = *mut c_void;
}

impl<T> SyscallSlot for KernelOnlyPtr<T> {
    type Raw = *mut c_void;
}

impl SyscallSlot for UserInBuf<'_> {
    type Raw = *const c_void;
}

impl SyscallSlot for UserOutBuf<'_> {
    type Raw = *mut c_void;
}

impl SyscallSlot for UserInOutBuf<'_> {
    type Raw = *mut c_void;
}

/// Converts a single raw C-ABI parameter into its scoped `User*<'s>` wrapper or
/// scalar/handle value bound to `rq: &'s Requestor<'s>`.
trait SyscallArg<'s>: SyscallSlot + Sized {
    /// # Safety
    /// For `KernelMode`, `raw` satisfies the service's pointer contract.
    unsafe fn wrap(raw: Self::Raw, rq: &'s Requestor<'s>) -> Self;
}

impl<'s, T: FromSyscallArg> SyscallArg<'s> for T {
    #[inline(always)]
    unsafe fn wrap(raw: Self::Raw, _rq: &'s Requestor<'s>) -> Self {
        assert_scalar::<T>(raw)
    }
}

impl<'s, T> SyscallArg<'s> for UserIn<'s, T> {
    #[inline(always)]
    unsafe fn wrap(raw: *const T, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserIn::new(raw, rq) }
    }
}

impl<'s, T: OutSlot> SyscallArg<'s> for UserOut<'s, T> {
    #[inline(always)]
    unsafe fn wrap(raw: T::Raw, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract; `OutSlot` preserves layout.
        unsafe { UserOut::new(T::into_out_ptr(raw), rq) }
    }
}

impl<'s, T: OutSlot> SyscallArg<'s> for UserInOut<'s, T> {
    #[inline(always)]
    unsafe fn wrap(raw: T::Raw, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract; `OutSlot` preserves layout.
        unsafe { UserInOut::new(T::into_out_ptr(raw), rq) }
    }
}

impl<'s> SyscallArg<'s> for UserMsgOut<'s> {
    #[inline(always)]
    unsafe fn wrap(raw: *mut PORT_MESSAGE, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: caller's LPC/ALPC receive buffer satisfies the NT service contract
        // for variable-length `PORT_MESSAGE` output bounded by `BufferLength` or the
        // port's `MaxMessageLength`.
        unsafe { UserMsgOut::new(raw, rq) }
    }
}

impl<'s> SyscallArg<'s> for UserSelfDelimited<'s> {
    #[inline(always)]
    unsafe fn wrap(raw: *const c_void, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserSelfDelimited::new(raw.cast(), rq) }
    }
}

impl<'s, S: CountedSpec> SyscallArg<'s> for UserCounted<'s, S> {
    #[inline(always)]
    unsafe fn wrap(raw: *const c_void, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserCounted::from_raw(raw.cast(), rq) }
    }
}

impl<'s, S: CountedSpec> SyscallArg<'s> for UserCountedInOut<'s, S> {
    #[inline(always)]
    unsafe fn wrap(raw: *mut c_void, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract.
        unsafe { UserCountedInOut::from_raw(raw.cast(), rq) }
    }
}

impl<'s> SyscallArg<'s> for UserContinueArg<'s> {
    #[inline(always)]
    unsafe fn wrap(raw: *const c_void, rq: &'s Requestor<'s>) -> Self {
        match raw.addr() {
            0 => UserContinueArg::TestAlert(false),
            1 => UserContinueArg::TestAlert(true),
            // SAFETY: non-boolean `ContinueArgument` points to caller
            // `KCONTINUE_ARGUMENT` under `NtContinueEx`'s pointer contract.
            _ => UserContinueArg::Argument(unsafe { UserIn::new(raw.cast(), rq) }),
        }
    }
}

impl<'s> SyscallArg<'s> for UserVa {
    #[inline(always)]
    unsafe fn wrap(raw: *mut c_void, _rq: &'s Requestor<'s>) -> Self {
        UserVa::from_usize(raw.addr())
    }
}

impl<'s> SyscallArg<'s> for Unsupported {
    #[inline(always)]
    unsafe fn wrap(raw: *mut c_void, _rq: &'s Requestor<'s>) -> Self {
        Unsupported::from_present(!raw.is_null())
    }
}

impl<'s, T> SyscallArg<'s> for KernelOnlyPtr<T> {
    #[inline(always)]
    unsafe fn wrap(raw: *mut c_void, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: per the contract; cleared to null for `UserMode`.
        unsafe { KernelOnlyPtr::new(raw.cast(), rq.mode()) }
    }
}

/// Converts a raw C-ABI buffer pointer + byte length into a scoped, non-`Copy`
/// `User*Buf<'s>` handle bound to `rq: &'s Requestor<'s>`.
trait SyscallBufArg<'s>: SyscallSlot + Sized {
    /// # Safety
    /// For `KernelMode`, `raw` is null or valid for `len` bytes per the service contract.
    unsafe fn wrap_buf<L: BufLen>(raw: Self::Raw, len: L, rq: &'s Requestor<'s>) -> Self;
}

impl<'s> SyscallBufArg<'s> for UserInBuf<'s> {
    #[inline(always)]
    unsafe fn wrap_buf<L: BufLen>(raw: *const c_void, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: `len` pointer/value satisfies caller's `rq.mode()` preconditions.
        let resolved = unsafe { len.resolve(rq.mode()) };
        // SAFETY: `raw` is a caller buffer pointer scoped to `rq`.
        unsafe { UserInBuf::new_result(raw.cast(), resolved, rq) }
    }
}

impl<'s> SyscallBufArg<'s> for UserOutBuf<'s> {
    #[inline(always)]
    unsafe fn wrap_buf<L: BufLen>(raw: *mut c_void, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: `len` pointer/value satisfies caller's `rq.mode()` preconditions.
        let resolved = unsafe { len.resolve(rq.mode()) };
        // SAFETY: `raw` is a caller buffer pointer scoped to `rq`.
        unsafe { UserOutBuf::new_result(raw.cast(), resolved, rq) }
    }
}

impl<'s> SyscallBufArg<'s> for UserInOutBuf<'s> {
    #[inline(always)]
    unsafe fn wrap_buf<L: BufLen>(raw: *mut c_void, len: L, rq: &'s Requestor<'s>) -> Self {
        // SAFETY: `len` pointer/value satisfies caller's `rq.mode()` preconditions.
        let resolved = unsafe { len.resolve(rq.mode()) };
        // SAFETY: `raw` is a caller buffer pointer scoped to `rq`.
        unsafe { UserInOutBuf::new_result(raw.cast(), resolved, rq) }
    }
}

/// A registered system-service dispatch entry.
#[derive(Clone, Copy)]
pub(crate) struct ServiceSlot {
    pub trampoline: unsafe fn(&[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS,
    pub state: State,
}

/// Compile-time helper verifying that `argc` matches both `SERVICE_META[number].argc`
/// (exact parameter count for all registered services, including `0..=4`) and
/// `SERVICE_META[number].stack_args`.
const fn check_arity(number: u16, argc: usize) {
    let meta = SERVICE_META[number as usize];
    let Some(expected_argc) = meta.argc else {
        panic!("registered service must declare exact argc in services.tsv");
    };
    assert!(
        argc == expected_argc as usize,
        "service parameter count does not match services.tsv argc"
    );
    assert!(
        argc.saturating_sub(4) == meta.stack_args as usize,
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

/// Count tokens in a comma-separated list of `ident: ty [len]`.
macro_rules! count_args {
    () => { 0usize };
    ($head:ident : $hty:ty $([$hlen:expr])? $(, $tail:ident : $tty:ty $([$tlen:expr])?)*) => {
        1usize + count_args!($($tail : $tty $([$tlen])?),*)
    };
}

/// Convert a raw C-ABI parameter into its scoped `User*<'s>` wrapper bound to
/// `&$rq` (`Requestor`), evaluating buffer `[len]` expressions outside `unsafe`.
macro_rules! wrap_syscall_arg {
    ($arg:ident, $ty:ty, $rq:ident) => {{
        // SAFETY: caller satisfies the NT system-service contract for `PreviousMode`.
        unsafe { <$ty as SyscallArg>::wrap($arg, &$rq) }
    }};
    ($arg:ident, $ty:ty [$len:expr], $rq:ident) => {{
        let __len = $len;
        // SAFETY: caller satisfies the NT system-service contract for `PreviousMode`.
        unsafe { <$ty as SyscallBufArg>::wrap_buf($arg, __len, &$rq) }
    }};
}

/// Invoke a `safe`, `typed`, or `usermode_only` `Nt*` handler with sequentially indexed raw args.
macro_rules! call_from_args {
    (@step safe, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        super::nt_raw::$nt($($acc),*)
    };
    (@step typed, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*)) => {
        // SAFETY: caller guarantees `args` matches the NT service contract.
        unsafe { super::nt_raw::$nt($($acc),*) }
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
    (@step typed, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*), $name:ident : $ty:ty $([$len:expr])? $(, $rest_n:ident : $rest_t:ty $([$rest_l:expr])?)*) => {
        call_from_args!(
            @step typed,
            $nt,
            $func,
            $args,
            $idx + 1usize,
            ($($acc,)* <<$ty as SyscallSlot>::Raw as FromRawSlot>::from_slot($args[$idx]),)
            $(, $rest_n : $rest_t $([$rest_l])?)*
        )
    };
    (@step usermode_only, $nt:ident, $func:path, $args:ident, $idx:expr, ($($acc:expr,)*), $name:ident : $ty:ty $(, $rest_n:ident : $rest_t:ty)*) => {
        call_from_args!(
            @step usermode_only,
            $nt,
            $func,
            $args,
            $idx + 1usize,
            ($($acc,)* <$ty as FromRawSlot>::from_slot($args[$idx]),)
            $(, $rest_n : $rest_t)*
        )
    };
}

/// Generate a C ABI `Nt*` boundary thunk inside `svc::nt` for `safe` / `typed` services.
macro_rules! define_nt_fn {
    (usermode_only, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $([$len:expr])?),* $(,)?)) => {};
    (safe, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty),* $(,)?)) => {
        #[doc = concat!("C ABI `", stringify!($nt), "` boundary thunk: arms SMAP/PAN, mints a scoped `Requestor`, and delegates to the safe `NtResult` Rust implementation.")]
        #[allow(clippy::too_many_arguments)]
        pub(crate) extern "C" fn $nt($($arg: $ty),*) -> NTSTATUS {
            let smap = crate::arch::smap_enter();
            let rq = Requestor::from_current_thread();
            let st = match $impl_path(&rq, $($arg),*) {
                Ok(st) => nk_ntabi::status::NtSuccess::as_raw(st),
                Err(st) => nk_ntabi::status::NtError::as_raw(st),
            };
            crate::arch::smap_exit(smap);
            st
        }
    };
    (typed, $nt:ident, $impl_path:path, ($($arg:ident : $ty:ty $([$len:expr])?),* $(,)?)) => {
        #[doc = concat!("C ABI `", stringify!($nt), "` boundary thunk: arms SMAP/PAN, mints a scoped `Requestor`, wraps raw caller pointers into non-`Copy` `User*` handles, and delegates to the safe `NtResult` Rust implementation.\n\n# Safety\nPointer parameters must satisfy `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub(crate) unsafe extern "C" fn $nt($($arg: <$ty as SyscallSlot>::Raw),*) -> NTSTATUS {
            let smap = crate::arch::smap_enter();
            let rq = Requestor::from_current_thread();
            let ($($arg,)*) = (
                $(wrap_syscall_arg!($arg, $ty $([$len])?, rq),)*
            );
            let st = match $impl_path(&rq, $($arg),*) {
                Ok(st) => nk_ntabi::status::NtSuccess::as_raw(st),
                Err(st) => nk_ntabi::status::NtError::as_raw(st),
            };
            crate::arch::smap_exit(smap);
            st
        }
    };
}

/// Under `trace=zw`, write a `zw-miss:` line for the `Zw*` service `name`
/// that a kernel-mode caller got `status` from, if `NT_SUCCESS` refuses
/// it: an error or a warning, which is what a driver takes for failure.
pub(crate) fn zw_failed(name: &str, status: NTSTATUS) {
    if !nk_ntabi::status::nt_success(status) && debug::trace_zw() {
        let pid = crate::process::process::current_pid();
        kprintln!("zw-miss: pid={pid} {name} -> {status:#x}");
    }
}

/// Generate a `Zw*` thunk for a `safe` or `typed` `Nt*` implementation.
/// Uses `with_kernel_previous_mode` (`ke::seh::drop_on_unwind`) so an SEH unwind
/// across a `Zw*` call always restores `KTHREAD.PreviousMode`.
macro_rules! define_zw_fn {
    (usermode_only, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $([$len:expr])?),* $(,)?)) => {};
    (safe, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: arms SMAP/PAN, sets `PreviousMode` to `KernelMode`, calls the `Nt*` boundary thunk behind an SEH undo guard, and restores `PreviousMode`.")]
        #[allow(clippy::too_many_arguments)]
        pub(crate) extern "C" fn $zw($($arg: $ty),*) -> NTSTATUS {
            let smap = crate::arch::smap_enter();
            // SAFETY: `Zw*` thunks are exported to drivers via PE EAT (or selftest harnesses).
            let st = unsafe { with_kernel_previous_mode(|| super::nt_raw::$nt($($arg),*)) };
            crate::arch::smap_exit(smap);
            super::zw_failed(stringify!($zw), st);
            st
        }
    };
    (typed, $nt:ident, $zw:ident, $impl_path:path, ($($arg:ident : $ty:ty $([$len:expr])?),* $(,)?)) => {
        #[doc = concat!("Kernel-mode `", stringify!($zw), "` thunk: arms SMAP/PAN, sets `PreviousMode` to `KernelMode`, calls the `Nt*` boundary thunk behind an SEH undo guard, and restores `PreviousMode`.\n\n# Safety\nPer the NT system-service contract for `", stringify!($zw), "`.")]
        #[allow(clippy::too_many_arguments)]
        pub(crate) unsafe extern "C" fn $zw($($arg: <$ty as SyscallSlot>::Raw),*) -> NTSTATUS {
            let smap = crate::arch::smap_enter();
            // SAFETY: caller satisfies the NT service contract; `PreviousMode` is `KernelMode`.
            let st = unsafe { with_kernel_previous_mode(|| super::nt_raw::$nt($($arg),*)) };
            crate::arch::smap_exit(smap);
            super::zw_failed(stringify!($zw), st);
            st
        }
    };
}

/// Emit a non-callable `*const ()` export-table constant for a generated thunk.
macro_rules! define_export_const {
    (usermode_only, $name:ident, $target:path) => {};
    ($safety:ident, $name:ident, $target:path) => {
        pub(crate) const $name: *const () = $target as *const ();
    };
}

/// Define all implemented system services from a single authoritative list.
macro_rules! register_services {
    (
        $(
            $safety:ident $state:ident, $nt:ident => $impl_path:path, $zw:ident($($arg:ident : $ty:ty $([$len:expr])?),* $(,)?);
        )*
    ) => {
        /// Generated C ABI `Nt*` boundary thunks (private to `svc`; exported via
        /// non-callable [`nt_export`] pointers in production).
        #[allow(dead_code)]
        mod nt_raw {
            use super::*;
            $(
                define_nt_fn!($safety, $nt, $impl_path, ($($arg : $ty $([$len])?),*));
            )*
        }

        /// Generated `Zw*` thunks (private to `svc`; exported via non-callable
        /// [`zw_export`] pointers in production so interior Rust code cannot
        /// call `Zw*` to forge `PreviousMode::Kernel`).
        #[allow(dead_code)]
        mod zw_raw {
            use super::*;
            $(
                define_zw_fn!($safety, $nt, $zw, $impl_path, ($($arg : $ty $([$len])?),*));
            )*
        }

        /// Non-callable `*const ()` export-table addresses for generated `Nt*` thunks.
        #[allow(dead_code, non_upper_case_globals)]
        pub(crate) mod nt_export {
            $(
                define_export_const!($safety, $nt, super::nt_raw::$nt);
            )*
        }

        /// Non-callable `*const ()` export-table addresses for generated `Zw*` thunks.
        #[allow(dead_code, non_upper_case_globals)]
        pub(crate) mod zw_export {
            $(
                define_export_const!($safety, $zw, super::zw_raw::$zw);
            )*
        }

        /// Callable `Nt*` boundary thunks for selftest harnesses only.
        #[cfg(feature = "selftest")]
        #[allow(dead_code)]
        pub(crate) mod nt {
            pub(crate) use super::nt_raw::*;
        }

        /// Callable `Zw*` driver-role thunks for selftest harnesses only.
        #[cfg(feature = "selftest")]
        #[allow(dead_code)]
        pub(crate) mod zw {
            pub(crate) use super::zw_raw::*;
        }

        mod trampolines {
            use super::*;
            $(
                /// # Safety
                /// Caller guarantees `args` satisfies the NT service contract.
                #[allow(unused_variables)]
                pub(super) unsafe fn $nt(args: &[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS {
                    const { check_arity(nr::$nt, count_args!($($arg : $ty $([$len])?),*)) };
                    call_from_args!(@step $safety, $nt, $impl_path, args, 0usize, () $(, $arg : $ty $([$len])?)*)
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
    typed Implemented, NtCreateKey => crate::registry::syscalls::create_key, ZwCreateKey(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        title_index: u32,
        class: UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        disposition: UserOut<'_, u32>,
    );
    safe Implemented, NtDeleteKey => crate::registry::syscalls::delete_key, ZwDeleteKey(
        key_handle: Handle,
    );
    safe Implemented, NtFlushKey => crate::registry::syscalls::flush_key, ZwFlushKey(
        key_handle: Handle,
    );
    safe Implemented, NtInitializeRegistry => crate::registry::syscalls::initialize_registry, ZwInitializeRegistry(
        boot_condition: u16,
    );
    typed Implemented, NtLoadKey => crate::registry::syscalls::load_key, ZwLoadKey(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtLoadKey2 => crate::registry::syscalls::load_key2, ZwLoadKey2(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    typed Implemented, NtLoadKeyEx => crate::registry::syscalls::load_key_ex, ZwLoadKeyEx(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
        trust_class_key: Handle,
        event: Handle,
        desired_access: u32,
        root_handle: UserOut<'_, Handle>,
        io_status: Unsupported,
    );
    typed Implemented, NtLoadKey3 => crate::registry::syscalls::load_key3, ZwLoadKey3(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        source_file: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
        load_parameters: Unsupported,
        load_parameter_count: u32,
        desired_access: u32,
        root_handle: UserOut<'_, Handle>,
        reserved: u32,
    );
    safe Implemented, NtSaveKey => crate::registry::syscalls::save_key, ZwSaveKey(
        key_handle: Handle,
        file_handle: Handle,
    );
    safe Implemented, NtSaveKeyEx => crate::registry::syscalls::save_key_ex, ZwSaveKeyEx(
        key_handle: Handle,
        file_handle: Handle,
        format: u32,
    );
    typed Implemented, NtUnloadKey => crate::registry::syscalls::unload_key, ZwUnloadKey(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtUnloadKey2 => crate::registry::syscalls::unload_key2, ZwUnloadKey2(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    typed Implemented, NtUnloadKeyEx => crate::registry::syscalls::unload_key_ex, ZwUnloadKeyEx(
        target_key: UserIn<'_, OBJECT_ATTRIBUTES>,
        event: Handle,
    );
    typed Implemented, NtDeleteValueKey => crate::registry::syscalls::delete_value_key, ZwDeleteValueKey(
        key_handle: Handle,
        value_name: UserIn<'_, UNICODE_STRING>,
    );
    typed Partial, NtNotifyChangeKey => crate::registry::syscalls::notify_change_key, ZwNotifyChangeKey(
        key_handle: Handle,
        event: Handle,
        work_item: KernelOnlyPtr<nk_ntabi::ex::WORK_QUEUE_ITEM>,
        queue: UserVa,
        status_block: UserOut<'_, IO_STATUS_BLOCK>,
        filter: u32,
        watch_tree: u8,
        buffer: UserOutBuf<'_>[buffer_size as usize],
        buffer_size: u32,
        asynchronous: u8,
    );
    typed Implemented, NtEnumerateKey => crate::registry::syscalls::enumerate_key, ZwEnumerateKey(
        key_handle: Handle,
        index: u32,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: UserOut<'_, u32>,
    );
    typed Implemented, NtEnumerateValueKey => crate::registry::syscalls::enumerate_value_key, ZwEnumerateValueKey(
        key_handle: Handle,
        index: u32,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: UserOut<'_, u32>,
    );
    typed Implemented, NtOpenKey => crate::registry::syscalls::open_key, ZwOpenKey(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtOpenKeyEx => crate::registry::syscalls::open_key_ex, ZwOpenKeyEx(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        open_options: u32,
    );
    typed Partial, NtOpenKeyTransacted => crate::registry::syscalls::open_key_transacted, ZwOpenKeyTransacted(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        transaction_handle: Handle,
    );
    typed Partial, NtOpenKeyTransactedEx => crate::registry::syscalls::open_key_transacted_ex, ZwOpenKeyTransactedEx(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        open_options: u32,
        transaction_handle: Handle,
    );
    typed Partial, NtCreateKeyTransacted => crate::registry::syscalls::create_key_transacted, ZwCreateKeyTransacted(
        key_handle: UserOut<'_, Handle>,
        desired_access: u32,
        attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        title_index: u32,
        class: UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        transaction_handle: Handle,
        disposition: UserOut<'_, u32>,
    );
    typed Implemented, NtQueryKey => crate::registry::syscalls::query_key, ZwQueryKey(
        key_handle: Handle,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQueryValueKey => crate::registry::syscalls::query_value_key, ZwQueryValueKey(
        key_handle: Handle,
        value_name: UserIn<'_, UNICODE_STRING>,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
        result_length: UserOut<'_, u32>,
    );
    typed Implemented, NtSetValueKey => crate::registry::syscalls::set_value_key, ZwSetValueKey(
        key_handle: Handle,
        value_name: UserIn<'_, UNICODE_STRING>,
        title_index: u32,
        kind: u32,
        data: UserInBuf<'_>[data_size as usize],
        data_size: u32,
    );

    // Executive (`kernel/ex`)
    typed Partial, NtQueryWnfStateData => crate::executive::syscalls::query_wnf_state_data, ZwQueryWnfStateData(
        state_name: UserIn<'_, u64>,
        type_id: UserInBuf<'_>[16],
        explicit_scope: UserVa,
        change_stamp: UserOut<'_, u32>,
        buffer: UserOutBuf<'_>[DynLen::U32(buffer_size)],
        buffer_size: UserOut<'_, u32>,
    );
    typed Partial, NtQueryWnfStateNameInformation => crate::executive::syscalls::query_wnf_state_name_information, ZwQueryWnfStateNameInformation(
        state_name: UserIn<'_, u64>,
        name_info_class: u32,
        explicit_scope: UserVa,
        info_buffer: UserOutBuf<'_>[info_buffer_size as usize],
        info_buffer_size: u32,
    );
    typed Implemented, NtQueryLicenseValue => crate::executive::syscalls::query_license_value, ZwQueryLicenseValue(
        name: UserIn<'_, UNICODE_STRING>,
        kind: UserOut<'_, u32>,
        data: UserOutBuf<'_>[data_size as usize],
        data_size: u32,
        result_size: UserOut<'_, u32>,
    );
    typed Partial, NtSetSystemInformation => crate::executive::syscalls::set_system_information, ZwSetSystemInformation(
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
    );
    typed Partial, NtQuerySystemInformation => crate::executive::syscalls::query_system_information, ZwQuerySystemInformation(
        class: u32,
        buffer: UserInOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtQuerySystemInformationEx => crate::executive::syscalls::query_system_information_ex, ZwQuerySystemInformationEx(
        class: u32,
        input: UserInBuf<'_>[input_length as usize],
        input_length: u32,
        output: UserOutBuf<'_>[output_length as usize],
        output_length: u32,
        return_length: UserOut<'_, u32>,
    );

    // I/O (`kernel/io`)
    typed Partial, NtCreateFile => crate::io::syscalls::create_file, ZwCreateFile(
        file_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        allocation_size: UserIn<'_, i64>,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: UserInBuf<'_>[ea_length as usize],
        ea_length: u32,
    );
    typed Partial, NtOpenFile => crate::io::syscalls::open_file, ZwOpenFile(
        file_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        share_access: u32,
        open_options: u32,
    );
    typed Partial, NtQueryAttributesFile => crate::io::syscalls::query_attributes_file, ZwQueryAttributesFile(
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        file_information: UserOutBuf<'_>[40],
    );
    typed Partial, NtReadFile => crate::io::syscalls::read_file, ZwReadFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        byte_offset: UserIn<'_, i64>,
        key: UserIn<'_, u32>,
    );
    typed Partial, NtWriteFile => crate::io::syscalls::write_file, ZwWriteFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserInBuf<'_>[length as usize],
        length: u32,
        byte_offset: UserIn<'_, i64>,
        key: UserIn<'_, u32>,
    );
    typed Implemented, NtQueryVolumeInformationFile => crate::io::syscalls::query_volume_information_file, ZwQueryVolumeInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        fs_information: UserOutBuf<'_>[length as usize],
        length: u32,
        fs_information_class: u32,
    );
    typed Implemented, NtDeviceIoControlFile => crate::io::syscalls::device_io_control_file, ZwDeviceIoControlFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        io_control_code: u32,
        input_buffer: UserInBuf<'_>[input_buffer_length as usize],
        input_buffer_length: u32,
        output_buffer: UserOutBuf<'_>[output_buffer_length as usize],
        output_buffer_length: u32,
    );
    typed Implemented, NtFsControlFile => crate::io::syscalls::fs_control_file, ZwFsControlFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        fs_control_code: u32,
        input_buffer: UserInBuf<'_>[input_buffer_length as usize],
        input_buffer_length: u32,
        output_buffer: UserOutBuf<'_>[output_buffer_length as usize],
        output_buffer_length: u32,
    );
    typed Implemented, NtQueryInformationFile => crate::io::syscalls::query_information_file, ZwQueryInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        file_information: UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
    );
    typed Implemented, NtSetInformationFile => crate::io::syscalls::set_information_file, ZwSetInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        file_information: UserInBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
    );
    typed Implemented, NtQueryDirectoryFile => crate::io::syscalls::query_directory_file, ZwQueryDirectoryFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        file_information: UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
        return_single_entry: u8,
        file_name: UserIn<'_, UNICODE_STRING>,
        restart_scan: u8,
    );
    typed Implemented, NtQueryDirectoryFileEx => crate::io::syscalls::query_directory_file_ex, ZwQueryDirectoryFileEx(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        file_information: UserOutBuf<'_>[length as usize],
        length: u32,
        file_information_class: u32,
        query_flags: u32,
        file_name: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtNotifyChangeDirectoryFile => crate::io::syscalls::notify_change_directory_file, ZwNotifyChangeDirectoryFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        completion_filter: u32,
        watch_tree: u8,
    );
    typed Implemented, NtNotifyChangeDirectoryFileEx => crate::io::syscalls::notify_change_directory_file_ex, ZwNotifyChangeDirectoryFileEx(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        completion_filter: u32,
        watch_tree: u8,
        directory_notify_information_class: u32,
    );
    typed Implemented, NtSetVolumeInformationFile => crate::io::syscalls::set_volume_information_file, ZwSetVolumeInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        fs_information: UserInBuf<'_>[length as usize],
        length: u32,
        fs_information_class: u32,
    );
    typed Implemented, NtQueryEaFile => crate::io::syscalls::query_ea_file, ZwQueryEaFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        ea_list: UserInBuf<'_>[ea_list_length as usize],
        ea_list_length: u32,
        ea_index: UserIn<'_, u32>,
        restart_scan: u8,
    );
    typed Implemented, NtSetEaFile => crate::io::syscalls::set_ea_file, ZwSetEaFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserInBuf<'_>[length as usize],
        length: u32,
    );
    typed Implemented, NtQueryQuotaInformationFile => crate::io::syscalls::query_quota_information_file, ZwQueryQuotaInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        sid_list: UserInBuf<'_>[sid_list_length as usize],
        sid_list_length: u32,
        start_sid: UserSelfDelimited<'_>,
        restart_scan: u8,
    );
    typed Implemented, NtSetQuotaInformationFile => crate::io::syscalls::set_quota_information_file, ZwSetQuotaInformationFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        buffer: UserInBuf<'_>[length as usize],
        length: u32,
    );
    typed Implemented, NtReadFileScatter => crate::io::syscalls::read_file_scatter, ZwReadFileScatter(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        segment_array: UserInBuf<'_>[((length as usize).div_ceil(4096)).saturating_mul(core::mem::size_of::<u64>())],
        length: u32,
        byte_offset: UserIn<'_, i64>,
        key: UserIn<'_, u32>,
    );
    typed Implemented, NtWriteFileGather => crate::io::syscalls::write_file_gather, ZwWriteFileGather(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        segment_array: UserInBuf<'_>[((length as usize).div_ceil(4096)).saturating_mul(core::mem::size_of::<u64>())],
        length: u32,
        byte_offset: UserIn<'_, i64>,
        key: UserIn<'_, u32>,
    );
    typed Implemented, NtFlushBuffersFile => crate::io::syscalls::flush_buffers_file, ZwFlushBuffersFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Partial, NtFlushBuffersFileEx => crate::io::syscalls::flush_buffers_file_ex, ZwFlushBuffersFileEx(
        file_handle: Handle,
        flags: u32,
        parameters: UserInBuf<'_>[parameters_size as usize],
        parameters_size: u32,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Implemented, NtQueryFullAttributesFile => crate::io::syscalls::query_full_attributes_file, ZwQueryFullAttributesFile(
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        file_information: UserOutBuf<'_>[56],
    );
    typed Implemented, NtDeleteFile => crate::io::syscalls::delete_file, ZwDeleteFile(
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtCancelIoFile => crate::io::syscalls::cancel_io_file, ZwCancelIoFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Implemented, NtCancelIoFileEx => crate::io::syscalls::cancel_io_file_ex, ZwCancelIoFileEx(
        file_handle: Handle,
        io_request_to_cancel: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Implemented, NtCancelSynchronousIoFile => crate::io::syscalls::cancel_synchronous_io_file, ZwCancelSynchronousIoFile(
        thread_handle: Handle,
        io_request_to_cancel: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Implemented, NtCreateNamedPipeFile => crate::io::syscalls::create_named_pipe_file, ZwCreateNamedPipeFile(
        file_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        named_pipe_type: u32,
        read_mode: u32,
        completion_mode: u32,
        maximum_instances: u32,
        inbound_quota: u32,
        outbound_quota: u32,
        default_timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtLockFile => crate::io::syscalls::lock_file, ZwLockFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: UserVa,
        apc_context: UserVa,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        byte_offset: UserIn<'_, i64>,
        length: UserIn<'_, i64>,
        key: u32,
        fail_immediately: u8,
        exclusive_lock: u8,
    );
    typed Implemented, NtUnlockFile => crate::io::syscalls::unlock_file, ZwUnlockFile(
        file_handle: Handle,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        byte_offset: UserIn<'_, i64>,
        length: UserIn<'_, i64>,
        key: u32,
    );
    typed Implemented, NtCreateIoCompletion => crate::io::syscalls::create_io_completion, ZwCreateIoCompletion(
        io_completion_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        number_of_concurrent_threads: u32,
    );
    typed Implemented, NtOpenIoCompletion => crate::io::syscalls::open_io_completion, ZwOpenIoCompletion(
        io_completion_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtSetIoCompletion => crate::io::syscalls::set_io_completion, ZwSetIoCompletion(
        io_completion_handle: Handle,
        key_context: UserVa,
        apc_context: UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
    );
    typed Partial, NtSetIoCompletionEx => crate::io::syscalls::set_io_completion_ex, ZwSetIoCompletionEx(
        io_completion_handle: Handle,
        io_completion_packet_handle: Handle,
        key_context: UserVa,
        apc_context: UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
    );
    typed Implemented, NtQueryIoCompletion => crate::io::syscalls::query_io_completion, ZwQueryIoCompletion(
        io_completion_handle: Handle,
        class: u32,
        information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtRemoveIoCompletion => crate::io::syscalls::remove_io_completion, ZwRemoveIoCompletion(
        io_completion_handle: Handle,
        key_context: UserOut<'_, UserVa>,
        apc_context: UserOut<'_, UserVa>,
        io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtRemoveIoCompletionEx => crate::io::syscalls::remove_io_completion_ex, ZwRemoveIoCompletionEx(
        io_completion_handle: Handle,
        io_completion_information: UserOutBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<crate::io::completion::FileIoCompletionInformation>())],
        count: u32,
        num_entries_removed: UserOut<'_, u32>,
        timeout: UserIn<'_, i64>,
        alertable: u8,
    );
    typed Implemented, NtCreateWaitCompletionPacket => crate::executive::syscalls::create_wait_completion_packet, ZwCreateWaitCompletionPacket(
        wcp_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtAssociateWaitCompletionPacket => crate::executive::syscalls::associate_wait_completion_packet, ZwAssociateWaitCompletionPacket(
        wcp_handle: Handle,
        iocp_handle: Handle,
        target_handle: Handle,
        key_context: UserVa,
        apc_context: UserVa,
        io_status: NTSTATUS,
        io_status_information: usize,
        already_signaled: UserOut<'_, u8>,
    );
    safe Implemented, NtCancelWaitCompletionPacket => crate::executive::syscalls::cancel_wait_completion_packet, ZwCancelWaitCompletionPacket(
        wcp_handle: Handle,
        remove_signaled_packet: u8,
    );
    typed Implemented, NtCreateTimer2 => crate::executive::syscalls::create_timer2, ZwCreateTimer2(
        timer_handle: UserOut<'_, Handle>,
        reserved1: UserVa,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        attributes: u32,
        desired_access: u32,
    );
    typed Implemented, NtSetTimer2 => crate::executive::syscalls::set_timer2, ZwSetTimer2(
        timer_handle: Handle,
        due_time: UserIn<'_, i64>,
        period: UserIn<'_, i64>,
        parameters: UserVa,
    );
    typed Implemented, NtCancelTimer2 => crate::executive::syscalls::cancel_timer2, ZwCancelTimer2(
        timer_handle: Handle,
        parameters: UserVa,
    );
    typed Partial, NtCreateWorkerFactory => crate::executive::syscalls::create_worker_factory, ZwCreateWorkerFactory(
        wf_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        iocp_handle: Handle,
        process_handle: Handle,
        start_routine: UserVa,
        start_param: UserVa,
        max_thread_count: u32,
        stack_reserve: usize,
        stack_commit: usize,
    );
    typed Partial, NtQueryInformationWorkerFactory => crate::executive::syscalls::query_information_worker_factory, ZwQueryInformationWorkerFactory(
        wf_handle: Handle,
        class: u32,
        information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtSetInformationWorkerFactory => crate::executive::syscalls::set_information_worker_factory, ZwSetInformationWorkerFactory(
        wf_handle: Handle,
        class: u32,
        information: UserInBuf<'_>[length as usize],
        length: u32,
    );
    safe Partial, NtReleaseWorkerFactoryWorker => crate::executive::syscalls::release_worker_factory_worker, ZwReleaseWorkerFactoryWorker(
        wf_handle: Handle,
    );
    safe Partial, NtWorkerFactoryWorkerReady => crate::executive::syscalls::worker_factory_worker_ready, ZwWorkerFactoryWorkerReady(
        wf_handle: Handle,
    );
    typed Partial, NtWaitForWorkViaWorkerFactory => crate::executive::syscalls::wait_for_work_via_worker_factory, ZwWaitForWorkViaWorkerFactory(
        wf_handle: Handle,
        mini_packets: UserOutBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<crate::io::completion::FileIoCompletionInformation>())],
        count: u32,
        packets_returned: UserOut<'_, u32>,
        deferred_work: UserInBuf<'_>[24],
    );
    typed Partial, NtShutdownWorkerFactory => crate::executive::syscalls::shutdown_worker_factory, ZwShutdownWorkerFactory(
        wf_handle: Handle,
        pending_worker_count: UserOut<'_, u32>,
    );
    typed Partial, NtLoadDriver => crate::io::syscalls::load_driver, ZwLoadDriver(
        driver_service_name: UserIn<'_, UNICODE_STRING>,
    );
    typed Partial, NtUnloadDriver => crate::io::syscalls::unload_driver, ZwUnloadDriver(
        driver_service_name: UserIn<'_, UNICODE_STRING>,
    );

    // Memory (`kernel/mm`)
    typed Implemented, NtAllocateVirtualMemory => crate::memory::syscalls::allocate_virtual_memory, ZwAllocateVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        zero_bits: usize,
        region_size: UserInOut<'_, usize>,
        allocation_type: u32,
        protect: u32,
    );
    typed Partial, NtAllocateVirtualMemoryEx => crate::memory::syscalls::allocate_virtual_memory_ex, ZwAllocateVirtualMemoryEx(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        allocation_type: u32,
        page_protection: u32,
        extended_parameters: UserInBuf<'_>[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    typed Implemented, NtFreeVirtualMemory => crate::memory::syscalls::free_virtual_memory, ZwFreeVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        free_type: u32,
    );
    typed Implemented, NtProtectVirtualMemory => crate::memory::syscalls::protect_virtual_memory, ZwProtectVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        new_protect: u32,
        old_protect: UserOut<'_, u32>,
    );
    typed Partial, NtQueryVirtualMemory => crate::memory::syscalls::query_virtual_memory, ZwQueryVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        memory_information_class: u32,
        memory_information: UserInOutBuf<'_>[memory_information_length],
        memory_information_length: usize,
        return_length: UserOut<'_, usize>,
    );
    typed Partial, NtSetInformationVirtualMemory => crate::memory::syscalls::set_information_virtual_memory, ZwSetInformationVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        vm_information_class: u32,
        number_of_entries: usize,
        virtual_addresses: UserIn<'_, nk_ntabi::mm::MEMORY_RANGE_ENTRY>,
        vm_information: UserInBuf<'_>[vm_information_length],
        vm_information_length: usize,
    );
    typed Implemented, NtReadVirtualMemory => crate::memory::syscalls::read_virtual_memory, ZwReadVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        buffer: UserOutBuf<'_>[number_of_bytes_to_read],
        number_of_bytes_to_read: usize,
        number_of_bytes_read: UserOut<'_, usize>,
    );
    typed Implemented, NtWriteVirtualMemory => crate::memory::syscalls::write_virtual_memory, ZwWriteVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        buffer: UserInBuf<'_>[number_of_bytes_to_write],
        number_of_bytes_to_write: usize,
        number_of_bytes_written: UserOut<'_, usize>,
    );
    typed Partial, NtCreateSection => crate::memory::syscalls::create_section, ZwCreateSection(
        section_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        maximum_size: UserIn<'_, i64>,
        section_page_protection: u32,
        allocation_attributes: u32,
        file_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtOpenSection => crate::memory::syscalls::open_section, ZwOpenSection(
        section_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQuerySection => crate::memory::syscalls::query_section, ZwQuerySection(
        section_handle: nk_ntabi::ob::Handle,
        section_information_class: u32,
        section_information: UserOutBuf<'_>[section_information_length],
        section_information_length: usize,
        return_length: UserOut<'_, usize>,
    );
    typed Partial, NtMapViewOfSection => crate::memory::syscalls::map_view_of_section, ZwMapViewOfSection(
        section_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        zero_bits: usize,
        commit_size: usize,
        section_offset: UserInOut<'_, i64>,
        view_size: UserInOut<'_, usize>,
        inherit_disposition: u32,
        allocation_type: u32,
        win32_protect: u32,
    );
    typed Implemented, NtUnmapViewOfSection => crate::memory::syscalls::unmap_view_of_section, ZwUnmapViewOfSection(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
    );
    typed Implemented, NtUnmapViewOfSectionEx => crate::memory::syscalls::unmap_view_of_section_ex, ZwUnmapViewOfSectionEx(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        flags: u32,
    );
    typed Implemented, NtFlushVirtualMemory => crate::memory::syscalls::flush_virtual_memory, ZwFlushVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        io_status: UserOut<'_, IO_STATUS_BLOCK>,
    );
    typed Implemented, NtAreMappedFilesTheSame => crate::memory::syscalls::are_mapped_files_the_same, ZwAreMappedFilesTheSame(
        file1_mapped_as_an_image: UserVa,
        file2_mapped_as_file: UserVa,
    );
    typed Implemented, NtExtendSection => crate::memory::syscalls::extend_section, ZwExtendSection(
        section_handle: nk_ntabi::ob::Handle,
        new_section_size: UserInOut<'_, i64>,
    );

    // Object manager (`kernel/ob`)
    typed Partial, NtCreateEvent => crate::object::syscalls::create_event, ZwCreateEvent(
        event_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        event_type: u32,
        initial_state: u8,
    );
    typed Implemented, NtOpenEvent => crate::object::syscalls::open_event, ZwOpenEvent(
        event_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtSetEvent => crate::object::syscalls::set_event, ZwSetEvent(
        event_handle: Handle,
        previous_state: UserOut<'_, i32>,
    );
    safe Implemented, NtSetEventBoostPriority => crate::object::syscalls::set_event_boost_priority, ZwSetEventBoostPriority(
        event_handle: Handle,
    );
    typed Implemented, NtResetEvent => crate::object::syscalls::reset_event, ZwResetEvent(
        event_handle: Handle,
        previous_state: UserOut<'_, i32>,
    );
    safe Implemented, NtClearEvent => crate::object::syscalls::clear_event, ZwClearEvent(
        event_handle: Handle,
    );
    typed Partial, NtWaitForSingleObject => crate::object::syscalls::wait_for_single_object, ZwWaitForSingleObject(
        handle: Handle,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtWaitForMultipleObjects => crate::object::syscalls::wait_for_multiple_objects, ZwWaitForMultipleObjects(
        count: u32,
        handles: UserInBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<Handle>())],
        wait_type: u32,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtWaitForMultipleObjects32 => crate::object::syscalls::wait_for_multiple_objects32, ZwWaitForMultipleObjects32(
        count: u32,
        handles: UserInBuf<'_>[(count as usize).saturating_mul(core::mem::size_of::<i32>())],
        wait_type: u32,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtCreateMutant => crate::object::syscalls::create_mutant, ZwCreateMutant(
        mutant_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        initial_owner: u8,
    );
    typed Implemented, NtOpenMutant => crate::object::syscalls::open_mutant, ZwOpenMutant(
        mutant_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtReleaseMutant => crate::object::syscalls::release_mutant, ZwReleaseMutant(
        mutant_handle: Handle,
        previous_count: UserOut<'_, i32>,
    );
    typed Implemented, NtCreateSemaphore => crate::object::syscalls::create_semaphore, ZwCreateSemaphore(
        semaphore_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        initial_count: i32,
        maximum_count: i32,
    );
    typed Implemented, NtOpenSemaphore => crate::object::syscalls::open_semaphore, ZwOpenSemaphore(
        semaphore_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtReleaseSemaphore => crate::object::syscalls::release_semaphore, ZwReleaseSemaphore(
        semaphore_handle: Handle,
        release_count: i32,
        previous_count: UserOut<'_, i32>,
    );
    typed Partial, NtCreateDirectoryObject => crate::object::syscalls::create_directory_object, ZwCreateDirectoryObject(
        directory_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtOpenDirectoryObject => crate::object::syscalls::open_directory_object, ZwOpenDirectoryObject(
        directory_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQueryDirectoryObject => crate::object::syscalls::query_directory_object, ZwQueryDirectoryObject(
        directory_handle: Handle,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        return_single_entry: u8,
        restart_scan: u8,
        context: UserInOut<'_, u32>,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtCreatePrivateNamespace => crate::object::syscalls::create_private_namespace, ZwCreatePrivateNamespace(
        namespace_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        boundary_descriptor: UserCounted<'_, BoundarySpec>,
    );
    typed Implemented, NtOpenPrivateNamespace => crate::object::syscalls::open_private_namespace, ZwOpenPrivateNamespace(
        namespace_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        boundary_descriptor: UserCounted<'_, BoundarySpec>,
    );
    safe Implemented, NtDeletePrivateNamespace => crate::object::syscalls::delete_private_namespace, ZwDeletePrivateNamespace(
        namespace_handle: Handle,
    );
    typed Implemented, NtCreateSymbolicLinkObject => crate::object::syscalls::create_symbolic_link_object, ZwCreateSymbolicLinkObject(
        link_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        link_target: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtOpenSymbolicLinkObject => crate::object::syscalls::open_symbolic_link_object, ZwOpenSymbolicLinkObject(
        link_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQuerySymbolicLinkObject => crate::object::syscalls::query_symbolic_link_object, ZwQuerySymbolicLinkObject(
        link_handle: Handle,
        link_target: UserInOut<'_, UNICODE_STRING>,
        returned_length: UserOut<'_, u32>,
    );
    typed Partial, NtSetInformationSymbolicLink => crate::object::syscalls::set_information_symbolic_link, ZwSetInformationSymbolicLink(
        link_handle: Handle,
        link_information_class: u32,
        link_information: UserInBuf<'_>[link_information_length as usize],
        link_information_length: u32,
    );
    typed Partial, NtDuplicateObject => crate::object::syscalls::duplicate_object, ZwDuplicateObject(
        source_process_handle: Handle,
        source_handle: Handle,
        target_process_handle: Handle,
        target_handle: UserOut<'_, Handle>,
        desired_access: u32,
        handle_attributes: u32,
        options: u32,
    );
    typed Partial, NtQueryObject => crate::object::syscalls::query_object, ZwQueryObject(
        object_handle: Handle,
        class: u32,
        information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    safe Partial, NtMakeTemporaryObject => crate::object::syscalls::make_temporary_object, ZwMakeTemporaryObject(
        handle: Handle,
    );

    // Power (`kernel/po`)
    safe Partial, NtInitiatePowerAction => crate::power::syscalls::initiate_power_action, ZwInitiatePowerAction(
        action: i32,
        lightest_state: i32,
        flags: u32,
        asynchronous: u8,
    );
    typed Partial, NtPowerInformation => crate::power::syscalls::power_information, ZwPowerInformation(
        level: i32,
        input: UserInBuf<'_>[input_length as usize],
        input_length: u32,
        output: UserOutBuf<'_>[output_length as usize],
        output_length: u32,
    );

    // Process, thread, APC, exception & delay (`kernel/ps`, `kernel/ke`, `kernel/arch`)
    safe Implemented, NtAlertThread => crate::process::syscalls::alert_thread, ZwAlertThread(
        thread_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtAlertThreadByThreadId => crate::kcore::syscalls::alert_thread_by_thread_id, ZwAlertThreadByThreadId(
        thread_id: UserVa,
    );
    typed Implemented, NtWaitForAlertByThreadId => crate::kcore::syscalls::wait_for_alert_by_thread_id, ZwWaitForAlertByThreadId(
        address: UserVa,
        timeout: UserIn<'_, i64>,
    );
    safe Implemented, NtClose => crate::process::syscalls::close, ZwClose(
        handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtContinue => crate::arch::syscalls::continue_thread, ZwContinue(
        context_record: UserIn<'_, crate::arch::seh::Context>,
        test_alert: u8,
    );
    typed Implemented, NtContinueEx => crate::arch::syscalls::continue_ex, ZwContinueEx(
        context_record: UserIn<'_, crate::arch::seh::Context>,
        continue_argument: UserContinueArg<'_>,
    );
    typed Partial, NtCreateThreadEx => crate::process::syscalls::create_thread_ex, ZwCreateThreadEx(
        thread_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        process_handle: nk_ntabi::ob::Handle,
        start_routine: UserVa,
        argument: UserVa,
        create_flags: u32,
        zero_bits: usize,
        stack_size: usize,
        maximum_stack_size: usize,
        attribute_list: UserCounted<'_, PsAttrListSpec>,
    );
    typed Implemented, NtDelayExecution => crate::kcore::syscalls::delay_execution, ZwDelayExecution(
        alertable: u8,
        delay_interval: UserIn<'_, i64>,
    );
    typed Implemented, NtCreateKeyedEvent => crate::object::syscalls::create_keyed_event, ZwCreateKeyedEvent(
        event_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    typed Implemented, NtOpenKeyedEvent => crate::object::syscalls::open_keyed_event, ZwOpenKeyedEvent(
        event_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtWaitForKeyedEvent => crate::object::syscalls::wait_for_keyed_event, ZwWaitForKeyedEvent(
        event_handle: Handle,
        key: UserVa,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtReleaseKeyedEvent => crate::object::syscalls::release_keyed_event, ZwReleaseKeyedEvent(
        event_handle: Handle,
        key: UserVa,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtCreateDebugObject => crate::process::syscalls::create_debug_object, ZwCreateDebugObject(
        debug_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        flags: u32,
    );
    typed Implemented, NtSetInformationDebugObject => crate::process::syscalls::set_information_debug_object, ZwSetInformationDebugObject(
        debug_handle: Handle,
        class: u32,
        information: UserInBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtWaitForDebugEvent => crate::process::syscalls::wait_for_debug_event, ZwWaitForDebugEvent(
        debug_handle: Handle,
        alertable: u8,
        timeout: UserIn<'_, i64>,
        state_change: UserOutBuf<'_>[crate::process::debug::STATE_CHANGE_SIZE],
    );
    typed Implemented, NtDisplayString => crate::debug::syscalls::display_string, ZwDisplayString(
        string: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtDrawText => crate::debug::syscalls::draw_text, ZwDrawText(
        text: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtSetThreadExecutionState => crate::power::syscalls::set_thread_execution_state, ZwSetThreadExecutionState(
        new_flags: u32,
        previous_flags: UserOut<'_, u32>,
    );
    safe Partial, NtShutdownSystem => crate::executive::syscalls::shutdown_system, ZwShutdownSystem(
        action: u32,
    );
    typed Implemented, NtOpenProcess => crate::process::syscalls::open_process, ZwOpenProcess(
        process_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        client_id: UserIn<'_, nk_ntabi::user::CLIENT_ID>,
    );
    typed Implemented, NtOpenThread => crate::process::syscalls::open_thread, ZwOpenThread(
        thread_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        client_id: UserIn<'_, nk_ntabi::user::CLIENT_ID>,
    );
    typed Partial, NtQueryInformationProcess => crate::process::syscalls::query_information_process, ZwQueryInformationProcess(
        process_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtQueryInformationThread => crate::process::syscalls::query_information_thread, ZwQueryInformationThread(
        thread_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQueueApcThread => crate::kcore::syscalls::queue_apc_thread, ZwQueueApcThread(
        thread_handle: nk_ntabi::ob::Handle,
        apc_routine: UserVa,
        apc_arg1: UserVa,
        apc_arg2: UserVa,
        apc_arg3: UserVa,
    );
    typed Partial, NtQueueApcThreadEx => crate::kcore::syscalls::queue_apc_thread_ex, ZwQueueApcThreadEx(
        thread_handle: nk_ntabi::ob::Handle,
        reserve_handle: nk_ntabi::ob::Handle,
        apc_routine: UserVa,
        apc_arg1: UserVa,
        apc_arg2: UserVa,
        apc_arg3: UserVa,
    );
    typed Implemented, NtRaiseException => crate::arch::syscalls::raise_exception, ZwRaiseException(
        exception_record: UserIn<'_, nk_ntabi::seh::EXCEPTION_RECORD>,
        context_record: UserIn<'_, crate::arch::seh::Context>,
        first_chance: u8,
    );
    usermode_only Implemented, NtCallbackReturn => crate::arch::NtCallbackReturn, ZwCallbackReturn(
        output_buffer: *mut c_void,
        output_length: u32,
        status: NTSTATUS,
    );
    typed Implemented, NtResumeThread => crate::process::syscalls::resume_thread, ZwResumeThread(
        thread_handle: nk_ntabi::ob::Handle,
        previous_suspend_count: UserOut<'_, u32>,
    );
    typed Partial, NtSetInformationProcess => crate::process::syscalls::set_information_process, ZwSetInformationProcess(
        process_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: UserInOutBuf<'_>[length as usize],
        length: u32,
    );
    typed Partial, NtSetInformationThread => crate::process::syscalls::set_information_thread, ZwSetInformationThread(
        thread_handle: nk_ntabi::ob::Handle,
        class: u32,
        information: UserInBuf<'_>[length as usize],
        length: u32,
    );
    typed Implemented, NtSuspendThread => crate::process::syscalls::suspend_thread, ZwSuspendThread(
        thread_handle: nk_ntabi::ob::Handle,
        previous_suspend_count: UserOut<'_, u32>,
    );
    typed Implemented, NtAlertResumeThread => crate::process::syscalls::alert_resume_thread, ZwAlertResumeThread(
        thread_handle: nk_ntabi::ob::Handle,
        previous_suspend_count: UserOut<'_, u32>,
    );
    typed Implemented, NtSuspendProcess => crate::process::syscalls::suspend_process, ZwSuspendProcess(
        process_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtResumeProcess => crate::process::syscalls::resume_process, ZwResumeProcess(
        process_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtGetContextThread => crate::process::syscalls::get_context_thread, ZwGetContextThread(
        thread_handle: nk_ntabi::ob::Handle,
        thread_context: UserInOut<'_, crate::arch::seh::Context>,
    );
    typed Partial, NtSetContextThread => crate::process::syscalls::set_context_thread, ZwSetContextThread(
        thread_handle: nk_ntabi::ob::Handle,
        thread_context: UserIn<'_, crate::arch::seh::Context>,
    );
    safe Partial, NtTerminateProcess => crate::process::syscalls::terminate_process, ZwTerminateProcess(
        process_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    safe Partial, NtTerminateThread => crate::process::syscalls::terminate_thread, ZwTerminateThread(
        thread_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    safe Implemented, NtTestAlert => crate::kcore::syscalls::test_alert, ZwTestAlert();
    safe Implemented, NtYieldExecution => crate::kcore::syscalls::yield_execution, ZwYieldExecution();
    typed Implemented, NtQueryPerformanceCounter => crate::kcore::syscalls::query_performance_counter, ZwQueryPerformanceCounter(
        counter: UserOut<'_, i64>,
        frequency: UserOut<'_, i64>,
    );
    typed Implemented, NtQuerySystemTime => crate::kcore::syscalls::query_system_time, ZwQuerySystemTime(
        current_time: UserOut<'_, i64>,
    );
    typed Implemented, NtSetSystemTime => crate::kcore::syscalls::set_system_time, ZwSetSystemTime(
        system_time: UserIn<'_, i64>,
        previous_time: UserOut<'_, i64>,
    );
    typed Implemented, NtQueryDefaultLocale => crate::executive::syscalls::query_default_locale, ZwQueryDefaultLocale(
        user_profile: u8,
        default_locale_id: UserOut<'_, u32>,
    );
    typed Implemented, NtQueryDefaultUILanguage => crate::executive::syscalls::query_default_ui_language, ZwQueryDefaultUILanguage(
        language_id: UserOut<'_, u16>,
    );
    safe Implemented, NtSetDefaultLocale => crate::executive::syscalls::set_default_locale, ZwSetDefaultLocale(
        user_profile: u8,
        default_locale_id: u32,
    );
    safe Implemented, NtSetDefaultUILanguage => crate::executive::syscalls::set_default_ui_language, ZwSetDefaultUILanguage(
        language_id: u16,
    );
    safe Implemented, NtFlushInstallUILanguage => crate::executive::syscalls::flush_install_ui_language, ZwFlushInstallUILanguage(
        install_ui_language: u32,
        set_comitted_flag: u32,
    );
    typed Implemented, NtAllocateReserveObject => crate::object::syscalls::allocate_reserve_object, ZwAllocateReserveObject(
        memory_reserve_handle: UserOut<'_, Handle>,
        object_attributes: UserIn<'_, nk_ntabi::ob::OBJECT_ATTRIBUTES>,
        reserve_type: u32,
    );
    typed Implemented, NtSecureConnectPort => crate::alpc::syscalls::secure_connect_port, ZwSecureConnectPort(
        port_handle: UserOut<'_, Handle>,
        port_name: UserIn<'_, UNICODE_STRING>,
        security_qos: UserIn<'_, nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>,
        client_view: UserInOut<'_, nk_ntabi::alpc::PORT_VIEW>,
        required_server_sid: UserSelfDelimited<'_>,
        server_view: UserOut<'_, nk_ntabi::alpc::REMOTE_PORT_VIEW>,
        max_message_length: UserOut<'_, u32>,
        connection_information: UserInOutBuf<'_>[DynLen::U32(connection_information_length)],
        connection_information_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQueryInstallUILanguage => crate::executive::syscalls::query_install_ui_language, ZwQueryInstallUILanguage(
        language_id: UserOut<'_, u16>,
    );
    typed Implemented, NtGetMUIRegistryInfo => crate::executive::syscalls::get_mui_registry_info, ZwGetMUIRegistryInfo(
        flags: u32,
        data_size: UserOut<'_, u32>,
        data: UserOutBuf<'_>[DynLen::U32(data_size)],
    );
    safe Implemented, NtIsUILanguageComitted => crate::executive::syscalls::is_ui_language_comitted, ZwIsUILanguageComitted();
    typed Implemented, NtInitializeNlsFiles => crate::executive::syscalls::initialize_nls_files, ZwInitializeNlsFiles(
        base_address: UserOut<'_, UserVa>,
        default_locale_id: UserOut<'_, u32>,
        default_casing_table_size: UserOut<'_, i64>,
    );
    typed Implemented, NtGetNlsSectionPtr => crate::executive::syscalls::get_nls_section_ptr, ZwGetNlsSectionPtr(
        nls_type: u32,
        code_page: u32,
        context_data: UserVa,
        section_pointer: UserOut<'_, UserVa>,
        section_size: UserOut<'_, u32>,
    );
    typed Implemented, NtFlushInstructionCache => crate::memory::syscalls::flush_instruction_cache, ZwFlushInstructionCache(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        length: usize,
    );
    typed Partial, NtTraceControl => crate::tracing::syscalls::trace_control, ZwTraceControl(
        operation: u32,
        in_buf: UserInBuf<'_>[in_len as usize],
        in_len: u32,
        out_buf: UserOutBuf<'_>[out_len as usize],
        out_len: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Partial, NtApphelpCacheControl => crate::executive::syscalls::apphelp_cache_control, ZwApphelpCacheControl(
        command: u32,
        data: Unsupported,
    );
    typed Partial, NtTraceEvent => crate::tracing::syscalls::trace_event, ZwTraceEvent(
        trace_handle: Handle,
        flags: u32,
        field_size: u32,
        fields: UserInBuf<'_>[field_size as usize],
    );
    safe Implemented, NtSerializeBoot => crate::executive::syscalls::serialize_boot, ZwSerializeBoot();

    // ALPC and legacy LPC (`kernel/alpc`)
    typed Implemented, NtAlpcCreatePort => crate::alpc::syscalls::alpc_create_port, ZwAlpcCreatePort(
        port_handle: UserOut<'_, Handle>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
    );
    typed Implemented, NtAlpcConnectPort => crate::alpc::syscalls::alpc_connect_port, ZwAlpcConnectPort(
        port_handle: UserOut<'_, Handle>,
        port_name: UserIn<'_, UNICODE_STRING>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
        flags: u32,
        required_server_sid: UserSelfDelimited<'_>,
        connection_message: UserInOut<'_, PORT_MESSAGE>,
        buffer_length: UserInOut<'_, usize>,
        out_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        in_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtAlpcConnectPortEx => crate::alpc::syscalls::alpc_connect_port_ex, ZwAlpcConnectPortEx(
        port_handle: UserOut<'_, Handle>,
        connection_port_oa: UserIn<'_, OBJECT_ATTRIBUTES>,
        client_port_oa: UserIn<'_, OBJECT_ATTRIBUTES>,
        port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
        flags: u32,
        server_security_requirements: UserSelfDelimited<'_>,
        connection_message: UserInOut<'_, PORT_MESSAGE>,
        buffer_length: UserInOut<'_, usize>,
        out_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        in_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtAlpcAcceptConnectPort => crate::alpc::syscalls::alpc_accept_connect_port, ZwAlpcAcceptConnectPort(
        port_handle: UserOut<'_, Handle>,
        connection_port_handle: Handle,
        flags: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
        port_context: UserVa,
        connection_request: UserIn<'_, PORT_MESSAGE>,
        connection_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        accept_connection: u8,
    );
    typed Implemented, NtAlpcSendWaitReceivePort => crate::alpc::syscalls::alpc_send_wait_receive_port, ZwAlpcSendWaitReceivePort(
        port_handle: Handle,
        flags: u32,
        send_message: UserInOut<'_, PORT_MESSAGE>,
        send_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        receive_message: UserMsgOut<'_>,
        buffer_length: UserInOut<'_, usize>,
        receive_message_attributes: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
        timeout: UserIn<'_, i64>,
    );
    safe Implemented, NtAlpcDisconnectPort => crate::alpc::syscalls::alpc_disconnect_port, ZwAlpcDisconnectPort(
        port_handle: Handle,
        flags: u32,
    );
    typed Implemented, NtAlpcCancelMessage => crate::alpc::syscalls::alpc_cancel_message, ZwAlpcCancelMessage(
        port_handle: Handle,
        flags: u32,
        message_context: UserInOut<'_, ALPC_CONTEXT_ATTR>,
    );
    typed Implemented, NtAlpcSetInformation => crate::alpc::syscalls::alpc_set_information, ZwAlpcSetInformation(
        port_handle: Handle,
        port_information_class: u32,
        port_information: UserInBuf<'_>[length as usize],
        length: u32,
    );
    typed Implemented, NtAlpcQueryInformation => crate::alpc::syscalls::alpc_query_information, ZwAlpcQueryInformation(
        port_handle: Handle,
        port_information_class: u32,
        port_information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtAlpcQueryInformationMessage => crate::alpc::syscalls::alpc_query_information_message, ZwAlpcQueryInformationMessage(
        port_handle: Handle,
        port_message: UserIn<'_, PORT_MESSAGE>,
        message_information_class: u32,
        message_information: UserInOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtAlpcCreatePortSection => crate::alpc::syscalls::alpc_create_port_section, ZwAlpcCreatePortSection(
        port_handle: Handle,
        flags: u32,
        section_handle: Handle,
        section_size: usize,
        alpc_section_handle: UserOut<'_, UserVa>,
        actual_section_size: UserOut<'_, usize>,
    );
    typed Implemented, NtAlpcDeletePortSection => crate::alpc::syscalls::alpc_delete_port_section, ZwAlpcDeletePortSection(
        port_handle: Handle,
        flags: u32,
        section_handle: UserVa,
    );
    typed Implemented, NtAlpcCreateSectionView => crate::alpc::syscalls::alpc_create_section_view, ZwAlpcCreateSectionView(
        port_handle: Handle,
        flags: u32,
        view_attributes: UserInOut<'_, ALPC_DATA_VIEW_ATTR>,
    );
    typed Implemented, NtAlpcDeleteSectionView => crate::alpc::syscalls::alpc_delete_section_view, ZwAlpcDeleteSectionView(
        port_handle: Handle,
        flags: u32,
        view_base: UserVa,
    );
    typed Implemented, NtAlpcCreateResourceReserve => crate::alpc::syscalls::alpc_create_resource_reserve, ZwAlpcCreateResourceReserve(
        port_handle: Handle,
        flags: u32,
        message_size: usize,
        resource_id: UserOut<'_, UserVa>,
    );
    typed Implemented, NtAlpcDeleteResourceReserve => crate::alpc::syscalls::alpc_delete_resource_reserve, ZwAlpcDeleteResourceReserve(
        port_handle: Handle,
        flags: u32,
        resource_id: UserVa,
    );
    typed Implemented, NtAlpcCreateSecurityContext => crate::alpc::syscalls::alpc_create_security_context, ZwAlpcCreateSecurityContext(
        port_handle: Handle,
        flags: u32,
        security_attribute: UserInOut<'_, ALPC_SECURITY_ATTR>,
    );
    typed Implemented, NtAlpcDeleteSecurityContext => crate::alpc::syscalls::alpc_delete_security_context, ZwAlpcDeleteSecurityContext(
        port_handle: Handle,
        flags: u32,
        context_handle: UserVa,
    );
    typed Implemented, NtAlpcRevokeSecurityContext => crate::alpc::syscalls::alpc_revoke_security_context, ZwAlpcRevokeSecurityContext(
        port_handle: Handle,
        flags: u32,
        context_handle: UserVa,
    );
    typed Implemented, NtAlpcImpersonateClientOfPort => crate::alpc::syscalls::alpc_impersonate_client_of_port, ZwAlpcImpersonateClientOfPort(
        port_handle: Handle,
        message: UserIn<'_, PORT_MESSAGE>,
        flags: u32,
    );
    typed Implemented, NtAlpcImpersonateClientContainerOfPort => crate::alpc::syscalls::alpc_impersonate_client_container_of_port, ZwAlpcImpersonateClientContainerOfPort(
        port_handle: Handle,
        message: UserIn<'_, PORT_MESSAGE>,
        flags: u32,
    );
    typed Implemented, NtAlpcOpenSenderProcess => crate::alpc::syscalls::alpc_open_sender_process, ZwAlpcOpenSenderProcess(
        process_handle: UserOut<'_, Handle>,
        port_handle: Handle,
        port_message: UserIn<'_, PORT_MESSAGE>,
        flags: u32,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtAlpcOpenSenderThread => crate::alpc::syscalls::alpc_open_sender_thread, ZwAlpcOpenSenderThread(
        thread_handle: UserOut<'_, Handle>,
        port_handle: Handle,
        port_message: UserIn<'_, PORT_MESSAGE>,
        flags: u32,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtConnectPort => crate::alpc::syscalls::connect_port, ZwConnectPort(
        port_handle: UserOut<'_, Handle>,
        port_name: UserIn<'_, UNICODE_STRING>,
        security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
        client_view: UserInOut<'_, PORT_VIEW>,
        server_view: UserOut<'_, REMOTE_PORT_VIEW>,
        max_message_length: UserOut<'_, u32>,
        connection_information: UserInOutBuf<'_>[DynLen::U32(connection_information_length)],
        connection_information_length: UserOut<'_, u32>,
    );
    typed Implemented, NtRequestWaitReplyPort => crate::alpc::syscalls::request_wait_reply_port, ZwRequestWaitReplyPort(
        port_handle: Handle,
        request_message: UserIn<'_, PORT_MESSAGE>,
        reply_message: UserMsgOut<'_>,
    );
    typed Implemented, NtReplyWaitReceivePort => crate::alpc::syscalls::reply_wait_receive_port, ZwReplyWaitReceivePort(
        port_handle: Handle,
        port_context: UserOut<'_, UserVa>,
        reply_message: UserIn<'_, PORT_MESSAGE>,
        receive_message: UserMsgOut<'_>,
    );
    typed Implemented, NtReplyWaitReceivePortEx => crate::alpc::syscalls::reply_wait_receive_port_ex, ZwReplyWaitReceivePortEx(
        port_handle: Handle,
        port_context: UserOut<'_, UserVa>,
        reply_message: UserIn<'_, PORT_MESSAGE>,
        receive_message: UserMsgOut<'_>,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtAcceptConnectPort => crate::alpc::syscalls::accept_connect_port, ZwAcceptConnectPort(
        port_handle: UserOut<'_, Handle>,
        port_context: UserVa,
        connection_request: UserIn<'_, PORT_MESSAGE>,
        accept_connection: u8,
        server_view: UserInOut<'_, PORT_VIEW>,
        client_view: UserOut<'_, REMOTE_PORT_VIEW>,
    );
    safe Implemented, NtCompleteConnectPort => crate::alpc::syscalls::complete_connect_port, ZwCompleteConnectPort(
        port_handle: Handle,
    );
    typed Implemented, NtRequestPort => crate::alpc::syscalls::request_port, ZwRequestPort(
        port_handle: Handle,
        request_message: UserIn<'_, PORT_MESSAGE>,
    );
    typed Implemented, NtImpersonateClientOfPort => crate::alpc::syscalls::impersonate_client_of_port, ZwImpersonateClientOfPort(
        port_handle: Handle,
        message: UserIn<'_, PORT_MESSAGE>,
    );
    typed Implemented, NtReplyWaitReplyPort => crate::alpc::syscalls::reply_wait_reply_port, ZwReplyWaitReplyPort(
        port_handle: Handle,
        reply_message: UserInOut<'_, PORT_MESSAGE>,
    );
    typed Implemented, NtQueryInformationPort => crate::alpc::syscalls::query_information_port, ZwQueryInformationPort(
        port_handle: Handle,
        port_information_class: u32,
        port_information: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    safe Implemented, NtQueryPortInformationProcess => crate::alpc::syscalls::query_port_information_process, ZwQueryPortInformationProcess();

    // Job objects (`kernel/ps/job.rs`) and token setters (`kernel/se/zwtoken.rs`)
    typed Implemented, NtCreateJobObject => crate::process::syscalls::create_job_object, ZwCreateJobObject(
        job_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtOpenJobObject => crate::process::syscalls::open_job_object, ZwOpenJobObject(
        job_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    safe Implemented, NtAssignProcessToJobObject => crate::process::syscalls::assign_process_to_job_object, ZwAssignProcessToJobObject(
        job_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtQueryInformationJobObject => crate::process::syscalls::query_information_job_object, ZwQueryInformationJobObject(
        job_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtSetInformationJobObject => crate::process::syscalls::set_information_job_object, ZwSetInformationJobObject(
        job_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info: UserInBuf<'_>[length as usize],
        length: u32,
    );
    safe Implemented, NtTerminateJobObject => crate::process::syscalls::terminate_job_object, ZwTerminateJobObject(
        job_handle: nk_ntabi::ob::Handle,
        exit_status: NTSTATUS,
    );
    typed Partial, NtSetInformationToken => crate::security::syscalls::set_information_token, ZwSetInformationToken(
        token_handle: Handle,
        token_information_class: u32,
        token_information: UserInBuf<'_>[token_information_length as usize],
        token_information_length: u32,
    );

    // User process creation and session-manager support syscalls
    typed Implemented, NtCreateUserProcess => crate::process::syscalls::create_user_process, ZwCreateUserProcess(
        process_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        thread_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        process_desired_access: u32,
        thread_desired_access: u32,
        process_object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        thread_object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        process_flags: u32,
        thread_flags: u32,
        process_parameters: UserCounted<'_, ProcessParamsSpec>,
        create_info: UserOut<'_, crate::process::create::PsCreateInfo>,
        attribute_list: UserCounted<'_, PsAttrListSpec>,
    );
    typed Implemented, NtQueryEvent => crate::object::syscalls::query_event, ZwQueryEvent(
        event_handle: Handle,
        event_information_class: u32,
        event_information: UserOutBuf<'_>[event_information_length as usize],
        event_information_length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtCreatePagingFile => crate::memory::syscalls::create_paging_file, ZwCreatePagingFile(
        page_file_name: UserIn<'_, UNICODE_STRING>,
        minimum_size: UserIn<'_, i64>,
        maximum_size: UserIn<'_, i64>,
        priority: u32,
    );
    typed Implemented, NtSystemDebugControl => crate::debug::syscalls::system_debug_control, ZwSystemDebugControl(
        command: u32,
        input_buffer: Unsupported,
        input_buffer_length: u32,
        output_buffer: Unsupported,
        output_buffer_length: u32,
        return_length: Unsupported,
    );
    typed Implemented, NtAllocateLocallyUniqueId => crate::executive::syscalls::allocate_locally_unique_id, ZwAllocateLocallyUniqueId(
        luid: UserOut<'_, u64>,
    );
    typed Implemented, NtRaiseHardError => crate::executive::syscalls::raise_hard_error, ZwRaiseHardError(
        error_status: NTSTATUS,
        number_of_parameters: u32,
        unicode_string_parameter_mask: u32,
        parameters: UserInBuf<'_>[(number_of_parameters as usize).saturating_mul(core::mem::size_of::<usize>())],
        valid_response_options: u32,
        response: UserOut<'_, u32>,
    );
    typed Implemented, NtUpdateWnfStateData => crate::executive::syscalls::update_wnf_state_data, ZwUpdateWnfStateData(
        state_name: UserIn<'_, u64>,
        buffer: UserInBuf<'_>[length as usize],
        length: u32,
        type_id: UserInBuf<'_>[16],
        explicit_scope: UserVa,
        matching_change_stamp: u32,
        check_stamp: u32,
    );
    typed Implemented, NtCreateWnfStateName => crate::executive::syscalls::create_wnf_state_name, ZwCreateWnfStateName(
        state_name: UserOut<'_, u64>,
        name_lifetime: u32,
        data_scope: u32,
        persist_data: u8,
        type_id: UserInBuf<'_>[16],
        maximum_state_size: u32,
        security_descriptor: UserSelfDelimited<'_>,
    );
    typed Implemented, NtDeleteWnfStateData => crate::executive::syscalls::delete_wnf_state_data, ZwDeleteWnfStateData(
        state_name: UserIn<'_, u64>,
        explicit_scope: UserVa,
    );
    typed Implemented, NtDeleteWnfStateName => crate::executive::syscalls::delete_wnf_state_name, ZwDeleteWnfStateName(
        state_name: UserIn<'_, u64>,
    );
    typed Partial, NtSubscribeWnfStateChange => crate::executive::syscalls::subscribe_wnf_state_change, ZwSubscribeWnfStateChange(
        state_name: UserIn<'_, u64>,
        change_stamp: u32,
        event_mask: u32,
        subscription_id: UserOut<'_, u64>,
    );
    typed Partial, NtUnsubscribeWnfStateChange => crate::executive::syscalls::unsubscribe_wnf_state_change, ZwUnsubscribeWnfStateChange(
        state_name: UserIn<'_, u64>,
    );
    typed Partial, NtGetCompleteWnfStateSubscription => crate::executive::syscalls::get_complete_wnf_state_subscription, ZwGetCompleteWnfStateSubscription(
        old_descriptor_state_name: UserIn<'_, u64>,
        old_subscription_id: UserIn<'_, u64>,
        old_descriptor_event_mask: u32,
        old_descriptor_status: u32,
        new_delivery_descriptor: UserOutBuf<'_>[descriptor_size as usize],
        descriptor_size: u32,
    );
    safe Partial, NtSetWnfProcessNotificationEvent => crate::executive::syscalls::set_wnf_process_notification_event, ZwSetWnfProcessNotificationEvent(
        notification_event: Handle,
    );

    // Phase 9 Win32 / CSRSS subsystem syscalls
    safe Implemented, NtMakePermanentObject => crate::object::syscalls::make_permanent_object, ZwMakePermanentObject(
        handle: Handle,
    );
    typed Implemented, NtSetInformationObject => crate::object::syscalls::set_information_object, ZwSetInformationObject(
        handle: Handle,
        object_information_class: u32,
        object_information: UserInBuf<'_>[object_information_length as usize],
        object_information_length: u32,
    );
    typed Implemented, NtCreatePort => crate::alpc::syscalls::create_port, ZwCreatePort(
        port_handle: UserOut<'_, Handle>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        max_connection_info_length: u32,
        max_message_length: u32,
        max_pool_usage: u32,
    );
    typed Implemented, NtListenPort => crate::alpc::syscalls::listen_port, ZwListenPort(
        port_handle: Handle,
        connection_request: UserMsgOut<'_>,
    );
    safe Partial, NtRegisterThreadTerminatePort => crate::alpc::syscalls::register_thread_terminate_port, ZwRegisterThreadTerminatePort(
        port_handle: Handle,
    );
    safe Implemented, NtSetDefaultHardErrorPort => crate::alpc::syscalls::set_default_hard_error_port, ZwSetDefaultHardErrorPort(
        default_hard_error_port: Handle,
    );
    typed Implemented, NtCreateTimer => crate::executive::syscalls::create_timer, ZwCreateTimer(
        timer_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        timer_type: u32,
    );
    typed Implemented, NtOpenTimer => crate::executive::syscalls::open_timer, ZwOpenTimer(
        timer_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtCancelTimer => crate::executive::syscalls::cancel_timer, ZwCancelTimer(
        timer_handle: Handle,
        current_state: UserOut<'_, u8>,
    );
    typed Partial, NtSetTimer => crate::executive::syscalls::set_timer, ZwSetTimer(
        timer_handle: Handle,
        due_time: UserIn<'_, i64>,
        timer_apc_routine: UserVa,
        timer_context: UserVa,
        resume_timer: u8,
        period: i32,
        previous_state: UserOut<'_, u8>,
    );
    typed Partial, NtSetTimerEx => crate::executive::syscalls::set_timer_ex, ZwSetTimerEx(
        timer_handle: Handle,
        timer_set_information_class: u32,
        timer_set_information: UserInBuf<'_>[timer_set_information_length as usize],
        timer_set_information_length: u32,
    );
    typed Partial, NtSetInformationKey => crate::registry::syscalls::set_information_key, ZwSetInformationKey(
        key_handle: Handle,
        key_set_information_class: u32,
        key_set_information: UserInBuf<'_>[key_set_information_length as usize],
        key_set_information_length: u32,
    );
    typed Implemented, NtQueryMultipleValueKey => crate::registry::syscalls::query_multiple_value_key, ZwQueryMultipleValueKey(
        key_handle: Handle,
        value_entries: UserInOutBuf<'_>[(entry_count as usize).saturating_mul(24)],
        entry_count: u32,
        value_buffer: UserOutBuf<'_>[DynLen::U32(buffer_length)],
        buffer_length: UserOut<'_, u32>,
        required_buffer_length: UserOut<'_, u32>,
    );
    typed Implemented, NtOpenSession => crate::process::syscalls::open_session, ZwOpenSession(
        session_handle: UserOut<'_, nk_ntabi::ob::Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtNotifyChangeSession => crate::process::syscalls::notify_change_session, ZwNotifyChangeSession(
        session_handle: nk_ntabi::ob::Handle,
        change_sequence_number: u32,
        change_time_stamp: UserIn<'_, i64>,
        event: u32,
        new_state: u32,
        previous_state: u32,
        payload: UserInBuf<'_>[payload_size as usize],
        payload_size: u32,
    );
    typed Implemented, NtGetNextProcess => crate::process::syscalls::get_next_process, ZwGetNextProcess(
        process_handle: nk_ntabi::ob::Handle,
        desired_access: u32,
        handle_attributes: u32,
        flags: u32,
        new_process_handle: UserOut<'_, nk_ntabi::ob::Handle>,
    );
    typed Implemented, NtGetNextThread => crate::process::syscalls::get_next_thread, ZwGetNextThread(
        process_handle: nk_ntabi::ob::Handle,
        thread_handle: nk_ntabi::ob::Handle,
        desired_access: u32,
        handle_attributes: u32,
        flags: u32,
        new_thread_handle: UserOut<'_, nk_ntabi::ob::Handle>,
    );
    safe Implemented, NtQueryDebugFilterState => crate::debug::syscalls::query_debug_filter_state, ZwQueryDebugFilterState(
        component_id: u32,
        level: u32,
    );
    safe Implemented, NtSetDebugFilterState => crate::debug::syscalls::set_debug_filter_state, ZwSetDebugFilterState(
        component_id: u32,
        level: u32,
        state: u8,
    );
    typed Partial, NtManagePartition => crate::memory::syscalls::manage_partition, ZwManagePartition(
        target_handle: nk_ntabi::ob::Handle,
        source_handle: nk_ntabi::ob::Handle,
        partition_information_class: u32,
        partition_information: UserOutBuf<'_>[partition_information_length as usize],
        partition_information_length: u32,
    );
    typed Partial, NtPlugPlayControl => crate::pnp::syscalls::plug_play_control, ZwPlugPlayControl(
        pnp_control_class: u32,
        pnp_control_data: UserInOutBuf<'_>[pnp_control_data_length as usize],
        pnp_control_data_length: u32,
    );
    typed Implemented, NtVdmControl => crate::executive::syscalls::vdm_control, ZwVdmControl(
        service: u32,
        service_data: Unsupported,
    );

    // Security (`kernel/se`)
    typed Partial, NtQuerySecurityAttributesToken => crate::security::syscalls::query_security_attributes_token, ZwQuerySecurityAttributesToken(
        token_handle: Handle,
        attributes: UserInBuf<'_>[(number_of_attributes as usize).saturating_mul(core::mem::size_of::<UNICODE_STRING>())],
        number_of_attributes: u32,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtDuplicateToken => crate::security::syscalls::duplicate_token, ZwDuplicateToken(
        existing_handle: Handle,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        effective_only: u8,
        token_type: u32,
        new_handle: UserOut<'_, Handle>,
    );
    safe Implemented, NtImpersonateAnonymousToken => crate::security::syscalls::impersonate_anonymous_token, ZwImpersonateAnonymousToken(
        thread_handle: Handle,
    );
    typed Implemented, NtOpenProcessToken => crate::security::syscalls::open_process_token, ZwOpenProcessToken(
        process_handle: Handle,
        desired_access: u32,
        token_handle: UserOut<'_, Handle>,
    );
    typed Implemented, NtOpenProcessTokenEx => crate::security::syscalls::open_process_token_ex, ZwOpenProcessTokenEx(
        process_handle: Handle,
        desired_access: u32,
        handle_attributes: u32,
        token_handle: UserOut<'_, Handle>,
    );
    typed Implemented, NtOpenThreadToken => crate::security::syscalls::open_thread_token, ZwOpenThreadToken(
        thread_handle: Handle,
        desired_access: u32,
        open_as_self: u8,
        token_handle: UserOut<'_, Handle>,
    );
    typed Implemented, NtOpenThreadTokenEx => crate::security::syscalls::open_thread_token_ex, ZwOpenThreadTokenEx(
        thread_handle: Handle,
        desired_access: u32,
        open_as_self: u8,
        handle_attributes: u32,
        token_handle: UserOut<'_, Handle>,
    );
    typed Partial, NtAdjustPrivilegesToken => crate::security::syscalls::adjust_privileges_token, ZwAdjustPrivilegesToken(
        token_handle: Handle,
        disable_all_privileges: u8,
        new_state: UserCounted<'_, TokenPrivilegesSpec>,
        buffer_length: u32,
        previous_state: UserOutBuf<'_>[buffer_length as usize],
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQueryInformationToken => crate::security::syscalls::query_information_token, ZwQueryInformationToken(
        token_handle: Handle,
        class: u32,
        buffer: UserOutBuf<'_>[length as usize],
        length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQuerySecurityObject => crate::security::syscalls::query_security_object, ZwQuerySecurityObject(
        handle: Handle,
        security_information: u32,
        security_descriptor: UserOutBuf<'_>[length as usize],
        length: u32,
        length_needed: UserOut<'_, u32>,
    );
    typed Implemented, NtSetSecurityObject => crate::security::syscalls::set_security_object, ZwSetSecurityObject(
        handle: Handle,
        information: u32,
        descriptor: UserSelfDelimited<'_>,
    );
    typed Implemented, NtAccessCheck => crate::security::syscalls::nt_access_check, ZwAccessCheck(
        security_descriptor: UserSelfDelimited<'_>,
        client_token: Handle,
        desired_access: u32,
        generic_mapping: UserIn<'_, GENERIC_MAPPING>,
        privilege_set: UserOutBuf<'_>[DynLen::U32(privilege_set_length)],
        privilege_set_length: UserOut<'_, u32>,
        granted_access: UserOut<'_, u32>,
        access_status: UserOut<'_, NTSTATUS>,
    );
    typed Partial, NtAccessCheckByType => crate::security::syscalls::nt_access_check_by_type, ZwAccessCheckByType(
        security_descriptor: UserSelfDelimited<'_>,
        principal_self_sid: UserSelfDelimited<'_>,
        client_token: Handle,
        desired_access: u32,
        object_type_list: Unsupported,
        object_type_list_length: u32,
        generic_mapping: UserIn<'_, GENERIC_MAPPING>,
        privilege_set: UserOutBuf<'_>[DynLen::U32(privilege_set_length)],
        privilege_set_length: UserOut<'_, u32>,
        granted_access: UserOut<'_, u32>,
        access_status: UserOut<'_, NTSTATUS>,
    );
    typed Partial, NtAccessCheckAndAuditAlarm => crate::security::syscalls::nt_access_check_and_audit_alarm, ZwAccessCheckAndAuditAlarm(
        subsystem_name: UserIn<'_, UNICODE_STRING>,
        handle_id: UserVa,
        object_type_name: UserIn<'_, UNICODE_STRING>,
        object_name: UserIn<'_, UNICODE_STRING>,
        security_descriptor: UserSelfDelimited<'_>,
        desired_access: u32,
        generic_mapping: UserIn<'_, GENERIC_MAPPING>,
        object_creation: u8,
        granted_access: UserOut<'_, u32>,
        access_status: UserOut<'_, NTSTATUS>,
        generate_on_close: UserOut<'_, u8>,
    );
    typed Partial, NtAccessCheckByTypeAndAuditAlarm => crate::security::syscalls::nt_access_check_by_type_and_audit_alarm, ZwAccessCheckByTypeAndAuditAlarm(
        subsystem_name: UserIn<'_, UNICODE_STRING>,
        handle_id: UserVa,
        object_type_name: UserIn<'_, UNICODE_STRING>,
        object_name: UserIn<'_, UNICODE_STRING>,
        security_descriptor: UserSelfDelimited<'_>,
        principal_self_sid: UserSelfDelimited<'_>,
        desired_access: u32,
        audit_type: u32,
        flags: u32,
        object_type_list: Unsupported,
        object_type_list_length: u32,
        generic_mapping: UserIn<'_, GENERIC_MAPPING>,
        object_creation: u8,
        granted_access: UserOut<'_, u32>,
        access_status: UserOut<'_, NTSTATUS>,
        generate_on_close: UserOut<'_, u8>,
    );
    typed Partial, NtCloseObjectAuditAlarm => crate::security::syscalls::close_object_audit_alarm, ZwCloseObjectAuditAlarm(
        subsystem_name: Unsupported,
        handle_id: UserVa,
        generate_on_close: u8,
    );
    typed Partial, NtDeleteObjectAuditAlarm => crate::security::syscalls::delete_object_audit_alarm, ZwDeleteObjectAuditAlarm(
        subsystem_name: Unsupported,
        handle_id: UserVa,
        generate_on_close: u8,
    );
    typed Partial, NtPrivilegeObjectAuditAlarm => crate::security::syscalls::privilege_object_audit_alarm, ZwPrivilegeObjectAuditAlarm(
        subsystem_name: Unsupported,
        handle_id: UserVa,
        client_token: nk_ntabi::ob::Handle,
        desired_access: u32,
        privileges: Unsupported,
        access_granted: u8,
    );
    typed Partial, NtPrivilegedServiceAuditAlarm => crate::security::syscalls::privileged_service_audit_alarm, ZwPrivilegedServiceAuditAlarm(
        subsystem_name: Unsupported,
        service_name: Unsupported,
        client_token: nk_ntabi::ob::Handle,
        privileges: Unsupported,
        access_granted: u8,
    );
    typed Implemented, NtCompareTokens => crate::security::syscalls::compare_tokens, ZwCompareTokens(
        first_token_handle: Handle,
        second_token_handle: Handle,
        equal: UserOut<'_, u8>,
    );
    typed Implemented, NtImpersonateThread => crate::security::syscalls::impersonate_thread, ZwImpersonateThread(
        server_thread_handle: Handle,
        client_thread_handle: Handle,
        security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
    );
    safe Implemented, NtFlushProcessWriteBuffers => crate::kcore::syscalls::flush_process_write_buffers, ZwFlushProcessWriteBuffers();
    typed Implemented, NtQueryTimerResolution => crate::kcore::syscalls::query_timer_resolution, ZwQueryTimerResolution(
        maximum_time: UserOut<'_, u32>,
        minimum_time: UserOut<'_, u32>,
        current_time: UserOut<'_, u32>,
    );
    typed Implemented, NtSetTimerResolution => crate::kcore::syscalls::set_timer_resolution, ZwSetTimerResolution(
        desired_time: u32,
        set_resolution: u8,
        current_time: UserOut<'_, u32>,
    );
    typed Implemented, NtAllocateUuids => crate::executive::syscalls::allocate_uuids, ZwAllocateUuids(
        time_out: UserOut<'_, i64>,
        range_out: UserOut<'_, u32>,
        sequence_out: UserOut<'_, u32>,
        seed_out: UserOutBuf<'_>[6],
    );
    typed Implemented, NtSetUuidSeed => crate::executive::syscalls::set_uuid_seed, ZwSetUuidSeed(
        seed: UserInBuf<'_>[6],
    );
    typed Implemented, NtCreateIRTimer => crate::executive::syscalls::create_ir_timer, ZwCreateIRTimer(
        timer_handle: UserOut<'_, Handle>,
        reserved: UserIn<'_, u32>,
        desired_access: u32,
    );
    typed Implemented, NtSetIRTimer => crate::executive::syscalls::set_ir_timer, ZwSetIRTimer(
        timer_handle: Handle,
        due_time: UserIn<'_, i64>,
    );
    safe Implemented, NtIsProcessInJob => crate::process::syscalls::is_process_in_job, ZwIsProcessInJob(
        process_handle: nk_ntabi::ob::Handle,
        job_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtCreateDirectoryObjectEx => crate::object::syscalls::create_directory_object_ex, ZwCreateDirectoryObjectEx(
        directory_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        shadow_directory_handle: Handle,
        flags: u32,
    );
    typed Implemented, NtPulseEvent => crate::object::syscalls::pulse_event, ZwPulseEvent(
        event_handle: Handle,
        previous_state: UserOut<'_, i32>,
    );
    typed Implemented, NtSignalAndWaitForSingleObject => crate::object::syscalls::signal_and_wait_for_single_object, ZwSignalAndWaitForSingleObject(
        signal_handle: Handle,
        wait_handle: Handle,
        alertable: u8,
        timeout: UserIn<'_, i64>,
    );
    typed Implemented, NtQueryMutant => crate::object::syscalls::query_mutant, ZwQueryMutant(
        mutant_handle: Handle,
        info_class: u32,
        info: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    safe Implemented, NtCompareObjects => crate::object::syscalls::compare_objects, ZwCompareObjects(
        first_handle: Handle,
        second_handle: Handle,
    );
    typed Implemented, NtCreateWaitablePort => crate::alpc::syscalls::create_waitable_port, ZwCreateWaitablePort(
        port_handle: UserOut<'_, Handle>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        max_connection_info_length: u32,
        max_message_length: u32,
        max_pool_usage: u32,
    );
    typed Implemented, NtReplyPort => crate::alpc::syscalls::reply_port, ZwReplyPort(
        port_handle: Handle,
        reply_message: UserIn<'_, PORT_MESSAGE>,
    );
    typed Implemented, NtAddAtomEx => crate::rtl::syscalls::add_atom_ex, ZwAddAtomEx(
        atom_name: UserInBuf<'_>[length as usize],
        length: u32,
        atom: UserOut<'_, u16>,
        flags: u32,
    );
    typed Implemented, NtFindAtom => crate::rtl::syscalls::find_atom, ZwFindAtom(
        atom_name: UserInBuf<'_>[length as usize],
        length: u32,
        atom: UserOut<'_, u16>,
    );
    safe Implemented, NtDeleteAtom => crate::rtl::syscalls::delete_atom, ZwDeleteAtom(
        atom: u16,
    );
    typed Implemented, NtQueryInformationAtom => crate::rtl::syscalls::query_information_atom, ZwQueryInformationAtom(
        atom: u16,
        info_class: u32,
        info: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    typed Partial, NtCreateSectionEx => crate::memory::syscalls::create_section_ex, ZwCreateSectionEx(
        section_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        maximum_size: UserIn<'_, i64>,
        section_page_protection: u32,
        allocation_attributes: u32,
        file_handle: nk_ntabi::ob::Handle,
        extended_parameters: UserInBuf<'_>[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    typed Partial, NtMapViewOfSectionEx => crate::memory::syscalls::map_view_of_section_ex, ZwMapViewOfSectionEx(
        section_handle: nk_ntabi::ob::Handle,
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        section_offset: UserInOut<'_, i64>,
        view_size: UserInOut<'_, usize>,
        allocation_type: u32,
        page_protection: u32,
        extended_parameters: UserInBuf<'_>[(extended_parameter_count as usize).saturating_mul(core::mem::size_of::<nk_ntabi::mm::MEM_EXTENDED_PARAMETER>())],
        extended_parameter_count: u32,
    );
    typed Implemented, NtPrivilegeCheck => crate::security::syscalls::privilege_check, ZwPrivilegeCheck(
        client_token: Handle,
        required_privileges: UserCountedInOut<'_, PrivilegeSetSpec>,
        result: UserOut<'_, u8>,
    );
    typed Partial, NtFilterToken => crate::security::syscalls::filter_token, ZwFilterToken(
        existing_token_handle: Handle,
        flags: u32,
        sids_to_disable: UserCounted<'_, TokenGroupsSpec>,
        privileges_to_delete: UserCounted<'_, TokenPrivilegesSpec>,
        restricted_sids: UserCounted<'_, TokenGroupsSpec>,
        new_token_handle: UserOut<'_, Handle>,
    );
    typed Partial, NtCreateToken => crate::security::syscalls::create_token, ZwCreateToken(
        token_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        token_type: u32,
        authentication_id: UserIn<'_, nk_ntabi::se::LUID>,
        expiration_time: UserIn<'_, i64>,
        user: UserInBuf<'_>[16],
        groups: UserCounted<'_, TokenGroupsSpec>,
        privileges: UserCounted<'_, TokenPrivilegesSpec>,
        owner: UserInBuf<'_>[8],
        primary_group: UserInBuf<'_>[8],
        default_dacl: UserInBuf<'_>[8],
        source: UserInBuf<'_>[16],
    );
    typed Partial, NtCreateTokenEx => crate::security::syscalls::create_token_ex, ZwCreateTokenEx(
        token_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        token_type: u32,
        authentication_id: UserIn<'_, nk_ntabi::se::LUID>,
        expiration_time: UserIn<'_, i64>,
        user: UserInBuf<'_>[16],
        groups: UserCounted<'_, TokenGroupsSpec>,
        privileges: UserCounted<'_, TokenPrivilegesSpec>,
        user_attributes: Unsupported,
        device_attributes: Unsupported,
        device_groups: Unsupported,
        mandatory_policy: UserIn<'_, u32>,
        owner: UserInBuf<'_>[8],
        primary_group: UserInBuf<'_>[8],
        default_dacl: UserInBuf<'_>[8],
        source: UserInBuf<'_>[16],
    );
    typed Partial, NtCreateLowBoxToken => crate::security::syscalls::create_low_box_token, ZwCreateLowBoxToken(
        token_handle: UserOut<'_, Handle>,
        existing_token_handle: Handle,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        package_sid: UserSelfDelimited<'_>,
        capability_count: u32,
        capabilities: UserInBuf<'_>[(capability_count.min(256) as usize) * core::mem::size_of::<nk_ntabi::se::SID_AND_ATTRIBUTES>()],
        handle_count: u32,
        handles: UserIn<'_, Handle>,
    );
    typed Partial, NtAdjustGroupsToken => crate::security::syscalls::adjust_groups_token, ZwAdjustGroupsToken(
        token_handle: Handle,
        reset_to_default: u8,
        new_state: UserCounted<'_, TokenGroupsSpec>,
        buffer_length: u32,
        previous_state: UserOutBuf<'_>[buffer_length as usize],
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtQuerySystemEnvironmentValueEx => crate::hal::syscalls::query_system_environment_value_ex, ZwQuerySystemEnvironmentValueEx(
        variable_name: UserIn<'_, UNICODE_STRING>,
        vendor_guid: UserIn<'_, [u8; 16]>,
        value: UserOutBuf<'_>[DynLen::U32(value_length)],
        value_length: UserOut<'_, u32>,
        attributes: UserOut<'_, u32>,
    );
    typed Partial, NtSetSystemEnvironmentValue => crate::hal::syscalls::set_system_environment_value, ZwSetSystemEnvironmentValue(
        variable_name: Unsupported,
        variable_value: Unsupported,
    );
    typed Partial, NtGetCachedSigningLevel => crate::security::syscalls::get_cached_signing_level, ZwGetCachedSigningLevel(
        file: Handle,
        flags: UserOut<'_, u32>,
        signing_level: UserOut<'_, u8>,
        thumbprint: UserOut<'_, u8>,
        thumbprint_size: UserOut<'_, u32>,
        thumbprint_algorithm: UserOut<'_, u32>,
    );
    typed Partial, NtSetCachedSigningLevel => crate::security::syscalls::set_cached_signing_level, ZwSetCachedSigningLevel(
        flags: u32,
        input_signing_level: u8,
        source_files: Unsupported,
        source_file_count: u32,
        target_file: Handle,
    );
    safe Implemented, NtCompareSigningLevels => crate::security::syscalls::compare_signing_levels, ZwCompareSigningLevels(
        first: u8,
        second: u8,
    );
    typed Implemented, NtLockVirtualMemory => crate::memory::syscalls::lock_virtual_memory, ZwLockVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        map_type: u32,
    );
    typed Implemented, NtUnlockVirtualMemory => crate::memory::syscalls::unlock_virtual_memory, ZwUnlockVirtualMemory(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserInOut<'_, UserVa>,
        region_size: UserInOut<'_, usize>,
        map_type: u32,
    );
    typed Implemented, NtGetWriteWatch => crate::memory::syscalls::get_write_watch, ZwGetWriteWatch(
        process_handle: nk_ntabi::ob::Handle,
        flags: u32,
        base_address: UserVa,
        region_size: usize,
        user_address_array: UserOutBuf<'_>[DynLen::UsizeMul(entries_in_user_address_array, core::mem::size_of::<*mut c_void>())],
        entries_in_user_address_array: UserOut<'_, usize>,
        granularity: UserOut<'_, u32>,
    );
    typed Implemented, NtResetWriteWatch => crate::memory::syscalls::reset_write_watch, ZwResetWriteWatch(
        process_handle: nk_ntabi::ob::Handle,
        base_address: UserVa,
        region_size: usize,
    );
    typed Partial, NtOpenPartition => crate::memory::syscalls::open_partition, ZwOpenPartition(
        partition_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    // ---- Kernel Transaction Manager (KTM) ----
    typed Implemented, NtCreateTransactionManager => crate::transaction::syscalls::create_transaction_manager, ZwCreateTransactionManager(
        tm_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        log_file_name: UserIn<'_, UNICODE_STRING>,
        create_options: u32,
        commit_strength: u32,
    );
    typed Implemented, NtOpenTransactionManager => crate::transaction::syscalls::open_transaction_manager, ZwOpenTransactionManager(
        tm_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        log_file_name: UserIn<'_, UNICODE_STRING>,
        tm_identity: UserIn<'_, nk_ntabi::etw::GUID>,
        open_options: u32,
    );
    typed Implemented, NtQueryInformationTransactionManager => crate::transaction::syscalls::query_information_transaction_manager, ZwQueryInformationTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    typed Implemented, NtSetInformationTransactionManager => crate::transaction::syscalls::set_information_transaction_manager, ZwSetInformationTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    safe Implemented, NtRecoverTransactionManager => crate::transaction::syscalls::recover_transaction_manager, ZwRecoverTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtRollforwardTransactionManager => crate::transaction::syscalls::rollforward_transaction_manager, ZwRollforwardTransactionManager(
        tm_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtRenameTransactionManager => crate::transaction::syscalls::rename_transaction_manager, ZwRenameTransactionManager(
        log_file_name: UserIn<'_, UNICODE_STRING>,
        existing_tm_guid: UserIn<'_, nk_ntabi::etw::GUID>,
    );
    typed Implemented, NtCreateResourceManager => crate::transaction::syscalls::create_resource_manager, ZwCreateResourceManager(
        rm_handle: UserOut<'_, Handle>,
        desired_access: u32,
        tm_handle: nk_ntabi::ob::Handle,
        rm_guid: UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
        description: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtOpenResourceManager => crate::transaction::syscalls::open_resource_manager, ZwOpenResourceManager(
        rm_handle: UserOut<'_, Handle>,
        desired_access: u32,
        tm_handle: nk_ntabi::ob::Handle,
        rm_guid: UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQueryInformationResourceManager => crate::transaction::syscalls::query_information_resource_manager, ZwQueryInformationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    typed Implemented, NtSetInformationResourceManager => crate::transaction::syscalls::set_information_resource_manager, ZwSetInformationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    safe Implemented, NtRecoverResourceManager => crate::transaction::syscalls::recover_resource_manager, ZwRecoverResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
    );
    typed Implemented, NtGetNotificationResourceManager => crate::transaction::syscalls::get_notification_resource_manager, ZwGetNotificationResourceManager(
        rm_handle: nk_ntabi::ob::Handle,
        transaction_notification: UserOutBuf<'_>[notification_length as usize],
        notification_length: u32,
        timeout: UserIn<'_, i64>,
        return_length: UserOut<'_, u32>,
        async_flag: u32,
        async_context: usize,
    );
    typed Implemented, NtCreateTransaction => crate::transaction::syscalls::create_transaction, ZwCreateTransaction(
        tx_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        uow: UserIn<'_, nk_ntabi::etw::GUID>,
        tm_handle: nk_ntabi::ob::Handle,
        create_options: u32,
        isolation_level: u32,
        isolation_flags: u32,
        timeout: UserIn<'_, i64>,
        description: UserIn<'_, UNICODE_STRING>,
    );
    typed Implemented, NtOpenTransaction => crate::transaction::syscalls::open_transaction, ZwOpenTransaction(
        tx_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        uow: UserIn<'_, nk_ntabi::etw::GUID>,
        tm_handle: nk_ntabi::ob::Handle,
    );
    safe Implemented, NtCommitTransaction => crate::transaction::syscalls::commit_transaction, ZwCommitTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        wait: u8,
    );
    safe Implemented, NtRollbackTransaction => crate::transaction::syscalls::rollback_transaction, ZwRollbackTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        wait: u8,
    );
    typed Partial, NtCreateRegistryTransaction => crate::registry::syscalls::create_registry_transaction, ZwCreateRegistryTransaction(
        tx_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
    );
    typed Partial, NtOpenRegistryTransaction => crate::registry::syscalls::open_registry_transaction, ZwOpenRegistryTransaction(
        tx_handle: UserOut<'_, Handle>,
        desired_access: u32,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    safe Partial, NtCommitRegistryTransaction => crate::registry::syscalls::commit_registry_transaction, ZwCommitRegistryTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        flags: u32,
    );
    safe Partial, NtRollbackRegistryTransaction => crate::registry::syscalls::rollback_registry_transaction, ZwRollbackRegistryTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        flags: u32,
    );
    typed Implemented, NtQueryInformationTransaction => crate::transaction::syscalls::query_information_transaction, ZwQueryInformationTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    typed Implemented, NtSetInformationTransaction => crate::transaction::syscalls::set_information_transaction, ZwSetInformationTransaction(
        tx_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    typed Implemented, NtEnumerateTransactionObject => crate::transaction::syscalls::enumerate_transaction_object, ZwEnumerateTransactionObject(
        root_object_handle: nk_ntabi::ob::Handle,
        query_type: u32,
        object_cursor: UserOutBuf<'_>[cursor_length as usize],
        cursor_length: u32,
        return_length: UserOut<'_, u32>,
    );
    typed Implemented, NtFreezeTransactions => crate::transaction::syscalls::freeze_transactions_svc, ZwFreezeTransactions(
        freeze_timeout: UserIn<'_, i64>,
        thaw_timeout: UserIn<'_, i64>,
    );
    safe Implemented, NtThawTransactions => crate::transaction::syscalls::thaw_transactions, ZwThawTransactions();
    typed Implemented, NtCreateEnlistment => crate::transaction::syscalls::create_enlistment, ZwCreateEnlistment(
        en_handle: UserOut<'_, Handle>,
        desired_access: u32,
        rm_handle: nk_ntabi::ob::Handle,
        tx_handle: nk_ntabi::ob::Handle,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
        create_options: u32,
        notification_mask: u32,
        enlistment_key: UserVa,
    );
    typed Implemented, NtOpenEnlistment => crate::transaction::syscalls::open_enlistment, ZwOpenEnlistment(
        en_handle: UserOut<'_, Handle>,
        desired_access: u32,
        rm_handle: nk_ntabi::ob::Handle,
        en_guid: UserIn<'_, nk_ntabi::etw::GUID>,
        object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    );
    typed Implemented, NtQueryInformationEnlistment => crate::transaction::syscalls::query_information_enlistment, ZwQueryInformationEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserOutBuf<'_>[info_len as usize],
        info_len: u32,
        return_len: UserOut<'_, u32>,
    );
    typed Implemented, NtSetInformationEnlistment => crate::transaction::syscalls::set_information_enlistment, ZwSetInformationEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        info_class: u32,
        info_buf: UserInBuf<'_>[info_len as usize],
        info_len: u32,
    );
    typed Implemented, NtPrePrepareComplete => crate::transaction::syscalls::pre_prepare_complete, ZwPrePrepareComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtPrepareComplete => crate::transaction::syscalls::prepare_complete, ZwPrepareComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtCommitComplete => crate::transaction::syscalls::commit_complete, ZwCommitComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtRollbackComplete => crate::transaction::syscalls::rollback_complete, ZwRollbackComplete(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtRollbackEnlistment => crate::transaction::syscalls::rollback_enlistment, ZwRollbackEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtReadOnlyEnlistment => crate::transaction::syscalls::read_only_enlistment, ZwReadOnlyEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtRecoverEnlistment => crate::transaction::syscalls::recover_enlistment, ZwRecoverEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        enlistment_key: UserVa,
    );
    typed Implemented, NtSinglePhaseReject => crate::transaction::syscalls::single_phase_reject, ZwSinglePhaseReject(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtPrePrepareEnlistment => crate::transaction::syscalls::pre_prepare_enlistment, ZwPrePrepareEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtPrepareEnlistment => crate::transaction::syscalls::prepare_enlistment, ZwPrepareEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
    typed Implemented, NtCommitEnlistment => crate::transaction::syscalls::commit_enlistment, ZwCommitEnlistment(
        en_handle: nk_ntabi::ob::Handle,
        tm_virtual_clock: UserIn<'_, i64>,
    );
}

/// Print the SSDT service table for the ledger: `NK-SVC-TOTAL <count>` and
/// `NK-SVC <number> <name> <state>` for every registered service.
pub(crate) fn print_all() {
    crate::debug::print_serial(format_args!("NK-SVC-TOTAL {SERVICE_COUNT}\n"));
    for (num, slot) in HANDLERS.iter().enumerate() {
        if let Some(slot) = slot {
            crate::debug::print_serial(format_args!(
                "NK-SVC {num} {} {}\n",
                SERVICE_META[num].name,
                slot.state.name()
            ));
        }
    }
}

/// Metadata for NT service `index` (`0..SERVICE_COUNT`), if in range.
pub(crate) fn meta(index: u32) -> Option<&'static ServiceMeta> {
    SERVICE_META.get(index as usize)
}

/// Whether NT service `index` has a registered handler in `HANDLERS`.
#[cfg(feature = "selftest")]
pub(crate) fn is_registered(index: u32) -> bool {
    HANDLERS.get(index as usize).is_some_and(Option::is_some)
}

/// Per-service one-shot bitmap so repeated Ring 3 calls to an unimplemented
/// NT service cannot flood the serial console.
const UNIMPL_LOG_WORDS: usize = SERVICE_COUNT.div_ceil(64);
// ATOMIC(stat): once-per-service-number bitmask deduplicating unimplemented syscall logs
static UNIMPL_LOGGED: [core::sync::atomic::AtomicU64; UNIMPL_LOG_WORDS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; UNIMPL_LOG_WORDS];

/// Record that unimplemented service `index` has been logged; returns `true`
/// only on the first call for that service index.
fn claim_unimplemented_log_slot(index: usize) -> bool {
    let word = index / 64;
    let bit = 1u64 << (index % 64);
    (UNIMPL_LOGGED[word].fetch_or(bit, core::sync::atomic::Ordering::Relaxed) & bit) == 0
}

/// Dispatch NT service `index` with raw 64-bit argument slots.
///
/// - `index >= SERVICE_COUNT` returns `STATUS_INVALID_SYSTEM_SERVICE`.
/// - For `PreviousMode == UserMode` (unless `strict-svc=on`), an unimplemented
///   service within range logs once per service and returns
///   `STATUS_NOT_IMPLEMENTED`.
/// - For `PreviousMode == KernelMode` (or `strict-svc=on`), an unimplemented
///   service bugchecks naming the service.
///
/// # Safety
/// `args` must satisfy the contract of the invoked service for the current
/// thread's `PreviousMode`.
pub(crate) unsafe fn dispatch(index: u32, args: &[usize; MAX_SYSCALL_ARGS]) -> NTSTATUS {
    let Some(entry) = SERVICE_META.get(index as usize) else {
        return STATUS_INVALID_SYSTEM_SERVICE;
    };
    let Some(slot) = HANDLERS[index as usize] else {
        if capture::PreviousMode::current().is_user() && !debug::strict_svc() {
            if claim_unimplemented_log_slot(index as usize) {
                let pid = crate::process::process::current_pid();
                kprintln!(
                    "svc: pid={pid} unimplemented user service {} (#{:#x}) -> STATUS_NOT_IMPLEMENTED (further occurrences suppressed)",
                    entry.name,
                    index
                );
            }
            return nk_ntabi::status::STATUS_NOT_IMPLEMENTED;
        }
        debug::bugcheck(format_args!(
            "{}: NK does not implement this service (#{:#x}, args {:#x}, {:#x}, {:#x}, {:#x})",
            entry.name, index, args[0], args[1], args[2], args[3]
        ))
    };
    // SAFETY: per caller contract.
    let status = unsafe { (slot.trampoline)(args) };
    if debug::trace_miss()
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
        let pid = crate::process::process::current_pid();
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
/// Exercise `ExGetPreviousMode`, `with_user_previous_mode`, `Zw*` thunk mode
/// switching, and out-of-range SSDT dispatch.
pub(crate) fn self_test() -> Result<(), &'static str> {
    use crate::testhooks::with_user_previous_mode;
    use nk_ntabi::io::{KERNEL_MODE, USER_MODE};
    use nk_ntabi::status::STATUS_INVALID_HANDLE;

    if crate::kcore::thread::previous_mode().as_i8() != KERNEL_MODE {
        return Err("kernel thread PreviousMode did not start as KernelMode");
    }
    with_user_previous_mode(|| {
        if crate::kcore::thread::previous_mode().as_i8() != USER_MODE {
            return Err("with_user_previous_mode did not switch mode");
        }
        // Calling a Zw* thunk from UserMode must enter Nt* with KernelMode and
        // restore UserMode on return.
        let status = zw::ZwClose(nk_ntabi::ob::Handle::from_usize(0x7FFC));
        if status != STATUS_INVALID_HANDLE {
            return Err("ZwClose on an invalid handle did not return STATUS_INVALID_HANDLE");
        }
        if crate::kcore::thread::previous_mode().as_i8() != USER_MODE {
            return Err("ZwClose did not restore PreviousMode on return");
        }
        Ok(())
    })?;
    if crate::kcore::thread::previous_mode().as_i8() != KERNEL_MODE {
        return Err("with_user_previous_mode did not restore KernelMode");
    }
    let zeros = [0usize; MAX_SYSCALL_ARGS];
    let unimpl_idx = HANDLERS
        .iter()
        .position(Option::is_none)
        .ok_or("expected at least one unimplemented service slot for rate-limit check")?;
    let oob_idx = u32::try_from(SERVICE_COUNT).map_err(|_| "SERVICE_COUNT overflows u32")?;
    let unimpl_u32 = u32::try_from(unimpl_idx).map_err(|_| "unimpl_idx overflows u32")?;
    // SAFETY: out-of-range index returns STATUS_INVALID_SYSTEM_SERVICE without
    // invoking any service handler.
    let oob = unsafe { dispatch(oob_idx, &zeros) };
    let (unimpl1, unimpl2) = with_user_previous_mode(|| {
        // SAFETY: unimplemented UserMode index returns STATUS_NOT_IMPLEMENTED
        // without invoking any service handler.
        let u1 = unsafe { dispatch(unimpl_u32, &zeros) };
        // SAFETY: as above.
        let u2 = unsafe { dispatch(unimpl_u32, &zeros) };
        (u1, u2)
    });
    if oob != STATUS_INVALID_SYSTEM_SERVICE {
        return Err("out-of-range service index did not return STATUS_INVALID_SYSTEM_SERVICE");
    }
    if unimpl1 != nk_ntabi::status::STATUS_NOT_IMPLEMENTED
        || unimpl2 != nk_ntabi::status::STATUS_NOT_IMPLEMENTED
    {
        return Err("unimplemented UserMode service did not return STATUS_NOT_IMPLEMENTED");
    }
    if claim_unimplemented_log_slot(unimpl_idx) {
        return Err("unimplemented UserMode service did not suppress duplicate log lines");
    }
    // A service's arguments are taken from the slots its callers fill:
    // `NtCreateIRTimer(TimerHandle, Reserved, DesiredAccess)`, so the
    // access asked for is the third slot; the second points to the timer's
    // identifier (WinLogon's, 5).
    {
        const TIMER_QUERY_STATE_SYNC: usize = 0x0010_0001;
        let winlogon_timer: u32 = 5;
        let mut timer = nk_ntabi::ob::Handle::NULL;
        let mut args = [0usize; MAX_SYSCALL_ARGS];
        args[0] = (&raw mut timer).addr();
        args[1] = (&raw const winlogon_timer).addr();
        args[2] = TIMER_QUERY_STATE_SYNC;
        // SAFETY: kernel-mode dispatch; slot 0 is a writable local handle.
        let st = unsafe { dispatch(u32::from(nr::NtCreateIRTimer), &args) };
        if st != nk_ntabi::status::STATUS_SUCCESS {
            return Err("NtCreateIRTimer failed");
        }
        let mut basic = [0u8; 56];
        let mut len = 0u32;
        // SAFETY: valid kernel buffers.
        let qst =
            unsafe { zw::ZwQueryObject(timer, 0, basic.as_mut_ptr().cast(), 56, &raw mut len) };
        zw::ZwClose(timer);
        let granted = u32::from_le_bytes([basic[4], basic[5], basic[6], basic[7]]);
        if qst != nk_ntabi::status::STATUS_SUCCESS || granted as usize != TIMER_QUERY_STATE_SYNC {
            return Err("NtCreateIRTimer took its access from the wrong argument");
        }
    }
    capture::self_test()?;
    // Unified `ob::open_by_name` + `ob::check_access` on a boot device's default SD
    // (`\Device\RawDisk` exists on every boot on both x86-64 and arm64).
    {
        let path: alloc::vec::Vec<u16> = "\\Device\\RawDisk".encode_utf16().collect();
        let (dev, _) = crate::object::lookup(None, &path)
            .map_err(|_| "\\Device\\RawDisk was not found in the namespace")?;
        let allowed = dev.check_access(0x8000_0000, capture::PreviousMode::User, false);
        if allowed != Ok(nk_ntabi::io::FILE_GENERIC_MAPPING.GenericRead) {
            return Err("SYSTEM user-mode check on default device SD did not grant GENERIC_READ");
        }
        // Impersonate anonymous token: not in SYSTEM/Admins/World, so denied.
        let current = nk_ntabi::ob::Handle::CURRENT_THREAD;
        if zw::ZwImpersonateAnonymousToken(current) != 0 {
            return Err("ZwImpersonateAnonymousToken failed");
        }
        let denied = dev.check_access(0x8000_0000, capture::PreviousMode::User, false);
        let null_tok = nk_ntabi::ob::Handle::NULL;
        // SAFETY: clearing impersonation token on current thread.
        let _ = unsafe {
            zw::ZwSetInformationThread(
                current,
                5, // ThreadImpersonationToken
                (&raw const null_tok).cast(),
                u32::try_from(size_of::<nk_ntabi::ob::Handle>()).unwrap_or(0),
            )
        };
        if denied != Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_ACCESS_DENIED)) {
            return Err("anonymous user-mode check on default device SD was not denied");
        }
        // `MAXIMUM_ALLOWED` on an object without a security descriptor (such as
        // `\REGISTRY`) and in `KernelMode` must resolve to the type's `GenericAll`
        // rather than leaving the `MAXIMUM_ALLOWED` bit unexpanded.
        let reg_path: alloc::vec::Vec<u16> = "\\REGISTRY".encode_utf16().collect();
        let (reg, _) = crate::object::lookup(None, &reg_path)
            .map_err(|_| "\\REGISTRY was not found in the namespace")?;
        let expected_all = crate::object::object::KEY_TYPE.generic_all();
        let max_user = reg.check_access(
            nk_security::access::MAXIMUM_ALLOWED,
            capture::PreviousMode::User,
            false,
        );
        let max_kern = reg.check_access(
            nk_security::access::MAXIMUM_ALLOWED,
            capture::PreviousMode::Kernel,
            false,
        );
        if max_user != Ok(expected_all) || max_kern != Ok(expected_all) {
            return Err("MAXIMUM_ALLOWED did not resolve to KEY_TYPE GenericAll");
        }
        // Regression test for `ob::insert_named` refcount handling: creating
        // and closing named ALPC port, Job, and IoCompletion objects must not
        // double-dereference or trigger REFERENCE_BY_POINTER.
        let make_oa = |buf: &mut [u16], us: &mut UNICODE_STRING| -> OBJECT_ATTRIBUTES {
            let bytes = u16::try_from(buf.len() * 2).unwrap_or(u16::MAX);
            *us = UNICODE_STRING {
                Length: bytes,
                MaximumLength: bytes,
                Buffer: buf.as_mut_ptr(),
            };
            OBJECT_ATTRIBUTES {
                Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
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
