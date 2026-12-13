//! Access tokens as objects, and what an open carries about its
//! requestor: the subject's security context and the access state.
//!
//! A token object's body is an `nk_security::token::Token`, NK's own layout:
//! drivers treat `TOKEN` as opaque and ask about it through routines.
//! The subject context and the access state are Windows' structures
//! (`nk_ntabi::se`): a file system is handed them and reads them in
//! line, so they are filled in through raw pointers, field by field.
//!
//! A token never changes once it is made: nothing NK exports adjusts
//! one. So a token needs no lock of its own, and "locking" a subject
//! (`SeLockSubjectContext`) is what is left of Windows' routine when
//! the token lock cannot be contended: a critical region per token.

use super::impersonate;
use crate::kcore::mutex::{enter_critical_region, leave_critical_region};
use crate::memory::pool;
use crate::object::object;
use crate::process::process;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::GENERIC_MAPPING;
use nk_ntabi::se::{
    ACCESS_STATE, AUX_ACCESS_DATA, LUID, LUID_AND_ATTRIBUTES, SECURITY_SUBJECT_CONTEXT,
    SID_AND_ATTRIBUTES, TOKEN_ACCESS_INFORMATION, TOKEN_HAS_TRAVERSE_PRIVILEGE,
};
use nk_ntabi::status::*;
use nk_security::information::{Information, QueryError, token_information};
use nk_security::token::{
    ADMINISTRATORS, Privilege, SE_CHANGE_NOTIFY_PRIVILEGE, SE_GROUP_ENABLED,
    SE_GROUP_USE_FOR_DENY_ONLY, SE_PRIVILEGE_ENABLED, SidAndAttributes, Token, TokenType,
};

/// Register `TOKEN_TYPE`'s delete procedure with the object manager.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent token creation.
    unsafe {
        object::Kind::<TokenBody>::new().register(object::TypeProcedures {
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
}

/// Magic tag identifying a real kernel `TOKEN_TYPE` object body.
const MAGIC_REAL: u64 = 0x4E4B_544F_4B4E_5245;
/// Magic tag identifying a caller-buffered pseudo-token built by
/// [`SeTokenFromAccessInformation`].
const MAGIC_ACCESS_INFO: u64 = 0x4E4B_544F_4B4E_4149;

/// Weak table of live `TOKEN_TYPE` bodies keyed by their unique `TokenId` LUID
/// so `TokenLinkedToken` can pair tokens (including mutual UAC pairs) without
/// creating strong `ObRef` reference cycles. Entries are inserted on creation
/// and removed in `TokenBody::drop` before the pool block is freed.
struct TokenRegistry(alloc::collections::BTreeMap<u64, object::Weak<TokenBody, Self>>);

// SAFETY: `TokenBody::drop` removes this token's `TokenId` entry under
// `TOKEN_REGISTRY` before the OB pool block is freed.
unsafe impl object::WeakGuarded<TokenRegistry> for TokenBody {}

static TOKEN_REGISTRY: crate::kcore::SpinLock<TokenRegistry> = crate::kcore::SpinLock::new(
    crate::kcore::Rank::TableLeaf,
    TokenRegistry(alloc::collections::BTreeMap::new()),
);

/// Mutable default-SD overrides (`TokenOwner`, `TokenPrimaryGroup`,
/// `TokenDefaultDacl`) stored behind `Arc<Vec<u8>>` so `snapshot()` clones only
/// reference counts under `Rank::Descriptors` (zero pool allocation under lock)
/// and mutators drop replaced `Arc`s outside the lock.
struct TokenDefaults {
    /// Mutable session ID updated by `NtSetInformationToken(TokenSessionId)`
    /// and `ps::session::set_process_session`.
    session_id: u32,
    /// Mutable `TOKEN_MANDATORY_POLICY` flags (default `1` = `NO_WRITE_UP`).
    mandatory_policy: u32,
    /// Mutable `TokenUIAccess` flag (default `1` for system tokens).
    ui_access: u32,
    /// Mutable `TokenVirtualizationAllowed` flag.
    virtualization_allowed: u32,
    /// Mutable `TokenVirtualizationEnabled` flag.
    virtualization_enabled: u32,
    /// Mutable `TOKEN_ORIGIN.OriginatingLogonSession` LUID.
    origin: u64,
    /// `TokenId` of the token this token was derived from (via duplicate,
    /// filter, or LowBox creation), or `0` for root tokens.
    parent_token_id: u64,
    owner: Option<alloc::sync::Arc<nk_security::Sid>>,
    primary_group: Option<alloc::sync::Arc<nk_security::Sid>>,
    default_dacl: Option<Option<alloc::sync::Arc<nk_security::Acl>>>,
    /// Weak `TokenId` LUID of the linked token, resolved via `TOKEN_REGISTRY`
    /// with `ObRef::try_new` so mutual UAC pairs cannot cycle or leak.
    linked_token_id: Option<u64>,
    audit_policy: Option<alloc::sync::Arc<alloc::vec::Vec<u8>>>,
    /// Per-group live attribute masks (`SE_GROUP_*`), updated atomically by
    /// `NtAdjustGroupsToken` in a single pass under `Rank::Descriptors`.
    /// Length always equals `token.groups.len()`.
    group_attrs: alloc::vec::Vec<u32>,
}

/// Body of a kernel `TOKEN_TYPE` object.
#[repr(C)]
pub(crate) struct TokenBody {
    magic: u64,
    /// Mutable integrity-level RID (`S-1-16-<rid>`), or `u32::MAX` if no
    /// mandatory label is present (`TokenIntegrityLevel`).
    // ATOMIC(protocol(Lock-Free Publication and Claims)): monotonically lowered integrity RID updated via CAS
    integrity_rid: AtomicU32,
    /// Bitmask of currently enabled privileges (bit `1u64 << luid` for
    /// `luid < 64`), updated atomically by `NtAdjustPrivilegesToken`.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): privilege bitmask updated atomically via CAS
    enabled_privileges: AtomicU64,
    /// Mutable token fields, default owner/primary-group/DACL overrides, and
    /// live per-group attribute masks (`NtSetInformationToken`, `NtAdjustGroupsToken`).
    defaults: crate::kcore::SpinLock<TokenDefaults>,
    token: Token,
}

/// Caller-owned pseudo-token buffer produced by `SeTokenFromAccessInformation`.
/// Contains no heap allocations so caller `ExFreePool` / stack unwind never leaks.
#[repr(C)]
struct AccessInfoToken {
    magic: u64,
    info: TOKEN_ACCESS_INFORMATION,
}

/// Opaque driver-facing `PACCESS_TOKEN` pointer target at the C export boundary.
///
/// Drivers may pass either a real kernel `TOKEN_TYPE` object ([`TokenBody`],
/// magic [`MAGIC_REAL`]) or a caller-owned buffer filled by
/// [`SeTokenFromAccessInformation`] (`AccessInfoToken`, magic
/// [`MAGIC_ACCESS_INFO`], carrying NO `OBJECT_HEADER`). Keeping `DriverToken`
/// opaque (no public fields, no `Deref`) forces every driver-facing `Se*`
/// export to classify the pointer through [`resolve`] rather than assuming an
/// `OBJECT_HEADER` precedes it.
#[repr(C)]
pub(crate) struct DriverToken {
    _magic: u64,
}

impl Drop for TokenBody {
    fn drop(&mut self) {
        if self.token.token_id != 0 {
            let mut reg = TOKEN_REGISTRY.lock();
            if reg
                .0
                .get(&self.token.token_id)
                .is_some_and(|w| w.ptr_addr() == core::ptr::from_mut(self).addr())
            {
                reg.0.remove(&self.token.token_id);
            }
        }
    }
}

// SAFETY: `TOKEN_TYPE` bodies are `TokenBody`.
unsafe impl object::TypedBody for TokenBody {
    const TYPE: &'static object::ObjectType = &object::TOKEN_TYPE;
}

crate::define_right!(TokenBody =>
    pub(crate) struct TokenAssignPrimary = 0x0001;
    pub(crate) struct TokenDuplicate = 0x0002;
    pub(crate) struct TokenImpersonate = 0x0004;
    pub(crate) struct TokenQuery = 0x0008;
    pub(crate) struct TokenQuerySource = 0x0010;
    pub(crate) struct TokenAdjustPrivileges = 0x0020;
    pub(crate) struct TokenAdjustGroups = 0x0040;
    pub(crate) struct TokenAdjustDefault = 0x0080;
    pub(crate) struct TokenAdjustSessionId = 0x0100;
);

// SAFETY: `TokenBody` is `Sync` and never mutated without interior synchronization:
// `magic` and `token` are immutable after `create_in_place`; mutable scalar fields
// use atomics; `defaults` (including `group_attrs`) is guarded by a `SpinLock`;
// and drivers treat `PACCESS_TOKEN` as opaque (`DriverToken`).
unsafe impl object::SafeBody for TokenBody {}

/// Result of classifying a driver-facing `PACCESS_TOKEN` pointer via
/// [`DriverToken::classify`].
pub(crate) enum TokenKind<'a> {
    /// A real kernel `TOKEN_TYPE` object body (`MAGIC_REAL`).
    Real(&'a TokenBody),
    /// A caller-owned pseudo-token buffer from [`SeTokenFromAccessInformation`]
    /// (`MAGIC_ACCESS_INFO`, carrying no `OBJECT_HEADER`).
    AccessInfo(alloc::boxed::Box<(Token, Option<Token>)>),
}

impl DriverToken {
    /// Classify a driver-facing `PACCESS_TOKEN` pointer without ever reading an
    /// `OBJECT_HEADER`. Returns `None` if `ptr` is null, unrecognized, or an
    /// access-info pseudo-token with invalid SIDs (fail-closed).
    ///
    /// # Safety
    /// `ptr` is null, a live `TOKEN_TYPE` body, or a buffer initialized by
    /// [`SeTokenFromAccessInformation`].
    pub(crate) unsafe fn classify<'a>(ptr: *mut Self) -> Option<TokenKind<'a>> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: both `TokenBody` and `AccessInfoToken` start with `magic: u64`.
        let magic = unsafe { ptr.cast::<u64>().read_unaligned() };
        match magic {
            MAGIC_REAL => {
                // SAFETY: `MAGIC_REAL` identifies a live `TokenBody` per contract.
                Some(TokenKind::Real(unsafe { &*ptr.cast::<TokenBody>() }))
            }
            MAGIC_ACCESS_INFO => {
                let info_ptr = ptr
                    .wrapping_byte_add(core::mem::offset_of!(AccessInfoToken, info))
                    .cast::<TOKEN_ACCESS_INFORMATION>();
                // SAFETY: per the contract, `info_ptr` points to a valid `TOKEN_ACCESS_INFORMATION`.
                let pair = unsafe { from_access_info(info_ptr) }?;
                Some(TokenKind::AccessInfo(alloc::boxed::Box::new(pair)))
            }
            _ => None,
        }
    }
}

/// The next locally unique identifier. Windows keeps the values below
/// 1000 for well-known ones (`SYSTEM_LUID` is 999).
// ATOMIC(stat): monotonic LUID generator
static NEXT_LUID: AtomicU64 = AtomicU64::new(1000);

/// A number no other call returns until the machine stops: what names
/// a token, a change to one, or an open in progress.
pub(crate) fn allocate_luid() -> u64 {
    NEXT_LUID.fetch_add(1, Ordering::Relaxed)
}

/// Allocate a non-zero session-unique AppContainer number (`TokenAppContainerNumber`).
pub(crate) fn allocate_appcontainer_number() -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "AppContainer number is a 32-bit identifier derived from monotonic NEXT_LUID"
    )]
    let raw = (allocate_luid() as u32) & 0x7FFF_FFFF;
    if raw == 0 { 1 } else { raw }
}

/// A token object holding `token`, with one reference: the caller's.
/// The token is given its own id and modification id.
pub(crate) fn create(token: Token) -> Option<object::ObRef<TokenBody>> {
    create_with_descriptor(token, None)
}

fn create_with_descriptor(
    mut token: Token,
    descriptor: Option<&[u8]>,
) -> Option<object::ObRef<TokenBody>> {
    token.token_id = allocate_luid();
    token.modified_id = allocate_luid();
    let initial_session = token.session_id;
    let initial_mandatory = token.mandatory_policy;
    let initial_ui_access = token.ui_access;
    let initial_virt_allowed = token.virtualization_allowed;
    let initial_virt = token.virtualization_enabled;
    let initial_integrity = if token
        .groups
        .iter()
        .any(|g| (g.attributes & nk_security::token::SE_GROUP_INTEGRITY) != 0)
    {
        token.integrity_level()
    } else {
        u32::MAX
    };
    let initial_origin = token.origin;
    let mut enabled_mask = 0u64;
    for p in &token.privileges {
        if p.luid < 64 && (p.attributes & SE_PRIVILEGE_ENABLED) != 0 {
            enabled_mask |= 1u64 << p.luid;
        }
    }
    let group_attrs: alloc::vec::Vec<u32> = token.groups.iter().map(|g| g.attributes).collect();
    let held = object::create_in_place(object::InitValue(TokenBody {
        magic: MAGIC_REAL,
        integrity_rid: AtomicU32::new(initial_integrity),
        enabled_privileges: AtomicU64::new(enabled_mask),
        defaults: crate::kcore::SpinLock::new(
            crate::kcore::Rank::Descriptors,
            TokenDefaults {
                session_id: initial_session,
                mandatory_policy: initial_mandatory,
                ui_access: initial_ui_access,
                virtualization_allowed: initial_virt_allowed,
                virtualization_enabled: initial_virt,
                origin: initial_origin,
                parent_token_id: 0,
                owner: None,
                primary_group: None,
                default_dacl: None,
                linked_token_id: None,
                audit_policy: None,
                group_attrs,
            },
        ),
        token,
    }))?;
    if let Some(descriptor) = descriptor {
        if !crate::object::security::set_typed(&held, descriptor) {
            return None;
        }
    } else {
        // SAFETY: `held` owns a live freshly created `TOKEN_TYPE` object.
        unsafe {
            let _ = crate::security::assign_default_sd(held.as_ptr().cast(), false);
        }
    }
    let tid = held.token.token_id;
    if tid != 0 {
        let mut reg = TOKEN_REGISTRY.lock();
        let (table, witness) = reg.split_mut();
        table.0.insert(tid, object::Weak::new(&held, witness));
    }
    Some(held)
}

/// Valid flag bits for [`TokenBody::filter`] / `NtFilterToken` / `SeFilterToken`.
pub(super) const FILTER_DISABLE_MAX_PRIVILEGE: u32 = 0x1;
pub(super) const FILTER_SANDBOX_INERT: u32 = 0x2;
pub(super) const FILTER_LUA_TOKEN: u32 = 0x4;
pub(super) const FILTER_WRITE_RESTRICTED: u32 = 0x8;
pub(super) const FILTER_VALID_FLAGS: u32 = FILTER_DISABLE_MAX_PRIVILEGE
    | FILTER_SANDBOX_INERT
    | FILTER_LUA_TOKEN
    | FILTER_WRITE_RESTRICTED;

/// [`SeFilterToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sefiltertoken):
/// create a restricted copy of `existing_token` (disabling requested SIDs when
/// `sids_to_disable` is provided) and return a referenced pointer in `*new_token`.
pub(super) fn filter_token_core(
    existing_token: &TokenBody,
    flags: u32,
    sids_to_disable: crate::syscall::capture::UserCounted<
        '_,
        crate::syscall::capture::TokenGroupsSpec,
    >,
    privileges_to_delete: crate::syscall::capture::UserCounted<
        '_,
        crate::syscall::capture::TokenPrivilegesSpec,
    >,
    restricted_sids: crate::syscall::capture::UserCounted<
        '_,
        crate::syscall::capture::TokenGroupsSpec,
    >,
) -> Result<object::ObRef<TokenBody>, NTSTATUS> {
    if (flags & !FILTER_VALID_FLAGS) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut restricted_list: alloc::vec::Vec<nk_security::Sid> = alloc::vec::Vec::new();
    if let Some(entries) = restricted_sids.capture_entries(1024)? {
        for entry in entries {
            let sid = entry
                .nested_user_self_delimited(crate::syscall::capture::fields::SID_AND_ATTRIBUTES_SID)
                .capture_sid()?;
            if restricted_list.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            restricted_list.push(sid);
        }
    }
    if (flags & FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut disable_list: alloc::vec::Vec<nk_security::Sid> = alloc::vec::Vec::new();
    if let Some(entries) = sids_to_disable.capture_entries(1024)? {
        for entry in entries {
            let sid_sd = entry.nested_user_self_delimited(
                crate::syscall::capture::fields::SID_AND_ATTRIBUTES_SID,
            );
            if sid_sd.is_null() {
                continue;
            }
            let sid = sid_sd.capture_sid()?;
            if disable_list.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            disable_list.push(sid);
        }
    }
    let mut delete_privs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    if let Some(entries) = privileges_to_delete.capture_entries(1024)? {
        for entry in entries {
            let luid = u64::from(entry.Luid.LowPart)
                | (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32);
            if delete_privs.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            delete_privs.push(luid);
        }
    }
    existing_token.filter(flags, &disable_list, &delete_privs, &restricted_list)
}

/// # Safety
/// `existing_token` is a live referenced token object (or pseudo-token, which is
/// rejected with `STATUS_INVALID_PARAMETER`); `new_token` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeFilterToken(
    existing_token: *mut DriverToken,
    flags: u32,
    sids_to_disable: *const c_void,
    privileges_to_delete: *const c_void,
    restricted_sids: *const c_void,
    new_token: *mut *mut TokenBody,
) -> NTSTATUS {
    if existing_token.is_null() || new_token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; classify before forming `&TokenBody`.
    let Some(TokenKind::Real(existing)) = (unsafe { DriverToken::classify(existing_token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if (flags & !FILTER_VALID_FLAGS) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract guarantees non-null `TOKEN_GROUPS`/`TOKEN_PRIVILEGES` pointers start with a readable `u32` count.
    let read_u32 = |p: *const c_void| unsafe { p.cast::<u32>().read_unaligned() };
    let read_kernel_groups = |raw: *const c_void,
                              skip_null: bool|
     -> Result<alloc::vec::Vec<nk_security::Sid>, NTSTATUS> {
        if raw.is_null() {
            return Ok(alloc::vec::Vec::new());
        }
        let count = read_u32(raw) as usize;
        if count > 1024 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut out = crate::rt::try_vec_with_capacity(count)?;
        let entries_base = raw
            .cast::<u8>()
            .wrapping_add(8)
            .cast::<nk_ntabi::se::SID_AND_ATTRIBUTES>();
        for i in 0..count {
            let entry_ptr = entries_base.wrapping_add(i);
            // SAFETY: `raw` holds `count` `SID_AND_ATTRIBUTES` entries per kernel DDI contract.
            let entry = unsafe { entry_ptr.read_unaligned() };
            let sid_ptr = entry.Sid;
            if sid_ptr.is_null() {
                if skip_null {
                    continue;
                }
                return Err(STATUS_INVALID_SID);
            }
            // SAFETY: kernel DDI contract guarantees non-null `entry.Sid` is a readable kernel SID.
            let Some((buf, len)) = (unsafe { super::sid::copy(sid_ptr.cast()) }) else {
                return Err(STATUS_INVALID_SID);
            };
            let mut v = crate::rt::try_vec_with_capacity(len)?;
            v.extend_from_slice(&buf[..len]);
            let sid = nk_security::Sid::from_vec(v).ok_or(STATUS_INVALID_SID)?;
            out.push(sid);
        }
        Ok(out)
    };
    let restricted_list = match read_kernel_groups(restricted_sids, false) {
        Ok(v) => v,
        Err(st) => return st,
    };
    if (flags & FILTER_WRITE_RESTRICTED) != 0 && restricted_list.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let disable_list = match read_kernel_groups(sids_to_disable, true) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let mut delete_privs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    if !privileges_to_delete.is_null() {
        let count = read_u32(privileges_to_delete) as usize;
        if count > 1024 {
            return STATUS_INVALID_PARAMETER;
        }
        if delete_privs.try_reserve(count).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let entries_base = privileges_to_delete
            .cast::<u8>()
            .wrapping_add(4)
            .cast::<nk_ntabi::se::LUID_AND_ATTRIBUTES>();
        for i in 0..count {
            let entry_ptr = entries_base.wrapping_add(i);
            // SAFETY: `privileges_to_delete` holds `count` `LUID_AND_ATTRIBUTES` entries per contract.
            let entry = unsafe { entry_ptr.read_unaligned() };
            let luid = u64::from(entry.Luid.LowPart)
                | (u64::from(entry.Luid.HighPart.cast_unsigned()) << 32);
            delete_privs.push(luid);
        }
    }
    let body = match existing.filter(flags, &disable_list, &delete_privs, &restricted_list) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `into_typed_raw` transfers one caller reference.
    unsafe { new_token.write(body.into_typed_raw()) };
    STATUS_SUCCESS
}

impl TokenBody {
    /// Immutable base [`Token`] of this `TOKEN_TYPE` object.
    #[inline]
    pub(crate) fn token(&self) -> &Token {
        &self.token
    }

    /// Read this token's session ID.
    #[inline]
    pub(crate) fn session_id(&self) -> u32 {
        self.defaults.lock().session_id
    }

    /// Update this token's session ID (`TokenSessionId`).
    #[inline]
    pub(crate) fn set_session_id(&self, session_id: u32) {
        self.defaults.lock().session_id = session_id;
    }

    /// Update this token's mandatory policy (`TokenMandatoryPolicy`).
    #[inline]
    pub(crate) fn set_mandatory_policy(&self, policy: u32) {
        self.defaults.lock().mandatory_policy = policy;
    }

    /// Update this token's UIAccess flag (`TokenUIAccess`).
    #[inline]
    pub(crate) fn set_ui_access(&self, ui_access: u32) {
        self.defaults.lock().ui_access = ui_access;
    }

    /// Update this token's virtualization flag (`TokenVirtualizationEnabled`).
    #[inline]
    pub(crate) fn set_virtualization_enabled(&self, enabled: u32) {
        self.defaults.lock().virtualization_enabled = enabled;
    }

    /// Update this token's `TokenVirtualizationAllowed` flag.
    #[inline]
    pub(crate) fn set_virtualization_allowed(&self, val: u32) {
        self.defaults.lock().virtualization_allowed = val;
    }

    /// Update this token's originating logon session (`TokenOrigin`).
    #[inline]
    pub(crate) fn set_origin(&self, origin: u64) {
        self.defaults.lock().origin = origin;
    }

    /// Read this token's originating logon session (`TokenOrigin`).
    #[inline]
    pub(crate) fn origin(&self) -> u64 {
        self.defaults.lock().origin
    }

    /// Record the parent `TokenId` and inherited `TokenOrigin` for a derived
    /// token (duplicated, filtered, or LowBox).
    pub(crate) fn set_parent(&self, parent_token_id: u64, origin: u64) {
        let mut d = self.defaults.lock();
        d.parent_token_id = parent_token_id;
        if origin != 0 {
            d.origin = origin;
        }
    }

    /// Windows `SeIsChildTokenByPointer` / sibling check: whether `target` may
    /// be assigned as a primary token by a caller holding `self` without
    /// requiring `SeAssignPrimaryTokenPrivilege` (same logon session,
    /// originating logon session equals caller's logon session, or derived
    /// directly from `self`).
    pub(crate) fn is_child_or_sibling(&self, target: &TokenBody) -> bool {
        let caller_auth = self.token.authentication_id;
        if target.token.authentication_id == caller_auth {
            return true;
        }
        let d = target.defaults.lock();
        if d.origin != 0 && d.origin == caller_auth {
            return true;
        }
        d.parent_token_id != 0 && d.parent_token_id == self.token.token_id
    }

    /// Read the authentication LUID (`AuthenticationId`) of this token.
    #[inline]
    pub(crate) fn authentication_id(&self) -> u64 {
        self.token.authentication_id
    }

    /// Atomically check whether `luid` is currently enabled in this token
    /// (reflecting live `NtAdjustPrivilegesToken` updates).
    pub(crate) fn privilege_enabled(&self, luid: u64) -> bool {
        if luid < 64 {
            (self.enabled_privileges.load(Ordering::Acquire) & (1u64 << luid)) != 0
        } else {
            self.token.privilege_enabled(luid)
        }
    }

    /// Atomically lower (or keep equal) the token's mandatory integrity RID via
    /// CAS when `allow_raise` is false; if `allow_raise` is true, unconditionally
    /// stores `new_rid`. Returns `false` if `!allow_raise && new_rid > cur_rid`.
    pub(crate) fn try_set_integrity_rid(&self, new_rid: u32, allow_raise: bool) -> bool {
        let atom = &self.integrity_rid;
        if allow_raise {
            atom.store(new_rid, Ordering::Release);
            return true;
        }
        let mut raw = atom.load(Ordering::Acquire);
        loop {
            let cur = if raw == u32::MAX { 0 } else { raw };
            if new_rid > cur {
                return false;
            }
            match atom.compare_exchange_weak(raw, new_rid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => raw = now,
            }
        }
    }

    /// Atomically validate that `sid` is a permissible owner for this token
    /// (its user or a live group with `SE_GROUP_OWNER` and not deny-only, or
    /// any SID when `allow_arbitrary` is true) and update `TokenOwner` under
    /// `self.defaults.lock()`, dropping any replaced `Arc` outside the lock.
    pub(crate) fn try_set_owner(&self, sid: nk_security::Sid, allow_arbitrary: bool) -> bool {
        const SE_GROUP_OWNER: u32 = nk_security::token::SE_GROUP_OWNER;
        let next = alloc::sync::Arc::new(sid);
        let old = {
            let mut d = self.defaults.lock();
            let allowed = allow_arbitrary
                || (self.token.user.sid == *next
                    && (self.token.user.attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0)
                || self
                    .token
                    .groups
                    .iter()
                    .zip(d.group_attrs.iter())
                    .any(|(g, &attrs)| {
                        g.sid == *next
                            && (attrs & SE_GROUP_OWNER) != 0
                            && (attrs & SE_GROUP_USE_FOR_DENY_ONLY) == 0
                    });
            if !allowed {
                return false;
            }
            d.owner.replace(next)
        };
        drop(old);
        true
    }

    /// Apply a decoded [`nk_security::information::TokenSet`] mutation to this token.
    pub(crate) fn apply_set(
        &self,
        op: nk_security::information::TokenSet,
        allow_raise_integrity: bool,
        allow_arbitrary_owner: bool,
    ) -> Result<(), NTSTATUS> {
        use nk_security::information::TokenSet;
        match op {
            TokenSet::SessionId(sid) => self.set_session_id(sid),
            TokenSet::MandatoryPolicy(policy) => self.set_mandatory_policy(policy),
            TokenSet::UiAccess(val) => self.set_ui_access(val),
            TokenSet::VirtualizationEnabled(val) => self.set_virtualization_enabled(val),
            TokenSet::Origin(origin) => self.set_origin(origin),
            TokenSet::VirtualizationAllowed(val) => self.set_virtualization_allowed(val),
            TokenSet::IntegrityLevel { rid } => {
                if !self.try_set_integrity_rid(rid, allow_raise_integrity) {
                    return Err(STATUS_PRIVILEGE_NOT_HELD);
                }
            }
            TokenSet::Owner(sid) => {
                if !self.try_set_owner(sid, allow_arbitrary_owner) {
                    return Err(STATUS_INVALID_OWNER);
                }
            }
            TokenSet::PrimaryGroup(sid) => self.set_primary_group(sid),
            TokenSet::DefaultDacl(dacl) => self.set_default_dacl(dacl),
            TokenSet::SessionReference(_) => {}
            TokenSet::LinkedToken(linked_id) => self.set_linked_token(linked_id),
            TokenSet::AuditPolicy(policy) => self.set_audit_policy(policy),
        }
        Ok(())
    }

    /// Update the token's default primary group SID (`TokenPrimaryGroup`),
    /// dropping any replaced value outside the spinlock.
    pub(crate) fn set_primary_group(&self, sid: nk_security::Sid) {
        let next = alloc::sync::Arc::new(sid);
        let old = self.defaults.lock().primary_group.replace(next);
        drop(old);
    }

    /// Update the token's default DACL (`TokenDefaultDacl`), dropping any
    /// replaced value outside the spinlock.
    pub(crate) fn set_default_dacl(&self, dacl: Option<nk_security::Acl>) {
        let next = dacl.map(alloc::sync::Arc::new);
        let old = self.defaults.lock().default_dacl.replace(next);
        drop(old);
    }

    /// This token's unique `TokenId` LUID.
    pub(crate) fn token_id(&self) -> u64 {
        self.token.token_id
    }

    /// Update the token's UAC linked token (`TokenLinkedToken`) by weak
    /// `TokenId` LUID so mutual UAC pairs never form strong reference cycles.
    pub(crate) fn set_linked_token(&self, linked_id: Option<u64>) {
        self.defaults.lock().linked_token_id = linked_id;
    }

    /// Upgrade and return a counted reference to this token's linked token, if
    /// it is still live.
    pub(crate) fn linked_token(&self) -> Option<object::ObRef<TokenBody>> {
        let id = self.defaults.lock().linked_token_id?;
        let mut reg = TOKEN_REGISTRY.lock();
        let (table, witness) = reg.split_mut();
        // SAFETY: `TokenBody::drop` removes this `TokenId` entry under
        // `TOKEN_REGISTRY` before freeing the pool block; `witness` proves the
        // lock is held while `upgrade` atomically bumps the refcount.
        unsafe { table.0.get(&id)?.upgrade(witness) }
    }

    /// Update the token's per-token audit policy blob (`TokenAuditPolicy`),
    /// dropping any replaced buffer outside the spinlock.
    pub(crate) fn set_audit_policy(&self, policy: Option<alloc::vec::Vec<u8>>) {
        let next = policy.map(alloc::sync::Arc::new);
        let old = core::mem::replace(&mut self.defaults.lock().audit_policy, next);
        drop(old);
    }

    /// Build a cloned `Token` snapshot reflecting live mutable defaults,
    /// `enabled_privileges`, `group_attrs`, `integrity_rid`, and default SD
    /// overrides.
    pub(crate) fn snapshot(&self) -> Token {
        let mut tok = self.token.clone();
        let mask = self.enabled_privileges.load(Ordering::Acquire);
        for p in &mut tok.privileges {
            if p.luid < 64 {
                if (mask & (1u64 << p.luid)) != 0 {
                    p.attributes |= SE_PRIVILEGE_ENABLED;
                } else {
                    p.attributes &= !SE_PRIVILEGE_ENABLED;
                }
            }
        }
        // Copy live defaults, group attributes, and clone only `Arc` handles
        // under `Rank::Descriptors` (zero pool allocations under the spin lock).
        let (ov_owner, ov_pg, ov_dacl) = {
            let d = self.defaults.lock();
            tok.session_id = d.session_id;
            tok.origin = d.origin;
            tok.mandatory_policy = d.mandatory_policy;
            tok.ui_access = d.ui_access;
            tok.virtualization_allowed = d.virtualization_allowed;
            tok.virtualization_enabled = d.virtualization_enabled;
            for (g, &attr) in tok.groups.iter_mut().zip(d.group_attrs.iter()) {
                g.attributes = attr;
            }
            (
                d.owner.clone(),
                d.primary_group.clone(),
                d.default_dacl.clone(),
            )
        };
        let integrity_rid = self.integrity_rid.load(Ordering::Acquire);
        if integrity_rid != u32::MAX {
            let label_sid =
                nk_security::Sid::new(16, &[integrity_rid]).expect("integrity SID is valid");
            if let Some(label) = tok
                .groups
                .iter_mut()
                .find(|g| (g.attributes & nk_security::token::SE_GROUP_INTEGRITY) != 0)
            {
                label.sid = label_sid;
            } else {
                tok.groups.push(SidAndAttributes {
                    sid: label_sid,
                    attributes: nk_security::token::SE_GROUP_INTEGRITY
                        | nk_security::token::SE_GROUP_INTEGRITY_ENABLED,
                });
            }
        }
        if let Some(owner) = ov_owner {
            tok.owner = (*owner).clone();
        }
        if let Some(pg) = ov_pg {
            tok.primary_group = (*pg).clone();
        }
        if let Some(dacl) = ov_dacl {
            tok.default_dacl = dacl.map(|a| (*a).clone());
        }
        tok
    }

    /// Create a restricted copy of `self` using already-captured SID and
    /// privilege lists, propagating parent/origin metadata.
    pub(crate) fn filter(
        &self,
        flags: u32,
        sids_to_disable: &[nk_security::Sid],
        privileges_to_delete: &[u64],
        restricted_sids: &[nk_security::Sid],
    ) -> Result<object::ObRef<TokenBody>, NTSTATUS> {
        const SE_GROUP_OWNER: u32 = 0x0000_0008;
        const RESTRICTED_ATTRS: u32 = nk_security::token::SE_GROUP_MANDATORY
            | nk_security::token::SE_GROUP_ENABLED_BY_DEFAULT
            | SE_GROUP_ENABLED;

        if (flags & !FILTER_VALID_FLAGS) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut new_restricted: alloc::vec::Vec<SidAndAttributes> = alloc::vec::Vec::new();
        for sid in restricted_sids {
            if !new_restricted.iter().any(|r| r.sid == *sid) {
                if new_restricted.try_reserve(1).is_err() {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                new_restricted.push(SidAndAttributes {
                    sid: sid.clone(),
                    attributes: RESTRICTED_ATTRS,
                });
            }
        }
        if (flags & FILTER_WRITE_RESTRICTED) != 0 && new_restricted.is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut copy = self.snapshot();
        let parent_id = self.token.token_id;
        let orig = self.origin();
        copy.token_id = allocate_luid();
        copy.modified_id = allocate_luid();
        if !new_restricted.is_empty() {
            copy.apply_restricted_sids(new_restricted, (flags & FILTER_WRITE_RESTRICTED) != 0);
        }
        if (flags & FILTER_DISABLE_MAX_PRIVILEGE) != 0 {
            copy.privileges
                .retain(|p| p.luid == SE_CHANGE_NOTIFY_PRIVILEGE);
        }
        if (flags & FILTER_LUA_TOKEN) != 0 {
            for g in &mut copy.groups {
                if g.sid.as_slice() == ADMINISTRATORS || (g.attributes & SE_GROUP_OWNER) != 0 {
                    g.attributes &= !(SE_GROUP_ENABLED | SE_GROUP_OWNER);
                    g.attributes |= SE_GROUP_USE_FOR_DENY_ONLY;
                }
            }
            // Standard user privileges kept on a split LUA token (Shutdown=19,
            // ChangeNotify=23, Undock=25, IncreaseWorkingSet=33, TimeZone=34).
            copy.privileges
                .retain(|p| matches!(p.luid, 19 | 23 | 25 | 33 | 34));
        }
        for sid_bytes in sids_to_disable {
            if copy.user.sid.as_slice() == sid_bytes.as_slice() {
                copy.user.attributes |= SE_GROUP_USE_FOR_DENY_ONLY;
            }
            for g in &mut copy.groups {
                if g.sid.as_slice() == sid_bytes.as_slice() {
                    g.attributes &= !SE_GROUP_ENABLED;
                    g.attributes |= SE_GROUP_USE_FOR_DENY_ONLY;
                }
            }
        }
        for &luid in privileges_to_delete {
            copy.privileges.retain(|p| p.luid != luid);
        }
        let Some(body) = create(copy) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        body.set_parent(parent_id, orig);
        Ok(body)
    }

    /// Adjust group enablement on this token (`NtAdjustGroupsToken`).
    /// Validates mandatory-group constraints and optional `prev_buf_cap` before
    /// mutating any group slot.
    pub(crate) fn adjust_groups(
        &self,
        reset_to_default: bool,
        reqs: &[(nk_security::Sid, u32)],
        prev_buf_cap: Option<u32>,
    ) -> AdjustGroupsOutcome {
        const SE_GROUP_MANDATORY: u32 = 0x1;
        const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x2;
        const SE_GROUP_INTEGRITY: u32 = 0x20;
        const IMMUTABLE: u32 = SE_GROUP_MANDATORY | SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY;
        const STATUS_CANT_DISABLE_MANDATORY: NTSTATUS = 0xC000_005D_u32 as NTSTATUS;

        // Validate before locking: attempting to disable a mandatory group fails
        // atomically with `STATUS_CANT_DISABLE_MANDATORY`.
        if !reset_to_default {
            for (sid, attrs) in reqs {
                if (*attrs & SE_GROUP_ENABLED) == 0
                    && let Some(g) = self
                        .token
                        .groups
                        .iter()
                        .find(|g| g.sid.as_slice() == sid.as_slice())
                    && (g.attributes & SE_GROUP_MANDATORY) != 0
                {
                    return AdjustGroupsOutcome::Error(STATUS_CANT_DISABLE_MANDATORY);
                }
            }
        }

        // Pre-reserve outside `Rank::Descriptors` so the locked pass performs
        // zero heap allocations.
        let max_changes = if reset_to_default {
            self.token.groups.len()
        } else {
            reqs.len()
        };
        let mut changed: alloc::vec::Vec<(usize, u32)> = alloc::vec::Vec::new();
        if changed.try_reserve(max_changes).is_err() {
            return AdjustGroupsOutcome::Error(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
        }

        let (all_assigned, needed) = {
            let mut d = self.defaults.lock();
            let mut all_assigned = true;
            let mut sid_bytes_total = 0usize;
            if reset_to_default {
                for (idx, g) in self.token.groups.iter().enumerate() {
                    if (g.attributes & IMMUTABLE) != 0 {
                        continue;
                    }
                    let want_enabled = (g.attributes & SE_GROUP_ENABLED_BY_DEFAULT) != 0;
                    let old = d.group_attrs[idx];
                    if ((old & SE_GROUP_ENABLED) != 0) != want_enabled {
                        d.group_attrs[idx] = if want_enabled {
                            old | SE_GROUP_ENABLED
                        } else {
                            old & !SE_GROUP_ENABLED
                        };
                        changed.push((idx, old));
                        sid_bytes_total += (g.sid.len() + 3) & !3;
                    }
                }
            } else {
                for (sid, attrs) in reqs {
                    let Some((idx, g)) = self
                        .token
                        .groups
                        .iter()
                        .enumerate()
                        .find(|(_, g)| g.sid.as_slice() == sid.as_slice())
                    else {
                        all_assigned = false;
                        continue;
                    };
                    if (g.attributes & IMMUTABLE) != 0 {
                        continue;
                    }
                    let want_enabled = (*attrs & SE_GROUP_ENABLED) != 0;
                    let old = d.group_attrs[idx];
                    if ((old & SE_GROUP_ENABLED) != 0) != want_enabled {
                        d.group_attrs[idx] = if want_enabled {
                            old | SE_GROUP_ENABLED
                        } else {
                            old & !SE_GROUP_ENABLED
                        };
                        changed.push((idx, old));
                        sid_bytes_total += (g.sid.len() + 3) & !3;
                    }
                }
            }
            let needed =
                u32::try_from(8 + changed.len() * 16 + sid_bytes_total).unwrap_or(u32::MAX);
            if let Some(cap) = prev_buf_cap
                && cap < needed
            {
                // Roll back in reverse order while still holding `defaults` so
                // no concurrent reader ever observes partial changes.
                for &(idx, old) in changed.iter().rev() {
                    d.group_attrs[idx] = old;
                }
                return AdjustGroupsOutcome::BufferTooSmall(needed);
            }
            (all_assigned, needed)
        };

        let mut prev = alloc::vec::Vec::new();
        for (idx, old) in changed {
            prev.push((self.token.groups[idx].sid.as_bytes().to_vec(), old));
        }
        AdjustGroupsOutcome::Applied((prev, all_assigned), needed)
    }

    /// Adjust privileges on this token (`NtAdjustPrivilegesToken`).
    ///
    /// When `prev_buf_cap` is `Some(cap)`, verifies the caller's `PreviousState`
    /// buffer is large enough BEFORE atomically committing the new privilege
    /// mask; on [`AdjustPrivilegesOutcome::BufferTooSmall`], no privileges are
    /// modified.
    pub(crate) fn adjust_privileges(
        &self,
        disable_all: bool,
        reqs: &[(u64, u32)],
        prev_buf_cap: Option<u32>,
    ) -> AdjustPrivilegesOutcome {
        let mut old_mask = self.enabled_privileges.load(Ordering::Acquire);
        loop {
            let mut prev = alloc::vec::Vec::new();
            let (new_mask, all_assigned) = if disable_all {
                for p in &self.token.privileges {
                    if p.luid < 64 && (old_mask & (1u64 << p.luid)) != 0 {
                        prev.push((p.luid, p.attributes | SE_PRIVILEGE_ENABLED));
                    }
                }
                (0u64, true)
            } else {
                let mut cur_mask = old_mask;
                let mut all_assigned = true;
                for &(luid, attrs) in reqs {
                    let Some(held) = self.token.privileges.iter().find(|p| p.luid == luid) else {
                        all_assigned = false;
                        continue;
                    };
                    if luid >= 64 {
                        continue;
                    }
                    let bit = 1u64 << luid;
                    let enable = (attrs & SE_PRIVILEGE_ENABLED) != 0;
                    let was_enabled = (cur_mask & bit) != 0;
                    if enable {
                        cur_mask |= bit;
                    } else {
                        cur_mask &= !bit;
                    }
                    if was_enabled != enable {
                        let old_attrs = if was_enabled {
                            held.attributes | SE_PRIVILEGE_ENABLED
                        } else {
                            held.attributes & !SE_PRIVILEGE_ENABLED
                        };
                        prev.push((luid, old_attrs));
                    }
                }
                (cur_mask, all_assigned)
            };

            let needed =
                u32::try_from(4 + prev.len() * size_of::<nk_ntabi::se::LUID_AND_ATTRIBUTES>())
                    .unwrap_or(u32::MAX);
            if let Some(cap) = prev_buf_cap
                && cap < needed
            {
                return AdjustPrivilegesOutcome::BufferTooSmall(needed);
            }

            match self.enabled_privileges.compare_exchange_weak(
                old_mask,
                new_mask,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return AdjustPrivilegesOutcome::Applied((prev, all_assigned), needed),
                Err(actual) => old_mask = actual,
            }
        }
    }

    /// Create a new token object that is a copy of `self`, of type `new_type`
    /// at `level` (`Token::duplicate`), with one reference owned by the
    /// returned [`object::ObRef`]. `None` without memory.
    pub(crate) fn duplicate(
        &self,
        new_type: TokenType,
        level: u32,
        effective_only: bool,
    ) -> Option<object::ObRef<TokenBody>> {
        let snap = self.snapshot();
        let parent_id = snap.token_id;
        let orig = self.origin();
        let created = create(snap.duplicate(new_type, level, effective_only))?;
        created.set_parent(parent_id, orig);
        Some(created)
    }
}

/// Duplicate a primary token for a newly created process (`SeSubProcessToken`),
/// deriving the child token's security descriptor from the child token's own
/// `Owner`, `PrimaryGroup`, `DefaultDacl`, and mandatory integrity label rather
/// than from the creating thread's default security descriptor.
pub(crate) fn duplicate_for_sub_process(
    source: &object::ObRef<TokenBody>,
) -> Result<object::ObRef<TokenBody>, NTSTATUS> {
    let snap = source.snapshot();
    let child = snap.duplicate(TokenType::Primary, 0, false);
    let mapping = super::access::mapping_of_ref(&object::TOKEN_TYPE.generic_mapping_copy());
    let sd_bytes = nk_security::assign::assign_sub_process_token_security(&child, mapping)
        .map_err(|_| STATUS_INVALID_ACL)?;
    let dup =
        create_with_descriptor(child, Some(&sd_bytes)).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    dup.set_parent(snap.token_id, snap.origin);
    Ok(dup)
}

/// Snapshot the current thread's effective token (client impersonation token if
/// impersonating, else current process's primary token). Returns `None` only
/// during early boot before `PsInitialSystemProcess` exists.
pub(crate) fn snapshot_current_effective() -> Option<Token> {
    if let Some(cur) = crate::kcore::thread::CurrentThread::get() {
        let (tok, imp_level) = cur.effective_token()?;
        let mut snap = tok.snapshot();
        if let Some(level) = imp_level {
            snap.token_type = TokenType::Impersonation;
            snap.impersonation_level = level;
        }
        return Some(snap);
    }
    let sys = process::system();
    if sys.is_null() {
        return None;
    }
    // SAFETY: `sys` is the immortal System process (`SafeBody`).
    let tok = unsafe { &*sys }.primary_token()?;
    Some(tok.snapshot())
}

/// Return value of [`TokenBody::adjust_groups`]: `(changed_previous_states, all_assigned)`.
pub(crate) type AdjustedGroups = (alloc::vec::Vec<(alloc::vec::Vec<u8>, u32)>, bool);

/// Outcome of [`TokenBody::adjust_groups`].
pub(crate) enum AdjustGroupsOutcome {
    /// Mutation succeeded; contains `(changed_previous_states, all_assigned, needed_bytes)`.
    Applied(AdjustedGroups, u32),
    /// Caller's `PreviousState` buffer was smaller than `needed_bytes`; no
    /// groups were modified.
    BufferTooSmall(u32),
    /// Validation error (e.g. `STATUS_CANT_DISABLE_MANDATORY`); no groups were modified.
    Error(NTSTATUS),
}

/// Changed privilege list plus whether every requested privilege was held.
pub(crate) type AdjustedPrivileges = (alloc::vec::Vec<(u64, u32)>, bool);

/// Outcome of [`TokenBody::adjust_privileges`].
pub(crate) enum AdjustPrivilegesOutcome {
    /// Mutation succeeded; contains `(changed_previous_states, all_assigned)` and `needed_bytes`.
    Applied(AdjustedPrivileges, u32),
    /// Caller's `PreviousState` buffer was smaller than `needed_bytes`; no
    /// privileges were modified.
    BufferTooSmall(u32),
}

/// Parse a `SID_AND_ATTRIBUTES_HASH` into `(entry_0, rest)`. Returns `None`
/// if `hash` is null, empty, or entry 0 is null or not a valid SID.
///
/// # Safety
/// `hash` is null or points to a readable `SID_AND_ATTRIBUTES_HASH` whose
/// `SidAttr` array is readable for `SidCount` entries.
unsafe fn parse_sid_hash(
    hash: *const nk_ntabi::se::SID_AND_ATTRIBUTES_HASH,
) -> Option<alloc::vec::Vec<SidAndAttributes>> {
    if hash.is_null() {
        return Some(alloc::vec::Vec::new());
    }
    // SAFETY: per the contract, `hash` points to a readable `SID_AND_ATTRIBUTES_HASH`.
    let count = unsafe {
        hash.wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::SID_AND_ATTRIBUTES_HASH,
            SidCount
        ))
        .cast::<u32>()
        .read_unaligned()
    } as usize;
    if count == 0 {
        return Some(alloc::vec::Vec::new());
    }
    // SAFETY: `hash` points to a readable `SID_AND_ATTRIBUTES_HASH`.
    let arr = unsafe {
        hash.wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::SID_AND_ATTRIBUTES_HASH,
            SidAttr
        ))
        .cast::<*mut SID_AND_ATTRIBUTES>()
        .read_unaligned()
    };
    if arr.is_null() {
        return None;
    }
    let mut entries = crate::rt::try_vec_with_capacity(count).ok()?;
    for i in 0..count {
        // SAFETY: `arr` has `count` readable `SID_AND_ATTRIBUTES` entries.
        let entry: SID_AND_ATTRIBUTES = unsafe { arr.wrapping_add(i).read_unaligned() };
        if entry.Sid.is_null() {
            if i == 0 {
                return None;
            }
            continue;
        }
        // SAFETY: non-null `entry.Sid` points to a readable SID header.
        let len = unsafe { super::sid_length(entry.Sid.cast()) };
        if len == 0 || len > nk_security::SID_MAX_SIZE {
            if i == 0 {
                return None;
            }
            continue;
        }
        // SAFETY: `entry.Sid` is readable for `len` bytes.
        let sid_bytes =
            unsafe { crate::foreign::ForeignSlice::from_raw(entry.Sid.cast::<u8>(), len) }
                .and_then(|v| v.try_to_vec())?;
        let Some(sid) = nk_security::Sid::from_vec(sid_bytes) else {
            if i == 0 {
                return None;
            }
            continue;
        };
        entries.push(SidAndAttributes {
            sid,
            attributes: entry.Attributes,
        });
    }
    Some(entries)
}

/// Reconstruct an `nk_security::token::Token` snapshot (plus an optional restricted
/// SID token when `RestrictedSidHash` is non-empty) from a driver-supplied
/// `TOKEN_ACCESS_INFORMATION`.
///
/// Returns `None` (fail-closed) if `SidHash` is null, empty, or entry 0 is
/// invalid, or if `RestrictedSidHash`/`CapabilitiesHash` claims `SidCount > 0`
/// with an invalid entry 0. Never synthesizes `LOCAL_SYSTEM`.
///
/// # Safety
/// `info` points to a readable `TOKEN_ACCESS_INFORMATION` whose non-null
/// sub-pointers (`SidHash`, `RestrictedSidHash`, `CapabilitiesHash`,
/// `PackageSid`, `Privileges`) are valid for the counts they state.
pub(crate) unsafe fn from_access_info(
    info: *const TOKEN_ACCESS_INFORMATION,
) -> Option<(Token, Option<Token>)> {
    if info.is_null() {
        return None;
    }
    // SAFETY: per the contract, `info` points to a readable `TOKEN_ACCESS_INFORMATION`.
    let tai = unsafe { info.read_unaligned() };
    // SAFETY: `tai.SidHash` is null or a readable `SID_AND_ATTRIBUTES_HASH`.
    let mut all_sids = unsafe { parse_sid_hash(tai.SidHash) }?;
    if all_sids.is_empty() {
        return None;
    }
    let user = all_sids.remove(0);
    let groups = all_sids;
    let mut privileges = alloc::vec::Vec::new();
    if !tai.Privileges.is_null() {
        // SAFETY: non-null `tai.Privileges` points to a readable `TOKEN_PRIVILEGES`.
        let count = unsafe {
            tai.Privileges
                .wrapping_byte_add(core::mem::offset_of!(
                    nk_ntabi::se::TOKEN_PRIVILEGES,
                    PrivilegeCount
                ))
                .cast::<u32>()
                .read_unaligned()
        } as usize;
        let base = tai
            .Privileges
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::TOKEN_PRIVILEGES,
                Privileges
            ))
            .cast::<LUID_AND_ATTRIBUTES>();
        for i in 0..count {
            // SAFETY: `tai.Privileges` contains `count` readable `LUID_AND_ATTRIBUTES` entries.
            let p = unsafe { base.wrapping_add(i).read_unaligned() };
            let luid =
                u64::from(p.Luid.LowPart) | (u64::from(p.Luid.HighPart.cast_unsigned()) << 32);
            privileges.push(Privilege {
                luid,
                attributes: p.Attributes,
            });
        }
    }
    let token_type = if tai.TokenType == TokenType::Impersonation as u32 {
        TokenType::Impersonation
    } else {
        TokenType::Primary
    };
    let auth_id = u64::from(tai.AuthenticationId.LowPart)
        | (u64::from(tai.AuthenticationId.HighPart.cast_unsigned()) << 32);
    // SAFETY: `tai.RestrictedSidHash` is null or a readable `SID_AND_ATTRIBUTES_HASH`.
    let restricted_sids = unsafe { parse_sid_hash(tai.RestrictedSidHash) }?;
    // SAFETY: `tai.CapabilitiesHash` is null or a readable `SID_AND_ATTRIBUTES_HASH`.
    let capabilities = unsafe { parse_sid_hash(tai.CapabilitiesHash) }?;
    let package_sid = if tai.PackageSid.is_null() {
        None
    } else {
        // SAFETY: non-null `tai.PackageSid` points to a readable SID.
        let (bytes, len) = unsafe { super::sid::copy(tai.PackageSid.cast()) }?;
        Some(nk_security::Sid::from_slice(&bytes[..len])?)
    };
    let restricted = !restricted_sids.is_empty() || (tai.Flags & 0x0010) != 0;
    let write_restricted = restricted && (tai.Flags & 0x0008) != 0;
    let owner = user.sid.clone();
    let primary_group = groups
        .first()
        .map_or_else(|| user.sid.clone(), |g| g.sid.clone());
    let primary = Token {
        user,
        groups,
        restricted_sids,
        restricted,
        write_restricted,
        origin: 0,
        mandatory_policy: tai.MandatoryPolicy,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: tai.AppContainerNumber != 0 || package_sid.is_some(),
        appcontainer_number: tai.AppContainerNumber,
        package_sid,
        capabilities,
        privileges,
        owner,
        primary_group,
        default_dacl: None,
        token_type,
        impersonation_level: tai.ImpersonationLevel,
        token_id: 0,
        authentication_id: auth_id,
        modified_id: 0,
        expiration_time: nk_security::token::SYSTEM_TOKEN_EXPIRATION,
        session_id: 0,
        dynamic_charged: nk_security::token::DYNAMIC_CHARGE,
        dynamic_available: 0,
    };
    Some((primary, None))
}

/// Resolve either a real `TOKEN_TYPE` object (as a live snapshot reflecting
/// atomic privilege/session updates) or a pseudo-token buffer filled by
/// [`SeTokenFromAccessInformation`]. Returns `None` if an access-info
/// pseudo-token has no valid SIDs (fail-closed).
///
/// # Safety
/// `ptr` is a live `TOKEN_TYPE` body or a buffer initialized by
/// `SeTokenFromAccessInformation`.
pub(crate) unsafe fn resolve(ptr: *mut DriverToken) -> Option<(Token, Option<Token>)> {
    // SAFETY: per the contract.
    match unsafe { DriverToken::classify(ptr) }? {
        TokenKind::Real(tb) => Some((tb.snapshot(), None)),
        TokenKind::AccessInfo(pair) => Some(*pair),
    }
}

/// `SeTokenFromAccessInformation`: materialize an access-checkable pseudo-token
/// inside a caller-provided buffer from `TOKEN_ACCESS_INFORMATION`.
///
/// # Safety
/// `access_info` points to a readable `TOKEN_ACCESS_INFORMATION`; `token_buf`
/// is null or writable for `token_buf_size` bytes; `required_size` is null or
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeTokenFromAccessInformation(
    access_info: *const TOKEN_ACCESS_INFORMATION,
    token_buf: *mut DriverToken,
    token_buf_size: u32,
    required_size: *mut u32,
) -> NTSTATUS {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "AccessInfoToken is a fixed-size internal struct well under u32::MAX"
    )]
    const ACCESS_INFO_TOKEN_SIZE: u32 = size_of::<AccessInfoToken>() as u32;
    let needed = ACCESS_INFO_TOKEN_SIZE;
    if !required_size.is_null() {
        // SAFETY: per the contract.
        unsafe { required_size.write_unaligned(needed) };
    }
    if token_buf.is_null() || token_buf_size < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if access_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `access_info` points to a readable `TOKEN_ACCESS_INFORMATION`.
    let info = unsafe { access_info.read_unaligned() };
    // SAFETY: `token_buf` has at least `size_of::<AccessInfoToken>()` writable bytes.
    unsafe {
        token_buf
            .cast::<AccessInfoToken>()
            .write_unaligned(AccessInfoToken {
                magic: MAGIC_ACCESS_INFO,
                info,
            });
    }
    STATUS_SUCCESS
}

/// The anonymous logon's token (`Token::anonymous`): made once at
/// boot, as on Windows, and kept for ever.
static ANONYMOUS: nk_kcore::BootOnce<object::ObRef<TokenBody>> = nk_kcore::BootOnce::new();

/// Make the anonymous logon's token. Called once, before any driver.
pub(crate) fn init() -> Result<(), &'static str> {
    let token = create(Token::anonymous()).ok_or("no memory for the anonymous token")?;
    ANONYMOUS.init(token);
    Ok(())
}

/// The anonymous logon's token: an object that is never freed.
pub(crate) fn anonymous() -> *mut TokenBody {
    ANONYMOUS
        .try_get()
        .map_or(core::ptr::null_mut(), |r| r.as_ptr())
}

/// Counted [`object::ObRef`] to the immortal anonymous logon token.
pub(crate) fn anonymous_ref() -> Option<object::ObRef<TokenBody>> {
    ANONYMOUS.try_get().cloned()
}

/// RAII owner of a captured subject security context, holding counted
/// [`object::ObRef`] references to the process's primary token and any active
/// client impersonation token and releasing both automatically on drop.
#[must_use]
pub(crate) struct SubjectContext {
    primary: Option<object::ObRef<TokenBody>>,
    client: Option<(object::ObRef<TokenBody>, u32)>,
}

impl SubjectContext {
    /// Capture the calling thread's subject context (primary token plus active
    /// impersonation token and level, if any).
    pub(crate) fn capture() -> Self {
        let primary = process::with_active_address_space(process::Process::primary_token).flatten();
        let client = crate::kcore::thread::with_running_thread(|th| {
            impersonate::reference(th).map(|worn| (worn.token, worn.level))
        })
        .flatten();
        Self { primary, client }
    }

    /// Effective token the subject acts with: client impersonation token when
    /// impersonating, else the process primary token.
    pub(crate) fn effective(&self) -> Option<&object::ObRef<TokenBody>> {
        self.client
            .as_ref()
            .map(|(tok, _)| tok)
            .or(self.primary.as_ref())
    }

    /// Active impersonation level when impersonating (`None` for primary token).
    pub(crate) fn impersonation_level(&self) -> Option<u32> {
        self.client.as_ref().map(|(_, level)| *level)
    }

    /// Snapshot the effective token for `nk_security` access and privilege checks.
    pub(crate) fn effective_snapshot(&self) -> Option<Token> {
        self.effective().map(|t| t.snapshot())
    }
}

/// The live token object body a captured subject acts with: the client's if
/// it has one, else the primary. Classifies via [`DriverToken::classify`] so
/// pseudo-tokens or invalid pointers never materialize `&TokenBody`.
///
/// # Safety
/// `context` is a captured subject context, not released: its tokens are
/// referenced for as long as the returned borrow is used.
pub(crate) unsafe fn effective_body<'a>(
    context: *const SECURITY_SUBJECT_CONTEXT,
) -> Option<&'a TokenBody> {
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: `context` points to a readable captured `SECURITY_SUBJECT_CONTEXT`.
    let client = unsafe { client_slot.read_unaligned() }.cast::<DriverToken>();
    let ptr = if client.is_null() {
        let primary_slot = context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_SUBJECT_CONTEXT,
                PrimaryToken
            ))
            .cast::<*mut c_void>();
        // SAFETY: `context` points to a readable captured `SECURITY_SUBJECT_CONTEXT`.
        unsafe { primary_slot.read_unaligned() }.cast::<DriverToken>()
    } else {
        client
    };
    // SAFETY: `ptr` is null or a token kept referenced by `context`.
    match unsafe { DriverToken::classify(ptr) }? {
        TokenKind::Real(tb) => Some(tb),
        TokenKind::AccessInfo(_) => None,
    }
}

/// Captured subject metadata ready to be written into a
/// `SECURITY_SUBJECT_CONTEXT` without forming a Rust reference over caller
/// storage.
struct CapturedSubject {
    audit_id: usize,
    primary: Option<object::ObRef<TokenBody>>,
    client: Option<impersonate::Worn>,
}

impl CapturedSubject {
    /// Capture the subject context of `thread` (optional) and `proc_ref` (or
    /// the current process when `None`).
    fn capture(
        thread: Option<&crate::kcore::thread::Thread>,
        proc_ref: Option<&process::Process>,
    ) -> Self {
        let (audit_id, primary) = match proc_ref {
            Some(proc) => (crate::rt::usize_from_u64(proc.pid()), proc.primary_token()),
            None => process::with_active_address_space(|proc| {
                (crate::rt::usize_from_u64(proc.pid()), proc.primary_token())
            })
            .unwrap_or((0, None)),
        };
        let client = thread.and_then(impersonate::reference);
        Self {
            audit_id,
            primary,
            client,
        }
    }

    /// Whether the effective token holds `SeChangeNotifyPrivilege` enabled.
    fn has_traverse_privilege(&self) -> bool {
        self.client
            .as_ref()
            .map(|w| &w.token)
            .or(self.primary.as_ref())
            .is_some_and(|tb| tb.privilege_enabled(SE_CHANGE_NOTIFY_PRIVILEGE))
    }

    /// Convert into raw ABI field values `(client_ptr, impersonation_level,
    /// primary_ptr, audit_id_ptr)`, transferring token reference ownership
    /// to the caller's `SECURITY_SUBJECT_CONTEXT`.
    fn into_raw_fields(self) -> (*mut c_void, Option<u32>, *mut c_void, *mut c_void) {
        let (client_ptr, level) = match self.client {
            Some(worn) => (worn.token.into_typed_raw().cast(), Some(worn.level)),
            None => (core::ptr::null_mut(), None),
        };
        let primary_ptr = self
            .primary
            .map_or(core::ptr::null_mut(), |tok| tok.into_typed_raw().cast());
        (client_ptr, level, primary_ptr, self.audit_id as *mut c_void)
    }
}

/// [`SeCaptureSubjectContextEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secapturesubjectcontextex):
/// capture the subject context of explicit `thread` (optional) and `process`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`; `process` is null or a live `EPROCESS`;
/// `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeCaptureSubjectContextEx(
    thread: *mut crate::kcore::thread::Thread,
    process: *mut process::Process,
    context: *mut SECURITY_SUBJECT_CONTEXT,
) {
    // SAFETY: per the contract, `thread` is null or a live `Thread`.
    let th = (!thread.is_null()).then(|| unsafe { &*thread });
    // SAFETY: per the contract, `process` is null or a live `Process`.
    let pr = (!process.is_null()).then(|| unsafe { &*process });
    let (client_ptr, level, primary_ptr, audit_id) =
        CapturedSubject::capture(th, pr).into_raw_fields();
    if let Some(level) = level {
        let level_slot = context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_SUBJECT_CONTEXT,
                ImpersonationLevel
            ))
            .cast::<u32>();
        // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
        unsafe { level_slot.write_unaligned(level) };
    }
    let audit_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            ProcessAuditId
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { audit_slot.write_unaligned(audit_id) };
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { client_slot.write_unaligned(client_ptr) };
    let primary_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            PrimaryToken
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { primary_slot.write_unaligned(primary_ptr) };
}

/// [`SeCaptureSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-secapturesubjectcontext):
/// record who the calling thread acts as: the token it impersonates,
/// if any, with the level at which it does; its process's primary
/// token; and the process's id for auditing. Both tokens are
/// referenced until [`SeReleaseSubjectContext`]. With no client token
/// `ImpersonationLevel` is left as the caller had it, as on Windows.
///
/// # Safety
/// `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
pub(crate) unsafe extern "C" fn SeCaptureSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    let (client_ptr, level, primary_ptr, audit_id) =
        crate::kcore::thread::with_running_thread(|th| {
            CapturedSubject::capture(Some(th), None).into_raw_fields()
        })
        .unwrap_or_else(|| CapturedSubject::capture(None, None).into_raw_fields());
    if let Some(level) = level {
        let level_slot = context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_SUBJECT_CONTEXT,
                ImpersonationLevel
            ))
            .cast::<u32>();
        // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
        unsafe { level_slot.write_unaligned(level) };
    }
    let audit_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            ProcessAuditId
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { audit_slot.write_unaligned(audit_id) };
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { client_slot.write_unaligned(client_ptr) };
    let primary_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            PrimaryToken
        ))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` is writable for a `SECURITY_SUBJECT_CONTEXT`.
    unsafe { primary_slot.write_unaligned(primary_ptr) };
}

/// Release token references held by a captured `SECURITY_SUBJECT_CONTEXT`.
///
/// # Safety
/// `context` was filled by `SeCaptureSubjectContext` / `create_access_state`
/// and not released since.
unsafe fn release_subject_context(context: *mut SECURITY_SUBJECT_CONTEXT) {
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    let primary_slot = context
        .wrapping_byte_add(core::mem::offset_of!(
            SECURITY_SUBJECT_CONTEXT,
            PrimaryToken
        ))
        .cast::<*mut c_void>();
    // SAFETY: `context` points to a readable captured `SECURITY_SUBJECT_CONTEXT`.
    let client = unsafe { client_slot.read_unaligned() };
    // SAFETY: `context` points to a readable captured `SECURITY_SUBJECT_CONTEXT`.
    let primary = unsafe { primary_slot.read_unaligned() };
    // SAFETY: `context` is writable; clears `PrimaryToken` before releasing its ref.
    unsafe { primary_slot.write_unaligned(core::ptr::null_mut()) };
    // SAFETY: `context` is writable; clears `ClientToken` before releasing its ref.
    unsafe { client_slot.write_unaligned(core::ptr::null_mut()) };
    if !primary.is_null() {
        // SAFETY: adopts and drops the primary token reference held by `context`.
        drop(unsafe { object::ObRef::adopt(primary.cast()) });
    }
    if !client.is_null() {
        // SAFETY: adopts and drops the client token reference held by `context`.
        drop(unsafe { object::ObRef::adopt(client.cast()) });
    }
}

/// [`SeReleaseSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-sereleasesubjectcontext):
/// give up the references a capture took, and forget the tokens.
///
/// # Safety
/// `context` was filled in by [`SeCaptureSubjectContext`] and not
/// released since.
pub(crate) unsafe extern "C" fn SeReleaseSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    // SAFETY: per the contract.
    unsafe { release_subject_context(context) };
}

/// [`SeLockSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-selocksubjectcontext):
/// keep the subject's tokens from changing. Windows enters a critical
/// region and takes the token's lock shared, for the primary token and
/// again for a client token. NK's tokens never change, so the critical
/// regions are all there is to it; a driver sees them
/// (`KeAreApcsDisabled`).
///
/// # Safety
/// `context` is a captured subject context.
pub(crate) unsafe extern "C" fn SeLockSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    enter_critical_region();
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` points to a readable `SECURITY_SUBJECT_CONTEXT`.
    if !unsafe { client_slot.read_unaligned() }.is_null() {
        enter_critical_region();
    }
}

/// [`SeUnlockSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seunlocksubjectcontext):
/// undo [`SeLockSubjectContext`].
///
/// # Safety
/// `context` is a captured subject context the calling thread locked.
pub(crate) unsafe extern "C" fn SeUnlockSubjectContext(context: *mut SECURITY_SUBJECT_CONTEXT) {
    leave_critical_region();
    let client_slot = context
        .wrapping_byte_add(core::mem::offset_of!(SECURITY_SUBJECT_CONTEXT, ClientToken))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `context` points to a readable `SECURITY_SUBJECT_CONTEXT`.
    if !unsafe { client_slot.read_unaligned() }.is_null() {
        leave_critical_region();
    }
}

/// Populate all non-address-linked fields of zeroed `st` and `ax` for an open
/// requesting `desired` access, capturing the calling thread's subject context.
fn populate_access_state(
    st: &mut ACCESS_STATE,
    ax: &mut AUX_ACCESS_DATA,
    desired: u32,
    mapping: Option<GENERIC_MAPPING>,
) {
    let id = allocate_luid();
    let desired = match mapping {
        Some(mapping) => nk_security::access::map_generic(
            desired,
            &nk_security::access::GenericMapping {
                read: mapping.GenericRead,
                write: mapping.GenericWrite,
                execute: mapping.GenericExecute,
                all: mapping.GenericAll,
            },
        ),
        None => desired,
    };
    let subject =
        crate::kcore::thread::with_running_thread(|th| CapturedSubject::capture(Some(th), None))
            .unwrap_or_else(|| CapturedSubject::capture(None, None));
    if subject.has_traverse_privilege() {
        st.Flags = TOKEN_HAS_TRAVERSE_PRIVILEGE;
    }
    let (client_ptr, level, primary_ptr, audit_id) = subject.into_raw_fields();
    if let Some(level) = level {
        st.SubjectSecurityContext.ImpersonationLevel = level;
    }
    st.SubjectSecurityContext.ProcessAuditId = audit_id;
    st.SubjectSecurityContext.ClientToken = client_ptr;
    st.SubjectSecurityContext.PrimaryToken = primary_ptr;
    st.RemainingDesiredAccess = desired;
    st.OriginalDesiredAccess = desired;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "extracts low 32 bits of 64-bit operation LUID into LUID::LowPart"
    )]
    let low_part = id as u32;
    st.OperationID = LUID {
        LowPart: low_part,
        HighPart: (id >> 32) as i32,
    };
    if let Some(mapping) = mapping {
        ax.GenericMapping = mapping;
    }
}

/// Initialize an [`ACCESS_STATE`] and [`AUX_ACCESS_DATA`] pair for an open
/// requesting `desired` access.
pub(crate) fn create_access_state(
    state: &mut core::mem::MaybeUninit<ACCESS_STATE>,
    aux: &mut core::mem::MaybeUninit<AUX_ACCESS_DATA>,
    desired: u32,
    mapping: Option<GENERIC_MAPPING>,
) -> NTSTATUS {
    *state = core::mem::MaybeUninit::zeroed();
    // SAFETY: all-zero `ACCESS_STATE` is a valid POD representation.
    let st = unsafe { state.assume_init_mut() };
    *aux = core::mem::MaybeUninit::zeroed();
    // SAFETY: all-zero `AUX_ACCESS_DATA` is a valid POD representation.
    let ax = unsafe { aux.assume_init_mut() };
    populate_access_state(st, ax, desired, mapping);
    st.AuxData = core::ptr::from_mut(ax).cast();
    ax.PrivilegesUsed = (&raw mut st.Privileges).cast();
    STATUS_SUCCESS
}

/// `SeCreateAccessState` (`ntifs.h` names it; Microsoft's file systems
/// call it): set up the access state of an open that asks for `desired`
/// access, in the caller's `state` and `aux`. As Windows fills them:
/// both zeroed; generic rights mapped when a mapping is given, which is
/// also kept in `aux`; everything asked for still to be granted, and
/// remembered as asked; the calling thread's subject captured; an
/// operation id of its own; the traverse flag when the subject's token
/// holds `SeChangeNotifyPrivilege` enabled; the privileges used so far
/// (none) kept in the state's own set, which `aux` points to.
///
/// # Safety
/// `state` is writable for an `ACCESS_STATE` and `aux` for an
/// `AUX_ACCESS_DATA`; `mapping` is null or points to a mapping.
#[deprecated(
    note = "NT export shim; interior code must call `security::token::create_access_state`"
)]
pub(crate) unsafe extern "C" fn SeCreateAccessState(
    state: *mut ACCESS_STATE,
    aux: *mut AUX_ACCESS_DATA,
    desired: u32,
    mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    let mapping = (!mapping.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `mapping` points to a readable `GENERIC_MAPPING`.
        unsafe { mapping.read_unaligned() }
    });
    let mut local_state = core::mem::MaybeUninit::<ACCESS_STATE>::zeroed();
    // SAFETY: all-zero `ACCESS_STATE` is a valid POD representation.
    let st = unsafe { local_state.assume_init_mut() };
    let mut local_aux = core::mem::MaybeUninit::<AUX_ACCESS_DATA>::zeroed();
    // SAFETY: all-zero `AUX_ACCESS_DATA` is a valid POD representation.
    let ax = unsafe { local_aux.assume_init_mut() };
    populate_access_state(st, ax, desired, mapping);
    st.AuxData = aux.cast();
    ax.PrivilegesUsed = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, Privileges))
        .cast();
    // SAFETY: `local_state` is fully initialized above.
    let st_val = unsafe { local_state.assume_init() };
    // SAFETY: `local_aux` is fully initialized above.
    let ax_val = unsafe { local_aux.assume_init() };
    // SAFETY: per the contract, `state` is writable for an `ACCESS_STATE`.
    unsafe { state.write_unaligned(st_val) };
    // SAFETY: per the contract, `aux` is writable for an `AUX_ACCESS_DATA`.
    unsafe { aux.write_unaligned(ax_val) };
    STATUS_SUCCESS
}

/// Release resources and subject context owned by an initialized [`ACCESS_STATE`].
///
/// # Safety
/// `state` was initialized by [`create_access_state`] and not deleted since.
pub(crate) unsafe fn delete_access_state(state: &mut ACCESS_STATE) {
    let aux = state.AuxData.cast::<AUX_ACCESS_DATA>();
    if state.PrivilegesAllocated != 0 && !aux.is_null() {
        let used_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(AUX_ACCESS_DATA, PrivilegesUsed))
            .cast::<*mut nk_ntabi::se::PRIVILEGE_SET>();
        // SAFETY: `aux` is readable when `PrivilegesAllocated` is set.
        let used = unsafe { used_slot.read_unaligned() };
        // SAFETY: `used` is a pool block allocated for `state` when `PrivilegesAllocated` is set.
        drop(unsafe { pool::PoolBlock::adopt(used.cast()) });
    }
    for buffer in [state.ObjectName.Buffer, state.ObjectTypeName.Buffer] {
        // SAFETY: non-null object/type name buffer is a pool block owned by `state`.
        drop(unsafe { pool::PoolBlock::adopt(buffer.cast()) });
    }
    if !aux.is_null() {
        let new_sd_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(
                AUX_ACCESS_DATA,
                NewSecurityDescriptor
            ))
            .cast::<*mut c_void>();
        // SAFETY: non-null `aux` is a readable `AUX_ACCESS_DATA`.
        let new_sd = unsafe { new_sd_slot.read_unaligned() };
        if !new_sd.is_null() {
            // SAFETY: non-null `NewSecurityDescriptor` is a pool block owned by `aux`.
            drop(unsafe { pool::PoolBlock::adopt(new_sd.cast()) });
            // SAFETY: non-null `aux` is writable.
            unsafe { new_sd_slot.write_unaligned(core::ptr::null_mut()) };
        }
    }
    // SAFETY: `SubjectSecurityContext` was captured in `create_access_state` and not yet released.
    unsafe { release_subject_context(&raw mut state.SubjectSecurityContext) };
}

/// `SeDeleteAccessState`: end an access state from
/// [`SeCreateAccessState`]. What the open collected in the pool goes
/// back to it: a privilege set that outgrew the state's own, the
/// object's name and its type's name, a new object's security
/// descriptor nobody took. Then the subject is released.
///
/// # Safety
/// `state` was set up by `SeCreateAccessState` and not deleted since;
/// what it points to is as the routines that fill it left it.
#[deprecated(
    note = "NT export shim; interior code must call `security::token::delete_access_state`"
)]
pub(crate) unsafe extern "C" fn SeDeleteAccessState(state: *mut ACCESS_STATE) {
    let aux_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, AuxData))
        .cast::<*mut c_void>();
    // SAFETY: per the contract, `state` is a readable `ACCESS_STATE` from `SeCreateAccessState`.
    let aux = unsafe { aux_slot.read_unaligned() }.cast::<AUX_ACCESS_DATA>();
    let privs_alloc_slot = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, PrivilegesAllocated))
        .cast::<u8>();
    // SAFETY: per the contract, `state` is a readable `ACCESS_STATE`.
    if unsafe { privs_alloc_slot.read() } != 0 && !aux.is_null() {
        let used_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(AUX_ACCESS_DATA, PrivilegesUsed))
            .cast::<*mut nk_ntabi::se::PRIVILEGE_SET>();
        // SAFETY: `aux` is readable when `PrivilegesAllocated` is set.
        let used = unsafe { used_slot.read_unaligned() };
        // SAFETY: `used` is a pool block allocated for `state` when `PrivilegesAllocated` is set.
        drop(unsafe { pool::PoolBlock::adopt(used.cast()) });
    }
    for name_off in [
        core::mem::offset_of!(ACCESS_STATE, ObjectName),
        core::mem::offset_of!(ACCESS_STATE, ObjectTypeName),
    ] {
        let buf_slot = state
            .wrapping_byte_add(name_off + core::mem::offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: `buf_slot` points to `state.ObjectName.Buffer` or `state.ObjectTypeName.Buffer`.
        let buffer = unsafe { buf_slot.read_unaligned() };
        // SAFETY: non-null object/type name buffer is a pool block owned by `state`.
        drop(unsafe { pool::PoolBlock::adopt(buffer.cast()) });
    }
    if !aux.is_null() {
        let new_sd_slot = aux
            .wrapping_byte_add(core::mem::offset_of!(
                AUX_ACCESS_DATA,
                NewSecurityDescriptor
            ))
            .cast::<*mut c_void>();
        // SAFETY: non-null `aux` is a readable `AUX_ACCESS_DATA`.
        let new_sd = unsafe { new_sd_slot.read_unaligned() };
        if !new_sd.is_null() {
            // SAFETY: non-null `NewSecurityDescriptor` is a pool block owned by `aux`.
            drop(unsafe { pool::PoolBlock::adopt(new_sd.cast()) });
            // SAFETY: non-null `aux` is writable.
            unsafe { new_sd_slot.write_unaligned(core::ptr::null_mut()) };
        }
    }
    let subject = state
        .wrapping_byte_add(core::mem::offset_of!(ACCESS_STATE, SubjectSecurityContext))
        .cast::<SECURITY_SUBJECT_CONTEXT>();
    // SAFETY: `subject` was captured in `SeCreateAccessState` and has not been released.
    unsafe { release_subject_context(subject) };
}

/// Pool tag of what a token query hands out, Windows' own (`Se  `).
const TAG_INFORMATION: u32 = u32::from_le_bytes(*b"Se  ");

/// [`SeTokenType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokentype):
/// whether a token is a primary token (1) or an impersonation token
/// (2).
///
/// # Safety
/// `token` is a token object the caller holds a reference to.
pub(crate) unsafe extern "C" fn SeTokenType(token: *mut DriverToken) -> u32 {
    if token.is_null() {
        return TokenType::Primary as u32;
    }
    // SAFETY: per the contract.
    unsafe { resolve(token) }.map_or(TokenType::Primary as u32, |(tok, _)| tok.token_type as u32)
}

/// [`SeQueryInformationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequeryinformationtoken):
/// what a token answers for `class` (`nk_security::information`). Most
/// classes come back in a pool block the caller frees with
/// `ExFreePool`, whose address `*information` receives; the session
/// id, the integrity level and "is an app container" are 32-bit values
/// written where that address would go, as on Windows. A class NK does
/// not answer, and the impersonation level of a primary token, fail
/// with `STATUS_INVALID_INFO_CLASS` and write nothing.
///
/// # Safety
/// `token` is a token object the caller holds a reference to;
/// `information` is writable for a pointer.
pub(crate) unsafe extern "C" fn SeQueryInformationToken(
    token: *mut DriverToken,
    class: u32,
    information: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `token` is a live referenced token object.
    let Some((token, _)) = (unsafe { resolve(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // Once for the length, then again with the address the block
    // has: its pointers are made from it.
    let length = match token_information(&token, class, 0) {
        Ok(Information::Value(value)) => {
            // SAFETY: caller guarantees `information` is writable for a pointer-sized slot.
            unsafe { information.cast::<u32>().write_unaligned(value) };
            return STATUS_SUCCESS;
        }
        Ok(Information::Block(block)) => block.len(),
        Err(QueryError::NotFound) => return nk_ntabi::status::STATUS_NOT_FOUND,
        Err(QueryError::InvalidInfoClass) => {
            if crate::debug::trace_miss() {
                kprintln!("se-miss: SeQueryInformationToken(class={class}) -> InvalidInfoClass");
            }
            return STATUS_INVALID_INFO_CLASS;
        }
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(length, TAG_INFORMATION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    match token_information(&token, class, block.as_ptr() as u64) {
        Ok(Information::Block(bytes)) if bytes.len() == length => {
            // SAFETY: `block` is a fresh pool allocation of `length` bytes.
            unsafe {
                block
                    .as_mut_ptr()
                    .copy_from_nonoverlapping(bytes.as_ptr(), length)
            };
            // SAFETY: caller guarantees `information` is writable.
            unsafe { information.write_unaligned(block.into_raw().cast()) };
            STATUS_SUCCESS
        }
        // A token does not change between the two questions.
        _ => crate::debug::bugcheck(format_args!(
            "a token answered a query differently the second time"
        )),
    }
}

/// [`SeQuerySessionIdToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sequerysessionidtoken):
/// return the session identifier associated with `token`.
///
/// # Safety
/// `token` is a live token object; `session_id` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeQuerySessionIdToken(
    token: *mut DriverToken,
    session_id: *mut u32,
) -> NTSTATUS {
    if token.is_null() || session_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    let sid = match unsafe { DriverToken::classify(token) } {
        Some(TokenKind::Real(tb)) => tb.session_id(),
        Some(TokenKind::AccessInfo(pair)) => pair.0.session_id,
        None => return STATUS_INVALID_PARAMETER,
    };
    // SAFETY: checked non-null; `session_id` is writable per the contract.
    unsafe { session_id.write_unaligned(sid) };
    STATUS_SUCCESS
}

/// `SeSetSessionIdTokenWithLinked`: update the session identifier on a real
/// `TOKEN_TYPE` object (`ksecdd.sys`). NK tokens do not currently model linked
/// UAC tokens, so only the supplied token's session ID is updated.
///
/// # Safety
/// `token` is null or a live token object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeSetSessionIdTokenWithLinked(
    token: *mut DriverToken,
    session_id: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let Some(TokenKind::Real(tb)) = (unsafe { DriverToken::classify(token) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    tb.set_session_id(session_id);
    STATUS_SUCCESS
}

/// Whether `tok` carries an enabled, non-deny-only `BUILTIN\Administrators` group SID.
pub(crate) fn is_token_admin(tok: &nk_security::token::Token) -> bool {
    tok.groups.iter().any(|g| {
        g.sid.as_slice() == ADMINISTRATORS
            && (g.attributes & SE_GROUP_ENABLED) != 0
            && (g.attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0
    })
}

/// [`SeTokenIsAdmin`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenisadmin):
/// whether `token` carries an enabled `BUILTIN\Administrators` group SID.
///
/// # Safety
/// `token` is a live token object.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `security::token::is_token_admin`")]
pub(crate) unsafe extern "C" fn SeTokenIsAdmin(token: *mut DriverToken) -> u8 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let Some((tok, _)) = (unsafe { resolve(token) }) else {
        return 0;
    };
    u8::from(is_token_admin(&tok))
}

/// [`SeTokenImpersonationLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-setokenimpersonationlevel):
/// return the `SECURITY_IMPERSONATION_LEVEL` recorded on `token`.
///
/// # Safety
/// `token` is a live token object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeTokenImpersonationLevel(token: *mut DriverToken) -> u32 {
    if token.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    let Some((tok, _)) = (unsafe { resolve(token) }) else {
        return 0;
    };
    tok.impersonation_level
}

/// [`RtlIsSandboxedToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlissandboxedtoken):
/// whether the subject's token is sandboxed ([`Token::is_sandboxed`]).
/// A null `subject_context` means the calling thread's subject, as on
/// Windows. Returns `0` for `KernelMode`.
///
/// # Safety
/// `subject_context` is null or a valid `SECURITY_SUBJECT_CONTEXT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn RtlIsSandboxedToken(
    subject_context: *const SECURITY_SUBJECT_CONTEXT,
    access_mode: i8,
) -> u8 {
    if access_mode == nk_ntabi::io::KERNEL_MODE {
        return 0;
    }
    if subject_context.is_null() {
        return u8::from(snapshot_current_effective().is_some_and(|tok| tok.is_sandboxed()));
    }
    // SAFETY: the caller passes a captured subject context (`# Safety`).
    let Some(tb) = (unsafe { effective_body(subject_context) }) else {
        return 0;
    };
    u8::from(tb.token().is_sandboxed())
}

/// [`SeLocateProcessImageName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-selocateprocessimagename):
/// allocate a pool block containing a `UNICODE_STRING` followed by the
/// process's UTF-16 image file name (empty for the System process). The caller
/// frees `*image_file_name` with `ExFreePool`.
///
/// # Safety
/// `process` is a live `EPROCESS`; `image_file_name` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeLocateProcessImageName(
    process: *mut process::Process,
    image_file_name: *mut *mut UNICODE_STRING,
) -> NTSTATUS {
    if process.is_null() || image_file_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `process` is a live `Process` (`SafeBody`) per contract.
    let proc = unsafe { &*process };
    let units: alloc::vec::Vec<u16> = if proc.is_system() {
        alloc::vec::Vec::new()
    } else if let Some(path) = proc.user_state().filter(|s| !s.image_path.is_empty()) {
        path.image_path.clone()
    } else {
        let raw = proc.image_file_name();
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        raw[..end].iter().map(|&b| u16::from(b)).collect()
    };
    let byte_len = units.len() * 2;
    let (Ok(len_u16), Ok(max_len_u16)) = (u16::try_from(byte_len), u16::try_from(byte_len + 2))
    else {
        return STATUS_NAME_TOO_LONG;
    };
    let total = size_of::<UNICODE_STRING>() + byte_len + 2;
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(total, TAG_INFORMATION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.as_mut_ptr();
    let buf = raw.wrapping_add(size_of::<UNICODE_STRING>()).cast::<u16>();
    if !units.is_empty() {
        // SAFETY: `block` has `byte_len + 2` bytes after the `UNICODE_STRING` header.
        unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    }
    // SAFETY: `block` is an aligned fresh pool allocation of at least `size_of::<UNICODE_STRING>()` bytes.
    unsafe {
        raw.cast::<UNICODE_STRING>().write(UNICODE_STRING {
            Length: len_u16,
            MaximumLength: max_len_u16,
            Buffer: buf,
        });
    }
    // SAFETY: caller guarantees `image_file_name` is writable.
    unsafe { image_file_name.write_unaligned(block.into_raw().cast()) };
    STATUS_SUCCESS
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// How many references an object has, the caller's own included.
    ///
    /// # Safety
    /// `body` is an object the caller holds a reference to.
    pub(crate) unsafe fn references(body: *mut u8) -> i64 {
        // SAFETY: per the contract, `body` is a live referenced object.
        let count = unsafe { object::reference(body) } - 1;
        // SAFETY: releases the temporary reference just taken above.
        unsafe { object::dereference(body) };
        count
    }

    /// The System process's token, found the way a binary finds it.
    pub(crate) fn token_test() -> Result<(), &'static str> {
        use nk_ntabi::process::{FAST_REF_COUNT_MASK, TOKEN};
        // SAFETY: the System process lives forever and stores its primary token at `TOKEN`.
        let field = unsafe {
            process::system()
                .cast::<u8>()
                .wrapping_add(TOKEN)
                .cast::<usize>()
                .read()
        };
        if field == 0 || field & FAST_REF_COUNT_MASK != 0 {
            return Err("the System process's token field is not a pointer with a zero count");
        }
        let body = field as *mut TokenBody;
        // SAFETY: `body` is the live System primary token object.
        let ty = unsafe { object::type_of(body.cast()) };
        if !core::ptr::eq(ty, &raw const object::TOKEN_TYPE) {
            return Err("the System process's token is not a token object");
        }
        // SAFETY: `body` is verified `TOKEN_TYPE` and lives forever in the System process.
        let body_ref = unsafe { &*body };
        let token = body_ref.token();
        if token.user.sid != nk_security::token::LOCAL_SYSTEM || token.user.attributes != 0 {
            return Err("the System token's user is not S-1-5-18");
        }
        if token.token_type != nk_security::token::TokenType::Primary
            || token.authentication_id != nk_security::token::SYSTEM_LUID
            || token.session_id != 0
        {
            return Err("the System token is not the system logon's primary token");
        }
        if token.token_id < 1000 || token.modified_id <= token.token_id {
            return Err("the System token was not given ids of its own");
        }
        // SAFETY: `body` is kept live by the System process.
        let before = unsafe { references(body.cast()) };
        let referenced = process::reference_primary_token();
        // SAFETY: `body` is kept live by the System process.
        let after = unsafe { references(body.cast()) };
        if referenced != body || after != before + 1 {
            return Err("referencing the primary token did not reference the System token");
        }
        // SAFETY: releases the reference taken by `reference_primary_token`.
        unsafe { object::dereference(referenced.cast()) };
        // Verify `adjust_groups` sizes and commits atomically under `defaults`,
        // rolling back on `BufferTooSmall` and handling duplicate SIDs in one pass.
        let dup = body_ref
            .duplicate(nk_security::token::TokenType::Primary, 0, false)
            .ok_or("failed to duplicate System token for adjust_groups test")?;
        const IMMUTABLE_MASK: u32 = 0x1 | SE_GROUP_USE_FOR_DENY_ONLY | 0x20;
        let target_sid = dup
            .snapshot()
            .groups
            .iter()
            .find(|g| {
                (g.attributes & IMMUTABLE_MASK) == 0 && (g.attributes & SE_GROUP_ENABLED) != 0
            })
            .map(|g| g.sid.clone())
            .ok_or("expected mutable enabled group in System token")?;
        let exact_one = u32::try_from(8 + 16 + ((target_sid.len() + 3) & !3))
            .map_err(|_| "sid len overflow")?;
        match dup.adjust_groups(false, &[(target_sid.clone(), 0)], Some(8)) {
            AdjustGroupsOutcome::BufferTooSmall(n) if n == exact_one => {}
            _ => return Err("adjust_groups did not report exact BufferTooSmall size"),
        }
        if dup
            .snapshot()
            .groups
            .iter()
            .find(|g| g.sid == target_sid)
            .is_none_or(|g| (g.attributes & SE_GROUP_ENABLED) == 0)
        {
            return Err("adjust_groups mutated group_attrs on BufferTooSmall");
        }
        // Duplicate disable of the same SID must size as 1 change (not 2)
        // and succeed with `exact_one` capacity.
        match dup.adjust_groups(
            false,
            &[(target_sid.clone(), 0), (target_sid.clone(), 0)],
            Some(exact_one),
        ) {
            AdjustGroupsOutcome::Applied((prev, true), n) if prev.len() == 1 && n == exact_one => {}
            _ => return Err("adjust_groups failed single-pass sizing on duplicate SID"),
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
