//! Auditing: off.
//!
//! NK keeps no audit policy and has nobody to send an audit to (no
//! LSA). That is a configuration Windows has too, with every audit
//! category off, and the routines here do what the pinned kernel's do
//! then: decide that nothing is to be audited, and say so where a
//! driver looks.

#![deny(unsafe_code)]

pub(super) use nk_ntabi::status::NtError;

/// Check `SeAuditPrivilege` on the calling process's **primary** token for
/// user-mode audit-alarm system services.
///
/// On Windows (`SepAccessCheckAndAuditAlarm` / `Nt*AuditAlarm`), the server
/// calls these services while impersonating an unprivileged client, so the
/// kernel checks `SeAuditPrivilege` against the server process's primary token
/// rather than the client's impersonation token.
pub(super) fn check_audit_privilege(
    rq: &crate::syscall::capture::Requestor<'_>,
) -> Result<(), NtError> {
    if rq.is_user() {
        let held = crate::process::process::CurrentProcess::get()
            .and_then(|p| p.primary_token())
            .is_some_and(|tok| tok.privilege_enabled(nk_security::token::SE_AUDIT_PRIVILEGE));
        if !held {
            return Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
            ));
        }
    }
    Ok(())
}
