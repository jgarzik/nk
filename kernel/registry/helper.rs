//! Registry key lookup/creation helper shared by `exports::Rtl*Registry*`.

#![deny(unsafe_code)]

use super::table::RelativeTarget;
use super::{KeyId, PinnedKey, create_below_id};
use nk_ntabi::status::NTSTATUS;

/// Run `with` on the captured key `target`, opened, or made if `create` and it
/// is not there (its parent must be). A key given by handle is the caller's own
/// and is used as it is.
pub(super) fn on_key(
    target: RelativeTarget,
    create: bool,
    with: impl FnOnce(KeyId) -> NTSTATUS,
) -> NTSTATUS {
    let is_handle = target.is_handle();
    let (start, rest) = match target.resolve() {
        Ok(found) => found,
        Err(status) => return status.as_raw(),
    };
    if is_handle {
        // Held to the end of the call: longer than the registry's lock.
        return with(start.key());
    }
    let pin = if create {
        create_below_id(
            start.key(),
            &rest,
            false,
            0,
            &[],
            Ok(None),
            None,
            crate::syscall::capture::PreviousMode::Kernel,
        )
        .map(|(pin, _)| pin)
    } else {
        PinnedKey::open(start.key(), &rest)
    };
    // The key the path starts at is let go of with the lock released.
    drop(start);
    match pin {
        Ok(pin) => with(pin.id()),
        Err(status) => status.as_raw(),
    }
}
