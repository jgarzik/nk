//! Plug and Play system call adapters (`NtPlugPlayControl`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::syscall::capture::{Requestor, UserInOutBuf};
use nk_ntabi::status::{NtResult, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED};

/// `NtPlugPlayControl`: user-mode Plug and Play control interface (`ARCH-C4`).
///
/// Validates `pnp_control_class` against the Windows 10 `PLUGPLAY_CONTROL_CLASS`
/// range (`0..=0x1C`), probes user-mode in/out buffers, and returns
/// `STATUS_NOT_IMPLEMENTED` because PnP control classes are not yet implemented
/// (never faking `STATUS_SUCCESS`).
pub(crate) fn plug_play_control(
    rq: &Requestor<'_>,
    pnp_control_class: u32,
    pnp_control_data: UserInOutBuf<'_>,
    pnp_control_data_length: u32,
) -> NtResult {
    const MAX_PLUGPLAY_CONTROL_CLASS: u32 = 0x1C;
    if pnp_control_class > MAX_PLUGPLAY_CONTROL_CLASS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if pnp_control_data_length > 0 && pnp_control_data.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !pnp_control_data.is_null() && pnp_control_data_length > 0 && rq.is_user() {
        pnp_control_data.probe_read(pnp_control_data_length as usize, 1)?;
        // Fault-probe first byte so unmapped user pointers fail cleanly.
        let mut probe = [0u8; 1];
        pnp_control_data
            .copy_to_slice_for_write(&mut probe)?
            .ignore("NtPlugPlayControl read-only fault probe; output buffer unused");
    }
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}
