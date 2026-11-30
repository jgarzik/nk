//! Kernel Transaction Manager (KTM) routines: all previously trapped `Tm*`
//! exports are now implemented in `kernel/tm/`.

#![allow(non_snake_case, non_upper_case_globals)]

use super::super::Export;

pub(in crate::export) static EXPORTS: &[Export] = &[];
