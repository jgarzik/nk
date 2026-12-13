//! WDK driver DDI export boundary for `hal`.

#![allow(non_snake_case)]

mod description;
mod dma;
mod fatal;
mod pci;
mod query;
mod target;
mod variables;
mod x86bios;

pub(crate) use description::*;
pub(crate) use dma::*;
pub(crate) use fatal::*;
pub(crate) use pci::*;
pub(crate) use query::*;
pub(crate) use target::*;
pub(crate) use variables::*;
pub(crate) use x86bios::*;
