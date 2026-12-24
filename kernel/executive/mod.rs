//! The executive: services built on the kernel core that drivers use.

pub(crate) mod bootgfx;
pub(crate) mod callback;
pub(crate) mod em;
pub(crate) mod entropy;
pub(crate) mod exports;
pub(crate) mod extension;
pub(crate) mod firmware;
pub(crate) mod harderror;
pub(crate) mod license;
pub(crate) mod lookaside;
pub(crate) use spinlock::list;
pub(crate) mod locale;
pub(crate) mod misc;
pub(crate) mod pcw;
pub(crate) mod pushlock;
pub(crate) mod resource;
pub(crate) mod rundown;
pub(crate) mod slist;
pub(crate) mod spinlock;
#[cfg(feature = "selftest")]
mod stress;
pub(crate) mod syscalls;
pub(crate) mod sysinfo;
pub(crate) mod sysinfo_ex;
pub(crate) mod timer;
pub(crate) mod timezone;
pub(crate) mod tp;
pub(crate) mod uuid;
pub(crate) mod wnf;
pub(crate) mod work;
