//! WDK driver DDI exports extracted from `kernel/kcore/ipi.rs`.

#![allow(non_snake_case)]

use super::super::ipi::*;
use super::super::{irql, pcr, smp};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use nk_ntabi::ke::KIPI_BROADCAST_WORKER;

/// [`KeIpiGenericCall`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keipigenericcall):
/// run `function(context)` on every processor at once, at the
/// interprocessor IRQL, and return what it returned on this one. As on
/// Windows no processor begins the function before every processor has
/// been interrupted and waits to begin it: while the function runs
/// anywhere, nothing else runs anywhere.
///
/// For callers at or below `DISPATCH_LEVEL`.
///
/// # Safety
/// `function` may be called with `context` on every processor.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeIpiGenericCall(
    function: KIPI_BROADCAST_WORKER,
    context: usize,
) -> usize {
    let old = irql::current();
    if old > irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: KeIpiGenericCall at IRQL {old}"
        ));
    }
    // On one processor from here to the end of the call. Snapshot the online
    // set once so `waiting` and `call_ref`'s target set agree.
    irql::at(irql::DISPATCH_LEVEL, || {
        let online = smp::online_set();
        let packet = Broadcast {
            function,
            context,
            caller: pcr::current_processor(),
            waiting: AtomicU32::new(online.count()),
            result: AtomicUsize::new(0),
        };
        call_ref(online, &packet, broadcast);
        packet.result.load(Ordering::Acquire)
    })
}
