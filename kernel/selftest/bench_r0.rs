//! Low-wall-clock Ring 0 microbenchmark suite (`test=bench.r0`, `manual: true`).
//!
//! Excluded from normal gate boots so CI never pays wall-clock cost or flakes
//! on noisy runners. Driven on demand by `make bench-r0` (`tools/bench_r0.py`),
//! emitting one `NK-BENCH-R0` line per benchmark with fixed-point p50/p95/mean
//! cycles and nanoseconds per operation.

use crate::arch;
use crate::kcore::{irql, pcr, seh, smp, spinlock, thread, time};
use crate::lib::bootinfo::BootInfo;
use crate::memory::{self, PAGE_SIZE};
use crate::test::{Group, Report};
use core::hint::black_box;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use nk_ntabi::ke::{KLOCK_QUEUE_HANDLE, KSPIN_LOCK, KSPIN_LOCK_QUEUE};

fn zero_queue_handle() -> KLOCK_QUEUE_HANDLE {
    KLOCK_QUEUE_HANDLE {
        LockQueue: KSPIN_LOCK_QUEUE {
            Next: core::ptr::null_mut(),
            Lock: core::ptr::null_mut(),
        },
        OldIrql: 0,
    }
}

const SAMPLES: usize = 32;
const WARMUP: usize = 4;

/// Scale iteration counts down on emulated aarch64 TCG so `aarch64-bench-r0`
/// finishes in <10 s while x86-64 KVM runs dense low-noise batches.
#[cfg(target_arch = "x86_64")]
const SCALE: usize = 1;
#[cfg(target_arch = "aarch64")]
const SCALE: usize = 16;

fn scaled(iters: usize) -> usize {
    (iters / SCALE).max(1)
}

fn ticks_to_ns_x10(ticks: u128, freq: u64, iters: usize) -> u64 {
    if freq == 0 || iters == 0 {
        return 0;
    }
    let val = (ticks * 10_000_000_000u128) / (u128::from(freq) * (iters as u128));
    u64::try_from(val).unwrap_or(u64::MAX)
}

fn emit_bench(name: &str, iters: usize, cyc_x10: &mut [u64; SAMPLES], ns_x10: &mut [u64; SAMPLES]) {
    let mean_cyc = cyc_x10.iter().map(|&v| u128::from(v)).sum::<u128>() / (SAMPLES as u128);
    let mean_ns = ns_x10.iter().map(|&v| u128::from(v)).sum::<u128>() / (SAMPLES as u128);
    cyc_x10.sort_unstable();
    ns_x10.sort_unstable();
    let p50_cyc = cyc_x10[SAMPLES / 2];
    let p95_cyc = cyc_x10[(SAMPLES * 95) / 100];
    let p50_ns = ns_x10[SAMPLES / 2];
    let p95_ns = ns_x10[(SAMPLES * 95) / 100];
    kprintln!(
        "NK-BENCH-R0 {name} iters={iters} p50_cyc={}.{} p95_cyc={}.{} mean_cyc={}.{} p50_ns={}.{} p95_ns={}.{} mean_ns={}.{}",
        p50_cyc / 10,
        p50_cyc % 10,
        p95_cyc / 10,
        p95_cyc % 10,
        mean_cyc / 10,
        mean_cyc % 10,
        p50_ns / 10,
        p50_ns % 10,
        p95_ns / 10,
        p95_ns % 10,
        mean_ns / 10,
        mean_ns % 10,
    );
}

fn bench(name: &str, raw_iters: usize, mut body: impl FnMut()) {
    let iters = scaled(raw_iters);
    let freq = time::frequency();
    for _ in 0..WARMUP {
        for _ in 0..iters {
            body();
        }
    }
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    for s in 0..SAMPLES {
        let t0 = arch::counter();
        for _ in 0..iters {
            body();
        }
        let dt = u128::from(arch::counter().wrapping_sub(t0));
        cyc[s] = u64::try_from((dt * 10) / (iters as u128)).unwrap_or(u64::MAX);
        ns[s] = ticks_to_ns_x10(dt, freq, iters);
    }
    emit_bench(name, iters, &mut cyc, &mut ns);
}

fn bench_core_and_irql() -> Result<(), &'static str> {
    bench("r0.percpu.read", 8_192, || {
        let p = arch::percpu();
        let cpu = pcr::current_processor();
        black_box((core::ptr::from_ref(p).addr(), cpu));
    });

    bench("r0.time.qpc_internal", 4_096, || {
        black_box(time::performance_counter());
    });

    type QpcFn = unsafe extern "C" fn(*mut i64) -> i64;
    let qpc_addr = crate::export::resolve(b"ntoskrnl.exe", b"KeQueryPerformanceCounter")
        .ok_or("KeQueryPerformanceCounter not exported")?;
    // SAFETY: matches `KeQueryPerformanceCounter` export signature.
    let qpc_fn = unsafe { core::mem::transmute::<u64, QpcFn>(qpc_addr) };
    bench("r0.time.qpc_export", 4_096, || {
        // SAFETY: null frequency pointer is permitted by WDK contract.
        black_box(unsafe { qpc_fn(core::ptr::null_mut()) });
    });

    bench("r0.time.interrupt_time", 4_096, || {
        black_box(time::interrupt_time());
    });

    bench("r0.irql.raise_lower_dispatch", 4_096, || {
        let g = irql::raise_to(irql::DISPATCH_LEVEL);
        black_box(&g);
        drop(g);
    });

    {
        let _held = irql::raise_to(irql::DISPATCH_LEVEL);
        bench("r0.irql.raise_lower_nested", 4_096, || {
            let g = irql::raise_to(irql::DISPATCH_LEVEL);
            black_box(&g);
            drop(g);
        });
    }

    type RaiseFn = unsafe extern "C" fn(u8, *mut u8);
    type LowerFn = unsafe extern "C" fn(u8);
    let raise_addr = crate::export::resolve(b"ntoskrnl.exe", b"KfRaiseIrql")
        .or_else(|| crate::export::resolve(b"ntoskrnl.exe", b"KeRaiseIrql"))
        .ok_or("KfRaiseIrql/KeRaiseIrql not exported")?;
    let lower_addr = crate::export::resolve(b"ntoskrnl.exe", b"KeLowerIrql")
        .ok_or("KeLowerIrql not exported")?;
    // SAFETY: matches `KeLowerIrql` export signature.
    let ke_lower = unsafe { core::mem::transmute::<u64, LowerFn>(lower_addr) };
    if crate::export::resolve(b"ntoskrnl.exe", b"KfRaiseIrql").is_some() {
        type KfRaiseFn = unsafe extern "C" fn(u8) -> u8;
        // SAFETY: matches `KfRaiseIrql` export signature.
        let kf_raise = unsafe { core::mem::transmute::<u64, KfRaiseFn>(raise_addr) };
        bench("r0.irql.ke_raise_lower_export", 4_096, || {
            // SAFETY: balanced PASSIVE <-> DISPATCH raise/lower.
            let old = unsafe { kf_raise(irql::DISPATCH_LEVEL) };
            // SAFETY: restores prior IRQL.
            unsafe { ke_lower(old) };
        });
    } else {
        // SAFETY: matches `KeRaiseIrql` export signature.
        let ke_raise = unsafe { core::mem::transmute::<u64, RaiseFn>(raise_addr) };
        bench("r0.irql.ke_raise_lower_export", 4_096, || {
            let mut old = 0u8;
            // SAFETY: balanced PASSIVE <-> DISPATCH raise/lower.
            unsafe { ke_raise(irql::DISPATCH_LEVEL, &raw mut old) };
            // SAFETY: restores prior IRQL.
            unsafe { ke_lower(old) };
        });
    }
    Ok(())
}

fn bench_spinlocks() -> Result<(), &'static str> {
    static BENCH_LOCK: spinlock::SpinLock<u64> =
        spinlock::SpinLock::new(spinlock::Rank::QueueAttach, 0u64);

    bench("r0.spinlock.uncontended", 4_096, || {
        let mut g = BENCH_LOCK.lock();
        *g = g.wrapping_add(1);
    });

    {
        let _raised = irql::raise_to(irql::DISPATCH_LEVEL);
        bench("r0.spinlock.nested_at_dispatch", 4_096, || {
            let mut g = BENCH_LOCK.lock();
            *g = g.wrapping_add(1);
        });
    }

    type AcqKspinFn = unsafe extern "C" fn(*mut KSPIN_LOCK) -> u8;
    type RelKspinFn = unsafe extern "C" fn(*mut KSPIN_LOCK, u8);
    type AcqQFn = unsafe extern "C" fn(*mut KSPIN_LOCK, *mut KLOCK_QUEUE_HANDLE);
    type RelQFn = unsafe extern "C" fn(*mut KLOCK_QUEUE_HANDLE);

    let acq_k = crate::export::resolve(b"ntoskrnl.exe", b"KeAcquireSpinLockRaiseToDpc")
        .ok_or("KeAcquireSpinLockRaiseToDpc not exported")?;
    let rel_k = crate::export::resolve(b"ntoskrnl.exe", b"KeReleaseSpinLock")
        .ok_or("KeReleaseSpinLock not exported")?;
    let acq_q = crate::export::resolve(b"ntoskrnl.exe", b"KeAcquireInStackQueuedSpinLock")
        .ok_or("KeAcquireInStackQueuedSpinLock not exported")?;
    let rel_q = crate::export::resolve(b"ntoskrnl.exe", b"KeReleaseInStackQueuedSpinLock")
        .ok_or("KeReleaseInStackQueuedSpinLock not exported")?;

    // SAFETY: match WDK export signatures.
    let ke_acq = unsafe { core::mem::transmute::<u64, AcqKspinFn>(acq_k) };
    // SAFETY: match WDK export signatures.
    let ke_rel = unsafe { core::mem::transmute::<u64, RelKspinFn>(rel_k) };
    // SAFETY: match WDK export signatures.
    let ke_acq_q = unsafe { core::mem::transmute::<u64, AcqQFn>(acq_q) };
    // SAFETY: match WDK export signatures.
    let ke_rel_q = unsafe { core::mem::transmute::<u64, RelQFn>(rel_q) };

    let mut raw_lock = KSPIN_LOCK::new(0);
    bench("r0.kspin.export_uncontended", 4_096, || {
        // SAFETY: stack-local `KSPIN_LOCK` acquired and released balanced.
        let old = unsafe { ke_acq(&raw mut raw_lock) };
        // SAFETY: paired release.
        unsafe { ke_rel(&raw mut raw_lock, old) };
    });

    let mut handle = zero_queue_handle();
    bench("r0.kspin.queued_uncontended", 4_096, || {
        // SAFETY: stack-local `KSPIN_LOCK` and `KLOCK_QUEUE_HANDLE`.
        unsafe { ke_acq_q(&raw mut raw_lock, &raw mut handle) };
        // SAFETY: paired release.
        unsafe { ke_rel_q(&raw mut handle) };
    });

    bench_queued_smp_contention()?;
    Ok(())
}

fn bench_queued_smp_contention() -> Result<(), &'static str> {
    static CONTEND_LOCK: KSPIN_LOCK = KSPIN_LOCK::new(0);
    static READY: AtomicUsize = AtomicUsize::new(0);
    static GO: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicUsize = AtomicUsize::new(0);
    static OPS_PER_WORKER: AtomicUsize = AtomicUsize::new(0);
    static SHARED_SUM: AtomicU64 = AtomicU64::new(0);
    static ACQ_ADDR: AtomicU64 = AtomicU64::new(0);
    static REL_ADDR: AtomicU64 = AtomicU64::new(0);

    type AcqQFn = unsafe extern "C" fn(*mut KSPIN_LOCK, *mut KLOCK_QUEUE_HANDLE);
    type RelQFn = unsafe extern "C" fn(*mut KLOCK_QUEUE_HANDLE);

    let acq_q = crate::export::resolve(b"ntoskrnl.exe", b"KeAcquireInStackQueuedSpinLock")
        .ok_or("KeAcquireInStackQueuedSpinLock not exported")?;
    let rel_q = crate::export::resolve(b"ntoskrnl.exe", b"KeReleaseInStackQueuedSpinLock")
        .ok_or("KeReleaseInStackQueuedSpinLock not exported")?;
    ACQ_ADDR.store(acq_q, Ordering::Release);
    REL_ADDR.store(rel_q, Ordering::Release);

    fn worker(_: usize) {
        // SAFETY: matches WDK export signature resolved above.
        let acq = unsafe { core::mem::transmute::<u64, AcqQFn>(ACQ_ADDR.load(Ordering::Acquire)) };
        // SAFETY: matches WDK export signature resolved above.
        let rel = unsafe { core::mem::transmute::<u64, RelQFn>(REL_ADDR.load(Ordering::Acquire)) };
        READY.fetch_add(1, Ordering::AcqRel);
        while !GO.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        let ops = OPS_PER_WORKER.load(Ordering::Acquire);
        let mut h = zero_queue_handle();
        let lock_ptr = (&raw const CONTEND_LOCK).cast_mut();
        for _ in 0..ops {
            // SAFETY: static lock and stack-local queue handle.
            unsafe { acq(lock_ptr, &raw mut h) };
            SHARED_SUM.fetch_add(1, Ordering::Relaxed);
            // SAFETY: paired release.
            unsafe { rel(&raw mut h) };
        }
        DONE.fetch_add(1, Ordering::AcqRel);
    }

    let group0 = smp::online_group(0);
    let mut cpus = [0usize; 4];
    let mut ncpus = 0usize;
    let mut bits = group0;
    while bits != 0 && ncpus < 4 {
        let b = bits.trailing_zeros() as usize;
        cpus[ncpus] = b;
        ncpus += 1;
        bits &= bits - 1;
    }
    if ncpus < 2 {
        return Ok(());
    }

    let ops_each = scaled(1_024);
    let total_ops = ops_each * ncpus;
    let freq = time::frequency();
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    let base_threads = thread::count();
    for s in 0..SAMPLES {
        CONTEND_LOCK.store(0, Ordering::Release);
        READY.store(0, Ordering::Release);
        GO.store(false, Ordering::Release);
        DONE.store(0, Ordering::Release);
        OPS_PER_WORKER.store(ops_each, Ordering::Release);
        for &cpu in &cpus[..ncpus] {
            thread::create(worker, 0, thread::NORMAL_PRIORITY, 1u64 << cpu)
                .map_err(|_| "bench_r0: worker create failed")?;
        }
        while READY.load(Ordering::Acquire) < ncpus {
            thread::yield_now();
        }
        let t0 = arch::counter();
        GO.store(true, Ordering::Release);
        while DONE.load(Ordering::Acquire) < ncpus {
            thread::yield_now();
        }
        let dt = u128::from(arch::counter().wrapping_sub(t0));
        thread::settle(base_threads);
        cyc[s] = u64::try_from((dt * 10) / (total_ops as u128)).unwrap_or(u64::MAX);
        ns[s] = ticks_to_ns_x10(dt, freq, total_ops);
    }
    emit_bench(
        "r0.kspin.queued_smp_contended",
        total_ops,
        &mut cyc,
        &mut ns,
    );
    Ok(())
}

fn bench_smap_seh_and_user() -> Result<(), &'static str> {
    // 1. `smap_enter` / `smap_exit` round-trip measured from driver context
    //    (where user access is open, matching real driver -> NK calls).
    extern "C" fn smap_roundtrip_driver(raw_iters: usize) -> usize {
        for _ in 0..raw_iters {
            let saved = arch::smap_enter();
            black_box(&saved);
            arch::smap_exit(saved);
        }
        0
    }
    let smap_iters = scaled(4_096);
    let freq = time::frequency();
    for _ in 0..WARMUP {
        // SAFETY: `smap_roundtrip_driver` is a valid extern "C" callback.
        unsafe {
            seh::call(
                smap_roundtrip_driver as *const () as usize,
                [smap_iters, 0, 0, 0],
                &seh::Guard::Nothing,
            );
        }
    }
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    for s in 0..SAMPLES {
        let t0 = arch::counter();
        // SAFETY: `smap_roundtrip_driver` is a valid extern "C" callback.
        unsafe {
            seh::call(
                smap_roundtrip_driver as *const () as usize,
                [smap_iters, 0, 0, 0],
                &seh::Guard::Nothing,
            );
        }
        let dt = u128::from(arch::counter().wrapping_sub(t0));
        cyc[s] = u64::try_from((dt * 10) / (smap_iters as u128)).unwrap_or(u64::MAX);
        ns[s] = ticks_to_ns_x10(dt, freq, smap_iters);
    }
    emit_bench("r0.smap.enter_exit", smap_iters, &mut cyc, &mut ns);

    // 2. `seh::drop_on_unwind` no-fault overhead.
    bench("r0.seh.drop_on_unwind", 2_048, || {
        let v = seh::drop_on_unwind(42usize, |&g| black_box(g + 1));
        black_box(v);
    });

    // 3. `ProbeForRead` / `ProbeForWrite` + 4 KiB `copy_from_user` on a real
    //    mapped user page.
    const BENCH_USER_VA: u64 = 0x0000_0000_4E50_0000;
    memory::user::map_pages(BENCH_USER_VA, 1).map_err(|_| "bench_r0: map_pages failed")?;
    let user_ptr = core::ptr::without_provenance_mut(BENCH_USER_VA as usize);
    let mut kbuf = [0u8; PAGE_SIZE];
    let urange =
        memory::user::UserRange::new(BENCH_USER_VA as usize, PAGE_SIZE).ok_or("bad range")?;

    bench("r0.seh.probe_for_read", 2_048, || {
        // SAFETY: valid mapped user address inside `USER_PROBE_ADDRESS`.
        unsafe { arch::seh::nk_entry_ProbeForRead(user_ptr, 64, 4) };
    });

    bench("r0.seh.probe_for_write", 2_048, || {
        // SAFETY: valid mapped writable user address.
        unsafe { arch::seh::nk_entry_ProbeForWrite(user_ptr, 64, 4) };
    });

    bench("r0.user.copy_from_user_4k", 512, || {
        let ok = memory::user::copy_from_user(&mut kbuf, urange).is_ok();
        black_box((ok, kbuf[0], kbuf[PAGE_SIZE - 1]));
    });

    memory::user::unmap_pages(BENCH_USER_VA, 1);
    Ok(())
}

fn bench_ipi_tlb_and_switch() -> Result<(), &'static str> {
    fn noop_ipi(_: usize) {
        black_box(0usize);
    }

    bench("r0.ipi.call_all_noop", 256, || {
        crate::kcore::ipi::call_all(noop_ipi, 0);
    });

    bench("r0.tlb.flush_page", 256, || {
        arch::flush_tlb_page(black_box(0xFFFF_8000_0000_0000u64));
    });

    // Two peer threads pinned to CPU 0 yielding back and forth to measure
    // same-CPU `nk_context_switch` + XSTATE save/restore cost.
    static SWITCH_ITERS: AtomicUsize = AtomicUsize::new(0);
    static SWITCH_DONE: AtomicBool = AtomicBool::new(false);
    static SWITCH_READY: AtomicBool = AtomicBool::new(false);

    fn yield_peer(_: usize) {
        SWITCH_READY.store(true, Ordering::Release);
        let n = SWITCH_ITERS.load(Ordering::Acquire);
        for _ in 0..n {
            thread::yield_now();
        }
        SWITCH_DONE.store(true, Ordering::Release);
    }

    let me = pcr::current_processor();
    let base_threads = thread::count();
    let pairs = scaled(512);
    let freq = time::frequency();
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    for s in 0..SAMPLES {
        SWITCH_ITERS.store(pairs, Ordering::Release);
        SWITCH_READY.store(false, Ordering::Release);
        SWITCH_DONE.store(false, Ordering::Release);
        thread::create(yield_peer, 0, thread::NORMAL_PRIORITY, 1u64 << me)
            .map_err(|_| "bench_r0: yield_peer create failed")?;
        while !SWITCH_READY.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let t0 = arch::counter();
        for _ in 0..pairs {
            thread::yield_now();
        }
        while !SWITCH_DONE.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let dt = u128::from(arch::counter().wrapping_sub(t0));
        thread::settle(base_threads);
        // Each iteration switches caller -> peer -> caller = 2 context switches.
        let switches = pairs * 2;
        cyc[s] = u64::try_from((dt * 10) / (switches as u128)).unwrap_or(u64::MAX);
        ns[s] = ticks_to_ns_x10(dt, freq, switches);
    }
    emit_bench("r0.thread.context_switch", pairs * 2, &mut cyc, &mut ns);
    Ok(())
}

fn bench_r0_suite() -> Result<(), &'static str> {
    bench_core_and_irql()?;
    bench_spinlocks()?;
    bench_smap_seh_and_user()?;
    bench_ipi_tlb_and_switch()?;
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("bench.r0", bench_r0_suite);
}

static GROUP: Group = Group {
    names: &["bench.r0"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];
