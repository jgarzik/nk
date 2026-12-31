//! Tests of running on every processor.

#![deny(unsafe_code)]

use crate::hal::interrupt::{self as hal_int, Raw};
use crate::kcore::{ipi, pcr, smp, spinlock, thread};
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::topology::GroupAffinity;
use crate::process::process;
use crate::test::{Group, Report};
use core::fmt::Display;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::ke::PROCESSOR_NUMBER;

pub(super) static GROUP: Group = Group {
    names: &[
        "smp.running",
        "smp.each",
        "smp.calls",
        "smp.generic-call",
        "smp.counter",
        "smp.tlb",
        "smp.lock-interrupted",
        "smp.ipi-interrupted",
        "smp.multigroup",
    ],
    run,
    manual: false,
};

fn counted<N: Display>(r: &mut Report, name: &str, what: &str, result: Result<N, &'static str>) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{n} {what}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

fn run(r: &mut Report, _: &BootInfo) {
    counted(
        r,
        "smp.running",
        "processors, each ticking",
        smp::self_test(),
    );
    counted(
        r,
        "smp.each",
        "processors, each with its own PCR",
        ipi::each_test(),
    );
    counted(
        r,
        "smp.calls",
        "calls, each delivered once",
        ipi::count_test(),
    );
    counted(
        r,
        "smp.generic-call",
        "processors ran the function together",
        ipi::generic_call_test(),
    );
    counted(r, "smp.counter", "readings in order", ipi::counter_test());
    counted(r, "smp.tlb", "processors saw the new page", ipi::tlb_test());
    counted(
        r,
        "smp.lock-interrupted",
        "locks taken by the interrupt handler",
        spinlock::interrupted_test(),
    );
    counted(
        r,
        "smp.ipi-interrupted",
        "calls completed under interrupts",
        ipi::interrupted_test(),
    );
    counted(
        r,
        "smp.multigroup",
        "processor group(s) verified",
        multigroup_test(),
    );
}

/// Verify Windows 10 multi-group processor topology, legacy Group-0 API
/// compatibility, process primary-group round-robin, cross-group thread
/// affinity migration & `KPRCB.{Group, GroupIndex, GroupSetMember}`, Group-1
/// thread placement, `ThreadGroupInformation`, and multi-group HAL interrupt
/// translation.
fn multigroup_test() -> Result<u16, &'static str> {
    let topo = smp::topology();
    let groups = topo.group_count();
    let online_total = smp::online_count_u32();
    if crate::kcore::exports::KeQueryActiveGroupCount() != groups
        || crate::kcore::exports::KeQueryMaximumGroupCount() != groups
    {
        return Err("active/maximum group count mismatch");
    }
    if smp::active_processor_count(crate::lib::kcore::topology::ALL_GROUPS) != online_total {
        return Err("ALL_PROCESSOR_GROUPS count does not match online total");
    }
    let g0_mask = smp::online_group(0);
    let g0_count = smp::active_processor_count(0);
    if crate::kcore::exports::KeQueryActiveProcessors() as u64 != g0_mask
        || u32::from(smp::KeNumberProcessors.0.load(Ordering::Acquire)) != g0_count
    {
        return Err("legacy Group 0 APIs disagree with Group 0 topology");
    }
    if smp::highest_node_number() != groups - 1 {
        return Err("highest NUMA node number does not match group_count - 1");
    }
    // Round-trip every online processor index <-> (group, number).
    for idx in 0..online_total {
        let (g, n) = topo
            .number_from_index(idx)
            .ok_or("online CPU missing from GroupTopology")?;
        let back = smp::processor_index_from_number(PROCESSOR_NUMBER {
            Group: g,
            Number: n,
            Reserved: 0,
        });
        if back != idx {
            return Err("processor index <-> PROCESSOR_NUMBER round-trip mismatch");
        }
    }
    // Verify user process primary-group round-robin covers every active group.
    let mut seen_groups = 0u32;
    for _ in 0..groups {
        let proc_ref = process::create_minimal(b"mgproc.exe", process::system_ref(), false)
            .map_err(|_| "create_minimal failed in multigroup_test")?;
        let pg = proc_ref.primary_group();
        if pg >= groups {
            return Err("process assigned out-of-range primary group");
        }
        seen_groups |= 1u32 << pg;
        drop(proc_ref);
    }
    if seen_groups != (1u32 << groups) - 1 {
        return Err("process primary group round-robin did not cover all active groups");
    }

    if groups > 1 {
        let g1_mask = smp::online_group(1);
        if g1_mask == 0 || crate::kcore::exports::KeQueryGroupAffinity(1) as u64 != g1_mask {
            return Err("Group 1 has empty or inconsistent affinity mask");
        }
        // Migrate the current thread into Group 1 via `set_system_group_affinity`,
        // verify KPRCB group fields & NUMA node, then revert to Group 0.
        let target_g1 = GROUP_AFFINITY {
            Mask: 1,
            Group: 1,
            Reserved: [0; 3],
        };
        let (effective, prev) = thread::set_system_group_affinity(target_g1);
        let info_g1 = pcr::current_group_info();
        let cpu_g1 = pcr::current_processor();
        let node_g1 = crate::kcore::exports::KeGetCurrentNodeNumber();
        let _ = thread::revert_to_user_group_affinity(prev);
        let info_back = pcr::current_group_info();
        if effective != Some(1)
            || info_g1.group != 1
            || info_g1.group_index != 0
            || info_g1.group_set_member != 1
            || cpu_g1 != topo.group_start(1)
            || node_g1 != 1
        {
            return Err("KeSetSystemGroupAffinityThread did not migrate into Group 1");
        }
        if info_back.group != 0 {
            return Err("KeRevertToUserGroupAffinityThread did not restore Group 0");
        }

        // Verify `Thread::set_group_affinity` (ThreadGroupInformation) moves to Group 1 and back.
        let cur = thread::CurrentThread::current();
        let orig_ga = cur.affinity();
        cur.set_group_affinity(target_g1)
            .map_err(|_| "ThreadGroupInformation set to Group 1 failed")?;
        let moved_info = pcr::current_group_info();
        let moved_ga = cur.affinity();
        cur.set_group_affinity(orig_ga.to_abi())
            .map_err(|_| "ThreadGroupInformation restore to Group 0 failed")?;
        if moved_info.group != 1 || moved_ga != GroupAffinity::new(1, 1) {
            return Err("ThreadGroupInformation did not move thread to Group 1");
        }

        // Spawn a thread directly in Group 1 and prove it executes on a Group 1 CPU.
        static SEEN_GROUP: AtomicU32 = AtomicU32::new(u32::MAX);
        fn run_in_g1(_: usize) {
            SEEN_GROUP.store(u32::from(pcr::current_group()), Ordering::Release);
        }
        SEEN_GROUP.store(u32::MAX, Ordering::Release);
        let before = thread::count();
        let th = thread::create_unstarted_unpublished_in_group(
            run_in_g1,
            0,
            thread::NORMAL_PRIORITY,
            GroupAffinity::new(1, g1_mask),
        )?;
        thread::Thread::publish_cid(&th);
        thread::Thread::begin(&th);
        drop(th);
        thread::settle(before);
        if SEEN_GROUP.load(Ordering::Acquire) != 1 {
            return Err("thread created in Group 1 did not execute on a Group 1 CPU");
        }

        // Verify HAL multi-group MSI translation targets a Group 1 CPU when messages are supported.
        match hal_int::translate_group(Raw::Messages(1), GroupAffinity::new(1, g1_mask)) {
            Ok(tr) => {
                let info = hal_int::info(tr.vector);
                hal_int::release(tr.vector);
                let Some(info) = info else {
                    return Err("HAL info missing for Group 1 translated message vector");
                };
                let routed_group = topo
                    .number_from_index(u32::from(info.processor))
                    .map(|(g, _)| g);
                if routed_group != Some(1) {
                    return Err("HAL translate_group(Group 1) did not route to a Group 1 CPU");
                }
            }
            Err(nk_ntabi::status::STATUS_NOT_SUPPORTED) => {
                // Architectures without MSI message composition (arm64 without ITS) skip MSI check.
            }
            Err(_) => return Err("HAL translate_group(Group 1) failed unexpectedly"),
        }
    }
    Ok(groups)
}

/// A processor that stops answering must stop the system.
pub(super) static STUCK: Group = Group {
    names: &["neg.cpu-stuck"],
    run: stuck,
    manual: true,
};

fn stuck(r: &mut Report, _: &BootInfo) {
    if smp::online_count() < 2 {
        return r.fail("neg.cpu-stuck", format_args!("needs a second processor"));
    }
    kprintln!("NK-NEG-ARMED neg.cpu-stuck");
    ipi::stuck_test();
    r.fail(
        "neg.cpu-stuck",
        format_args!("a call to a stuck processor returned"),
    );
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP, &STUCK];
