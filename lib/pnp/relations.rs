//! What changed among a bus's children: the devices a bus driver
//! reports for `IRP_MN_QUERY_DEVICE_RELATIONS` (`BusRelations`) against
//! those the Plug and Play manager knew.

use alloc::vec::Vec;

/// The difference between two enumerations of a bus. A device is known
/// by its physical device object's address.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// Reported now and not known before, in the order reported.
    pub arrived: Vec<usize>,
    /// Known before and not reported now, in the order they were known.
    pub gone: Vec<usize>,
    /// Reported more than once: a bus driver's error. The device counts
    /// once.
    pub repeated: Vec<usize>,
}

/// Compare what was `known` with what is `reported`.
pub fn change(known: &[usize], reported: &[usize]) -> Change {
    let mut result = Change::default();
    for (at, device) in reported.iter().enumerate() {
        if reported[..at].contains(device) {
            if !result.repeated.contains(device) {
                result.repeated.push(*device);
            }
        } else if !known.contains(device) {
            result.arrived.push(*device);
        }
    }
    result.gone = known
        .iter()
        .copied()
        .filter(|device| !reported.contains(device))
        .collect();
    result
}

/// Transitive PnP removal or eject closure computed from a root device across
/// bus descendants, `RemovalRelations`, and (when ejecting) `EjectionRelations`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RemovalClosure {
    /// Every device in the closure in strictly bottom-up teardown order
    /// (children and related dependents before parents/sources), deduplicated
    /// and cycle-safe.
    pub teardown_order: Vec<usize>,
    /// Devices that are eject targets (the root when ejecting plus every
    /// transitive `EjectionRelations` target), ordered in `teardown_order`.
    pub eject_targets: Vec<usize>,
}

/// Compute the cycle-safe transitive removal/eject closure for `roots` in
/// bottom-up teardown order.
///
/// - `children_of(pdo)`: direct PnP bus children of `pdo`.
/// - `removal_of(pdo)`: `IRP_MN_QUERY_DEVICE_RELATIONS(RemovalRelations)` of `pdo`.
/// - `ejection_of(pdo)`: `IRP_MN_QUERY_DEVICE_RELATIONS(EjectionRelations)` of `pdo`
///   (only queried when `include_eject` is `true`).
pub fn removal_closure(
    roots: &[usize],
    include_eject: bool,
    mut children_of: impl FnMut(usize) -> Vec<usize>,
    mut removal_of: impl FnMut(usize) -> Vec<usize>,
    mut ejection_of: impl FnMut(usize) -> Vec<usize>,
) -> RemovalClosure {
    let mut visited = Vec::new();
    let mut visiting = Vec::new();
    let mut eject_set = Vec::new();
    let mut teardown_order = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn visit(
        node: usize,
        is_eject_target: bool,
        include_eject: bool,
        children_of: &mut impl FnMut(usize) -> Vec<usize>,
        removal_of: &mut impl FnMut(usize) -> Vec<usize>,
        ejection_of: &mut impl FnMut(usize) -> Vec<usize>,
        visiting: &mut Vec<usize>,
        visited: &mut Vec<usize>,
        eject_set: &mut Vec<usize>,
        teardown_order: &mut Vec<usize>,
    ) {
        if include_eject && is_eject_target && !eject_set.contains(&node) {
            eject_set.push(node);
        }
        if visited.contains(&node) || visiting.contains(&node) {
            return;
        }
        visiting.push(node);
        for child in children_of(node) {
            visit(
                child,
                false,
                include_eject,
                children_of,
                removal_of,
                ejection_of,
                visiting,
                visited,
                eject_set,
                teardown_order,
            );
        }
        for rel in removal_of(node) {
            visit(
                rel,
                false,
                include_eject,
                children_of,
                removal_of,
                ejection_of,
                visiting,
                visited,
                eject_set,
                teardown_order,
            );
        }
        if include_eject {
            for rel in ejection_of(node) {
                visit(
                    rel,
                    true,
                    include_eject,
                    children_of,
                    removal_of,
                    ejection_of,
                    visiting,
                    visited,
                    eject_set,
                    teardown_order,
                );
            }
        }
        visiting.pop();
        visited.push(node);
        teardown_order.push(node);
    }

    for &root in roots {
        visit(
            root,
            include_eject,
            include_eject,
            &mut children_of,
            &mut removal_of,
            &mut ejection_of,
            &mut visiting,
            &mut visited,
            &mut eject_set,
            &mut teardown_order,
        );
    }

    let eject_targets = if include_eject {
        teardown_order
            .iter()
            .copied()
            .filter(|n| eject_set.contains(n))
            .collect()
    } else {
        Vec::new()
    };

    RemovalClosure {
        teardown_order,
        eject_targets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrivals_and_departures() {
        assert_eq!(
            change(&[1, 2, 3], &[3, 4, 1, 5]),
            Change {
                arrived: vec![4, 5],
                gone: vec![2],
                repeated: vec![],
            }
        );
    }

    #[test]
    fn nothing_changed() {
        assert_eq!(change(&[7, 8], &[8, 7]), Change::default());
        assert_eq!(change(&[], &[]), Change::default());
    }

    #[test]
    fn a_first_enumeration_and_an_emptied_bus() {
        assert_eq!(change(&[], &[1, 2]).arrived, [1, 2]);
        assert_eq!(change(&[1, 2], &[]).gone, [1, 2]);
    }

    #[test]
    fn a_device_reported_twice_counts_once() {
        let result = change(&[1], &[2, 2, 1, 1, 2]);
        assert_eq!(result.arrived, [2]);
        assert_eq!(result.repeated, [2, 1]);
        assert!(result.gone.is_empty());
    }

    #[test]
    fn removal_closure_orders_descendants_and_relations_bottom_up() {
        // Tree: 1 -> [2, 3], 2 -> [4]; RemovalRelations: 3 -> [5], 5 -> [6] (child);
        // EjectionRelations: 1 -> [7], 7 -> [8] (child).
        let closure = removal_closure(
            &[1],
            true,
            |n| match n {
                1 => vec![2, 3],
                2 => vec![4],
                5 => vec![6],
                7 => vec![8],
                _ => vec![],
            },
            |n| match n {
                3 => vec![5],
                _ => vec![],
            },
            |n| match n {
                1 => vec![7],
                _ => vec![],
            },
        );
        assert_eq!(closure.teardown_order, vec![4, 2, 6, 5, 3, 8, 7, 1]);
        assert_eq!(closure.eject_targets, vec![7, 1]);
    }

    #[test]
    fn removal_closure_handles_cycles_and_deduplicates() {
        // Cycle: 1 -> removal 2 -> removal 1, and shared child 3 under both.
        let closure = removal_closure(
            &[1],
            false,
            |n| match n {
                1 | 2 => vec![3],
                _ => vec![],
            },
            |n| match n {
                1 => vec![2],
                2 => vec![1],
                _ => vec![],
            },
            |_| unreachable!("ejection relations must not be queried when include_eject=false"),
        );
        assert_eq!(closure.teardown_order, vec![3, 2, 1]);
        assert!(closure.eject_targets.is_empty());
    }
}
