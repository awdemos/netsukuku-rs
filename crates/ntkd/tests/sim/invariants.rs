// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! The five invariants `research/notes/07-deterministic-simulation.md` promises,
//! as reusable checks over simulation state.

use std::collections::HashSet;

use ntk_common::HCoord;

use super::harness::SimNode;

/// **Loop-freedom (invariant 1).** No admitted path visits the same hop coord
/// twice. Checked over every path of every node's qspn snapshot — the actor-level
/// analogue of what `ntk-qspn`'s proptest suite checks on synthetic topologies,
/// but over *delivered history* including losses and reordering.
pub fn assert_loop_free(nodes: &[SimNode], context: &str) {
    for node in nodes {
        let snapshot = node.qspn().snapshot();
        for level in &snapshot.levels {
            for entry in level {
                for path in &entry.paths {
                    let mut seen = HashSet::new();
                    for hop in &path.hops {
                        assert!(
                            seen.insert(hop.coord),
                            "{context}: node {} has a looping path to {:?}: hops {:?}",
                            node.idx,
                            entry.destination,
                            path.hops.iter().map(|h| h.coord).collect::<Vec<_>>()
                        );
                    }
                }
            }
        }
    }
}

/// **Convergence agreement (invariant 4a).** At quiescence every node agrees on
/// the cost to every position that any node knows. Disagreement means some node
/// is stuck on a stale ETP — the failure class the real mesh showed as a
/// 13/44 resolve matrix while arcs were up.
pub fn assert_costs_agree(nodes: &[SimNode], context: &str) {
    let positions: Vec<u32> = nodes.iter().map(|n| n.idx as u32).collect();
    for pos in positions {
        let costs: Vec<Option<ntk_common::Cost>> = nodes
            .iter()
            .map(|n| super::harness::cost_at(&n.qspn().snapshot(), pos))
            .collect();
        let known: Vec<_> = costs.iter().flatten().collect();
        let Some(first) = known.first() else {
            continue;
        };
        for cost in &known {
            assert_eq!(
                *cost, *first,
                "{context}: nodes disagree on cost to position {pos}: {costs:?}"
            );
        }
        for (node, cost) in nodes.iter().zip(&costs) {
            if node.idx as u32 == pos {
                // A node holds no route to its own position — local delivery.
                continue;
            }
            assert_eq!(
                cost.as_ref(),
                Some(*first),
                "{context}: node {} is missing its route to position {pos} while peers have it ({costs:?})",
                node.idx
            );
        }
    }
}

/// **Full convergence as a *wait condition*.** Every node except the owner of
/// a position knows that position's cost, and all those costs agree. Stronger
/// than "snapshots are non-empty" (which a single learned destination
/// satisfies while indirect/stale costs are still settling) — `mesh_with`
/// waits on this before the assert-grade invariants run, so a failure below is
/// a real disagreement, not a judgment made mid-convergence.
pub fn fully_converged(nodes: &[SimNode]) -> bool {
    for pos in 0..nodes.len() as u32 {
        let costs: Vec<Option<ntk_common::Cost>> = nodes
            .iter()
            .filter(|n| n.idx as u32 != pos)
            .map(|n| super::harness::cost_at(&n.qspn().snapshot(), pos))
            .collect();
        let Some(first) = costs.first().copied().flatten() else {
            return false;
        };
        if costs.iter().any(|c| c.as_ref() != Some(&first)) {
            return false;
        }
    }
    true
}

/// **No duplicate arcs (invariant 3).** At most one arc per neighbour, in any
/// lifecycle state — the symmetric-discovery-race family pinned by two unit
/// tests, held over delivered history.
pub fn assert_no_duplicate_arcs(nodes: &[SimNode], context: &str) {
    for node in nodes {
        let snapshot = node.neighborhood.snapshot();
        let arcs = snapshot.borrow();
        let mut seen = HashSet::new();
        for arc in arcs.iter() {
            assert!(
                seen.insert(arc.neighbour_id),
                "{context}: node {} has duplicate arcs for neighbour {:?}",
                node.idx,
                arc.neighbour_id
            );
        }
    }
}

/// **Every expected arc is Established (invariant 4b).** On a fully-connected
/// domain of `n` nodes, each node ends with `n - 1` established arcs.
pub fn assert_all_arcs_established(nodes: &[SimNode], context: &str) {
    let want = nodes.len() - 1;
    for node in nodes {
        let snapshot = node.neighborhood.snapshot();
        let established = snapshot
            .borrow()
            .iter()
            .filter(|a| a.state == ntk_neighborhood::ArcState::Established)
            .count();
        assert_eq!(
            established, want,
            "{context}: node {} has {established} established arcs, want {want}",
            node.idx
        );
    }
}

/// **HCoord uniqueness guard used by `assert_loop_free`'s message** — kept here
/// so the failure text prints coords, not `Debug` of the whole hop list twice.
#[allow(dead_code)]
fn fmt_coords(hops: &[ntk_qspn::Hop]) -> Vec<HCoord> {
    hops.iter().map(|h| h.coord).collect()
}
