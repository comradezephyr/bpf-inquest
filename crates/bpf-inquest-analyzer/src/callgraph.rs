//! Cross-program call graph: tail calls, `freplace` and callbacks.
//!
//! Capabilities (attach context, helper powers) are propagated along
//! edges with a fixed point, bounded by the kernel tail-call hop limit.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Mainline `MAX_TAIL_CALL_CNT` (include/linux/filter.h). Kept as a
/// parameter rather than a hard assumption because pre-5.10 kernels and
/// non-Linux eBPF engines used 32.
pub const DEFAULT_MAX_HOPS: usize = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    TailCall,
    Freplace,
    Callback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct ProgGraph {
    pub edges: Vec<Edge>,
}

impl ProgGraph {
    pub fn add(&mut self, from: u32, to: u32, kind: EdgeKind, detail: impl Into<String>) {
        let detail = detail.into();
        if self
            .edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.kind == kind && e.detail == detail)
        {
            return;
        }
        self.edges.push(Edge {
            from,
            to,
            kind,
            detail,
        });
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Propagate attach-site labels from seed programs.
    ///
    /// Returns, for every reachable program, the union of labels of the
    /// entry programs that can reach it within `max_hops` edges.
    pub fn propagate(
        &self,
        seeds: &BTreeMap<u32, BTreeSet<String>>,
        max_hops: usize,
    ) -> BTreeMap<u32, BTreeSet<String>> {
        let mut out: BTreeMap<u32, BTreeSet<String>> = seeds.clone();
        let mut q: VecDeque<(u32, usize)> = seeds.keys().map(|k| (*k, 0usize)).collect();

        // Guard against pathological graphs as well as the hop bound.
        let mut steps = 0usize;
        let step_limit = 1_000_000usize;
        while let Some((p, hops)) = q.pop_front() {
            steps += 1;
            if steps > step_limit || hops >= max_hops {
                continue;
            }
            let labels: Vec<String> = out
                .get(&p)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            if labels.is_empty() {
                continue;
            }
            for e in self.edges.iter().filter(|e| e.from == p) {
                let entry = out.entry(e.to).or_default();
                let before = entry.len();
                entry.extend(labels.iter().cloned());
                if entry.len() != before {
                    q.push_back((e.to, hops + 1));
                }
            }
        }
        out
    }

    pub fn adjacency(&self) -> BTreeMap<u32, Vec<&Edge>> {
        let mut m: BTreeMap<u32, Vec<&Edge>> = BTreeMap::new();
        for e in &self.edges {
            m.entry(e.from).or_default().push(e);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(s: &str) -> BTreeSet<String> {
        BTreeSet::from([s.to_string()])
    }

    #[test]
    fn propagates_attach_context_along_chain() {
        let mut g = ProgGraph::default();
        g.add(1, 2, EdgeKind::TailCall, "map 7 idx 0");
        g.add(2, 3, EdgeKind::Callback, "timer");
        g.add(1, 2, EdgeKind::TailCall, "map 7 idx 0"); // deduped
        assert_eq!(g.edge_count(), 2);

        let seeds = BTreeMap::from([(1u32, label("tp/syscalls/sys_exit_getdents64"))]);
        let full = g.propagate(&seeds, DEFAULT_MAX_HOPS);
        assert!(full
            .get(&3)
            .unwrap()
            .contains("tp/syscalls/sys_exit_getdents64"));

        let one_hop = g.propagate(&seeds, 1);
        assert!(one_hop.contains_key(&2));
        assert!(!one_hop.contains_key(&3));
    }

    #[test]
    fn cyclic_edges_terminate() {
        let mut g = ProgGraph::default();
        g.add(1, 2, EdgeKind::TailCall, "a");
        g.add(2, 1, EdgeKind::TailCall, "b");
        let seeds = BTreeMap::from([(1u32, label("x"))]);
        let out = g.propagate(&seeds, DEFAULT_MAX_HOPS);
        assert!(out.get(&1).unwrap().contains("x"));
        assert!(out.get(&2).unwrap().contains("x"));
    }
}
