//! Basic-block construction and reachability over decoded eBPF.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::insn::Insn;

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub start_pc: usize,
    /// Exclusive, in slots.
    pub end_pc: usize,
    pub start_idx: usize,
    pub end_idx: usize,
    pub succs: Vec<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub blocks: Vec<BasicBlock>,
    pub reachable: Vec<bool>,
}

impl Cfg {
    pub fn block_of_pc(&self, pc: usize) -> Option<usize> {
        self.blocks
            .iter()
            .position(|b| pc >= b.start_pc && pc < b.end_pc)
    }

    pub fn unreachable_blocks(&self) -> impl Iterator<Item = &BasicBlock> {
        self.blocks
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.reachable[*i])
            .map(|(_, b)| b)
    }
}

pub fn build(insns: &[Insn]) -> Cfg {
    if insns.is_empty() {
        return Cfg::default();
    }
    let total_slots = insns.last().map(|i| i.next_pc()).unwrap_or(0);

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for i in insns {
        if i.is_jump() {
            if i.jump_target() < total_slots {
                leaders.insert(i.jump_target());
            }
            leaders.insert(i.next_pc());
        } else if i.is_exit() || i.is_tail_call() {
            leaders.insert(i.next_pc());
        }
    }

    let pc_to_idx: BTreeMap<usize, usize> = insns
        .iter()
        .enumerate()
        .map(|(idx, i)| (i.pc, idx))
        .collect();
    let leader_list: Vec<usize> = leaders
        .into_iter()
        .filter(|pc| pc_to_idx.contains_key(pc))
        .collect();
    let pc_to_block: BTreeMap<usize, usize> = leader_list
        .iter()
        .enumerate()
        .map(|(b, pc)| (*pc, b))
        .collect();

    let mut blocks = Vec::with_capacity(leader_list.len());
    for (bi, &start_pc) in leader_list.iter().enumerate() {
        let start_idx = pc_to_idx[&start_pc];
        let end_idx = if bi + 1 < leader_list.len() {
            pc_to_idx[&leader_list[bi + 1]]
        } else {
            insns.len()
        };
        let last = &insns[end_idx - 1];
        let next_block = (bi + 1 < leader_list.len()).then_some(bi + 1);
        let mut succs = Vec::new();
        if last.is_jump() {
            if let Some(t) = pc_to_block.get(&last.jump_target()) {
                succs.push(*t);
            }
            if last.is_cond_jump() {
                if let Some(nb) = next_block {
                    succs.push(nb);
                }
            }
        } else if !(last.is_exit() || last.is_tail_call()) {
            if let Some(nb) = next_block {
                succs.push(nb);
            }
        }
        succs.dedup();
        blocks.push(BasicBlock {
            start_pc,
            end_pc: last.next_pc(),
            start_idx,
            end_idx,
            succs,
        });
    }

    let mut reachable = vec![false; blocks.len()];
    if !blocks.is_empty() {
        let mut q = VecDeque::new();
        q.push_back(0usize);
        reachable[0] = true;
        while let Some(b) = q.pop_front() {
            for s in &blocks[b].succs {
                if !reachable[*s] {
                    reachable[*s] = true;
                    q.push_back(*s);
                }
            }
        }
    }

    Cfg { blocks, reachable }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::{BPF_ALU64, BPF_EXIT, BPF_JA, BPF_JMP, BPF_K, BPF_MOV, BPF_X};

    fn insn(pc: usize, code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
        Insn {
            pc,
            code,
            dst,
            src,
            off,
            imm,
            wide_imm: None,
            slots: 1,
        }
    }

    #[test]
    fn splits_blocks_and_edges() {
        let insns = vec![
            insn(0, BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
            insn(1, BPF_JMP | 0x10 | BPF_X, 1, 2, 2, 0), // jeq r1, r2, +2 -> pc 4
            insn(2, BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1),
            insn(3, BPF_JMP | BPF_JA, 0, 0, 1, 0), // ja +1 -> pc 5
            insn(4, BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 2),
            insn(5, BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let cfg = build(&insns);
        assert_eq!(cfg.blocks.len(), 4);
        assert_eq!(cfg.blocks[0].succs, vec![2, 1]);
        assert_eq!(cfg.blocks[1].succs, vec![3]);
        assert_eq!(cfg.blocks[2].succs, vec![3]);
        assert!(cfg.blocks[3].succs.is_empty());
        assert!(cfg.reachable.iter().all(|r| *r));
    }

    #[test]
    fn marks_dead_code_unreachable() {
        let insns = vec![
            insn(0, BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
            insn(1, BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1),
            insn(2, BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let cfg = build(&insns);
        assert_eq!(cfg.reachable, vec![true, false]);
        assert_eq!(cfg.unreachable_blocks().count(), 1);
    }

    #[test]
    fn empty_program() {
        assert!(build(&[]).blocks.is_empty());
    }

    #[test]
    fn self_loop_terminates_and_is_reachable() {
        // ja -1 at pc 0 jumps to itself.
        let insns = vec![
            insn(0, BPF_JMP | BPF_JA, 0, 0, -1, 0),
            insn(1, BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let cfg = build(&insns);
        assert_eq!(cfg.blocks[0].succs, vec![0]);
        assert!(cfg.reachable[0]);
        assert!(!cfg.reachable[1]);
    }
}
