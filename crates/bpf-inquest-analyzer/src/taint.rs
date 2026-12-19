//! Forward abstract interpretation over the CFG.
//!
//! The lattice tracks register provenance (`Const`, `CtxDerived`,
//! stack-slot pointers, map refs, subprog refs, helper returns) and the
//! values stored in stack slots. On top of that it emits high-signal
//! semantic predicates: fatal signal constants, return-value suppression,
//! user-buffer mutation, tail-call targets and callback references.
//!
//! This is deliberately an *intra-procedural* analysis: subprogram
//! boundaries are followed by the call graph, not by the lattice.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::cfg::{self, BasicBlock};
use crate::fixup::{CallSite, CallTarget};
use crate::helpers;
use crate::insn::*;

pub const MAX_REGS: usize = 11;

/// Maximum blocks visited before giving up on a pathological program.
const STEP_LIMIT: u32 = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Val {
    #[default]
    Unknown,
    Const(i64),
    /// Value derived from the program context (`R1` at entry) plus offset.
    CtxDerived(i32),
    /// Pointer to a stack slot (offset relative to `R10`).
    StackSlot(i32),
    MapRef(u32),
    SubprogRef(usize),
    CallReturn(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct State {
    pub regs: [Val; MAX_REGS],
    pub stack: BTreeMap<i32, Val>,
    pub user_read_slots: BTreeSet<i32>,
}

impl State {
    pub fn entry() -> Self {
        let mut s = State::default();
        s.regs[1] = Val::CtxDerived(0);
        s.regs[10] = Val::StackSlot(0);
        s
    }

    fn join(&self, other: &State) -> State {
        let regs: [Val; MAX_REGS] = std::array::from_fn(|i| {
            if self.regs[i] == other.regs[i] {
                self.regs[i]
            } else {
                Val::Unknown
            }
        });
        let stack = self
            .stack
            .iter()
            .filter(|(k, v)| other.stack.get(k) == Some(v))
            .map(|(k, v)| (*k, *v))
            .collect();
        let user_read_slots = self
            .user_read_slots
            .intersection(&other.user_read_slots)
            .copied()
            .collect();
        State {
            regs,
            stack,
            user_read_slots,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    SendSignalFatal {
        signal: i64,
    },
    OverrideRetSuppress {
        ret: i64,
    },
    UserBufMutation {
        dst_ctx_derived: bool,
        from_user_read: bool,
    },
    TailCallTargetMap {
        map_id: u32,
        index: Option<i64>,
    },
    SubprogRef {
        target_pc: usize,
    },
    SensitiveString {
        text: String,
        has_mutating_helper: bool,
    },
}

#[derive(Clone, Debug, Default)]
pub struct TaintResult {
    pub predicates: Vec<(usize, Predicate)>,
    pub helper_ids: BTreeSet<u32>,
    pub reachable_blocks: usize,
    pub total_blocks: usize,
}

/// Run the fixed-point analysis and collect predicates once per block.
pub fn analyze(insns: &[Insn], calls: &[CallSite]) -> TaintResult {
    let cfg = cfg::build(insns);
    let call_map: BTreeMap<usize, &CallSite> = calls.iter().map(|c| (c.pc, c)).collect();

    let mut in_states: Vec<Option<State>> = vec![None; cfg.blocks.len()];
    if !cfg.blocks.is_empty() {
        in_states[0] = Some(State::entry());
        let mut q: VecDeque<usize> = VecDeque::from([0usize]);
        let mut steps = 0u32;
        while let Some(b) = q.pop_front() {
            steps += 1;
            if steps > STEP_LIMIT {
                break;
            }
            let Some(state) = in_states[b].clone() else {
                continue;
            };
            let (out, _) = transfer(insns, &cfg.blocks[b], &call_map, &state);
            for s in &cfg.blocks[b].succs {
                let merged = match &in_states[*s] {
                    Some(prev) => prev.join(&out),
                    None => out.clone(),
                };
                if in_states[*s].as_ref() != Some(&merged) {
                    in_states[*s] = Some(merged);
                    q.push_back(*s);
                }
            }
        }
    }

    let mut helper_ids = BTreeSet::new();
    for c in calls {
        if let Some(id) = c.helper_id() {
            helper_ids.insert(id);
        }
    }
    let has_mutating = helper_ids.iter().any(|id| {
        helpers::is_write_user(*id)
            || helpers::is_override_return(*id)
            || helpers::is_send_signal(*id)
    });

    let mut predicates = Vec::new();
    for (bi, block) in cfg.blocks.iter().enumerate() {
        if let Some(state) = &in_states[bi] {
            let (_, mut preds) = transfer(insns, block, &call_map, state);
            predicates.append(&mut preds);
        }
    }
    for (pc, text) in extract_string_runs(insns) {
        for needle in SENSITIVE_STRINGS {
            if text.contains(needle) {
                predicates.push((
                    pc,
                    Predicate::SensitiveString {
                        text: text.chars().take(64).collect(),
                        has_mutating_helper: has_mutating,
                    },
                ));
                break;
            }
        }
    }

    TaintResult {
        predicates,
        helper_ids,
        reachable_blocks: cfg.reachable.iter().filter(|r| **r).count(),
        total_blocks: cfg.blocks.len(),
    }
}

const SENSITIVE_STRINGS: &[&str] = &[
    "/proc",
    "sudoers",
    "ld.so",
    "inquest",
    "tcp",
    "ssh",
    ".tmp~data",
    "systemd-resolv",
];

fn transfer(
    insns: &[Insn],
    block: &BasicBlock,
    calls: &BTreeMap<usize, &CallSite>,
    state: &State,
) -> (State, Vec<(usize, Predicate)>) {
    let mut st = state.clone();
    let mut preds = Vec::new();

    for ins in &insns[block.start_idx..block.end_idx] {
        if ins.is_ld_imm64() {
            let v = match ins.src {
                bpf_inquest_uapi::BPF_PSEUDO_MAP_FD
                | bpf_inquest_uapi::BPF_PSEUDO_MAP_VALUE
                | bpf_inquest_uapi::BPF_PSEUDO_MAP_IDX
                | bpf_inquest_uapi::BPF_PSEUDO_MAP_IDX_VALUE => {
                    Val::MapRef(u32::try_from(ins.imm).unwrap_or(0))
                }
                bpf_inquest_uapi::BPF_PSEUDO_FUNC => {
                    let target = (ins.pc as isize + 1 + ins.imm as isize).max(0) as usize;
                    preds.push((ins.pc, Predicate::SubprogRef { target_pc: target }));
                    Val::SubprogRef(target)
                }
                _ => match ins.wide_imm {
                    Some(w) => Val::Const(w as i64),
                    None => Val::Unknown,
                },
            };
            st.regs[ins.dst as usize] = v;
            continue;
        }

        if ins.is_call() {
            let pre = st.clone();
            if let Some(cs) = calls.get(&ins.pc) {
                match &cs.target {
                    CallTarget::Helper { id, .. } => {
                        let id = *id;
                        if helpers::is_send_signal(id) {
                            if let Val::Const(signal) = pre.regs[1] {
                                if matches!(signal, 9 | 15 | 19) {
                                    preds.push((ins.pc, Predicate::SendSignalFatal { signal }));
                                }
                            }
                        }
                        if helpers::is_override_return(id) {
                            if let Val::Const(ret) = pre.regs[2] {
                                if matches!(ret, 0 | -1 | -2 | -13) {
                                    preds.push((ins.pc, Predicate::OverrideRetSuppress { ret }));
                                }
                            }
                        }
                        if helpers::is_write_user(id) {
                            let dst_ctx_derived = matches!(pre.regs[1], Val::CtxDerived(_));
                            let from_user_read = match pre.regs[2] {
                                Val::StackSlot(s) => pre.user_read_slots.contains(&s),
                                _ => false,
                            };
                            preds.push((
                                ins.pc,
                                Predicate::UserBufMutation {
                                    dst_ctx_derived,
                                    from_user_read,
                                },
                            ));
                        }
                        if helpers::is_tail_call(id) {
                            if let Val::MapRef(map_id) = pre.regs[2] {
                                let index = match pre.regs[3] {
                                    Val::Const(k) => Some(k),
                                    _ => None,
                                };
                                preds
                                    .push((ins.pc, Predicate::TailCallTargetMap { map_id, index }));
                            }
                        }
                        if helpers::is_probe_read(id) {
                            if let Val::StackSlot(slot) = pre.regs[1] {
                                let read = match pre.regs[3] {
                                    Val::CtxDerived(o) => Val::CtxDerived(o),
                                    _ => Val::Unknown,
                                };
                                st.stack.insert(slot, read);
                                if helpers::is_probe_read_user(id) {
                                    st.user_read_slots.insert(slot);
                                }
                            }
                        }
                        st.regs[0] = Val::CallReturn(id);
                    }
                    _ => st.regs[0] = Val::Unknown,
                }
            } else {
                st.regs[0] = Val::Unknown;
            }
            st.regs[1..=5].fill(Val::Unknown);
            continue;
        }

        let class = ins.class();
        if class == BPF_LDX {
            let base = st.regs[ins.src as usize];
            st.regs[ins.dst as usize] = match base {
                Val::StackSlot(b) => st
                    .stack
                    .get(&(b + ins.off as i32))
                    .copied()
                    .unwrap_or(Val::Unknown),
                Val::CtxDerived(o) => Val::CtxDerived(o.saturating_add(ins.off as i32)),
                _ => Val::Unknown,
            };
            continue;
        }
        if class == BPF_STX {
            if let Val::StackSlot(b) = st.regs[ins.dst as usize] {
                let v = st.regs[ins.src as usize];
                st.stack.insert(b + ins.off as i32, v);
            }
            continue;
        }
        if class == BPF_ST {
            if let Val::StackSlot(b) = st.regs[ins.dst as usize] {
                st.stack
                    .insert(b + ins.off as i32, Val::Const(ins.imm as i64));
            }
            continue;
        }
        if class == BPF_ALU64 || class == BPF_ALU {
            let src_is_reg = ins.code & BPF_X != 0;
            let rhs = if src_is_reg {
                st.regs[ins.src as usize]
            } else {
                Val::Const(ins.imm as i64)
            };
            let cur = st.regs[ins.dst as usize];
            let next = match ins.op() {
                BPF_MOV => rhs,
                BPF_ADD => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a.wrapping_add(b)),
                    (Val::StackSlot(o), Val::Const(c)) => Val::StackSlot(o + c as i32),
                    (Val::CtxDerived(o), Val::Const(c)) => {
                        Val::CtxDerived(o.saturating_add(c as i32))
                    }
                    _ => Val::Unknown,
                },
                BPF_SUB => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a.wrapping_sub(b)),
                    (Val::StackSlot(o), Val::Const(c)) => Val::StackSlot(o - c as i32),
                    (Val::CtxDerived(o), Val::Const(c)) => {
                        Val::CtxDerived(o.saturating_sub(c as i32))
                    }
                    _ => Val::Unknown,
                },
                BPF_AND => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a & b),
                    _ => Val::Unknown,
                },
                BPF_OR => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a | b),
                    _ => Val::Unknown,
                },
                BPF_LSH => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a.wrapping_shl(b as u32)),
                    _ => Val::Unknown,
                },
                BPF_RSH => match (cur, rhs) {
                    (Val::Const(a), Val::Const(b)) => Val::Const(a.wrapping_shr(b as u32)),
                    _ => Val::Unknown,
                },
                _ => Val::Unknown,
            };
            st.regs[ins.dst as usize] = next;
        }
    }

    (st, preds)
}

/// Concatenate printable immediate runs (strings often span several
/// instructions) and return them with the PC where each run started.
fn extract_string_runs(insns: &[Insn]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;

    let flush = |cur: &mut String, start: usize, out: &mut Vec<(usize, String)>| {
        if cur.len() >= 4 {
            out.push((start, std::mem::take(cur)));
        } else {
            cur.clear();
        }
    };

    for ins in insns {
        let bytes: [u8; 8] = match ins.wide_imm {
            Some(w) => w.to_le_bytes(),
            None => {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&ins.imm.to_le_bytes());
                b
            }
        };
        let n = if ins.wide_imm.is_some() { 8 } else { 4 };
        for b in &bytes[..n] {
            if (0x20..=0x7e).contains(b) {
                if cur.is_empty() {
                    start = ins.pc;
                }
                if cur.len() < 256 {
                    cur.push(*b as char);
                }
            } else {
                flush(&mut cur, start, &mut out);
            }
        }
    }
    flush(&mut cur, start, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixup::Confidence;
    use crate::helpers_gen::helper_name;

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

    fn ld_map(pc: usize, dst: u8, map_id: u32) -> Insn {
        Insn {
            pc,
            code: BPF_LD | BPF_IMM | BPF_DW,
            dst,
            src: bpf_inquest_uapi::BPF_PSEUDO_MAP_FD,
            off: 0,
            imm: map_id as i32,
            wide_imm: Some(map_id as u64),
            slots: 2,
        }
    }

    fn helper_call(pc: usize, id: u32) -> CallSite {
        CallSite {
            pc,
            target: CallTarget::Helper {
                id,
                name: helper_name(id).unwrap(),
            },
            confidence: Confidence::Exact,
        }
    }

    #[test]
    fn write_user_on_ctx_is_flagged() {
        let insns = vec![insn(0, BPF_JMP | BPF_CALL, 0, 0, 0, 36)];
        let calls = vec![helper_call(0, 36)];
        let r = analyze(&insns, &calls);
        assert!(r.predicates.iter().any(|(_, p)| matches!(
            p,
            Predicate::UserBufMutation {
                dst_ctx_derived: true,
                ..
            }
        )));
    }

    #[test]
    fn fatal_signal_constant() {
        let insns = vec![
            insn(0, BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 9),
            insn(1, BPF_JMP | BPF_CALL, 0, 0, 0, 109),
        ];
        let calls = vec![helper_call(1, 109)];
        let r = analyze(&insns, &calls);
        assert!(r
            .predicates
            .iter()
            .any(|(_, p)| p == &Predicate::SendSignalFatal { signal: 9 }));
    }

    #[test]
    fn tail_call_target_map() {
        let insns = vec![
            ld_map(0, 2, 7),
            insn(2, BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 0),
            insn(3, BPF_JMP | BPF_CALL, 0, 0, 0, 12),
        ];
        let calls = vec![helper_call(3, 12)];
        let r = analyze(&insns, &calls);
        assert!(r.predicates.iter().any(|(_, p)| p
            == &Predicate::TailCallTargetMap {
                map_id: 7,
                index: Some(0)
            }));
    }

    #[test]
    fn probe_read_then_write_user_links_slot() {
        let insns = vec![
            insn(0, BPF_ALU64 | BPF_MOV | BPF_X, 3, 1, 0, 0), // r3 = ctx
            insn(1, BPF_ALU64 | BPF_MOV | BPF_X, 1, 10, 0, 0), // r1 = r10
            insn(2, BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, -8), // r1 -= 8
            insn(3, BPF_JMP | BPF_CALL, 0, 0, 0, 112),        // probe_read_user
            insn(4, BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0), // r2 = r10
            insn(5, BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8), // r2 -= 8
            insn(6, BPF_JMP | BPF_CALL, 0, 0, 0, 36),         // probe_write_user
        ];
        let calls = vec![helper_call(3, 112), helper_call(6, 36)];
        let r = analyze(&insns, &calls);
        assert!(r.predicates.iter().any(|(pc, p)| *pc == 6
            && matches!(
                p,
                Predicate::UserBufMutation {
                    from_user_read: true,
                    ..
                }
            )));
    }

    #[test]
    fn extracts_cross_instruction_string() {
        let insns = vec![
            insn(
                0,
                BPF_ALU64 | BPF_MOV | BPF_K,
                0,
                0,
                0,
                i32::from_le_bytes(*b"/pro"),
            ),
            insn(
                1,
                BPF_ALU64 | BPF_MOV | BPF_K,
                0,
                0,
                0,
                i32::from_le_bytes(*b"c\0\0\0"),
            ),
        ];
        let runs = extract_string_runs(&insns);
        assert_eq!(runs[0].1, "/proc");
    }

    #[test]
    fn self_loop_terminates() {
        let insns = vec![
            insn(0, BPF_JMP | BPF_JA, 0, 0, -1, 0),
            insn(1, BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let r = analyze(&insns, &[]);
        assert_eq!(r.total_blocks, 2);
        assert_eq!(r.reachable_blocks, 1);
    }
}
