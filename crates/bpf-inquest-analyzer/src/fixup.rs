//! Resolve post-verifier `call` instructions back to semantic targets.
//!
//! After verification the kernel rewrites helper immediates to offsets
//! from `__bpf_call_base`. `bpf_insn_prepare_dump()` then sanitizes the
//! dump: tail calls are restored to `BPF_FUNC_tail_call`, map references
//! become map IDs, pseudo-call fields are reshuffled and, without
//! `bpf_dump_raw_ok()`, call immediates are zeroed. Every convention is
//! therefore treated as version-dependent and validated against what the
//! kernel actually returned.

use bpf_inquest_btf::btf::Btf;
use bpf_inquest_btf::kallsyms::Kallsyms;

use crate::helpers;
use crate::helpers_gen::{helper_name, HELPER_COUNT};
use crate::insn::Insn;

pub const BPF_PSEUDO_CALL: u8 = 1;
pub const BPF_PSEUDO_KFUNC_CALL: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Exact,
    Partial,
    Heuristic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTarget {
    Helper {
        id: u32,
        name: &'static str,
    },
    TailCall,
    Subprog {
        subprog_id: Option<u32>,
        target_pc: Option<usize>,
    },
    Kfunc {
        btf_id: u32,
        module_off: i16,
        name: Option<String>,
    },
    Unknown {
        imm: i32,
        src: u8,
    },
}

#[derive(Clone, Debug)]
pub struct CallSite {
    pub pc: usize,
    pub target: CallTarget,
    pub confidence: Confidence,
}

impl CallSite {
    pub fn helper_id(&self) -> Option<u32> {
        match self.target {
            CallTarget::Helper { id, .. } => Some(id),
            _ => None,
        }
    }
}

/// Resolve every call site in a program.
///
/// `subprog_starts` are the `insn_off` values from `func_info` (plus 0);
/// they disambiguate the two dumped encodings of BPF-to-BPF calls.
pub fn resolve(
    insns: &[Insn],
    kallsyms: Option<&Kallsyms>,
    btf: Option<&Btf>,
    subprog_starts: &[usize],
) -> Vec<CallSite> {
    let mut out = Vec::new();
    for insn in insns.iter().filter(|i| i.is_call()) {
        let (target, confidence) = resolve_one(insn, kallsyms, btf, subprog_starts);
        out.push(CallSite {
            pc: insn.pc,
            target,
            confidence,
        });
    }
    out
}

fn resolve_one(
    insn: &Insn,
    kallsyms: Option<&Kallsyms>,
    btf: Option<&Btf>,
    subprog_starts: &[usize],
) -> (CallTarget, Confidence) {
    // Tail calls: prepare_dump() restores code and imm.
    if insn.code == (crate::insn::BPF_JMP | crate::insn::BPF_TAIL_CALL)
        || (insn.imm >= 0 && helpers::is_tail_call(insn.imm as u32))
    {
        return (CallTarget::TailCall, Confidence::Exact);
    }

    match insn.src {
        BPF_PSEUDO_CALL => resolve_subprog(insn, subprog_starts),
        BPF_PSEUDO_KFUNC_CALL => {
            // A BTF id is unsigned; a negative immediate is invalid and
            // resolves to "no type" rather than wrapping.
            let btf_id = u32::try_from(insn.imm).unwrap_or(0);
            let name = if insn.off == 0 {
                btf.and_then(|b| b.func_name(btf_id)).map(|s| s.to_string())
            } else {
                None
            };
            let confidence = if insn.off == 0 && name.is_some() {
                Confidence::Exact
            } else {
                Confidence::Partial
            };
            (
                CallTarget::Kfunc {
                    btf_id,
                    module_off: insn.off,
                    name,
                },
                confidence,
            )
        }
        _ => resolve_helper(insn.imm, kallsyms),
    }
}

fn resolve_helper(imm: i32, kallsyms: Option<&Kallsyms>) -> (CallTarget, Confidence) {
    if let Some(ks) = kallsyms {
        if let Some(anchor) = ks.anchor_addr() {
            // `imm` is i32 and post-fixup call offsets are signed: they
            // must sign-extend through i64. Never `as u32`, which would
            // turn a negative offset into a huge positive address.
            let signed_off: i64 = imm as i64;
            let target = anchor.wrapping_add(signed_off as u64);
            if let Some(hit) = ks.lookup(target) {
                let base = hit.name.strip_prefix("bpf_").unwrap_or(hit.name);
                if let Some(id) = helpers::id(base) {
                    if let Some(name) = helper_name(id) {
                        let conf = if hit.exact {
                            Confidence::Exact
                        } else {
                            Confidence::Partial
                        };
                        return (CallTarget::Helper { id, name }, conf);
                    }
                }
                // The target is a real kernel symbol but not a known
                // helper: do not claim an ID.
                return (CallTarget::Unknown { imm, src: 0 }, Confidence::Heuristic);
            }
        }
    }
    // Raw-dump masking or pre-fixup style dump: imm may still be the ID.
    if imm >= 0 && (imm as u32) < HELPER_COUNT {
        if let Some(name) = helper_name(imm as u32) {
            return (
                CallTarget::Helper {
                    id: imm as u32,
                    name,
                },
                Confidence::Heuristic,
            );
        }
    }
    (CallTarget::Unknown { imm, src: 0 }, Confidence::Heuristic)
}

fn resolve_subprog(insn: &Insn, subprog_starts: &[usize]) -> (CallTarget, Confidence) {
    let cand_off = insn.pc as isize + 1 + insn.off as isize;
    let cand_imm = insn.pc as isize + 1 + insn.imm as isize;
    let valid = |pc: isize| pc >= 0 && subprog_starts.contains(&(pc as usize));

    // Modern dump: off holds the pc-relative offset and imm the subprog id.
    if insn.off != 0 && valid(cand_off) {
        return (
            CallTarget::Subprog {
                subprog_id: u32::try_from(insn.imm).ok(),
                target_pc: Some(cand_off as usize),
            },
            Confidence::Exact,
        );
    }
    // Legacy dump: imm holds the pc-relative offset.
    if valid(cand_imm) {
        return (
            CallTarget::Subprog {
                subprog_id: None,
                target_pc: Some(cand_imm as usize),
            },
            Confidence::Exact,
        );
    }
    // No func_info to validate against: prefer an in-range interpretation.
    if insn.off != 0 && cand_off >= 0 {
        return (
            CallTarget::Subprog {
                subprog_id: u32::try_from(insn.imm).ok(),
                target_pc: Some(cand_off as usize),
            },
            Confidence::Partial,
        );
    }
    if cand_imm >= 0 {
        return (
            CallTarget::Subprog {
                subprog_id: None,
                target_pc: Some(cand_imm as usize),
            },
            Confidence::Partial,
        );
    }
    (
        CallTarget::Subprog {
            subprog_id: None,
            target_pc: None,
        },
        Confidence::Heuristic,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::{BPF_CALL, BPF_JMP};
    use bpf_inquest_btf::kallsyms::Kallsyms;

    fn call_insn(pc: usize, src: u8, off: i16, imm: i32) -> Insn {
        Insn {
            pc,
            code: BPF_JMP | BPF_CALL,
            dst: 0,
            src,
            off,
            imm,
            wide_imm: None,
            slots: 1,
        }
    }

    fn ks(text: &str) -> Kallsyms {
        Kallsyms::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn resolves_helper_via_anchor() {
        let k = ks("0000000000001000 T __bpf_call_base\n0000000000001040 T bpf_probe_write_user\n");
        let sites = resolve(&[call_insn(0, 0, 0, 0x40)], Some(&k), None, &[]);
        assert_eq!(sites[0].confidence, Confidence::Exact);
        assert_eq!(sites[0].helper_id(), Some(36));
        match &sites[0].target {
            CallTarget::Helper { name, .. } => assert_eq!(*name, "probe_write_user"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn resolves_negative_call_offset() {
        // Post-fixup offsets are signed: the target can sit *below*
        // __bpf_call_base. Sign extension must be `imm as i64 as u64`.
        let k = ks("0000000000001000 T __bpf_call_base\n0000000000000fc0 T bpf_override_return\n");
        let sites = resolve(&[call_insn(0, 0, 0, -0x40)], Some(&k), None, &[]);
        assert_eq!(sites[0].confidence, Confidence::Exact);
        assert_eq!(sites[0].helper_id(), Some(58));
    }

    #[test]
    fn falls_back_to_heuristic_id_when_anchor_hidden() {
        let k = ks("0000000000000000 T __bpf_call_base\n");
        let sites = resolve(&[call_insn(0, 0, 0, 36)], Some(&k), None, &[]);
        assert_eq!(sites[0].confidence, Confidence::Heuristic);
        assert_eq!(sites[0].helper_id(), Some(36));
    }

    #[test]
    fn detects_tail_call() {
        let sites = resolve(&[call_insn(0, 0, 0, 12)], None, None, &[]);
        assert_eq!(sites[0].target, CallTarget::TailCall);
        assert_eq!(sites[0].confidence, Confidence::Exact);
    }

    #[test]
    fn resolves_subprog_both_dump_conventions() {
        // Modern: imm = subprog id, off = pc-relative offset.
        let sites = resolve(&[call_insn(0, BPF_PSEUDO_CALL, 4, 1)], None, None, &[0, 5]);
        assert_eq!(
            sites[0].target,
            CallTarget::Subprog {
                subprog_id: Some(1),
                target_pc: Some(5)
            }
        );
        assert_eq!(sites[0].confidence, Confidence::Exact);

        // Legacy: imm = pc-relative offset.
        let sites = resolve(&[call_insn(0, BPF_PSEUDO_CALL, 0, 4)], None, None, &[0, 5]);
        assert_eq!(
            sites[0].target,
            CallTarget::Subprog {
                subprog_id: None,
                target_pc: Some(5)
            }
        );
        assert_eq!(sites[0].confidence, Confidence::Exact);
    }

    #[test]
    fn module_kfunc_is_partial() {
        let sites = resolve(
            &[call_insn(0, BPF_PSEUDO_KFUNC_CALL, 3, 900)],
            None,
            None,
            &[],
        );
        assert_eq!(sites[0].confidence, Confidence::Partial);
        match &sites[0].target {
            CallTarget::Kfunc {
                btf_id,
                module_off,
                name,
            } => {
                assert_eq!(*btf_id, 900);
                assert_eq!(*module_off, 3);
                assert!(name.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
