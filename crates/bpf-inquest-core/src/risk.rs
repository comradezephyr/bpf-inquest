//! Explainable, deterministic risk scoring.
//!
//! `S(p) = min(100, sum(w_r) + B_attach + B_persist - D_baseline)`

use crate::finding::{Finding, Severity};

pub const W_WRITE_USER_CTX: i32 = 45;
pub const W_OVERRIDE_SUPPRESS: i32 = 40;
pub const W_SIGNAL_FATAL: i32 = 30;
pub const W_STRING_FILTER: i32 = 15;
pub const W_STRUCT_OPS: i32 = 35;
pub const W_SOCKMAP: i32 = 20;

pub const B_SENSITIVE_ATTACH: i32 = 25;
pub const B_PERSIST_EMPTY_NAME: i32 = 10;
pub const B_PERSIST_ORPHAN: i32 = 15;
pub const B_PERSIST_PIN: i32 = 10;

pub const XV_CONTRADICTION: i32 = 60;
pub const XV_CONTRADICTION_SEVERE: i32 = 85;

/// Functions whose interception changes what security tooling can see.
const SENSITIVE_TARGETS: &[&str] = &[
    "getdents64",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "inet_diag",
    "sys_enter_bpf",
    "sys_exit_bpf",
    "sys_exit_read",
    "sys_enter_openat",
    "sys_enter_ptrace",
    "sys_enter_execve",
    "security_",
    "lsm/",
];

pub fn sensitive_attach(target: &str) -> bool {
    let t = target.to_ascii_lowercase();
    SENSITIVE_TARGETS.iter().any(|s| t.contains(s))
}

/// Total score for one program, clamped to `0..=100`.
pub fn score(
    findings: &[Finding],
    attach_bonus: i32,
    persist_bonus: i32,
    baseline_discount: i32,
) -> i32 {
    let sum: i32 = findings.iter().map(|f| f.score_delta).sum();
    (sum + attach_bonus + persist_bonus - baseline_discount).clamp(0, 100)
}

pub fn sebpf_inquest_for_score(score: i32) -> Severity {
    match score {
        0..=9 => Severity::Info,
        10..=29 => Severity::Low,
        30..=54 => Severity::Medium,
        55..=79 => Severity::High,
        _ => Severity::Critical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Confidence, Subject};

    fn f(delta: i32) -> Finding {
        Finding::new(
            "R",
            Severity::High,
            delta,
            Subject::program(1, "p", "t"),
            "m",
            Confidence::Exact,
        )
    }

    #[test]
    fn clamps_and_combines() {
        assert_eq!(score(&[f(45), f(40)], 25, 10, 0), 100);
        assert_eq!(score(&[f(45)], 0, 0, 100), 0);
        assert_eq!(score(&[f(45)], 25, 0, 0), 70);
        assert_eq!(score(&[], 0, 0, 0), 0);
    }

    #[test]
    fn sebpf_inquest_bands() {
        assert_eq!(sebpf_inquest_for_score(0), Severity::Info);
        assert_eq!(sebpf_inquest_for_score(40), Severity::Medium);
        assert_eq!(sebpf_inquest_for_score(60), Severity::High);
        assert_eq!(sebpf_inquest_for_score(90), Severity::Critical);
    }

    #[test]
    fn sensitive_targets() {
        assert!(sensitive_attach("kprobe/getdents64"));
        assert!(sensitive_attach("tp/syscalls/sys_enter_ptrace"));
        assert!(sensitive_attach("lsm/bpf"));
        assert!(!sensitive_attach("kprobe/do_sys_openat2"));
    }
}
