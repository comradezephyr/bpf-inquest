//! Cross-view checks over BPF-related kernel surfaces.

use std::collections::BTreeSet;

use bpf_inquest_btf::kallsyms::Kallsyms;
use bpf_inquest_core::finding::{Confidence, Contradiction, Severity};
use bpf_inquest_core::risk;

/// One enumerated BPF program, reduced to what cross-view checks need.
#[derive(Clone, Debug)]
pub struct ProgId {
    pub id: u32,
    pub tag: [u8; 8],
    pub name: String,
    /// True when the program has JITed code (needed for kallsyms export).
    pub jited: bool,
    /// Best-effort attach target, e.g. `kprobe/__x64_sys_getdents64`.
    pub attach: Option<String>,
}

pub fn tag_hex(tag: &[u8; 8]) -> String {
    tag.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn xv01(
    progs: &[ProgId],
    ks: &Kallsyms,
    jit_kallsyms: Option<&str>,
    jit_harden: Option<&str>,
) -> Contradiction {
    let view_a = "BPF_PROG_GET_NEXT_ID";
    let view_b = "/proc/kallsyms [bpf]";

    match jit_kallsyms {
        Some("1") => {}
        Some(other) => {
            return Contradiction::degraded(
                "XV-01",
                view_a,
                view_b,
                format!("net.core.bpf_jit_kallsyms={other}; JIT symbols are not exported"),
            )
        }
        // Unreadable (mode 0600 without CAP_SYS_ADMIN) or absent: decide
        // from the observed view itself, never from a guessed default.
        None if !ks.bpf_tags().is_empty() => {}
        None => {
            return Contradiction::degraded(
                "XV-01",
                view_a,
                view_b,
                "bpf_jit_kallsyms unreadable and no [bpf] symbols observed",
            )
        }
    }

    if ks.bpf_tags().is_empty() {
        if progs.is_empty() {
            return Contradiction::clean("XV-01", view_a, view_b);
        }
        return Contradiction::degraded(
            "XV-01",
            view_a,
            view_b,
            format!(
                "{} programs enumerated but zero [bpf] symbols visible: cannot distinguish \
                 disabled export from tampering",
                progs.len()
            ),
        );
    }

    // bpf_jit_harden is recorded as context only: it blinds JIT constants
    // and suppresses dumps for unprivileged callers via prog->blinded, but
    // it does not remove [bpf] kallsyms entries (kernel/bpf/core.c).
    let missing: Vec<String> = progs
        .iter()
        .filter(|p| p.jited && !ks.contains_tag(&p.tag))
        .map(|p| format!("bpf_prog_{}_{} (id {})", tag_hex(&p.tag), p.name, p.id))
        .collect();

    let mut note = String::from(
        "program ID enumerable but no matching JIT symbol. Token-loaded programs \
         without CAP_BPF and interpreted programs are known non-malicious causes",
    );
    if let Some(h) = jit_harden {
        if h != "0" {
            note.push_str(&format!(
                "; bpf_jit_harden={h} (blinding only, not a kallsyms gate)"
            ));
        }
    }

    if missing.is_empty() {
        Contradiction::clean("XV-01", view_a, view_b)
    } else {
        Contradiction::found(
            "XV-01",
            view_a,
            view_b,
            missing,
            Confidence::Partial,
            Severity::High,
            note,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdinfoProg {
    pub pid: u32,
    pub fd: i32,
    pub id: Option<u32>,
    pub tag: Option<String>,
}

pub fn parse_fdinfo(text: &str) -> (Option<u32>, Option<String>) {
    let mut id = None;
    let mut tag = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "id" | "prog_id" => id = v.parse().ok(),
            "tag" | "prog_tag" => tag = Some(v.to_string()),
            _ => {}
        }
    }
    (id, tag)
}

/// Scan `/proc/*/fd` for `anon_inode:bpf-prog` descriptors and read
/// their fdinfo. Returns the entries and a count of unreadable fds.
pub fn harvest_fdinfo_bpf_progs() -> (Vec<FdinfoProg>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let Ok(proc_rd) = std::fs::read_dir("/proc") else {
        return (out, skipped);
    };
    for pid_entry in proc_rd.flatten() {
        let Some(pid) = pid_entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let fd_dir = pid_entry.path().join("fd");
        let Ok(fd_rd) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd_entry in fd_rd.flatten() {
            let fd: i32 = match fd_entry.file_name().to_str().and_then(|s| s.parse().ok()) {
                Some(fd) => fd,
                None => continue,
            };
            let link = match std::fs::read_link(fd_entry.path()) {
                Ok(l) => l,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            if link.to_string_lossy() != "anon_inode:bpf-prog" {
                continue;
            }
            match std::fs::read_to_string(pid_entry.path().join("fdinfo").join(fd.to_string())) {
                Ok(text) => {
                    let (id, tag) = parse_fdinfo(&text);
                    out.push(FdinfoProg { pid, fd, id, tag });
                }
                Err(_) => skipped += 1,
            }
        }
    }
    (out, skipped)
}

pub fn xv02(progs: &[ProgId]) -> Contradiction {
    let (fds, skipped) = harvest_fdinfo_bpf_progs();
    let known: BTreeSet<u32> = progs.iter().map(|p| p.id).collect();
    let mut missing: Vec<String> = fds
        .iter()
        .filter_map(|f| f.id.map(|id| (id, f)))
        .filter(|(id, _)| !known.contains(id))
        .map(|(id, f)| format!("prog_id {id} held by pid {} fd {}", f.pid, f.fd))
        .collect();
    missing.sort();
    missing.dedup();

    let mut c = if missing.is_empty() {
        Contradiction::clean("XV-02", "BPF_PROG_GET_NEXT_ID", "/proc/*/fd + fdinfo")
    } else {
        Contradiction::found(
            "XV-02",
            "BPF_PROG_GET_NEXT_ID",
            "/proc/*/fd + fdinfo",
            missing,
            Confidence::Exact,
            Severity::High,
            "a BPF program referenced by an open fd was not enumerable by ID",
        )
    };
    if skipped > 0 {
        c = c.with_note(format!(
            "{skipped} fd/fdinfo entries unreadable (permissions)"
        ));
    }
    c
}

pub fn xv03(
    progs: &[ProgId],
    pinned_ids: &[u32],
    link_prog_ids: &[u32],
    prog_array_ids: &[u32],
    bpffs_mounted: bool,
) -> Contradiction {
    let known: BTreeSet<u32> = progs.iter().map(|p| p.id).collect();
    let mut referenced: BTreeSet<u32> = BTreeSet::new();
    referenced.extend(pinned_ids.iter().copied());
    referenced.extend(link_prog_ids.iter().copied());
    referenced.extend(prog_array_ids.iter().copied());
    let missing: Vec<String> = referenced
        .difference(&known)
        .map(|id| format!("prog_id {id}"))
        .collect();

    let view_a = "BPF_PROG_GET_NEXT_ID";
    let view_b = "bpffs pins + BPF_LINK_GET_NEXT_ID + PROG_ARRAY";
    if missing.is_empty() {
        let mut c = Contradiction::clean("XV-03", view_a, view_b);
        if !bpffs_mounted {
            c = c.with_note("bpffs not mounted; pin view was empty");
        }
        c
    } else {
        Contradiction::found(
            "XV-03",
            view_a,
            view_b,
            missing,
            Confidence::Exact,
            Severity::High,
            "programs reachable through a pin, link or tail call were not enumerable by ID",
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct TracefsViews {
    pub root: String,
    pub enabled_functions: Option<String>,
    pub kprobe_events: Option<String>,
    pub kprobes_list: Option<String>,
}

fn read_first(paths: &[&str]) -> Option<(String, String)> {
    for p in paths {
        if let Ok(t) = std::fs::read_to_string(p) {
            return Some((p.to_string(), t));
        }
    }
    None
}

pub fn harvest_tracefs() -> TracefsViews {
    let root = if std::path::Path::new("/sys/kernel/tracing").exists() {
        "/sys/kernel/tracing"
    } else {
        "/sys/kernel/debug/tracing"
    };
    let ef = read_first(&[&format!("{root}/enabled_functions")]).map(|(_, t)| t);
    let ke = read_first(&[&format!("{root}/kprobe_events")]).map(|(_, t)| t);
    let kl = read_first(&[
        &format!("{root}/kprobes/list"),
        "/sys/kernel/debug/kprobes/list",
    ])
    .map(|(_, t)| t);
    TracefsViews {
        root: root.to_string(),
        enabled_functions: ef,
        kprobe_events: ke,
        kprobes_list: kl,
    }
}

/// Best-effort extraction of functions carrying a BPF trampoline.
pub fn parse_enabled_functions(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let first = toks[0].trim_end_matches(':');
        if line.contains("bpf_trampoline") || first.starts_with("bpf_trampoline") {
            if let Some(f) = &current {
                out.insert(f.clone());
            }
        } else if !first.starts_with('}')
            && !first.starts_with('{')
            && !first.starts_with("0x")
            && first != "}"
        {
            current = Some(first.to_string());
        }
    }
    out
}

pub fn parse_kprobe_events(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !(line.starts_with("p:") || line.starts_with("r:")) {
            continue;
        }
        let mut it = line.split_whitespace();
        let _ev = it.next();
        if let Some(target) = it.next() {
            out.push(target.split('+').next().unwrap_or(target).to_string());
        }
    }
    out
}

fn attach_matches(attach: &str, target: &str) -> bool {
    let a = attach.to_ascii_lowercase();
    let t = target.to_ascii_lowercase();
    let tail = a.rsplit('/').next().unwrap_or(&a);
    a.contains(&t) || (!tail.is_empty() && t.contains(tail))
}

pub fn xv04(progs: &[ProgId], views: &TracefsViews) -> Contradiction {
    let view_a = "enumerated tracing/kprobe programs";
    let view_b = "tracefs enabled_functions/kprobe_events";
    let Some(ef) = &views.enabled_functions else {
        return Contradiction::degraded(
            "XV-04",
            view_a,
            view_b,
            format!("enabled_functions unreadable under {}", views.root),
        );
    };
    let trampolines = parse_enabled_functions(ef);
    let kprobes = views
        .kprobe_events
        .as_deref()
        .map(parse_kprobe_events)
        .unwrap_or_default();
    let kprobe_list_note = views
        .kprobes_list
        .as_deref()
        .map(|t| {
            format!(
                "; kprobes/list has {} entry(ies) (context only)",
                t.lines().count()
            )
        })
        .unwrap_or_default();

    if trampolines.is_empty() {
        let mut c = Contradiction::clean("XV-04", view_a, view_b);
        if !kprobes.is_empty() {
            c = c.with_note(format!(
                "{} registered kprobes are not attributable to BPF from tracefs alone{}",
                kprobes.len(),
                kprobe_list_note
            ));
        } else if !kprobe_list_note.is_empty() {
            c = c.with_note(kprobe_list_note.trim_start_matches("; "));
        }
        return c;
    }

    let missing: Vec<String> = trampolines
        .iter()
        .filter(|t| risk::sensitive_attach(t))
        .filter(|t| {
            !progs.iter().any(|p| {
                p.attach
                    .as_deref()
                    .map(|a| attach_matches(a, t))
                    .unwrap_or(false)
            })
        })
        .cloned()
        .collect();

    if missing.is_empty() {
        Contradiction::clean("XV-04", view_a, view_b)
    } else {
        Contradiction::found(
            "XV-04",
            view_a,
            view_b,
            missing,
            Confidence::Partial,
            Severity::High,
            format!("BPF trampoline on a sensitive function with no matching enumerated program{kprobe_list_note}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prog(id: u32, tag: [u8; 8], attach: Option<&str>) -> ProgId {
        ProgId {
            id,
            tag,
            name: format!("p{id}"),
            jited: true,
            attach: attach.map(str::to_string),
        }
    }

    #[test]
    fn xv01_gates_and_detects() {
        let ks_text = "\
ffffffff82a4b2a0 T __bpf_call_base
ffffffff81234567 t bpf_prog_0011223344556677_hide [bpf]
";
        let ks = Kallsyms::parse(ks_text.as_bytes()).unwrap();
        let p_ok = prog(1, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77], None);
        let p_bad = prog(2, [9; 8], None);

        let c = xv01(std::slice::from_ref(&p_ok), &ks, Some("1"), Some("0"));
        assert!(!c.is_contradiction());

        let c = xv01(&[p_bad], &ks, Some("1"), Some("0"));
        assert!(c.is_contradiction());
        assert_eq!(c.missing.len(), 1);

        let c = xv01(&[p_ok], &ks, Some("0"), Some("0"));
        assert_eq!(c.status, bpf_inquest_core::finding::CheckStatus::DegradedNa);
    }

    #[test]
    fn xv02_parses_both_fdinfo_key_styles() {
        assert_eq!(
            parse_fdinfo("prog_id:\t42\nprog_tag:\tabcd\n"),
            (Some(42), Some("abcd".into()))
        );
        assert_eq!(
            parse_fdinfo("id:\t7\ntag:\t0011\n"),
            (Some(7), Some("0011".into()))
        );
        assert_eq!(parse_fdinfo("map_id:\t9\n"), (None, None));
    }

    #[test]
    fn xv03_reports_referenced_but_missing() {
        let progs = vec![prog(1, [0; 8], None)];
        let c = xv03(&progs, &[2], &[3], &[], true);
        assert!(c.is_contradiction());
        assert_eq!(c.missing.len(), 2);
        let c = xv03(&progs, &[], &[], &[], false);
        assert!(!c.is_contradiction());
        assert!(c.note.contains("bpffs"));
    }

    #[test]
    fn xv04_trampoline_without_program() {
        let views = TracefsViews {
            root: "/sys/kernel/tracing".into(),
            enabled_functions: Some(
                "tcp4_seq_show:\nbpf_trampoline_64424 {\n}\n__x64_sys_getdents64:\nbpf_trampoline_1 {\n}\n"
                    .into(),
            ),
            kprobe_events: None,
            kprobes_list: None,
        };
        let c = xv04(&[], &views);
        assert!(c.is_contradiction());
        assert!(c.missing.iter().any(|m| m.contains("getdents64")));
        assert!(c.missing.iter().any(|m| m.contains("tcp4_seq_show")));

        let matching = vec![prog(1, [0; 8], Some("fentry/__x64_sys_getdents64"))];
        let c = xv04(&matching, &views);
        assert!(c.missing.iter().all(|m| !m.contains("getdents64")));
    }
}
