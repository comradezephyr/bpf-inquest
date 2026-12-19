//! `scan`, `dump`, `baseline` and `diff` commands.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use bpf_inquest_analyzer::callgraph::{EdgeKind, ProgGraph, DEFAULT_MAX_HOPS};
use bpf_inquest_analyzer::{fixup, helpers, insn, taint};
use bpf_inquest_btf::btf::Btf;
use bpf_inquest_btf::kallsyms::Kallsyms;
use bpf_inquest_core::baseline::{Baseline, BaselineEntry};
use bpf_inquest_core::finding::{Confidence, Contradiction, Finding, Severity, Subject};
use bpf_inquest_core::json::Json;
use bpf_inquest_core::output::{self, Format, ProgramSummary, Report};
use bpf_inquest_core::risk;
use bpf_inquest_crossview::{bpf_views, lkm_views, net_views, proc_views};
use bpf_inquest_uapi as uapi;

use crate::args::Common;
use crate::context::{self, CAP_BPF, CAP_SYSLOG, CAP_SYS_ADMIN};
use crate::names;

// Internal records

#[derive(Clone, Debug)]
struct LinkRec {
    id: u32,
    prog_id: u32,
    link_type: u32,
    target_obj_id: u32,
    target_btf_id: u32,
    struct_ops_map_id: Option<u32>,
}

struct ProgRec {
    details: uapi::ProgDetails,
    attach: String,
    target_func: Option<String>,
    jited: bool,
    insn_count: usize,
    slot_count: usize,
    ta: taint::TaintResult,
    predicates_fmt: Vec<String>,
    inherited: Vec<String>,
    findings: Vec<Finding>,
    score: i32,
    severity: Severity,
    confidence: Confidence,
}

// Commands

pub fn cmd_scan(common: &Common, prog_id: Option<u32>) -> i32 {
    let (report, _entries) = run(common, prog_id);
    let text = output::render(&report, common.format);
    if let Err(e) = write_stdout(&text) {
        eprintln!("bpf-inquest: write: {e}");
        return 2;
    }
    exit_code(&report, common)
}

pub fn cmd_dump(json: bool, prog_id: Option<u32>) -> i32 {
    let common = Common::default();
    let (report, _) = run(&common, prog_id);
    if json {
        let j = Json::obj(vec![
            (
                "programs",
                Json::arr(
                    report
                        .programs
                        .iter()
                        .map(ProgramSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "degraded",
                Json::arr(report.degraded.iter().map(Json::str).collect()),
            ),
        ]);
        println!("{}", j.render());
    } else {
        for p in &report.programs {
            println!(
                "id={} type={} name={} tag={} insns={} slots={} attach={} helpers=[{}]",
                p.id,
                p.prog_type_name,
                p.name,
                p.tag,
                p.insn_count,
                p.slot_count,
                p.attach,
                p.helper_names.join(",")
            );
        }
        for d in &report.degraded {
            eprintln!("degraded: {d}");
        }
    }
    0
}

pub fn cmd_baseline(common: &Common, out: &Path) -> i32 {
    let (_, entries) = run(common, None);
    let b = Baseline::new(entries);
    match Baseline::write_atomic(out, &b) {
        Ok(()) => {
            println!("wrote {} program(s) to {}", b.entries.len(), out.display());
            0
        }
        Err(e) => {
            eprintln!("bpf-inquest: {}: {e}", out.display());
            2
        }
    }
}

pub fn cmd_diff(path: &Path, format: Format) -> i32 {
    let base = match Baseline::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("bpf-inquest: {e}");
            return 2;
        }
    };
    let (_, entries) = run(&Common::default(), None);
    let drifts = base.diff(&entries);
    match format {
        Format::Json => {
            let j = Json::arr(
                drifts
                    .iter()
                    .map(|d| {
                        Json::obj(vec![
                            ("kind", Json::str(format!("{:?}", d.kind))),
                            ("tag", Json::str(&d.tag)),
                            ("detail", Json::str(&d.detail)),
                        ])
                    })
                    .collect(),
            );
            println!("{}", j.render());
        }
        _ => {
            if drifts.is_empty() {
                println!("no drift");
            }
            for d in &drifts {
                println!("{:?} {}: {}", d.kind, d.tag, d.detail);
            }
        }
    }
    if drifts.is_empty() {
        0
    } else {
        1
    }
}

fn write_stdout(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    if !text.ends_with('\n') {
        out.write_all(b"\n")?;
    }
    out.flush()
}

fn exit_code(report: &Report, common: &Common) -> i32 {
    if report.findings.iter().any(|f| f.severity >= common.fail_on) {
        return 1;
    }
    if common.strict {
        let degraded_visibility = !report.degraded.is_empty()
            || report
                .contradictions
                .iter()
                .any(|c| c.status == bpf_inquest_core::finding::CheckStatus::DegradedNa);
        if degraded_visibility {
            return 3;
        }
    }
    0
}

// Main pipeline

pub fn run(common: &Common, only_prog: Option<u32>) -> (Report, Vec<BaselineEntry>) {
    let ctx = context::probe();
    let mut report = Report {
        mode: "scan".into(),
        context: ctx.to_report(),
        ..Default::default()
    };
    let mut degraded: Vec<String> = Vec::new();

    if ctx.euid != 0 && !ctx.has_cap(CAP_BPF) && !ctx.has_cap(CAP_SYS_ADMIN) {
        degraded.push(format!(
            "running without CAP_BPF/CAP_SYS_ADMIN: bpf() enumeration will be refused (EPERM); caps: {}",
            ctx.cap_status()
        ));
    }

    let kallsyms = match Kallsyms::load() {
        Ok(k) => {
            if k.degraded() {
                degraded.push(format!(
                    "__bpf_call_base address hidden: helper resolution falls back to heuristic ID \
                     matching (kernel.kptr_restrict={}, kernel.perf_event_paranoid={} (must be <= 1 \
                     for perf-based kernel address exposure), CAP_SYSLOG={}, lockdown={}); zero \
                     addresses can occur even when kptr_restrict=0",
                    ctx.kptr_restrict.as_deref().unwrap_or("?"),
                    ctx.perf_event_paranoid.as_deref().unwrap_or("?"),
                    if ctx.has_cap(CAP_SYSLOG) { "yes" } else { "no" },
                    ctx.lockdown.as_deref().unwrap_or("?"),
                ));
            }
            Some(k)
        }
        Err(e) => {
            degraded.push(format!("/proc/kallsyms unreadable: {e}"));
            None
        }
    };
    let btf = load_vmlinux_btf(&mut degraded);

    let mut map_fds: BTreeMap<u32, OwnedFd> = BTreeMap::new();
    let mut map_meta: BTreeMap<u32, uapi::BpfMapInfo> = BTreeMap::new();
    let mut maps_ok = true;
    for item in uapi::map_iter() {
        match item {
            Ok((id, fd)) => match uapi::map_info(fd.as_fd()) {
                Ok(info) => {
                    map_meta.insert(id, info);
                    map_fds.insert(id, fd);
                }
                Err(e) => degraded.push(format!("map {id}: {e}")),
            },
            Err(e) => {
                maps_ok = false;
                degraded.push(format!("BPF_MAP_GET_NEXT_ID: {e}"));
                break;
            }
        }
    }

    let mut links: Vec<LinkRec> = Vec::new();
    let mut links_ok = true;
    for item in uapi::link_iter() {
        match item {
            Ok((id, fd)) => match uapi::link_info(fd.as_fd()) {
                Ok(info) => links.push(LinkRec {
                    id,
                    prog_id: info.prog_id,
                    link_type: info.type_,
                    target_obj_id: info.tracing_target_obj_id,
                    target_btf_id: info.tracing_target_btf_id,
                    struct_ops_map_id: (info.type_ == uapi::BPF_LINK_TYPE_STRUCT_OPS)
                        .then_some(info.tracing_attach_type),
                }),
                Err(e) => degraded.push(format!("link {id}: {e}")),
            },
            Err(e) => {
                links_ok = false;
                degraded.push(format!("BPF_LINK_GET_NEXT_ID: {e}"));
                break;
            }
        }
    }

    let mut btf_names: BTreeMap<u32, String> = BTreeMap::new();
    for item in uapi::btf_iter() {
        match item {
            Ok((id, fd)) => {
                if let Ok((_, name)) = uapi::btf_info_named(fd.as_fd()) {
                    btf_names.insert(id, name);
                }
            }
            Err(_) => break,
        }
    }

    let mut prog_fds: Vec<(u32, OwnedFd)> = Vec::new();
    let mut progs_ok = true;
    match only_prog {
        Some(id) => match uapi::prog_fd_by_id(id) {
            Ok(fd) => prog_fds.push((id, fd)),
            Err(e) => {
                progs_ok = false;
                degraded.push(format!("BPF_PROG_GET_FD_BY_ID({id}): {e}"));
            }
        },
        None => {
            for item in uapi::prog_iter() {
                match item {
                    Ok(x) => prog_fds.push(x),
                    Err(e) => {
                        progs_ok = false;
                        degraded.push(format!("BPF_PROG_GET_NEXT_ID: {e}"));
                        break;
                    }
                }
            }
        }
    }

    let mut recs: Vec<ProgRec> = Vec::new();
    for (id, fd) in prog_fds {
        match uapi::prog_info(fd.as_fd()) {
            Ok(details) => recs.push(analyze_one(
                details,
                kallsyms.as_ref(),
                btf.as_ref(),
                &links,
                &btf_names,
                &mut degraded,
            )),
            Err(e) => degraded.push(format!("prog {id}: {e}")),
        }
    }

    let mut prog_arrays: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    if maps_ok {
        for (id, fd) in &map_fds {
            if map_meta.get(id).map(|m| m.type_) != Some(uapi::BPF_MAP_TYPE_PROG_ARRAY) {
                continue;
            }
            let mut key: Option<u32> = None;
            let mut seen = 0u32;
            loop {
                match uapi::map_get_next_key(fd.as_fd(), key) {
                    Ok(Some(k)) => {
                        if let Ok(v) = uapi::map_lookup_u32(fd.as_fd(), k) {
                            prog_arrays.entry(*id).or_default().push(v);
                        }
                        key = Some(k);
                        seen += 1;
                        if seen > 1_000_000 {
                            degraded.push(format!("PROG_ARRAY {id}: iteration cap reached"));
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        degraded.push(format!("PROG_ARRAY {id}: {e}"));
                        break;
                    }
                }
            }
        }
    }

    let mut graph = ProgGraph::default();
    for r in &recs {
        for (_, p) in &r.ta.predicates {
            if let taint::Predicate::TailCallTargetMap { map_id, index } = p {
                if let Some(targets) = prog_arrays.get(map_id) {
                    for t in targets {
                        graph.add(
                            r.details.id,
                            *t,
                            EdgeKind::TailCall,
                            format!(
                                "map {map_id} idx {}",
                                index
                                    .map(|i| i.to_string())
                                    .unwrap_or_else(|| "dynamic".into())
                            ),
                        );
                    }
                }
            }
        }
    }
    for l in &links {
        if l.link_type == uapi::BPF_LINK_TYPE_TRACING
            && l.target_obj_id != 0
            && recs.iter().any(|r| {
                r.details.id == l.prog_id && r.details.prog_type == uapi::BPF_PROG_TYPE_EXT
            })
        {
            graph.add(
                l.target_obj_id,
                l.prog_id,
                EdgeKind::Freplace,
                format!("link {} btf func {}", l.id, l.target_btf_id),
            );
        }
    }

    let seeds: BTreeMap<u32, BTreeSet<String>> = recs
        .iter()
        .filter(|r| r.target_func.is_some() || !r.attach.starts_with("type "))
        .map(|r| (r.details.id, BTreeSet::from([r.attach.clone()])))
        .collect();
    let inherited = graph.propagate(&seeds, DEFAULT_MAX_HOPS);
    for r in &mut recs {
        let mut labels: Vec<String> = inherited
            .get(&r.details.id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|l| *l != r.attach)
            .collect();
        labels.sort();
        r.inherited = labels;
    }

    let baseline = common
        .baseline
        .as_ref()
        .and_then(|p| match Baseline::read(p) {
            Ok(b) => Some(b),
            Err(e) => {
                degraded.push(format!("baseline: {e}"));
                None
            }
        });
    finalize(&mut recs, baseline.as_ref());

    let mut contradictions: Vec<Contradiction> = Vec::new();
    let prog_ids: Vec<bpf_views::ProgId> = recs
        .iter()
        .map(|r| bpf_views::ProgId {
            id: r.details.id,
            tag: r.details.tag,
            name: r.details.name.clone(),
            jited: r.jited,
            attach: Some(r.attach.clone()),
        })
        .collect();
    let global_views = only_prog.is_none() && progs_ok;

    match (&kallsyms, global_views) {
        (Some(ks), true) => contradictions.push(bpf_views::xv01(
            &prog_ids,
            ks,
            ctx.bpf_jit_kallsyms.as_deref(),
            ctx.bpf_jit_harden.as_deref(),
        )),
        (Some(_), false) => contradictions.push(Contradiction::degraded(
            "XV-01",
            "BPF_PROG_GET_NEXT_ID",
            "kallsyms [bpf]",
            if progs_ok {
                "single-program mode: global view comparison skipped"
            } else {
                "program enumeration failed"
            },
        )),
        (None, _) => contradictions.push(Contradiction::degraded(
            "XV-01",
            "BPF_PROG_GET_NEXT_ID",
            "kallsyms [bpf]",
            "/proc/kallsyms unreadable",
        )),
    }

    if global_views {
        contradictions.push(bpf_views::xv02(&prog_ids));
    } else {
        contradictions.push(Contradiction::degraded(
            "XV-02",
            "BPF_PROG_GET_NEXT_ID",
            "/proc/*/fd + fdinfo",
            "program enumeration unavailable; set comparison would be invalid",
        ));
    }

    let (pinned_ids, bpffs_mounted) = if global_views {
        harvest_pins(&mut degraded)
    } else {
        (Vec::new(), false)
    };
    let link_prog_ids: Vec<u32> = links
        .iter()
        .map(|l| l.prog_id)
        .filter(|id| *id != 0)
        .collect();
    let prog_array_ids: Vec<u32> = prog_arrays.values().flatten().copied().collect();
    if global_views {
        contradictions.push(bpf_views::xv03(
            &prog_ids,
            &pinned_ids,
            &link_prog_ids,
            &prog_array_ids,
            bpffs_mounted,
        ));
    } else {
        contradictions.push(Contradiction::degraded(
            "XV-03",
            "BPF_PROG_GET_NEXT_ID",
            "bpffs pins + links + PROG_ARRAY",
            "program enumeration unavailable; set comparison would be invalid",
        ));
    }

    let tracefs = bpf_views::harvest_tracefs();
    if global_views {
        contradictions.push(bpf_views::xv04(&prog_ids, &tracefs));
    } else {
        contradictions.push(Contradiction::degraded(
            "XV-04",
            "enumerated tracing programs",
            "tracefs",
            "program enumeration unavailable; trampoline attribution would be invalid",
        ));
    }

    contradictions.push(lkm_views::xv05());
    contradictions.push(proc_views::xv06());
    contradictions.push(net_views::xv07());

    if !links_ok && global_views {
        degraded.push("link view incomplete: XV-03 link comparison is partial".into());
    }
    if !maps_ok && global_views {
        degraded.push("map view incomplete: PROG_ARRAY edges and XV-03 pins are partial".into());
    }

    let mut findings: Vec<Finding> = Vec::new();
    for r in &recs {
        findings.extend(r.findings.iter().cloned());
    }
    for c in &contradictions {
        if c.is_contradiction() {
            let delta = if c.severity >= Severity::High {
                risk::XV_CONTRADICTION_SEVERE
            } else {
                risk::XV_CONTRADICTION
            };
            findings.push(
                Finding::new(
                    c.id.clone(),
                    c.severity,
                    delta,
                    Subject::host("cross-view", c.id.clone()),
                    format!(
                        "{} vs {}: {} item(s) present in one view only",
                        c.view_a,
                        c.view_b,
                        c.missing.len()
                    ),
                    c.confidence,
                )
                .with_evidence(c.missing.join("; ")),
            );
        }
    }

    let mut summaries = Vec::new();
    let mut entries = Vec::new();
    for r in &recs {
        let helper_names: Vec<String> =
            r.ta.helper_ids
                .iter()
                .filter_map(|id| helpers::name(*id).map(str::to_string))
                .collect();
        let tag = bpf_views::tag_hex(&r.details.tag);
        summaries.push(ProgramSummary {
            id: r.details.id,
            name: r.details.name.clone(),
            tag: tag.clone(),
            prog_type: r.details.prog_type,
            prog_type_name: names::prog_type_name(r.details.prog_type),
            attach: r.attach.clone(),
            inherited_attach: r.inherited.clone(),
            score: r.score,
            severity: r.severity,
            helper_names: helper_names.clone(),
            predicates: r.predicates_fmt.clone(),
            confidence: r.confidence,
            insn_count: r.insn_count,
            slot_count: r.slot_count,
        });
        entries.push(BaselineEntry::new(tag, r.attach.clone(), helper_names));
    }
    entries.sort_by(|a, b| a.tag.cmp(&b.tag));

    report.programs = summaries;
    report.findings = findings;
    report.contradictions = contradictions;
    report.graph_edges = graph
        .edges
        .iter()
        .map(|e| format!("{} -> {} ({:?}: {})", e.from, e.to, e.kind, e.detail))
        .collect();
    report.degraded = degraded;
    (report, entries)
}

// Per-program analysis

fn analyze_one(
    details: uapi::ProgDetails,
    kallsyms: Option<&Kallsyms>,
    btf: Option<&Btf>,
    links: &[LinkRec],
    btf_names: &BTreeMap<u32, String>,
    degraded: &mut Vec<String>,
) -> ProgRec {
    let (attach, target_func) = resolve_attach(&details, links, btf, btf_names);
    let subprog_starts: Vec<usize> = std::iter::once(0usize)
        .chain(details.func_info.iter().map(|f| f.insn_off as usize))
        .collect();
    let (calls, ta, insn_count) = match insn::decode(&details.xlated) {
        Ok(insns) => {
            let calls = fixup::resolve(&insns, kallsyms, btf, &subprog_starts);
            let ta = taint::analyze(&insns, &calls);
            (calls, ta, insns.len())
        }
        Err(e) => {
            degraded.push(format!(
                "prog {}: bytecode decode failed: {e:?}",
                details.id
            ));
            (Vec::new(), taint::TaintResult::default(), 0)
        }
    };
    let confidence = overall_confidence(&calls);
    let predicates_fmt = ta
        .predicates
        .iter()
        .map(|(pc, p)| format!("pc {pc}: {p:?}"))
        .collect();
    ProgRec {
        jited: !details.jited.is_empty(),
        insn_count,
        slot_count: details.xlated.len() / 8,
        details,
        attach,
        target_func,
        ta,
        predicates_fmt,
        inherited: Vec::new(),
        findings: Vec::new(),
        score: 0,
        severity: Severity::Info,
        confidence,
    }
}

fn resolve_attach(
    details: &uapi::ProgDetails,
    links: &[LinkRec],
    btf: Option<&Btf>,
    btf_names: &BTreeMap<u32, String>,
) -> (String, Option<String>) {
    if details.prog_type == uapi::BPF_PROG_TYPE_STRUCT_OPS {
        if let Some(l) = links.iter().find(|l| l.struct_ops_map_id.is_some()) {
            return (
                format!("struct_ops map {}", l.struct_ops_map_id.unwrap_or(0)),
                None,
            );
        }
    }
    if let Some(l) = links
        .iter()
        .find(|l| l.prog_id == details.id && l.link_type == uapi::BPF_LINK_TYPE_TRACING)
    {
        let func = if l.target_obj_id == 0 {
            btf.and_then(|b| b.func_name(l.target_btf_id))
                .map(str::to_string)
        } else {
            None
        };
        let label = func
            .clone()
            .unwrap_or_else(|| format!("btf#{}", l.target_btf_id));
        if details.prog_type == uapi::BPF_PROG_TYPE_EXT {
            return (format!("freplace->prog {}", l.target_obj_id), func);
        }
        return (format!("tracing:{label}"), func);
    }
    if let Some(l) = links
        .iter()
        .find(|l| l.prog_id == details.id && l.link_type == uapi::BPF_LINK_TYPE_PERF_EVENT)
    {
        return (
            format!(
                "{}/perf_event (target not resolved, link {})",
                names::link_type_name(l.link_type),
                l.id
            ),
            None,
        );
    }
    if details.attach_btf_id != 0 {
        let func = if details.attach_btf_obj_id == 0 {
            btf.and_then(|b| b.func_name(details.attach_btf_id))
                .map(str::to_string)
        } else {
            None
        };
        let obj = if details.attach_btf_obj_id == 0 {
            "vmlinux".to_string()
        } else {
            btf_names
                .get(&details.attach_btf_obj_id)
                .cloned()
                .unwrap_or_else(|| format!("btf_obj#{}", details.attach_btf_obj_id))
        };
        let label = func
            .clone()
            .unwrap_or_else(|| format!("{obj}#{}", details.attach_btf_id));
        return (format!("btf:{label}"), func);
    }
    match details.prog_type {
        uapi::BPF_PROG_TYPE_KPROBE => ("kprobe (target not exposed)".into(), None),
        uapi::BPF_PROG_TYPE_TRACEPOINT => ("tracepoint (target not exposed)".into(), None),
        uapi::BPF_PROG_TYPE_PERF_EVENT => ("perf_event (target not exposed)".into(), None),
        uapi::BPF_PROG_TYPE_SK_MSG => ("sk_msg".into(), None),
        uapi::BPF_PROG_TYPE_XDP => ("xdp".into(), None),
        _ => (
            format!("type {}", names::prog_type_name(details.prog_type)),
            None,
        ),
    }
}

fn overall_confidence(calls: &[fixup::CallSite]) -> Confidence {
    if calls
        .iter()
        .any(|c| c.confidence == fixup::Confidence::Heuristic)
    {
        Confidence::Heuristic
    } else if calls
        .iter()
        .any(|c| c.confidence == fixup::Confidence::Partial)
    {
        Confidence::Partial
    } else {
        Confidence::Exact
    }
}

fn finalize(recs: &mut [ProgRec], baseline: Option<&Baseline>) {
    for r in recs.iter_mut() {
        let sensitive = risk::sensitive_attach(&r.attach)
            || r.inherited.iter().any(|i| risk::sensitive_attach(i));
        let mut finds = findings_for(r, sensitive);
        let attach_bonus = if sensitive {
            risk::B_SENSITIVE_ATTACH
        } else {
            0
        };
        let persist_bonus = if r.details.name.is_empty() {
            risk::B_PERSIST_EMPTY_NAME
        } else {
            0
        };
        let mut discount = 0;
        if let Some(b) = baseline {
            let tag = bpf_views::tag_hex(&r.details.tag);
            if let Some(e) = b.entries.iter().find(|e| e.tag == tag) {
                let mut helper_names: Vec<String> =
                    r.ta.helper_ids
                        .iter()
                        .filter_map(|id| helpers::name(*id).map(str::to_string))
                        .collect();
                helper_names.sort();
                if e.attach == r.attach && e.helpers == helper_names {
                    discount = 100;
                } else {
                    finds.push(Finding::new(
                        "BASELINE-DRIFT",
                        Severity::Medium,
                        20,
                        Subject::program(
                            r.details.id,
                            r.details.name.clone(),
                            bpf_views::tag_hex(&r.details.tag),
                        ),
                        "program tag matches baseline but attach target or helper set changed",
                        Confidence::Exact,
                    ));
                }
            }
        }
        r.score = risk::score(&finds, attach_bonus, persist_bonus, discount);
        let max_finding = finds
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Info);
        r.severity = max_finding.max(risk::sebpf_inquest_for_score(r.score));
        r.findings = finds;
    }
}

fn findings_for(r: &ProgRec, sensitive: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let subject = || {
        Subject::program(
            r.details.id,
            r.details.name.clone(),
            bpf_views::tag_hex(&r.details.tag),
        )
    };
    for (pc, p) in &r.ta.predicates {
        match p {
            taint::Predicate::UserBufMutation {
                dst_ctx_derived,
                from_user_read,
            } => {
                let (sev, delta) = if *dst_ctx_derived {
                    (Severity::Critical, risk::W_WRITE_USER_CTX)
                } else if *from_user_read {
                    (Severity::High, 25)
                } else {
                    (Severity::Medium, 15)
                };
                out.push(
                    Finding::new(
                        "EBPF-SEM-001",
                        sev,
                        delta,
                        subject(),
                        format!(
                            "bpf_probe_write_user(dst_ctx_derived={dst_ctx_derived}, from_user_read={from_user_read})"
                        ),
                        r.confidence,
                    )
                    .with_evidence(format!(
                        "pc {pc}; attach={}; inherited=[{}]",
                        r.attach,
                        r.inherited.join(", ")
                    )),
                );
            }
            taint::Predicate::OverrideRetSuppress { ret } => {
                let sev = if sensitive {
                    Severity::Critical
                } else {
                    Severity::High
                };
                out.push(
                    Finding::new(
                        "EBPF-SEM-002",
                        sev,
                        risk::W_OVERRIDE_SUPPRESS,
                        subject(),
                        format!(
                            "bpf_override_return(ret={ret}) suppresses a kernel function result"
                        ),
                        r.confidence,
                    )
                    .with_evidence(format!("pc {pc}; attach={}", r.attach)),
                );
            }
            taint::Predicate::SendSignalFatal { signal } => {
                let sev = if sensitive {
                    Severity::Critical
                } else {
                    Severity::High
                };
                out.push(
                    Finding::new(
                        "EBPF-SEM-003",
                        sev,
                        risk::W_SIGNAL_FATAL,
                        subject(),
                        format!("bpf_send_signal({signal}) delivers a fatal/stop signal"),
                        r.confidence,
                    )
                    .with_evidence(format!("pc {pc}; attach={}", r.attach)),
                );
            }
            taint::Predicate::SensitiveString {
                text,
                has_mutating_helper,
            } => {
                if *has_mutating_helper {
                    out.push(Finding::new(
                        "EBPF-SEM-004",
                        Severity::Medium,
                        risk::W_STRING_FILTER,
                        subject(),
                        format!("target-filter string `{text}` in a program with mutating helpers"),
                        r.confidence,
                    ));
                }
            }
            taint::Predicate::TailCallTargetMap { map_id, index } => {
                out.push(Finding::new(
                    "EBPF-SEM-005",
                    Severity::Info,
                    0,
                    subject(),
                    format!(
                        "tail call into PROG_ARRAY map {map_id} idx {}",
                        index
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "dynamic".into())
                    ),
                    r.confidence,
                ));
            }
            taint::Predicate::SubprogRef { target_pc } => {
                out.push(Finding::new(
                    "EBPF-SEM-006",
                    Severity::Info,
                    0,
                    subject(),
                    format!("callback/subprog reference to pc {target_pc}"),
                    r.confidence,
                ));
            }
        }
    }
    out
}

// Helpers

fn load_vmlinux_btf(degraded: &mut Vec<String>) -> Option<Btf> {
    match std::fs::read("/sys/kernel/btf/vmlinux") {
        Ok(bytes) => match Btf::parse(&bytes) {
            Ok(b) => Some(b),
            Err(e) => {
                degraded.push(format!("vmlinux BTF parse failed: {e:?}"));
                None
            }
        },
        Err(e) => {
            degraded.push(format!("vmlinux BTF unreadable: {e}"));
            None
        }
    }
}

fn bpffs_mounted() -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| {
            t.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.get(4) == Some(&"/sys/fs/bpf") || f.contains(&"bpf")
            })
        })
        .unwrap_or(false)
}

fn harvest_pins(degraded: &mut Vec<String>) -> (Vec<u32>, bool) {
    let root = Path::new("/sys/fs/bpf");
    if !bpffs_mounted() || !root.exists() {
        return (Vec::new(), false);
    }
    let mut ids = Vec::new();
    walk_pins(root, 0, &mut ids, degraded);
    (ids, true)
}

fn walk_pins(dir: &Path, depth: usize, ids: &mut Vec<u32>, degraded: &mut Vec<String>) {
    if depth > 16 || ids.len() > 100_000 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let path = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk_pins(&path, depth + 1, ids, degraded);
        } else if ft.is_file() {
            match uapi::obj_get(&path) {
                Ok(fd) => {
                    if let Ok(d) = uapi::prog_info(fd.as_fd()) {
                        ids.push(d.id);
                    }
                }
                Err(e) => degraded.push(format!("pin {}: {e}", path.display())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u32, attach: &str) -> ProgRec {
        ProgRec {
            details: uapi::ProgDetails {
                id,
                name: "p".into(),
                tag: [0u8; 8],
                prog_type: uapi::BPF_PROG_TYPE_TRACING,
                ..Default::default()
            },
            attach: attach.into(),
            target_func: None,
            jited: true,
            insn_count: 0,
            slot_count: 0,
            ta: taint::TaintResult::default(),
            predicates_fmt: Vec::new(),
            inherited: Vec::new(),
            findings: Vec::new(),
            score: 0,
            severity: Severity::Info,
            confidence: Confidence::Exact,
        }
    }

    #[test]
    fn predicate_mapping_and_scoring() {
        let mut r = rec(7, "tp/syscalls/sys_exit_getdents64");
        r.ta.predicates.push((
            3,
            taint::Predicate::UserBufMutation {
                dst_ctx_derived: true,
                from_user_read: false,
            },
        ));
        r.ta.predicates
            .push((5, taint::Predicate::SendSignalFatal { signal: 9 }));

        let finds = findings_for(&r, true);
        assert!(finds.iter().any(|f| f.rule_id == "EBPF-SEM-001"
            && f.score_delta == risk::W_WRITE_USER_CTX
            && f.severity == Severity::Critical));
        assert!(finds
            .iter()
            .any(|f| f.rule_id == "EBPF-SEM-003" && f.severity == Severity::Critical));

        let mut recs = vec![r];
        finalize(&mut recs, None);
        // 45 (write_user) + 30 (signal) + 25 (sensitive attach) = 100.
        assert_eq!(recs[0].score, 100);
        assert_eq!(recs[0].severity, Severity::Critical);
    }

    #[test]
    fn baseline_match_discounts_to_zero() {
        let mut recs = vec![rec(7, "kprobe/do_sys_openat2")];
        recs[0].ta.helper_ids.insert(36);
        recs[0].ta.predicates.push((
            1,
            taint::Predicate::UserBufMutation {
                dst_ctx_derived: true,
                from_user_read: false,
            },
        ));
        let tag = bpf_views::tag_hex(&recs[0].details.tag);
        let base = Baseline::new(vec![BaselineEntry::new(
            tag,
            recs[0].attach.clone(),
            vec!["probe_write_user".into()],
        )]);
        finalize(&mut recs, Some(&base));
        assert_eq!(recs[0].score, 0);
        assert!(!recs[0]
            .findings
            .iter()
            .any(|f| f.rule_id == "BASELINE-DRIFT"));
    }

    #[test]
    fn baseline_mutation_triggers_drift() {
        let mut recs = vec![rec(7, "kprobe/do_sys_openat2")];
        let tag = bpf_views::tag_hex(&recs[0].details.tag);
        let base = Baseline::new(vec![BaselineEntry::new(tag, "kprobe/other", vec![])]);
        finalize(&mut recs, Some(&base));
        assert!(recs[0]
            .findings
            .iter()
            .any(|f| f.rule_id == "BASELINE-DRIFT"));
    }
}
