//! Report model and renderers: table, JSON, NDJSON and SARIF 2.1.0.

use crate::finding::{Confidence, Contradiction, Finding, Severity};
use crate::json::Json;

#[derive(Clone, Debug, Default)]
pub struct ReportContext {
    pub kernel: String,
    pub euid: u32,
    pub capabilities: String,
    pub pid_ns: String,
    pub net_ns: String,
    pub lockdown: Option<String>,
    pub kptr_restrict: Option<String>,
    pub bpf_jit_kallsyms: Option<String>,
    pub bpf_jit_harden: Option<String>,
}

impl ReportContext {
    pub fn to_json(&self) -> Json {
        let opt = |v: &Option<String>| match v {
            Some(s) => Json::str(s),
            None => Json::Null,
        };
        Json::obj(vec![
            ("kernel", Json::str(&self.kernel)),
            ("euid", Json::from(self.euid)),
            ("capabilities", Json::str(&self.capabilities)),
            ("pid_ns", Json::str(&self.pid_ns)),
            ("net_ns", Json::str(&self.net_ns)),
            ("lockdown", opt(&self.lockdown)),
            ("kptr_restrict", opt(&self.kptr_restrict)),
            ("bpf_jit_kallsyms", opt(&self.bpf_jit_kallsyms)),
            ("bpf_jit_harden", opt(&self.bpf_jit_harden)),
        ])
    }

    pub fn summary_line(&self) -> String {
        let mut s = format!(
            "kernel {} | euid {} | caps {} | pidns {} | netns {}",
            self.kernel, self.euid, self.capabilities, self.pid_ns, self.net_ns
        );
        if let Some(l) = &self.lockdown {
            s.push_str(&format!(" | lockdown {l}"));
        }
        if let Some(k) = &self.kptr_restrict {
            s.push_str(&format!(" | kptr_restrict {k}"));
        }
        if let Some(k) = &self.bpf_jit_kallsyms {
            s.push_str(&format!(" | bpf_jit_kallsyms {k}"));
        }
        if let Some(h) = &self.bpf_jit_harden {
            s.push_str(&format!(" | bpf_jit_harden {h}"));
        }
        s
    }
}

#[derive(Clone, Debug)]
pub struct ProgramSummary {
    pub id: u32,
    pub name: String,
    pub tag: String,
    pub prog_type: u32,
    pub prog_type_name: String,
    pub attach: String,
    pub inherited_attach: Vec<String>,
    pub score: i32,
    pub severity: Severity,
    pub helper_names: Vec<String>,
    pub predicates: Vec<String>,
    pub confidence: Confidence,
    /// Decoded instructions (a 16-byte LD_IMM64 counts once, matching
    /// the verifier slot indices printed by bpftool).
    pub insn_count: usize,
    /// Raw 8-byte instruction slots (`xlated_prog_len / 8`).
    pub slot_count: usize,
}

impl ProgramSummary {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::from(self.id)),
            ("name", Json::str(&self.name)),
            ("tag", Json::str(&self.tag)),
            ("prog_type", Json::from(self.prog_type)),
            ("prog_type_name", Json::str(&self.prog_type_name)),
            ("attach", Json::str(&self.attach)),
            (
                "inherited_attach",
                Json::arr(self.inherited_attach.iter().map(Json::str).collect()),
            ),
            ("score", Json::from(self.score)),
            ("severity", Json::str(self.severity.label())),
            (
                "helpers",
                Json::arr(self.helper_names.iter().map(Json::str).collect()),
            ),
            (
                "predicates",
                Json::arr(self.predicates.iter().map(Json::str).collect()),
            ),
            ("confidence", Json::str(self.confidence.label())),
            ("insn_count", Json::from(self.insn_count)),
            ("slot_count", Json::from(self.slot_count)),
        ])
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub mode: String,
    pub context: ReportContext,
    pub programs: Vec<ProgramSummary>,
    pub findings: Vec<Finding>,
    pub contradictions: Vec<Contradiction>,
    pub graph_edges: Vec<String>,
    pub degraded: Vec<String>,
}

impl Report {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("tool", Json::str("bpf-inquest")),
            ("version", Json::str(env!("CARGO_PKG_VERSION"))),
            ("mode", Json::str(&self.mode)),
            ("context", self.context.to_json()),
            (
                "programs",
                Json::arr(self.programs.iter().map(ProgramSummary::to_json).collect()),
            ),
            (
                "findings",
                Json::arr(self.findings.iter().map(Finding::to_json).collect()),
            ),
            (
                "contradictions",
                Json::arr(
                    self.contradictions
                        .iter()
                        .map(Contradiction::to_json)
                        .collect(),
                ),
            ),
            (
                "graph_edges",
                Json::arr(self.graph_edges.iter().map(Json::str).collect()),
            ),
            (
                "degraded",
                Json::arr(self.degraded.iter().map(Json::str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Table,
    Json,
    Ndjson,
    Sarif,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "table" | "text" => Some(Format::Table),
            "json" => Some(Format::Json),
            "ndjson" => Some(Format::Ndjson),
            "sarif" => Some(Format::Sarif),
            _ => None,
        }
    }
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Table => table(report),
        Format::Json => report.to_json().render(),
        Format::Ndjson => ndjson(report),
        Format::Sarif => sarif(report).render(),
    }
}

fn table(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("bpf-inquest {}\n", report.mode));
    out.push_str(&report.context.summary_line());
    out.push('\n');

    out.push_str(&format!("\nPROGRAMS ({})\n", report.programs.len()));
    if !report.programs.is_empty() {
        out.push_str(
            "  ID      TYPE            SCORE  SEV       ATTACH                          NAME/TAG\n",
        );
        for p in &report.programs {
            out.push_str(&format!(
                "  {:<7} {:<15} {:>5}  {:<8}  {:<30} {}/{}\n",
                p.id,
                p.prog_type_name,
                p.score,
                p.severity.label(),
                truncate(&p.attach, 30),
                p.name,
                p.tag
            ));
            for inh in &p.inherited_attach {
                out.push_str(&format!(
                    "  {:<7} inherited attach via graph: {}\n",
                    "", inh
                ));
            }
            if !p.helper_names.is_empty() {
                out.push_str(&format!(
                    "  {:<7} helpers: {}\n",
                    "",
                    p.helper_names.join(", ")
                ));
            }
            for pred in &p.predicates {
                out.push_str(&format!("  {:<7} predicate: {}\n", "", pred));
            }
        }
    }

    out.push_str(&format!("\nFINDINGS ({})\n", report.findings.len()));
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {} {:+} {} {}: {}\n",
            f.severity.label(),
            f.rule_id,
            f.score_delta,
            f.subject.kind,
            f.subject.name,
            f.message
        ));
        for e in &f.evidence {
            out.push_str(&format!("      evidence: {e}\n"));
        }
    }

    out.push_str(&format!(
        "\nCONTRADICTIONS ({})\n",
        report.contradictions.len()
    ));
    for c in &report.contradictions {
        out.push_str(&format!(
            "  [{}] {} {} ({} vs {})",
            c.severity.label(),
            c.id,
            c.status.label(),
            c.view_a,
            c.view_b
        ));
        if !c.note.is_empty() {
            out.push_str(&format!(" - {}", c.note));
        }
        out.push('\n');
        for m in &c.missing {
            out.push_str(&format!("      missing: {m}\n"));
        }
    }

    if !report.graph_edges.is_empty() {
        out.push_str(&format!("\nCALL GRAPH ({})\n", report.graph_edges.len()));
        for e in &report.graph_edges {
            out.push_str(&format!("  {e}\n"));
        }
    }

    if !report.degraded.is_empty() {
        out.push_str(&format!("\nDEGRADED ({})\n", report.degraded.len()));
        for d in &report.degraded {
            out.push_str(&format!("  - {d}\n"));
        }
    }
    out
}

fn ndjson(report: &Report) -> String {
    let mut out = String::new();
    for p in &report.programs {
        let mut obj = p.to_json();
        if let Json::Obj(fields) = &mut obj {
            fields.insert(0, ("kind".into(), Json::str("program")));
        }
        out.push_str(&obj.render());
        out.push('\n');
    }
    for f in &report.findings {
        let mut obj = f.to_json();
        if let Json::Obj(fields) = &mut obj {
            fields.insert(0, ("kind".into(), Json::str("finding")));
        }
        out.push_str(&obj.render());
        out.push('\n');
    }
    for c in &report.contradictions {
        let mut obj = c.to_json();
        if let Json::Obj(fields) = &mut obj {
            fields.insert(0, ("kind".into(), Json::str("contradiction")));
        }
        out.push_str(&obj.render());
        out.push('\n');
    }
    out
}

fn sarif(report: &Report) -> Json {
    let mut rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    let rules: Vec<Json> = rule_ids
        .iter()
        .map(|id| {
            Json::obj(vec![
                ("id", Json::str(*id)),
                ("name", Json::str(*id)),
                (
                    "shortDescription",
                    Json::obj(vec![("text", Json::str(*id))]),
                ),
            ])
        })
        .collect();
    let results: Vec<Json> = report
        .findings
        .iter()
        .map(|f| {
            Json::obj(vec![
                ("ruleId", Json::str(&f.rule_id)),
                ("level", Json::str(f.severity.sarif_level())),
                ("message", Json::obj(vec![("text", Json::str(&f.message))])),
                (
                    "locations",
                    Json::arr(vec![Json::obj(vec![(
                        "physicalLocation",
                        Json::obj(vec![(
                            "artifactLocation",
                            Json::obj(vec![(
                                "uri",
                                Json::str(format!("bpf://{}/{}", f.subject.kind, f.subject.id)),
                            )]),
                        )]),
                    )])]),
                ),
            ])
        })
        .collect();
    Json::obj(vec![
        (
            "$schema",
            Json::str("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        ("version", Json::str("2.1.0")),
        (
            "runs",
            Json::arr(vec![Json::obj(vec![
                (
                    "tool",
                    Json::obj(vec![(
                        "driver",
                        Json::obj(vec![
                            ("name", Json::str("bpf-inquest")),
                            ("version", Json::str(env!("CARGO_PKG_VERSION"))),
                            ("rules", Json::arr(rules)),
                        ]),
                    )]),
                ),
                ("results", Json::arr(results)),
            ])]),
        ),
    ])
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n.saturating_sub(3)).collect::<String>() + "..."
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Subject;

    fn sample() -> Report {
        let mut r = Report {
            mode: "scan".into(),
            ..Default::default()
        };
        r.context.kernel = "6.19-test".into();
        r.context.euid = 0;
        r.context.capabilities = "0".into();
        r.context.pid_ns = "pid:[1]".into();
        r.context.net_ns = "net:[1]".into();
        r.programs.push(ProgramSummary {
            id: 7,
            name: "hide".into(),
            tag: "0011223344556677".into(),
            prog_type: 26,
            prog_type_name: "TRACING".into(),
            attach: "sys_exit_getdents64".into(),
            inherited_attach: vec![],
            score: 70,
            severity: Severity::High,
            helper_names: vec!["probe_write_user".into()],
            predicates: vec![
                "UserBufMutation { dst_ctx_derived: true, from_user_read: false }".into(),
            ],
            confidence: Confidence::Exact,
            insn_count: 42,
            slot_count: 44,
        });
        r.findings.push(
            Finding::new(
                "EBPF-SEM-001",
                Severity::Critical,
                45,
                Subject::program(7, "hide", "0011223344556677"),
                "bpf_probe_write_user on context-derived buffer",
                Confidence::Exact,
            )
            .with_evidence("prog_id=7 helper=probe_write_user dst=CtxDerived"),
        );
        r.contradictions.push(Contradiction::found(
            "XV-01",
            "prog ids",
            "kallsyms [bpf]",
            vec!["bpf_prog_0011223344556677_hide".into()],
            Confidence::Exact,
            Severity::High,
            "id enumerable but absent from kallsyms",
        ));
        r.degraded.push("BPF_PROG_GET_NEXT_ID: EPERM".into());
        r.graph_edges.push("7 -> 9 (tail_call map 3 idx 0)".into());
        r
    }

    #[test]
    fn table_contains_core_fields() {
        let t = render(&sample(), Format::Table);
        assert!(t.contains("EBPF-SEM-001"));
        assert!(t.contains("XV-01"));
        assert!(t.contains("hide"));
        assert!(t.contains("DEGRADED"));
    }

    #[test]
    fn json_is_wellformed_enough() {
        let j = render(&sample(), Format::Json);
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"rule_id\":\"EBPF-SEM-001\""));
        let open = j.chars().filter(|c| *c == '{').count();
        let close = j.chars().filter(|c| *c == '}').count();
        assert_eq!(open, close);
        let open = j.chars().filter(|c| *c == '[').count();
        let close = j.chars().filter(|c| *c == ']').count();
        assert_eq!(open, close);
    }

    #[test]
    fn sarif_has_schema_rules_and_results() {
        let s = render(&sample(), Format::Sarif);
        assert!(s.contains("\"version\":\"2.1.0\""));
        assert!(s.contains("\"ruleId\":\"EBPF-SEM-001\""));
        assert!(s.contains("\"level\":\"error\""));
    }

    #[test]
    fn ndjson_has_one_object_per_line() {
        let n = render(&sample(), Format::Ndjson);
        let lines: Vec<&str> = n.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|l| l.starts_with('{') && l.ends_with('}')));
    }
}
