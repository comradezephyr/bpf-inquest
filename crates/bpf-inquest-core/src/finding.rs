//! Shared finding and contradiction model.

use crate::json::Json;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Low | Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Exact,
    Partial,
    Heuristic,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Exact => "EXACT",
            Confidence::Partial => "PARTIAL",
            Confidence::Heuristic => "HEURISTIC",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub kind: String,
    pub id: u32,
    pub name: String,
    pub tag: String,
}

impl Subject {
    pub fn program(id: u32, name: impl Into<String>, tag: impl Into<String>) -> Self {
        Subject {
            kind: "program".into(),
            id,
            name: name.into(),
            tag: tag.into(),
        }
    }

    pub fn host(kind: impl Into<String>, name: impl Into<String>) -> Self {
        Subject {
            kind: kind.into(),
            id: 0,
            name: name.into(),
            tag: String::new(),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("kind", Json::str(&self.kind)),
            ("id", Json::from(self.id)),
            ("name", Json::str(&self.name)),
            ("tag", Json::str(&self.tag)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub score_delta: i32,
    pub subject: Subject,
    pub message: String,
    pub confidence: Confidence,
    pub evidence: Vec<String>,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        score_delta: i32,
        subject: Subject,
        message: impl Into<String>,
        confidence: Confidence,
    ) -> Self {
        Finding {
            rule_id: rule_id.into(),
            severity,
            score_delta,
            subject,
            message: message.into(),
            confidence,
            evidence: Vec::new(),
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("rule_id", Json::str(&self.rule_id)),
            ("severity", Json::str(self.severity.label())),
            ("score_delta", Json::from(self.score_delta)),
            ("subject", self.subject.to_json()),
            ("message", Json::str(&self.message)),
            ("confidence", Json::str(self.confidence.label())),
            (
                "evidence",
                Json::arr(self.evidence.iter().map(Json::str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Clean,
    Contradiction,
    DegradedNa,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            CheckStatus::Clean => "CLEAN",
            CheckStatus::Contradiction => "CONTRADICTION",
            CheckStatus::DegradedNa => "DEGRADED_NA",
        }
    }
}

/// A typed result from one cross-view check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contradiction {
    pub id: String,
    pub status: CheckStatus,
    pub view_a: String,
    pub view_b: String,
    pub missing: Vec<String>,
    pub confidence: Confidence,
    pub severity: Severity,
    pub note: String,
}

impl Contradiction {
    pub fn clean(
        id: impl Into<String>,
        view_a: impl Into<String>,
        view_b: impl Into<String>,
    ) -> Self {
        Contradiction {
            id: id.into(),
            status: CheckStatus::Clean,
            view_a: view_a.into(),
            view_b: view_b.into(),
            missing: Vec::new(),
            confidence: Confidence::Exact,
            severity: Severity::Info,
            note: String::new(),
        }
    }

    pub fn degraded(
        id: impl Into<String>,
        view_a: impl Into<String>,
        view_b: impl Into<String>,
        why: impl Into<String>,
    ) -> Self {
        Contradiction {
            id: id.into(),
            status: CheckStatus::DegradedNa,
            view_a: view_a.into(),
            view_b: view_b.into(),
            missing: Vec::new(),
            confidence: Confidence::Heuristic,
            severity: Severity::Info,
            note: why.into(),
        }
    }

    pub fn found(
        id: impl Into<String>,
        view_a: impl Into<String>,
        view_b: impl Into<String>,
        missing: Vec<String>,
        confidence: Confidence,
        severity: Severity,
        note: impl Into<String>,
    ) -> Self {
        Contradiction {
            id: id.into(),
            status: CheckStatus::Contradiction,
            view_a: view_a.into(),
            view_b: view_b.into(),
            missing,
            confidence,
            severity,
            note: note.into(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    pub fn is_contradiction(&self) -> bool {
        self.status == CheckStatus::Contradiction
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(&self.id)),
            ("status", Json::str(self.status.label())),
            ("view_a", Json::str(&self.view_a)),
            ("view_b", Json::str(&self.view_b)),
            (
                "missing",
                Json::arr(self.missing.iter().map(Json::str).collect()),
            ),
            ("confidence", Json::str(self.confidence.label())),
            ("severity", Json::str(self.severity.label())),
            ("note", Json::str(&self.note)),
        ])
    }
}
