//! Cryptographic baseline snapshots and drift diffs.

use std::io;
use std::path::Path;

use crate::sha256::{hex, sha256};

pub const HEADER_PREFIX: &str = "# bpf-inquest baseline v1";

/// Operator artifacts, not bulk data: refuse anything larger.
pub const MAX_BASELINE_BYTES: u64 = 16 << 20;

pub fn size_ok(len: u64) -> bool {
    len <= MAX_BASELINE_BYTES
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineEntry {
    pub tag: String,
    pub attach: String,
    pub helpers: Vec<String>,
}

impl BaselineEntry {
    pub fn new(
        tag: impl Into<String>,
        attach: impl Into<String>,
        mut helpers: Vec<String>,
    ) -> Self {
        helpers.sort();
        helpers.dedup();
        BaselineEntry {
            tag: tag.into(),
            attach: attach.into(),
            helpers,
        }
    }

    fn line(&self) -> String {
        format!("{}\t{}\t{}", self.tag, self.attach, self.helpers.join(","))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftKind {
    Added,
    Removed,
    Changed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drift {
    pub kind: DriftKind,
    pub tag: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    pub entries: Vec<BaselineEntry>,
}

impl Baseline {
    pub fn new(mut entries: Vec<BaselineEntry>) -> Self {
        entries.sort_by(|a, b| a.tag.cmp(&b.tag));
        entries.dedup_by(|a, b| a.tag == b.tag && a.attach == b.attach && a.helpers == b.helpers);
        Baseline { entries }
    }

    fn body(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            s.push_str(&e.line());
            s.push('\n');
        }
        s
    }

    /// Header carries a SHA-256 over the exact body bytes.
    pub fn to_text(&self) -> String {
        let body = self.body();
        format!(
            "{HEADER_PREFIX} sha256={}\n{body}",
            hex(&sha256(body.as_bytes()))
        )
    }

    pub fn parse(text: &str) -> Result<Baseline, String> {
        let mut lines = text.lines();
        let header = lines.next().ok_or("empty baseline")?;
        if !header.starts_with(HEADER_PREFIX) {
            return Err("not a bpf-inquest baseline".into());
        }
        let expected = header
            .split_whitespace()
            .find_map(|w| w.strip_prefix("sha256="))
            .map(|s| s.to_string());

        let mut entries = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for (n, line) in lines.enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let tag = parts
                .next()
                .ok_or_else(|| format!("line {}: missing tag", n + 2))?;
            let attach = parts
                .next()
                .ok_or_else(|| format!("line {}: missing attach", n + 2))?;
            if !seen.insert(tag.to_string()) {
                return Err(format!("line {}: duplicate tag {tag}", n + 2));
            }
            let helpers = parts.next().unwrap_or("");
            let helpers = helpers
                .split(',')
                .filter(|h| !h.is_empty())
                .map(|h| h.to_string())
                .collect();
            entries.push(BaselineEntry::new(tag, attach, helpers));
        }
        let baseline = Baseline::new(entries);
        if let Some(expected) = expected {
            let actual = hex(&sha256(baseline.body().as_bytes()));
            if actual != expected {
                return Err("baseline integrity check failed (sha256 mismatch)".into());
            }
        }
        Ok(baseline)
    }

    /// Read and parse a baseline file, refusing oversized inputs.
    pub fn read(path: &Path) -> Result<Baseline, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !size_ok(meta.len()) {
            return Err(format!(
                "{}: baseline exceeds {MAX_BASELINE_BYTES} bytes",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Baseline::parse(&text)
    }

    /// Write through a same-directory temp file (mode 0600, `create_new`) and
    /// rename. A planted symlink cannot redirect the write because the temp name
    /// must not already exist.
    pub fn write_atomic(path: &Path, baseline: &Baseline) -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file_name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let mut tmp = None;
        for i in 0..100u32 {
            let candidate = dir.join(format!(".{file_name}.tmp.{}.{i}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(f) => {
                    tmp = Some((candidate, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        let (tmp_path, mut f) =
            tmp.ok_or_else(|| io::Error::other("could not create temporary baseline file"))?;
        if let Err(e) = f
            .write_all(baseline.to_text().as_bytes())
            .and_then(|_| f.sync_all())
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    /// Compare a current snapshot against this baseline.
    pub fn diff(&self, current: &[BaselineEntry]) -> Vec<Drift> {
        let mut out = Vec::new();
        for cur in current {
            match self.entries.iter().find(|b| b.tag == cur.tag) {
                None => out.push(Drift {
                    kind: DriftKind::Added,
                    tag: cur.tag.clone(),
                    detail: format!(
                        "new program attach={} helpers={}",
                        cur.attach,
                        cur.helpers.join(",")
                    ),
                }),
                Some(base) if base.attach != cur.attach || base.helpers != cur.helpers => {
                    out.push(Drift {
                        kind: DriftKind::Changed,
                        tag: cur.tag.clone(),
                        detail: format!(
                            "attach {} -> {}; helpers [{}] -> [{}]",
                            base.attach,
                            cur.attach,
                            base.helpers.join(","),
                            cur.helpers.join(",")
                        ),
                    })
                }
                Some(_) => {}
            }
        }
        for base in &self.entries {
            if !current.iter().any(|c| c.tag == base.tag) {
                out.push(Drift {
                    kind: DriftKind::Removed,
                    tag: base.tag.clone(),
                    detail: "program no longer loaded".into(),
                });
            }
        }
        out.sort_by(|a, b| a.tag.cmp(&b.tag));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tag: &str, attach: &str, helpers: &[&str]) -> BaselineEntry {
        BaselineEntry::new(tag, attach, helpers.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn roundtrip_and_integrity() {
        let b = Baseline::new(vec![
            entry("aaaa", "kprobe/x", &["probe_read"]),
            entry("bbbb", "tp/y", &[]),
        ]);
        let text = b.to_text();
        assert_eq!(Baseline::parse(&text).unwrap(), b);

        let tampered = text.replace("kprobe/x", "kprobe/z");
        assert!(Baseline::parse(&tampered)
            .unwrap_err()
            .contains("integrity"));
    }

    #[test]
    fn diff_detects_all_kinds() {
        let b = Baseline::new(vec![
            entry("aaaa", "kprobe/x", &["probe_read"]),
            entry("bbbb", "tp/y", &[]),
        ]);
        let current = vec![
            entry("aaaa", "kprobe/x", &["probe_read"]),
            entry("bbbb", "tp/y2", &["send_signal"]),
            entry("cccc", "kprobe/new", &[]),
        ];
        let d = b.diff(&current);
        assert_eq!(d.len(), 2);
        assert!(d
            .iter()
            .any(|x| x.kind == DriftKind::Changed && x.tag == "bbbb"));
        assert!(d
            .iter()
            .any(|x| x.kind == DriftKind::Added && x.tag == "cccc"));
        assert!(!d.iter().any(|x| x.kind == DriftKind::Removed));
    }

    #[test]
    fn rejects_duplicate_tags() {
        let text = format!("{HEADER_PREFIX}\naaaa\tkprobe/x\t\naaaa\tkprobe/y\t\n");
        assert!(Baseline::parse(&text)
            .unwrap_err()
            .contains("duplicate tag"));
    }

    #[test]
    fn size_guard() {
        assert!(size_ok(MAX_BASELINE_BYTES));
        assert!(!size_ok(MAX_BASELINE_BYTES + 1));
    }

    #[test]
    fn atomic_write_roundtrip_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("bpf-inquest-baseline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.txt");
        let b = Baseline::new(vec![entry("aaaa", "kprobe/x", &["probe_read"])]);
        Baseline::write_atomic(&path, &b).unwrap();
        assert_eq!(Baseline::read(&path).unwrap(), b);
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .count();
        assert_eq!(leftovers, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_handles_malformed_input() {
        assert!(Baseline::parse("").is_err());
        assert!(Baseline::parse("not a baseline").is_err());
        assert!(Baseline::parse(&format!("{HEADER_PREFIX}\n")).is_ok());
        assert!(Baseline::parse(&format!("{HEADER_PREFIX} sha256=zzzz\n")).is_err());
        assert!(Baseline::parse(&format!("{HEADER_PREFIX}\ntagonly\n")).is_err());

        // Deterministic garbage must return Err or Ok, never panic.
        let mut state = 0x5eed_1234_9876_abcdu64;
        let alphabet = b"#\t\n abcdef0123456789/=:";
        for len in 0..512usize {
            let mut s = String::new();
            for _ in 0..len {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                s.push(alphabet[(state >> 33) as usize % alphabet.len()] as char);
            }
            let _ = Baseline::parse(&s);
        }
    }
}
