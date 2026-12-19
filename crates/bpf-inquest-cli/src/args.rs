//! Hand-rolled argument parsing (no clap dependency).

use std::path::PathBuf;

use bpf_inquest_core::finding::Severity;
use bpf_inquest_core::output::Format;

#[derive(Clone, Debug)]
pub struct Common {
    pub format: Format,
    pub fail_on: Severity,
    pub strict: bool,
    pub baseline: Option<PathBuf>,
}

impl Default for Common {
    fn default() -> Self {
        Common {
            format: Format::Table,
            fail_on: Severity::High,
            strict: false,
            baseline: None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Scan {
        common: Common,
        prog_id: Option<u32>,
    },
    Dump {
        json: bool,
        prog_id: Option<u32>,
    },
    Baseline {
        out: PathBuf,
        common: Common,
    },
    Diff {
        baseline: PathBuf,
        format: Format,
    },
    Watch,
    Help {
        topic: Option<String>,
    },
    Version,
}

pub fn parse(argv: Vec<String>) -> Result<Command, String> {
    let mut it = argv.into_iter();
    let first = match it.next() {
        Some(s) if !s.starts_with('-') => s,
        Some(flag) => {
            // Flags only: treat as `scan` and re-inject.
            return parse_with(
                "scan".to_string(),
                std::iter::once(flag).chain(it).collect(),
            );
        }
        None => return Ok(Command::Help { topic: None }),
    };
    parse_with(first, it.collect())
}

fn parse_with(command: String, rest: Vec<String>) -> Result<Command, String> {
    let mut format = Format::Table;
    let mut fail_on = Severity::High;
    let mut strict = false;
    let mut baseline = None;
    let mut prog_id = None;
    let mut json = false;
    let mut positional: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;

    let mut it = rest.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--format" => {
                let v = it.next().ok_or("--format needs a value")?;
                format = Format::parse(&v).ok_or_else(|| format!("unknown format `{v}`"))?;
            }
            "--fail-on" => {
                let v = it.next().ok_or("--fail-on needs a value")?;
                fail_on = Severity::parse(&v).ok_or_else(|| format!("unknown severity `{v}`"))?;
            }
            "--strict" => strict = true,
            "--json" => json = true,
            "--baseline" => {
                baseline = Some(PathBuf::from(it.next().ok_or("--baseline needs a path")?))
            }
            "--prog-id" => {
                let v = it.next().ok_or("--prog-id needs a value")?;
                prog_id = Some(v.parse().map_err(|_| format!("bad prog id `{v}`"))?);
            }
            "--out" | "-o" => out = Some(PathBuf::from(it.next().ok_or("--out needs a path")?)),
            "-h" | "--help" => {
                return Ok(Command::Help {
                    topic: Some(command.clone()).filter(|c| c != "help"),
                })
            }
            "-V" | "--version" => return Ok(Command::Version),
            other if other.starts_with('-') => return Err(format!("unknown flag `{other}`")),
            other => positional = Some(PathBuf::from(other)),
        }
    }

    let common = Common {
        format,
        fail_on,
        strict,
        baseline: baseline.clone(),
    };
    match command.as_str() {
        "scan" => Ok(Command::Scan { common, prog_id }),
        "dump" => Ok(Command::Dump { json, prog_id }),
        "baseline" => Ok(Command::Baseline {
            out: out
                .or(positional)
                .unwrap_or_else(|| PathBuf::from("bpf-inquest-baseline.txt")),
            common,
        }),
        "diff" => Ok(Command::Diff {
            baseline: baseline
                .or(positional)
                .ok_or("diff needs --baseline <file>")?,
            format,
        }),
        "watch" => Ok(Command::Watch),
        "help" => Ok(Command::Help { topic: None }),
        other => Err(format!("unknown command `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn defaults_to_scan_with_flags_only() {
        match p(&["--format", "json"]).unwrap() {
            Command::Scan { common, .. } => assert_eq!(common.format, Format::Json),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_scan_options() {
        match p(&[
            "scan",
            "--fail-on",
            "critical",
            "--strict",
            "--prog-id",
            "42",
        ])
        .unwrap()
        {
            Command::Scan { common, prog_id } => {
                assert_eq!(common.fail_on, Severity::Critical);
                assert!(common.strict);
                assert_eq!(prog_id, Some(42));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_values() {
        assert!(p(&["scan", "--format", "yaml"]).is_err());
        assert!(p(&["scan", "--prog-id", "x"]).is_err());
        assert!(p(&["nope"]).is_err());
    }

    #[test]
    fn baseline_and_diff_paths() {
        match p(&["baseline", "--out", "/tmp/b.txt"]).unwrap() {
            Command::Baseline { out, .. } => assert_eq!(out, PathBuf::from("/tmp/b.txt")),
            other => panic!("unexpected {other:?}"),
        }
        match p(&["diff", "--baseline", "/tmp/b.txt"]).unwrap() {
            Command::Diff { baseline, .. } => assert_eq!(baseline, PathBuf::from("/tmp/b.txt")),
            other => panic!("unexpected {other:?}"),
        }
        assert!(p(&["diff"]).is_err());
    }

    #[test]
    fn help_is_subcommand_aware() {
        match p(&["dump", "--help"]).unwrap() {
            Command::Help { topic } => assert_eq!(topic.as_deref(), Some("dump")),
            other => panic!("unexpected {other:?}"),
        }
        match p(&["help"]).unwrap() {
            Command::Help { topic } => assert!(topic.is_none()),
            other => panic!("unexpected {other:?}"),
        }
    }
}
