//! `bpf-inquest`: semantic cross-view eBPF & kernel integrity verifier.

mod args;
mod context;
mod names;
mod scan;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match args::parse(argv) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("bpf-inquest: {e}");
            return 2;
        }
    };
    match cmd {
        args::Command::Help { topic } => {
            print_help(topic.as_deref());
            0
        }
        args::Command::Version => {
            println!("bpf-inquest {}", env!("CARGO_PKG_VERSION"));
            0
        }
        args::Command::Scan { common, prog_id } => scan::cmd_scan(&common, prog_id),
        args::Command::Dump { json, prog_id } => scan::cmd_dump(json, prog_id),
        args::Command::Baseline { out, common } => scan::cmd_baseline(&common, &out),
        args::Command::Diff { baseline, format } => scan::cmd_diff(&baseline, format),
        args::Command::Watch => {
            eprintln!("bpf-inquest: watch mode: {}", bpf_inquest_sensor::status());
            3
        }
    }
}

fn print_help(topic: Option<&str>) {
    match topic {
        Some("scan") => println!(
            "bpf-inquest scan [OPTIONS]

Audit loaded eBPF programs and kernel views.

OPTIONS:
  --format table|json|ndjson|sarif   output format (default: table)
  --fail-on info|low|medium|high|critical
  --strict                          exit 3 when visibility is degraded
  --baseline FILE                   discount programs matching a baseline
  --prog-id ID                      analyse a single program"
        ),
        Some("dump") => println!(
            "bpf-inquest dump [--json] [--prog-id ID]

Print per-program metadata: id, type, name, tag, instruction and slot
counts, attach target and resolved helper names."
        ),
        Some("baseline") => println!(
            "bpf-inquest baseline [--out FILE]

Snapshot the current program set into a tamper-checked baseline
(default: bpf-inquest-baseline.txt)."
        ),
        Some("diff") => println!(
            "bpf-inquest diff --baseline FILE [--format table|json]

Compare the current program set against a baseline and report drift."
        ),
        Some("watch") => println!(
            "bpf-inquest watch

Load-time monitoring. Requires the optional CO-RE sensor; exits 3 when
it is not built."
        ),
        _ => println!(
            "bpf-inquest {} -- semantic cross-view eBPF & kernel integrity verifier

USAGE:
  bpf-inquest [scan] [OPTIONS]
  bpf-inquest dump [--json] [--prog-id ID]
  bpf-inquest baseline [--out FILE]
  bpf-inquest diff --baseline FILE [--format json|table]
  bpf-inquest watch            (requires the optional CO-RE sensor)

OPTIONS:
  --format table|json|ndjson|sarif   output format (default: table)
  --fail-on info|low|medium|high|critical
                                    exit 1 when a finding reaches this (default: high)
  --strict                          exit 3 when visibility is degraded
  --baseline FILE                   discount programs matching a baseline
  --prog-id ID                      analyse a single program
  -h, --help                        show this help
  -V, --version                     show version

Run `bpf-inquest <command> --help` for command-specific help.",
            env!("CARGO_PKG_VERSION")
        ),
    }
}
