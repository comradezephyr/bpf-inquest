# bpf-inquest

Semantic cross-view eBPF and kernel integrity verifier for Linux.

`bpf-inquest` inspects loaded eBPF programs through raw `bpf()` syscalls and
compares independent kernel views: program IDs, `[bpf]` kallsyms, fdinfo,
bpffs pins, links, tracefs, cgroups and netlink socket tables. Hiding from a
single interface is not enough. It does not protect against a fully
compromised ring-0 adversary: once arbitrary kernel execution is lost,
out-of-band VMI is required.

## Architecture

```
bpf-inquest-cli          scan / dump / baseline / diff
  |-- bpf-inquest-crossview   XV-01..XV-07 checks
  |-- bpf-inquest-analyzer    decoder, fixup, CFG, taint, call graph
  |     |-- bpf-inquest-btf   BTF parser + kallsyms index
  |     `-- bpf-inquest-uapi  raw bpf(), UAPI layouts, object enumeration
  `-- bpf-inquest-core        findings, risk scoring, baseline, JSON/NDJSON/SARIF
```

## Build and quickstart

```sh
cargo build --release

./target/release/bpf-inquest scan
./target/release/bpf-inquest scan --format json
./target/release/bpf-inquest dump --json
./target/release/bpf-inquest baseline --out baseline.txt
./target/release/bpf-inquest diff --baseline baseline.txt
./target/release/bpf-inquest watch    # requires the optional CO-RE sensor
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` runtime
error, `3` degraded visibility with `--strict`.

## Capabilities and sysctls

- `CAP_BPF`, `CAP_PERFMON` and `CAP_SYSLOG` for full enumeration and address
  resolution.
- `kernel.kptr_restrict`: `0` exposes addresses, `1` requires `CAP_SYSLOG`,
  `2` hides them. Lockdown or a restricted user namespace can still yield
  zero addresses, so degradation follows the observed value, not the sysctl.
- `kernel.perf_event_paranoid <= 1` for perf-based kernel address exposure.
- `net.core.bpf_jit_kallsyms=1` is required for the `[bpf]` kallsyms view
  (`XV-01`). The sysctl is mode 0600; unreadable means unknown, not disabled.
- `net.core.bpf_jit_harden` blinds JIT constants; it does not remove `[bpf]`
  symbols.

## Status

Implemented: raw object enumeration, bytecode decoding, helper/tail-call/
subprog/kfunc resolution, CFG and taint predicates, `PROG_ARRAY` and
`freplace` propagation, `XV-01`..`XV-07`, risk scoring, baselines, and
JSON/NDJSON/SARIF output.

Deferred: `NETLINK_ROUTE` XDP/TC correlation, cgroup2 `BPF_PROG_QUERY`,
legacy perf-event attach scanning, bpffs token mounts, the JIT sanity audit
and the load-time sensor (reference C only). See
[`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md).

Live privileged validation against a BPF-capable kernel has not yet been
run; current coverage is unit tests and synthetic bytecode.

## Tests

```sh
cargo test --workspace
sudo bash scripts/vm_verify.sh   # privileged VM kit, untested until run
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- [`docs/INTERNALS.md`](docs/INTERNALS.md)
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md)
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
- [`docs/REFERENCES.md`](docs/REFERENCES.md)
