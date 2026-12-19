# Fixtures and VM verification kit

The C fixtures, Makefile and `scripts/vm_verify.sh` are written but have not
been compiled or loaded. They require a privileged VM with clang and a BPF
target.

## Run

```bash
sudo apt-get install -y clang llvm libbpf-dev bpftool make python3
cargo build --release
sudo ./scripts/vm_verify.sh
```

`bpf-inquest` is the binary produced by the `bpf-inquest-cli` crate; the
script defaults to `target/release/bpf-inquest` (override with
`BPF_INQUEST_BIN=...`). The kernel needs BTF, bpffs mounted at
`/sys/fs/bpf`, and root with CAP_BPF/CAP_PERFMON/CAP_SYSLOG.

Artifacts and JSON captures are written to `artifacts/vm-run-$(uname -r)/`
and can be promoted into a golden corpus after review.

## Fixtures

| Fixture | Expected by bpf-inquest | Preconditions |
| :--- | :--- | :--- |
| `src/benign.bpf.c` | low risk, no HIGH/CRITICAL | read-only tracepoint |
| `src/probe_write_user.bpf.c` | helper 36 EXACT, `EBPF-SEM-001` | GPL license, lockdown `[none]`, disposable VM |
| `src/override_return.bpf.c` | helper 58 EXACT, `EBPF-SEM-002` | `CONFIG_BPF_KPROBE_OVERRIDE=y`, `ALLOW_ERROR_INJECTION` target (`/sys/kernel/debug/error_injection/list`) |
| `src/send_signal.bpf.c` | helper 109 EXACT, `EBPF-SEM-003` | kills ptrace callers; disposable VM |
| `src/tail_call.bpf.c` | `EBPF-SEM-005`, TailCall edge dispatcher -> payload, inherited attach | loader populates the `PROG_ARRAY` with the payload id |

## Harness phases

- Phase A (clean baseline): compares enumerated program IDs with
  `bpftool prog show`, then diffs one real host program's instruction count
  and helper names between `bpf-inquest dump` and
  `bpftool prog dump xlated`.
- Phase B (fixtures): builds and pins each fixture, populates the tail-call
  map, scans, and asserts helper attribution, risk rules, graph propagation,
  a benign control, and no `XV-01`..`XV-03` contradiction on a clean host.

## Preconditions and gaps

- `ksys_getdents64` must be kprobe-able on the VM kernel.
- `bpftool prog loadall` infers program types from section names.
- Fixture attachment is not implemented; assertions are static over loaded
  and pinned programs.
