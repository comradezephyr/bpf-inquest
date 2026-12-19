# Implementation status

| Surface | Status | Notes |
| :--- | :--- | :--- |
| Raw `bpf()` enumeration (progs, maps, links, BTF) | Wired | two-call info fetch with short-buffer retries |
| Arena kallsyms index and pure-Rust BTF parser | Wired | |
| 8/16-byte decoder and generated helper table | Wired | |
| Post-fixup helper/tail-call/subprog/kfunc resolution | Wired | module kfuncs are `PARTIAL` |
| CFG, taint lattice and semantic predicates | Wired | |
| `PROG_ARRAY` / `freplace` propagation | Wired | callback edges are intra-program only |
| `XV-01` program IDs vs kallsyms | Wired | gated on the observed view |
| `XV-02` program IDs vs fdinfo | Wired | |
| `XV-03` program IDs vs pins/links/`PROG_ARRAY` | Wired | |
| `XV-04` tracing programs vs tracefs | Partial | trampoline attribution; kprobe lists are context |
| `XV-05` `/proc/modules` vs `/sys/module` | Wired | |
| `XV-06` `/proc` vs `cgroup.procs` | Wired | requires the init PID namespace |
| `XV-07` `NETLINK_INET_DIAG` vs `/proc/net/tcp` | Wired | |
| `NETLINK_ROUTE` XDP/TC correlation | Deferred | |
| cgroup2 `BPF_PROG_QUERY` | Deferred | |
| Legacy `perf_event` fdinfo attach scan | Deferred | perf-event links are named, targets unresolved |
| bpffs token mount inspection | Deferred | pins are walked, mount options are not parsed |
| `struct_ops` / `sched_ext`, `sockmap` / `sk_msg` visibility | Partial | type and link metadata only |
| JIT sanity audit | Deferred | |
| Load-time sensor | Deferred | reference C in `crates/bpf-inquest-sensor/bpf/inquest_watch.bpf.c`; `watch` exits 3 |
| QEMU kernel matrix, golden corpus, compiled fixtures | Deferred | `scripts/vm_verify.sh` is the kit |

## Validation status

Live privileged validation against a BPF-capable kernel has not yet been run.
Current coverage is unit tests and synthetic bytecode; `cargo test
--workspace` is the authoritative gate. The VM kit (`scripts/vm_verify.sh`,
`tests/fixtures/`) is written but untested until it runs on a privileged host.
