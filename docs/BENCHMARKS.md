# Measurements

Only measured numbers appear here.

## Environment

Development host: Linux 6.19.14+kali-amd64, unprivileged (`CapEff 0`,
`kernel.unprivileged_bpf_disabled=2`). `bpf()` enumeration is refused with
`EPERM`, so no detection-rate or 100-program timing claims are made.

## Measured

| Metric | Target | Measured |
| :--- | :--- | :--- |
| Stripped release binary | < 4 MB | 785,152 bytes (0.75 MiB), x86_64 release build |
| `scan` wall time | < 150 ms / 100 progs | 0.13 s (min of 3 runs) with 0 enumerated programs (not representative) |
| Peak RSS | < 32 MB | not measured |
| Sensor CPU overhead | < 0.5% core | sensor not built |
| Ringbuf drops at 1000 loads/s | 0% | sensor not built |

## Cross-view behavior on the development host

| Check | Result | Reason |
| :--- | :--- | :--- |
| `XV-01` | `DEGRADED_NA` | program enumeration unavailable |
| `XV-02` | `DEGRADED_NA` | program enumeration unavailable |
| `XV-03` | `DEGRADED_NA` | program enumeration unavailable |
| `XV-04` | `DEGRADED_NA` | program enumeration unavailable |
| `XV-05` | `CLEAN` | `/proc/modules` and `/sys/module` agree; taint `0x0` |
| `XV-06` | `DEGRADED_NA` | PID namespace links unreadable |
| `XV-07` | `CLEAN` | `NETLINK_INET_DIAG` and `/proc/net/tcp{,6}` agree |

This table records what the checks returned on one host; it is not a
detection result.

## Reproducing

```sh
cargo test --workspace
cargo run -p bpf-inquest-cli -- scan --format table
cargo run -p bpf-inquest-cli -- scan --format json --strict; echo $?
```

On a privileged host the same commands exercise program enumeration, helper
resolution and the taint pipeline.
