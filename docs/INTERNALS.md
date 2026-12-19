# Kernel internals

Quirks that shaped the implementation, checked against upstream source or a
live kernel. Unverified claims are labelled.

## Post-fixup xlated dumps

`xlated_prog_insns` comes from `kernel/bpf/syscall.c` through
`bpf_insn_prepare_dump()` after verification:

- helper call `imm` remains the offset from `__bpf_call_base` (a text
  symbol); with `!bpf_dump_raw_ok(f_cred)` the kernel zeroes it;
- `BPF_JMP | BPF_TAIL_CALL` is restored to a call with
  `imm = BPF_FUNC_tail_call` (12);
- `LD_IMM64` map references become `src_reg = pseudo type`,
  `imm = map->id`, second slot `imm = map offset`;
- BPF-to-BPF calls go through `prepare_dump_pseudo_call()`: on master a
  JITed program stores the subprog id in `off`, and the dump writes
  `imm = subprog id`, `off = pc-relative offset` (or `off = 0` when it does
  not fit `s16`). The target is version-dependent; `pc + 1 + imm` is not
  universally correct.

## bpf_prog_get_info_by_fd truncates short buffers

The kernel bounds every copy with `min_t(u32, kernel_len, ulen)` and writes
the kernel's actual size into the `bpf_prog_info` fields before returning
success. A short buffer therefore truncates silently instead of returning
`ENOSPC`. `bpf-inquest-uapi` compares returned sizes against the buffers it
supplied after every successful call and retries, up to two rounds, growing
the buffers. Counts for payloads the scanner does not request
(`jited_ksyms`, `line_info`, ...) are diagnostics, not retry triggers.

## Address visibility

`kallsyms_show_value()` governs `/proc/kallsyms` addresses, and
`bpf_dump_raw_ok()` governs xlated/jited dumps:

- `kernel.kptr_restrict=0` shows values, `1` requires `CAP_SYSLOG`, `2`
  hides them;
- lockdown confidentiality mode and a restricted user namespace can hide
  them anyway;
- perf-based exposure additionally depends on `kernel.perf_event_paranoid`.

Observed on a live host: `kptr_restrict=0` while `__bpf_call_base` read as
`0000000000000000`. Degradation is driven by the observed value, not by
`kptr_restrict`.

## `bpf_jit_kallsyms`

`kernel/bpf/core.c` on master:

```c
int bpf_jit_enable   __read_mostly = IS_BUILTIN(CONFIG_BPF_JIT_DEFAULT_ON);
int bpf_jit_kallsyms __read_mostly = IS_BUILTIN(CONFIG_BPF_JIT_DEFAULT_ON);
int bpf_jit_harden   __read_mostly;
```

`Documentation/admin-guide/sysctl/net.rst` still describes `0` as the
default; query the live value. Both sysctls are mode `0600`, so an
unprivileged read fails with `EACCES`: unreadable means unknown, not
disabled.

`bpf_prog_kallsyms_add()` also checks
`bpf_token_capable(fp->aux->token, CAP_BPF)`, so token-loaded programs can
legitimately lack `[bpf]` symbols.

`bpf_jit_harden` blinds JIT constants and, for unprivileged callers,
suppresses dumps through `prog->blinded && !bpf_dump_raw_ok()`. It does not
remove `[bpf]` kallsyms entries.

## Sysctl path convention

Sysctl names use dots (`kernel.kptr_restrict`); procfs uses slashes
(`/proc/sys/kernel/kptr_restrict`). `sysctl_path()` performs that translation
and is the only place `/proc/sys/` paths are constructed.

## `bpf_probe_write_user` warning removal

Commit `b28573ebfabe` ("bpf: Remove bpf_probe_write_user() warning message",
Marco Elver, 2024-11-29) removes the ratelimited ring-buffer warning from
`kernel/trace/bpf_trace.c`. The commit metadata is verified; the first
release containing it should be confirmed with
`git tag --contains b28573ebfabe`.

## Helper IDs are ABI

Generated from the vendored UAPI header. Anchors: `tail_call = 12`,
`probe_write_user = 36`, `override_return = 58`, `send_signal = 109`,
`probe_read_user = 112`, `send_signal_thread = 117`, `d_path = 147`,
`copy_from_user = 148`, `for_each_map_elem = 164`,
`timer_set_callback = 170`, `loop = 181`, `set_retval = 187`.

## Module kfuncs are only partially resolvable

In `BPF_PSEUDO_KFUNC_CALL`, `imm` is a BTF id and `off` indexes the loader's
`fd_array` / the verifier's `kfunc_btf_tab`, not a global BTF object id.
`off == 0` resolves against vmlinux BTF; `off != 0` is best-effort `PARTIAL`.

## Wide instructions

`BPF_LD | BPF_IMM | BPF_DW` (`0x18`) occupies two 8-byte slots. The decoder
consumes both, so slot indices (`pc`) and decoded-instruction indices must
not be conflated. `BPF_PSEUDO_*` markers in the wide immediate:
`MAP_FD=1`, `MAP_VALUE=2`, `BTF_ID=3`, `FUNC=4`, `MAP_IDX=5`,
`MAP_IDX_VALUE=6`.

## Tail-call bound

`include/linux/filter.h` on master: `#define MAX_TAIL_CALL_CNT 33`. The
bound is parameterized rather than hardcoded.

## Tracefs

`/sys/kernel/tracing` is probed before `/sys/kernel/debug/tracing`.
`enabled_functions` is the BPF-trampoline view; kprobes in `kprobe_events`
are not necessarily BPF and are reported as context only.

## `/sys/module` vs `/proc/modules`

Built-in subsystems have `/sys/module/<name>` directories without
`initstate`. Only `initstate == "live"` entries are compared against
`/proc/modules`; `coming`/`going` are load/unload races.

## Taint letters

Bit 0 has historically rendered as `G` and is `P` on current kernels; bits
12/13 are `O` (out-of-tree) and `E` (unsigned). The mapping beyond bit 18 is
kernel-version dependent and rendered `?`.
