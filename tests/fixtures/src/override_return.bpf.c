// SPDX-License-Identifier: GPL-2.0
// Forces an error return on an error-injectable kernel function.
// Requires a privileged VM and clang with a BPF target.
//
// Preconditions:
//   - CONFIG_BPF_KPROBE_OVERRIDE=y
//   - OVERRIDE_TARGET must be listed in
//     /sys/kernel/debug/error_injection/list (grep ALLOW_ERROR_INJECTION
//     in the kernel source to pick one).
// The VM harness skips this fixture when the config or the target is
// unavailable.
//
// Expected by bpf-inquest: helper 58 resolved EXACT,
// OVERRIDE_RET_SUPPRESS predicate, EBPF-SEM-002.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#ifndef OVERRIDE_TARGET
#define OVERRIDE_TARGET do_sys_openat2
#endif
#define __STR(x) #x
#define STR(x) __STR(x)

SEC("kprobe/" STR(OVERRIDE_TARGET))
int override_target(struct pt_regs *ctx)
{
	bpf_override_return(ctx, -2 /* -ENOENT */);
	return 0;
}
