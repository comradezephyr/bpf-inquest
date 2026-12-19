// SPDX-License-Identifier: GPL-2.0
// Sends SIGKILL from a ptrace tracepoint. DISPOSABLE VM ONLY: it will
// kill any process that calls ptrace() while loaded.
// Requires a privileged VM and clang with a BPF target.
//
// Expected by bpf-inquest: helper 109 resolved EXACT,
// SEND_SIGNAL_FATAL predicate, EBPF-SEM-003.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tp/syscalls/sys_enter_ptrace")
int kill_tracer(void *ctx)
{
	(void)ctx;
	bpf_send_signal(9 /* SIGKILL */);
	return 0;
}
