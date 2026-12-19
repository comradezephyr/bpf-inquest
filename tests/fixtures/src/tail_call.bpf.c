// SPDX-License-Identifier: GPL-2.0
// Launders a high-risk helper through a PROG_ARRAY tail call: the
// dispatcher is what gets attached, the payload stays unattached until
// the map slot points at it. DISPOSABLE VM ONLY.
// Requires a privileged VM and clang with a BPF target.
//
// Expected by bpf-inquest: dispatcher emits EBPF-SEM-005 and a TailCall
// graph edge dispatcher -> payload; the payload inherits the dispatcher's
// attach context.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} progs SEC(".maps");

SEC("tp/syscalls/sys_enter_openat")
int dispatcher(void *ctx)
{
	__u32 key = 0;

	bpf_tail_call(ctx, &progs, key);
	return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int payload(void *ctx)
{
	(void)ctx;
	bpf_send_signal(9 /* SIGKILL */);
	return 0;
}
