// SPDX-License-Identifier: GPL-2.0
// Mutates the getdents64 userspace buffer. DISPOSABLE VM ONLY.
// Requires a privileged VM and clang with a BPF target.
//
// Expected by bpf-inquest: helper 36 resolved EXACT, USER_BUF_MUTATION
// predicate, EBPF-SEM-001.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/ksys_getdents64")
int BPF_KPROBE(hook_getdents, unsigned int fd, void *dirent, unsigned int count)
{
	__u8 zero = 0;

	(void)fd;
	(void)count;
	// `dirent` is the caller's userspace buffer (second syscall argument).
	bpf_probe_write_user(dirent, &zero, sizeof(zero));
	return 0;
}
