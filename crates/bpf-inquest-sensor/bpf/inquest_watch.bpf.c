// SPDX-License-Identifier: GPL-2.0
// inquest_watch.bpf.c -- reference load-time sensor for bpf-inquest.
//
// Read-only observer: no bpf_probe_write_user, no
// bpf_override_return, no bpf_send_signal.
//
// Build (needs clang with a BPF target, libbpf headers, vmlinux.h):
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
//         -c inquest_watch.bpf.c -o inquest_watch.bpf.o
//
// Attach:
//   kprobe/check_helper_call    capture pre-fixup helper IDs
//   kprobe/check_kfunc_call     optional kfunc companion
//   lsm/bpf_prog               program identity at load completion
//                              (fallback: fentry/security_bpf_prog)
//   tp/syscalls/sys_enter_bpf   envelope: BPF_PROG_LOAD attempts
//   tp/syscalls/sys_exit_bpf    envelope: result, including failures
//
// The per-pid_tgid bitmap is stored in a plain HASH map and always deleted
// on sys_exit_bpf (covering verifier-rejected loads that never reach the
// LSM hook). An LRU map is *not* used for the authoritative bitmap because
// silent eviction of an in-flight load would be a false negative.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_HELPERS 256
#define BITMAP_U64S (MAX_HELPERS / 64)
#define BPF_PROG_LOAD_CMD 5

struct helper_bitmap {
	__u64 bits[BITMAP_U64S];
};

enum event_kind {
	EV_LOAD_OK = 1,
	EV_LOAD_FAIL = 2,
};

struct load_event {
	__u64 pid_tgid;
	__u32 pid;
	__u32 tgid;
	__u32 uid;
	__u32 prog_id;
	__u32 prog_type;
	__u32 expected_attach_type;
	__u32 attach_btf_id;
	__u32 attach_btf_obj_id;
	__u32 helper_count;
	__s64 ret;
	__u32 kind;
	__u32 pad;
	__u64 helpers[BITMAP_U64S];
	char comm[16];
	char prog_name[16];
	__u8 tag[8];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct helper_bitmap);
} helper_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

static __always_inline struct helper_bitmap *get_bitmap(__u64 key)
{
	struct helper_bitmap zero = {};
	struct helper_bitmap *bm;

	bm = bpf_map_lookup_elem(&helper_map, &key);
	if (!bm) {
		bpf_map_update_elem(&helper_map, &key, &zero, BPF_NOEXIST);
		bm = bpf_map_lookup_elem(&helper_map, &key);
	}
	return bm;
}

/* Pre-do_misc_fixups(): insn->imm is still the canonical enum bpf_func_id. */
SEC("kprobe/check_helper_call")
int BPF_KPROBE(on_check_helper, void *env, struct bpf_insn *insn)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u32 func_id;
	struct helper_bitmap *bm;

	if (!insn)
		return 0;
	func_id = BPF_CORE_READ(insn, imm);
	if (func_id >= MAX_HELPERS)
		return 0;
	bm = get_bitmap(key);
	if (!bm)
		return 0;
	__sync_fetch_and_or(&bm->bits[func_id / 64], 1ULL << (func_id % 64));
	return 0;
}

/* Companion for kfunc calls; the BTF id is left to the userspace side. */
SEC("kprobe/check_kfunc_call")
int BPF_KPROBE(on_check_kfunc, void *env, struct bpf_insn *insn)
{
	__u64 key = bpf_get_current_pid_tgid();
	__u32 func_id;
	struct helper_bitmap *bm;

	if (!insn)
		return 0;
	func_id = BPF_CORE_READ(insn, imm);
	if (func_id >= MAX_HELPERS)
		return 0;
	bm = get_bitmap(key);
	if (!bm)
		return 0;
	__sync_fetch_and_or(&bm->bits[func_id / 64], 1ULL << (func_id % 64));
	return 0;
}

static __always_inline int emit_load_event(struct bpf_prog *prog, __s64 ret, __u32 kind)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct helper_bitmap *bm;
	struct load_event *e;
	__u64 pid_tgid = key;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid_tgid = pid_tgid;
	e->pid = (__u32)pid_tgid;
	e->tgid = pid_tgid >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->ret = ret;
	e->kind = kind;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	if (prog) {
		struct bpf_prog_aux *aux = BPF_CORE_READ(prog, aux);

		e->prog_id = BPF_CORE_READ(prog, aux, id);
		e->prog_type = BPF_CORE_READ(prog, type);
		e->expected_attach_type = BPF_CORE_READ(prog, expected_attach_type);
		e->attach_btf_id = BPF_CORE_READ(prog, aux, attach_btf_id);
		e->attach_btf_obj_id = BPF_CORE_READ(prog, aux, attach_btf_obj_id);
		bpf_core_read(&e->prog_name, sizeof(e->prog_name), &prog->aux->name);
		bpf_core_read(&e->tag, sizeof(e->tag), &prog->tag);
	}

	bm = bpf_map_lookup_elem(&helper_map, &key);
	if (bm) {
		__u32 i, count = 0;

		for (i = 0; i < BITMAP_U64S; i++) {
			e->helpers[i] = bm->bits[i];
			count += __builtin_popcountll(bm->bits[i]);
		}
		e->helper_count = count;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* Program identity once the verifier has succeeded. */
SEC("lsm/bpf_prog")
int BPF_PROG(on_bpf_prog, struct bpf_prog *prog)
{
	__u64 key = bpf_get_current_pid_tgid();

	emit_load_event(prog, 0, EV_LOAD_OK);
	bpf_map_delete_elem(&helper_map, &key);
	return 0;
}

SEC("tp/syscalls/sys_enter_bpf")
int on_bpf_enter(struct trace_event_raw_sys_enter *ctx)
{
	if (ctx->args[0] != BPF_PROG_LOAD_CMD)
		return 0;
	/* Make sure an entry exists even for loads rejected before
	 * check_helper_call(); it is always removed on sys_exit_bpf.
	 */
	get_bitmap(bpf_get_current_pid_tgid());
	return 0;
}

SEC("tp/syscalls/sys_exit_bpf")
int on_bpf_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 key = bpf_get_current_pid_tgid();
	__s64 ret = ctx->ret;

	/* The LSM hook already emitted successful loads and deleted the
	 * bitmap; this covers verifier rejections and failures.
	 */
	if (ret < 0 && bpf_map_lookup_elem(&helper_map, &key))
		emit_load_event(NULL, ret, EV_LOAD_FAIL);
	bpf_map_delete_elem(&helper_map, &key);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
