#!/usr/bin/env bash
# Privileged VM verification kit for bpf-inquest.
#
# UNTESTED until executed on a privileged host/VM. It never tags a
# release and never claims a result it did not observe.
#
#   cargo build --release
#   sudo ./scripts/vm_verify.sh
#
# Requirements: root (CAP_BPF/CAP_PERFMON/CAP_SYSLOG), bpffs mounted at
# /sys/fs/bpf, bpftool, clang with the BPF target, libbpf headers,
# kernel BTF, make, python3.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL="$(uname -r)"
ART="${ART:-$ROOT/artifacts/vm-run-$KERNEL}"
BPF_INQUEST_BIN="${BPF_INQUEST_BIN:-$ROOT/target/release/bpf-inquest}"
BPFTOOL="${BPFTOOL:-bpftool}"
PIN_ROOT=""
FAILURES=0

log()  { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
pass() { log "PASS: $*"; }
fail() { log "FAIL: $*"; FAILURES=$((FAILURES + 1)); }
skip() { log "SKIP: $*"; }
die()  { log "FATAL: $*"; exit 2; }

mkdir -p "$ART"
[ -d "$ART" ] && [ ! -L "$ART" ] || die "artifact path is not a real directory: $ART"
exec > >(tee -a "$ART/vm_verify.log") 2>&1

cleanup() {
    local rc=$?
    if [ -n "${PIN_ROOT:-}" ] && [ -e "$PIN_ROOT" ]; then
        log "cleanup: removing pinned test objects under $PIN_ROOT"
        rm -rf "$PIN_ROOT" 2>/dev/null || true
    fi
    log "done (exit=$rc, failures=$FAILURES)"
    exit "$rc"
}
trap cleanup EXIT INT TERM

require() { command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"; }

[ "$(id -u)" -eq 0 ] || die "must run as root (CAP_BPF/CAP_PERFMON/CAP_SYSLOG)"
[ -x "$BPF_INQUEST_BIN" ] || die "$BPF_INQUEST_BIN not built (cargo build --release)"
require "$BPFTOOL"
require clang
require make
require python3
[ -e /sys/kernel/btf/vmlinux ] || die "no /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF)"
awk '$2=="/sys/fs/bpf" && $3=="bpf" {ok=1} END {exit !ok}' /proc/mounts \
    || die "bpffs not mounted at /sys/fs/bpf"
PIN_ROOT="$(mktemp -d /sys/fs/bpf/bpf_inquest-vm-XXXXXX)" \
    || die "cannot create a pinned-object directory under /sys/fs/bpf"

log "kernel: $(uname -a)"
log "caps:   $(grep CapEff /proc/self/status)"
for s in kernel.kptr_restrict kernel.perf_event_paranoid net.core.bpf_jit_kallsyms \
         net.core.bpf_jit_harden kernel.unprivileged_bpf_disabled; do
    printf '  %-34s = %s\n' "$s" "$(sysctl -n "$s" 2>/dev/null || echo unknown)"
done

# ---------------- Phase A: clean baseline ----------------
log "Phase A: clean baseline before any fixture is loaded"
"$BPF_INQUEST_BIN" scan --format json > "$ART/scan-clean.json" || true
"$BPFTOOL" --json --pretty prog show > "$ART/bpftool-progs-clean.json"

if python3 - "$ART/scan-clean.json" "$ART/bpftool-progs-clean.json" > "$ART/prog-ids-clean.txt" <<'PY'
import json, sys
scan = json.load(open(sys.argv[1]))
bt = json.load(open(sys.argv[2]))
s = sorted({p["id"] for p in scan.get("programs", [])})
b = sorted({p["id"] for p in bt})
print("scan    :", s)
print("bpftool :", b)
print("diff    :", sorted(set(s) ^ set(b)))
sys.exit(0 if s == b else 1)
PY
then
    pass "program ID sets match bpftool"
else
    fail "program ID sets differ from bpftool (load/unload races possible; see $ART/prog-ids-clean.txt)"
fi

ONE_ID="$(python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
print(d[0]["id"] if d else "")' "$ART/bpftool-progs-clean.json")"
if [ -n "$ONE_ID" ]; then
    "$BPF_INQUEST_BIN" dump --prog-id "$ONE_ID" > "$ART/dump-$ONE_ID.txt" 2>&1 || true
    "$BPFTOOL" prog dump xlated id "$ONE_ID" > "$ART/bpftool-xlated-$ONE_ID.txt" 2>&1 || true
    V_COUNT="$(grep -oE 'insns=[0-9]+' "$ART/dump-$ONE_ID.txt" | head -1 | cut -d= -f2 || true)"
    V_SLOTS="$(grep -oE 'slots=[0-9]+' "$ART/dump-$ONE_ID.txt" | head -1 | cut -d= -f2 || true)"
    B_COUNT="$(grep -cE '^[[:space:]]*[0-9]+:' "$ART/bpftool-xlated-$ONE_ID.txt" || true)"
    B_WIDE="$(grep -cE '\(18\)' "$ART/bpftool-xlated-$ONE_ID.txt" || true)"
    if [ -n "$V_COUNT" ] && [ "$V_COUNT" = "$B_COUNT" ]; then
        pass "logical instruction count for prog $ONE_ID matches bpftool lines ($V_COUNT; raw slots: bpf-inquest=$V_SLOTS, bpftool-lines+wide=$((B_COUNT + B_WIDE)))"
    else
        fail "instruction count for prog $ONE_ID: bpf-inquest logical=$V_COUNT bpftool-lines=$B_COUNT (raw slots: bpf-inquest=$V_SLOTS, bpftool wide lines=$B_WIDE)"
    fi
    V_HELPERS="$(grep -oE 'helpers=\[[^]]*\]' "$ART/dump-$ONE_ID.txt" | head -1 \
        | sed 's/helpers=\[//; s/\]//' | tr ',' '\n' | sed '/^$/d' | sort -u || true)"
    B_HELPERS="$(grep -oE 'call [a-zA-Z0-9_]+' "$ART/bpftool-xlated-$ONE_ID.txt" \
        | awk '{print $2}' | sed 's/^bpf_//' | sort -u || true)"
    if [ "$V_HELPERS" = "$B_HELPERS" ]; then
        pass "helper names for prog $ONE_ID match bpftool"
    else
        fail "helper names for prog $ONE_ID differ (see $ART/dump-$ONE_ID.txt and bpftool-xlated-$ONE_ID.txt)"
    fi
else
    skip "no host programs loaded; nothing to diff against bpftool"
fi

# ---------------- Phase B: fixtures ----------------
log "Phase B: build and load fixtures"
make -C "$ROOT/tests/fixtures" all
mkdir -p "$PIN_ROOT"

FIXTURES=(benign probe_write_user send_signal tail_call)
ERRINJ_LIST="/sys/kernel/debug/error_injection/list"
OVERRIDE_TARGET="${OVERRIDE_TARGET:-do_sys_openat2}"
if grep -q '^CONFIG_BPF_KPROBE_OVERRIDE=y' "/boot/config-$KERNEL" 2>/dev/null \
   || [ -e "$ERRINJ_LIST" ]; then
    if [ -e "$ERRINJ_LIST" ] && ! grep -qw "$OVERRIDE_TARGET" "$ERRINJ_LIST"; then
        skip "override_return: $OVERRIDE_TARGET is not in $ERRINJ_LIST"
    else
        FIXTURES+=(override_return)
    fi
else
    skip "override_return: CONFIG_BPF_KPROBE_OVERRIDE not enabled"
fi

for f in "${FIXTURES[@]}"; do
    obj="$ROOT/tests/fixtures/out/$f.bpf.o"
    pin="$PIN_ROOT/$f"
    mkdir -p "$pin" "$pin/maps"
    if "$BPFTOOL" prog loadall "$obj" "$pin" pinmaps "$pin/maps" > "$ART/load-$f.log" 2>&1; then
        pass "$f: loaded and pinned"
    elif [ "$f" = "override_return" ]; then
        skip "override_return: kernel refused load (config/target); see $ART/load-$f.log"
    elif grep -qiE 'lockdown|operation not permitted' "$ART/load-$f.log"; then
        skip "$f: kernel refused load (lockdown/permission); see $ART/load-$f.log"
    else
        fail "$f: loadall failed; see $ART/load-$f.log"
    fi
done

# Populate the PROG_ARRAY so the dispatcher -> payload edge exists.
PROGS_MAP="$(find "$PIN_ROOT/tail_call/maps" -name progs -print -quit 2>/dev/null || true)"
PAYLOAD_PIN="$(find "$PIN_ROOT/tail_call" -maxdepth 1 -name 'payload*' -print -quit 2>/dev/null || true)"
if [ -n "$PROGS_MAP" ] && [ -n "$PAYLOAD_PIN" ]; then
    PAYLOAD_ID="$("$BPFTOOL" --json prog show pinned "$PAYLOAD_PIN" | python3 -c 'import json,sys
d = json.load(sys.stdin)
print((d[0] if isinstance(d, list) else d)["id"])')"
    if [ -n "$PAYLOAD_ID" ]; then
        read -r b0 b1 b2 b3 < <(python3 -c 'import sys
i = int(sys.argv[1]); print(i & 255, (i >> 8) & 255, (i >> 16) & 255, (i >> 24) & 255)' "$PAYLOAD_ID")
        if "$BPFTOOL" map update pinned "$PROGS_MAP" key 0 0 0 0 value "$b0" "$b1" "$b2" "$b3" \
                > "$ART/tailcall-map-update.log" 2>&1; then
            pass "tail_call: PROG_ARRAY populated with payload id $PAYLOAD_ID"
        else
            fail "tail_call: map update failed; see $ART/tailcall-map-update.log"
        fi
    else
        fail "tail_call: could not read payload program id"
    fi
else
    fail "tail_call: could not locate pinned PROG_ARRAY or payload program"
fi

"$BPF_INQUEST_BIN" scan --format json > "$ART/scan-fixtures.json" || true

if python3 - "$ART/scan-fixtures.json" > "$ART/fixture-assertions.txt" <<'PY'
import json, sys

report = json.load(open(sys.argv[1]))
progs = report.get("programs", [])
finds = report.get("findings", [])
edges = report.get("graph_edges", [])
cons = report.get("contradictions", [])

def named(sub):
    return [p for p in progs if sub in (p.get("name") or "")]

def helpers(p):
    return set(p.get("helpers") or [])

def rules_for(sub):
    ids = {p["id"] for p in named(sub)}
    return {f["rule_id"] for f in finds if f["subject"]["id"] in ids}

problems = []
if not any("probe_write_user" in helpers(p) for p in named("hook_getdents")):
    problems.append("probe_write_user: helper not attributed to hook_getdents")
if "EBPF-SEM-001" not in rules_for("hook_getdents"):
    problems.append("probe_write_user: EBPF-SEM-001 missing")
if not any(f["rule_id"] == "EBPF-SEM-001" and f.get("confidence") == "EXACT" for f in finds):
    problems.append("probe_write_user: EBPF-SEM-001 is not EXACT")
if not any("send_signal" in helpers(p) for p in named("kill_tracer")):
    problems.append("send_signal: helper not attributed to kill_tracer")
if "EBPF-SEM-003" not in rules_for("kill_tracer"):
    problems.append("send_signal: EBPF-SEM-003 missing")
if not any("TailCall" in e or "tail_call" in e for e in edges):
    problems.append("tail_call: no call-graph edge")
payload = named("payload")
if not payload:
    problems.append("tail_call: payload program not loaded")
elif not payload[0].get("inherited_attach"):
    problems.append("tail_call: attach context did not propagate to payload")
if "EBPF-SEM-005" not in rules_for("dispatcher"):
    problems.append("tail_call: EBPF-SEM-005 missing on dispatcher")
if any(p.get("severity") in ("HIGH", "CRITICAL") for p in named("benign_openat")):
    problems.append("benign: unexpectedly high risk")
if named("override_target") and "EBPF-SEM-002" not in rules_for("override_target"):
    problems.append("override_return: EBPF-SEM-002 missing")
for c in cons:
    if c["id"] in ("XV-01", "XV-02", "XV-03") and c["status"] == "CONTRADICTION":
        problems.append(f"cross-view {c['id']} contradicted on a clean fixture run")
for p in problems:
    print("PROBLEM:", p)
print("assertions:", "PASS" if not problems else "FAIL")
sys.exit(0 if not problems else 1)
PY
then
    pass "fixture assertions"
else
    fail "fixture assertions (see $ART/fixture-assertions.txt)"
fi

log "artifacts: $ART"
[ "$FAILURES" -eq 0 ] || die "$FAILURES check(s) failed"
log "all checks passed"
