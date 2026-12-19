//! Optional CO-RE load-time sensor (`watch` mode).
//!
//! The reference eBPF program lives in `bpf/inquest_watch.bpf.c`. Building
//! and loading it requires clang with a BPF target, libbpf headers and a
//! loader; the default `bpf-inquest` build therefore contains no sensor and
//! `watch` exits with code 3.

pub const SENSOR_BUILT: bool = false;

pub fn status() -> &'static str {
    "sensor not built: compile bpf/inquest_watch.bpf.c with clang -target bpf and load it with libbpf or aya"
}
