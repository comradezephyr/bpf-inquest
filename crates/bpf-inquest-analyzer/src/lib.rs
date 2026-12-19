//! `bpf-inquest-analyzer`: semantic analysis of post-load eBPF bytecode.

pub mod callgraph;
pub mod cfg;
pub mod fixup;
pub mod helpers;
pub mod insn;
pub mod taint;

/// Generated helper-ID table (never hand maintained).
pub mod helpers_gen {
    include!(concat!(env!("OUT_DIR"), "/helpers_gen.rs"));
}

#[cfg(test)]
mod vendor_pin {
    /// The vendored UAPI header is checksum-pinned; this test fails if the
    /// header or the pin file is edited independently.
    #[test]
    fn vendored_uapi_header_matches_pinned_checksum() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let header = std::fs::read(format!("{dir}/vendor/bpf.h")).unwrap();
        let pin = std::fs::read_to_string(format!("{dir}/vendor/bpf.h.sha256")).unwrap();
        assert_eq!(
            bpf_inquest_core::sha256::hex(&bpf_inquest_core::sha256::sha256(&header)),
            pin.trim()
        );
    }
}
