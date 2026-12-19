//! `bpf-inquest-uapi`: direct `bpf()` syscall access with no libbpf dependency.
//!
//! Everything here is derived from `include/uapi/linux/bpf.h`. Struct
//! layouts are unit-tested against offsets emitted by the system C
//! compiler, so drift is caught at `cargo test` time.

pub mod objects;
pub mod sys;
pub mod types;

pub use objects::*;
pub use types::*;
