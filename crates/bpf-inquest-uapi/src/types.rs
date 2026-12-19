//! Minimal `#[repr(C)]` UAPI bindings.
//!
//! Transcribed from `include/uapi/linux/bpf.h`. Field offsets are
//! asserted in the tests below against values produced by the system C
//! compiler from the real header, so layout drift fails `cargo test`.

pub const BPF_OBJ_NAME_LEN: usize = 16;
pub const BPF_TAG_SIZE: usize = 8;

pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_PROG_GET_NEXT_ID: u32 = 11;
pub const BPF_MAP_GET_NEXT_ID: u32 = 12;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_MAP_GET_FD_BY_ID: u32 = 14;
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub const BPF_BTF_GET_FD_BY_ID: u32 = 19;
pub const BPF_BTF_GET_NEXT_ID: u32 = 23;
pub const BPF_LINK_GET_FD_BY_ID: u32 = 30;
pub const BPF_LINK_GET_NEXT_ID: u32 = 31;

pub const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;

pub const BPF_PROG_TYPE_KPROBE: u32 = 2;
pub const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_PROG_TYPE_PERF_EVENT: u32 = 7;
pub const BPF_PROG_TYPE_SK_MSG: u32 = 16;
pub const BPF_PROG_TYPE_TRACING: u32 = 26;
pub const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;
pub const BPF_PROG_TYPE_EXT: u32 = 28;
pub const BPF_PROG_TYPE_LSM: u32 = 29;

pub const BPF_LINK_TYPE_TRACING: u32 = 2;
pub const BPF_LINK_TYPE_XDP: u32 = 6;
pub const BPF_LINK_TYPE_PERF_EVENT: u32 = 7;
pub const BPF_LINK_TYPE_KPROBE_MULTI: u32 = 8;
pub const BPF_LINK_TYPE_STRUCT_OPS: u32 = 9;

pub const BPF_PSEUDO_MAP_FD: u8 = 1;
pub const BPF_PSEUDO_MAP_VALUE: u8 = 2;
pub const BPF_PSEUDO_BTF_ID: u8 = 3;
pub const BPF_PSEUDO_FUNC: u8 = 4;
pub const BPF_PSEUDO_MAP_IDX: u8 = 5;
pub const BPF_PSEUDO_MAP_IDX_VALUE: u8 = 6;

/// `struct bpf_insn` (8 bytes, or 16 bytes for `LD_IMM64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    #[inline]
    pub fn dst(&self) -> u8 {
        self.regs & 0x0f
    }

    #[inline]
    pub fn src(&self) -> u8 {
        self.regs >> 4
    }

    /// Instruction class: bits 0..=2 of `code`.
    #[inline]
    pub fn class(&self) -> u8 {
        self.code & 0x07
    }
}

/// `struct bpf_func_info`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfFuncInfo {
    pub insn_off: u32,
    pub type_id: u32,
}

/// Full `struct bpf_prog_info` as of the pinned UAPI header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BpfProgInfo {
    pub type_: u32,
    pub id: u32,
    pub tag: [u8; BPF_TAG_SIZE],
    pub jited_prog_len: u32,
    pub xlated_prog_len: u32,
    pub jited_prog_insns: u64,
    pub xlated_prog_insns: u64,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub nr_map_ids: u32,
    pub map_ids: u64,
    pub name: [u8; BPF_OBJ_NAME_LEN],
    pub ifindex: u32,
    pub gpl_compatible: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub nr_jited_ksyms: u32,
    pub nr_jited_func_lens: u32,
    pub jited_ksyms: u64,
    pub jited_func_lens: u64,
    pub btf_id: u32,
    pub func_info_rec_size: u32,
    pub func_info: u64,
    pub nr_func_info: u32,
    pub nr_line_info: u32,
    pub line_info: u64,
    pub jited_line_info: u64,
    pub nr_jited_line_info: u32,
    pub line_info_rec_size: u32,
    pub jited_line_info_rec_size: u32,
    pub nr_prog_tags: u32,
    pub prog_tags: u64,
    pub run_time_ns: u64,
    pub run_cnt: u64,
    pub recursion_misses: u64,
    pub verified_insns: u32,
    pub attach_btf_obj_id: u32,
    pub attach_btf_id: u32,
}

impl Default for BpfProgInfo {
    fn default() -> Self {
        // SAFETY: all fields are plain integers/byte arrays.
        unsafe { std::mem::zeroed() }
    }
}

/// `struct bpf_map_info` (full layout as of the pinned header).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BpfMapInfo {
    pub type_: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; BPF_OBJ_NAME_LEN],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_id: u32,
    pub map_extra: u64,
    pub hash: u64,
    pub hash_size: u32,
}

/// Prefix of `struct bpf_link_info` needed for attach-point correlation.
///
/// The union starts at offset 16; the `tracing` member is the only one
/// modelled here, and its offsets are asserted in the tests.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BpfLinkInfo {
    pub type_: u32,
    pub id: u32,
    pub prog_id: u32,
    pub _pad: u32,
    // union { struct { ... } tracing; ... } at offset 16
    pub tracing_attach_type: u32,
    pub tracing_target_obj_id: u32,
    pub tracing_target_btf_id: u32,
    pub _pad2: u32,
    pub tracing_cookie: u64,
}

/// `struct bpf_btf_info`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BpfBtfInfo {
    pub btf: u64,
    pub btf_size: u32,
    pub id: u32,
    pub name: u64,
    pub name_len: u32,
    pub kernel_btf: u32,
}

/// Used by `BPF_*_GET_NEXT_ID` and `BPF_*_GET_FD_BY_ID`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AttrGetId {
    pub start_id: u32,
    pub next_id: u32,
    pub open_flags: u32,
    pub fd_by_id_token_fd: i32,
}

/// Used by `BPF_OBJ_GET_INFO_BY_FD`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AttrInfo {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

/// Used by `BPF_OBJ_GET`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AttrObjGet {
    pub pathname: u64,
    pub bpf_fd: u32,
    pub file_flags: u32,
    pub path_fd: i32,
    pub _pad: u32,
}

/// Used by `BPF_MAP_LOOKUP_ELEM` (and, with `next_key`, `MAP_GET_NEXT_KEY`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AttrMapElem {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn prog_info_layout_matches_c() {
        // Values printed by gcc against /usr/include/linux/bpf.h.
        assert_eq!(size_of::<BpfProgInfo>(), 232);
        assert_eq!(offset_of!(BpfProgInfo, tag), 8);
        assert_eq!(offset_of!(BpfProgInfo, xlated_prog_len), 20);
        assert_eq!(offset_of!(BpfProgInfo, jited_prog_insns), 24);
        assert_eq!(offset_of!(BpfProgInfo, xlated_prog_insns), 32);
        assert_eq!(offset_of!(BpfProgInfo, map_ids), 56);
        assert_eq!(offset_of!(BpfProgInfo, name), 64);
        assert_eq!(offset_of!(BpfProgInfo, btf_id), 128);
        assert_eq!(offset_of!(BpfProgInfo, func_info), 136);
        assert_eq!(offset_of!(BpfProgInfo, nr_func_info), 144);
        assert_eq!(offset_of!(BpfProgInfo, attach_btf_obj_id), 220);
        assert_eq!(offset_of!(BpfProgInfo, attach_btf_id), 224);
    }

    #[test]
    fn map_info_layout_matches_c() {
        assert_eq!(size_of::<BpfMapInfo>(), 104);
    }

    #[test]
    fn btf_info_layout_matches_c() {
        assert_eq!(size_of::<BpfBtfInfo>(), 32);
    }

    #[test]
    fn link_info_prefix_offsets_match_c() {
        assert_eq!(size_of::<BpfLinkInfo>(), 40);
        assert_eq!(offset_of!(BpfLinkInfo, type_), 0);
        assert_eq!(offset_of!(BpfLinkInfo, id), 4);
        assert_eq!(offset_of!(BpfLinkInfo, prog_id), 8);
        assert_eq!(offset_of!(BpfLinkInfo, tracing_attach_type), 16);
        assert_eq!(offset_of!(BpfLinkInfo, tracing_target_obj_id), 20);
        assert_eq!(offset_of!(BpfLinkInfo, tracing_target_btf_id), 24);
    }

    #[test]
    fn attr_layouts_match_c() {
        assert_eq!(size_of::<BpfInsn>(), 8);
        assert_eq!(size_of::<AttrGetId>(), 16);
        assert_eq!(size_of::<AttrInfo>(), 16);
        assert_eq!(size_of::<AttrObjGet>(), 24);
        assert_eq!(size_of::<AttrMapElem>(), 32);
    }

    #[test]
    fn insn_field_unpacking() {
        let i = BpfInsn {
            code: 0xbf,
            regs: 0xa1,
            off: -4,
            imm: 7,
        };
        assert_eq!(i.class(), 7);
        assert_eq!(i.dst(), 1);
        assert_eq!(i.src(), 10);
    }
}
