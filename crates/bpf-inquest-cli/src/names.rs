//! Cosmetic names for kernel object types.
//!
//! Unknown values are rendered numerically rather than guessed.

pub fn prog_type_name(t: u32) -> String {
    let name = match t {
        0 => "UNSPEC",
        1 => "SOCKET_FILTER",
        2 => "KPROBE",
        3 => "SCHED_CLS",
        4 => "SCHED_ACT",
        5 => "TRACEPOINT",
        6 => "XDP",
        7 => "PERF_EVENT",
        8 => "CGROUP_SKB",
        9 => "CGROUP_SOCK",
        16 => "SK_MSG",
        17 => "RAW_TRACEPOINT",
        26 => "TRACING",
        27 => "STRUCT_OPS",
        28 => "EXT",
        29 => "LSM",
        _ => return format!("TYPE_{t}"),
    };
    name.to_string()
}

pub fn link_type_name(t: u32) -> String {
    let name = match t {
        0 => "UNSPEC",
        1 => "RAW_TRACEPOINT",
        2 => "TRACING",
        3 => "CGROUP",
        4 => "ITER",
        5 => "NETNS",
        6 => "XDP",
        7 => "PERF_EVENT",
        8 => "KPROBE_MULTI",
        9 => "STRUCT_OPS",
        10 => "UPROBE_MULTI",
        _ => return format!("LINK_{t}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_unknown() {
        assert_eq!(prog_type_name(26), "TRACING");
        assert_eq!(prog_type_name(999), "TYPE_999");
        assert_eq!(link_type_name(2), "TRACING");
    }
}
