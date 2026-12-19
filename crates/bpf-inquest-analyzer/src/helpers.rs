//! Helper risk catalog. IDs come exclusively from the generated table.

use crate::helpers_gen::{helper_id, helper_name, HELPER_COUNT};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskTier {
    Info,
    Context,
    Medium,
    High,
    Critical,
}

pub fn risk_tier(id: u32) -> RiskTier {
    match helper_name(id) {
        Some("probe_write_user") | Some("override_return") => RiskTier::Critical,
        Some("send_signal") | Some("send_signal_thread") | Some("set_retval") => RiskTier::High,
        Some("tail_call") => RiskTier::Medium,
        Some("probe_read_user") | Some("copy_from_user") | Some("d_path") => RiskTier::Context,
        _ => RiskTier::Info,
    }
}

pub fn tier_label(t: RiskTier) -> &'static str {
    match t {
        RiskTier::Info => "INFO",
        RiskTier::Context => "CONTEXT",
        RiskTier::Medium => "MEDIUM",
        RiskTier::High => "HIGH",
        RiskTier::Critical => "CRITICAL",
    }
}

pub fn is_write_user(id: u32) -> bool {
    helper_name(id) == Some("probe_write_user")
}

pub fn is_override_return(id: u32) -> bool {
    helper_name(id) == Some("override_return")
}

pub fn is_send_signal(id: u32) -> bool {
    matches!(
        helper_name(id),
        Some("send_signal") | Some("send_signal_thread")
    )
}

pub fn is_tail_call(id: u32) -> bool {
    helper_name(id) == Some("tail_call")
}

pub fn is_probe_read_user(id: u32) -> bool {
    helper_name(id) == Some("probe_read_user")
}

pub fn is_probe_read(id: u32) -> bool {
    matches!(
        helper_name(id),
        Some("probe_read") | Some("probe_read_user") | Some("probe_read_kernel")
    )
}

pub fn all_helpers() -> impl Iterator<Item = (u32, &'static str)> {
    (0..HELPER_COUNT).filter_map(|i| helper_name(i).map(|n| (i, n)))
}

pub fn id(name: &str) -> Option<u32> {
    helper_id(name)
}

/// Canonical helper name for an ID (generated table).
pub fn name(id: u32) -> Option<&'static str> {
    helper_name(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_catalog_ids_from_generated_header() {
        // These are the IDs the risk heuristics depend on.
        assert_eq!(id("tail_call"), Some(12));
        assert_eq!(id("probe_write_user"), Some(36));
        assert_eq!(id("override_return"), Some(58));
        assert_eq!(id("send_signal"), Some(109));
        assert_eq!(id("probe_read_user"), Some(112));
        assert_eq!(id("send_signal_thread"), Some(117));
        assert_eq!(id("d_path"), Some(147));
        assert_eq!(id("copy_from_user"), Some(148));
        assert_eq!(id("for_each_map_elem"), Some(164));
        assert_eq!(id("timer_set_callback"), Some(170));
        assert_eq!(id("loop"), Some(181));
        assert_eq!(id("set_retval"), Some(187));
    }

    #[test]
    fn tiers() {
        assert_eq!(
            risk_tier(id("probe_write_user").unwrap()),
            RiskTier::Critical
        );
        assert_eq!(risk_tier(id("send_signal").unwrap()), RiskTier::High);
        assert_eq!(risk_tier(id("tail_call").unwrap()), RiskTier::Medium);
        assert_eq!(risk_tier(id("d_path").unwrap()), RiskTier::Context);
        assert_eq!(risk_tier(id("ktime_get_ns").unwrap()), RiskTier::Info);
    }
}
