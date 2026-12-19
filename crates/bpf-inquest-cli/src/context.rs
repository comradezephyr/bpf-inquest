//! Host context probe: capabilities, namespaces, lockdown, BPF sysctls.

use bpf_inquest_core::output::ReportContext;

#[derive(Clone, Debug, Default)]
pub struct Context {
    pub kernel: String,
    pub euid: u32,
    pub caps: String,
    pub pid_ns: String,
    pub net_ns: String,
    pub lockdown: Option<String>,
    pub kptr_restrict: Option<String>,
    pub perf_event_paranoid: Option<String>,
    pub bpf_jit_kallsyms: Option<String>,
    pub bpf_jit_harden: Option<String>,
}

pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;

pub fn probe() -> Context {
    let kernel =
        bpf_inquest_uapi::sys::sysctl("kernel.osrelease").unwrap_or_else(|| "unknown".into());
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut euid = 0u32;
    let mut caps = String::new();
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            euid = v
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
        if let Some(v) = line.strip_prefix("CapEff:") {
            caps = v.trim().to_string();
        }
    }
    let ns = |p: &str| {
        std::fs::read_link(p)
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".into())
    };
    Context {
        kernel,
        euid,
        caps,
        pid_ns: ns("/proc/self/ns/pid"),
        net_ns: ns("/proc/self/ns/net"),
        lockdown: std::fs::read_to_string("/sys/kernel/security/lockdown")
            .ok()
            .map(|s| s.trim().to_string()),
        kptr_restrict: bpf_inquest_uapi::sys::sysctl("kernel.kptr_restrict"),
        perf_event_paranoid: bpf_inquest_uapi::sys::sysctl("kernel.perf_event_paranoid"),
        bpf_jit_kallsyms: bpf_inquest_uapi::sys::sysctl("net.core.bpf_jit_kallsyms"),
        bpf_jit_harden: bpf_inquest_uapi::sys::sysctl("net.core.bpf_jit_harden"),
    }
}

impl Context {
    pub fn has_cap(&self, bit: u32) -> bool {
        u64::from_str_radix(self.caps.trim(), 16)
            .map(|mask| mask & (1u64 << bit) != 0)
            .unwrap_or(false)
    }

    /// Capability checklist for reports and degraded-mode notes.
    pub fn cap_status(&self) -> String {
        let caps = [
            (CAP_BPF, "CAP_BPF"),
            (CAP_PERFMON, "CAP_PERFMON"),
            (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
            (CAP_SYSLOG, "CAP_SYSLOG"),
            (CAP_SYS_PTRACE, "CAP_SYS_PTRACE"),
        ];
        caps.iter()
            .map(|(bit, name)| format!("{name}={}", if self.has_cap(*bit) { "yes" } else { "no" }))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn to_report(&self) -> ReportContext {
        ReportContext {
            kernel: self.kernel.clone(),
            euid: self.euid,
            capabilities: self.caps.clone(),
            pid_ns: self.pid_ns.clone(),
            net_ns: self.net_ns.clone(),
            lockdown: self.lockdown.clone(),
            kptr_restrict: self.kptr_restrict.clone(),
            bpf_jit_kallsyms: self.bpf_jit_kallsyms.clone(),
            bpf_jit_harden: self.bpf_jit_harden.clone(),
        }
    }
}
