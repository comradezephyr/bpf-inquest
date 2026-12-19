//! XV-05: classic LKM stealth via `/proc/modules` vs `/sys/module`.

use std::collections::BTreeSet;

use bpf_inquest_core::finding::{Confidence, Contradiction, Severity};

pub fn read_proc_modules() -> std::io::Result<BTreeSet<String>> {
    let text = std::fs::read_to_string("/proc/modules")?;
    Ok(text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect())
}

/// `(module, initstate)` for entries that have `initstate` (i.e. real
/// loadable modules; built-in pseudo-modules do not).
pub fn read_sys_module_live() -> std::io::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/sys/module")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Ok(state) = std::fs::read_to_string(entry.path().join("initstate")) {
            out.push((name, state.trim().to_string()));
        }
    }
    out.sort();
    Ok(out)
}

/// Decode the `kernel.tainted` bitmask into the conventional letters. The
/// mapping beyond bit 18 is kernel-version dependent and rendered as `?`.
pub fn taint_letters(mask: u64) -> String {
    // Bit 0 has historically been rendered 'G'; current kernels use 'P'.
    const FLAGS: &[&str] = &[
        "P", "F", "S", "R", "M", "B", "U", "D", "A", "W", "C", "I", "O", "E", "L", "K", "X", "T",
        "N",
    ];
    let mut out = String::new();
    for bit in 0..64 {
        if mask & (1 << bit) != 0 {
            out.push_str(FLAGS.get(bit).copied().unwrap_or("?"));
        }
    }
    out
}

pub fn read_tainted() -> Option<(u64, String)> {
    let mask: u64 = bpf_inquest_uapi::sys::sysctl("kernel.tainted")?
        .parse()
        .ok()?;
    Some((mask, taint_letters(mask)))
}

pub fn xv05() -> Contradiction {
    let view_a = "/proc/modules";
    let view_b = "/sys/module (initstate)";
    let modules = match read_proc_modules() {
        Ok(m) => m,
        Err(e) => {
            return Contradiction::degraded("XV-05", view_a, view_b, format!("read error: {e}"))
        }
    };
    let sysmods = match read_sys_module_live() {
        Ok(m) => m,
        Err(e) => {
            return Contradiction::degraded("XV-05", view_a, view_b, format!("read error: {e}"))
        }
    };

    // Only `live` modules are real contradictions; `coming`/`going`
    // entries are load/unload races.
    let mut missing: Vec<String> = sysmods
        .iter()
        .filter(|(name, state)| state == "live" && !modules.contains(name))
        .map(|(name, state)| format!("{name} (initstate={state})"))
        .collect();
    missing.sort();

    let taint = read_tainted();
    let taint_note = match &taint {
        Some((mask, letters)) => format!("taint mask 0x{mask:x} ({letters})"),
        None => "taint unreadable".to_string(),
    };

    if missing.is_empty() {
        Contradiction::clean("XV-05", view_a, view_b).with_note(taint_note)
    } else {
        Contradiction::found(
            "XV-05",
            view_a,
            view_b,
            missing,
            Confidence::Exact,
            Severity::High,
            format!("module present in /sys/module but unlinked from /proc/modules; {taint_note}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_decoding() {
        assert_eq!(taint_letters(0), "");
        assert_eq!(taint_letters(1 << 12), "O");
        assert_eq!(taint_letters((1 << 12) | (1 << 13)), "OE");
        assert_eq!(taint_letters(1 << 0), "P");
    }
}
