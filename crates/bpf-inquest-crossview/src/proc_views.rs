//! XV-06: PID visibility via raw `getdents64(/proc)` vs `cgroup.procs`.

use std::collections::BTreeSet;
use std::os::fd::AsRawFd;

use bpf_inquest_core::finding::{Confidence, Contradiction, Severity};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// `kill(pid, 0)`: true when the PID exists (EPERM also means alive).
pub fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill(2) with signal 0 only performs existence/permission
    // checks and delivers no signal.
    let ret = unsafe { kill(pid, 0) };
    if ret == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(1) // EPERM
}

/// Parse one `linux_dirent64` stream into PID entries.
///
/// Stops at the first structurally invalid record: a zero or short
/// `d_reclen`, or a record extending past the buffer.
fn parse_dirents(buf: &[u8], out: &mut BTreeSet<u32>) {
    const NAME_OFF: usize = 19; // ino(8) + off(8) + reclen(2) + type(1)
    let mut off = 0usize;
    while off + NAME_OFF <= buf.len() {
        let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
        if reclen < NAME_OFF || off + reclen > buf.len() {
            break;
        }
        let name = &buf[off + NAME_OFF..off + reclen];
        let name = name.split(|b| *b == 0).next().unwrap_or(&[]);
        if let Ok(s) = std::str::from_utf8(name) {
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = s.parse::<u32>() {
                    out.insert(pid);
                }
            }
        }
        off += reclen;
    }
}

/// Enumerate `/proc` with raw `getdents64`, bypassing libc readdir.
pub fn proc_pids() -> std::io::Result<BTreeSet<u32>> {
    let dir = std::fs::File::open("/proc")?;
    let fd = dir.as_raw_fd();
    let mut buf = vec![0u8; 32 * 1024];
    let mut pids = BTreeSet::new();
    loop {
        let n = bpf_inquest_uapi::sys::getdents64(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        parse_dirents(&buf[..n], &mut pids);
    }
    Ok(pids)
}

/// Walk every cgroup2 directory and union `cgroup.procs`.
pub fn cgroup_pids(root: &std::path::Path) -> std::io::Result<BTreeSet<u32>> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 100_000 {
            break;
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            for tok in text.split_whitespace() {
                if let Ok(pid) = tok.parse::<u32>() {
                    out.insert(pid);
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(e.path());
                }
            }
        }
    }
    Ok(out)
}

/// Compare PID namespace inodes: `/proc/1` vs `/proc/self`.
/// `None` when either link is unreadable.
pub fn pid_ns_is_host() -> Option<bool> {
    let link = |p: &str| {
        std::fs::read_link(p)
            .ok()
            .map(|x| x.to_string_lossy().into_owned())
    };
    Some(link("/proc/1/ns/pid")? == link("/proc/self/ns/pid")?)
}

pub fn xv06() -> Contradiction {
    let view_a = "getdents64(/proc)";
    let view_b = "cgroup.procs";
    match pid_ns_is_host() {
        Some(true) => {}
        Some(false) => {
            return Contradiction::degraded(
                "XV-06",
                view_a,
                view_b,
                "not in the init PID namespace; a global PID comparison would be invalid",
            )
        }
        None => {
            return Contradiction::degraded(
                "XV-06",
                view_a,
                view_b,
                "cannot determine PID namespace (unreadable ns links)",
            )
        }
    }
    if !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Contradiction::degraded("XV-06", view_a, view_b, "cgroup2 not mounted");
    }

    let first = match proc_pids() {
        Ok(p) => p,
        Err(e) => {
            return Contradiction::degraded("XV-06", view_a, view_b, format!("getdents64: {e}"))
        }
    };
    let cgroup = match cgroup_pids(std::path::Path::new("/sys/fs/cgroup")) {
        Ok(p) => p,
        Err(e) => {
            return Contradiction::degraded("XV-06", view_a, view_b, format!("cgroup.procs: {e}"))
        }
    };

    let mut missing: Vec<u32> = cgroup
        .difference(&first)
        .copied()
        .filter(|p| pid_alive(*p))
        .collect();
    if !missing.is_empty() {
        // Re-check against a second snapshot and current liveness.
        let second = proc_pids().unwrap_or_default();
        missing.retain(|p| !second.contains(p) && pid_alive(*p));
    }

    if missing.is_empty() {
        Contradiction::clean("XV-06", view_a, view_b)
    } else {
        Contradiction::found(
            "XV-06",
            view_a,
            view_b,
            missing.iter().map(|p| format!("pid {p}")).collect(),
            Confidence::Partial,
            Severity::High,
            "PID alive and in a cgroup but absent from /proc after double confirmation",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirent(name: &[u8]) -> Vec<u8> {
        let reclen = 19 + name.len() + 1;
        let mut out = vec![0u8; reclen];
        out[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        out[19..19 + name.len()].copy_from_slice(name);
        out
    }

    #[test]
    fn proc_enumeration_works_here() {
        let pids = proc_pids().expect("read /proc");
        assert!(pids.contains(&std::process::id()));
    }

    #[test]
    fn self_is_alive() {
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(0));
        assert!(!pid_alive(u32::MAX));
    }

    #[test]
    fn parse_dirents_rejects_malformed_records() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&dirent(b"123"));
        // reclen shorter than the fixed header: must stop, not panic.
        let mut short = vec![0u8; 19];
        short[16..18].copy_from_slice(&10u16.to_le_bytes());
        buf.extend_from_slice(&short);
        // Anything after the malformed record is not trusted.
        buf.extend_from_slice(&dirent(b"456"));

        let mut pids = BTreeSet::new();
        parse_dirents(&buf, &mut pids);
        assert_eq!(pids, BTreeSet::from([123]));
    }

    #[test]
    fn parse_dirents_handles_truncation_and_non_utf8() {
        // Truncated final record.
        let mut buf = dirent(b"789");
        buf.truncate(buf.len() - 1);
        let mut pids = BTreeSet::new();
        parse_dirents(&buf, &mut pids);
        assert!(pids.is_empty());

        // Non-UTF-8 name and a name without a NUL terminator.
        let bad = dirent(&[0xff, 0xfe]);
        let mut pids = BTreeSet::new();
        parse_dirents(&bad, &mut pids);
        assert!(pids.is_empty());

        let mut no_nul = vec![0u8; 19 + 3];
        no_nul[16..18].copy_from_slice(&22u16.to_le_bytes());
        no_nul[19..22].copy_from_slice(b"321");
        let mut pids = BTreeSet::new();
        parse_dirents(&no_nul, &mut pids);
        assert_eq!(pids, BTreeSet::from([321]));
    }
}
