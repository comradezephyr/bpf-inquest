//! XV-07: TCP socket visibility, `NETLINK_INET_DIAG` vs `/proc/net/tcp`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use bpf_inquest_core::finding::{Confidence, Contradiction, Severity};

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const NETLINK_INET_DIAG: i32 = 4;
const IPPROTO_TCP: i32 = 6;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_HDRLEN: usize = 16;
const INET_DIAG_MSG_LEN: usize = 72;
const INODE_OFF: usize = 68;

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const u8, len: u32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
}

#[repr(C)]
#[derive(Default)]
struct SockAddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

/// Inodes of TCP sockets as seen through `NETLINK_INET_DIAG`.
pub fn tcp_inodes_diag() -> io::Result<BTreeSet<u64>> {
    let mut out = BTreeSet::new();
    for family in [AF_INET, AF_INET6] {
        out.extend(diag_dump(family, IPPROTO_TCP)?);
    }
    Ok(out)
}

fn diag_dump(family: i32, protocol: i32) -> io::Result<BTreeSet<u64>> {
    // SAFETY: plain libc socket creation; the returned fd is checked below.
    let raw = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_INET_DIAG) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, owned descriptor returned by socket().
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let addr = SockAddrNl {
        family: AF_NETLINK as u16,
        ..Default::default()
    };
    // SAFETY: `addr` is a live, properly aligned sockaddr_nl and the length
    // matches its layout.
    let ret = unsafe {
        bind(
            fd.as_raw_fd(),
            &addr as *const SockAddrNl as *const u8,
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    // nlmsghdr (16) + inet_diag_req_v2 (56).
    let mut msg = [0u8; 72];
    msg[0..4].copy_from_slice(&72u32.to_le_bytes());
    msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_le_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_le_bytes());
    msg[8..12].copy_from_slice(&1u32.to_le_bytes());
    msg[16] = family as u8;
    msg[17] = protocol as u8;
    msg[20..24].copy_from_slice(&u32::MAX.to_le_bytes());

    loop {
        // SAFETY: the buffer points at `msg.len()` initialized bytes and the
        // descriptor is an open netlink socket.
        let sent = unsafe { send(fd.as_raw_fd(), msg.as_ptr(), msg.len(), 0) };
        if sent >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }

    let mut out = BTreeSet::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: the buffer is valid for writes of buf.len() bytes and the
        // descriptor is the open netlink socket.
        let n = unsafe { recv(fd.as_raw_fd(), buf.as_mut_ptr(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        let (done, errno) = parse_diag_messages(&buf[..n as usize], &mut out);
        if let Some(errno) = errno {
            return Err(io::Error::from_raw_os_error(-errno));
        }
        if done {
            break;
        }
    }
    Ok(out)
}

/// Parse a netlink datagram of `SOCK_DIAG_BY_FAMILY` replies.
///
/// Returns `(done, error)`: `done` on `NLMSG_DONE` or `NLMSG_ERROR`, and the
/// kernel errno (negative) when one was reported. Stops at the first
/// structurally invalid message instead of trusting the remainder.
fn parse_diag_messages(buf: &[u8], out: &mut BTreeSet<u64>) -> (bool, Option<i32>) {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let ty = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        if ty == NLMSG_DONE {
            return (true, None);
        }
        if ty == NLMSG_ERROR {
            if len < NLMSG_HDRLEN + 4 {
                break;
            }
            let errno =
                i32::from_le_bytes([buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]]);
            return (true, if errno != 0 { Some(errno) } else { None });
        }
        if ty == SOCK_DIAG_BY_FAMILY && len >= NLMSG_HDRLEN + INET_DIAG_MSG_LEN {
            let p = off + NLMSG_HDRLEN;
            let inode = u32::from_le_bytes([
                buf[p + INODE_OFF],
                buf[p + INODE_OFF + 1],
                buf[p + INODE_OFF + 2],
                buf[p + INODE_OFF + 3],
            ]) as u64;
            if inode != 0 {
                out.insert(inode);
            }
        }
        off += (len + 3) & !3; // NLMSG_ALIGN
    }
    (false, None)
}

/// Parse the inode column of `/proc/net/tcp` or `tcp6`.
pub fn parse_proc_net_tcp(text: &str) -> BTreeSet<u64> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(9))
        .filter_map(|s| s.parse::<u64>().ok())
        .filter(|i| *i != 0)
        .collect()
}

/// TCP inodes from `/proc/self/net/tcp{,6}` (same netns as this process).
pub fn tcp_inodes_proc() -> io::Result<BTreeSet<u64>> {
    let mut out = BTreeSet::new();
    let mut any = false;
    for path in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            any = true;
            out.extend(parse_proc_net_tcp(&text));
        }
    }
    if any {
        Ok(out)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "/proc/net/tcp unreadable",
        ))
    }
}

/// Socket inodes held by live process fds, mapped to owning PIDs.
pub fn socket_owners() -> BTreeMap<u64, BTreeSet<u32>> {
    let mut out: BTreeMap<u64, BTreeSet<u32>> = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let s = link.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(ino) = num.parse::<u64>() {
                        out.entry(ino).or_default().insert(pid);
                    }
                }
            }
        }
    }
    out
}

pub fn xv07() -> Contradiction {
    let view_a = "NETLINK_INET_DIAG (SOCK_DIAG_BY_FAMILY)";
    let view_b = "/proc/self/net/tcp{,6}";
    let proc1 = match tcp_inodes_proc() {
        Ok(v) => v,
        Err(e) => return Contradiction::degraded("XV-07", view_a, view_b, format!("{e}")),
    };
    let diag1 = match tcp_inodes_diag() {
        Ok(v) => v,
        Err(e) => return Contradiction::degraded("XV-07", view_a, view_b, format!("netlink: {e}")),
    };

    let diff: BTreeSet<u64> = proc1.symmetric_difference(&diag1).copied().collect();
    if diff.is_empty() {
        return Contradiction::clean("XV-07", view_a, view_b);
    }

    // Double-pass confirmation: only keep disagreements that persist.
    let proc2 = tcp_inodes_proc().unwrap_or_default();
    let diag2 = tcp_inodes_diag().unwrap_or_default();
    let owners = socket_owners();
    let mut missing = Vec::new();
    for ino in diff {
        if proc2.contains(&ino) != diag2.contains(&ino) {
            let side = if diag2.contains(&ino) {
                "visible via NETLINK_INET_DIAG only"
            } else {
                "visible via /proc/net/tcp only"
            };
            let who = owners
                .get(&ino)
                .map(|pids| {
                    format!(
                        " (held by pid {})",
                        pids.iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
                .unwrap_or_default();
            missing.push(format!("socket inode {ino}: {side}{who}"));
        }
    }

    if missing.is_empty() {
        Contradiction::clean("XV-07", view_a, view_b)
    } else {
        Contradiction::found(
            "XV-07",
            view_a,
            view_b,
            missing,
            Confidence::Partial,
            Severity::High,
            "the two TCP views disagree after double confirmation (possible view tampering)",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_inode_column() {
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:01BB 0100007F:8000 01 00000000:00000000 00:00000000 00000000  1000        0 77777 1 0000000000000000 20 4 30 10 -1
";
        let inodes = parse_proc_net_tcp(text);
        assert_eq!(inodes, BTreeSet::from([12345u64, 77777]));
    }

    #[test]
    fn diag_parser_guards_malformed_messages() {
        let mut inodes = BTreeSet::new();
        assert_eq!(parse_diag_messages(&[], &mut inodes), (false, None));

        // nlmsg_len = 0
        let buf = vec![0u8; NLMSG_HDRLEN];
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (false, None));

        // nlmsg_len < header
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (false, None));

        // nlmsg_len > remaining
        buf[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (false, None));

        // Valid SOCK_DIAG reply carrying inode 4242.
        let len = NLMSG_HDRLEN + INET_DIAG_MSG_LEN;
        let mut buf = vec![0u8; len];
        buf[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_le_bytes());
        buf[NLMSG_HDRLEN + INODE_OFF..NLMSG_HDRLEN + INODE_OFF + 4]
            .copy_from_slice(&4242u32.to_le_bytes());
        let mut inodes = BTreeSet::new();
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (false, None));
        assert_eq!(inodes, BTreeSet::from([4242u64]));

        // NLMSG_DONE terminates.
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&NLMSG_DONE.to_le_bytes());
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (true, None));

        // NLMSG_ERROR surfaces the kernel errno.
        let mut buf = vec![0u8; NLMSG_HDRLEN + 4];
        buf[0..4].copy_from_slice(&((NLMSG_HDRLEN + 4) as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&NLMSG_ERROR.to_le_bytes());
        buf[16..20].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (true, Some(-1)));

        // Truncated NLMSG_ERROR must not read past the buffer.
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&NLMSG_ERROR.to_le_bytes());
        assert_eq!(parse_diag_messages(&buf, &mut inodes), (false, None));
    }

    #[test]
    fn diag_and_proc_are_readable_or_cleanly_degraded() {
        // Netlink may be restricted; the check must return a typed result.
        let c = xv07();
        assert!(!c.id.is_empty());
    }
}
