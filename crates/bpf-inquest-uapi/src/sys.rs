//! Thin wrappers over the raw syscalls used by the scanner.

use std::io;
use std::os::raw::{c_long, c_void};

#[cfg(target_arch = "x86_64")]
pub const SYS_BPF: c_long = 321;
#[cfg(target_arch = "aarch64")]
pub const SYS_BPF: c_long = 280;

#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: c_long = 217;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: c_long = 61;

extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
}

/// Issue one `bpf()` syscall with a typed attribute struct.
///
/// `T` must be a `#[repr(C)]` image of the matching `union bpf_attr`
/// member; the kernel copies exactly `size_of::<T>()` bytes.
pub fn bpf_io<T>(cmd: u32, attr: &mut T) -> io::Result<c_long> {
    let size = std::mem::size_of::<T>() as u32;
    loop {
        // SAFETY: libc's variadic trampoline is called with the BPF syscall
        // number and a pointer to a live, properly aligned `T`; the kernel
        // only reads or writes that object during the call.
        let ret = unsafe { syscall(SYS_BPF, cmd as c_long, attr as *mut T, size as c_long) };
        if ret >= 0 {
            return Ok(ret);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Like [`bpf_io`] but discards the (usually zero) return value.
pub fn bpf<T>(cmd: u32, attr: &mut T) -> io::Result<()> {
    bpf_io(cmd, attr).map(|_| ())
}

/// Translate a sysctl name (`kernel.kptr_restrict`) into its procfs path
/// (`/proc/sys/kernel/kptr_restrict`).
pub fn sysctl_path(name: &str) -> String {
    format!("/proc/sys/{}", name.replace('.', "/"))
}

/// Read a sysctl value, or `None` when absent/unreadable.
///
/// Unreadable is not disabled: several BPF sysctls are mode 0600, so an
/// unprivileged probe gets `EACCES`. Callers treat `None` as unknown.
pub fn sysctl(name: &str) -> Option<String> {
    std::fs::read_to_string(sysctl_path(name))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Raw `getdents64`, bypassing libc's directory iterator.
pub fn getdents64(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: the caller passes an open directory descriptor and a
        // buffer that is valid for writes of `buf.len()` bytes for the
        // duration of the call.
        let ret = unsafe {
            syscall(
                SYS_GETDENTS64,
                fd as c_long,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as c_long,
            )
        };
        if ret >= 0 {
            return Ok(ret as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

pub fn is_enoent(e: &io::Error) -> bool {
    e.raw_os_error() == Some(2)
}

pub fn is_eperm(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(1) | Some(13))
}

pub fn is_einval(e: &io::Error) -> bool {
    e.raw_os_error() == Some(22)
}

pub fn is_enospc(e: &io::Error) -> bool {
    e.raw_os_error() == Some(28)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_names_map_to_procfs_paths() {
        assert_eq!(
            sysctl_path("kernel.kptr_restrict"),
            "/proc/sys/kernel/kptr_restrict"
        );
        assert_eq!(
            sysctl_path("net.core.bpf_jit_kallsyms"),
            "/proc/sys/net/core/bpf_jit_kallsyms"
        );
        assert_eq!(sysctl_path("kernel"), "/proc/sys/kernel");
    }
}
