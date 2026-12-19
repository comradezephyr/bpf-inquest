//! Object enumeration and metadata retrieval through `bpf()`.

use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::Path;

use crate::sys;
use crate::types::*;

fn owned_fd(ret: i64) -> io::Result<OwnedFd> {
    let fd = i32::try_from(ret).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bpf() returned an out-of-range fd",
        )
    })?;
    // SAFETY: bpf() returned a freshly installed, owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// BPF object IDs are monotonically increasing. A kernel that returns the
/// same (or a lower) ID forever must not trap the iterator in a loop.
fn advance_id(last_id: u32, next: u32) -> io::Result<u32> {
    if next <= last_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "BPF ID iteration did not advance",
        ));
    }
    Ok(next)
}

/// Iterator over BPF object IDs that also yields a live fd for each ID.
///
/// IDs are inherently racy (objects may unload between `GET_NEXT_ID`
/// and `GET_FD_BY_ID`); a raced object is skipped silently, matching the
/// kernel's own `ENOENT` semantics.
pub struct BpfIdIter {
    next_cmd: u32,
    fd_cmd: u32,
    last_id: u32,
    done: bool,
}

impl BpfIdIter {
    fn new(next_cmd: u32, fd_cmd: u32) -> Self {
        Self {
            next_cmd,
            fd_cmd,
            last_id: 0,
            done: false,
        }
    }
}

pub fn prog_iter() -> BpfIdIter {
    BpfIdIter::new(BPF_PROG_GET_NEXT_ID, BPF_PROG_GET_FD_BY_ID)
}

pub fn map_iter() -> BpfIdIter {
    BpfIdIter::new(BPF_MAP_GET_NEXT_ID, BPF_MAP_GET_FD_BY_ID)
}

pub fn link_iter() -> BpfIdIter {
    BpfIdIter::new(BPF_LINK_GET_NEXT_ID, BPF_LINK_GET_FD_BY_ID)
}

pub fn btf_iter() -> BpfIdIter {
    BpfIdIter::new(BPF_BTF_GET_NEXT_ID, BPF_BTF_GET_FD_BY_ID)
}

impl Iterator for BpfIdIter {
    type Item = io::Result<(u32, OwnedFd)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let mut a = AttrGetId {
                start_id: self.last_id,
                ..Default::default()
            };
            if let Err(e) = sys::bpf(self.next_cmd, &mut a) {
                self.done = true;
                return if sys::is_enoent(&e) {
                    None
                } else {
                    Some(Err(e))
                };
            }
            self.last_id = match advance_id(self.last_id, a.next_id) {
                Ok(next) => next,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };

            let mut g = AttrGetId {
                start_id: self.last_id,
                ..Default::default()
            };
            match sys::bpf_io(self.fd_cmd, &mut g) {
                Ok(ret) => return Some(owned_fd(ret).map(|fd| (self.last_id, fd))),
                Err(e) if sys::is_enoent(&e) => continue,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Everything `bpf-inquest` needs from one loaded program.
#[derive(Clone, Debug, Default)]
pub struct ProgDetails {
    pub id: u32,
    pub prog_type: u32,
    pub name: String,
    pub tag: [u8; BPF_TAG_SIZE],
    pub gpl_compatible: bool,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub verified_insns: u32,
    pub attach_btf_id: u32,
    pub attach_btf_obj_id: u32,
    pub btf_id: u32,
    pub map_ids: Vec<u32>,
    pub func_info: Vec<BpfFuncInfo>,
    pub xlated: Vec<u8>,
    pub jited: Vec<u8>,
}

// Hostile-kernel allocation caps.
const MAX_XLATED: u32 = 64 << 20;
const MAX_JITED: u32 = 16 << 20;
const MAX_MAP_IDS: u32 = 1 << 20;
const MAX_FUNC_INFO: u32 = 1 << 16;

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn ptr_or_zero<T>(buf: &mut [T]) -> u64 {
    if buf.is_empty() {
        0
    } else {
        buf.as_mut_ptr() as u64
    }
}

fn check_info_caps(info: &BpfProgInfo) -> io::Result<()> {
    if info.xlated_prog_len > MAX_XLATED
        || info.jited_prog_len > MAX_JITED
        || info.nr_map_ids > MAX_MAP_IDS
        || info.nr_func_info > MAX_FUNC_INFO
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bpf_prog_info sizes exceed sanity caps",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
struct InfoBuffers {
    xlated: Vec<u8>,
    jited: Vec<u8>,
    map_ids: Vec<u32>,
    func_info: Vec<BpfFuncInfo>,
}

impl InfoBuffers {
    fn grow(&mut self, info: &BpfProgInfo) -> io::Result<()> {
        check_info_caps(info)?;
        ensure_len(&mut self.xlated, info.xlated_prog_len as usize);
        ensure_len(&mut self.jited, info.jited_prog_len as usize);
        ensure_len(&mut self.map_ids, info.nr_map_ids as usize);
        ensure_len(&mut self.func_info, info.nr_func_info as usize);
        Ok(())
    }
}

/// Payload fields we requested whose kernel-reported size exceeds the
/// buffer we handed in.
///
/// `bpf_prog_get_info_by_fd()` copies `min_t(u32, kernel_len, ulen)` and
/// still returns success, so a short buffer truncates silently. This
/// must be checked after every successful call.
fn truncated_payloads(info: &BpfProgInfo, bufs: &InfoBuffers, len: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if info.xlated_prog_len as usize > bufs.xlated.len() {
        out.push("xlated_prog_len");
    }
    if info.jited_prog_len as usize > bufs.jited.len() {
        out.push("jited_prog_len");
    }
    // map_ids/func_info are only requested when their field fits in the
    // info_len we pass, so truncation is only meaningful then.
    if len >= 64 && info.nr_map_ids as usize > bufs.map_ids.len() {
        out.push("nr_map_ids");
    }
    if len >= 144 && info.nr_func_info as usize > bufs.func_info.len() {
        out.push("nr_func_info");
    }
    out
}

/// Payload arrays this scanner deliberately does not request. A nonzero
/// count here is not truncation of anything we consume; it is reported as
/// diagnostics if retries are ever exhausted.
fn unrequested_payloads(info: &BpfProgInfo) -> Vec<&'static str> {
    let mut out = Vec::new();
    if info.nr_jited_ksyms > 0 {
        out.push("jited_ksyms");
    }
    if info.nr_jited_func_lens > 0 {
        out.push("jited_func_lens");
    }
    if info.nr_line_info > 0 {
        out.push("line_info");
    }
    if info.nr_jited_line_info > 0 {
        out.push("jited_line_info");
    }
    if info.nr_prog_tags > 0 {
        out.push("prog_tags");
    }
    out
}

/// Fetch `bpf_prog_info` payloads with bounded retries.
///
/// `call` performs one `BPF_OBJ_GET_INFO_BY_FD` for a given `info_len`; it
/// is a parameter so the retry state machine is unit-testable without a
/// kernel. Retries happen on:
/// - `Ok(())` with a returned size larger than the buffer (silent truncation);
/// - `ENOSPC` (the object grew between the size probe and the fetch);
/// - `EINVAL` with shorter `info_len` values for old kernels.
fn fetch_info<F>(
    mut call: F,
    mut base: BpfProgInfo,
    full_len: u32,
    mut bufs: InfoBuffers,
) -> io::Result<(BpfProgInfo, InfoBuffers)>
where
    F: FnMut(&mut BpfProgInfo, u32) -> io::Result<()>,
{
    let mut short_retries = 0u32;
    let mut enospc_retries = 0u32;
    'rounds: loop {
        let mut last_err = None;
        for len in [full_len, 128, 96, 64, 40] {
            let mut info = BpfProgInfo {
                xlated_prog_len: base.xlated_prog_len,
                xlated_prog_insns: ptr_or_zero(&mut bufs.xlated),
                jited_prog_len: base.jited_prog_len,
                jited_prog_insns: ptr_or_zero(&mut bufs.jited),
                ..Default::default()
            };
            if len >= 64 && !bufs.map_ids.is_empty() {
                info.nr_map_ids = base.nr_map_ids;
                info.map_ids = ptr_or_zero(&mut bufs.map_ids);
            }
            if len >= 144 && !bufs.func_info.is_empty() {
                // The kernel validates func_info_rec_size against
                // sizeof(struct bpf_func_info). Request the array only when
                // it matches the record layout we allocated for; otherwise
                // the call would be rejected with EINVAL.
                let rec = if base.func_info_rec_size == 0 {
                    size_of::<BpfFuncInfo>() as u32
                } else {
                    base.func_info_rec_size
                };
                if rec as usize == size_of::<BpfFuncInfo>() {
                    info.nr_func_info = base.nr_func_info;
                    info.func_info_rec_size = rec;
                    info.func_info = ptr_or_zero(&mut bufs.func_info);
                }
            }

            match call(&mut info, len) {
                Ok(()) => {
                    let short = truncated_payloads(&info, &bufs, len);
                    if short.is_empty() {
                        return Ok((info, bufs));
                    }
                    if short_retries >= 2 {
                        let skipped = unrequested_payloads(&info);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "bpf_prog_info still truncated after retries: {short:?}; \
                                 not requested by design: {skipped:?}"
                            ),
                        ));
                    }
                    short_retries += 1;
                    base = info;
                    bufs.grow(&base)?;
                    continue 'rounds;
                }
                Err(e) if sys::is_einval(&e) => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) if sys::is_enospc(&e) && enospc_retries < 2 => {
                    enospc_retries += 1;
                    let mut probe = BpfProgInfo::default();
                    call(&mut probe, full_len)?;
                    base = probe;
                    bufs.grow(&base)?;
                    continue 'rounds;
                }
                Err(e) => return Err(e),
            }
        }
        return Err(last_err.unwrap_or_else(|| io::Error::other("bpf_prog_info fetch failed")));
    }
}

/// Fetch the full metadata record for one program fd.
pub fn prog_info(fd: BorrowedFd) -> io::Result<ProgDetails> {
    let full_len = size_of::<BpfProgInfo>() as u32;

    // Pass 1: discover required buffer sizes (all pointers null).
    let mut base = BpfProgInfo::default();
    let mut attr = AttrInfo {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: full_len,
        info: &mut base as *mut BpfProgInfo as u64,
    };
    sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    check_info_caps(&base)?;

    let bufs = InfoBuffers {
        xlated: vec![0u8; base.xlated_prog_len as usize],
        jited: vec![0u8; base.jited_prog_len as usize],
        map_ids: vec![0u32; base.nr_map_ids as usize],
        func_info: vec![BpfFuncInfo::default(); base.nr_func_info as usize],
    };

    let call = |info: &mut BpfProgInfo, len: u32| {
        let mut a = AttrInfo {
            bpf_fd: fd.as_raw_fd() as u32,
            info_len: len,
            info: info as *mut BpfProgInfo as u64,
        };
        sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a)
    };

    // Pass 2: fetch payloads with short-buffer and race retries.
    let (info, bufs) = fetch_info(call, base, full_len, bufs)?;
    Ok(ProgDetails {
        id: info.id,
        prog_type: info.type_,
        name: cstr(&info.name),
        tag: info.tag,
        gpl_compatible: info.gpl_compatible & 1 != 0,
        load_time: info.load_time,
        created_by_uid: info.created_by_uid,
        verified_insns: info.verified_insns,
        attach_btf_id: info.attach_btf_id,
        attach_btf_obj_id: info.attach_btf_obj_id,
        btf_id: info.btf_id,
        map_ids: bufs.map_ids,
        func_info: bufs.func_info,
        xlated: bufs.xlated,
        jited: bufs.jited,
    })
}

fn ensure_len<T: Clone + Default>(v: &mut Vec<T>, len: usize) {
    if v.len() < len {
        v.resize(len, T::default());
    }
}

pub fn map_info(fd: BorrowedFd) -> io::Result<BpfMapInfo> {
    let mut info = BpfMapInfo::default();
    let mut attr = AttrInfo {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<BpfMapInfo>() as u32,
        info: &mut info as *mut BpfMapInfo as u64,
    };
    sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(info)
}

pub fn link_info(fd: BorrowedFd) -> io::Result<BpfLinkInfo> {
    let mut info = BpfLinkInfo::default();
    let mut attr = AttrInfo {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<BpfLinkInfo>() as u32,
        info: &mut info as *mut BpfLinkInfo as u64,
    };
    sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(info)
}

pub fn btf_info(fd: BorrowedFd) -> io::Result<BpfBtfInfo> {
    let mut info = BpfBtfInfo::default();
    let mut attr = AttrInfo {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<BpfBtfInfo>() as u32,
        info: &mut info as *mut BpfBtfInfo as u64,
    };
    sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(info)
}

/// BTF info including the (module) BTF object name.
pub fn btf_info_named(fd: BorrowedFd) -> io::Result<(BpfBtfInfo, String)> {
    let mut name = [0u8; 64];
    let mut info = BpfBtfInfo {
        name: name.as_mut_ptr() as u64,
        name_len: name.len() as u32,
        ..Default::default()
    };
    let mut attr = AttrInfo {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<BpfBtfInfo>() as u32,
        info: &mut info as *mut BpfBtfInfo as u64,
    };
    sys::bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    let n = (info.name_len as usize).min(name.len());
    Ok((info, cstr(&name[..n])))
}

/// Open a bpffs path through `BPF_OBJ_GET`.
pub fn obj_get(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut attr = AttrObjGet {
        pathname: c.as_ptr() as u64,
        ..Default::default()
    };
    let ret = sys::bpf_io(BPF_OBJ_GET, &mut attr)?;
    owned_fd(ret)
}

/// Fetch a program fd by ID (single-object mode).
pub fn prog_fd_by_id(id: u32) -> io::Result<OwnedFd> {
    let mut a = AttrGetId {
        start_id: id,
        ..Default::default()
    };
    let ret = sys::bpf_io(BPF_PROG_GET_FD_BY_ID, &mut a)?;
    owned_fd(ret)
}

/// Look up the next key in a map; `None` at the end of iteration.
pub fn map_get_next_key(map_fd: BorrowedFd, key: Option<u32>) -> io::Result<Option<u32>> {
    let key_val = key;
    let mut next = 0u32;
    let mut attr = AttrMapElem {
        map_fd: map_fd.as_raw_fd() as u32,
        key: key_val
            .as_ref()
            .map(|k| k as *const u32 as u64)
            .unwrap_or(0),
        value: &mut next as *mut u32 as u64,
        flags: 0,
        ..Default::default()
    };
    match sys::bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) {
        Ok(()) => Ok(Some(next)),
        Err(e) if sys::is_enoent(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Look up a `u32` value (e.g. a prog id in a `PROG_ARRAY`) in a map.
pub fn map_lookup_u32(map_fd: BorrowedFd, key: u32) -> io::Result<u32> {
    let mut value = 0u32;
    let mut attr = AttrMapElem {
        map_fd: map_fd.as_raw_fd() as u32,
        key: &key as *const u32 as u64,
        value: &mut value as *mut u32 as u64,
        flags: 0,
        ..Default::default()
    };
    sys::bpf(BPF_MAP_LOOKUP_ELEM, &mut attr)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulated kernel: reports a larger xlated payload than the buffer
    /// holds on the first successful call; the retry must grow the buffer
    /// and fetch again.
    #[test]
    fn retries_when_ok_reports_larger_payload() {
        let kernel_xlated = 64usize;
        let mut calls = 0usize;
        let mut saw_grown_buffer = false;
        let base = BpfProgInfo {
            xlated_prog_len: 16,
            ..Default::default()
        };
        let bufs = InfoBuffers {
            xlated: vec![0u8; 16],
            ..Default::default()
        };
        let call = |info: &mut BpfProgInfo, _len: u32| -> io::Result<()> {
            calls += 1;
            if info.xlated_prog_insns != 0 && info.xlated_prog_len as usize >= kernel_xlated {
                saw_grown_buffer = true;
            }
            // The kernel always writes back the actual size, even when
            // it could only copy part of it.
            info.xlated_prog_len = kernel_xlated as u32;
            Ok(())
        };
        let (info, bufs) = fetch_info(call, base, size_of::<BpfProgInfo>() as u32, bufs).unwrap();
        assert_eq!(calls, 2, "one truncated call + one retry");
        assert!(saw_grown_buffer, "retry must use the grown buffer");
        assert_eq!(info.xlated_prog_len as usize, kernel_xlated);
        assert_eq!(bufs.xlated.len(), kernel_xlated);
    }

    #[test]
    fn unrequested_payload_counts_are_diagnostics() {
        let info = BpfProgInfo {
            nr_jited_ksyms: 2,
            nr_line_info: 10,
            ..Default::default()
        };
        let bufs = InfoBuffers::default();
        assert!(truncated_payloads(&info, &bufs, size_of::<BpfProgInfo>() as u32).is_empty());
        assert_eq!(
            unrequested_payloads(&info),
            vec!["jited_ksyms", "line_info"]
        );
    }

    #[test]
    fn persistent_truncation_is_a_typed_error() {
        // Hostile/broken kernel that always claims a bigger size.
        let call = |info: &mut BpfProgInfo, _len: u32| -> io::Result<()> {
            info.xlated_prog_len = info.xlated_prog_len.saturating_mul(2).max(1);
            Ok(())
        };
        let base = BpfProgInfo::default();
        let bufs = InfoBuffers::default();
        let err = fetch_info(call, base, size_of::<BpfProgInfo>() as u32, bufs).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn func_info_is_requested_only_with_the_kernel_record_size() {
        let len = size_of::<BpfProgInfo>() as u32;

        // Matching record size: the request carries nr_func_info and the
        // rec size the kernel validated.
        let base = BpfProgInfo {
            nr_func_info: 1,
            func_info_rec_size: 8,
            ..Default::default()
        };
        let bufs = InfoBuffers {
            func_info: vec![BpfFuncInfo::default()],
            ..Default::default()
        };
        let call = |info: &mut BpfProgInfo, _len: u32| -> io::Result<()> {
            assert_eq!(info.nr_func_info, 1);
            assert_eq!(info.func_info_rec_size, 8);
            Ok(())
        };
        fetch_info(call, base, len, bufs).unwrap();

        // Unknown larger record size: do not request the array at all.
        let base = BpfProgInfo {
            nr_func_info: 1,
            func_info_rec_size: 16,
            ..Default::default()
        };
        let bufs = InfoBuffers {
            func_info: vec![BpfFuncInfo::default()],
            ..Default::default()
        };
        let call = |info: &mut BpfProgInfo, _len: u32| -> io::Result<()> {
            assert_eq!(info.nr_func_info, 0);
            assert_eq!(info.func_info_rec_size, 0);
            Ok(())
        };
        fetch_info(call, base, len, bufs).unwrap();
    }

    #[test]
    fn id_iteration_must_advance() {
        assert_eq!(advance_id(0, 1).unwrap(), 1);
        assert_eq!(advance_id(41, 42).unwrap(), 42);
        assert!(advance_id(5, 5).is_err());
        assert!(advance_id(5, 4).is_err());
    }
}
