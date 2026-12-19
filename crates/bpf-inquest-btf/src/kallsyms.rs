//! Streaming `/proc/kallsyms` index.
//!
//! Memory model: every symbol name lives once in a single byte arena;
//! entries are fixed-size `SymEntry` records (16 bytes on x86_64), so a
//! 200k-symbol kernel costs ~3.2 MB of entries plus the arena instead of
//! 200k heap allocations.

use std::fs::File;
use std::io::{self, BufRead, BufReader};

pub const ANCHOR_SYMBOL: &str = "__bpf_call_base";
const BPF_MODULE: &str = "[bpf]";
/// Upper bound on indexed symbols; a malformed or hostile source must not
/// grow the index without limit.
const MAX_SYMBOLS: usize = 8_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymEntry {
    pub addr: u64,
    pub name_off: u32,
    pub name_len: u16,
    pub module_bpf: bool,
}

/// Result of a nearest-symbol lookup.
#[derive(Clone, Copy, Debug)]
pub struct SymHit<'a> {
    pub name: &'a str,
    pub entry: SymEntry,
    /// `true` when the queried address is exactly the symbol start.
    pub exact: bool,
}

#[derive(Debug, Default)]
pub struct Kallsyms {
    arena: Vec<u8>,
    syms: Vec<SymEntry>,
    anchor_addr: Option<u64>,
    bpf_tags: Vec<[u8; 8]>,
    zero_addr_count: u64,
}

impl Kallsyms {
    pub fn load() -> io::Result<Self> {
        let f = File::open("/proc/kallsyms")?;
        Self::parse(BufReader::new(f))
    }

    pub fn parse<R: BufRead>(reader: R) -> io::Result<Self> {
        let mut arena: Vec<u8> = Vec::new();
        let mut syms: Vec<SymEntry> = Vec::new();
        let mut anchor_addr = None;
        let mut bpf_tags: Vec<[u8; 8]> = Vec::new();
        let mut zero_addr_count = 0u64;

        for line in reader.lines() {
            let line = line?;
            let mut it = line.split_whitespace();
            let Some(addr_s) = it.next() else { continue };
            let _ty = it.next();
            let Some(name) = it.next() else { continue };
            let module = it.next();
            let addr = u64::from_str_radix(addr_s, 16).unwrap_or(0);
            if addr == 0 {
                zero_addr_count += 1;
            }
            let module_bpf = module == Some(BPF_MODULE);
            if name == ANCHOR_SYMBOL {
                anchor_addr = Some(addr);
            }
            if module_bpf {
                if let Some(tag) = parse_prog_tag(name) {
                    bpf_tags.push(tag);
                }
            }
            if syms.len() >= MAX_SYMBOLS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "kallsyms symbol cap exceeded",
                ));
            }
            if arena.len() + name.len() > u32::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "kallsyms name arena exceeds u32 offset space",
                ));
            }
            let name_off = arena.len() as u32;
            arena.extend_from_slice(name.as_bytes());
            syms.push(SymEntry {
                addr,
                name_off,
                name_len: name.len().min(u16::MAX as usize) as u16,
                module_bpf,
            });
        }

        syms.sort_unstable_by_key(|s| s.addr);
        bpf_tags.sort_unstable();
        bpf_tags.dedup();

        Ok(Self {
            arena,
            syms,
            anchor_addr,
            bpf_tags,
            zero_addr_count,
        })
    }

    pub fn name(&self, e: &SymEntry) -> &str {
        let start = e.name_off as usize;
        let end = start + e.name_len as usize;
        // Names were inserted verbatim from UTF-8 lines.
        std::str::from_utf8(&self.arena[start..end]).unwrap_or("<non-utf8>")
    }

    /// Address of `__bpf_call_base`, if it is visible.
    pub fn anchor_addr(&self) -> Option<u64> {
        self.anchor_addr.filter(|a| *a != 0)
    }

    /// True when the anchor symbol is missing or its address is hidden.
    ///
    /// This is an *observed* failure, deliberately independent of any
    /// sysctl value: `kptr_restrict=0` does not guarantee visible
    /// addresses (e.g. inside a user namespace).
    pub fn degraded(&self) -> bool {
        self.anchor_addr().is_none()
    }

    pub fn zero_addr_count(&self) -> u64 {
        self.zero_addr_count
    }

    pub fn bpf_tags(&self) -> &[[u8; 8]] {
        &self.bpf_tags
    }

    /// Tag comparison tolerates both byte orders: the kallsyms name is
    /// formatted from the tag as a little-endian `u64`, while
    /// `bpf_prog_info.tag` is the raw byte array.
    pub fn contains_tag(&self, tag: &[u8; 8]) -> bool {
        let mut rev = *tag;
        rev.reverse();
        self.bpf_tags.binary_search(tag).is_ok() || self.bpf_tags.binary_search(&rev).is_ok()
    }

    /// Nearest symbol at or below `addr`.
    pub fn lookup(&self, addr: u64) -> Option<SymHit<'_>> {
        if addr == 0 {
            return None;
        }
        let idx = self.syms.partition_point(|s| s.addr <= addr);
        if idx == 0 {
            return None;
        }
        let entry = self.syms[idx - 1];
        Some(SymHit {
            name: self.name(&entry),
            entry,
            exact: entry.addr == addr,
        })
    }
}

/// Extract the 8-byte program tag from `bpf_prog_<16 hex>_<name>`.
fn parse_prog_tag(name: &str) -> Option<[u8; 8]> {
    let rest = name.strip_prefix("bpf_prog_")?;
    let hex = rest.get(..16)?;
    if rest.as_bytes().get(16) != Some(&b'_') {
        return None;
    }
    let mut tag = [0u8; 8];
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
ffffffff81000000 T _stext
ffffffff81234567 t bpf_prog_0011223344556677_hide_pid [bpf]
ffffffff81234580 t bpf_prog_ffeeddccbbaa9988_kill_it [bpf]
ffffffff82a4b2a0 T __bpf_call_base
ffffffff82a4b300 T bpf_probe_write_user
";

    fn sample() -> Kallsyms {
        Kallsyms::parse(SAMPLE.as_bytes()).unwrap()
    }

    #[test]
    fn parses_and_sorts() {
        let k = sample();
        assert_eq!(k.anchor_addr(), Some(0xffffffff82a4b2a0));
        assert!(!k.degraded());
        assert_eq!(k.zero_addr_count(), 0);
        let hit = k.lookup(0xffffffff82a4b300).unwrap();
        assert!(hit.exact);
        assert_eq!(hit.name, "bpf_probe_write_user");
        let near = k.lookup(0xffffffff82a4b301).unwrap();
        assert!(!near.exact);
        assert_eq!(near.name, "bpf_probe_write_user");
    }

    #[test]
    fn extracts_bpf_tags_both_orders() {
        let k = sample();
        assert_eq!(k.bpf_tags().len(), 2);
        let raw = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        assert!(k.contains_tag(&raw));
        let mut rev = raw;
        rev.reverse();
        assert!(k.contains_tag(&rev));
        assert!(!k.contains_tag(&[9; 8]));
    }

    #[test]
    fn hidden_addresses_degrade_anchor() {
        let text = "0000000000000000 T __bpf_call_base\n0000000000000000 T bpf_x\n";
        let k = Kallsyms::parse(text.as_bytes()).unwrap();
        assert!(k.degraded());
        assert_eq!(k.zero_addr_count(), 2);
        assert!(k.lookup(0).is_none());
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let text = "\
\n
garbage
ffffffff81000000
ffffffff81000001 T
ffffffff81000002 T good_sym
";
        let k = Kallsyms::parse(text.as_bytes()).unwrap();
        assert_eq!(k.syms.len(), 1);
        assert_eq!(k.name(&k.syms[0]), "good_sym");
    }

    #[test]
    fn non_utf8_input_errors_without_panic() {
        let bytes: &[u8] = b"ffffffff81000000 T bad_\xff_name\n";
        assert!(Kallsyms::parse(bytes).is_err());
    }

    #[test]
    fn duplicate_bpf_tags_are_deduplicated() {
        let text = "\
ffffffff81000000 t bpf_prog_0011223344556677_a [bpf]
ffffffff81000010 t bpf_prog_0011223344556677_a [bpf]
ffffffff81000020 t bpf_trampoline_123 [bpf]
";
        let k = Kallsyms::parse(text.as_bytes()).unwrap();
        assert_eq!(k.bpf_tags().len(), 1);
    }
}
