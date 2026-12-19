//! Minimal pure-Rust BTF parser.
//!
//! Only the type directory and string table are retained; kind-specific
//! payloads are validated (for size) but skipped. That is enough to map
//! `attach_btf_id` / kfunc BTF ids back to function names.

#[derive(Debug, PartialEq, Eq)]
pub enum BtfError {
    TooShort,
    BadMagic(u16),
    UnsupportedVersion(u8),
    BadSection(&'static str),
    TruncatedType(u32),
}

pub const BTF_MAGIC: u16 = 0xeb9f;

pub const BTF_KIND_UNKN: u8 = 0;
pub const BTF_KIND_INT: u8 = 1;
pub const BTF_KIND_PTR: u8 = 2;
pub const BTF_KIND_ARRAY: u8 = 3;
pub const BTF_KIND_STRUCT: u8 = 4;
pub const BTF_KIND_UNION: u8 = 5;
pub const BTF_KIND_ENUM: u8 = 6;
pub const BTF_KIND_FWD: u8 = 7;
pub const BTF_KIND_TYPEDEF: u8 = 8;
pub const BTF_KIND_VOLATILE: u8 = 9;
pub const BTF_KIND_CONST: u8 = 10;
pub const BTF_KIND_RESTRICT: u8 = 11;
pub const BTF_KIND_FUNC: u8 = 12;
pub const BTF_KIND_FUNC_PROTO: u8 = 13;
pub const BTF_KIND_VAR: u8 = 14;
pub const BTF_KIND_DATASEC: u8 = 15;
pub const BTF_KIND_FLOAT: u8 = 16;
pub const BTF_KIND_DECL_TAG: u8 = 17;
pub const BTF_KIND_TYPE_TAG: u8 = 18;
pub const BTF_KIND_ENUM64: u8 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtfType {
    pub id: u32,
    pub kind: u8,
    pub name_off: u32,
    pub vlen: u16,
    pub kind_flag: bool,
    /// `size` for INT/STRUCT/ENUM/..., `type` for PTR/TYPEDEF/FUNC/...
    pub size_or_type: u32,
}

#[derive(Debug, Default)]
pub struct Btf {
    strings: Vec<u8>,
    types: Vec<BtfType>,
}

impl Btf {
    pub fn parse(data: &[u8]) -> Result<Self, BtfError> {
        if data.len() < 24 {
            return Err(BtfError::TooShort);
        }
        let magic = u16::from_le_bytes([data[0], data[1]]);
        if magic != BTF_MAGIC {
            return Err(BtfError::BadMagic(magic));
        }
        let version = data[2];
        if version != 1 {
            return Err(BtfError::UnsupportedVersion(version));
        }
        let hdr_len = read_u32(data, 4).ok_or(BtfError::BadSection("header"))? as usize;
        let type_off = read_u32(data, 8).ok_or(BtfError::BadSection("header"))? as usize;
        let type_len = read_u32(data, 12).ok_or(BtfError::BadSection("header"))? as usize;
        let str_off = read_u32(data, 16).ok_or(BtfError::BadSection("header"))? as usize;
        let str_len = read_u32(data, 20).ok_or(BtfError::BadSection("header"))? as usize;

        let type_start = hdr_len
            .checked_add(type_off)
            .ok_or(BtfError::BadSection("type"))?;
        let type_end = type_start
            .checked_add(type_len)
            .ok_or(BtfError::BadSection("type"))?;
        let str_start = hdr_len
            .checked_add(str_off)
            .ok_or(BtfError::BadSection("str"))?;
        let str_end = str_start
            .checked_add(str_len)
            .ok_or(BtfError::BadSection("str"))?;
        if type_end > data.len() || str_end > data.len() {
            return Err(BtfError::BadSection("bounds"));
        }

        let strings = data[str_start..str_end].to_vec();
        let mut types = Vec::new();
        let mut pos = type_start;
        let mut id = 1u32;
        while pos < type_end {
            if pos + 12 > type_end {
                return Err(BtfError::TruncatedType(id));
            }
            let name_off = read_u32(data, pos).ok_or(BtfError::TruncatedType(id))?;
            let info = read_u32(data, pos + 4).ok_or(BtfError::TruncatedType(id))?;
            let size_or_type = read_u32(data, pos + 8).ok_or(BtfError::TruncatedType(id))?;
            let vlen = (info & 0xffff) as u16;
            let kind = ((info >> 24) & 0x1f) as u8;
            let kind_flag = info >> 31 != 0;

            // vlen is u16, so vlen * 12 cannot overflow usize.
            let extra = match kind {
                BTF_KIND_INT => 4,
                BTF_KIND_ARRAY => 12,
                BTF_KIND_STRUCT | BTF_KIND_UNION => vlen as usize * 12,
                BTF_KIND_ENUM => vlen as usize * 8,
                BTF_KIND_FUNC_PROTO => vlen as usize * 8,
                BTF_KIND_VAR => 4,
                BTF_KIND_DATASEC => vlen as usize * 12,
                BTF_KIND_DECL_TAG => 4,
                BTF_KIND_ENUM64 => vlen as usize * 12,
                _ => 0,
            };
            let record_len = 12usize
                .checked_add(extra)
                .ok_or(BtfError::BadSection("type length"))?;
            if pos
                .checked_add(record_len)
                .map(|end| end > type_end)
                .unwrap_or(true)
            {
                return Err(BtfError::TruncatedType(id));
            }
            types.push(BtfType {
                id,
                kind,
                name_off,
                vlen,
                kind_flag,
                size_or_type,
            });
            pos += record_len;
            id += 1;
        }

        Ok(Self { strings, types })
    }

    pub fn type_count(&self) -> usize {
        self.types.len()
    }

    pub fn type_by_id(&self, id: u32) -> Option<&BtfType> {
        if id == 0 {
            return None;
        }
        self.types.get(id as usize - 1)
    }

    pub fn name(&self, t: &BtfType) -> &str {
        string_at(&self.strings, t.name_off)
    }

    /// Name of a `BTF_KIND_FUNC` type, as referenced by `attach_btf_id`.
    pub fn func_name(&self, id: u32) -> Option<&str> {
        let t = self.type_by_id(id)?;
        (t.kind == BTF_KIND_FUNC).then(|| self.name(t))
    }

    pub fn find_by_name(&self, name: &str) -> Vec<&BtfType> {
        self.types.iter().filter(|t| self.name(t) == name).collect()
    }
}

fn string_at(strings: &[u8], off: u32) -> &str {
    let off = off as usize;
    if off >= strings.len() {
        return "";
    }
    let rest = &strings[off..];
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).unwrap_or("")
}

/// Little-endian u32 at `off`, or `None` when the slice is too short.
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        BTF_KIND_INT => "INT",
        BTF_KIND_PTR => "PTR",
        BTF_KIND_ARRAY => "ARRAY",
        BTF_KIND_STRUCT => "STRUCT",
        BTF_KIND_UNION => "UNION",
        BTF_KIND_ENUM => "ENUM",
        BTF_KIND_FWD => "FWD",
        BTF_KIND_TYPEDEF => "TYPEDEF",
        BTF_KIND_VOLATILE => "VOLATILE",
        BTF_KIND_CONST => "CONST",
        BTF_KIND_RESTRICT => "RESTRICT",
        BTF_KIND_FUNC => "FUNC",
        BTF_KIND_FUNC_PROTO => "FUNC_PROTO",
        BTF_KIND_VAR => "VAR",
        BTF_KIND_DATASEC => "DATASEC",
        BTF_KIND_FLOAT => "FLOAT",
        BTF_KIND_DECL_TAG => "DECL_TAG",
        BTF_KIND_TYPE_TAG => "TYPE_TAG",
        BTF_KIND_ENUM64 => "ENUM64",
        _ => "UNKN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny BTF blob: one INT, one FUNC_PROTO, one FUNC.
    fn tiny_btf() -> Vec<u8> {
        let strings = b"int\0proto\0my_func\0";
        let mut types = Vec::new();
        // INT "int": name_off 0, info kind=INT vlen=0, size=4, extra: encoding|bits
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&((BTF_KIND_INT as u32) << 24).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&0x20u32.to_le_bytes()); // signed, 32 bits
                                                         // FUNC_PROTO "proto": vlen=0, return type 1
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&((BTF_KIND_FUNC_PROTO as u32) << 24).to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        // FUNC "my_func": type=proto id 2
        types.extend_from_slice(&10u32.to_le_bytes());
        types.extend_from_slice(&((BTF_KIND_FUNC as u32) << 24).to_le_bytes());
        types.extend_from_slice(&2u32.to_le_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        out.push(1); // version
        out.push(0); // flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off (after types)
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // str_len
        out.extend_from_slice(&types);
        out.extend_from_slice(strings);
        out
    }

    #[test]
    fn parses_minimal_btf() {
        let b = Btf::parse(&tiny_btf()).unwrap();
        assert_eq!(b.type_count(), 3);
        assert_eq!(b.func_name(3), Some("my_func"));
        assert_eq!(b.func_name(1), None);
        assert_eq!(b.type_by_id(0), None);
        assert_eq!(b.find_by_name("my_func").len(), 1);
    }

    #[test]
    fn rejects_bad_magic_and_truncation() {
        let mut blob = tiny_btf();
        blob[0] = 0;
        assert!(matches!(Btf::parse(&blob), Err(BtfError::BadMagic(_))));
        assert!(matches!(Btf::parse(&[0u8; 4]), Err(BtfError::TooShort)));
        let truncated = &tiny_btf()[..30];
        assert!(matches!(
            Btf::parse(truncated),
            Err(BtfError::BadSection(_))
        ));
    }

    #[test]
    fn parse_never_panics_on_random_input() {
        let mut state = 0xdead_beef_0bad_f00du64;
        for len in 0..512usize {
            let mut buf = vec![0u8; len];
            for b in buf.iter_mut() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 33) as u8;
            }
            let _ = Btf::parse(&buf);
        }
    }

    #[test]
    fn rejects_overflowing_offsets_and_huge_vlen() {
        // type_off near u32::MAX: hdr_len + type_off must be a checked add.
        let mut blob = tiny_btf();
        blob[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(Btf::parse(&blob), Err(BtfError::BadSection(_))));

        // A STRUCT with vlen = 0xffff and no member payload: the parser must
        // stop with a typed error once the type section runs out.
        let strings = b"s\0";
        let mut types = Vec::new();
        types.extend_from_slice(&0u32.to_le_bytes()); // name_off
        types.extend_from_slice(&(((BTF_KIND_STRUCT as u32) << 24) | 0xffff).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        out.push(1);
        out.push(0);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&types);
        out.extend_from_slice(strings);
        // The single struct claims 0xffff members but carries no payload:
        // the parser rejects the record as truncated instead of accepting it.
        assert!(matches!(Btf::parse(&out), Err(BtfError::TruncatedType(1))));
    }

    #[test]
    fn unterminated_string_table_is_lossy_not_fatal() {
        let mut blob = tiny_btf();
        // Drop the final NUL of "my_func\0" and shrink the declared string
        // length to match, so the table is well-formed but unterminated.
        blob.pop();
        let str_len = u32::from_le_bytes(blob[20..24].try_into().unwrap());
        blob[20..24].copy_from_slice(&(str_len - 1).to_le_bytes());
        let b = Btf::parse(&blob).unwrap();
        assert_eq!(b.func_name(3), Some("my_func"));
    }
}
