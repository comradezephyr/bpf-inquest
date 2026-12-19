//! Strict 8/16-byte eBPF instruction stream decoder.
//!
//! `LD_IMM64` occupies two 8-byte slots; failing to consume the second
//! slot desynchronizes everything after it, so that invariant is enforced
//! structurally (the decoder returns whole `Insn`s, never raw slots).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Slot index of the first 8-byte half.
    pub pc: usize,
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
    /// For `LD_IMM64`: the full 64-bit immediate.
    pub wide_imm: Option<u64>,
    /// 1, or 2 for `LD_IMM64`.
    pub slots: u8,
}

// Instruction classes.
pub const BPF_LD: u8 = 0x00;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_ST: u8 = 0x02;
pub const BPF_STX: u8 = 0x03;
pub const BPF_ALU: u8 = 0x04;
pub const BPF_JMP: u8 = 0x05;
pub const BPF_JMP32: u8 = 0x06;
pub const BPF_ALU64: u8 = 0x07;

// Source / size / mode bits.
pub const BPF_IMM: u8 = 0x00;
pub const BPF_MEM: u8 = 0x60;
pub const BPF_DW: u8 = 0x18;

// Jump ops.
pub const BPF_JA: u8 = 0x00;
pub const BPF_CALL: u8 = 0x80;
pub const BPF_EXIT: u8 = 0x90;
pub const BPF_TAIL_CALL: u8 = 0xf0;

// ALU ops.
pub const BPF_MOV: u8 = 0xb0;
pub const BPF_ADD: u8 = 0x00;
pub const BPF_SUB: u8 = 0x10;
pub const BPF_AND: u8 = 0x50;
pub const BPF_OR: u8 = 0x40;
pub const BPF_LSH: u8 = 0x60;
pub const BPF_RSH: u8 = 0x70;

pub const BPF_K: u8 = 0x00;
pub const BPF_X: u8 = 0x08;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Misaligned(usize),
    TruncatedWide { pc: usize },
    BadRegister { pc: usize, reg: u8 },
}

impl Insn {
    #[inline]
    pub fn class(&self) -> u8 {
        self.code & 0x07
    }

    #[inline]
    pub fn op(&self) -> u8 {
        self.code & 0xf0
    }

    #[inline]
    pub fn is_ld_imm64(&self) -> bool {
        self.code == (BPF_LD | BPF_IMM | BPF_DW)
    }

    #[inline]
    pub fn is_call(&self) -> bool {
        self.code == (BPF_JMP | BPF_CALL)
    }

    #[inline]
    pub fn is_exit(&self) -> bool {
        self.code == (BPF_JMP | BPF_EXIT)
    }

    #[inline]
    pub fn is_tail_call(&self) -> bool {
        self.code == (BPF_JMP | BPF_TAIL_CALL)
    }

    #[inline]
    pub fn is_jump(&self) -> bool {
        matches!(self.class(), BPF_JMP | BPF_JMP32) && !self.is_call() && !self.is_exit()
    }

    #[inline]
    pub fn is_cond_jump(&self) -> bool {
        self.is_jump() && self.op() != BPF_JA
    }

    #[inline]
    pub fn is_ja(&self) -> bool {
        self.is_jump() && self.op() == BPF_JA
    }

    #[inline]
    pub fn jump_target(&self) -> usize {
        (self.pc as isize + 1 + self.off as isize).max(0) as usize
    }

    /// Slot index of the next instruction.
    #[inline]
    pub fn next_pc(&self) -> usize {
        self.pc + self.slots as usize
    }
}

/// Decode a blob of `struct bpf_insn` records.
pub fn decode(bytes: &[u8]) -> Result<Vec<Insn>, DecodeError> {
    if !bytes.len().is_multiple_of(8) {
        return Err(DecodeError::Misaligned(bytes.len()));
    }
    let slots = bytes.len() / 8;
    let mut out = Vec::with_capacity(slots);
    let mut i = 0usize;
    while i < slots {
        let b = &bytes[i * 8..i * 8 + 8];
        let code = b[0];
        let regs = b[1];
        let dst = regs & 0x0f;
        let src = regs >> 4;
        if dst > 10 || src > 10 {
            return Err(DecodeError::BadRegister {
                pc: i,
                reg: dst.max(src),
            });
        }
        let off = i16::from_le_bytes([b[2], b[3]]);
        let imm = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        if code == (BPF_LD | BPF_IMM | BPF_DW) {
            if i + 1 >= slots {
                return Err(DecodeError::TruncatedWide { pc: i });
            }
            let b2 = &bytes[(i + 1) * 8..(i + 1) * 8 + 8];
            let imm2 = i32::from_le_bytes([b2[4], b2[5], b2[6], b2[7]]);
            let wide = ((imm2 as u32 as u64) << 32) | (imm as u32 as u64);
            out.push(Insn {
                pc: i,
                code,
                dst,
                src,
                off,
                imm,
                wide_imm: Some(wide),
                slots: 2,
            });
            i += 2;
        } else {
            out.push(Insn {
                pc: i,
                code,
                dst,
                src,
                off,
                imm,
                wide_imm: None,
                slots: 1,
            });
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let regs = (src << 4) | (dst & 0x0f);
        let mut out = [0u8; 8];
        out[0] = code;
        out[1] = regs;
        out[2..4].copy_from_slice(&off.to_le_bytes());
        out[4..8].copy_from_slice(&imm.to_le_bytes());
        out
    }

    fn blob(parts: &[[u8; 8]]) -> Vec<u8> {
        parts.iter().flatten().copied().collect()
    }

    #[test]
    fn decodes_wide_ld_imm64() {
        let hi = raw(0, 0, 0, 0, 0x11223344);
        let lo = raw(BPF_LD | BPF_IMM | BPF_DW, 3, 1, 0, 0x55667788);
        let exit = raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);
        let insns = decode(&blob(&[lo, hi, exit])).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].slots, 2);
        assert_eq!(insns[0].wide_imm, Some(0x11223344_55667788));
        assert_eq!(insns[0].dst, 3);
        assert_eq!(insns[0].src, 1);
        assert_eq!(insns[1].pc, 2);
        assert!(insns[1].is_exit());
        // Slot accounting: 3 raw slots in, 2 decoded instructions out.
        assert_eq!(insns[1].next_pc(), 3);
    }

    #[test]
    fn rejects_truncated_wide_and_misaligned() {
        let lo = raw(BPF_LD | BPF_IMM | BPF_DW, 0, 0, 0, 0);
        assert_eq!(
            decode(&blob(&[lo])).unwrap_err(),
            DecodeError::TruncatedWide { pc: 0 }
        );
        assert_eq!(decode(&[0u8; 7]).unwrap_err(), DecodeError::Misaligned(7));
    }

    #[test]
    fn jump_target_is_pc_plus_one_plus_off() {
        let exit = raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);
        let ja = raw(BPF_JMP | BPF_JA, 0, 0, 1, 0);
        let insns = decode(&blob(&[ja, exit, exit])).unwrap();
        assert_eq!(insns[0].jump_target(), 2);
        assert!(insns[0].is_ja());
        assert!(!insns[0].is_cond_jump());
    }

    #[test]
    fn decode_never_panics_on_random_input() {
        // Deterministic randomized input over many lengths. The
        // decoder must return Ok or a typed error, never panic.
        let mut state = 0x1234_5678_9abc_def0u64;
        for len in 0..512usize {
            let mut buf = vec![0u8; len];
            for b in buf.iter_mut() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 33) as u8;
            }
            let _ = decode(&buf);
        }
    }
}
