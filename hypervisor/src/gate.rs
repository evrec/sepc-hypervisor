const M64: u64 = u64::MAX;

pub const REVISION_MAX: u64 = 0x1000;
pub const MEMTYPE_WB: u64 = 6;

pub struct Pair {
    pub field_enc: u32,
    pub field_true: u32,
    pub c: u64,
}

pub const PAIRS: [Pair; 6] = [
    Pair { field_enc: 0x481, field_true: 0x48D, c: 0x0000_003F_0000_001E },
    Pair { field_enc: 0x482, field_true: 0x48E, c: 0xE7F9_FFFE_A420_65FA },
    Pair { field_enc: 0x483, field_true: 0x48F, c: 0x002B_EFFF_0003_6FFF },
    Pair { field_enc: 0x484, field_true: 0x490, c: 0x0000_D3FF_0000_11FF },
    Pair { field_enc: 0x48B, field_true: 0x48B, c: 0x0000_0026_0000_0000 },
    Pair { field_enc: 0x492, field_true: 0x492, c: 0x0 },
];

pub enum Mode {
    Sub,
    Sup,
}

pub struct Single {
    pub msr: u32,
    pub k: u64,
    pub cpu_mode: Mode,
}

pub const SINGLE: [Single; 5] = [
    Single { msr: 0x486, k: 0x8000_0031, cpu_mode: Mode::Sub },
    Single { msr: 0x487, k: 0x8005_003F, cpu_mode: Mode::Sup },
    Single { msr: 0x488, k: 0x0000_2040, cpu_mode: Mode::Sub },
    Single { msr: 0x489, k: 0x0000_27FF, cpu_mode: Mode::Sup },
    Single { msr: 0x48C, k: 0x0F01_0610_4040, cpu_mode: Mode::Sup },
];

pub enum Outcome {
    Passes,
    Basic { revision: u64, memtype: u64 },
    Pair { field_enc: u32, missing: u64, force: u64 },
    Single { msr: u32, bit: u64 },
}

impl Outcome {
    pub fn passes(&self) -> bool {
        matches!(self, Outcome::Passes)
    }
}

pub fn verdict(l1: &dyn Fn(u32) -> u64) -> Outcome {
    let basic = l1(0x480);
    let revision = (basic >> 32) & 0x1FFF;
    let memtype = (basic >> 50) & 0xF;
    if revision > REVISION_MAX || memtype != MEMTYPE_WB {
        return Outcome::Basic { revision, memtype };
    }
    let usa_true = (basic >> 55) & 1 == 1;
    let mut i = 0;
    while i < PAIRS.len() {
        let pair = &PAIRS[i];
        let idx = if usa_true { pair.field_true } else { pair.field_enc };
        let v = l1(idx);
        let v_lo = v & 0xFFFF_FFFF;
        let v_hi = (v >> 32) & 0xFFFF_FFFF;
        let c_lo = pair.c & 0xFFFF_FFFF;
        let c_hi = (pair.c >> 32) & 0xFFFF_FFFF;
        let missing = c_hi & !v_hi & 0xFFFF_FFFF;
        let force = !c_lo & v_lo & 0xFFFF_FFFF;
        if missing != 0 || force != 0 {
            return Outcome::Pair { field_enc: idx, missing: missing as u64, force: force as u64 };
        }
        i += 1;
    }
    let mut j = 0;
    while j < SINGLE.len() {
        let s = &SINGLE[j];
        let v = l1(s.msr);
        let bit = match s.cpu_mode {
            Mode::Sub => v & !s.k & M64,
            Mode::Sup => s.k & !v & M64,
        };
        if bit != 0 {
            return Outcome::Single { msr: s.msr, bit };
        }
        j += 1;
    }
    Outcome::Passes
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Type {
    BasicRevision,
    BasicMemType,
    PairLo,
    PairHi,
    SingleSub,
    SingleSup,
}

impl Type {
    pub fn label_name(&self) -> &'static str {
        match self {
            Type::BasicRevision => "0x480 revision too high",
            Type::BasicMemType => "0x480 memory type not write-back",
            Type::PairLo => "low half: mandatory bits outside the contract",
            Type::PairHi => "high half: permission required and not offered",
            Type::SingleSub => "single test: bit outside the allowed set",
            Type::SingleSup => "single test: bit required and not offered",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Violation {
    pub msr: u32,
    pub type_no: Type,
    pub contract: u64,
    pub is_seen: u64,
    pub diff: u64,
}

pub const EMPTY: Violation = Violation {
    msr: 0,
    type_no: Type::BasicRevision,
    contract: 0,
    is_seen: 0,
    diff: 0,
};

pub const MAX_VIOLATIONS: usize = 18;

pub fn list(l1: &dyn Fn(u32) -> u64) -> ([Violation; MAX_VIOLATIONS], usize) {
    let mut out = [EMPTY; MAX_VIOLATIONS];
    let mut n = 0usize;
    let put_value = |v: Violation, n: &mut usize, out: &mut [Violation; MAX_VIOLATIONS]| {
        if *n < MAX_VIOLATIONS {
            out[*n] = v;
            *n += 1;
        }
    };

    let basic = l1(0x480);
    let revision = (basic >> 32) & 0x1FFF;
    let memtype = (basic >> 50) & 0xF;
    if revision > REVISION_MAX {
        put_value(
            Violation { msr: 0x480, type_no: Type::BasicRevision, contract: REVISION_MAX, is_seen: revision, diff: revision.saturating_sub(REVISION_MAX) },
            &mut n,
            &mut out,
        );
    }
    if memtype != MEMTYPE_WB {
        put_value(
            Violation { msr: 0x480, type_no: Type::BasicMemType, contract: MEMTYPE_WB, is_seen: memtype, diff: memtype ^ MEMTYPE_WB },
            &mut n,
            &mut out,
        );
    }

    let usa_true = (basic >> 55) & 1 == 1;
    let mut i = 0;
    while i < PAIRS.len() {
        let pair = &PAIRS[i];
        let idx = if usa_true { pair.field_true } else { pair.field_enc };
        let v = l1(idx);
        let v_lo = v & 0xFFFF_FFFF;
        let v_hi = (v >> 32) & 0xFFFF_FFFF;
        let c_lo = pair.c & 0xFFFF_FFFF;
        let c_hi = (pair.c >> 32) & 0xFFFF_FFFF;
        let force = !c_lo & v_lo & 0xFFFF_FFFF;
        let missing = c_hi & !v_hi & 0xFFFF_FFFF;
        if force != 0 {
            put_value(
                Violation { msr: idx, type_no: Type::PairLo, contract: c_lo, is_seen: v_lo, diff: force },
                &mut n,
                &mut out,
            );
        }
        if missing != 0 {
            put_value(
                Violation { msr: idx, type_no: Type::PairHi, contract: c_hi, is_seen: v_hi, diff: missing },
                &mut n,
                &mut out,
            );
        }
        i += 1;
    }

    let mut j = 0;
    while j < SINGLE.len() {
        let s = &SINGLE[j];
        let v = l1(s.msr);
        let (type_no, bit) = match s.cpu_mode {
            Mode::Sub => (Type::SingleSub, v & !s.k & M64),
            Mode::Sup => (Type::SingleSup, s.k & !v & M64),
        };
        if bit != 0 {
            put_value(
                Violation { msr: s.msr, type_no, contract: s.k, is_seen: v, diff: bit },
                &mut n,
                &mut out,
            );
        }
        j += 1;
    }

    (out, n)
}
pub fn field_rejected(e: &Outcome) -> u32 {
    match e {
        Outcome::Passes => 0,
        Outcome::Basic { .. } => 0x480,
        Outcome::Pair { field_enc, .. } => *field_enc,
        Outcome::Single { msr, .. } => *msr,
    }
}
