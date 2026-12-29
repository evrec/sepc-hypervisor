pub const EXIT_L2: u8 = 0x80;
pub const REFLECTED: u8 = 0xC0;
pub const HOST_L2: u8 = 0xFE;
pub const ENTRY_L2: u8 = 0xFF;
pub const ENTRY_ACTIVITY: u8 = 0xBE;
pub const ENTRY_CALIBRATED: u8 = 0x7F;
pub const RESUMED_TICK: u8 = 0x7E;
pub const SAMPLE: u8 = 0x60;

pub const fn sample_id(classe_l2: u8, tick: bool, l1: bool) -> u8 {
    SAMPLE | (classe_l2 & 3) | ((tick as u8) << 2) | ((l1 as u8) << 3)
}

const REASON_MAX: u32 = 0x3D;

pub const fn with_reason(base: u8, r: u32) -> u8 {
    base | (if r > REASON_MAX { REASON_MAX } else { r }) as u8
}

pub fn explain(b: u8) -> (Option<u8>, &'static str) {
    match b {
        0 => (None, "cleared by the read-only boot, no cycle since"),
        ENTRY_L2 => (None, "last event: entry into L2, timer never fired in this boot"),
        ENTRY_ACTIVITY => (None, "last event: entry into L2 with activity state other than 0"),
        ENTRY_CALIBRATED => (None, "last event: entry into L2, timer already fired in this boot"),
        RESUMED_TICK => (None, "last event: L2 resumed after a timer tick"),
        0x60..=0x6F => (None, "timed sample: bits 0-1 L2 exit class, bit 2 tick, bit 3 L1 exit"),
        HOST_L2 => (None, "last event: L2 exit reached the host, before the engine"),
        0xC0..=0xFD => (Some(b & 0x3F), "last event: reflection done, before the first L1 exit"),
        0x80..=0xBD => (Some(b & 0x3F), "last event: L2 exit in the engine, before the end of reflection"),
        0xBF => (None, "value that nobody writes"),
        _ => (Some(b), "last event: L1 exit or fail_fast 1..7, in the L1 handler or in the merge"),
    }
}
