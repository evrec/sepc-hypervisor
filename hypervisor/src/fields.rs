//! What SEPC knows about the contents of a hardware VMCS, and which fields VMCS shadowing covers.
//!
//! Pure logic, so the tests run on any PC: `rustc --edition 2021 --test src/fields.rs -o t.exe`, then `t.exe`.

/// Two bits of width, two of type, six of index: every field SEPC uses.
pub const SLOTS: usize = 1024;

/// Place of a field in a dense table, or None for the high half of a 64-bit field and for unknown ones.
pub fn slot(enc: u32) -> Option<usize> {
    let index = (enc >> 1) & 0x1FF;
    if enc & !0x6FFF != 0 || enc & 1 != 0 || index >= 64 {
        return None;
    }
    Some((((enc >> 13) & 3) << 8 | ((enc >> 10) & 3) << 6 | index) as usize)
}

/// The field at a place of that table.
pub fn field(slot: usize) -> u32 {
    let s = slot as u32;
    (s >> 8 & 3) << 13 | (s >> 6 & 3) << 10 | (s & 63) << 1
}

/// Last value known to be in each field of one VMCS. Writing a field that already holds the value is
/// useless, and most fields do not change from one exit to the next.
pub struct Known {
    val: [u64; SLOTS],
    set: [u64; SLOTS / 64],
}

impl Known {
    pub const fn new() -> Self {
        Known { val: [0; SLOTS], set: [0; SLOTS / 64] }
    }

    /// Nothing is known any more: every field is written again.
    pub fn forget(&mut self) {
        self.set = [0; SLOTS / 64];
    }

    pub fn holds(&self, enc: u32, v: u64) -> bool {
        slot(enc).is_some_and(|i| self.set[i / 64] >> (i % 64) & 1 != 0 && self.val[i] == v)
    }

    pub fn note(&mut self, enc: u32, v: u64) {
        if let Some(i) = slot(enc) {
            self.val[i] = v;
            self.set[i / 64] |= 1 << (i % 64);
        }
    }

    pub fn drop_field(&mut self, enc: u32) {
        if let Some(i) = slot(enc) {
            self.set[i / 64] &= !(1 << (i % 64));
        }
    }
}

/// Exit information: L1 reads it without an exit. A VMWRITE to it still exits, and fails.
pub const SHADOW_READ: [u32; 10] = [
    0x4402, // exit reason
    0x6400, // exit qualification
    0x4404, // exit interruption information
    0x4406, // exit interruption error code
    0x4408, // IDT-vectoring information
    0x440A, // IDT-vectoring error code
    0x440C, // instruction length
    0x440E, // instruction information
    0x640A, // guest linear address
    0x2400, // guest physical address
];

/// Fields L1 both reads and writes without an exit.
pub const SHADOW_WRITE: [u32; 21] = [
    0x681E, // guest RIP
    0x681C, // guest RSP
    0x6820, // guest RFLAGS
    0x6800, // guest CR0
    0x6802, // guest CR3
    0x6804, // guest CR4
    0x4816, // guest CS access rights
    0x4818, // guest SS access rights
    0x0802, // guest CS selector
    0x4824, // guest interruptibility
    0x4826, // guest activity
    0x4002, // primary processor-based controls
    0x4004, // exception bitmap
    0x4016, // entry interruption information
    0x4018, // entry exception error code
    0x401A, // entry instruction length
    0x401C, // TPR threshold
    0x6000, // CR0 mask
    0x6004, // CR0 read shadow
    0x6006, // CR4 read shadow
    0x6C14, // host RSP
];

/// VMREAD and VMWRITE bitmaps: a 1 bit means that the access exits.
pub fn bitmaps(read: &mut [u8; 4096], write: &mut [u8; 4096]) {
    read.fill(0xFF);
    write.fill(0xFF);
    for &f in SHADOW_READ.iter().chain(&SHADOW_WRITE) {
        read[f as usize / 8] &= !(1 << (f % 8));
    }
    for &f in &SHADOW_WRITE {
        write[f as usize / 8] &= !(1 << (f % 8));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_distinct_and_reversible() {
        let mut seen = [false; SLOTS];
        for enc in 0..0x8000u32 {
            if let Some(i) = slot(enc) {
                assert!(!seen[i], "{enc:#x}");
                seen[i] = true;
                assert_eq!(field(i), enc);
            }
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(slot(0x2005), None);
        assert_eq!(slot(0x8000), None);
    }

    #[test]
    fn known_values() {
        let mut k = Known::new();
        assert!(!k.holds(0x681E, 0));
        k.note(0x681E, 7);
        assert!(k.holds(0x681E, 7) && !k.holds(0x681E, 8) && !k.holds(0x681C, 7));
        k.drop_field(0x681E);
        assert!(!k.holds(0x681E, 7));
        k.note(0x681E, 7);
        k.forget();
        assert!(!k.holds(0x681E, 7));
        k.note(0x2005, 1);
        assert!(!k.holds(0x2005, 1));
    }

    #[test]
    fn bitmaps_let_only_the_listed_fields_through() {
        let (mut r, mut w) = ([0u8; 4096], [0u8; 4096]);
        bitmaps(&mut r, &mut w);
        for f in 0..0x8000u32 {
            let passes = |b: &[u8; 4096]| b[f as usize / 8] >> (f % 8) & 1 == 0;
            assert_eq!(passes(&r), SHADOW_READ.contains(&f) || SHADOW_WRITE.contains(&f), "{f:#x}");
            assert_eq!(passes(&w), SHADOW_WRITE.contains(&f), "{f:#x}");
        }
    }

    #[test]
    fn read_only_fields_are_the_exit_information() {
        assert!(SHADOW_READ.iter().all(|f| f >> 10 & 3 == 1 && slot(*f).is_some()));
        assert!(SHADOW_WRITE.iter().all(|f| f >> 10 & 3 != 1 && slot(*f).is_some()));
    }
}
