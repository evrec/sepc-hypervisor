//! What each PCR should contain according to the boot event log. Pure logic, no firmware calls: run
//! the tests with `rustc --edition 2021 --test src/pcr_logic.rs -o t.exe`, then `t.exe`.

/// PCRs that start at zero and only the boot chain and the OS extend.
pub const PCRS: usize = 16;

/// Recorded in the log but not extended.
const EV_NO_ACTION: u32 = 3;

pub type Digest = [u8; 32];

/// Replays the SHA-256 digests of the log, in order.
pub struct Replay {
    pcr: [Digest; PCRS],
    events: [u32; PCRS],
}

impl Replay {
    pub const fn new() -> Self {
        Replay { pcr: [[0; 32]; PCRS], events: [0; PCRS] }
    }

    /// Takes the next event. False if it extended a PCR but has no SHA-256 digest: the log then
    /// cannot tell what that PCR holds.
    pub fn event(&mut self, pcr: u32, kind: u32, digest: Option<&[u8]>, data: &[u8]) -> bool {
        let i = pcr as usize;
        if i >= PCRS {
            return true;
        }
        if kind == EV_NO_ACTION {
            // The TPM was started from another locality: PCR 0 starts from that number, not zero.
            if let (0, 0, Some(&[locality])) = (i, self.events[0], data.strip_prefix(b"StartupLocality\0")) {
                self.pcr[0][31] = locality;
            }
            return true;
        }
        let Some(d) = digest.and_then(|d| Digest::try_from(d).ok()) else { return false };
        let mut both = [0u8; 64];
        both[..32].copy_from_slice(&self.pcr[i]);
        both[32..].copy_from_slice(&d);
        self.pcr[i] = sha256_of_64(&both);
        self.events[i] += 1;
        true
    }

    pub fn value(&self, pcr: usize) -> &Digest {
        &self.pcr[pcr]
    }

    pub fn events(&self, pcr: usize) -> u32 {
        self.events[pcr]
    }
}

#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (w, b) in w.iter_mut().zip(block.chunks_exact(4)) {
        *w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    }
    for i in 16..64 {
        let (a, b) = (w[i - 15], w[i - 2]);
        let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
        let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let mut v = *h;
    for i in 0..64 {
        let [a, b, c, d, e, f, g, hh] = v;
        let t1 = hh
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
        v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (h, v) in h.iter_mut().zip(v) {
        *h = h.wrapping_add(v);
    }
}

/// SHA-256 of exactly 64 bytes: an extend hashes nothing else.
fn sha256_of_64(data: &[u8; 64]) -> Digest {
    let mut h = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    compress(&mut h, data);
    let mut padding = [0u8; 64];
    padding[0] = 0x80;
    padding[62..].copy_from_slice(&512u16.to_be_bytes());
    compress(&mut h, &padding);
    let mut out = [0u8; 32];
    for (o, h) in out.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&h.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Digest {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    // Measured in the lab on OVMF with swtpm: one separator event in PCR 2.
    const SEPARATOR: &str = "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119";
    const AFTER_SEPARATOR: &str = "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969";

    #[test]
    fn sha256_known_answer() {
        // SHA-256 of 64 zero bytes.
        assert_eq!(sha256_of_64(&[0; 64]), hex("f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"));
    }

    #[test]
    fn replays_a_real_pcr() {
        let mut r = Replay::new();
        assert!(r.event(2, 4, Some(&hex(SEPARATOR)), &[0; 4]));
        assert_eq!((*r.value(2), r.events(2)), (hex(AFTER_SEPARATOR), 1));
        assert_eq!(*r.value(3), [0; 32]);
    }

    #[test]
    fn no_action_is_not_extended() {
        let mut r = Replay::new();
        assert!(r.event(2, EV_NO_ACTION, Some(&[7; 32]), b"Spec ID Event03\0"));
        assert_eq!((*r.value(2), r.events(2)), ([0; 32], 0));
    }

    #[test]
    fn startup_locality_sets_the_start_of_pcr_0_only() {
        let mut r = Replay::new();
        assert!(r.event(0, EV_NO_ACTION, None, b"StartupLocality\0\x03"));
        assert!(r.event(1, EV_NO_ACTION, None, b"StartupLocality\0\x03"));
        assert_eq!(r.value(0)[31], 3);
        assert_eq!(*r.value(1), [0; 32]);
        let mut late = Replay::new();
        late.event(0, 4, Some(&hex(SEPARATOR)), &[]);
        late.event(0, EV_NO_ACTION, None, b"StartupLocality\0\x03");
        assert_eq!(*late.value(0), hex(AFTER_SEPARATOR));
    }

    #[test]
    fn missing_or_odd_digest_is_reported() {
        let mut r = Replay::new();
        assert!(!r.event(4, 4, None, &[]));
        assert!(!r.event(4, 4, Some(&[0; 20]), &[]));
        assert!(r.event(u32::MAX, 4, None, &[]));
    }
}
