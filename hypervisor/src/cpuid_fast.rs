//! Direct answers to CPUID from L2 (L2 -> L0 -> L2), by explicit rules.
//!
//! Normally Hyper-V answers every CPUID that Windows executes. With the `cpuid-fastpath` feature, SEPC
//! answers the leaves in `slot` itself. Each of them is constant by definition, apart from the bits that
//! mirror CR4, which are computed at every reply. The constant part is read from Hyper-V once per core
//! and VMCS, so once per virtual processor and VTL. Every other leaf always goes to Hyper-V.
//!
//! What was read is dropped by the events that can change it, not by sampling: VMCLEAR, VMXOFF, a
//! microcode update, a write to an MSR in `changes_cpuid`, and the hypercalls in `HYPERCALLS`, with
//! which the root partition can change CPUID results.
//! Only the partition that may create other partitions is served: a child VM may have a CPUID
//! intercept that its parent relies on.
//!
//! The `cpuid-check` feature is for test builds: every `RECHECK` replies, one CPUID goes to Hyper-V and
//! is compared. A difference means that a rule is wrong, and that leaf is given back to Hyper-V.
//!
//! This is a performance feature. It changes no answer and does not hide SEPC. It is pure logic, so
//! the tests run on any PC: `rustc --edition 2021 --test src/cpuid_fast.rs -o t.exe`, then `t.exe`.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub const ON: bool = cfg!(feature = "cpuid-fastpath");
const CHECK: bool = cfg!(any(test, feature = "cpuid-check"));

const SLOTS: usize = 17;
const CONTEXTS: usize = 4;
const RECHECK: u32 = 256;
/// Its EBX bit 0 is the CreatePartitions privilege.
const LEAF_PRIVILEGES: u32 = 0x4000_0003;

const CR4_OSXSAVE: u64 = 1 << 18;
const CR4_PKE: u64 = 1 << 22;

/// HvCallInstallIntercept and HvCallRegisterInterceptResult.
const HYPERCALLS: [u64; 2] = [0x4D, 0x91];

pub fn hypercall_changes_cpuid(rcx: u64) -> bool {
    HYPERCALLS.contains(&(rcx & 0xFFFF))
}

/// IA32_MISC_ENABLE (highest leaf, MONITOR), IA32_TSX_CTRL (RTM and HLE in leaf 7).
pub fn changes_cpuid(msr: u32) -> bool {
    matches!(msr, 0x1A0 | 0x122)
}

/// The leaves SEPC may answer, each with its place in the table. Left to Hyper-V on purpose: 0xB and
/// 0x1F (topology), 0xD (follows XCR0 and IA32_XSS), 0x80000001 (follows the operating mode).
fn slot(leaf: u32, sub: u32) -> Option<usize> {
    Some(match leaf {
        0 => 0,
        2 => 1,
        4 if sub <= 4 => 2 + sub as usize,
        0x4000_0000 => 7,
        0x4000_0001 => 8,
        0x8000_0000 => 9,
        0x8000_0002..=0x8000_0004 => 10 + (leaf - 0x8000_0002) as usize,
        0x8000_0006 => 13,
        0x8000_0008 => 14,
        1 => 15,
        7 if sub == 0 => 16,
        _ => return None,
    })
}

/// Does the answer contain bits that mirror CR4?
pub fn follows_cr4(leaf: u32) -> bool {
    matches!(leaf, 1 | 7)
}

/// Sets those bits from the CR4 that L2 sees: OSXSAVE is leaf 1 ECX bit 27, OSPKE is leaf 7 ECX bit 4.
fn with_cr4(leaf: u32, mut a: [u32; 4], cr4: u64) -> [u32; 4] {
    let (bit, on) = match leaf {
        1 => (27, cr4 & CR4_OSXSAVE != 0),
        7 => (4, cr4 & CR4_PKE != 0),
        _ => return a,
    };
    a[2] = a[2] & !(1 << bit) | (on as u32) << bit;
    a
}

/// State shared by all cores.
pub struct Shared {
    /// Changes whenever an answer read from Hyper-V may be stale.
    epoch: AtomicU64,
    /// EPT pointers of the partition that holds CreatePartitions, one per VTL.
    roots: [AtomicU64; CONTEXTS],
}

pub static SHARED: Shared = Shared::new();

impl Shared {
    pub const fn new() -> Self {
        Shared { epoch: AtomicU64::new(1), roots: [const { AtomicU64::new(0) }; CONTEXTS] }
    }

    pub fn forget(&self) {
        self.epoch.fetch_add(1, SeqCst);
    }

    pub fn forget_roots(&self) {
        for r in &self.roots {
            r.store(0, SeqCst);
        }
        self.forget();
    }

    fn is_root(&self, eptp: u64) -> bool {
        eptp != 0 && self.roots.iter().any(|r| r.load(SeqCst) == eptp)
    }

    fn note_root(&self, eptp: u64, creates: bool) {
        if eptp == 0 || creates == self.is_root(eptp) {
            return;
        }
        let (from, to) = if creates { (0, eptp) } else { (eptp, 0) };
        for r in &self.roots {
            // Two cores may add the same EPTP twice: harmless, so removal goes through all entries.
            if r.compare_exchange(from, to, SeqCst, SeqCst).is_ok() && creates {
                return;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    answer: [u32; 4],
    known: bool,
    served: u32,
}

#[derive(Clone, Copy)]
struct Context {
    vmcs: u64,
    eptp: u64,
    epoch: u64,
    entries: [Entry; SLOTS],
}

/// A CPUID that went to Hyper-V and whose answer is still to come.
#[derive(Clone, Copy)]
struct Pending {
    vmcs: u64,
    eptp: u64,
    epoch: u64,
    leaf: u32,
    sub: u32,
    next_rip: u64,
    rsp: u64,
}

const NO_ENTRY: Entry = Entry { answer: [0; 4], known: false, served: 0 };
const NO_CONTEXT: Context = Context { vmcs: 0, eptp: 0, epoch: 0, entries: [NO_ENTRY; SLOTS] };

/// State of one core. Only that core touches it, so it gets its own cache lines.
#[repr(align(64))]
pub struct Core {
    contexts: [Context; CONTEXTS],
    victim: usize,
    pending: Option<Pending>,
    banned: u64,
    hits: u64,
    learned: u64,
    rechecks: u64,
}

impl Core {
    pub const fn new() -> Self {
        Core { contexts: [NO_CONTEXT; CONTEXTS], victim: 0, pending: None, banned: 0, hits: 0, learned: 0, rechecks: 0 }
    }

    /// Direct replies, answers read from Hyper-V, answers checked again, leaves given back (a bit per slot).
    pub fn stats(&self) -> [u64; 4] {
        [self.hits, self.learned, self.rechecks, self.banned]
    }

    /// The answer (EAX, EBX, ECX, EDX), or None if this CPUID must go to Hyper-V. `cr4` is the CR4 that
    /// L2 sees; it only matters where `follows_cr4` is true.
    pub fn serve(&mut self, sh: &Shared, vmcs: u64, eptp: u64, leaf: u32, sub: u32, cr4: u64) -> Option<[u32; 4]> {
        let i = slot(leaf, sub)?;
        let epoch = sh.epoch.load(SeqCst);
        let c = self.contexts.iter_mut().find(|c| c.vmcs == vmcs && c.eptp == eptp && c.epoch == epoch)?;
        let e = &mut c.entries[i];
        if !e.known || self.banned & (1 << i) != 0 {
            return None;
        }
        if CHECK && e.served >= RECHECK {
            e.served = 0;
            return None;
        }
        e.served += 1;
        self.hits = self.hits.wrapping_add(1);
        Some(with_cr4(leaf, e.answer, cr4))
    }

    /// A CPUID from L2 is about to be reflected to Hyper-V.
    pub fn reflected(&mut self, sh: &Shared, vmcs: u64, eptp: u64, leaf: u32, sub: u32, next_rip: u64, rsp: u64) {
        let wanted = leaf == LEAF_PRIVILEGES || (slot(leaf, sub).is_some() && sh.is_root(eptp));
        self.pending = wanted.then(|| Pending { vmcs, eptp, epoch: sh.epoch.load(SeqCst), leaf, sub, next_rip, rsp });
    }

    pub fn is_waiting(&self) -> bool {
        self.pending.is_some()
    }

    /// Hyper-V enters L2 again. `regs` is RAX, RBX, RCX, RDX; `plain` means that it injects no event.
    pub fn entering(&mut self, sh: &Shared, vmcs: u64, eptp: u64, rip: u64, rsp: u64, plain: bool, regs: [u64; 4]) {
        let Some(p) = self.pending else { return };
        if p.vmcs != vmcs {
            return; // Another VTL or VM runs first. The answer comes when this VMCS is entered.
        }
        self.pending = None;
        let epoch = sh.epoch.load(SeqCst);
        if !plain || rip != p.next_rip || rsp != p.rsp || eptp != p.eptp || epoch != p.epoch || regs.iter().any(|r| r >> 32 != 0) {
            return;
        }
        let answer = regs.map(|r| r as u32);
        if p.leaf == LEAF_PRIVILEGES {
            sh.note_root(eptp, answer[1] & 1 != 0);
            return;
        }
        let Some(i) = slot(p.leaf, p.sub) else { return };
        let k = match self.contexts.iter().position(|c| c.vmcs == vmcs) {
            Some(k) => k,
            None => {
                self.victim = (self.victim + 1) % CONTEXTS;
                self.victim
            }
        };
        let c = &mut self.contexts[k];
        if c.vmcs != vmcs || c.eptp != eptp || c.epoch != epoch {
            *c = Context { vmcs, eptp, epoch, ..NO_CONTEXT };
        }
        let e = &mut c.entries[i];
        if !e.known {
            *e = Entry { answer, known: true, served: 0 };
            self.learned = self.learned.wrapping_add(1);
        } else if with_cr4(p.leaf, e.answer, 0) != with_cr4(p.leaf, answer, 0) {
            self.banned |= 1 << i;
            *e = NO_ENTRY;
        } else {
            self.rechecks = self.rechecks.wrapping_add(1);
        }
    }
}

/// RIP after an instruction of `len` bytes, or None where only Hyper-V should decide: a 32-bit
/// address that wraps, or an address that is no longer canonical.
pub fn next_rip(rip: u64, len: u64) -> Option<u64> {
    let next = rip.checked_add(len)?;
    (rip >> 32 == next >> 32).then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: u64 = 0x1000;
    const E: u64 = 0xABC01E;
    const A: [u64; 4] = [0x16, 1, 2, 3];
    const A32: [u32; 4] = [0x16, 1, 2, 3];

    fn round(c: &mut Core, sh: &Shared, vmcs: u64, eptp: u64, leaf: u32, a: [u64; 4]) {
        c.reflected(sh, vmcs, eptp, leaf, 0, 102, 7);
        c.entering(sh, vmcs, eptp, 102, 7, true, a);
    }

    fn ready() -> (Core, Shared) {
        let (mut c, sh) = (Core::new(), Shared::new());
        round(&mut c, &sh, V, E, LEAF_PRIVILEGES, [0, 1, 0, 0]);
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        round(&mut c, &sh, V, E, 0, A);
        (c, sh)
    }

    #[test]
    fn reads_once_then_serves() {
        let (mut c, sh) = ready();
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), Some(A32));
        assert_eq!(c.stats(), [1, 1, 0, 0]);
    }

    #[test]
    fn other_vmcs_eptp_or_leaf_is_not_served() {
        let (mut c, sh) = ready();
        assert_eq!(c.serve(&sh, V + 0x1000, E, 0, 0, 0), None);
        assert_eq!(c.serve(&sh, V, E + 0x1000, 0, 0, 0), None);
        assert_eq!(c.serve(&sh, V, E, 2, 0, 0), None);
    }

    #[test]
    fn other_leaves_have_no_slot() {
        for leaf in [0xB, 0xD, 0x1F, 0x4000_0003, 0x8000_0001, 0x1337_1337] {
            assert_eq!(slot(leaf, 0), None, "{leaf:#x}");
        }
        assert_eq!(slot(4, 5), None);
        assert_eq!(slot(7, 1), None);
    }

    #[test]
    fn slots_are_distinct() {
        let mut all: Vec<usize> = (0..=4).map(|s| slot(4, s).unwrap()).collect();
        for l in [0, 2, 0x4000_0000, 0x4000_0001, 0x8000_0000, 0x8000_0002, 0x8000_0003, 0x8000_0004, 0x8000_0006, 0x8000_0008, 1, 7] {
            all.push(slot(l, 0).unwrap());
        }
        all.sort();
        assert_eq!(all, (0..SLOTS).collect::<Vec<_>>());
    }

    #[test]
    fn child_partition_is_never_learned() {
        let (mut c, sh) = (Core::new(), Shared::new());
        round(&mut c, &sh, V, E, LEAF_PRIVILEGES, [0, 0, 0, 0]);
        for _ in 0..20 {
            round(&mut c, &sh, V, E, 0, A);
        }
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
    }

    #[test]
    fn root_mark_can_be_lost() {
        let (mut c, sh) = ready();
        assert!(sh.is_root(E));
        round(&mut c, &sh, V, E, LEAF_PRIVILEGES, [0, 0, 0, 0]);
        assert!(!sh.is_root(E));
    }

    #[test]
    fn rechecks_and_bans_on_a_different_answer() {
        let (mut c, sh) = ready();
        for _ in 0..RECHECK {
            assert_eq!(c.serve(&sh, V, E, 0, 0, 0), Some(A32));
        }
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        round(&mut c, &sh, V, E, 0, A);
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), Some(A32));
        assert_eq!(c.stats()[2], 1);
        round(&mut c, &sh, V, E, 0, [9, 1, 2, 3]);
        for _ in 0..20 {
            round(&mut c, &sh, V, E, 0, A);
            assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        }
        assert_eq!(c.stats()[3], 1);
    }

    #[test]
    fn forget_drops_answers_and_the_one_in_flight() {
        let (mut c, sh) = ready();
        sh.forget();
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        c.reflected(&sh, V, E, 0, 0, 102, 7);
        sh.forget();
        c.entering(&sh, V, E, 102, 7, true, A);
        assert!(!c.is_waiting());
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        round(&mut c, &sh, V, E, 0, A);
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), Some(A32));
    }

    #[test]
    fn only_a_clean_return_teaches() {
        let bad = [(103, 7, true, A), (102, 8, true, A), (102, 7, false, A), (102, 7, true, [1 << 32, 0, 0, 0])];
        for (rip, rsp, plain, a) in bad {
            let (mut c, sh) = (Core::new(), Shared::new());
            sh.note_root(E, true);
            for _ in 0..20 {
                c.reflected(&sh, V, E, 0, 0, 102, 7);
                c.entering(&sh, V, E, rip, rsp, plain, a);
            }
            assert_eq!(c.serve(&sh, V, E, 0, 0, 0), None);
        }
    }

    #[test]
    fn another_vmcs_in_between_does_not_disturb() {
        let (mut c, sh) = (Core::new(), Shared::new());
        sh.note_root(E, true);
        for _ in 0..3 {
            c.reflected(&sh, V, E, 0, 0, 102, 7);
            c.entering(&sh, V + 0x1000, E, 102, 7, true, [5; 4]);
            c.entering(&sh, V, E, 102, 7, true, A);
        }
        assert_eq!(c.serve(&sh, V, E, 0, 0, 0), Some(A32));
    }

    #[test]
    fn cr4_bits_are_computed_not_remembered() {
        for (leaf, bit, cr4) in [(1, 27, CR4_OSXSAVE), (7, 4, CR4_PKE)] {
            for first in [0u64, 1 << bit] {
                let (mut c, sh) = (Core::new(), Shared::new());
                sh.note_root(E, true);
                round(&mut c, &sh, V, E, leaf, [5, 6, 0x100 | first, 8]);
                assert_eq!(c.serve(&sh, V, E, leaf, 0, cr4), Some([5, 6, 0x100 | 1 << bit, 8]));
                assert_eq!(c.serve(&sh, V, E, leaf, 0, !cr4), Some([5, 6, 0x100, 8]));
                // A check made with the other CR4 value is not a difference.
                round(&mut c, &sh, V, E, leaf, [5, 6, 0x100 | (first ^ 1 << bit), 8]);
                assert_eq!(c.stats()[3], 0);
            }
        }
    }

    #[test]
    fn events_that_change_cpuid() {
        assert!(hypercall_changes_cpuid(0x0001_0000_0001_0091) && hypercall_changes_cpuid(0x4D));
        assert!(!hypercall_changes_cpuid(0x11) && !hypercall_changes_cpuid(0x12));
        assert!(changes_cpuid(0x1A0) && !changes_cpuid(0x830));
    }

    #[test]
    fn rip_wrap_goes_to_hyper_v() {
        assert_eq!(next_rip(0x1000, 2), Some(0x1002));
        assert_eq!(next_rip(0xFFFF_FFFE, 2), None);
        assert_eq!(next_rip(0x7FFF_FFFF_FFFE, 2), None);
        assert_eq!(next_rip(u64::MAX - 1, 2), None);
    }
}
