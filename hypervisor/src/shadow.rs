//! VMCS shadowing for L1. Without it, every VMREAD and VMWRITE of Hyper-V is an exit to SEPC.
//!
//! vmcs12 lives in a memory table (`shadow_of`), which the rest of SEPC uses. Here, the fields listed in
//! `fields.rs` are also kept in a hardware shadow VMCS, one per core, that L1 accesses directly:
//! `push` copies the table to it before L1 runs, `pull` copies back what L1 wrote before SEPC uses it.
//! Without support in the CPU, or after any error, L1 simply goes on with the exits.

use super::*;
use crate::fields::{self, Known};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

const C_VMREAD_BITMAP: u32 = 0x2026;
const C_VMWRITE_BITMAP: u32 = 0x2028;
/// IA32_VMX_MISC bit 29: VMWRITE can write the exit information fields.
const MISC_WRITE_ANY: u64 = 1 << 29;

struct Core {
    /// After an error, this core does not use it any more.
    broken: bool,
    /// L1 has a current VMCS and its accesses go to the hardware copy.
    on: bool,
    known: Known,
}

static mut CORES: [Core; AP_MAX + 1] = [const { Core { broken: false, on: false, known: Known::new() } }; AP_MAX + 1];
/// VMREAD and VMWRITE exits that remain, for each field and all cores: candidates for the lists.
static LEFT: [AtomicU32; fields::SLOTS] = [const { AtomicU32::new(0) }; fields::SLOTS];

unsafe fn core<'a>(n: &Nested) -> Option<&'a mut Core> {
    let i = n.pc_idx as usize;
    if i > AP_MAX || n.shadow_pages == 0 {
        return None;
    }
    let c = unsafe { &mut *(ptr::addr_of_mut!(CORES) as *mut Core).add(i) };
    (!c.broken).then_some(c)
}

/// The hardware shadow VMCS of this core.
fn page(n: &Nested) -> u64 {
    n.shadow_pages + n.pc_idx as u64 * 0x1000
}

/// The VMREAD bitmap, followed by the VMWRITE bitmap.
fn bitmaps(n: &Nested) -> u64 {
    n.shadow_pages + (AP_MAX as u64 + 1) * 0x1000
}

pub fn supported() -> bool {
    let procbased = rdmsr(IA32_VMX_PROCBASED_CTLS) >> 32;
    procbased & PROC_SECONDARY != 0
        && (rdmsr(IA32_VMX_PROCBASED_CTLS2) >> 32) & PROC2_VMCS_SHADOWING != 0
        && rdmsr(IA32_VMX_MISC) & MISC_WRITE_ANY != 0
}

/// Allocates one shadow VMCS for each core and the two bitmaps. Returns their address, or 0 if it cannot be
/// used. The address is kept in `Nested`: this runs in the image the firmware loaded, while the exits run in
/// its copy, which has its own statics.
pub unsafe fn prepare(bs: &BootServices, rev: u32) -> u64 {
    if !supported() {
        crate::ser!("| shadowing: not supported by this CPU, VMREAD and VMWRITE of L1 keep exiting\r\n");
        return 0;
    }
    let pages = AP_MAX + 1 + 2;
    let Ok(pa) = bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, pages) else {
        crate::ser!("| shadowing: no memory, off\r\n");
        return 0;
    };
    unsafe {
        ptr::write_bytes(pa as *mut u8, 0, pages * 0x1000);
        for i in 0..=AP_MAX {
            let vmcs = pa + i as u64 * 0x1000;
            ptr::write_volatile(vmcs as *mut u32, rev | 1 << 31);
        }
        let maps = pa + (AP_MAX as u64 + 1) * 0x1000;
        fields::bitmaps(&mut *(maps as *mut [u8; 4096]), &mut *((maps + 0x1000) as *mut [u8; 4096]));
    }
    crate::ser!("| shadowing: supported, {} fields readable and {} writable by L1 without an exit\r\n",
        fields::SHADOW_READ.len() + fields::SHADOW_WRITE.len(), fields::SHADOW_WRITE.len());
    pa
}

/// Table to hardware. Any VMCS may be current before; afterwards none or the same one is, so the caller
/// loads the one it needs.
pub unsafe fn push(n: &mut Nested) {
    let Some(c) = (unsafe { core(n) }) else { return };
    let (true, Some(s)) = (c.on, shadow_of(n, n.cur)) else { return };
    let mut loaded = false;
    let mut ok = true;
    for &f in fields::SHADOW_READ.iter().chain(&fields::SHADOW_WRITE) {
        let v = shadow_get(s, f);
        if c.known.holds(f, v) {
            continue;
        }
        if !loaded {
            loaded = true;
            ok = vmptrld(page(n));
        }
        ok = ok && vmwrite(f, v);
        c.known.note(f, v);
    }
    if loaded {
        ok &= vmclear(page(n)); // The processor may keep a VMCS in its caches: L1 must find it in memory.
    }
    if !ok {
        unsafe { give_up(n, c) };
    }
}

/// Hardware to table: what L1 wrote since the last `push`. Leaves no current VMCS.
pub unsafe fn pull(n: &mut Nested) {
    let Some(c) = (unsafe { core(n) }) else { return };
    let (true, Some(s)) = (c.on, shadow_of(n, n.cur)) else { return };
    if !vmptrld(page(n)) {
        return unsafe { give_up(n, c) };
    }
    for &f in &fields::SHADOW_WRITE {
        let v = unsafe { vmread(f) };
        if c.known.holds(f, v) {
            continue;
        }
        c.known.note(f, v);
        if f == G_CR3 {
            unsafe { note_cr3(n, v) };
        }
        unsafe { ptr::write_volatile(s.add(f as usize), v) };
        tab(n).vmcs[n.cur as usize].dirty = true;
    }
    if !vmclear(page(n)) {
        unsafe { give_up(n, c) };
    }
}

/// `pull`, then vmcs01 is current again.
pub unsafe fn pull_to_l1(n: &mut Nested) {
    unsafe { pull(n) };
    let _ = vmptrld(n.vmcs01);
}

/// L1 has just made `n.cur` current. Leaves vmcs01 current.
pub unsafe fn attach(n: &mut Nested) {
    let Some(c) = (unsafe { core(n) }) else { return };
    let was_on = c.on;
    c.on = true;
    unsafe { push(n) };
    let _ = vmptrld(n.vmcs01);
    if was_on || !c.on {
        return;
    }
    let maps = bitmaps(n);
    let ok = vmwrite(C_VMREAD_BITMAP, maps)
        && vmwrite(C_VMWRITE_BITMAP, maps + 0x1000)
        && vmwrite(G_LINK_PTR, page(n))
        && vmwrite(C_PROCBASED2, unsafe { vmread(C_PROCBASED2) } | PROC2_VMCS_SHADOWING);
    if ok {
        n.shadow_used = true;
    } else {
        unsafe { give_up(n, c) };
    }
}

/// L1 has no current VMCS any more: its VMREAD and VMWRITE must exit, and fail. vmcs01 is current.
pub unsafe fn detach(n: &mut Nested) {
    let Some(c) = (unsafe { core(n) }) else { return };
    if c.on {
        c.on = false;
        let _ = vmwrite(C_PROCBASED2, unsafe { vmread(C_PROCBASED2) } & !PROC2_VMCS_SHADOWING);
        let _ = vmwrite(G_LINK_PTR, u64::MAX);
    }
}

/// Back to the exits for good on this core. Leaves vmcs01 current.
unsafe fn give_up(n: &mut Nested, c: &mut Core) {
    shout!("| shadowing: core{} error {} on the hardware copy, off on this core\r\n", n.pc_idx, unsafe { vmread(F_VM_INSTR_ERROR) });
    let _ = vmptrld(n.vmcs01);
    c.on = true;
    unsafe { detach(n) };
    c.broken = true;
}

pub fn count(_n: &Nested, enc: u32) {
    if let Some(i) = fields::slot(enc) {
        LEFT[i].fetch_add(1, Relaxed);
    }
}

/// Bit 0: the CPU supports it. Bit 1: this core has used it.
pub fn state(n: &Nested) -> u64 {
    (n.shadow_pages != 0) as u64 | (n.shadow_used as u64) << 1
}

/// The fields that still cause most exits, most frequent first: (field, exits).
pub fn most_left(out: &mut [(u32, u32)]) {
    for (i, a) in LEFT.iter().enumerate() {
        let mut row = (fields::field(i), a.load(Relaxed));
        for o in out.iter_mut() {
            if row.1 > o.1 {
                core::mem::swap(&mut row, o);
            }
        }
    }
}
