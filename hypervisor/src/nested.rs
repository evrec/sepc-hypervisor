#![allow(unused_unsafe)]

use core::arch::{asm, global_asm};
use core::ptr;
use uefi::table::boot::{AllocateType, BootServices, MemoryType};
use uefi::{cstr16, CStr16};

use crate::vmm::{
    adjust_ctl, cpuid, cr0_f0_fixed, cr4_f0_fixed, lar, lsl, rdmsr, read_cr0, read_cr3, read_cr4,
    read_dr7, read_selector, read_tr, sgdt, sidt, tr_base, vmclear, vmptrld, vmread, vmwrite,
    vmx_ar, GuestRegisters,
};
use crate::vmcs_logic as vl;
use crate::vmxdef::*;

#[path = "channel.rs"]
pub(crate) mod channel;

macro_rules! shout {
    ($($arg:tt)*) => {{
        let __g = crate::serial::shout_take();
        if crate::serial::shout_taken(&__g) {
            crate::ser!("\r\n");
        }
        crate::ser!($($arg)*);
        crate::serial::shout_release(__g);
    }};
}

#[path = "shadow.rs"]
pub(crate) mod shadow;
#[cfg(feature = "exit-test")]
#[path = "exit_test.rs"]
mod exit_test;

/// `lean-exits`: the exits that every L2 -> L1 -> L2 trip goes through skip the diagnostics, and only
/// the VMCS fields that changed are written.
pub(crate) const LEAN: bool = cfg!(feature = "lean-exits");
/// The first L2 exits of each core keep the full path, with its journal and its checks.
const LEAN_AFTER: u64 = if cfg!(feature = "exit-test") { 64 } else { 4096 };
/// One L1 exit in this many keeps the full path: watchdog, liveness, serial console.
const FULL_EVERY: u64 = 1024;
/// `vmcs-shadowing`: L1 reads and writes the most used fields of its VMCS without an exit.
const SHADOWING: bool = cfg!(feature = "vmcs-shadowing");

const FIELDS: usize = 0x8000;
const MAX_VMCS: usize = 16;

pub const EXIT_CR_ACCESS: u32 = 28;
pub const EXIT_VMCLEAR: u32 = 19;
pub const EXIT_VMLAUNCH: u32 = 20;
pub const EXIT_VMPTRLD: u32 = 21;
pub const EXIT_VMPTRST: u32 = 22;
pub const EXIT_VMREAD: u32 = 23;
pub const EXIT_VMRESUME: u32 = 24;
pub const EXIT_VMWRITE: u32 = 25;
pub const EXIT_VMXOFF: u32 = 26;
pub const EXIT_VMXON: u32 = 27;
pub const EXIT_INVEPT: u32 = 50;
pub const EXIT_INVVPID: u32 = 53;
pub const EXIT_VMFUNC: u32 = 59;
pub const EXIT_CPUID: u32 = 10;
pub const EXIT_HLT: u32 = 12;
pub const EXIT_VMCALL: u32 = 18;
pub const EXIT_RDMSR: u32 = 31;
pub const EXIT_WRMSR: u32 = 32;
pub const EXIT_RDRAND: u32 = 57;

pub const MODE_REDUCED: u8 = 0;
pub const MODE_COMPLETE: u8 = 1;

#[inline]
fn is_hypervisor(reason: u32) -> bool {
    (EXIT_VMCLEAR..=EXIT_VMXON).contains(&reason) || reason == EXIT_INVEPT || reason == EXIT_INVVPID
}

const ERR_VMCLEAR_PHYS: u32 = 2;
const ERR_VMCLEAR_VMXON_PTR: u32 = 3;

const MERGE_UPTO: u8 = 5;
fn upto() -> u8 {
    MERGE_UPTO
}

const ERR_VMLAUNCH_NONCLEAR: u32 = 4;
const ERR_VMRESUME_NONLAUNCHED: u32 = 5;
const ERR_VMPTRLD_PHYS: u32 = 9;
const ERR_VMPTRLD_VMXON_PTR: u32 = 10;
const ERR_VMPTRLD_REV: u32 = 11;
const ERR_UNSUPPORTED_FIELD: u32 = 12;
const ERR_WRITE_READONLY: u32 = 13;
const ERR_INVEPT_OPERAND: u32 = 28;
const ERR_MERGE_FAILED: u32 = 0x40;

const NO_CUR: i32 = -1;

const AR_CODE64: u64 = 0xA09B;
const AR_DATA: u64 = 0xC093;
const AR_TSS_BUSY: u64 = 0x8B;
const AR_UNUSABLE: u64 = 1 << 16;
const RFLAGS_HOST: u64 = 0x2;
const RFLAGS_TF_RF: u64 = 1 << 8 | 1 << 16;
/// Monitor trap flag, in the primary processor-based controls.
const PROC_TRAP_FLAG: u64 = 1 << 27;

#[repr(C)]
#[derive(Clone, Copy)]
struct Vmcs {
    gpa: u64,
    used: bool,
    launched: bool,
    activate: bool,
    ver: u64,
    source: u8,
    dirty: bool,
}

impl Vmcs {
    const fn empty() -> Self {
        Self { gpa: 0, used: false, launched: false, activate: false, ver: 0, source: 0, dirty: false }
    }

    fn cur_state(&self) -> vl::State {
        vl::State { ver: self.ver, activate: self.activate, is_launched: self.launched, dirty: self.dirty }
    }
}

#[repr(C)]
struct Table {
    vmcs: [Vmcs; MAX_VMCS],
    shadow: [*mut u64; MAX_VMCS],
    seq: [u64; MAX_VMCS],
}
const _: () = assert!(core::mem::size_of::<Table>() <= 0x1000);

fn tab(n: &Nested) -> &'static mut Table {
    unsafe { &mut *n.tab }
}

#[derive(Clone, Copy)]
pub struct FbInfo {
    pub base: u64,
    pub stride: u32,
    pub width: u32,
    pub height: u32,
}

impl FbInfo {
    pub const NONE: FbInfo = FbInfo { base: 0, stride: 0, width: 0, height: 0 };
}

pub struct HostEnv {
    pub vmcs01: u64,
    pub eptp: u64,
    pub msr_bitmap: u64,
    pub host_pml4: u64,
    pub host_gdt_base: u64,
    pub host_tss: u64,
    pub host_cs: u16,
    pub host_tr: u16,
    pub host_rsp2: u64,
    pub host_rip2: u64,
    pub enter_l2: u64,
    pub regs02: *mut GuestRegisters,
    pub fb: FbInfo,
    pub under_hv: bool,
    pub journal: *mut crate::journal::Journal,
    pub prev_cmos: u64,
    pub prev_payload: [u8; 5],
    pub prev_event: u8,
}

const REFL_MAX: usize = 64;

pub const MAX_CPU: usize = 64;

pub const ROLE_K: usize = 4;

#[repr(C)]
pub struct PerCpu {
    pub idx: u16,
    pub ctx: *mut Nested,
    pub host_stack: u64,
    pub hv_base: u64,
    pub dr0_state: u8,
    pub last_rip_l2: u64,
    pub last_gpa_l2: u64,
    pub last_reason_l2: u32,
    pub last_reason_n: u64,
    pub dbg_vmrw: u32,
    pub dbg_vmwr: u64,
    pub dbg_l2_rip: u64,
    pub dbg_ctl02: [u64; 6],
    pub from_call11: u8,
    pub last_bl: u8,
    pub last_proc: u8,
    pub on_seq: u64,
    pub cr3_l1: u64,
    pub cr3_l1n: u64,
    pub cr3_k: [u64; ROLE_K],
    pub cr3_kn: [u64; ROLE_K],
    pub vtl0_now: u8,
    pub ap_step: u32,
    pub boot_state: u32,
    pub init_n: u32,
    pub sipi_n: u32,
    pub others_n: u32,
    pub msr_cap_n: u32,
    pub msr_cap_mask: u32,
    pub msr_pass_n: u32,
    pub msr_pass_last: u32,
    pub vm_err: u32,
    pub others_reason: u32,
    pub ia32e: u8,
    pub cpu_mode: u8,
    pub mode_n: u32,
    pub ia32e_n: u32,
    pub apic_base: u64,
    pub feat_ctl: u64,
    pub vmx_basic: u32,
    pub cpuid_ecx: u32,
    pub apic_cpuid: u32,
    pub apic_x2: u32,
    pub self_test: u32,
    pub ring: [[u64; 5]; 16],
    pub ring_n: u64,
    pub ucode_ap: [u32; 4],
    pub ring2: [[u64; 5]; 16],
    pub ring2_n: u64,
    pub trace_off: u8,
    pub mailbox_req: [u64; 3],
    pub mailbox_n: u64,
    pub mailbox_done: u64,
    pub mailbox_result: [u64; 18],
    pub ctls33_n: u64,
    pub e33: [u64; 32],
    pub migr: [u64; 4],
    pub discards: u64,
    pub migr2: [u64; 3],
    pub rejections: [u64; 5],
    pub discard: [u64; 5],
    pub occ: [u64; 5],
    pub lost_vmcs: [u64; 6],
    pub seq_rip: [u64; 5],
    pub watch_l0: u64,
    pub l0_rsn: u64,
    pub last_l1: u64,
    pub last_l2: u64,
    pub tick_l2: u64,
    pub watch_seen: [u64; 32],
    pub seen_n: u64,
    pub vmfail: [u64; 4],
    pub watch_wd: [u64; 4],
    pub guard: [u64; 4],
    pub nmi: u64,
    pub dr: u64,
    pub t_probe: u64,
    pub pending_init: [u64; 6],
    pub icr: [u64; 2],
}

pub const AP_SHADOW: usize = 16;
const _: () = assert!(AP_SHADOW <= MAX_VMCS);

pub const AP_MAX: usize = 5;

#[repr(C)]
pub struct ApPool {
    pub started: u32,
    pub prepared: u32,
    pub box_pa: [u64; MAX_CPU],
    pub stack_pa: [u64; MAX_CPU],
    pub stack2_pa: [u64; MAX_CPU],
    pub vmxon_pa: [u64; MAX_CPU],
    pub vmcs02_pa: [u64; MAX_CPU],
    pub tab_pa: [u64; MAX_CPU],
    pub vmcs01_pa: [u64; MAX_CPU],
    pub shadow_pa: [[u64; AP_SHADOW]; MAX_CPU],
    pub regs_pa: [u64; MAX_CPU],
    pub apic_id: [u32; MAX_CPU],
}

const AP_POOL_PAGES: usize = 4;
const _: () = assert!(core::mem::size_of::<ApPool>() <= AP_POOL_PAGES * 0x1000);

#[inline]
pub unsafe fn pc(n: *mut Nested) -> *mut PerCpu {
    if n.is_null() {
        return ptr::null_mut();
    }
    let base = (*n).pcpu as *mut PerCpu;
    if base.is_null() {
        return ptr::null_mut();
    }
    let i = (*n).pc_idx as usize;
    base.add(i.min(MAX_CPU - 1))
}

pub unsafe fn ap_prepare(
    bsp: *mut Nested,
    i: usize,
    engine1: u64,
    engine2: u64,
    reflect_failed: u64,
) -> *mut Nested {
    if bsp.is_null() || i == 0 || i >= MAX_CPU {
        return ptr::null_mut();
    }
    let bsp = unsafe { &mut *bsp };
    let pool = bsp.ap_pool as *mut ApPool;
    if pool.is_null() {
        return ptr::null_mut();
    }
    let pool = unsafe { &*pool };
    let box_pa = pool.box_pa[i];
    let vmcs01 = pool.vmcs01_pa[i];
    let vmcs02 = pool.vmcs02_pa[i];
    let tab_pa = pool.tab_pa[i];
    let stack = pool.stack_pa[i];
    let stack2 = pool.stack2_pa[i];
    let regs_pa = pool.regs_pa[i];
    if box_pa == 0 || vmcs01 == 0 || vmcs02 == 0 || tab_pa == 0 || stack == 0 || regs_pa == 0 {
        return ptr::null_mut();
    }
    let ctx = box_pa as *mut Nested;
    unsafe { ptr::copy_nonoverlapping(bsp as *const Nested, ctx, 1) };
    let c = unsafe { &mut *ctx };

    c.pc_idx = i as u16;
    c.shadow_used = false;
    c.cur = NO_CUR;
    c.vmx_on = false;
    c.vmcs01 = vmcs01;
    c.vmcs02 = vmcs02;
    c.vmcs02_cleared = false;
    c.l2_launched = false;
    c.l2_entry = 0;
    c.eptp12 = 0;
    c.tab = tab_pa as *mut Table;
    c.regs02 = regs_pa as *mut GuestRegisters;
    c.host_rsp2 = stack2 + 0x20 * 0x1000 - 64;
    c.nrefl = 0;
    c.refl_f = [0; REFL_MAX];
    c.refl_v = [0; REFL_MAX];
    c.xmm_sp1 = 0;
    c.xmm01 = [0; 32];
    c.stats = [0; 8];
    c.stats2 = [0; 8];
    c.trace = [[0; 5]; 16];
    c.trace2 = [[0; 8]; 16];
    c.ntrace = 0;
    c.ntrace2 = 0;
    c.hits = 0;
    c.rets = 0;
    c.last_reason = 0;
    c.hits2 = 0;
    c.rets2 = 0;
    c.last_reason2 = 0;
    c.merge_ok = 0;
    c.merge_bad = 0;
    c.merge_first = 0;
    c.merge_n = 0;
    c.l1_fail = 0;
    c.refl_fail = 0;
    c.caps = [0; 12];
    c.l1ctl = [0; 6];
    c.l1msr = [0; 6];
    c.msr_rd = 0;
    c.msr_wr = 0;
    c.seen_l1 = 0;
    c.seen_l2 = 0;
    c.unhandled = 0;
    c.vmcalls = 0;
    c.fb_tick = 0;
    c.pm_n = 0;
    c.t_ent = 0;
    c.t_tot = 0;
    c.t_n = 0;
    c.loc_code = 0;
    c.loc_gva = 0;
    c.loc_val = 0;
    c.loc_info = 0;
    c.loc_qual = 0;
    c.probe = [0; 8];
    c.armed = false;
    c.wd_armed = false;
    c.hv_vtl0 = 0xFFFE;
    c.hv_vtl1 = 0;
    c.cpuid_n = 0;
    c.post_arm = 0;
    c.l1ctl_saved = false;
    c.prev_cmos = 0;
    c.prev_payload = [0; 5];
    c.prev_event = 0;
    c.journal = ptr::null_mut();

    let table_rows = c.tab;
    let mut k = 0usize;
    while k < MAX_VMCS {
        (*table_rows).vmcs[k] = Vmcs::empty();
        (*table_rows).seq[k] = 0;
        (*table_rows).shadow[k] = if k < AP_SHADOW {
            pool.shadow_pa[i][k] as *mut u64
        } else {
            ptr::null_mut()
        };
        k += 1;
    }

    let top = stack + 0x20 * 0x1000 - 64;
    let top2 = c.host_rsp2;
    unsafe {
        ptr::write_volatile(top as *mut u64, 0);
        ptr::write_volatile((top + 24) as *mut u64, engine1);
        ptr::write_volatile((top + 32) as *mut u64, ctx as u64);
        ptr::write_volatile((top + 48) as *mut u64, regs_pa);
        ptr::write_volatile(top2 as *mut u64, 0);
        ptr::write_volatile((top2 + 24) as *mut u64, engine2);
        ptr::write_volatile((top2 + 32) as *mut u64, ctx as u64);
        ptr::write_volatile((top2 + 40) as *mut u64, reflect_failed);
        ptr::write_volatile((top2 + 48) as *mut u64, regs_pa);
        ptr::write_bytes(regs_pa as *mut u8, 0, 0x1000);
    }

    let p = unsafe { (bsp.pcpu as *mut PerCpu).add(i) };
    unsafe {
        (*p).idx = i as u16;
        (*p).ctx = ctx;
        (*p).host_stack = top;
        (*p).last_bl = 0xFF;
        (*p).ap_step = 0;
        (*p).boot_state = 0;
        (*p).init_n = 0;
        (*p).sipi_n = 0;
        (*p).others_n = 0;
        (*p).vm_err = 0;
        (*p).ia32e = 0;
        (*p).cpu_mode = MODE_REDUCED;
        (*p).mode_n = 0;
        (*p).apic_base = 0;
        (*p).feat_ctl = 0;
        (*p).vmx_basic = 0;
        (*p).cpuid_ecx = 0;
    }
    ctx
}

#[inline]
unsafe fn gw(p: *mut PerCpu, f: u32, v: u64) -> bool {
    let ok = unsafe { vmwrite(f, v) };
    if !ok && !p.is_null() {
        unsafe { (*p).vm_err = f };
    }
    ok
}

unsafe fn icr(n: &Nested, p: *mut PerCpu, is_from_l2: bool, v: u64, rip: u64) {
    let cpu_mode = (v >> 8) & 7;
    if cpu_mode != 5 && cpu_mode != 6 {
        return;
    }
    let (cnt, is_new) = if p.is_null() {
        (0, true)
    } else {
        unsafe {
            (*p).icr[0] = (*p).icr[0].wrapping_add(1);
            let is_new = (*p).icr[1] != v;
            (*p).icr[1] = v;
            ((*p).icr[0], is_new)
        }
    };
    if is_new || cnt.is_power_of_two() {
        let hb = if p.is_null() { 0 } else { unsafe { (*p).hv_base } };
        let rel = if !is_from_l2 && hb != 0 && rip >= hb { rip - hb } else { 0 };
        shout!("| ICR: core{} {} writes 0x830=0x{:x}: {} vector=0x{:x} dest=0x{:x} shorthand={} level={} rip=0x{:x} (hv+0x{:x} if L1) n={}{}\r\n",
            n.pc_idx, if is_from_l2 { "L2 (Windows)" } else { "L1 (hvix64)" }, v,
            if cpu_mode == 5 { "INIT" } else { "SIPI" }, v & 0xFF, v >> 32, (v >> 18) & 3, (v >> 14) & 1,
            rip, rel, cnt, if is_new { "" } else { " [identical repeat]" });
    }
}

unsafe fn emulate_init(p: *mut PerCpu) -> bool {
    let mut ok = true;
    ok &= unsafe { gw(p, G_CR0, 0x6000_0030) };
    ok &= unsafe { gw(p, C_CR0_MASK, CR0_NE) };
    ok &= unsafe { gw(p, C_CR0_SHADOW, 0x6000_0010) };
    ok &= unsafe { gw(p, G_CR3, 0) };
    ok &= unsafe { gw(p, G_CR4, CR4_VMXE) };
    ok &= unsafe { gw(p, C_CR4_SHADOW, 0) };
    ok &= unsafe { gw(p, G_EFER, 0) };
    ok &= unsafe { gw(p, G_DR7, 0x400) };
    ok &= unsafe { gw(p, G_RSP, 0) };
    ok &= unsafe { gw(p, G_RIP, 0xFFF0) };
    ok &= unsafe { gw(p, G_RFLAGS, 2) };
    for (sel, base, lim, ar) in [
        (G_ES_SEL, G_ES_BASE, G_ES_LIMIT, G_ES_AR),
        (G_SS_SEL, G_SS_BASE, G_SS_LIMIT, G_SS_AR),
        (G_DS_SEL, G_DS_BASE, G_DS_LIMIT, G_DS_AR),
        (G_FS_SEL, G_FS_BASE, G_FS_LIMIT, G_FS_AR),
        (G_GS_SEL, G_GS_BASE, G_GS_LIMIT, G_GS_AR),
    ] {
        ok &= unsafe { gw(p, sel, 0) };
        ok &= unsafe { gw(p, base, 0) };
        ok &= unsafe { gw(p, lim, 0xFFFF) };
        ok &= unsafe { gw(p, ar, 0x93) };
    }
    ok &= unsafe { gw(p, G_CS_SEL, 0xF000) };
    ok &= unsafe { gw(p, G_CS_BASE, 0xFFFF_0000) };
    ok &= unsafe { gw(p, G_CS_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_CS_AR, 0x9B) };
    ok &= unsafe { gw(p, G_LDTR_SEL, 0) };
    ok &= unsafe { gw(p, G_LDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_LDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_LDTR_AR, 0x82) };
    ok &= unsafe { gw(p, G_TR_SEL, 0) };
    ok &= unsafe { gw(p, G_TR_BASE, 0) };
    ok &= unsafe { gw(p, G_TR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_TR_AR, 0x8B) };
    ok &= unsafe { gw(p, G_GDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_GDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_IDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_IDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_INTERRUPTIBILITY, 0) };
    ok &= unsafe { gw(p, G_PENDING_DBG, 0) };
    ok &= unsafe { gw(p, G_ACTIVITY, 3) };
    ok &= unsafe { gw(p, C_ENTRY_INTR_INFO, 0) };
    let ctl = crate::vmm::adjust_ctl(ENTRY_LOAD_DEBUG | ENTRY_LOAD_EFER, 4);
    ok &= unsafe { gw(p, C_ENTRY_CTLS, ctl) };
    let xctl = crate::vmm::adjust_ctl(EXIT_SAVE_DEBUG | EXIT_HOST_ADDR_SPACE | EXIT_SAVE_EFER, 3);
    ok &= unsafe { gw(p, C_EXIT_CTLS, xctl) };
    if !p.is_null() {
        unsafe { (*p).ia32e = 0 };
    }
    ok
}

unsafe fn emulate_sipi(p: *mut PerCpu, vector: u8) -> bool {
    let mut ok = true;
    ok &= unsafe { gw(p, G_CR0, 0x6000_0030) };
    ok &= unsafe { gw(p, C_CR0_MASK, CR0_NE) };
    ok &= unsafe { gw(p, C_CR0_SHADOW, 0x6000_0010) };
    ok &= unsafe { gw(p, G_CR3, 0) };
    ok &= unsafe { gw(p, G_CR4, CR4_VMXE) };
    ok &= unsafe { gw(p, C_CR4_SHADOW, 0) };
    ok &= unsafe { gw(p, G_EFER, 0) };
    ok &= unsafe { gw(p, G_DR7, 0x400) };
    ok &= unsafe { gw(p, G_RSP, 0) };
    ok &= unsafe { gw(p, G_RIP, 0) };
    ok &= unsafe { gw(p, G_RFLAGS, 2) };
    for (sel, base, lim, ar) in [
        (G_ES_SEL, G_ES_BASE, G_ES_LIMIT, G_ES_AR),
        (G_SS_SEL, G_SS_BASE, G_SS_LIMIT, G_SS_AR),
        (G_DS_SEL, G_DS_BASE, G_DS_LIMIT, G_DS_AR),
        (G_FS_SEL, G_FS_BASE, G_FS_LIMIT, G_FS_AR),
        (G_GS_SEL, G_GS_BASE, G_GS_LIMIT, G_GS_AR),
    ] {
        ok &= unsafe { gw(p, sel, 0) };
        ok &= unsafe { gw(p, base, 0) };
        ok &= unsafe { gw(p, lim, 0xFFFF) };
        ok &= unsafe { gw(p, ar, 0x93) };
    }
    let v = vector as u64;
    ok &= unsafe { gw(p, G_CS_SEL, v << 8) };
    ok &= unsafe { gw(p, G_CS_BASE, v << 12) };
    ok &= unsafe { gw(p, G_CS_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_CS_AR, 0x9B) };
    ok &= unsafe { gw(p, G_LDTR_SEL, 0) };
    ok &= unsafe { gw(p, G_LDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_LDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_LDTR_AR, 0x82) };
    ok &= unsafe { gw(p, G_TR_SEL, 0) };
    ok &= unsafe { gw(p, G_TR_BASE, 0) };
    ok &= unsafe { gw(p, G_TR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_TR_AR, 0x8B) };
    ok &= unsafe { gw(p, G_GDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_GDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_IDTR_BASE, 0) };
    ok &= unsafe { gw(p, G_IDTR_LIMIT, 0xFFFF) };
    ok &= unsafe { gw(p, G_INTERRUPTIBILITY, 0) };
    ok &= unsafe { gw(p, G_PENDING_DBG, 0) };
    ok &= unsafe { gw(p, G_ACTIVITY, 0) };
    ok &= unsafe { gw(p, C_ENTRY_INTR_INFO, 0) };
    let ctl = crate::vmm::adjust_ctl(ENTRY_LOAD_DEBUG | ENTRY_LOAD_EFER, 4);
    ok &= unsafe { gw(p, C_ENTRY_CTLS, ctl) };
    let xctl = crate::vmm::adjust_ctl(EXIT_SAVE_DEBUG | EXIT_HOST_ADDR_SPACE | EXIT_SAVE_EFER, 3);
    ok &= unsafe { gw(p, C_EXIT_CTLS, xctl) };
    if !p.is_null() {
        unsafe { (*p).ia32e = 0 };
    }
    ok
}

unsafe fn ap_fix_mode(n: &Nested) -> bool {
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let post_init = !p.is_null() && unsafe { (*p).init_n } > 0;
    let cr0 = unsafe { vmread(G_CR0) };
    let mut efer = unsafe { vmread(G_EFER) };
    let ia32e = (cr0 & CR0_PG) != 0 && (efer & EFER_LME) != 0;
    let mut ctl = ENTRY_LOAD_DEBUG;
    if post_init {
        ctl |= ENTRY_LOAD_EFER;
    }
    if ia32e {
        ctl |= ENTRY_IA32E_GUEST;
    }
    let ctl = crate::vmm::adjust_ctl(ctl, 4);
    let ok = unsafe { vmwrite(C_ENTRY_CTLS, ctl) };
    if post_init {
        if ia32e {
            efer |= EFER_LMA;
        } else {
            efer &= !EFER_LMA;
        }
        let _ = unsafe { vmwrite(G_EFER, efer) };
    }
    if !p.is_null() {
        let old_one = unsafe { (*p).ia32e };
        if old_one != ia32e as u8 && unsafe { (*p).init_n } > 0 {
            unsafe { (*p).ia32e_n = (*p).ia32e_n.wrapping_add(1) };
        }
        unsafe { (*p).ia32e = ia32e as u8 };
    }
    ok
}

pub unsafe extern "sysv64" fn exit_entry_ap(n: *mut Nested, regs: *mut GuestRegisters) -> u64 {
    if n.is_null() {
        return 0;
    }
    let n = unsafe { &mut *n };
    let p = unsafe { pc(n as *mut Nested) };
    if !p.is_null() && unsafe { (*p).cpu_mode } == MODE_COMPLETE {
        return exit_entry(n as *mut Nested, regs);
    }
    let reason = (unsafe { vmread(F_EXIT_REASON) } & 0xFFFF) as u32;
    if !p.is_null() {
        unsafe {
            let k = ptr::read_volatile(ptr::addr_of!((*p).ring_n));
            let slot_entry = [
                reason as u64,
                vmread(G_RIP),
                reg_at_exit(regs, 1),
                reg_at_exit(regs, 0),
                vmread(F_EXIT_QUAL),
            ];
            ptr::write_volatile(ptr::addr_of_mut!((*p).ring[(k & 15) as usize]), slot_entry);
            ptr::write_volatile(ptr::addr_of_mut!((*p).ring_n), k.wrapping_add(1));
        }
    }
    unsafe { mailbox_serve(p) };
    if !p.is_null() && is_hypervisor(reason) {
        unsafe {
            (*p).cpu_mode = MODE_COMPLETE;
            (*p).mode_n = (*p).mode_n.wrapping_add(1);
        }
        n.armed = true;
        return exit_entry(n as *mut Nested, regs);
    }
    unsafe { ap_fix_mode(n) };
    match reason {
        10 => {
            let leaf = unsafe { (*regs).rax } as u32;
            let sub = unsafe { (*regs).rcx } as u32;
            let (a, b, c, d) = crate::vmm::cpuid(leaf, sub);
            unsafe {
                (*regs).rax = a as u64;
                (*regs).rbx = b as u64;
                (*regs).rcx = c as u64;
                (*regs).rdx = d as u64;
            }
            if !p.is_null() {
                unsafe {
                    (*p).others_n = (*p).others_n.wrapping_add(1);
                    (*p).others_reason = 10;
                }
            }
            0
        }
        3 => {
            unsafe { emulate_init(p) };
            if !p.is_null() {
                unsafe {
                    (*p).init_n = (*p).init_n.wrapping_add(1);
                    (*p).boot_state = 5;
                }
            }
            3
        }
        4 => {
            let vv = (unsafe { vmread(F_EXIT_QUAL) } & 0xFF) as u8;
            unsafe { emulate_sipi(p, vv) };
            if !p.is_null() {
                unsafe { (*p).sipi_n = (*p).sipi_n.wrapping_add(1) };
            }
            3
        }
        28 => {
            unsafe { cr_access(n, regs) };
            0
        }
        31 => {
            let idx = unsafe { reg_at_exit(regs, 1) } as u32;
            if idx == 0x1B || idx == 0x802 {
                let v = crate::vmm::rdmsr(idx);
                unsafe {
                    reg_set_exit(regs, 0, v & 0xFFFF_FFFF);
                    reg_set_exit(regs, 2, v >> 32);
                }
            } else {
                let v = crate::vmm::cap_msr_read(idx);
                unsafe {
                    reg_set_exit(regs, 0, v & 0xFFFF_FFFF);
                    reg_set_exit(regs, 2, v >> 32);
                }
            }
            unsafe { msr_rip_fix() };
            0
        }
        32 => {
            let idx = unsafe { reg_at_exit(regs, 1) } as u32;
            if idx == 0x1B || idx == 0x802 {
                let val = (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF)
                    | (unsafe { reg_at_exit(regs, 2) } << 32);
                unsafe { crate::vmm::wrmsr(idx, val) };
            } else if idx == IA32_BIOS_UPDT_TRIG && !p.is_null() {
                let [exit_code, before_val, after_val] = unsafe { microcode(regs, false) };
                unsafe {
                    let n = (*p).ucode_ap[3].wrapping_add(1);
                    ptr::write_volatile(ptr::addr_of_mut!((*p).ucode_ap), [exit_code, before_val, after_val, n]);
                }
            }
            unsafe { msr_rip_fix() };
            0
        }
        13 => {
            unsafe { asm!("invd", options(nomem, nostack)) };
            0
        }
        54 => {
            unsafe { asm!("wbinvd", options(nomem, nostack)) };
            0
        }
        55 => {
            let xcr = unsafe { reg_at_exit(regs, 1) } as u32;
            let lo = unsafe { reg_at_exit(regs, 0) } as u32;
            let hi = unsafe { reg_at_exit(regs, 2) } as u32;
            unsafe { asm!("xsetbv", in("ecx") xcr, in("eax") lo, in("edx") hi, options(nomem, nostack)) };
            0
        }
        _ => {
            if !p.is_null() {
                unsafe {
                    (*p).others_n = (*p).others_n.wrapping_add(1);
                    (*p).others_reason = reason;
                }
            }
            0
        }
    }
}

static mut AP_LAST: [[u32; 6]; AP_MAX + 1] = [[0; 6]; AP_MAX + 1];
static mut AP_RING_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];
static mut AP_RING_PREV: [[u64; 3]; AP_MAX + 1] = [[u64::MAX, 0, 0]; AP_MAX + 1];
static mut AP_RING_LOST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];
static mut AP_UCODE_LAST: [u32; AP_MAX + 1] = [0; AP_MAX + 1];
const _: () = assert!(AP_MAX >= 1 && AP_MAX + 1 <= MAX_CPU);
static mut AP_REENTRY: [u64; AP_MAX + 1] = [0; AP_MAX + 1];
static mut AP_STATE: u32 = 0;
static mut RD_APICBASE_N: u32 = 0;
static mut RD_X2APIC_N: u32 = 0;
static mut WR_APICBASE_N: u32 = 0;
static mut WR_UNKNOWN_N: u32 = 0;
static mut WR_ICR_N: u32 = 0;

const MAILBOX_DUMP: u64 = 1;
const MAILBOX_READ: u64 = 2;
const MAILBOX_WRITE: u64 = 3;
const MAILBOX_TRACE: u64 = 4;

const DUMP_FIELDS: [(u32, &str); 14] = [
    (G_RIP, "rip"), (G_RSP, "rsp"), (G_RFLAGS, "rflags"), (G_CR0, "cr0"), (G_CR3, "cr3"),
    (G_CR4, "cr4"), (G_EFER, "efer"), (G_CS_SEL, "cs"), (G_ACTIVITY, "act"),
    (G_INTERRUPTIBILITY, "intr"), (F_EXIT_REASON, "reason"), (F_EXIT_QUAL, "qual"),
    (F_IDT_VECT_INFO, "idt_vect"), (C_ENTRY_INTR_INFO, "entry_intr"),
];

fn vmread_ok(field: u32) -> (u64, bool) {
    let out: u64;
    let rflags: u64;
    unsafe {
        core::arch::asm!("vmread {0}, {1}", "pushfq", "pop {2}",
            out(reg) out, in(reg) field as u64, out(reg) rflags, options(nostack));
    }
    (out, rflags & 0x41 == 0)
}

fn vmptrst_now() -> u64 {
    let mut v: u64 = u64::MAX;
    unsafe { core::arch::asm!("vmptrst [{0}]", in(reg) ptr::addr_of_mut!(v), options(nostack)) };
    v
}

#[inline]
unsafe fn ap_trace(p: *mut PerCpu, regs: *mut GuestRegisters, reason: u64, is_from_l2: bool) {
    if p.is_null() || regs.is_null() || unsafe { (*p).trace_off } != 0 {
        return;
    }
    unsafe {
        let k = ptr::read_volatile(ptr::addr_of!((*p).ring2_n));
        let slot_entry = [
            reason | ((is_from_l2 as u64) << 32),
            vmread(G_RIP),
            reg_at_exit(regs, 1),
            reg_at_exit(regs, 0),
            vmread(F_EXIT_QUAL),
        ];
        ptr::write_volatile(ptr::addr_of_mut!((*p).ring2[(k & 15) as usize]), slot_entry);
        ptr::write_volatile(ptr::addr_of_mut!((*p).ring2_n), k.wrapping_add(1));
    }
}

const RVA: u64 = 0x21F20C;
const PROLOGUE: u64 = u64::from_le_bytes([0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x08, 0x48]);
const HV_IMG: u64 = 0x415000;
const RVA2: u64 = 0x21F64C;
const PROLOGUE2: u64 = u64::from_le_bytes([0x48, 0x89, 0x5c, 0x24, 0x18, 0x48, 0x89, 0x74]);

unsafe fn dump(regs: *mut GuestRegisters, core: *mut PerCpu) {
    let before_val = crate::serial::shout_take();
    let i = unsafe { (*core).idx } as usize;
    let b = unsafe { (*core).hv_base };
    let rsp = unsafe { vmread(G_RSP) };
    let ret = unsafe { read_l2_u64(rsp) }.unwrap_or(0);
    let a5 = unsafe { read_l2_u64(rsp.wrapping_add(0x28)) }.unwrap_or(0);
    let a6 = unsafe { read_l2_u64(rsp.wrapping_add(0x30)) }.unwrap_or(0);
    crate::ser!(
        "\r\n| hvix64 FATAL core{} point=0x{:x} caller_rva=0x{:x} code=0x{:x} a2=0x{:x} a3=0x{:x} a4=0x{:x} a5=0x{:x} a6=0x{:x} base=0x{:x} rsp=0x{:x} cr3=0x{:x} tsc=0x{:x}\r\n",
        i, unsafe { vmread(G_RIP) }.wrapping_sub(b), ret.wrapping_sub(b), unsafe { reg_at_exit(regs, 1) }, unsafe { reg_at_exit(regs, 2) },
        unsafe { reg_at_exit(regs, 8) }, unsafe { reg_at_exit(regs, 9) }, a5, a6, b, rsp,
        unsafe { vmread(G_CR3) }, unsafe { core::arch::x86_64::_rdtsc() }
    );
    crate::ser!("| fatal core{} regs:", i);
    let mut k = 0usize;
    while k < 16 {
        crate::ser!(" [{}]=0x{:x}", k, unsafe { reg_at_exit(regs, k) });
        k += 1;
    }
    crate::ser!("\r\n");
    let mut q = 0u64;
    while q < 96 {
        if let Some(v) = unsafe { read_l2_u64(rsp.wrapping_add(8 * q)) } {
            let r = v.wrapping_sub(b);
            if r < HV_IMG {
                crate::ser!("| fatal core{} stack +0x{:x} = rva 0x{:x}\r\n", i, 8 * q, r);
            } else if v != 0 {
                crate::ser!("| fatal core{} stack +0x{:x} = 0x{:x}\r\n", i, 8 * q, v);
            }
        }
        q += 1;
    }
    crate::ser!("| fatal core{} code before the return (from 0x{:x}):", i, ret.wrapping_sub(b).wrapping_sub(64));
    let mut c = 0u64;
    while c < 8 {
        match unsafe { read_l2_u64(ret.wrapping_sub(64).wrapping_add(8 * c)) } {
            Some(v) => crate::ser!(" {:016x}", v.swap_bytes()),
            None => crate::ser!(" NOTMAPPED"),
        }
        c += 1;
    }
    crate::ser!("\r\n");
    unsafe { dump_core(i, core) };
    crate::ser!("| fatal end of dump core{}\r\n", i);
    crate::serial::shout_release(before_val);
}

const CTLS33_FIELDS: [(u32, &str); 30] = [
    (F_EXIT_REASON, "reason"), (F_EXIT_QUAL, "qual"), (F_VM_INSTR_ERROR, "instr_err"),
    (G_RIP, "rip"), (G_RSP, "rsp"), (G_RFLAGS, "rflags"), (G_CR0, "cr0"), (G_CR3, "cr3"),
    (G_CR4, "cr4"), (G_EFER, "efer"), (G_DR7, "dr7"), (G_DEBUGCTL, "debugctl"),
    (G_CS_SEL, "cs"), (G_CS_AR, "cs_ar"), (G_CS_LIMIT, "cs_lim"), (G_CS_BASE, "cs_base"),
    (G_SS_SEL, "ss"), (G_SS_AR, "ss_ar"), (G_TR_SEL, "tr"), (G_TR_AR, "tr_ar"),
    (G_LDTR_AR, "ldtr_ar"), (G_GDTR_LIMIT, "gdtr_lim"), (G_IDTR_LIMIT, "idtr_lim"),
    (G_ACTIVITY, "act"), (G_INTERRUPTIBILITY, "intr"), (G_PENDING_DBG, "pend_dbg"),
    (G_LINK_PTR, "link"), (C_ENTRY_CTLS, "entry_ctls"), (C_ENTRY_INTR_INFO, "entry_intr"),
    (C_PROCBASED2, "proc2"),
];

unsafe fn ap_dump33(p: *mut PerCpu) {
    if p.is_null() {
        return;
    }
    let k = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ctls33_n)) };
    if k == 0 {
        let mut r = [0u64; 32];
        let mut i = 0usize;
        while i < CTLS33_FIELDS.len() {
            r[i] = vmread(CTLS33_FIELDS[i].0);
            i += 1;
        }
        r[30] = vmptrst_now();
        r[31] = unsafe { core::arch::x86_64::_rdtsc() };
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).e33), r) };
    }
    unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).ctls33_n), k.wrapping_add(1)) };
}

static mut CTLS33_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];

unsafe fn ctls33_print(i: usize, p: *mut PerCpu) {
    if p.is_null() || i > AP_MAX {
        return;
    }
    let k = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ctls33_n)) };
    let before_val = unsafe { CTLS33_LAST[i] };
    if k == before_val {
        return;
    }
    unsafe { CTLS33_LAST[i] = k };
    if before_val == 0 {
        let r = unsafe { ptr::read_volatile(ptr::addr_of!((*p).e33)) };
        crate::ser!("| ap{}: L2 ENTRY FAILED (first of {}) vmcs=0x{:x}:", i, k, r[30]);
        let mut j = 0usize;
        while j < CTLS33_FIELDS.len() {
            crate::ser!(" {}=0x{:x}", CTLS33_FIELDS[j].1, r[j]);
            if j == 14 {
                crate::ser!("\r\n| ap{}: L2 ENTRY FAILED (continued):", i);
            }
            j += 1;
        }
        crate::ser!("\r\n");
    } else {
        crate::ser!("| ap{}: failed L2 entries: {} in total\r\n", i, k);
    }
}

unsafe fn mailbox_serve(p: *mut PerCpu) {
    if p.is_null() {
        return;
    }
    let k = unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_n)) };
    if k == unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_done)) } {
        return;
    }
    let [op, field_enc, val] = unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_req)) };
    let mut r = [0u64; 18];
    match op {
        MAILBOX_DUMP => {
            let mut i = 0usize;
            while i < DUMP_FIELDS.len() {
                r[i] = vmread(DUMP_FIELDS[i].0);
                i += 1;
            }
        }
        MAILBOX_READ => {
            let (v, ok) = vmread_ok(field_enc as u32);
            r[0] = v;
            r[1] = ok as u64;
        }
        MAILBOX_WRITE => {
            let (v, ok) = vmread_ok(field_enc as u32);
            r[0] = v;
            r[1] = ok as u64;
            r[2] = vmwrite(field_enc as u32, val) as u64;
            r[3] = vmread_ok(field_enc as u32).0;
        }
        MAILBOX_TRACE => {
            unsafe { (*p).trace_off = (val == 0) as u8 };
            r[0] = val;
        }
        _ => {}
    }
    r[14] = vmptrst_now();
    r[15] = unsafe { core::arch::x86_64::_rdtsc() };
    r[16] = op;
    r[17] = field_enc;
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*p).mailbox_result), r);
        ptr::write_volatile(ptr::addr_of_mut!((*p).mailbox_done), k);
    }
}

static mut CMD_KEY: u64 = 0;
static mut MAILBOX_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];

unsafe fn mailbox_print(i: usize, p: *mut PerCpu) {
    if p.is_null() || i > AP_MAX {
        return;
    }
    let k = unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_done)) };
    if k == unsafe { MAILBOX_LAST[i] } {
        return;
    }
    unsafe { MAILBOX_LAST[i] = k };
    let r = unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_result)) };
    let age_us = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(r[15]) / (TSC_HZ / 1_000_000);
    crate::ser!("| RSP-P core{} #{} vmcs=0x{:x} age={}us", i, k, r[14], age_us);
    match r[16] {
        MAILBOX_DUMP => {
            let mut j = 0usize;
            while j < DUMP_FIELDS.len() {
                crate::ser!(" {}=0x{:x}", DUMP_FIELDS[j].1, r[j]);
                j += 1;
            }
        }
        MAILBOX_READ => crate::ser!(" read field 0x{:x} = 0x{:x} ({})", r[17], r[0],
            if r[1] != 0 { "ok" } else { "VMREAD failed" }),
        MAILBOX_WRITE => crate::ser!(" write field 0x{:x}: before 0x{:x} ({}) vmwrite={} now 0x{:x}", r[17], r[0],
            if r[1] != 0 { "ok" } else { "VMREAD failed" }, if r[2] != 0 { "ok" } else { "FAILED" }, r[3]),
        MAILBOX_TRACE => crate::ser!(" full engine ring {}", if r[0] != 0 { "on" } else { "off" }),
        x => crate::ser!(" unknown operation {}", x),
    }
    crate::ser!("\r\n");
}

unsafe fn mailbox_send(n: *mut Nested, i: usize, op: u64, field_enc: u64, val: u64, waiting_ms: u64) {
    let pcpu = unsafe { (*n).pcpu };
    if pcpu == 0 {
        crate::ser!("| RSP-ERR mailbox: per-core page missing\r\n");
        return;
    }
    let p = unsafe { (pcpu as *mut PerCpu).add(i) };
    let k = unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_n)) }.wrapping_add(1);
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*p).mailbox_req), [op, field_enc, val]);
        ptr::write_volatile(ptr::addr_of_mut!((*p).mailbox_n), k);
    }
    if i == 0 {
        unsafe { mailbox_serve(p) };
    } else {
        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_done)) } != k {
            if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) > waiting_ms * (TSC_HZ / 1000) {
                crate::ser!("| RSP-P core{} #{} NOT SERVED in {} ms: the core had no exit (stopped, or in L2 without exits)\r\n",
                    i, k, waiting_ms);
                return;
            }
            core::hint::spin_loop();
        }
    }
    unsafe { mailbox_print(i, p) };
}

unsafe fn print_ring(i: usize, label_name: &str, ring: *const [[u64; 5]; 16], np: *const u64) {
    let n1 = unsafe { ptr::read_volatile(np) };
    let copy_shadow = unsafe { ptr::read_volatile(ring) };
    let n2 = unsafe { ptr::read_volatile(np) };
    let source = n1.saturating_sub(16);
    crate::ser!("| RSP-F core{} ring {}: {} exits in total, last {} printed\r\n", i, label_name, n1, n1 - source);
    let mut k = source;
    while k < n1 {
        let e = copy_shadow[(k & 15) as usize];
        crate::ser!(
            "| RSP-F core{} {} #{} {}reason={} rip=0x{:x} rcx=0x{:x} rax=0x{:x} qual=0x{:x}{}\r\n",
            i, label_name, k + 1, if e[0] >> 32 != 0 { "L2 " } else { "L1 " }, e[0] & 0xFFFF_FFFF, e[1], e[2], e[3], e[4],
            if n2.wrapping_sub(k) > 16 { " (rewritten during the copy)" } else { "" }
        );
        k += 1;
    }
}

unsafe fn dump_core(i: usize, p: *mut PerCpu) {
    if p.is_null() {
        return;
    }
    let ctx = unsafe { (*p).ctx };
    let (e1, e2) = if ctx.is_null() {
        (0, 0)
    } else {
        unsafe { ((*ctx).stats[S_EXITS], (*ctx).stats2[S2_EXITS]) }
    };
    let uc = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ucode_ap)) };
    crate::ser!(
        "| RSP-F core{}: mode={} changes={} boot=0x{:x} init={} sipi={} others={} (last {}) vm_err=0x{:x} ia32e={} exit_l1={} exit_l2={} trace={} mailbox={}/{} ucode=[{},0x{:x},0x{:x},{}] fatal={} hv=0x{:x}\r\n",
        i, unsafe { (*p).cpu_mode }, unsafe { (*p).mode_n }, unsafe { (*p).boot_state }, unsafe { (*p).init_n },
        unsafe { (*p).sipi_n }, unsafe { (*p).others_n }, unsafe { (*p).others_reason }, unsafe { (*p).vm_err },
        unsafe { (*p).ia32e }, e1, e2, if unsafe { (*p).trace_off } == 0 { "yes" } else { "no" },
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_done)) },
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).mailbox_n)) },
        uc[0], uc[1], uc[2], uc[3], unsafe { (*p).dr0_state }, unsafe { (*p).hv_base }
    );
    let (o, s, pe, q) = unsafe {
        (
            ptr::read_volatile(ptr::addr_of!((*p).occ)),
            ptr::read_volatile(ptr::addr_of!((*p).discard)),
            ptr::read_volatile(ptr::addr_of!((*p).lost_vmcs)),
            ptr::read_volatile(ptr::addr_of!((*p).seq_rip)),
        )
    };
    crate::ser!(
        "| RSP-F core{} VMCS table: used={} active={} max={} capacity={} rejected_full={} discards={} (last 0x{:x} -> 0x{:x}, {}) lost={} (last 0x{:x}) seqlock retries={} (max {}) forced={}\r\n",
        i, o[0], o[1], o[2], o[3], o[4], s[0], s[1], s[2], if s[0] == 0 { "none" } else { type_discard(s[4] >> 8) },
        pe[0], pe[1], q[0], q[4], q[1]
    );
    if i != 0 {
        crate::ser!("| RSP-F core{} VMCS copied from other cores: {} (last 0x{:x} from core {}, {}); closed entries discarded: {}\r\n", i, unsafe { (*p).migr[0] }, unsafe { (*p).migr[1] }, unsafe { (*p).migr[2] }, if unsafe { (*p).migr[3] } & 0x10000 != 0 { "still active there" } else { "closed" }, unsafe { (*p).discards });
        crate::ser!("| RSP-F core{} VMLAUNCH/VMRESUME rejected for launch state: {}\r\n", i, unsafe { ptr::read_volatile(ptr::addr_of!((*p).rejections)) }[0]);
        crate::ser!("| RSP-F core{} failed L2 entries: {}\r\n", i, unsafe { ptr::read_volatile(ptr::addr_of!((*p).ctls33_n)) });
        unsafe { CTLS33_LAST[i] = 0 };
        unsafe { ctls33_print(i, p) };
        unsafe { print_ring(i, "reduced", ptr::addr_of!((*p).ring), ptr::addr_of!((*p).ring_n)) };
        unsafe { print_ring(i, "complete", ptr::addr_of!((*p).ring2), ptr::addr_of!((*p).ring2_n)) };
    } else {
        unsafe { print_ring(i, "complete", ptr::addr_of!((*p).ring2), ptr::addr_of!((*p).ring2_n)) };
    }
    let t = watch_tsc();
    let (vf, wd) = unsafe { (ptr::read_volatile(ptr::addr_of!((*p).vmfail)), ptr::read_volatile(ptr::addr_of!((*p).watch_wd))) };
    crate::ser!(
        "| RSP-F core{}: inside_thinhv={} (reason {} from {}) age_exit_l1={} age_exit_l2={} l2_ticks_in_a_row={} vmfail={} (last: reason {} code 0x{:x} rip=0x{:x}) watchdog_off={} watchdog_value={} (pin 0x{:x} timer 0x{:x}) nmi={} ap_lines_lost={}\r\n",
        i, D157Ms(unsafe { ptr::read_volatile(ptr::addr_of!((*p).watch_l0)) }, t),
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).l0_rsn)) } & 0xFFFF,
        if unsafe { ptr::read_volatile(ptr::addr_of!((*p).l0_rsn)) } >> 32 != 0 { "L2" } else { "L1" },
        D157Ms(unsafe { ptr::read_volatile(ptr::addr_of!((*p).last_l1)) }, t),
        D157Ms(unsafe { ptr::read_volatile(ptr::addr_of!((*p).last_l2)) }, t),
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).tick_l2)) },
        vf[0], vf[1], vf[2], vf[3], wd[0], wd[1], wd[2], wd[3],
        unsafe { ptr::read_volatile(ptr::addr_of!((*p).nmi)) }, crate::serial::shout_lost()
    );
}

unsafe fn dump_all_cores(n: *mut Nested) {
    let nn = unsafe { &*n };
    crate::ser!("| RSP-F start: exit_l1={} exit_l2={} eoi={} inj={} d1={} ram=0x{:x}\r\n",
        nn.stats[S_EXITS], nn.stats2[S2_EXITS], unsafe { CLOCK_EOI_N }, unsafe { CLOCK_INJ_N },
        unsafe { WR_D1 }, nn.ram_top);
    if nn.pcpu == 0 {
        crate::ser!("| RSP-F end: per-core page missing\r\n");
        return;
    }
    let how_many_n = if nn.ap_pool == 0 { 0 } else { unsafe { (*(nn.ap_pool as *const ApPool)).prepared as usize } };
    let base = nn.pcpu as *mut PerCpu;
    let mut i = 0usize;
    while i <= how_many_n && i <= AP_MAX {
        unsafe { dump_core(i, base.add(i)) };
        unsafe { mailbox_send(n, i, MAILBOX_DUMP, 0, 0, 200) };
        i += 1;
    }
    crate::ser!("| RSP-F end: {} cores\r\n", i);
}

fn await_tsc(cycle_count: u64) {
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) < cycle_count {
        core::hint::spin_loop();
    }
}

unsafe fn reset_platform() {
    crate::serial::sync_mode();
    crate::ser!("| RSP-B platform reset: 0xCF9 <- 0x02, then 0x06 (PCH hard reset)\r\n");
    unsafe {
        core::arch::asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x02u8, options(nomem, nostack, preserves_flags));
    }
    await_tsc(TSC_HZ / 10_000);
    unsafe {
        core::arch::asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x06u8, options(nomem, nostack, preserves_flags));
    }
    await_tsc(TSC_HZ / 2);
    crate::ser!("| RSP-B 0xCF9 did not reset within 500 ms: trying 0x64 <- 0xFE\r\n");
    unsafe {
        core::arch::asm!("out dx, al", in("dx") 0x64u16, in("al") 0xFEu8, options(nomem, nostack, preserves_flags));
    }
    await_tsc(TSC_HZ / 2);
    crate::ser!("| RSP-B no reset worked: the engine continues\r\n");
}

unsafe fn ap_report(n: &Nested) {
    if n.pc_idx != 0 || n.pcpu == 0 {
        return;
    }
    unsafe { msr_report(n) };
    unsafe { seen_report() };
    if n.ap_pool == 0 {
        return;
    }
    let how_many_n = unsafe { (*(n.ap_pool as *const ApPool)).prepared as usize };
    let base = n.pcpu as *mut PerCpu;
    let mut i = 1usize;
    while i <= how_many_n && i <= AP_MAX {
        unsafe { ap_report_one(i, base.add(i)) };
        i += 1;
    }
}

static mut MSR_CAP_LAST: (u32, u32, u32) = (0, 0, 0);

unsafe fn msr_report(n: &Nested) {
    if n.pc_idx != 0 {
        return;
    }
    let p = n.pcpu as *const PerCpu;
    if p.is_null() {
        return;
    }
    let (cap_n, mask, pass_n, pass_last) =
        unsafe { ((*p).msr_cap_n, (*p).msr_cap_mask, (*p).msr_pass_n, (*p).msr_pass_last) };
    let last = unsafe { MSR_CAP_LAST };
    if mask == last.0 && pass_n == last.1 {
        return;
    }
    unsafe { MSR_CAP_LAST = (mask, pass_n, pass_last) };
    crate::ser!(
        "| msr: emulated capability={} indexes=0x{:05x} passthrough={} (last 0x{:x})\r\n",
        cap_n,
        mask,
        pass_n,
        pass_last
    );
}

unsafe fn ap_report_one(i: usize, p: *mut PerCpu) {
    if p.is_null() {
        return;
    }
    let (init, sipi, others, err, boot_state) = unsafe {
        ((*p).init_n, (*p).sipi_n, (*p).others_n, (*p).vm_err, (*p).boot_state)
    };
    let (cpu_mode, mode_n) = unsafe { ((*p).cpu_mode, (*p).mode_n) };
    if unsafe { AP_STATE } & (1 << (i as u32)) == 0 {
        let (ab, fc, vb, cx) =
            unsafe { ((*p).apic_base, (*p).feat_ctl, (*p).vmx_basic, (*p).cpuid_ecx) };
        if ab != 0 || fc != 0 {
            unsafe { AP_STATE |= 1 << (i as u32) };
            crate::ser!(
                "| ap{}: state apic_base=0x{:x} x2apic={} feat_ctl=0x{:x} vmx={} vmx_basic=0x{:x} cpuid_ecx=0x{:x}\r\n",
                i, ab, if ab & (1 << 10) != 0 { 1 } else { 0 }, fc,
                if cx & (1 << 5) != 0 { 1 } else { 0 }, vb, cx
            );
        }
    }
    let last_one = unsafe { (*p).others_reason };
    let (reentry_ko, reentry_err) = if unsafe { (*p).ctx }.is_null() {
        (0, 0)
    } else {
        let v = unsafe { (*(*p).ctx).stats2[7] };
        ((v & 1) as u32, (v >> 32) as u32)
    };
    let last = unsafe { AP_LAST[i] };
    let changed = last[0] != init || last[1] != sipi || last[3] != err || last[4] != boot_state || last[5] != cpu_mode as u32;
    let others_many = others.wrapping_sub(last[2]) >= 64;
    if (changed || others_many) && reentry_ko == 0 {
        unsafe { AP_LAST[i] = [init, sipi, others, err, boot_state, cpu_mode as u32] };
        crate::ser!(
            "| ap{}: init={} sipi={} others={} (last reason={}) vm_err=0x{:x} boot=0x{:x} ia32e={} (ia32e_changes={}) mode={} (changes={})\r\n",
            i,
            init,
            sipi,
            others,
            last_one,
            err,
            boot_state,
            unsafe { (*p).ia32e },
            unsafe { (*p).ia32e_n },
            cpu_mode,
            mode_n
        );
    }
    let rn = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ring_n)) };
    let mut k = unsafe { AP_RING_LAST[i] };
    if rn.wrapping_sub(k) > 16 {
        unsafe { AP_RING_LOST[i] += rn - 16 - k };
        k = rn - 16;
    }
    while k < rn {
        let e = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ring[(k & 15) as usize])) };
        let now_val = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ring_n)) };
        let lost_count = unsafe { AP_RING_LOST[i] };
        let prev_val = unsafe { AP_RING_PREV[i] };
        let printed = |v: u64| v >= 2 && v.is_power_of_two();
        if now_val.wrapping_sub(k) > 16 {
            unsafe { AP_RING_LOST[i] += 1 };
        } else if e[0] == prev_val[0] && e[1] == prev_val[1] {
            let times = prev_val[2] + 1;
            unsafe { AP_RING_PREV[i][2] = times };
            if printed(times) {
                crate::ser!(
                    "| ap{}: ring [repeated {} times] reason={} rip=0x{:x} lost={}\r\n",
                    i, times, e[0], e[1], lost_count
                );
            }
        } else {
            if prev_val[2] != 0 && !printed(prev_val[2]) {
                crate::ser!(
                    "| ap{}: ring [repeated {} times] reason={} rip=0x{:x} lost={}\r\n",
                    i, prev_val[2], prev_val[0], prev_val[1], lost_count
                );
            }
            crate::ser!(
                "| ap{}: ring #{} reason={} rip=0x{:x} rcx=0x{:x} rax=0x{:x} qual=0x{:x} lost={}\r\n",
                i, k + 1, e[0], e[1], e[2], e[3], e[4], lost_count
            );
            unsafe { AP_RING_PREV[i] = [e[0], e[1], 0] };
        }
        k += 1;
    }
    unsafe { AP_RING_LAST[i] = k };
    let uc = unsafe { ptr::read_volatile(ptr::addr_of!((*p).ucode_ap)) };
    if uc[3] != unsafe { AP_UCODE_LAST[i] } {
        unsafe { AP_UCODE_LAST[i] = uc[3] };
        let what_kind = match uc[0] {
            1 => "not mapped",
            2 => "invalid header",
            3 => "not contiguous",
            4 => "triggered",
            _ => "?",
        };
        crate::ser!(
            "| ap{}: ucode: WRMSR 0x79 n={} outcome={} ({}) rev 0x{:x} -> 0x{:x}\r\n",
            i, uc[3], uc[0], what_kind, uc[1], uc[2]
        );
    }
    unsafe { mailbox_print(i, p) };
    unsafe { ctls33_print(i, p) };
    unsafe { migration_print(i, p) };
    unsafe { rejections_print(i, p) };
    unsafe { table_print(i, p) };
    if reentry_ko != 0 {
        let now_val = (reentry_err as u64) | (1u64 << 32);
        if unsafe { AP_REENTRY[i] } != now_val {
            unsafe { AP_REENTRY[i] = now_val };
            crate::ser!(
                "| ap{}: VMRESUME REJECTED by the hardware, vm_instr_error=0x{:x} (init={} sipi={} boot=0x{:x}) the core is stopped in root: no more exits will come\r\n",
                i,
                reentry_err,
                init,
                sipi,
                boot_state
            );
        }
    }
}

static mut LIVE_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];
static mut LIVE_STOPPED: [u8; AP_MAX + 1] = [0; AP_MAX + 1];
static mut LIVE_TSC: u64 = 0;

unsafe fn scan_liveness(n: &Nested) {
    if n.pc_idx != 0 || n.pcpu == 0 || n.ap_pool == 0 {
        return;
    }
    let now_val = unsafe { core::arch::x86_64::_rdtsc() };
    let after_val = unsafe { LIVE_TSC };
    if after_val != 0 && now_val.wrapping_sub(after_val) < TSC_HZ {
        return;
    }
    unsafe { LIVE_TSC = now_val };
    let how_many_n = unsafe { (*(n.ap_pool as *const ApPool)).prepared as usize };
    let base = n.pcpu as *mut PerCpu;
    let mut i = 1usize;
    while i <= how_many_n && i <= AP_MAX {
        let p = unsafe { base.add(i) };
        if !p.is_null() {
            let (boot_state, init, sipi, others, cpu_mode) = unsafe {
                ((*p).boot_state, (*p).init_n, (*p).sipi_n, (*p).others_n, (*p).cpu_mode)
            };
            if boot_state != 0 {
                let ctx = unsafe { (*p).ctx };
                let exits = if ctx.is_null() {
                    0
                } else {
                    unsafe { (*ctx).stats[S_EXITS] }
                };
                let exits2 = if ctx.is_null() {
                    0
                } else {
                    unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).stats2[S2_EXITS])) }
                };
                let tot = exits
                    .wrapping_add(exits2)
                    .wrapping_add(init as u64)
                    .wrapping_add(sipi as u64)
                    .wrapping_add(others as u64);
                let last = unsafe { LIVE_LAST[i] };
                if tot == last {
                    if unsafe { LIVE_STOPPED[i] } == 0 {
                        unsafe { LIVE_STOPPED[i] = 1 };
                        crate::ser!(
                            "| alive: ap{} STOPPED for ~1 s (no counter moved: exit={} init={} sipi={} others={} mode={} reason={} boot=0x{:x})\r\n",
                            i, exits, init, sipi, others, cpu_mode, unsafe { (*p).others_reason }, boot_state
                        );
                        unsafe { watch_where(i, p, 0) };
                        unsafe { dump_core(i, p) };
                    }
                } else {
                    if unsafe { LIVE_STOPPED[i] } != 0 {
                        unsafe { LIVE_STOPPED[i] = 0 };
                        crate::ser!(
                            "| alive: ap{} is moving again (exit={} init={} sipi={} others={} mode={})\r\n",
                            i, exits, init, sipi, others, cpu_mode
                        );
                    }
                    unsafe { LIVE_LAST[i] = tot };
                }
            }
        }
        i += 1;
    }
}

pub const PC_PAGES: usize = (MAX_CPU * core::mem::size_of::<PerCpu>() + 0xFFF) / 0x1000;

const _: () = assert!(core::mem::size_of::<PerCpu>() <= 0x1000);

const _: () = assert!(core::mem::size_of::<Nested>() <= 0xF00);

#[repr(C)]
pub struct Nested {
    rev_id: u32,
    pub pc_idx: u16,
    /// Pages for VMCS shadowing, see `shadow::prepare`. 0: the CPU does not support it, or it is not built in.
    shadow_pages: u64,
    /// This core has used them.
    shadow_used: bool,
    pub ram_top: u64,
    pub pcpu: u64,
    pub ap_pool: u64,
    vmx_on: bool,
    pub under_hv: bool,
    vmxon_gpa: u64,
    cur: i32,
    tab: *mut Table,

    vmcs01: u64,
    pub vmcs02: u64,
    vmcs02_cleared: bool,
    l2_launched: bool,
    l2_entry: u32,
    enter_l2: u64,
    regs02: *mut GuestRegisters,
    eptp: u64,
    pub eptp12: u64,
    msr_bitmap: u64,
    host_pml4: u64,
    host_gdt_base: u64,
    host_tss: u64,
    host_cs: u16,
    host_tr: u16,
    host_rsp2: u64,
    host_rip2: u64,
    nrefl: u32,
    refl_f: [u32; REFL_MAX],
    refl_v: [u64; REFL_MAX],

    pub xmm_sp1: u64,
    pub xmm01: [u64; 32],

    pub stats: [u64; 8],
    pub stats2: [u64; 8],
    pub trace: [[u64; 5]; 16],
    pub trace2: [[u64; 8]; 16],
    pub hits: u64,
    pub rets: u64,
    pub last_reason: u64,
    pub hits2: u64,
    pub rets2: u64,
    pub last_reason2: u64,
    pub merge_ok: u64,
    pub merge_bad: u64,
    pub merge_first: u32,
    pub merge_n: u64,
    pub l1_fail: u64,
    pub refl_fail: u64,

    pub caps: [u64; 12],
    pub l1ctl: [u64; 6],
    pub l1msr: [u64; 6],
    msr_bitmap02: u64,
    pub msr_rd: u64,
    pub msr_wr: u64,

    fb_base: u64,
    fb_stride: u64,
    fb_w: u32,
    fb_h: u32,
    fb_on: bool,
    pub seen_l1: u64,
    pub seen_l2: u64,
    pub fb_flags: u64,
    pub unhandled: u64,
    pub vmcalls: u64,
    pub journal: *mut crate::journal::Journal,
    pub armed: bool,
    pub wd_armed: bool,
    pub hv_vtl0: u64,
    pub hv_vtl1: u64,
    pub cpuid_n: u64,
    pub prev_cmos: u64,
    l1ctl_saved: bool,
    pub prev_payload: [u8; 5],
    pub prev_event: u8,
    fb_tick: u64,
    pub pm_n: u64,
    pub t_ent: u64,
    pub t_tot: u64,
    pub t_n: u64,

    pub loc_code: u64,
    pub loc_gva: u64,
    pub loc_val: u64,
    pub loc_info: u64,
    pub loc_qual: u64,

    pub probe: [u64; 8],

    pub ntrace: u64,
    pub ntrace2: u64,

    bs: *const BootServices,
    pub post_arm: u32,
    pub channel: u64,
}

const LOC_GVA: u64 = 1;
const LOC_ALIGN: u64 = 2;
const LOC_READ: u64 = 3;
const LOC_PHYS: u64 = 4;
const LOC_VMXON_PTR: u64 = 5;
const LOC_REV: u64 = 6;

const S_EXITS: usize = 0;
const S_VMREAD: usize = 1;
const S_VMWRITE: usize = 2;
const S_FAILS: usize = 3;
const S_VMFUNC: usize = 4;
const S_VMLAUNCH: usize = 5;
const S_NULLREGS: usize = 6;
const S_CR_ACCESS: usize = 7;

const S2_EXITS: usize = 0;
const S2_REFL: usize = 1;
const S2_NOSHADOW: usize = 2;
const S2_NOVMCS01: usize = 3;
const S2_LAST_VPID: usize = 4;
const S2_LAST_EPTP: usize = 5;
const S2_TICK_TOT: usize = 6;

const VPID_REAL: u16 = 1;

const EXIT_PREEMPT: u32 = 52;
pub(crate) const WD_OFF: usize = 0xF00;
const WD_SLOT: usize = 16;
const _: () = assert!(WD_OFF + WD_SLOT * 8 <= 0x1000);
const _: () = assert!(core::mem::size_of::<Nested>() <= WD_OFF);
pub(crate) const WD_MAGIC: u64 = 0x5744_4731;
pub(crate) const WD_TICKS: u64 = 0x4_0000;
pub(crate) const WD_STUCK: u64 = 64;
const TICK_L2: u64 = 0x80000;
const SAMPLE_T1: u64 = 25_000_000_000;
const SAMPLE_JUMP: u64 = 1 << 40;
static mut CLOCK_EOI_N: u64 = 0;
static mut CLOCK_INJ_N: u64 = 0;
static mut HB_RAG: [u32; 64] = [0; 64];
static mut UNHANDLED_N: u32 = 0;
static mut T52: u32 = 0;
static mut MISC: bool = false;
static mut HB_TSC: u64 = 0;
const TSC_HZ: u64 = 2_904_000_000;

static mut QUIET_UNTIL: u64 = 0;

#[inline]
pub(crate) fn quiet() -> bool {
    unsafe { QUIET_UNTIL != 0 && core::arch::x86_64::_rdtsc() < QUIET_UNTIL }
}

const PROF_N: usize = 40;
static mut PROF_RIP: [u64; PROF_N] = [0; PROF_N];
static mut PROF_CNT: [u32; PROF_N] = [0; PROF_N];
static mut PROF_IF0: [u32; PROF_N] = [0; PROF_N];
static mut PROF_TOT: u64 = 0;
static mut PROF_LOST: u64 = 0;
unsafe fn profile_sample(rip: u64, rflags: u64) {
    unsafe { PROF_TOT += 1 };
    let if0 = (rflags >> 9) & 1 == 0;
    let mut i = 0;
    while i < PROF_N {
        if unsafe { PROF_RIP[i] } == rip {
            unsafe { PROF_CNT[i] += 1 };
            if if0 { unsafe { PROF_IF0[i] += 1 } };
            return;
        }
        if unsafe { PROF_RIP[i] } == 0 {
            unsafe { PROF_RIP[i] = rip; PROF_CNT[i] = 1; PROF_IF0[i] = if0 as u32 };
            return;
        }
        i += 1;
    }
    unsafe { PROF_LOST += 1 };
}
const PSTK_N: usize = 6;
const PSTK_D: usize = 40;
static mut PSTK_RIP: [u64; PSTK_N] = [0; PSTK_N];
static mut PSTK_RSP: [u64; PSTK_N] = [0; PSTK_N];
static mut PSTK_STACK: [[u64; PSTK_D]; PSTK_N] = [[0; PSTK_D]; PSTK_N];
static mut PSTK_REG: [[u64; 6]; PSTK_N] = [[0; 6]; PSTK_N];
static mut PSTK_W: usize = 0;
static mut PSTK_TOT: u64 = 0;
static mut PSTK_BASE: u64 = 0;
const STALL_N: usize = 48;
const STALL_RVA0: u64 = 0x208F60;
const STALL_RVA1: u64 = 0x209800;
static mut TSC: [u64; STALL_N] = [0; STALL_N];
static mut PM: [u32; STALL_N] = [0; STALL_N];
static mut RSI: [u64; STALL_N] = [0; STALL_N];
static mut R8: [u64; STALL_N] = [0; STALL_N];
static mut STALL_W: usize = 0;
static mut TOT: u64 = 0;
const Q_VPSTART_EN: u64 = 0xFC1D30;
const Q_START_VP: u64 = 0xFC1D38;
const Q_STARTUP_BLOCK: u64 = 0xFC3E40;
static mut KBASE: u64 = 0;
static mut LAST_VMCALL_RIP: u64 = 0;
static mut VMCALL_N: u64 = 0;
const HYPERCALL_N: usize = 8;
static mut REG: [[u64; 5]; HYPERCALL_N] = [[0; 5]; HYPERCALL_N];
static mut NV: usize = 0;
static mut HA: [u32; 256] = [0; 256];
static mut HC: [u32; 256] = [0; 256];
static mut HD: [u32; 256] = [0; 256];
static mut INJ: u64 = 0;
static mut INJ_VEC: [u32; 256] = [0; 256];
static mut STIMER: u64 = 0;
const KUSD: u64 = 0xFFFF_F780_0000_0000;
static mut S1: [u64; 4] = [0; 4];
static mut RIP1: u64 = 0;
static mut RFL1: u64 = 0;
static mut PROC1: u64 = 0;
static mut DONE: bool = false;
const TRAP_ICR: bool = true;
const ICR_OFF: usize = 0x906;
const EOI_OFF: usize = 0x901;
static mut MB02: u64 = 0;
static mut MB12: u64 = 0;
static mut PRIV: u64 = 0;
static mut EOI_N: u64 = 0;
static mut STARTVP_099_RDX: u64 = 0;
static mut STARTVP_099_RCX: u64 = 0;
static mut STARTVP_099_RAX: u64 = 0;
static mut HD_RDX: [u32; 256] = [0; 256];
static mut HD_RCX: [u32; 256] = [0; 256];
const L1ICR_N: usize = 16;
static mut L1_V: [u64; L1ICR_N] = [0; L1ICR_N];
static mut L1_T: [u64; L1ICR_N] = [0; L1ICR_N];
static mut L1_W: usize = 0;
static mut L1_N: u64 = 0;
static mut L1_MODES: [u32; 8] = [0; 8];
const L2ICR_N: usize = 16;
static mut L2ICR_V: [u64; L2ICR_N] = [0; L2ICR_N];
static mut L2ICR_T: [u64; L2ICR_N] = [0; L2ICR_N];
static mut L2ICR_W: usize = 0;
static mut L2ICR_TOT: u64 = 0;
static mut MODES: [u32; 8] = [0; 8];
fn l2icr_mode(m: u64) -> &'static str {
    match m {
        0 => "fixed",
        1 => "lowest",
        2 => "SMI",
        4 => "NMI",
        5 => "INIT",
        6 => "SIPI",
        7 => "ExtINT",
        _ => "reserved",
    }
}
fn plausible(v: u64) -> bool {
    v == 0 || v >= 0xFFFF_8000_0000_0000
}
unsafe fn profile_stack(regs: *mut GuestRegisters) {
    unsafe {
        let w = PSTK_W;
        let rip = vmread(G_RIP);
        let rsp = vmread(G_RSP);
        PSTK_RIP[w] = rip;
        PSTK_RSP[w] = rsp;
        let mut i = 0;
        while i < PSTK_D {
            PSTK_STACK[w][i] = read_l2_u64(rsp + (i as u64) * 8).unwrap_or(0);
            i += 1;
        }
        PSTK_REG[w] = [
            reg_at_exit(regs, 8),
            reg_at_exit(regs, 3),
            reg_at_exit(regs, 6),
            reg_at_exit(regs, 12),
            reg_at_exit(regs, 13),
            reg_at_exit(regs, 15),
        ];
        if PSTK_BASE == 0 {
            PSTK_BASE = base_kernel(rip);
        }
        PSTK_W = (w + 1) % PSTK_N;
        PSTK_TOT += 1;
        let kb = PSTK_BASE;
        if kb != 0 && rip >= kb + STALL_RVA0 && rip < kb + STALL_RVA1 {
            let pm: u32;
            core::arch::asm!("in eax, dx", in("dx") 0x1808u16, out("eax") pm, options(nomem, nostack, preserves_flags));
            let w49 = STALL_W;
            TSC[w49] = core::arch::x86_64::_rdtsc();
            PM[w49] = pm & 0xFF_FFFF;
            RSI[w49] = reg_at_exit(regs, 6);
            R8[w49] = reg_at_exit(regs, 8);
            STALL_W = (w49 + 1) % STALL_N;
            TOT += 1;
        }
    }
}
static mut SAMPLE_LAST: u64 = 0;
static mut SAMPLE_TIME: u64 = 0;
static mut CHANGES_VMCS: u64 = 0;
static mut SILENCE_L2: bool = false;
const HV_PROC: u64 = 0xffff_e800_004a_c050;
const SEEN_N: usize = 4096;
const EPT_SEEN_N: usize = 32;
static mut EPT_SEEN: [u64; EPT_SEEN_N] = [0; EPT_SEEN_N];
static mut EPT_FULL_TOLD: bool = false;

unsafe fn remember_eptp(e: u64) {
    if e == 0 {
        return;
    }
    let mut i = 0;
    while i < EPT_SEEN_N {
        let s = unsafe { EPT_SEEN[i] };
        if s == e {
            return;
        }
        if s == 0 {
            unsafe { EPT_SEEN[i] = e };
            return;
        }
        i += 1;
    }
    if unsafe { !EPT_FULL_TOLD } && crate::serial::present() {
        unsafe { EPT_FULL_TOLD = true };
        crate::ser!("| merge: table of seen EPTPs is full ({}): later ones are not walked\r\n", EPT_SEEN_N);
    }
}
static mut SEEN_FACTS: [u64; SEEN_N] = [0; SEEN_N];
static mut SEEN_L2: [u64; SEEN_N] = [0; SEEN_N];
static mut SEEN_L2_FULL: bool = false;
static SEEN_SILENCED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SEEN_L2_SILENCED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static mut SEEN_TOLD: [u64; 2] = [0; 2];

fn key(tag: u64, a: u64, b: u64, c: u64) -> u64 {
    (a.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ b.rotate_left(17) ^ c.rotate_left(41)).wrapping_add(tag << 60) | 1
}

unsafe fn seen_new(k: u64) -> bool {
    unsafe { seen_in(ptr::addr_of_mut!(SEEN_FACTS), ptr::addr_of_mut!(SEEN_FULL), &SEEN_SILENCED, k) }
}

unsafe fn seen_new_l2(k: u64) -> bool {
    unsafe { seen_in(ptr::addr_of_mut!(SEEN_L2), ptr::addr_of_mut!(SEEN_L2_FULL), &SEEN_L2_SILENCED, k) }
}

unsafe fn seen_in(t: *mut [u64; SEEN_N], is_full: *mut bool, silenced: &core::sync::atomic::AtomicU64, k: u64) -> bool {
    if unsafe { *is_full } {
        silenced.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return false;
    }
    let mut i = (k.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 52) as usize % SEEN_N;
    let mut rounds = 0;
    while rounds < SEEN_N {
        let s = unsafe { (*t)[i] };
        if s == k {
            return false;
        }
        if s == 0 {
            if !crate::serial::owner() {
                return false;
            }
            unsafe { (*t)[i] = k };
            return true;
        }
        i = (i + 1) % SEEN_N;
        rounds += 1;
    }
    unsafe { *is_full = true };
    silenced.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    false
}

unsafe fn seen_report() {
    let t = [
        (unsafe { SEEN_FULL }, SEEN_SILENCED.load(core::sync::atomic::Ordering::Relaxed), "facts about L1, VMCS, MSR, CPUID"),
        (unsafe { SEEN_L2_FULL }, SEEN_L2_SILENCED.load(core::sync::atomic::Ordering::Relaxed), "L2 exits"),
    ];
    let mut j = 0usize;
    while j < t.len() {
        let (is_full, c, label_name) = t[j];
        let told = unsafe { SEEN_TOLD[j] };
        if is_full && (told == 0 || c >= told.saturating_mul(2)) {
            unsafe { SEEN_TOLD[j] = c.max(1) };
            crate::ser!("| seen: table of facts already printed ({}) FULL, {} keys: from here a new fact cannot be told from a repeated one and is not printed; calls with the table full so far {} (all cores)\r\n", label_name, SEEN_N, c);
        }
        j += 1;
    }
}
static mut SAMPLE_BASE: Option<(u64, u64, u64)> = None;
static mut COST_0: Option<(u64, u64, u64)> = None;
pub(crate) const WD_ON: bool = true;

unsafe fn wd_panel(n: &Nested) -> *mut u64 {
    (n as *const Nested as *mut u8).add(WD_OFF) as *mut u64
}

unsafe fn watchdog_start(n: &mut Nested) {
    let pin = crate::vmm::adjust_ctl(crate::vmxdef::PIN_PREEMPT_TIMER, 0);
    if !vmwrite(crate::vmxdef::C_PINBASED, pin) {
        return;
    }
    let _ = vmwrite(crate::vmxdef::C_PREEMPT_TIMER, WD_TICKS);
    let p = wd_panel(n);
    for i in 0..WD_SLOT {
        ptr::write_volatile(p.add(i), 0);
    }
    ptr::write_volatile(p.add(0), WD_MAGIC);
}

unsafe fn watchdog_tick(n: &mut Nested, rip: u64) {
    let p = wd_panel(n);
    if ptr::read_volatile(p.add(0)) != WD_MAGIC {
        for i in 0..16usize {
            ptr::write_volatile(p.add(i), 0);
        }
        ptr::write_volatile(p.add(0), WD_MAGIC);
    }
    let count = ptr::read_volatile(p.add(1)).wrapping_add(1);
    ptr::write_volatile(p.add(1), count);
    ptr::write_volatile(p.add(2 + (count as usize & 7)), rip);
    if count & 7 == 0 || unsafe { seen_new(key(5, rip, 0, 0)) } {
        crate::ser!("| wd: tick={} rip=0x{:x}\r\n", count, rip);
    }
    if ptr::read_volatile(p.add(12)) == rip {
        let s = ptr::read_volatile(p.add(10)).wrapping_add(1);
        ptr::write_volatile(p.add(10), s);
        if s == WD_STUCK {
            let rf = unsafe { vmread(G_RFLAGS) };
            let act = unsafe { vmread(G_ACTIVITY) };
            shout!("| wd: STOPPED at rip=0x{:x} for {} ticks core{} rflags=0x{:x} (IF={}) activity={}: {}\r\n",
                rip, WD_STUCK, n.pc_idx, rf, (rf >> 9) & 1, act,
                if act == 1 && rf & 0x200 == 0 {
                    "HLT with interrupts off, L1 will not resume"
                } else if act == 1 {
                    "HLT with interrupts on, L1 is waiting for an interrupt (idle, not necessarily a fault)"
                } else {
                    "L1 is running on the same RIP without exits (a loop)"
                });
            crate::cmos::stuck();
            unsafe { fatal_at_stop(n.pc_idx as u32, rip) };
        } else if s > WD_STUCK && pot2(s) {
            shout!("| wd: still STOPPED at rip=0x{:x} after {} ticks core{}\r\n", rip, s, n.pc_idx);
        }
    } else {
        ptr::write_volatile(p.add(10), 0);
        ptr::write_volatile(p.add(12), rip);
    }
}

pub unsafe fn watchdog_dump() -> alloc::string::String {
    use alloc::format;
    use alloc::string::String;
    let mut s = String::new();
    let mut a: u64 = 0x8000_0000;
    let mut found_count = 0u32;
    while a < 0x9000_0000 && found_count < 2 {
        let p = (a as *const u8).add(WD_OFF) as *const u64;
        if ptr::read_volatile(p) == WD_MAGIC {
            found_count += 1;
            s.push_str(&format!(
                "\r\nwd: panel of the previous boot at 0x{:X}: tick={} stopped={} last RIPs:",
                a,
                ptr::read_volatile(p.add(1)),
                ptr::read_volatile(p.add(10))
            ));
            for i in 0..8usize {
                let r = ptr::read_volatile(p.add(2 + i));
                if r != 0 {
                    s.push_str(&format!(" 0x{:X}", r));
                }
            }
        }
        a += 0x1000;
    }
    if found_count == 0 {
        s.push_str("\r\nwd: no panel from the previous boot (watchdog never armed or RAM cleared)\r\n");
    } else {
        s.push_str("\r\n");
    }
    s
}

pub(crate) const BUILD_LABEL: &str = "sepc-2026-12-29";

/// The L1 exits that Hyper-V causes on every trip, without the diagnostics around them. None if this
/// exit takes the full path. L1 is in VMX root and in 64-bit mode at all of them, so there is no mode
/// change for `ap_fix_mode` to follow.
unsafe fn lean_l1(n: &mut Nested, regs: *mut GuestRegisters) -> Option<u64> {
    if n.stats2[S2_EXITS] < LEAN_AFTER || n.stats[S_EXITS] % FULL_EVERY == 0 {
        return None;
    }
    let reason = unsafe { vmread(F_EXIT_REASON) } as u32;
    if !matches!(reason, EXIT_VMREAD | EXIT_VMWRITE | EXIT_VMPTRLD | EXIT_INVEPT | EXIT_INVVPID | EXIT_VMRESUME) {
        return None;
    }
    n.nrefl = 0;
    n.stats[S_EXITS] += 1;
    unsafe {
        match reason {
            EXIT_VMREAD => vmread_op(n, regs),
            EXIT_VMWRITE => vmwrite_op(n, regs),
            EXIT_VMPTRLD => vmptrld_op(n, regs),
            EXIT_VMRESUME => return Some(l1_enters_l2(n, regs, reason)),
            _ => inv_op(n, regs, reason),
        }
    }
    Some(0)
}

pub unsafe extern "sysv64" fn exit_entry(n: *mut Nested, regs: *mut GuestRegisters) -> u64 {
    if LEAN && !n.is_null() && !regs.is_null() {
        if let Some(r) = unsafe { lean_l1(&mut *n, regs) } {
            return r;
        }
    }
    let p = unsafe { pc(n) };
    let (_, before_val) = unsafe { enters(p, false) };
    if !n.is_null() {
        unsafe { watch_l1(&mut *n, p, before_val) };
    }
    let r = unsafe { exit_entry_c(n, regs) };
    if !n.is_null() && unsafe { (*n).pc_idx } == 0 {
        crate::serial::drain();
    }
    unsafe { watch_exits(p) };
    r
}

unsafe fn exit_entry_c(n: *mut Nested, regs: *mut GuestRegisters) -> u64 {
    if n.is_null() {
        return 0;
    }
    if regs.is_null() {
        unsafe { (*n).stats[S_NULLREGS] += 1 };
        if unsafe { (*n).armed } {
            unsafe { fail_fast(&*n, crate::cmos::EV_NOREGS, 0) }
        }
        return 0;
    }
    let n = unsafe { &mut *n };
    if n.pc_idx != 0 {
        unsafe { ap_fix_mode(n) };
    }
    n.nrefl = 0;
    let reason = (unsafe { vmread(F_EXIT_REASON) } & 0xFFFF) as u32;
    n.stats[S_EXITS] += 1;
    {
        let p = unsafe { pc(n as *mut Nested) };
        unsafe { ap_trace(p, regs, reason as u64, false) };
        if n.pc_idx != 0 {
            unsafe { mailbox_serve(p) };
        }
    }
    if reason == 3 || reason == 4 {
        let p = unsafe { pc(n as *mut Nested) };
        unsafe { ap_fix_mode(n) };
        if reason == 3 && n.vmx_on {
            let rip = unsafe { vmread(G_RIP) };
            let (blocked, hb) = if p.is_null() {
                (0, 0)
            } else {
                unsafe {
                    (*p).pending_init[0] = 1;
                    (*p).pending_init[1] = (*p).pending_init[1].wrapping_add(1);
                    (*p).pending_init[3] = rip;
                    ((*p).pending_init[1], (*p).hv_base)
                }
            };
            shout!("| INIT on core{} with L1 in VMX root (hvix64 after VMXON): BLOCKED and held pending as hardware does, delivered to L1 as exit 3 at the next L2 entry; L1 rip=0x{:x} (hv+0x{:x}) cur={} blocked={}\r\n",
                n.pc_idx, rip, if hb != 0 && rip >= hb { rip - hb } else { 0 }, n.cur, blocked);
            return 3;
        }
        if reason == 3 {
            unsafe { emulate_init(p) };
            if !p.is_null() {
                unsafe { (*p).init_n = (*p).init_n.wrapping_add(1) };
            }
        } else {
            let vv = (unsafe { vmread(F_EXIT_QUAL) } & 0xFF) as u8;
            unsafe { emulate_sipi(p, vv) };
            if !p.is_null() {
                unsafe { (*p).sipi_n = (*p).sipi_n.wrapping_add(1) };
            }
        }
        return 3;
    }
    unsafe { ap_report(n) };
    unsafe { scan_liveness(n) };
    if WD_ON && n.wd_armed && (n.stats[S_EXITS] & 0xFFFF) == 0 {
        let pin = crate::vmm::adjust_ctl(crate::vmxdef::PIN_PREEMPT_TIMER, 0);
        let _ = vmwrite(crate::vmxdef::C_PINBASED, pin);
        let _ = vmwrite(crate::vmxdef::C_PREEMPT_TIMER, WD_TICKS);
    }
    unsafe {
        if WD_ON && n.armed && !n.wd_armed {
            n.wd_armed = true;
            watchdog_start(n);
        }
        sample_id(n, false)
    };
    if reason == EXIT_CPUID {
        let leaf = unsafe { reg_get(regs, 0) } as u32;
        let sub = unsafe { reg_get(regs, 1) } as u32;
        let (a, b, c, d) = crate::vmm::cpuid(leaf, sub);
        unsafe {
            reg_set(regs, 0, a as u64);
            reg_set(regs, 3, b as u64);
            reg_set(regs, 1, c as u64);
            reg_set(regs, 2, d as u64);
            n.cpuid_n += 1;
        }
        if crate::serial::present() {
            let rip1 = unsafe { vmread(G_RIP) };
            let k = key(6, ((leaf as u64) << 32) | sub as u64, ((a as u64) << 32) | b as u64, ((c as u64) << 32) | d as u64);
            if unsafe { seen_new(k) } {
                crate::ser!("| cpuid: L1 leaf=0x{:x} sub=0x{:x} -> eax=0x{:x} ebx=0x{:x} ecx=0x{:x} edx=0x{:x} rip=0x{:x} n={}\r\n", leaf, sub, a, b, c, d, rip1, n.cpuid_n);
            } else if n.cpuid_n % 65536 == 0 {
                crate::ser!("| cpuid: [repeats, total {}] last leaf=0x{:x} rip=0x{:x}\r\n", n.cpuid_n, leaf, rip1);
            }
        }
        return 0;
    }
    {
        let rip1 = unsafe { vmread(G_RIP) };
        let is_new = unsafe { seen_new(key(1, reason as u64, rip1, 0)) };
        if crate::serial::present() {
            if n.stats[S_EXITS] <= 4096 || is_new {
                let ecx = unsafe { reg_at_exit(regs, 1) } as u32;
                let sign = if is_new && n.stats[S_EXITS] > 4096 { " NEW" } else { "" };
                crate::ser!("| eng: exits={} reason={} rip=0x{:x} ecx=0x{:x}{}\r\n", n.stats[S_EXITS], reason, rip1, ecx, sign);
            } else {
                if unsafe { (*n).pc_idx } == 0 {
                    unsafe { rx_poll(n) };
                }
                let core = unsafe { pc(n) };
                if !core.is_null() && unsafe { (*core).dr0_state } == 0 && rip1 >= 0xfffff800_00000000 {
                    let b0 = rip1 & !0x1F_FFFF;
                    let mut choice = 0u64;
                    for b in [b0, b0.wrapping_sub(0x20_0000)] {
                        if unsafe { read_l2_u64(b.wrapping_add(RVA)) } == Some(PROLOGUE)
                            && unsafe { read_l2_u64(b.wrapping_add(RVA2)) } == Some(PROLOGUE2)
                        {
                            choice = b;
                            break;
                        }
                    }
                    if choice != 0 {
                        unsafe {
                            core::arch::asm!("mov dr0, {}", in(reg) choice.wrapping_add(RVA), options(nostack, preserves_flags));
                            core::arch::asm!("mov dr1, {}", in(reg) choice.wrapping_add(RVA2), options(nostack, preserves_flags));
                            (*core).dr0_state = 1;
                            (*core).hv_base = choice;
                        }
                        let _ = vmwrite(G_DR7, 0x40F);
                        let eb = unsafe { vmread(C_EXCEPTION_BITMAP) };
                        let _ = vmwrite(C_EXCEPTION_BITMAP, eb | 2);
                        crate::ser!("| fatal probe: DR0 set to 0x{:x} and DR1 to hv+0x21F64C (hv base 0x{:x}) pc=0x{:x} idx={}\r\n", choice.wrapping_add(RVA), choice, core as u64, unsafe { (*core).idx });
                    } else {
                        unsafe { (*core).dr0_state = 3 };
                        crate::ser!("| fatal probe NOT armed: prologue of 0x{:x} not found at 0x{:x} and 0x{:x} (different hvix64?) idx={}\r\n",
                            PROLOGUE, b0.wrapping_add(RVA), b0.wrapping_sub(0x20_0000).wrapping_add(RVA), unsafe { (*core).idx });
                    }
                }
                let now_val = core::arch::x86_64::_rdtsc();
                if n.pc_idx == 0 && now_val.wrapping_sub(unsafe { HB_TSC }) >= 2 * TSC_HZ {
                    let hb_prev = unsafe { HB_TSC };
                    unsafe { HB_TSC = now_val };
                    crate::serial::revalidate_if_old(2 * TSC_HZ);
                    if unsafe { !MISC } {
                        unsafe { MISC = true };
                        let misc = unsafe { rdmsr(0x485) };
                        let shift = misc & 0x1F;
                        let period_us = (TICK_L2 as u128 * (1u128 << shift) * 1_000_000 / TSC_HZ as u128) as u64;
                        crate::ser!("| timer misc=0x{:x} shift={} TICK_L2={} period={}us ({}/s)\r\n",
                            misc, shift, TICK_L2, period_us, if period_us > 0 { 1_000_000 / period_us } else { 0 });
                    }
                    if HEARTBEAT_PRINT {
                        crate::ser!(
                            "| hb: n={} eoi={} inj={} d1={} r={} rip=0x{:x} idx={}\r\n",
                            n.stats[S_EXITS], unsafe { CLOCK_EOI_N }, unsafe { CLOCK_INJ_N },
                            unsafe { WR_D1 }, reason, rip1, n.pc_idx
                        );
                        unsafe {
                            let mut a: (u32, u32) = (0, 0);
                            let mut b: (u32, u32) = (0, 0);
                            let mut c: (u32, u32) = (0, 0);
                            let mut d: (u32, u32) = (0, 0);
                            let mut k = 0usize;
                            while k < 64 {
                                let v = HB_RAG[k];
                                if v != 0 {
                                    let t = (v, k as u32);
                                    if t.0 > a.0 { d = c; c = b; b = a; a = t }
                                    else if t.0 > b.0 { d = c; c = b; b = t }
                                    else if t.0 > c.0 { d = c; c = t }
                                    else if t.0 > d.0 { d = t }
                                }
                                HB_RAG[k] = 0;
                                k += 1;
                            }
                            crate::ser!("| hb2: reasons {0}:{1} {2}:{3} {4}:{5} {6}:{7} idx={8}\r\n",
                                a.1, a.0, b.1, b.0, c.1, c.0, d.1, d.0, n.pc_idx);
                        }
                        unsafe { fatal_hb(hb_prev, now_val) };
                        unsafe { reflect_hb() };
                        unsafe { l2guard_hb() };
                        unsafe { launch_hb() };
                        unsafe { txring_hb() };
                    } else {
                        unsafe { heartbeat_off() };
                    }
                }
            }
            let (vtl, vp) = unsafe {
                if n.stats[S_EXITS] <= 25000 {
                    match (gva_to_gpa(HV_PROC + 0x404), gva_to_gpa(HV_PROC + 0x3c0)) {
                        (Some(a), Some(b)) => (ptr::read_volatile(a as *const u8) as u64, ptr::read_unaligned(b as *const u64)),
                        _ => (0xFFFF, 0),
                    }
                } else {
                    (n.hv_vtl0, n.hv_vtl1)
                }
            };
            if (vtl, vp) != (n.hv_vtl0, n.hv_vtl1) {
                crate::ser!("| vtl-hv: [proc+0x404] {} -> {} active_vp 0x{:x} -> 0x{:x} at L1 exit n={} reason={} rip=0x{:x}{}\r\n",
                    n.hv_vtl0, vtl, n.hv_vtl1, vp, n.stats[S_EXITS], reason, rip1,
                    if vtl == 0xFFFF { " (address not translated with L1 CR3)" } else { "" });
                n.hv_vtl0 = vtl;
                n.hv_vtl1 = vp;
            }
        }
    }
    unsafe { fb_note(n, reason, false) };
    unsafe {
        crate::journal::hist(n.journal, false, reason);
        crate::journal::count(n.journal, crate::journal::CAT_L1_EXIT);
        if n.hits == 1 {
            crate::journal::push(
                n.journal,
                crate::journal::code::ENG_FIRST_L1_EXIT,
                (reason as u64) | ((vmread(F_EXIT_INSTR_LEN) & 0xFFFF) << 32),
            );
        }
    }

    if n.armed {
        if n.post_arm < 255 {
            n.post_arm += 1;
        }
        if n.post_arm == 1 {
            unsafe {
                crate::journal::push(n.journal, crate::journal::code::ENG_POST_ARM, reason as u64);
                crate::journal::push(
                    n.journal,
                    crate::journal::code::ENG_POST_ARM_RIP,
                    vmread(G_RIP),
                );
            }
        }
    }

    if n.ntrace < 16 {
        let i = n.ntrace as usize;
        n.trace[i] = [
            reason as u64,
            unsafe { vmread(F_EXIT_INSTR_INFO) },
            unsafe { vmread(F_EXIT_QUAL) },
            unsafe { vmread(G_CR3) },
            unsafe { vmread(G_RFLAGS) },
        ];
        n.ntrace += 1;
    }
    if reason == EXIT_WRMSR && unsafe { reg_at_exit(regs, 1) } & 0xFFFF_FFFF == 0x830 {
        let v = unsafe { (reg_at_exit(regs, 2) << 32) | (reg_at_exit(regs, 0) & 0xFFFF_FFFF) };
        let p = unsafe { pc(n as *mut Nested) };
        unsafe { icr(n, p, false, v, vmread(G_RIP)) };
    }
    unsafe {
        match reason {
            0 => {
                let info = unsafe { vmread(0x4404) };
                let qual = unsafe { vmread(F_EXIT_QUAL) };
                let rip = unsafe { vmread(G_RIP) };
                let vec = info & 0xFF;
                let core = unsafe { pc(n) };
                let hb = if core.is_null() { 0 } else { unsafe { (*core).hv_base } };
                if !core.is_null() && unsafe { (*core).dr0_state } == 1 && vec == 1 && (qual & 3) != 0
                    && (rip == hb.wrapping_add(RVA) || rip == hb.wrapping_add(RVA2))
                {
                    unsafe { dump(regs, core) };
                    unsafe { (*core).dr0_state = 2 };
                    let _ = vmwrite(G_DR7, 0x400);
                    return 3;
                }
                if vec == 8 && (info >> 8) & 7 == 3 {
                    unsafe { df(n, core, info, qual) };
                    let _ = vmwrite(C_ENTRY_INTR_INFO, 0x8000_0B08u64);
                    let _ = vmwrite(C_ENTRY_EXC_ERR, 0);
                    return 3;
                }
                unsafe { let _ = vmwrite(0x4016, 0x80000301u64); }
            }
            EXIT_CR_ACCESS => cr_access(n, regs),
            EXIT_VMXON => vmxon_op(n, regs),
            EXIT_VMXOFF => {
                vmxoff_op(n, regs);
                let p = pc(n as *mut Nested);
                if !p.is_null() && (*p).pending_init[0] != 0 {
                    (*p).pending_init[0] = 0;
                    (*p).pending_init[5] = (*p).pending_init[5].wrapping_add(1);
                    emulate_init(p);
                    (*p).init_n = (*p).init_n.wrapping_add(1);
                    shout!("| VMXOFF on core{} with INIT pending: INIT is unblocked, reset and wait-for-SIPI as on hardware\r\n", n.pc_idx);
                    return 3;
                }
            }
            EXIT_VMPTRLD => vmptrld_op(n, regs),
            EXIT_VMPTRST => vmptrst_op(n, regs),
            EXIT_VMCLEAR => vmclear_op(n, regs),
            EXIT_VMREAD => vmread_op(n, regs),
            EXIT_VMWRITE => vmwrite_op(n, regs),
            EXIT_INVEPT | EXIT_INVVPID => inv_op(n, regs, reason),
            EXIT_RDMSR => msr_read(n, regs),
            EXIT_WRMSR => msr_write(n, regs),
            EXIT_VMLAUNCH | EXIT_VMRESUME => return l1_enters_l2(n, regs, reason),
            EXIT_VMFUNC => {
                n.stats[S_VMFUNC] += 1;
                unsafe {
                    crate::journal::push(
                        n.journal,
                        crate::journal::code::ENG_UNHANDLED,
                        EXIT_VMFUNC as u64,
                    )
                };
                if n.armed {
                    unsafe { fail_fast(n, crate::cmos::EV_UNHANDLED, EXIT_VMFUNC as u16) }
                }
            }
            EXIT_PREEMPT => {
                let rip = vmread(G_RIP);
                unsafe { watchdog_tick(n, rip) };
                return 3;
            }
            EXIT_VMCALL => {
                n.vmcalls += 1;
            }
            _ => {
                n.unhandled += 1;
                unsafe {
                    if UNHANDLED_N < 5 {
                        UNHANDLED_N += 1;
                        crate::ser!("| NOT HANDLED: reason={} rip=0x{:x} rflags=0x{:x} n={}\r\n",
                            reason, vmread(G_RIP), vmread(G_RFLAGS), n.unhandled);
                    }
                }
                unsafe { fb_flag(n, FBF_NOT_EMULATED) };
                unsafe {
                    crate::journal::push(
                        n.journal,
                        crate::journal::code::ENG_UNHANDLED,
                        reason as u64,
                    )
                };
                if n.armed {
                    unsafe { fail_fast(n, crate::cmos::EV_UNHANDLED, reason as u16) }
                }
            }
        }
    }
    0
}

/// VMLAUNCH or VMRESUME from L1. If L2 starts, this does not return.
unsafe fn l1_enters_l2(n: &mut Nested, regs: *mut GuestRegisters, reason: u32) -> u64 {
    unsafe {
        n.stats[S_VMLAUNCH] += 1;
        if crate::serial::present() && unsafe { !SILENCE_L2 } && unsafe { VML < 20 } { unsafe { VML += 1 }; crate::ser!("| nested: vm-launch reason={} cur={} l2_launched={}\r\n", reason, n.cur, n.l2_launched as u8); }
        if shadow_cur_gpa(n).is_none() {
            fail_invalid(n);
            return 0;
        }
        let launched = tab(n).vmcs[n.cur as usize].launched;
        if reason == EXIT_VMLAUNCH && launched {
            rejection_launch(n, reason, ERR_VMLAUNCH_NONCLEAR);
            fail_valid(n, ERR_VMLAUNCH_NONCLEAR);
            return 0;
        }
        if reason == EXIT_VMRESUME && !launched {
            rejection_launch(n, reason, ERR_VMRESUME_NONLAUNCHED);
            fail_valid(n, ERR_VMRESUME_NONLAUNCHED);
            return 0;
        }

        let p159 = pc(n as *mut Nested);
        if !p159.is_null() && (*p159).pending_init[0] != 0 {
            if SHADOWING {
                shadow::pull_to_l1(n);
            }
            if let Some(s9) = shadow_of(n, n.cur) {
                let ei = shadow_get(s9, C_ENTRY_INTR_INFO);
                if ei & (1 << 31) != 0 {
                    (*p159).pending_init[4] = (*p159).pending_init[4].wrapping_add(1);
                    shout!("| INIT pending on core{} deferred: L1 injects an event (entry_intr_info=0x{:x}), entering L2 and retrying at the next entry; deferrals={}\r\n",
                        n.pc_idx, ei, (*p159).pending_init[4]);
                } else if vmptrld(n.vmcs01) {
                    for &enc in &[
                        F_EXIT_QUAL, F_EXIT_INTR_INFO, F_EXIT_INTR_ERR, F_IDT_VECT_INFO, F_IDT_VECT_ERR,
                        F_EXIT_INSTR_LEN, F_EXIT_INSTR_INFO, F_GUEST_LINEAR, F_GUEST_PHYS,
                    ] {
                        ptr::write_volatile(s9.add(enc as usize), 0);
                    }
                    ptr::write_volatile(s9.add(F_EXIT_REASON as usize), 3);
                    tab(n).vmcs[n.cur as usize].launched = true;
                    tab(n).vmcs[n.cur as usize].dirty = true;
                    (*p159).pending_init[0] = 0;
                    (*p159).pending_init[2] = (*p159).pending_init[2].wrapping_add(1);
                    let rip_l2 = shadow_get(s9, G_RIP);
                    if SHADOWING {
                        shadow::push(n);
                        let _ = vmptrld(n.vmcs01);
                    }
                    reflect(n, s9);
                    n.stats2[S2_REFL] += 1;
                    shout!("| INIT delivered to L1 on core{}: {} of VMCS slot {} turned into VM exit 3 before the first L2 instruction (L2 rip 0x{:x}), L1 resumes at its HOST_RIP; delivered={} blocked={}\r\n",
                        n.pc_idx, if reason == EXIT_VMLAUNCH { "VMLAUNCH" } else { "VMRESUME" }, n.cur, rip_l2,
                        (*p159).pending_init[2], (*p159).pending_init[1]);
                    return 3;
                }
            }
        }

        if SHADOWING {
            shadow::pull(n);
        }
        let action: u64 = if n.l2_launched { 2 } else { 1 };
        n.l2_entry = action as u32;
        if n.armed {
            unsafe {
                if SAMPLE_LAST == 0 {
                    SAMPLE_LAST = core::arch::x86_64::_rdtsc();
                }
            }
        }
        if !merge(n) {
            let _ = vmptrld(n.vmcs01);
            shout!("| nested: MERGE FAILED bad={} first=0x{:x} core{} cur={}\r\n", n.merge_bad, n.merge_first, n.pc_idx, n.cur);
            n.l1_fail = 0xE000 | (n.merge_bad & 0xFFF);
            fail_valid(n, ERR_MERGE_FAILED);
            advance_l1_rip(n);
            unsafe { fb_flag(n, FBF_MERGE_FAIL) };
            if n.armed {
                unsafe { fail_fast(n, crate::cmos::EV_MERGE, n.merge_bad as u16) }
            }
            return 3;
        }
        if crate::cpuid_fast::ON {
            unsafe { cpuid_learn(n, regs) };
        }
        if !LEAN || reason == EXIT_VMLAUNCH {
            launch_launch(n, reason);
        }
        if crate::serial::present() && (unsafe { !SILENCE_L2 } || n.merge_bad != 0) && unsafe { MRG < 20 } { unsafe { MRG += 1 }; crate::ser!("| nested: merge ok={} bad={}\r\n", n.merge_ok, n.merge_bad); }
        // `enter_l2` loads vmcs02, which is already current here.
        if !LEAN && !vmptrld(n.vmcs01) {
            n.stats2[S2_NOVMCS01] += 1;
            n.l1_fail = 0xE100;
            fail_valid(n, ERR_MERGE_FAILED);
            return 0;
        }
        n.l2_launched = true;
        tab(n).vmcs[n.cur as usize].launched = true;
        tab(n).vmcs[n.cur as usize].dirty = true;
        if !LEAN {
            l2guard_entry(n);
        }
        unsafe {
            crate::journal::count(n.journal, crate::journal::CAT_MERGE);
            if n.merge_n == 1 {
                crate::journal::push(
                    n.journal,
                    crate::journal::code::ENG_MERGE,
                    (n.merge_ok & 0xFFFF) | ((n.merge_bad & 0xFFFF) << 32),
                );
                crate::journal::push(n.journal, crate::journal::code::ENG_ENTRY, action);
                crate::journal::count(n.journal, crate::journal::CAT_ENTRY);
            }
        }
        unsafe { xmm_capture1(n) };
        unsafe { fb_flag(n, FBF_ENTERED_L2) };
        if crate::serial::present() && unsafe { !SILENCE_L2 } && unsafe { ENT < 20 } { unsafe { ENT += 1 };
            crate::ser!("| nested: ENTRY action={} vmcs02=", n.l2_entry);
            crate::serial::hex16(n.vmcs02);
            crate::serial::put_str("\r\n");
        }
        let flags = unsafe {
            let f: extern "sysv64" fn(*const GuestRegisters, *mut Nested, u64) -> u64 =
                core::mem::transmute(n.enter_l2 as usize);
            f(regs, n, 2 - action)
        };
        entry_failed(n, flags);
        return 3;
    }
}

unsafe fn ram_top_measured(bs: &BootServices) -> u64 {
    let s = bs.memory_map_size();
    let share = if s.entry_size == 0 { 48 } else { s.entry_size };
    let page_total = (s.map_size + share * 8 + 0xFFF) / 0x1000;
    if page_total == 0 || page_total > 256 {
        return 0;
    }
    let pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, page_total) {
        Ok(a) => a,
        Err(_) => return 0,
    };
    let buf = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, page_total * 0x1000) };
    let mut top = 0u64;
    match bs.memory_map(buf) {
        Ok(m) => {
            for d in m.entries() {
                let end_pos = d.phys_start.saturating_add(d.page_count.saturating_mul(0x1000));
                if end_pos > top {
                    top = end_pos;
                }
            }
        }
        Err(_) => top = 0,
    }
    unsafe {
        let _ = bs.free_pages(pa, page_total);
    }
    top
}

unsafe fn ap_rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nostack));
    ((hi as u64) << 32) | lo as u64
}

pub unsafe fn init(bs: &BootServices, env: HostEnv) -> *mut Nested {
    let ram_top = unsafe { ram_top_measured(bs) };
    let ctx_pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
        Ok(a) => a,
        Err(_) => return ptr::null_mut(),
    };
    unsafe { ptr::write_bytes(ctx_pa as *mut u8, 0, 0x1000) };
    let pcpu_pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, PC_PAGES) {
        Ok(a) => a,
        Err(_) => return ptr::null_mut(),
    };
    unsafe { ptr::write_bytes(pcpu_pa as *mut u8, 0, PC_PAGES * 0x1000) };

    let tab_pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
        Ok(a) => a,
        Err(_) => return ptr::null_mut(),
    };
    unsafe { ptr::write_bytes(tab_pa as *mut u8, 0, 0x1000) };
    let table_rows = tab_pa as *mut Table;
    let mut shadows = [ptr::null_mut(); MAX_VMCS];
    for s in shadows.iter_mut() {
        if let Ok(pa) = bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 0x40) {
            unsafe { ptr::write_bytes(pa as *mut u8, 0, 0x40 * 0x1000) };
            *s = pa as *mut u64;
        }
    }

    let rev = (unsafe { rdmsr(IA32_VMX_BASIC) } as u32) & 0x7FFF_FFFF;

    let ap_pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, AP_POOL_PAGES) {
        Ok(a) => {
            unsafe { ptr::write_bytes(a as *mut u8, 0, AP_POOL_PAGES * 0x1000) };
            a
        }
        Err(_) => 0,
    };
    if ap_pa != 0 {
        let pool = ap_pa as *mut ApPool;
        let takes = |page_total: usize| -> u64 {
            match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, page_total) {
                Ok(a) => {
                    unsafe { ptr::write_bytes(a as *mut u8, 0, page_total * 0x1000) };
                    a
                }
                Err(_) => 0,
            }
        };
        let master = unsafe { marker_present(bs, cstr16!("\\EFI\\THINHV\\MULTI-CORE.ON")) };
        let all_cores = master && unsafe { marker_present(bs, cstr16!("\\EFI\\THINHV\\MULTI-CORE-ALL.ON")) };
        let how_many_n = if all_cores { AP_MAX } else { 1usize };
        unsafe {
            (*pool).started = 0;
            (*pool).prepared = 0;
        }
        let mut i = 1usize;
        while i <= how_many_n && i < MAX_CPU {
            unsafe {
                (*pool).box_pa[i] = takes(1);
                let s = takes(0x40);
                (*pool).stack_pa[i] = s;
                (*pool).stack2_pa[i] = if s != 0 { s + 0x20 * 0x1000 } else { 0 };
                let vx = takes(1);
                if vx != 0 {
                    ptr::write_volatile(vx as *mut u32, rev);
                }
                (*pool).vmxon_pa[i] = vx;
                let v1 = takes(1);
                if v1 != 0 {
                    ptr::write_volatile(v1 as *mut u32, rev);
                }
                (*pool).vmcs01_pa[i] = v1;
                let v2 = takes(1);
                if v2 != 0 {
                    ptr::write_volatile(v2 as *mut u32, rev);
                }
                (*pool).vmcs02_pa[i] = v2;
                (*pool).tab_pa[i] = takes(1);
                let mut k = 0usize;
                let mut shadow_slots = 0usize;
                while k < AP_SHADOW {
                    (*pool).shadow_pa[i][k] = takes(0x40);
                    if (*pool).shadow_pa[i][k] != 0 {
                        shadow_slots += 1;
                    }
                    k += 1;
                }
                crate::ser!(
                    "| AP pool: core{} shadows allocated {} of {} (256 KB each){}\r\n",
                    i, shadow_slots, AP_SHADOW,
                    if shadow_slots < AP_SHADOW { ": REDUCED CAPACITY, allocate_pages refused the others" } else { "" }
                );
                (*pool).regs_pa[i] = takes(1);
                if (*pool).box_pa[i] == 0
                    || (*pool).vmxon_pa[i] == 0
                    || (*pool).vmcs01_pa[i] == 0
                    || (*pool).vmcs02_pa[i] == 0
                    || (*pool).tab_pa[i] == 0
                    || (*pool).stack_pa[i] == 0
                    || (*pool).regs_pa[i] == 0
                {
                    break;
                }
                (*pool).prepared = i as u32;
            }
            i += 1;
        }
        unsafe {
            let mut q = 0usize;
            while q < MAX_CPU {
                (*pool).apic_id[q] = if q < crate::APIC_AP_N as usize { crate::APIC_AP[q] } else { 0 };
                q += 1;
            }
            if (*pool).apic_id[1] == 0 {
                (*pool).apic_id[1] = 1;
            }
        }
    }

    let shadow_pages = if SHADOWING { unsafe { shadow::prepare(bs, rev) } } else { 0 };

    let vmcs02 = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
        Ok(pa) => {
            unsafe {
                ptr::write_bytes(pa as *mut u8, 0, 0x1000);
                ptr::write_volatile(pa as *mut u32, rev);
            }
            pa
        }
        Err(_) => 0,
    };

    let out = ctx_pa as *mut Nested;
    unsafe {
        (*out).rev_id = rev;
        (*out).shadow_pages = shadow_pages;
        (*out).shadow_used = false;
        (*out).ram_top = ram_top;
        (*out).pcpu = pcpu_pa;
        (*out).ap_pool = ap_pa;
        if ap_pa != 0 {
            let pool = ap_pa as *const ApPool;
            crate::ser!("| AP pool: AP 1 pre-allocated box=0x{:x} stack=0x{:x} stack2=0x{:x} vmxon=0x{:x} vmcs01=0x{:x} vmcs02=0x{:x} tab=0x{:x} shadow0=0x{:x} ({} shadow slots, rev_id at the head of vmxon/vmcs01/vmcs02)\r\n",
                (*pool).box_pa[1], (*pool).stack_pa[1], (*pool).stack2_pa[1], (*pool).vmxon_pa[1],
                (*pool).vmcs01_pa[1], (*pool).vmcs02_pa[1], (*pool).tab_pa[1], (*pool).shadow_pa[1][0], AP_SHADOW);
        }
        let pc0 = (pcpu_pa as *mut PerCpu).add(0);
        (*pc0).idx = 0;
        (*pc0).ctx = out;
        (*pc0).host_stack = env.host_rsp2;
        (*pc0).last_bl = 0xFF;
        (*out).vmx_on = false;
        (*out).under_hv = env.under_hv;
        (*out).vmxon_gpa = 0;
        (*out).cur = NO_CUR;
        (*table_rows).vmcs = [Vmcs::empty(); MAX_VMCS];
        (*table_rows).shadow = shadows;
        (*table_rows).seq = [0; MAX_VMCS];
        (*out).tab = table_rows;
        (*out).vmcs01 = env.vmcs01;
        (*out).vmcs02 = vmcs02;
        (*out).vmcs02_cleared = false;
        (*out).l2_launched = false;
        (*out).l2_entry = 0;
        (*out).enter_l2 = env.enter_l2;
        (*out).regs02 = env.regs02;
        (*out).eptp = env.eptp;
        (*out).eptp12 = 0;
        (*out).msr_bitmap = env.msr_bitmap;
        (*out).host_pml4 = env.host_pml4;
        (*out).host_gdt_base = env.host_gdt_base;
        (*out).host_tss = env.host_tss;
        (*out).host_cs = env.host_cs;
        (*out).host_tr = env.host_tr;
        (*out).host_rsp2 = env.host_rsp2;
        (*out).host_rip2 = env.host_rip2;
        (*out).xmm_sp1 = 0;
        (*out).nrefl = 0;
        (*out).stats = [0; 8];
        (*out).stats2 = [0; 8];
        (*out).trace = [[0; 5]; 16];
        (*out).trace2 = [[0; 8]; 16];
        (*out).ntrace = 0;
        (*out).ntrace2 = 0;
        (*out).hits = 0;
        (*out).rets = 0;
        (*out).last_reason = 0;
        (*out).hits2 = 0;
        (*out).rets2 = 0;
        (*out).last_reason2 = 0;
        (*out).merge_ok = 0;
        (*out).merge_bad = 0;
        (*out).merge_first = 0;
        (*out).merge_n = 0;
        (*out).l1_fail = 0;
        (*out).refl_fail = 0;
        (*out).caps = [0; 12];
        (*out).l1ctl = [0; 6];
        (*out).l1msr = [0; 6];
        (*out).msr_bitmap02 = match bs.allocate_pages(
            AllocateType::AnyPages,
            MemoryType::RUNTIME_SERVICES_DATA,
            1,
        ) {
            Ok(pa) => {
                unsafe { ptr::write_bytes(pa as *mut u8, 0, 0x1000) };
                pa
            }
            Err(_) => 0,
        };
        (*out).msr_rd = 0;
        (*out).msr_wr = 0;

        (*out).fb_base = env.fb.base;
        (*out).fb_stride = env.fb.stride as u64;
        (*out).fb_w = env.fb.width;
        (*out).fb_h = env.fb.height;
        let serves_w = FB_X0 + 32 * (FB_CELL + FB_GAP);
        let serves_h = FB_Y0 + FB_ROWS * (FB_CELL + FB_GAP);
        let ok = env.fb.base != 0
            && env.fb.stride as u64 >= serves_w
            && env.fb.width as u64 >= serves_w
            && env.fb.height as u64 >= serves_h;
        (*out).fb_on = ok;
        if !ok {
            (*out).fb_flags = FBF_FB_OFF;
        }
        (*out).seen_l1 = 0;
        (*out).seen_l2 = 0;
        (*out).unhandled = 0;
        (*out).vmcalls = 0;
        (*out).fb_tick = 0;
        (*out).journal = env.journal;
        (*out).armed = false;
        (*out).wd_armed = false;
        (*out).hv_vtl0 = 0xFFFE;
        (*out).hv_vtl1 = 0;
        (*out).cpuid_n = 0;
        (*out).prev_cmos = env.prev_cmos;
        (*out).prev_payload = env.prev_payload;
        (*out).prev_event = env.prev_event;
        (*out).l1ctl_saved = false;
        (*out).bs = bs as *const BootServices;
        (*out).post_arm = 0;
        (*out).channel = channel::prepare(bs);
    }
    out
}

pub unsafe fn note_caps(n: *mut Nested, v: [u64; 12]) {
    if n.is_null() {
        return;
    }
    unsafe { (*n).caps = v };
}

const FLAGS_MASK: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);
const CF: u64 = 1 << 0;
const ZF: u64 = 1 << 6;

unsafe fn ok_flags() {
    let f = unsafe { vmread(G_RFLAGS) } & !FLAGS_MASK;
    unsafe { vmwrite(G_RFLAGS, f) };
}

unsafe fn fail_invalid(n: &Nested) {
    unsafe { vmfail(n, false, 0) };
    let f = (unsafe { vmread(G_RFLAGS) } & !FLAGS_MASK) | CF;
    unsafe { vmwrite(G_RFLAGS, f) };
}

unsafe fn fail_valid(n: &mut Nested, code: u32) {
    unsafe { vmfail(n, true, code) };
    n.stats[S_FAILS] += 1;
    if let Some(p) = shadow_of(n, n.cur) {
        unsafe { ptr::write_volatile(p.add(F_VM_INSTR_ERROR as usize), code as u64) };
    }
    let f = (unsafe { vmread(G_RFLAGS) } & !FLAGS_MASK) | ZF;
    unsafe { vmwrite(G_RFLAGS, f) };
}

fn shadow_of(n: &Nested, idx: i32) -> Option<*mut u64> {
    if idx < 0 || idx as usize >= MAX_VMCS {
        return None;
    }
    let p = tab(n).shadow[idx as usize];
    if p.is_null() {
        None
    } else {
        Some(p)
    }
}

fn shadow_get(s: *mut u64, enc: u32) -> u64 {
    (unsafe { ptr::read_volatile(s.add(enc as usize)) }) & field_mask(enc)
}

fn field_width(enc: u32) -> u32 {
    (enc >> 13) & 3
}

fn field_class(enc: u32) -> u32 {
    (enc >> 10) & 7
}

fn field_mask(enc: u32) -> u64 {
    match field_width(enc) {
        0 => 0xFFFF,
        2 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

fn field_ok(enc: u32) -> bool {
    if enc & 0x8000 != 0 {
        return false;
    }
    match field_width(enc) {
        0 => enc <= 0x0CFF,
        1 => (0x2000..=0x2CFF).contains(&enc),
        2 => (0x4000..=0x4CFF).contains(&enc),
        _ => (0x6000..=0x6CFF).contains(&enc),
    }
}

fn field_readonly(enc: u32) -> bool {
    field_class(enc) == 1
}

const REG_OFF: [usize; 16] = [
    core::mem::offset_of!(GuestRegisters, rax),
    core::mem::offset_of!(GuestRegisters, rcx),
    core::mem::offset_of!(GuestRegisters, rdx),
    core::mem::offset_of!(GuestRegisters, rbx),
    core::mem::offset_of!(GuestRegisters, rsp),
    core::mem::offset_of!(GuestRegisters, rbp),
    core::mem::offset_of!(GuestRegisters, rsi),
    core::mem::offset_of!(GuestRegisters, rdi),
    core::mem::offset_of!(GuestRegisters, r8),
    core::mem::offset_of!(GuestRegisters, r9),
    core::mem::offset_of!(GuestRegisters, r10),
    core::mem::offset_of!(GuestRegisters, r11),
    core::mem::offset_of!(GuestRegisters, r12),
    core::mem::offset_of!(GuestRegisters, r13),
    core::mem::offset_of!(GuestRegisters, r14),
    core::mem::offset_of!(GuestRegisters, r15),
];

unsafe fn reg_get(r: *mut GuestRegisters, i: usize) -> u64 {
    unsafe { ptr::read_unaligned((r as *mut u8).add(REG_OFF[i]) as *const u64) }
}

unsafe fn reg_set(r: *mut GuestRegisters, i: usize, v: u64) {
    unsafe { ptr::write_unaligned((r as *mut u8).add(REG_OFF[i]) as *mut u64, v) };
}

unsafe fn reg_at_exit(r: *mut GuestRegisters, i: usize) -> u64 {
    if i == 4 {
        unsafe { vmread(G_RSP) }
    } else {
        unsafe { reg_get(r, i) }
    }
}

unsafe fn reg_set_exit(r: *mut GuestRegisters, i: usize, v: u64) {
    if i == 4 {
        unsafe { vmwrite(G_RSP, v) };
    } else {
        unsafe { reg_set(r, i, v) };
    }
}

unsafe fn seg_base(seg: u32) -> u64 {
    let f = match seg {
        0 => G_ES_BASE,
        1 => G_CS_BASE,
        2 => G_SS_BASE,
        3 => G_DS_BASE,
        4 => G_FS_BASE,
        _ => G_GS_BASE,
    };
    unsafe { vmread(f) }
}

unsafe fn operand_gva(regs: *mut GuestRegisters) -> u64 {
    let info = unsafe { vmread(F_EXIT_INSTR_INFO) } as u32;
    let scale = 1u64 << (info & 3);
    let addr_size = (info >> 7) & 7;
    let base_i = ((info >> 23) & 0xF) as usize;
    let base_bad = (info >> 27) & 1 != 0;
    let idx_i = ((info >> 18) & 0xF) as usize;
    let idx_bad = (info >> 22) & 1 != 0;
    let seg = (info >> 15) & 7;
    let disp = unsafe { vmread(F_EXIT_QUAL) } as u32 as i32 as i64;

    let mut a = disp as u64;
    if !base_bad {
        a = a.wrapping_add(unsafe { reg_at_exit(regs, base_i) });
    }
    if !idx_bad {
        a = a.wrapping_add(unsafe { reg_at_exit(regs, idx_i) }.wrapping_mul(scale));
    }
    if addr_size == 1 {
        a &= 0xFFFF_FFFF;
    } else if addr_size == 0 {
        a &= 0xFFFF;
    }
    a.wrapping_add(unsafe { seg_base(seg) })
}

static mut RX_BUF: [u8; 96] = [0; 96];
static mut RX_N: usize = 0;
static mut RX_TSC: u64 = 0;
static mut RX_DISCARD: bool = false;
static mut RX_LOST_SEEN: u32 = 0;

unsafe fn execute_line(n: *mut Nested, line_text: &[u8]) {
    let mut off = 0usize;
    let mut seq: u64 = 0;
    let mut with_seq = false;
    if line_text.len() >= 3 && line_text[0] == b'#' {
        let mut i = 1usize;
        let mut v: u64 = 0;
        let mut is_seen = false;
        while i < line_text.len() && line_text[i].is_ascii_digit() {
            v = v.wrapping_mul(10).wrapping_add((line_text[i] - b'0') as u64);
            i += 1;
            is_seen = true;
        }
        if is_seen && i < line_text.len() && line_text[i] == b' ' {
            seq = v;
            with_seq = true;
            off = i + 1;
        }
    }
    unsafe { execute_command(n, &line_text[off..]) };
    if with_seq {
        crate::ser!("| RSP-END {}\r\n", seq);
    }
}

unsafe fn rx_poll(n: *mut Nested) {
    let now_val = core::arch::x86_64::_rdtsc();
    if now_val.wrapping_sub(RX_TSC) < TSC_HZ / 50 {
        return;
    }
    RX_TSC = now_val;
    if CMD_KEY == 0 {
        CMD_KEY = ((now_val >> 16) & 0xFFFF) | 0x1000;
        crate::ser!("| cmd: key of this boot = {:04x} (needed by B, W and P w; S repeats it)\r\n", CMD_KEY);
    }
    crate::serial::rx_absorb();
    let lost_count = crate::serial::rx_lost();
    if lost_count != RX_LOST_SEEN {
        crate::ser!("| RSP-NOTE receive overrun ({} bytes lost): line discarded\r\n",
            lost_count.wrapping_sub(RX_LOST_SEEN));
        RX_LOST_SEEN = lost_count;
        RX_N = 0;
        RX_DISCARD = true;
    }
    while let Some(b) = crate::serial::rx_read() {
        if b == 10 || b == 13 {
            if RX_DISCARD {
                RX_DISCARD = false;
                RX_N = 0;
            } else if RX_N > 0 {
                let mut line_text = [0u8; 96];
                let k = RX_N;
                line_text[..k].copy_from_slice(&RX_BUF[..k]);
                RX_N = 0;
                execute_line(n, &line_text[..k]);
            }
        } else if RX_DISCARD {
        } else if RX_N < RX_BUF.len() {
            RX_BUF[RX_N] = b;
            RX_N += 1;
        } else {
            crate::ser!("| RSP-NOTE line too long (>{})\r\n", RX_BUF.len());
            RX_N = 0;
            RX_DISCARD = true;
        }
    }
}

unsafe fn print_memory(n: *mut Nested, pa: u64, l: u64) {
    let top = unsafe { (*n).ram_top };
    if top != 0 && pa.saturating_add(l) > top {
        unsafe { OUTSIDE += 1 };
        crate::ser!("| RSP-ERR pa outside RAM: 0x{:x}+{} (measured top 0x{:x})\r\n", pa, l, top);
        return;
    }
    crate::ser!("| RSP-DATA pa=0x{:x} len={} ", pa, l);
    let mut k: u64 = 0;
    while k < l {
        match unsafe { read_byte(pa.wrapping_add(k)) } {
            Some(v) => crate::ser!("{:02x}", v),
            None => crate::ser!("??"),
        }
        k += 1;
    }
    crate::ser!("\r\n");
}

unsafe fn execute_command(n: *mut Nested, line_text: &[u8]) {
    let hex = |s: &[u8]| -> Option<u64> {
        let mut v: u64 = 0;
        let mut any = false;
        for &c in s {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                b'x' | b'X' => continue,
                _ => return None,
            };
            v = v.wrapping_mul(16).wrapping_add(d as u64);
            any = true;
        }
        if any { Some(v) } else { None }
    };
    let dec10 = |s: &[u8]| -> Option<u64> {
        let mut v: u64 = 0;
        let mut any = false;
        for &c in s {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
            any = true;
        }
        if any { Some(v) } else { None }
    };
    let mut it = line_text.split(|c| *c == b' ');
    let cmd = match it.next() {
        Some(c) if !c.is_empty() => c,
        _ => return,
    };
    let key_ok = |a: Option<&[u8]>| -> bool {
        let c = unsafe { CMD_KEY };
        match a.and_then(hex) {
            Some(v) if c != 0 && v == c => true,
            _ => {
                crate::ser!("| RSP-ERR key missing or wrong: commands that write need it (S shows it)\r\n");
                false
            }
        }
    };
    let prepared = unsafe {
        if (*n).ap_pool == 0 { 0 } else { ((*((*n).ap_pool as *const ApPool)).prepared as usize).min(AP_MAX) }
    };
    match cmd[0] {
        b'F' | b'f' => {
            unsafe { dump_all_cores(n) };
        }
        b'B' | b'b' => {
            if !key_ok(it.next()) {
                return;
            }
            unsafe { dump_all_cores(n) };
            unsafe { reset_platform() };
        }
        b'P' | b'p' => {
            let core = match it.next().and_then(dec10) {
                Some(c) if (c as usize) <= prepared => c as usize,
                _ => {
                    crate::ser!("| RSP-ERR usage: P <core 0..{}> [r <field> | w <field> <value> <key> | t <0|1>]\r\n", prepared);
                    return;
                }
            };
            match it.next() {
                None => unsafe { mailbox_send(n, core, MAILBOX_DUMP, 0, 0, 500) },
                Some(s) if s == b"r" => match it.next().and_then(hex) {
                    Some(c) => unsafe { mailbox_send(n, core, MAILBOX_READ, c, 0, 500) },
                    None => crate::ser!("| RSP-ERR usage: P <core> r <hex_field>\r\n"),
                },
                Some(s) if s == b"w" => {
                    let (c, v) = match (it.next().and_then(hex), it.next().and_then(hex)) {
                        (Some(c), Some(v)) => (c, v),
                        _ => {
                            crate::ser!("| RSP-ERR usage: P <core> w <hex_field> <hex_value> <key>\r\n");
                            return;
                        }
                    };
                    if !key_ok(it.next()) {
                        return;
                    }
                    unsafe { mailbox_send(n, core, MAILBOX_WRITE, c, v, 500) };
                }
                Some(s) if s == b"t" => {
                    let v = it.next().and_then(dec10).unwrap_or(1);
                    unsafe { mailbox_send(n, core, MAILBOX_TRACE, 0, v, 500) };
                }
                _ => crate::ser!("| RSP-ERR usage: P <core> [r <field> | w <field> <value> <key> | t <0|1>]\r\n"),
            }
        }
        b'W' | b'w' => {
            let pa = it.next().and_then(hex);
            let payload_data = it.next().unwrap_or(&[]);
            if pa.is_none() || payload_data.is_empty() || payload_data.len() % 2 != 0 || payload_data.len() > 32 {
                crate::ser!("| RSP-ERR usage: W <hex_pa> <hex_bytes, 1 to 16 bytes> <key>\r\n");
                return;
            }
            if !key_ok(it.next()) {
                return;
            }
            let pa = pa.unwrap_or(0);
            let mut b = [0u8; 16];
            let l = payload_data.len() / 2;
            let mut j = 0usize;
            while j < l {
                match hex(&payload_data[2 * j..2 * j + 2]) {
                    Some(v) => b[j] = v as u8,
                    None => {
                        crate::ser!("| RSP-ERR W: byte {} is not hexadecimal\r\n", j);
                        return;
                    }
                }
                j += 1;
            }
            let top = unsafe { (*n).ram_top };
            if top == 0 || pa.saturating_add(l as u64) > top {
                crate::ser!("| RSP-ERR W: pa outside RAM or top not measured: 0x{:x}+{} (top 0x{:x})\r\n", pa, l, top);
                return;
            }
            crate::ser!("| RSP-W before:\r\n");
            unsafe { print_memory(n, pa, l as u64) };
            j = 0;
            while j < l {
                unsafe { ptr::write_volatile((pa + j as u64) as *mut u8, b[j]) };
                j += 1;
            }
            crate::ser!("| RSP-W after:\r\n");
            unsafe { print_memory(n, pa, l as u64) };
        }
        b'A' | b'a' => {
            let base = unsafe { ap_rdmsr(0x1B) };
            let pc1 = unsafe { ((*n).pcpu as *const PerCpu).add(1) };
            let st = unsafe { ptr::read_volatile(ptr::addr_of!((*pc1).ap_step)) };
            crate::ser!("| RSP-AP: apic_base=0x{:x} x2apic={} ap_step={}",
                base, if base & (1 << 10) != 0 { "yes" } else { "no" }, st);
            let pool = unsafe { (*n).ap_pool };
            if pool != 0 {
                let p = pool as *const ApPool;
                crate::ser!(" apic_id1={} vmxon=0x{:x} vmcs01=0x{:x}",
                    unsafe { (*p).apic_id[1] },
                    unsafe { (*p).vmxon_pa[1] }, unsafe { (*p).vmcs01_pa[1] });
            }
            crate::ser!("\r\n");
        }
        b'Q' | b'q' => {
            let s = it.next().and_then(dec10).unwrap_or(10).min(300);
            unsafe {
                QUIET_UNTIL = if s == 0 { 0 } else { core::arch::x86_64::_rdtsc().wrapping_add(s * TSC_HZ) };
            }
            crate::ser!("| RSP-Q periodic diagnostics {} for {} s\r\n",
                if s == 0 { "back on" } else { "silent" }, s);
        }
        b'S' | b's' => {
            let core = unsafe { pc(n) };
            let (pcb, idx, hvbase) = if core.is_null() {
                (0u64, 0xFFFFu16, 0u64)
            } else {
                (core as u64, unsafe { (*core).idx }, unsafe { (*core).hv_base })
            };
            crate::ser!("| RSP-S key={:04x} pc=0x{:x} idx={} hv=0x{:x} cr3=0x{:x} eptp12=0x{:x} ram=0x{:x} exit_l1={} exit_l2={} reason={} rip=0x{:x}\r\n",
                unsafe { CMD_KEY }, pcb, idx, hvbase, unsafe { vmread(G_CR3) }, unsafe { (*n).eptp12 }, unsafe { (*n).ram_top },
                unsafe { (*n).stats[S_EXITS] }, unsafe { (*n).stats2[S2_EXITS] },
                unsafe { vmread(F_EXIT_REASON) }, unsafe { vmread(G_RIP) });
        }
        b'T' | b't' => {
            let (c, g) = match (it.next().and_then(hex), it.next().and_then(hex)) {
                (Some(c), Some(g)) => (c, g),
                _ => {
                    crate::ser!("| RSP-ERR usage: T <cr3> <gva>\r\n");
                    return;
                }
            };
            let top = unsafe { (*n).ram_top };
            crate::ser!("| RSP-T cr3=0x{:x} gva=0x{:x} top=0x{:x}\r\n", c & 0x000F_FFFF_FFFF_F000, g, top);
            unsafe { walk_entries(c, g, top) };
        }
        b'M' | b'm' => {
            let how_many = it.next().and_then(dec10).unwrap_or(0).min(8) as usize;
            if how_many == 0 {
                crate::ser!("| RSP-ERR usage: M <n> <gpa> <len> [<gpa> <len> ...] (n<=8)\r\n");
                return;
            }
            let mut k = 0usize;
            while k < how_many {
                let pa = it.next().and_then(hex);
                let l0 = it.next().and_then(hex).unwrap_or(16);
                match pa {
                    Some(p) => unsafe { print_memory(n, p, if l0 > 0x100 { 0x100 } else { l0 }) },
                    None => {
                        crate::ser!("| RSP-ERR M: pair {} incomplete\r\n", k);
                        return;
                    }
                }
                k += 1;
            }
        }
        b'I' | b'i' => {
            let cr3 = vmread(G_CR3);
            let core = unsafe { pc(n) };
            let (pcbase, pcidx, hvbase) = if core.is_null() {
                (0u64, 0xFFFFu16, 0u64)
            } else {
                (core as u64, unsafe { (*core).idx }, unsafe { (*core).hv_base })
            };
            crate::ser!("| RSP: hv=0x{:x} cr3=0x{:x} eptp12=0x{:x} nt=0x{:x} sk=0x{:x} exit_l1={} exit_l2={} ram=0x{:x} outside={} pc=0x{:x} idx={}\r\n",
                hvbase, cr3, (*n).eptp12, KBASE, VBASE, (*n).stats[S_EXITS], (*n).stats2[S2_EXITS],
                (*n).ram_top, unsafe { OUTSIDE }, pcbase, pcidx);
        }
        b'R' | b'r' => {
            let a = it.next().and_then(hex);
            let l0 = it.next().and_then(hex).unwrap_or(16);
            if l0 > 256 {
                crate::ser!("| RSP-NOTE cap 256 bytes, {} requested\r\n", l0);
            }
            let l = if l0 > 256 { 256 } else { l0 };
            match a {
                Some(pa) => unsafe { print_memory(n, pa, l) },
                None => crate::ser!("| RSP-ERR usage: R <hex_gpa> <hex_len>\r\n"),
            }
        }
        b'C' | b'c' => {
            let core = unsafe { pc(n) };
            if core.is_null() || (unsafe { (*core).cr3_k[0] } == 0 && unsafe { (*core).cr3_l1 } == 0) {
                crate::ser!("| RSP-CR3K: none (no VMWRITE of GUEST_CR3 seen)\r\n");
            } else {
                let top = (*n).ram_top;
                crate::ser!("| RSP-CR3K:");
                for k in 0..ROLE_K {
                    let c = unsafe { (*core).cr3_k[k] };
                    if c != 0 {
                        let (vtl_role, p_nt, p_sk) = unsafe { role(c, top) };
                        crate::ser!(" k{}=0x{:x}:{} vtl0={} role={}", k, c, unsafe { (*core).cr3_kn[k] },
                            if vtl_role == 1 { 1 } else { 0 },
                            match vtl_role { 1 => "vtl0", 2 => "vtl1", _ => "unknown" });
                        match p_nt {
                            Some(p) => crate::ser!(" nt=0x{:x}", p),
                            None => crate::ser!(" nt=missing"),
                        }
                        match p_sk {
                            Some(p) => crate::ser!(" sk=0x{:x}", p),
                            None => crate::ser!(" sk=missing"),
                        }
                    }
                }
                crate::ser!(" l1=0x{:x}:{} ram=0x{:x} outside={}\r\n",
                    unsafe { (*core).cr3_l1 }, unsafe { (*core).cr3_l1n }, top, unsafe { OUTSIDE });
            }
            crate::ser!("| RSP-CR3:");
            for k in 0..16usize {
                let c = unsafe { CR3[k] };
                if c != 0 {
                    crate::ser!(" 0x{:x}:{}", c, unsafe { CR3N[k] });
                }
            }
            crate::ser!("\r\n");
        }
        b'V' | b'v' => {
            let core = unsafe { pc(n) };
            let a1 = it.next().and_then(hex);
            let a2 = it.next().and_then(hex);
            let a3 = it.next().and_then(hex);
            let (explicit, gva, len0) = match (a1, a2, a3) {
                (Some(c), Some(g), Some(l)) => (Some(c), g, l),
                (Some(g), Some(l), None) => (None, g, l),
                _ => {
                    crate::ser!("| RSP-ERR usage: V <gva> <len> | V <cr3> <gva> <len>\r\n");
                    return;
                }
            };
            if len0 > 256 {
                crate::ser!("| RSP-NOTE cap 256 bytes, {} requested\r\n", len0);
            }
            let len = if len0 > 256 { 256 } else { len0 };
            let top = (*n).ram_top;
            let mut found: Option<(u64, u64)> = None;
            if let Some(c) = explicit {
                if let Some(pa) = unsafe { gva_to_gpa_cr3(c, gva, top) } {
                    found = Some((c & 0x000F_FFFF_FFFF_F000, pa));
                }
            } else {
                let mut ord = [0u64; ROLE_K + 16];
                let mut no = 0usize;
                let mut step_no = 0u32;
                while step_no < 2 {
                    let mut k = 0usize;
                    while k < ROLE_K {
                        let c = unsafe { if core.is_null() { 0 } else { (*core).cr3_k[k] } };
                        if c != 0 {
                            let vtl0 = unsafe { role(c, top).0 == 1 };
                            if (step_no == 0) == vtl0 && !in_ord(&ord[..no], c) {
                                ord[no] = c;
                                no += 1;
                            }
                        }
                        k += 1;
                    }
                    step_no += 1;
                }
                let mut used_count = [false; 16];
                for _ in 0..16usize {
                    let mut best: usize = 16;
                    let mut bestn: u64 = 0;
                    for k in 0..16usize {
                        if used_count[k] { continue; }
                        let c = unsafe { CR3[k] };
                        if c == 0 { continue; }
                        let n = unsafe { CR3N[k] };
                        if best == 16 || n > bestn { best = k; bestn = n; }
                    }
                    if best == 16 { break; }
                    used_count[best] = true;
                    let c = unsafe { CR3[best] };
                    if !in_ord(&ord[..no], c) {
                        ord[no] = c;
                        no += 1;
                    }
                }
                let mut i = 0usize;
                while i < no {
                    if let Some(pa) = unsafe { gva_to_gpa_cr3(ord[i], gva, top) } {
                        found = Some((ord[i] & 0x000F_FFFF_FFFF_F000, pa));
                        break;
                    }
                    i += 1;
                }
            }
            match found {
                Some((cr3, pa)) => {
                    crate::ser!("| RSP-DATA cr3=0x{:x} gva=0x{:x} pa=0x{:x} len={} ", cr3, gva, pa, len);
                    let mut k: u64 = 0;
                    while k < len {
                        match read_byte(pa.wrapping_add(k)) {
                            Some(v) => crate::ser!("{:02x}", v),
                            None => { crate::ser!("??"); },
                        }
                        k += 1;
                    }
                    crate::ser!("\r\n");
                }
                None => crate::ser!("| RSP-ERR gva not translated with any known CR3: 0x{:x} (use C, then V <cr3> <gva> <len>)\r\n", gva),
            }
        }
        _ => crate::ser!("| RSP-ERR command: I | S | C | F | P <core> [r|w|t ...] | W <pa> <bytes> <key> | B <key> | Q <s> | R <gpa> <len> | M <n> <gpa> <len> ... | T <cr3> <gva> | V <gva> <len> | V <cr3> <gva> <len> | #<n> <command>\r\n"),
    }
}

unsafe fn gva_to_gpa_cr3(cr3_raw: u64, gva: u64, top: u64) -> Option<u64> {
    unsafe { walk(cr3_raw, gva, top, true) }
}

unsafe fn walk(cr3_raw: u64, gva: u64, top: u64, count_it: bool) -> Option<u64> {
    let cr3 = cr3_raw & 0x000F_FFFF_FFFF_F000;
    if cr3 == 0 {
        return None;
    }
    let outside = |g: u64| top != 0 && g >= top;
    if outside(cr3) {
        if count_it {
            unsafe { OUTSIDE += 1 };
        }
        return None;
    }
    let mut tbl = cr3;
    for level in 0..4u32 {
        let idx = ((gva >> (39 - level * 9)) & 0x1FF) as u64;
        let entry_gpa = tbl + idx * 8;
        if outside(entry_gpa) {
            if count_it {
                unsafe { OUTSIDE += 1 };
            }
            return None;
        }
        let entry_pa = unsafe { gpa_to_hpa(entry_gpa) }.unwrap_or(entry_gpa);
        let e = unsafe { ptr::read_unaligned(entry_pa as *const u64) };
        if e & 1 == 0 {
            return None;
        }
        let pa = e & 0x000F_FFFF_FFFF_F000;
        if level == 3 {
            let out = pa | (gva & 0xFFF);
            if outside(out) {
                if count_it {
                    unsafe { OUTSIDE += 1 };
                }
                return None;
            }
            return Some(out);
        }
        if (e >> 7) & 1 != 0 {
            let shift = 30 - (level as u32 - 1) * 9;
            let size = 1u64 << shift;
            let out = pa | (gva & (size - 1));
            if outside(out) {
                if count_it {
                    unsafe { OUTSIDE += 1 };
                }
                return None;
            }
            return Some(out);
        }
        tbl = pa;
    }
    None
}

unsafe fn walk_entries(cr3_raw: u64, gva: u64, top: u64) {
    let cr3 = cr3_raw & 0x000F_FFFF_FFFF_F000;
    if cr3 == 0 {
        crate::ser!("| RSP-T-END missing: null cr3\r\n");
        return;
    }
    let mut tbl = cr3;
    let mut level = 0u32;
    while level < 4 {
        let idx = ((gva >> (39 - level * 9)) & 0x1FF) as u64;
        let entry_gpa = tbl + idx * 8;
        if top != 0 && entry_gpa >= top {
            crate::ser!("| RSP-T-END missing: level {} entry outside RAM (0x{:x} >= 0x{:x})\r\n", level, entry_gpa, top);
            return;
        }
        let entry_pa = unsafe { gpa_to_hpa(entry_gpa) }.unwrap_or(entry_gpa);
        let e = unsafe { ptr::read_unaligned(entry_pa as *const u64) };
        let pa = e & 0x000F_FFFF_FFFF_F000;
        crate::ser!("| RSP-T L{} idx=0x{:x} entry=0x{:x} p={} ps={} pa=0x{:x}\r\n",
            level, idx, e, e & 1, (e >> 7) & 1, pa);
        if e & 1 == 0 {
            crate::ser!("| RSP-T-END missing at level {}\r\n", level);
            return;
        }
        if level == 3 {
            let out = pa | (gva & 0xFFF);
            if top != 0 && out >= top {
                crate::ser!("| RSP-T-END outside RAM: 0x{:x}\r\n", out);
            } else {
                crate::ser!("| RSP-T-END pa=0x{:x}\r\n", out);
            }
            return;
        }
        if (e >> 7) & 1 != 0 {
            let shift = 30 - (level as u32 - 1) * 9;
            let size = 1u64 << shift;
            let out = pa | (gva & (size - 1));
            if top != 0 && out >= top {
                crate::ser!("| RSP-T-END outside RAM: 0x{:x} (large page)\r\n", out);
            } else {
                crate::ser!("| RSP-T-END pa=0x{:x} (large page)\r\n", out);
            }
            return;
        }
        tbl = pa;
        level += 1;
    }
}

unsafe fn role(cr3: u64, top: u64) -> (u8, Option<u64>, Option<u64>) {
    let nt = unsafe { KBASE };
    let sk = unsafe { VBASE };
    let p_nt = if nt != 0 { unsafe { walk(cr3, nt, top, false) } } else { None };
    let p_sk = if sk != 0 { unsafe { walk(cr3, sk, top, false) } } else { None };
    let vtl_role = if nt != 0 || sk != 0 {
        match (p_nt.is_some(), p_sk.is_some()) { (true, false) => 1u8, (false, true) => 2u8, _ => 0u8 }
    } else {
        if unsafe { walk(cr3, 0xFFFF_F780_0000_0000, top, false) }.is_some() { 1u8 } else { 0u8 }
    };
    (vtl_role, p_nt, p_sk)
}

fn in_ord(ord: &[u64], c: u64) -> bool {
    let mut i = 0usize;
    while i < ord.len() {
        if ord[i] == c {
            return true;
        }
        i += 1;
    }
    false
}

unsafe fn gva_to_gpa(gva: u64) -> Option<u64> {
    unsafe { walk(vmread(G_CR3), gva, 0, true) }
}

unsafe fn read_byte(pa: u64) -> Option<u8> {
    let base = pa & !3u64;
    let v = unsafe { phys_read_u32(base) }?;
    Some(((v >> (((pa & 3) as u32) * 8)) & 0xFF) as u8)
}

unsafe fn note_cr3(n: *mut Nested, val: u64) {
    let c = val & 0x000F_FFFF_FFFF_F000;
    if c == 0 {
        return;
    }
    let core = unsafe { pc(n) };
    if core.is_null() {
        return;
    }
    let l1 = unsafe { (*core).cr3_l1 };
    if l1 == 0 {
        unsafe {
            (*core).cr3_l1 = c;
            (*core).cr3_l1n = 1;
        }
        return;
    }
    if c == l1 {
        unsafe { (*core).cr3_l1n += 1 };
        return;
    }
    let mut k = 0usize;
    while k < ROLE_K {
        if unsafe { (*core).cr3_k[k] } == c {
            unsafe { (*core).cr3_kn[k] += 1 };
            return;
        }
        k += 1;
    }
    let mut j = 0usize;
    while j < ROLE_K {
        if unsafe { (*core).cr3_k[j] } == 0 {
            unsafe {
                (*core).cr3_k[j] = c;
                (*core).cr3_kn[j] = 1;
            }
            return;
        }
        j += 1;
    }
}

unsafe fn phys_write_u64(pa: u64, v: u64) -> bool {
    if pa == 0 || pa & 7 != 0 || pa > (1u64 << 46) {
        return false;
    }
    unsafe { ptr::write_unaligned(pa as *mut u64, v) };
    true
}

unsafe fn phys_write_u32(pa: u64, v: u32) -> bool {
    if pa == 0 || pa & 3 != 0 || pa > (1u64 << 46) {
        return false;
    }
    unsafe { ptr::write_unaligned(pa as *mut u32, v) };
    true
}

unsafe fn phys_read_u32(pa: u64) -> Option<u32> {
    if pa == 0 || pa & 3 != 0 || pa > (1u64 << 46) {
        return None;
    }
    Some(unsafe { ptr::read_unaligned(pa as *const u32) })
}

static mut EPT_OK: u64 = 0;
static mut EPT_MISS: u64 = 0;
static mut CR3_L2: u64 = 0;
static mut EPTP_L2: u64 = 0;
static mut SAVED: u64 = 0;
static mut F1: bool = false;
static mut F2: bool = false;
static mut TRIPLE_RIP1: u64 = 0;
static mut RSP1: u64 = 0;
static mut CR31: u64 = 0;
static mut ILO1: u64 = 0;
static mut IHI1: u64 = 0;
static mut TIK1: u64 = 0;
static mut VTL0: u64 = 0;
static mut VTL1: u64 = 0;
static mut VTL0_NOW: bool = false;
static mut CR3: [u64; 16] = [0; 16];
static mut CR3N: [u64; 16] = [0; 16];
static mut STK: [u64; 64] = [0; 64];
static mut CR3HIST_DONE: bool = false;
static mut OUTSIDE: u64 = 0;
static mut TRAPPTR_DONE: bool = false;
static mut VTL1_DONE: bool = false;
static mut FRAME_ARM: bool = false;
static mut WR_D1: u64 = 0;
static mut WR_40: u64 = 0;
static mut CLR31: u64 = 0;
static mut PROC_ON: u64 = 0;
static mut PROC_OFF: u64 = 0;
static mut CALL11: u64 = 0;
static mut RET1: u64 = 0;
static mut RET0: u64 = 0;
static mut VTLRET_N: u64 = 0;
static mut VBASE: u64 = 0;
static mut VBASE_OK: bool = false;
static mut OTHER_PRINT: bool = false;
static mut C11_BL0: u64 = 0;
static mut C11_BL2: u64 = 0;
static mut RET_B1_4: u64 = 0;
static mut RET_B1_OTHER: u64 = 0;
static mut R7_BL0: u64 = 0;
static mut R7_BL2: u64 = 0;
static mut R7_E5848: u64 = 0;
static mut R7_N: u64 = 0;
static mut R7_E5934: u64 = 0;
static mut R7_OTHER: u64 = 0;
static mut BL_IN: [u64; 16] = [0; 16];
static mut OP_IN: [u64; 16] = [0; 16];
static mut B1_AFTER_BL0: [u64; 16] = [0; 16];
static mut B1_AFTER_BL2: [u64; 16] = [0; 16];
static mut B1_AFTER_OTHER: [u64; 16] = [0; 16];
static mut BYTE2: [u64; 256] = [0; 256];
static mut B1_BL0: [u64; 256] = [0; 256];
static mut B1_BL2: [u64; 256] = [0; 256];
static mut R7_WITH_ARM: u64 = 0;
static mut R7_WITHOUT_ARM: u64 = 0;
static mut BYTE4: [u64; 256] = [0; 256];
static mut QWORD: [u64; 8] = [0; 8];
static mut NQ: u64 = 0;
static mut C11_SEQ: u64 = 0;
static mut ARM_AFTER: u64 = 0;
static mut ARM_BEFORE: u64 = 0;
static mut F4002_A: u64 = 0;
static mut F4002_D: u64 = 0;
static mut FORCED: u64 = 0;
static mut CHAIN_N: u64 = 0;
static mut NT: u64 = 0;
static mut VML: u64 = 0;
static mut MRG: u64 = 0;
static mut ENT: u64 = 0;
static mut VC: u64 = 0;
static mut INV: u64 = 0;
static mut SEEN_FULL: bool = false;
static mut MERGE_N: u64 = 0;
static mut RIP: [u64; 8] = [0; 8];
static mut TRAPFRAME_DONE: bool = false;
unsafe fn gpa_to_hpa(gpa: u64) -> Option<u64> {
    let eptp = unsafe { vmread(C_EPTP) };
    if eptp == 0 {
        return None;
    }
    let (level_no, e) = unsafe { ept_descend(eptp, gpa) };
    if level_no < 1 || level_no > 4 || e & 1 == 0 {
        unsafe { EPT_MISS += 1 };
        return None;
    }
    unsafe { EPT_OK += 1 };
    Some(unsafe { ept_leaf_pa(level_no, e, gpa) })
}

unsafe fn walk_run_self_test(gva: u64) {
    let cr3 = unsafe { vmread(G_CR3) } & !0xFFFu64;
    crate::ser!("| walk self-test gva=0x{:x} cr3=0x{:x}\r\n", gva, cr3);
    if cr3 == 0 {
        crate::ser!("| walk: null cr3, nothing to walk\r\n");
        return;
    }
    let mut tbl = cr3;
    let mut level_no = 0u32;
    while level_no < 4 {
        let idx = ((gva >> (39 - level_no * 9)) & 0x1FF) as u64;
        let slot_entry = tbl + idx * 8;
        let hv = unsafe { gpa_to_hpa(slot_entry) };
        let hval = hv.unwrap_or(0);
        let e = if hv.is_some() {
            unsafe { ptr::read_unaligned(hval as *const u64) }
        } else {
            0
        };
        crate::ser!("|  walk level{} idx=0x{:x} entry_gpa=0x{:x} hpa={} val=0x{:x} P={}\r\n",
            level_no, idx, slot_entry, hval, e, (e & 1) as u8);
        if hv.is_none() {
            crate::ser!("|  walk stopped: the EPT does not translate the level {} entry\r\n", level_no);
            return;
        }
        if e & 1 == 0 {
            crate::ser!("|  walk stopped: entry not present at level {}\r\n", level_no);
            return;
        }
        if level_no == 3 {
            let page_addr = (e & 0x000F_FFFF_FFFF_F000) | (gva & 0xFFF);
            crate::ser!("|  walk leaf page_gpa=0x{:x} hpa={}\r\n", page_addr, unsafe { gpa_to_hpa(page_addr) }.unwrap_or(0));
            return;
        }
        if level_no <= 2 && e & 0x80 != 0 {
            let page_addr = (e & 0x000F_FFFF_FFFF_F000) | (gva & ((1u64 << (30 - (level_no as u32) * 9)) - 1));
            crate::ser!("|  walk large page at level {}: gpa=0x{:x} hpa={}\r\n", level_no, page_addr, unsafe { gpa_to_hpa(page_addr) }.unwrap_or(0));
            return;
        }
        tbl = e & 0x000F_FFFF_FFFF_F000;
        level_no += 1;
    }
}

unsafe fn read_l2_u64(gva: u64) -> Option<u64> {
    let gpa = unsafe { gva_to_gpa(gva) }?;
    if gpa > (1u64 << 46) {
        return None;
    }
    Some(unsafe { ptr::read_unaligned(unsafe { gpa_to_hpa(gpa) }.unwrap_or(gpa) as *const u64) })
}

unsafe fn read_l2_u8(gva: u64) -> Option<u8> {
    let q = unsafe { read_l2_u64(gva & !7) }?;
    Some((q >> ((gva & 7) * 8)) as u8)
}

unsafe fn base_kernel(rip: u64) -> u64 {
    if rip < 0xFFFF_8000_0000_0000 {
        return 0;
    }
    let mut p = rip & !0xFFFu64;
    let mut rounds = 0;
    while rounds < 0x1000 {
        if let Some(v) = unsafe { read_l2_u64(p) } {
            if v as u16 == 0x5A4D {
                return p;
            }
        }
        p = p.wrapping_sub(0x1000);
        rounds += 1;
    }
    0
}

unsafe fn dump_ring1_stall(n: &Nested) {
    if !crate::serial::present() {
        return;
    }
    if quiet() {
        return;
    }
    let rip = unsafe { vmread(G_RIP) };
    let rflags = unsafe { vmread(G_RFLAGS) };
    let intb = unsafe { vmread(G_INTERRUPTIBILITY) };
    let act = unsafe { vmread(G_ACTIVITY) };
    let rsp = unsafe { vmread(G_RSP) };
    let cr3 = unsafe { vmread(G_CR3) };
    let base = unsafe { base_kernel(rip) };
    let rva = |a: u64| if base != 0 && a >= base { a - base } else { a };
    let entry = match shadow_of(n, n.cur) {
        Some(s) => shadow_get(s, C_ENTRY_INTR_INFO),
        None => 0,
    };
    crate::ser!(
        "| ring-1 stopped: rip=0x{:x} rva=0x{:x} ntoskrnl_base=0x{:x} IF={} interruptibility=0x{:x} activity={} cr3=0x{:x}\r\n",
        rip, rva(rip), base, (rflags >> 9) & 1, intb, act, cr3
    );
    crate::ser!(
        "| ring-1 stopped: vmcs12 entry_intr_info=0x{:x} (valid={} vector=0x{:x} type={})\r\n",
        entry, (entry >> 31) & 1, entry & 0xFF, (entry >> 8) & 7
    );
    let mut i = 0u64;
    while i < 8 {
        if let Some(v) = unsafe { read_l2_u64(rsp + i * 8) } {
            if v >= 0xFFFF_8000_0000_0000 {
                crate::ser!("| ring-1 stack[+0x{:x}]=0x{:x} rva=0x{:x}\r\n", i * 8, v, rva(v));
            }
        }
        i += 1;
    }
    let q = |k: u64| unsafe { read_l2_u64(rsp + k * 8) };
    let mut i = 0u64;
    let mut found_count = 0;
    while i < 512 && found_count < 4 {
        if q(i + 1) == Some(0x10) && q(i + 4) == Some(0x18) {
            let rf = q(i + 2).unwrap_or(0);
            let r = q(i).unwrap_or(0);
            if rf & 2 != 0 && r >= 0xFFFF_8000_0000_0000 {
                crate::ser!(
                    "| ring-1 interrupted[{}]: rip=0x{:x} rva=0x{:x} rflags=0x{:x} rsp=0x{:x} (at stack+0x{:x})\r\n",
                    found_count, r, rva(r), rf, q(i + 3).unwrap_or(0), i * 8
                );
                found_count += 1;
            }
        }
        i += 1;
    }
    if found_count == 0 {
        crate::ser!("| ring-1 interrupted: no interrupt frame in the first 512 stack qwords\r\n");
    }
    if base != 0 {
        crate::ser!("| ring-1 stack-scan from rsp=0x{:x} (0x200 qwords):\r\n", rsp);
        let mut i = 0u64;
        while i < 0x200 {
            if let Some(v) = unsafe { read_l2_u64(rsp + i * 8) } {
                if v >= base && v < base + 0x0160_0000 {
                    crate::ser!("|  stk +0x{:x} rva=0x{:x}\r\n", i * 8, v - base);
                }
            }
            i += 1;
        }
    }
    unsafe { dump_thread_wait(base) };
    unsafe { dump_stopped_complete(base) };
}

unsafe fn dump_thread_wait(base: u64) {
    let rva = |a: u64| if base != 0 && a >= base && a < base + 0x0200_0000 { a - base } else { a };
    let gs = unsafe { vmread(G_GS_BASE) };
    let selfp = unsafe { read_l2_u64(gs + 0x18) };
    if selfp != Some(gs) {
        crate::ser!("| thread: GS=0x{:x} is not the KPCR (self=0x{:x?}), skipping\r\n", gs, selfp);
        return;
    }
    let th = match unsafe { read_l2_u64(gs + 0x180 + 0x8) } {
        Some(v) if v >= 0xFFFF_8000_0000_0000 => v,
        other => {
            crate::ser!("| thread: CurrentThread unreadable (0x{:x?})\r\n", other);
            return;
        }
    };
    let idle = unsafe { read_l2_u64(gs + 0x180 + 0x18) }.unwrap_or(0);
    crate::ser!("| thread: CurrentThread=0x{:x} IdleThread=0x{:x} current_is_idle={}\r\n", th, idle, (th == idle) as u8);
    let b = |o: u64| unsafe { read_l2_u8(th + o) }.unwrap_or(0xFF);
    let state = b(0x184);
    let waitirql = b(0x186);
    let waitreason = b(0x283);
    let proc = unsafe { read_l2_u64(th + 0x220) }.unwrap_or(0);
    let mut label_name = [0u8; 15];
    let mut j = 0;
    while j < 15 {
        label_name[j] = unsafe { read_l2_u8(proc + 0x338 + j as u64) }.unwrap_or(0);
        j += 1;
    }
    let pid = unsafe { read_l2_u64(proc + 0x1d0) }.unwrap_or(0);
    crate::ser!(
        "| thread: KTHREAD=0x{:x} State={} WaitReason={} WaitIrql={} proc=0x{:x} pid={} name=",
        th, state, waitreason, waitirql, proc, pid
    );
    let mut j = 0;
    while j < 15 && label_name[j] != 0 {
        crate::serial::put(label_name[j]);
        j += 1;
    }
    crate::serial::put_str("\r\n");
    let wb = unsafe { read_l2_u64(th + 0xd0) }.unwrap_or(0);
    if wb >= 0xFFFF_8000_0000_0000 {
        let waittype = unsafe { read_l2_u8(wb + 0x10) }.unwrap_or(0xFF);
        let blockstate = unsafe { read_l2_u8(wb + 0x11) }.unwrap_or(0xFF);
        let obj = unsafe { read_l2_u64(wb + 0x20) }.unwrap_or(0);
        let (htype, signal) = if obj >= 0xFFFF_8000_0000_0000 {
            let q = unsafe { read_l2_u64(obj) }.unwrap_or(0);
            ((q & 0xFF) as u8, (q >> 32) as u32)
        } else {
            (0xFF, 0)
        };
        crate::ser!(
            "| thread: wb=0x{:x} WaitType={} BlockState={} object=0x{:x} rva=0x{:x} disp_type={} signal={}\r\n",
            wb, waittype, blockstate, obj, rva(obj), htype, signal
        );
    } else {
        crate::ser!("| thread: no wait block (State={}, not waiting?)\r\n", state);
    }
}

unsafe fn print_unicode(us: u64, max: usize) {
    let len = unsafe { read_l2_u8(us) }.unwrap_or(0) as usize | ((unsafe { read_l2_u8(us + 1) }.unwrap_or(0) as usize) << 8);
    let buf = unsafe { read_l2_u64(us + 8) }.unwrap_or(0);
    let n = (len / 2).min(max);
    let mut i = 0;
    while i < n {
        let c = unsafe { read_l2_u8(buf + (i as u64) * 2) }.unwrap_or(0);
        crate::serial::put(if (0x20..0x7f).contains(&c) { c } else { b'?' });
        i += 1;
    }
}

unsafe fn dump_stopped_complete(base: u64) {
    if base == 0 {
        crate::ser!("| dump: ntoskrnl base unknown, skipping\r\n");
        return;
    }
    const PS_LOADED: u64 = 0xef54c0;
    const PS_ACTIVE: u64 = 0xf067c0;
    const PS_SYSPROC: u64 = 0xfc6ab0;
    let rva = |a: u64| if a >= base && a < base + 0x0200_0000 { a - base } else { a };

    crate::ser!("| dump: loaded modules (PsLoadedModuleList):\r\n");
    let head = base + PS_LOADED;
    let mut node = unsafe { read_l2_u64(head) }.unwrap_or(0);
    let mut i = 0;
    while node >= 0xFFFF_8000_0000_0000 && node != head && i < 400 {
        let dllbase = unsafe { read_l2_u64(node + 0x30) }.unwrap_or(0);
        let size = unsafe { read_l2_u64(node + 0x40) }.unwrap_or(0) as u32;
        crate::ser!("| dump mod[{}] base=0x{:x} size=0x{:x} name=", i, dllbase, size);
        unsafe { print_unicode(node + 0x58, 48) };
        crate::serial::put_str("\r\n");
        node = unsafe { read_l2_u64(node) }.unwrap_or(0);
        i += 1;
    }
    crate::ser!("| dump: {} modules\r\n", i);

    crate::ser!("| dump: active processes (PsActiveProcessHead):\r\n");
    let phead = base + PS_ACTIVE;
    let mut pnode = unsafe { read_l2_u64(phead) }.unwrap_or(0);
    let mut pc = 0;
    while pnode >= 0xFFFF_8000_0000_0000 && pnode != phead && pc < 256 {
        let eproc = pnode - 0x1d8;
        let pid = unsafe { read_l2_u64(eproc + 0x1d0) }.unwrap_or(0);
        crate::ser!("| dump proc[{}] pid={} name=", pc, pid);
        let mut j = 0;
        while j < 15 {
            let c = unsafe { read_l2_u8(eproc + 0x338 + j) }.unwrap_or(0);
            if c == 0 { break; }
            crate::serial::put(if (0x20..0x7f).contains(&c) { c } else { b'?' });
            j += 1;
        }
        crate::serial::put_str("\r\n");
        pnode = unsafe { read_l2_u64(pnode) }.unwrap_or(0);
        pc += 1;
    }
    crate::ser!("| dump: {} processes\r\n", pc);

    let sysproc = unsafe { read_l2_u64(base + PS_SYSPROC) }.unwrap_or(0);
    let s0 = unsafe { read_l2_u8(sysproc + 0x338) }.unwrap_or(0);
    if s0 != b'S' {
        crate::ser!("| dump: expected System, found something else (0x{:x}); wrong offsets/build\r\n", s0);
        return;
    }
    crate::ser!("| dump: System threads (pid 4):\r\n");
    let thead = sysproc + 0x370;
    let mut tnode = unsafe { read_l2_u64(thead) }.unwrap_or(0);
    let mut tc = 0;
    while tnode >= 0xFFFF_8000_0000_0000 && tnode != thead && tc < 512 {
        let kth = tnode - 0x578;
        let state = unsafe { read_l2_u8(kth + 0x184) }.unwrap_or(0xFF);
        let wr = unsafe { read_l2_u8(kth + 0x283) }.unwrap_or(0xFF);
        let tid = unsafe { read_l2_u64(kth + 0x508 + 8) }.unwrap_or(0);
        let mut obj = 0u64;
        let mut htype = 0u8;
        if state == 5 {
            let wb = unsafe { read_l2_u64(kth + 0xd0) }.unwrap_or(0);
            if wb >= 0xFFFF_8000_0000_0000 {
                obj = unsafe { read_l2_u64(wb + 0x20) }.unwrap_or(0);
                if obj >= 0xFFFF_8000_0000_0000 {
                    htype = unsafe { read_l2_u8(obj) }.unwrap_or(0);
                }
            }
        }
        crate::ser!(
            "| dump th[{}] tid={} State={} WaitReason={} object=0x{:x} rva=0x{:x} disp_type={}\r\n",
            tc, tid, state, wr, obj, rva(obj), htype
        );
        tnode = unsafe { read_l2_u64(tnode) }.unwrap_or(0);
        tc += 1;
    }
    crate::ser!("| dump: {} System threads\r\n", tc);
}

unsafe fn ept_descend(eptp: u64, gpa: u64) -> (u8, u64) {
    let mut tbl = eptp & 0x000F_FFFF_FFFF_F000;
    let mut level_no = 4u8;
    loop {
        let pa = tbl + ((gpa >> (3 + 9 * level_no as u64)) & 0x1FF) * 8;
        if tbl == 0 || pa > (1u64 << 46) {
            return (0, 0);
        }
        let e = unsafe { ptr::read_unaligned(pa as *const u64) };
        if e & 7 == 0 || level_no == 1 || (level_no <= 3 && e & 0x80 != 0) {
            return (level_no, e);
        }
        tbl = e & 0x000F_FFFF_FFFF_F000;
        level_no -= 1;
    }
}

fn ept_leaf_pa(level_no: u8, e: u64, gpa: u64) -> u64 {
    let span = 1u64 << (3 + 9 * level_no as u64);
    (e & 0x000F_FFFF_FFFF_F000 & !(span - 1)) | (gpa & (span - 1))
}

unsafe fn operand_gpa(regs: *mut GuestRegisters) -> Option<u64> {
    let gva = unsafe { operand_gva(regs) };
    unsafe { gva_to_gpa(gva) }
}

unsafe fn operand_pointer(n: &mut Nested, regs: *mut GuestRegisters) -> Option<u64> {
    let gva = unsafe { operand_gva(regs) };
    let gp = match unsafe { gva_to_gpa(gva) } {
        Some(g) => g,
        None => {
            local_fail(n, LOC_GVA, gva, 0);
            return None;
        }
    };
    if gp & 7 != 0 || gp == 0 || gp > (1u64 << 46) {
        local_fail(n, LOC_ALIGN, gp, 0);
        return None;
    }
    let v = unsafe { ptr::read_unaligned(gp as *const u64) };
    if v == 0 {
        local_fail(n, LOC_READ, gp, 0);
        return None;
    }
    Some(v)
}

unsafe fn local_fail(n: &mut Nested, code: u64, gva: u64, val: u64) {
    n.loc_code = code;
    n.loc_gva = gva;
    n.loc_val = val;
    n.loc_info = unsafe { vmread(F_EXIT_INSTR_INFO) };
    n.loc_qual = unsafe { vmread(F_EXIT_QUAL) };
    unsafe { fb_flag(n, FBF_LOCAL_FAIL) };
}

#[inline]
fn watch_tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

struct D157Ms(u64, u64);
impl core::fmt::Display for D157Ms {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        if self.0 == 0 {
            f.write_str("never")
        } else {
            write!(f, "{} ms", self.1.wrapping_sub(self.0) / (TSC_HZ / 1000))
        }
    }
}

#[inline]
fn pot2(c: u64) -> bool {
    c != 0 && c & (c - 1) == 0
}

unsafe fn watch_new(n: &Nested, k: u64) -> bool {
    if n.pc_idx == 0 {
        return unsafe { seen_new(k) };
    }
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    if p.is_null() {
        return false;
    }
    unsafe {
        if (*p).watch_seen.iter().any(|&x| x == k) {
            return false;
        }
        let i = (*p).seen_n;
        (*p).watch_seen[(i % 32) as usize] = k;
        (*p).seen_n = i.wrapping_add(1);
    }
    true
}

fn watch_event(e: u8) -> &'static str {
    match e {
        crate::cmos::EV_UNHANDLED => "L1 exit with a reason the engine does not emulate",
        crate::cmos::EV_MERGE => "merge into vmcs02 failed",
        crate::cmos::EV_ENTRY => "VM entry into L2 failed",
        crate::cmos::EV_REFLECT => "VMRESUME to L1 failed (reflection)",
        crate::cmos::EV_NOCONTEXT => "the engine has nowhere to go (context or VMCS missing)",
        crate::cmos::EV_NOREGS => "engine called without the GPR box",
        _ => "unknown event",
    }
}

fn istr(r: u64) -> &'static str {
    match r {
        18 => "VMCALL",
        19 => "VMCLEAR",
        20 => "VMLAUNCH",
        21 => "VMPTRLD",
        22 => "VMPTRST",
        23 => "VMREAD",
        24 => "VMRESUME",
        25 => "VMWRITE",
        26 => "VMXOFF",
        27 => "VMXON",
        50 => "INVEPT",
        53 => "INVVPID",
        59 => "VMFUNC",
        _ => "another instruction",
    }
}

fn watch_err(c: u64) -> &'static str {
    match c {
        0 => "none",
        2 => "VMCLEAR with invalid physical address",
        3 => "VMCLEAR of the VMXON pointer",
        4 => "VMLAUNCH of a non-clear VMCS",
        5 => "VMRESUME of a non-launched VMCS",
        7 => "VM entry with invalid control fields",
        8 => "VM entry with invalid host state",
        9 => "VMPTRLD with invalid physical address",
        10 => "VMPTRLD of the VMXON pointer",
        11 => "VMPTRLD with wrong revision id",
        12 => "VMREAD/VMWRITE of an unsupported field",
        13 => "VMWRITE of a read-only field",
        26 => "VM entry with events blocked by MOV SS",
        28 => "INVEPT/INVVPID with invalid operand",
        0x40 => "thinhv merge failed (our own code, not a hardware one)",
        _ => "other: see the VMX error table",
    }
}

unsafe fn vmfail(n: &Nested, valid: bool, code: u32) {
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    if p.is_null() {
        return;
    }
    let r = unsafe { vmread(F_EXIT_REASON) } & 0xFFFF;
    let rip = unsafe { vmread(G_RIP) };
    let c = unsafe { (*p).vmfail[0] }.wrapping_add(1);
    let cod = if valid { code as u64 } else { u64::MAX };
    unsafe { (*p).vmfail = [c, r, cod, rip] };
    let k = key(14, r | ((valid as u64) << 16), cod, rip);
    if pot2(c) | unsafe { watch_new(n, k) } {
        let hb = unsafe { (*p).hv_base };
        if valid {
            shout!("| vmfail: core{} VMfailValid {} ({}) returned to L1 for {} (reason {}) rip=0x{:x} ({}) cur={} n={}\r\n",
                n.pc_idx, code, watch_err(code as u64), istr(r), r, rip, HvOff(rip, hb), n.cur, c);
        } else {
            shout!("| vmfail: core{} VMfailInvalid returned to L1 for {} (reason {}) rip=0x{:x} ({}) cur={} n={}\r\n",
                n.pc_idx, istr(r), r, rip, HvOff(rip, hb), n.cur, c);
        }
    }
}

unsafe fn last_words(n: &Nested, event: u8, code: u16) {
    let g = crate::serial::shout_take();
    let i = n.pc_idx as usize;
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let cur = vmptrst_now();
    let which_one = if cur == n.vmcs01 {
        "vmcs01, L1 state"
    } else if cur == n.vmcs02 {
        "vmcs02, L2 state"
    } else {
        "neither vmcs01 nor vmcs02"
    };
    crate::ser!(
        "\r\n| STOP core{} in fail_fast: event {} = {}, code=0x{:x}; hits={} exit_l1={} exit_l2={} cur={} l2_launched={} merge_bad={} merge_first=0x{:x} l1_fail=0x{:x} not_handled={} ap_lines_lost={} tsc=0x{:x}\r\n",
        i, event, watch_event(event), code, n.hits, n.stats[S_EXITS], n.stats2[S2_EXITS], n.cur, n.l2_launched as u8,
        n.merge_bad, n.merge_first, n.l1_fail, n.unhandled, crate::serial::shout_lost(), watch_tsc()
    );
    let err = unsafe { vmread(F_VM_INSTR_ERROR) };
    crate::ser!(
        "| STOP core{} current VMCS 0x{:x} ({}): reason=0x{:x} qual=0x{:x} instruction_error={} ({}) rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cr0=0x{:x} cr3=0x{:x} cr4=0x{:x} cs=0x{:x} efer=0x{:x} activity={} interruptibility=0x{:x}\r\n",
        i, cur, which_one, unsafe { vmread(F_EXIT_REASON) }, unsafe { vmread(F_EXIT_QUAL) }, err, watch_err(err),
        unsafe { vmread(G_RIP) }, unsafe { vmread(G_RSP) }, unsafe { vmread(G_RFLAGS) }, unsafe { vmread(G_CR0) },
        unsafe { vmread(G_CR3) }, unsafe { vmread(G_CR4) }, unsafe { vmread(G_CS_SEL) }, unsafe { vmread(G_EFER) },
        unsafe { vmread(G_ACTIVITY) }, unsafe { vmread(G_INTERRUPTIBILITY) }
    );
    if !p.is_null() {
        unsafe { dump_core(i, p) };
    }
    crate::ser!(
        "| STOP core{}: this core stays silent from here on (cli; hlt in VMX root inside fail_fast; CMOS {}). The other cores go on until they need this one; if they stop too, their guard reports it\r\n",
        i, if crate::cmos::is_off() { "off, no record" } else { "on, record written" }
    );
    crate::serial::shout_release(g);
}

#[inline]
unsafe fn enters(p: *mut PerCpu, is_from_l2: bool) -> (u64, u64) {
    if p.is_null() {
        return (0, 0);
    }
    let t = watch_tsc();
    let r = unsafe { vmread(F_EXIT_REASON) } & 0xFFFF;
    unsafe {
        let before_val = ptr::read_volatile(ptr::addr_of!((*p).l0_rsn));
        ptr::write_volatile(ptr::addr_of_mut!((*p).l0_rsn), r | ((is_from_l2 as u64) << 32));
        ptr::write_volatile(ptr::addr_of_mut!((*p).watch_l0), t);
        if !is_from_l2 {
            ptr::write_volatile(ptr::addr_of_mut!((*p).last_l1), t);
            ptr::write_volatile(ptr::addr_of_mut!((*p).tick_l2), 0);
        } else if r != EXIT_PREEMPT as u64 {
            ptr::write_volatile(ptr::addr_of_mut!((*p).last_l2), t);
            ptr::write_volatile(ptr::addr_of_mut!((*p).tick_l2), 0);
        }
        (r, before_val)
    }
}

#[inline]
unsafe fn watch_exits(p: *mut PerCpu) {
    if !p.is_null() {
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).watch_l0), 0) };
    }
}

unsafe fn watch_where(i: usize, p: *mut PerCpu, who: usize) {
    if p.is_null() {
        return;
    }
    let t = watch_tsc();
    let (l0, rsn, u1, u2, tk) = unsafe {
        (
            ptr::read_volatile(ptr::addr_of!((*p).watch_l0)),
            ptr::read_volatile(ptr::addr_of!((*p).l0_rsn)),
            ptr::read_volatile(ptr::addr_of!((*p).last_l1)),
            ptr::read_volatile(ptr::addr_of!((*p).last_l2)),
            ptr::read_volatile(ptr::addr_of!((*p).tick_l2)),
        )
    };
    let source = if rsn >> 32 != 0 { "L2" } else { "L1" };
    let note = if rsn & 0xFFFF == 0xFFFF { " (65535 = reflect_failed: VMRESUME to L1 failed)" } else { "" };
    if l0 != 0 {
        crate::ser!(
            "| alive: core{} is INSIDE thinhv (VMX root) for {}, in the handler of reason {}{} coming from {} (seen by core{}); age of the last L1 exit = {}, L2 = {}; consecutive L2 ticks {}\r\n",
            i, D157Ms(l0, t), rsn & 0xFFFF, note, source, who, D157Ms(u1, t), D157Ms(u2, t), tk
        );
    } else {
        crate::ser!(
            "| alive: core{} is in the guest, outside thinhv (seen by core{}): the last handler left reason {} coming from {}; age of the last L1 exit = {}, L2 = {}; consecutive L2 ticks {}\r\n",
            i, who, rsn & 0xFFFF, source, D157Ms(u1, t), D157Ms(u2, t), tk
        );
    }
}

unsafe fn guard_bsp(n: &Nested, p: *mut PerCpu) {
    if n.pc_idx == 0 || n.pcpu == 0 || p.is_null() {
        return;
    }
    let t = watch_tsc();
    let g = unsafe { (*p).guard };
    if g[0] != 0 && t.wrapping_sub(g[0]) < TSC_HZ {
        return;
    }
    let p0 = n.pcpu as *mut PerCpu;
    let ctx0 = unsafe { ptr::read_volatile(ptr::addr_of!((*p0).ctx)) };
    let tot = if ctx0.is_null() {
        0
    } else {
        unsafe {
            ptr::read_volatile(ptr::addr_of!((*ctx0).stats[S_EXITS]))
                .wrapping_add(ptr::read_volatile(ptr::addr_of!((*ctx0).stats2[S2_EXITS])))
        }
    };
    let mut is_new = [t, g[1], g[2], g[3]];
    let stopped_s = t.wrapping_sub(g[2]) / TSC_HZ;
    if tot != g[1] || g[2] == 0 {
        if g[3] != 0 {
            shout!("| alive: core0 is moving again after ~{} ms (seen by core{}; total exits {})\r\n",
                t.wrapping_sub(g[2]) / (TSC_HZ / 1000), n.pc_idx, tot);
        }
        is_new = [t, tot, t, 0];
    } else if g[3] == 0 && stopped_s >= 2 {
        is_new[3] = 1;
        let gg = crate::serial::shout_take();
        let rescue = if crate::serial::shout_taken(&gg) { crate::serial::rescue_ring() } else { 0 };
        crate::ser!("\r\n| alive: core0 STOPPED for ~{} ms, seen by core{}: no L1 or L2 exit (total stuck at {})\r\n",
            t.wrapping_sub(g[2]) / (TSC_HZ / 1000), n.pc_idx, tot);
        if rescue > 0 {
            crate::ser!("| tx: core{} sent {} bytes of the ring of the stopped core0 (above this line)\r\n", n.pc_idx, rescue);
        }
        unsafe { watch_where(0, p0, n.pc_idx as usize) };
        unsafe { dump_core(0, p0) };
        crate::serial::shout_release(gg);
    } else if g[3] != 0 && g[3] < 63 && stopped_s >= (2u64 << g[3]) {
        is_new[3] = g[3] + 1;
        shout!("| alive: core0 still STOPPED for ~{} s (seen by core{}, which is alive; total stuck at {})\r\n",
            stopped_s, n.pc_idx, tot);
        let gg = crate::serial::shout_take();
        if crate::serial::shout_taken(&gg) {
            let _ = crate::serial::rescue_ring();
        }
        unsafe { watch_where(0, p0, n.pc_idx as usize) };
        crate::serial::shout_release(gg);
    }
    unsafe { (*p).guard = is_new };
}

unsafe fn watch_probe(n: &Nested, p: *mut PerCpu) {
    if p.is_null() || unsafe { (*p).dr0_state } != 1 {
        return;
    }
    let t = watch_tsc();
    if t.wrapping_sub(unsafe { (*p).t_probe }) < TSC_HZ {
        return;
    }
    unsafe { (*p).t_probe = t };
    let hb = unsafe { (*p).hv_base };
    let (d0, d1): (u64, u64);
    unsafe {
        core::arch::asm!("mov {}, dr0", out(reg) d0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, dr1", out(reg) d1, options(nomem, nostack, preserves_flags));
    }
    let d7 = unsafe { vmread(G_DR7) };
    let ok = d0 == hb.wrapping_add(RVA) && d1 == hb.wrapping_add(RVA2) && d7 & 0xF == 0xF;
    let k = key(13, d0, d1, d7 | ((ok as u64) << 63));
    if k != unsafe { (*p).dr } && unsafe { watch_new(n, k) } {
        unsafe { (*p).dr = k };
        if ok {
            shout!("| fatal probe core{}: hvix64 fatal-path probe armed and verified: dr0=0x{:x} (hv+0x{:x}) dr1=0x{:x} (hv+0x{:x}) L1 dr7=0x{:x}\r\n",
                n.pc_idx, d0, RVA, d1, RVA2, d7);
        } else {
            shout!("| fatal probe core{}: NO LONGER armed: dr0=0x{:x} (expected 0x{:x}) dr1=0x{:x} (expected 0x{:x}) L1 dr7=0x{:x} (bits 0-3 expected): if hvix64 enters its fatal path on this core no FATAL line will appear\r\n",
                n.pc_idx, d0, hb.wrapping_add(RVA), d1, hb.wrapping_add(RVA2), d7);
        }
    }
}

unsafe fn watch_l1(n: &mut Nested, p: *mut PerCpu, before_val: u64) {
    if p.is_null() {
        return;
    }
    if WD_ON && n.wd_armed {
        let pin = unsafe { vmread(C_PINBASED) };
        let val = unsafe { vmread(C_PREEMPT_TIMER) };
        let turned_off = pin & PIN_PREEMPT_TIMER == 0;
        let changed = val != WD_TICKS;
        if turned_off || changed {
            let w = unsafe { (*p).watch_wd };
            let c = w[0] + turned_off as u64;
            let v = w[1] + changed as u64;
            unsafe { (*p).watch_wd = [c, v, pin, val] };
            if turned_off {
                let _ = vmwrite(C_PINBASED, pin | PIN_PREEMPT_TIMER);
            }
            if changed {
                let _ = vmwrite(C_PREEMPT_TIMER, WD_TICKS);
            }
            if (turned_off && pot2(c)) || (changed && pot2(v)) {
                shout!("| wd: core{} vmcs01 found with the watchdog {}: pin=0x{:x} timer=0x{:x} (expected bit 6 and 0x{:x}); re-armed. Exit handled before on this core: reason {} from {}. Times: bit off {}, value changed {}\r\n",
                    n.pc_idx, if turned_off { "OFF" } else { "with a changed value" }, pin, val, WD_TICKS,
                    before_val & 0xFFFF, if before_val >> 32 != 0 { "L2" } else { "L1" }, c, v);
            }
        }
    }
    unsafe { watch_probe(n, p) };
    unsafe { guard_bsp(n, p) };
    unsafe { fatal_l1(n, p) };
    unsafe { reflect_l1(n) };
}

const REC: u64 = 0x112660;
const FATAL_B: u64 = 0xA8610;
const FATAL_F: u64 = 0xDDDB0;
const FATAL_RLX: core::sync::atomic::Ordering = core::sync::atomic::Ordering::Relaxed;
static HPA: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
static TRANSLATIONS: [core::sync::atomic::AtomicBool; AP_MAX + 1] = [const { core::sync::atomic::AtomicBool::new(false) }; AP_MAX + 1];
static STACK: [core::sync::atomic::AtomicBool; AP_MAX + 1] = [const { core::sync::atomic::AtomicBool::new(false) }; AP_MAX + 1];
static STATES: [[core::sync::atomic::AtomicU64; 2]; 16] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; 16];
static BEYOND: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TSC0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static COST: [[core::sync::atomic::AtomicU64; 8]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; AP_MAX + 1];
static mut SER_PREV: [[u64; 3]; 16] = [[0; 3]; 16];
static mut COST_PREV: [[u64; 2]; AP_MAX + 1] = [[0; 2]; AP_MAX + 1];

unsafe fn fatal_hpa(gva: u64) -> Option<u64> {
    let gpa = unsafe { gva_to_gpa(gva) }?;
    if gpa > (1u64 << 46) {
        return None;
    }
    Some(unsafe { gpa_to_hpa(gpa) }.unwrap_or(gpa))
}

#[inline]
unsafe fn fatal_q(hpa: u64) -> u64 {
    unsafe { ptr::read_volatile(hpa as *const u64) }
}

unsafe fn fatal_l1(n: &Nested, p: *mut PerCpu) {
    let i = n.pc_idx as usize;
    if p.is_null() || i > AP_MAX {
        return;
    }
    COST[i][0].store(n.t_n, FATAL_RLX);
    COST[i][1].store(n.t_tot, FATAL_RLX);
    let hb = unsafe { (*p).hv_base };
    if hb == 0 {
        return;
    }
    if !TRANSLATIONS[i].load(FATAL_RLX) && !TRANSLATIONS[i].swap(true, FATAL_RLX) {
        unsafe { translate(n, hb) };
    }
    let h = [HPA[0].load(FATAL_RLX), HPA[1].load(FATAL_RLX), HPA[2].load(FATAL_RLX)];
    if h[0] == 0 || h[1] == 0 || h[2] == 0 {
        return;
    }
    let exit_code = unsafe { fatal_q(h[0]) };
    let b = unsafe { fatal_q(h[1]) };
    let f0 = unsafe { fatal_q(h[2]) };
    let f8 = unsafe { fatal_q(h[2] + 8) };
    if exit_code == 0 && b == 0 && f0 == 0 && f8 == 0 {
        if LAST.load(FATAL_RLX) != 0 {
            LAST.store(0, FATAL_RLX);
        }
        return;
    }
    let k = key(9, exit_code, b, f0 ^ f8.rotate_left(32));
    if k != LAST.load(FATAL_RLX) {
        LAST.store(k, FATAL_RLX);
        unsafe { fatal_state(n, hb, h, k, [exit_code, b, f0, f8]) };
    }
    if exit_code != 0 && !STACK[i].load(FATAL_RLX) && !STACK[i].swap(true, FATAL_RLX) {
        unsafe { fatal_stack(n, hb) };
    }
}

unsafe fn translate(n: &Nested, hb: u64) {
    let g = [
        unsafe { fatal_hpa(hb.wrapping_add(REC)) },
        unsafe { fatal_hpa(hb.wrapping_add(FATAL_B)) },
        unsafe { fatal_hpa(hb.wrapping_add(FATAL_F)) },
    ];
    let mz = unsafe { read_l2_u64(hb) }.unwrap_or(0) & 0xFFFF;
    let mut different = false;
    let mut k = 0usize;
    while k < 3 {
        if let Some(x) = g[k] {
            if let Err(prev_val) = HPA[k].compare_exchange(0, x, FATAL_RLX, FATAL_RLX) {
                different |= prev_val != x;
            }
        }
        k += 1;
    }
    let v = |k: usize, off: u64| g[k].map(|x| unsafe { fatal_q(x + off) }).unwrap_or(u64::MAX);
    shout!("| fatal state core{}: hvix64 fatal record translated with L1 CR3 (0x{:x}): hv+0x112660 -> hpa 0x{:x}, lock B hv+0xa8610 -> hpa 0x{:x}, flags hv+0xdddb0 -> hpa 0x{:x} (0 = not translated); check hv+0 = 0x{:x} ({}); values now: code=0x{:x} B=0x{:x} dddb0=0x{:x} dddb8=0x{:x} (0xffffffffffffffff = not read); {}\r\n",
        n.pc_idx, unsafe { vmread(G_CR3) }, g[0].unwrap_or(0), g[1].unwrap_or(0), g[2].unwrap_or(0), mz,
        if mz == 0x5A4D { "MZ, it is the hvix64 image" } else { "NOT MZ: wrong base, the fatal-state reads of this core are not valid" },
        v(0, 0), v(1, 0), v(2, 0), v(2, 8),
        if different { "translation DIFFERENT from another core's: the first one stands, this one is discarded" } else { "same translation as the other cores (or first)" });
}

unsafe fn fatal_state(n: &Nested, hb: u64, h: [u64; 3], k: u64, v: [u64; 4]) {
    let now_val = core::arch::x86_64::_rdtsc();
    let _ = TSC0.compare_exchange(0, now_val, FATAL_RLX, FATAL_RLX);
    let dt_ms = now_val.wrapping_sub(TSC0.load(FATAL_RLX)) / (TSC_HZ / 1000);
    let mut times = 0u64;
    let mut j = 0usize;
    while j < 16 {
        let kk = STATES[j][0].load(FATAL_RLX);
        if kk == k {
            times = STATES[j][1].fetch_add(1, FATAL_RLX) + 1;
            break;
        }
        if kk == 0 {
            match STATES[j][0].compare_exchange(0, k, FATAL_RLX, FATAL_RLX) {
                Ok(_) => {
                    times = STATES[j][1].fetch_add(1, FATAL_RLX) + 1;
                    break;
                }
                Err(other_item) if other_item == k => {
                    times = STATES[j][1].fetch_add(1, FATAL_RLX) + 1;
                    break;
                }
                Err(_) => {}
            }
        }
        j += 1;
    }
    let beyond = if j == 16 { BEYOND.fetch_add(1, FATAL_RLX) + 1 } else { 0 };
    let rip = vmread(G_RIP);
    if times == 1 || (j == 16 && pot2(beyond)) {
        let a = [unsafe { fatal_q(h[0] + 8) }, unsafe { fatal_q(h[0] + 16) }, unsafe { fatal_q(h[0] + 24) },
                 unsafe { fatal_q(h[0] + 32) }, unsafe { fatal_q(h[0] + 40) }];
        shout!("| fatal state of hvix64 NEW{} seen by core{} at +{} ms from the first: code=0x{:x} a2=0x{:x} a3=0x{:x} a4=0x{:x} a5=0x{:x} a6=0x{:x} (hv+0x112660..0x112688) lock B=0x{:x} (hv+0xa8610) hv+0xdddb0=0x{:016x} hv+0xdddb8=0x{:016x}; L1 of this core at rip=0x{:x} ({}) rflags=0x{:x} tsc=0x{:x}. {}\r\n",
            if j == 16 { " (state table full: printed at powers of two)" } else { "" },
            n.pc_idx, dt_ms, v[0], a[0], a[1], a[2], a[3], a[4], v[1], v[2], v[3], rip, HvOff(rip, hb),
            vmread(G_RFLAGS), now_val,
            if v[0] != 0 {
                "The collector 0x21f20c wrote the record: this is the fatal path. Each core will print its stack once: the caller is the rva after a `call 0x21f20c`."
            } else if v[1] != 0 {
                "Lock B taken without a record: 0x232038 and 0x232360 (dispatcher) take it too, not necessarily the fatal path."
            } else {
                "Flags only: written by the fatal path (0x21f57a) and by 0x232360 (0x23252f)."
            });
    } else if pot2(times) {
        shout!("| fatal state already seen (code=0x{:x} B=0x{:x} dddb0=0x{:x} dddb8=0x{:x}) is back, seen by core{} at rip=0x{:x} ({}) at +{} ms [repeated {} times]\r\n",
            v[0], v[1], v[2], v[3], n.pc_idx, rip, HvOff(rip, hb), dt_ms, times);
    }
}

unsafe fn fatal_stack(n: &Nested, hb: u64) {
    let rsp = vmread(G_RSP);
    let rip = vmread(G_RIP);
    let g = crate::serial::shout_take();
    if crate::serial::shout_taken(&g) {
        crate::ser!("\r\n");
    }
    crate::ser!("| fatal stack core{}: L1 at rip=0x{:x} ({}) rsp=0x{:x} cr3=0x{:x} rflags=0x{:x}; 256 qwords from rsp, values inside hvix64 as hv+rva. Lines of other cores are held back during this dump\r\n",
        n.pc_idx, rip, HvOff(rip, hb), rsp, vmread(G_CR3), vmread(G_RFLAGS));
    let mut q = 0u64;
    while q < 256 {
        crate::ser!("| fatal stack core{} +0x{:03x}:", n.pc_idx, q * 8);
        let mut j = 0u64;
        while j < 4 {
            match unsafe { read_l2_u64(rsp.wrapping_add(8 * (q + j))) } {
                Some(x) if x.wrapping_sub(hb) < HV_IMG => crate::ser!(" hv+0x{:x}", x.wrapping_sub(hb)),
                Some(x) => crate::ser!(" 0x{:x}", x),
                None => crate::ser!(" NOTMAPPED"),
            }
            j += 1;
        }
        crate::ser!("\r\n");
        q += 4;
    }
    crate::ser!("| fatal stack core{} end\r\n", n.pc_idx);
    crate::serial::shout_release(g);
}

unsafe fn fatal_at_stop(core_idx: u32, rip: u64) {
    let h = [HPA[0].load(FATAL_RLX), HPA[1].load(FATAL_RLX), HPA[2].load(FATAL_RLX)];
    if h[0] == 0 || h[1] == 0 || h[2] == 0 {
        shout!("| fatal state at STOP of core{} (rip=0x{:x}): record not translated (no core saw the hvix64 base, or the translation failed): cannot tell whether the fatal path ran\r\n",
            core_idx, rip);
        return;
    }
    let (c, a2, b, f0, f8) = unsafe { (fatal_q(h[0]), fatal_q(h[0] + 8), fatal_q(h[1]), fatal_q(h[2]), fatal_q(h[2] + 8)) };
    shout!("| fatal state at STOP of core{} (rip=0x{:x}): code=0x{:x} a2=0x{:x} lock B=0x{:x} hv+0xdddb0=0x{:016x} hv+0xdddb8=0x{:016x}; {}\r\n",
        core_idx, rip, c, a2, b, f0, f8,
        if c != 0 {
            "the hvix64 fatal path has already run"
        } else {
            "record EMPTY: no evidence of the fatal path, unless the collector skipped the write (dump not possible, hv+0xa8608 != 0 or hv+0x9c040 < 0x26)"
        });
}

static HB_N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const A2_HEARTBEAT: u64 = 30;

const HEARTBEAT_PRINT: bool = false;
static TOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

unsafe fn heartbeat_off() {
    if !TOLD.swap(true, FATAL_RLX) {
        crate::ser!("| heartbeat off: no hb..hb8 lines and transmit ring off. From here the serial port is silent except for events: silence is not a stop\r\n");
    }
    unsafe {
        let mut k = 0usize;
        while k < 64 {
            HB_RAG[k] = 0;
            k += 1;
        }
    }
}

unsafe fn txring_hb() {
    let k = HB_N.fetch_add(1, FATAL_RLX) + 1;
    if k < A2_HEARTBEAT {
        return;
    }
    if k == A2_HEARTBEAT {
        crate::ser!("| tx: heartbeat {}: from here core0 lines go through a ring of {} bytes that core0 sends to the UART at the end of its exits, 16 bytes at a time and only with the FIFO empty. Ring full = synchronous send; fail_fast and reset flush it; core0 stopped for 2 s = an AP guard sends it\r\n",
            k, crate::serial::TX_CAPACITY);
        crate::serial::enable_ring();
    }
    let s = crate::serial::ring_state();
    crate::ser!("| hb8: core0 ring (on, bytes queued, max queued in the window, times full, ms making room, bytes lost, bytes sent, bursts, AP rescues, rescue bytes): {} {} {} {} {} {} {} {} {} {}; heartbeat {}\r\n",
        s[0], s[1], s[2], s[3], s[4] / (TSC_HZ / 1000), s[5], s[6], s[7], s[8], s[9], k);
}

unsafe fn fatal_hb(prev_val: u64, now_val: u64) {
    let fin = if prev_val == 0 { 0 } else { now_val.wrapping_sub(prev_val) };
    let ms = TSC_HZ / 1000;
    crate::ser!("| hb3: window={} ms{}; L0 serial per APIC ID (ms printing, % of the window, bytes, ms waiting for the turn):",
        fin / ms, if prev_val == 0 { " (first heartbeat: values since boot, percentages not computed)" } else { "" });
    let mut a = 0usize;
    while a < 16 {
        let (c, b, t) = crate::serial::fatal_ser(a);
        let pr = unsafe { SER_PREV[a] };
        unsafe { SER_PREV[a] = [c, b, t] };
        if c != 0 || t != 0 {
            let (dc, db, dt) = (c.wrapping_sub(pr[0]), b.wrapping_sub(pr[1]), t.wrapping_sub(pr[2]));
            let pct = if fin > 0 { dc.saturating_mul(100) / fin } else { 0 };
            crate::ser!(" apic{} {} ms {}% {} B turn {} ms;", a, dc / ms, pct, db, dt / ms);
        }
        a += 1;
    }
    crate::ser!("\r\n| hb4: handler cost per core (L1 exits measured, cycles per exit, % of the window):");
    let mut i = 0usize;
    while i <= AP_MAX {
        let tn = COST[i][0].load(FATAL_RLX);
        let tt = COST[i][1].load(FATAL_RLX);
        let pr = unsafe { COST_PREV[i] };
        unsafe { COST_PREV[i] = [tn, tt] };
        if tn == 0 {
            crate::ser!(" core{} no exit measured;", i);
        } else {
            let (dn, dt) = (tn.wrapping_sub(pr[0]), tt.wrapping_sub(pr[1]));
            let cpe = if dn > 0 { dt / dn } else { 0 };
            let pct = if fin > 0 { dt.saturating_mul(100) / fin } else { 0 };
            crate::ser!(" core{} {} exits {} cycles/exit {}%;", i, dn, cpe, pct);
        }
        i += 1;
    }
    crate::ser!("\r\n");
}

static ARM: [[core::sync::atomic::AtomicU64; 8]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; AP_MAX + 1];
static REF: [[core::sync::atomic::AtomicU64; 16]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 16] }; AP_MAX + 1];
static COUNTERS: [[core::sync::atomic::AtomicU64; 8]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; AP_MAX + 1];
static SEEN: [[core::sync::atomic::AtomicU64; 32]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 32] }; AP_MAX + 1];

unsafe fn reflect_reflect(n: &Nested, s: *mut u64) {
    let i = n.pc_idx as usize;
    if i > AP_MAX || (n.nrefl as usize) < 5 {
        return;
    }
    if n.refl_f[0] != G_RIP || n.refl_f[1] != G_RSP || n.refl_f[4] != G_CR3 {
        return;
    }
    let (orip, orsp, ocr3) = (n.refl_v[0], n.refl_v[1], n.refl_v[4]);
    let (hrip, hrsp, hcr3) = (shadow_get(s, H_RIP), shadow_get(s, H_RSP), shadow_get(s, H_CR3));
    let (slot_entry, gpa, ver, source) = if n.cur >= 0 && (n.cur as usize) < MAX_VMCS {
        let v = &tab(n).vmcs[n.cur as usize];
        (n.cur as u64, v.gpa, v.ver, v.source as u64)
    } else {
        (u64::MAX, 0, 0, 0)
    };
    let reason_no = shadow_get(s, F_EXIT_REASON);
    let w = [
        core::arch::x86_64::_rdtsc(), slot_entry, gpa, ver, source, orip, orsp, ocr3, hrip, hrsp, hcr3, reason_no, n.nrefl as u64,
    ];
    let r = &REF[i];
    let mut k = 0usize;
    while k < w.len() {
        r[k].store(w[k], FATAL_RLX);
        k += 1;
    }
    let c = &COUNTERS[i];
    let tot = c[0].load(FATAL_RLX).wrapping_add(1);
    c[0].store(tot, FATAL_RLX);
    let drsp = orsp != hrsp;
    let dcr3 = ocr3 != hcr3;
    let nr = c[1].load(FATAL_RLX) + drsp as u64;
    let nc = c[2].load(FATAL_RLX) + dcr3 as u64;
    if drsp {
        c[1].store(nr, FATAL_RLX);
    }
    if dcr3 {
        c[2].store(nc, FATAL_RLX);
    }
    let cal = c[4].load(FATAL_RLX) == 0;
    if cal {
        c[4].store(1, FATAL_RLX);
    }
    let mut fresh = false;
    if drsp || dcr3 {
        let ch = key(16, (drsp as u64) | ((dcr3 as u64) << 1) | (gpa << 2), hrsp, hcr3) | 1;
        let t = &SEEN[i];
        let mut j = 0usize;
        let mut found = false;
        while j < 32 {
            let v = t[j].load(FATAL_RLX);
            if v == ch {
                found = true;
                break;
            }
            if v == 0 {
                t[j].store(ch, FATAL_RLX);
                fresh = true;
                break;
            }
            j += 1;
        }
        if !found && !fresh {
            c[6].store(c[6].load(FATAL_RLX) + 1, FATAL_RLX);
        }
        if fresh {
            c[5].store(c[5].load(FATAL_RLX) + 1, FATAL_RLX);
        }
    }
    let repeated = (drsp && pot2(nr)) || (dcr3 && pot2(nc));
    if cal || fresh || repeated {
        shout!("| reflect core{} {}: entry {} gpa 0x{:x} ver {} from {} (0 = written here, c+1 = copied from core c), reason in the shadow {}; L1 at VMRESUME rip=0x{:x} rsp=0x{:x} cr3=0x{:x}; loaded HOST_RIP=0x{:x} HOST_RSP=0x{:x} HOST_CR3=0x{:x}; RSP {} CR3 {}; times on this core: reflect {} RSP differs {} CR3 differs {}. Expected invariant: RSP and CR3 at VMRESUME equal HOST_RSP and HOST_CR3\r\n",
            i,
            if cal { "CALIBRATION (first reflect of this core)" } else if fresh { "NEW DIVERGENCE" } else { "divergence already seen [repeated]" },
            slot_entry as i64, gpa, ver, source, reason_no & 0xFFFF, orip, orsp, ocr3, hrip, hrsp, hcr3,
            if drsp { "DIFFERENT" } else { "equal" }, if dcr3 { "DIFFERENT" } else { "equal" }, tot, nr, nc);
    }
}

unsafe fn reflect_l1(n: &Nested) {
    let i = n.pc_idx as usize;
    if i > AP_MAX {
        return;
    }
    let now_val = core::arch::x86_64::_rdtsc();
    let a = &ARM[i];
    let last = a[0].load(FATAL_RLX);
    if last != 0 && now_val.wrapping_sub(last) < TSC_HZ {
        return;
    }
    a[0].store(now_val | 1, FATAL_RLX);
    let eb = unsafe { vmread(C_EXCEPTION_BITMAP) };
    if eb & (1 << 8) != 0 {
        return;
    }
    let _ = vmwrite(C_EXCEPTION_BITMAP, eb | (1 << 8));
    let read_val = unsafe { vmread(C_EXCEPTION_BITMAP) };
    let v = a[1].load(FATAL_RLX) + 1;
    a[1].store(v, FATAL_RLX);
    let outcome = if read_val & (1 << 8) != 0 { "armed and verified" } else { "NOT ARMED: the #DF will not exit to us" };
    if v == 1 {
        shout!("| #DF core{}: L1 #DF intercepted: vmcs01 exception bitmap 0x{:x} -> written 0x{:x}, read back 0x{:x} ({}); first time\r\n",
            i, eb, eb | (1 << 8), read_val, outcome);
    } else if pot2(v) {
        shout!("| #DF core{}: L1 #DF intercepted: vmcs01 exception bitmap 0x{:x} -> written 0x{:x}, read back 0x{:x} ({}); the bit was off again, set again {} times: something rewrites the bitmap [repeated, printed at powers of two]\r\n",
            i, eb, eb | (1 << 8), read_val, outcome, v - 1);
    }
}

unsafe fn df(n: &Nested, p: *mut PerCpu, info: u64, qual: u64) {
    let i = n.pc_idx as usize;
    let cr2: u64;
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
    let now_val = core::arch::x86_64::_rdtsc();
    let rip = unsafe { vmread(G_RIP) };
    let rsp = unsafe { vmread(G_RSP) };
    let cr3 = unsafe { vmread(G_CR3) };
    let rf = unsafe { vmread(G_RFLAGS) };
    let err = unsafe { vmread(F_EXIT_INTR_ERR) };
    let idt = unsafe { vmread(F_IDT_VECT_INFO) };
    let idte = unsafe { vmread(F_IDT_VECT_ERR) };
    let hb = if p.is_null() { 0 } else { unsafe { (*p).hv_base } };
    let times = if i <= AP_MAX {
        let c = &COUNTERS[i];
        let v = c[3].load(FATAL_RLX) + 1;
        c[3].store(v, FATAL_RLX);
        v
    } else {
        0
    };
    shout!("| L1 #DF on core{} (time {}): rip=0x{:x} (hv+0x{:x}) rsp=0x{:x} cr3=0x{:x} rflags=0x{:x} cr2=0x{:x}; exit_intr=0x{:x} err=0x{:x} qual=0x{:x}; idt_vectoring=0x{:x} ({}vector {} type {}) err=0x{:x}. The #DF is reinjected into L1 (0x80000b08, code 0)\r\n",
        i, times, rip, rip.wrapping_sub(hb), rsp, cr3, rf, cr2, info, err, qual, idt,
        if idt >> 31 & 1 == 1 { "valid, " } else { "NOT valid, " }, idt & 0xFF, (idt >> 8) & 7, idte);
    let tr = |g: u64| -> u64 { unsafe { walk(cr3, g, 0, false) }.unwrap_or(u64::MAX) };
    shout!("| L1 #DF core{}: translations with L1 CR3 now (0xffffffffffffffff = NOT MAPPED): rsp+0x30=0x{:x} -> 0x{:x}; rsp-0x8=0x{:x} -> 0x{:x}; cr2 -> 0x{:x}; rip -> 0x{:x}\r\n",
        i, rsp.wrapping_add(0x30), tr(rsp.wrapping_add(0x30)), rsp.wrapping_sub(8), tr(rsp.wrapping_sub(8)), tr(cr2), tr(rip));
    if i > AP_MAX {
        return;
    }
    let r = &REF[i];
    let mut v = [0u64; 13];
    let mut k = 0usize;
    while k < 13 {
        v[k] = r[k].load(FATAL_RLX);
        k += 1;
    }
    let us = now_val.wrapping_sub(v[0]).saturating_mul(1_000_000) / TSC_HZ.max(1);
    let trc = |c: u64, g: u64| -> u64 { unsafe { walk(c, g, 0, false) }.unwrap_or(u64::MAX) };
    shout!("| L1 #DF core{}: last reflect of this core {} us ago: entry {} gpa 0x{:x} ver {} from {} (c+1 = copied from core c), reason in the shadow {}, fields saved {}; L1 at VMRESUME rip=0x{:x} rsp=0x{:x} cr3=0x{:x}; loaded HOST_RIP=0x{:x} HOST_RSP=0x{:x} HOST_CR3=0x{:x}; HOST_RSP+0x30 with HOST_CR3 -> 0x{:x}, with the VMRESUME CR3 -> 0x{:x}; RSP at VMRESUME+0x30 with its CR3 -> 0x{:x}\r\n",
        i, us, v[1] as i64, v[2], v[3], v[4], v[11] & 0xFFFF, v[12], v[5], v[6], v[7], v[8], v[9], v[10],
        trc(v[10], v[9].wrapping_add(0x30)), trc(v[7], v[9].wrapping_add(0x30)), trc(v[7], v[6].wrapping_add(0x30)));
    if let Some(s) = shadow_of(n, n.cur) {
        shout!("| L1 #DF core{}: shadow of the current entry {} now: HOST_RIP=0x{:x} HOST_RSP=0x{:x} HOST_CR3=0x{:x} HOST_GS_BASE=0x{:x} HOST_TR_BASE=0x{:x} HOST_GDTR=0x{:x} HOST_IDTR=0x{:x}; core counters: reflect {} RSP differs {} CR3 differs {} new divergences {}\r\n",
            i, n.cur, shadow_get(s, H_RIP), shadow_get(s, H_RSP), shadow_get(s, H_CR3), shadow_get(s, H_GS_BASE),
            shadow_get(s, H_TR_BASE), shadow_get(s, H_GDTR_BASE), shadow_get(s, H_IDTR_BASE),
            COUNTERS[i][0].load(FATAL_RLX), COUNTERS[i][1].load(FATAL_RLX), COUNTERS[i][2].load(FATAL_RLX), COUNTERS[i][5].load(FATAL_RLX));
    } else {
        shout!("| L1 #DF core{}: no current entry (cur={})\r\n", i, n.cur);
    }
}

unsafe fn reflect_hb() {
    crate::ser!("| hb5: reflects per core since boot (total, RSP at VMRESUME differs from HOST_RSP, CR3 differs from HOST_CR3, new divergences, keys beyond the table, L1 #DF, #DF bit set again):");
    let mut i = 0usize;
    while i <= AP_MAX {
        let c = &COUNTERS[i];
        crate::ser!(" core{} {} {} {} {} {} {} {};", i, c[0].load(FATAL_RLX), c[1].load(FATAL_RLX), c[2].load(FATAL_RLX),
            c[5].load(FATAL_RLX), c[6].load(FATAL_RLX), c[3].load(FATAL_RLX), ARM[i][1].load(FATAL_RLX).saturating_sub(1));
        i += 1;
    }
    crate::ser!("\r\n");
}

static ENTRY: [[core::sync::atomic::AtomicU64; 12]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 12] }; AP_MAX + 1];
static EXIT: [[core::sync::atomic::AtomicU64; 8]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; AP_MAX + 1];
static L2GUARD_COUNTERS: [[core::sync::atomic::AtomicU64; 8]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 8] }; AP_MAX + 1];
static L2GUARD_SEEN: [[core::sync::atomic::AtomicU64; 32]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 32] }; AP_MAX + 1];

fn l2guard_guard(rip: u64, rsp: u64, cs: u64, cs_ar: u64) -> u64 {
    if cs_ar & (1 << 13) == 0 || cs & 3 != 0 {
        return 0;
    }
    let mut m = 0;
    if rsp & 7 != 0 {
        m |= 1;
    }
    if rip.wrapping_sub(rsp).wrapping_add(0x1_0000) < 0x2_0000 {
        m |= 2;
    }
    m
}

fn l2guard_new(i: usize, k: u64) -> bool {
    let t = &L2GUARD_SEEN[i];
    let mut j = 0usize;
    while j < 32 {
        let v = t[j].load(FATAL_RLX);
        if v == k {
            return false;
        }
        if v == 0 {
            t[j].store(k, FATAL_RLX);
            return true;
        }
        j += 1;
    }
    L2GUARD_COUNTERS[i][7].fetch_add(1, FATAL_RLX);
    false
}

fn l2guard_reason(m: u64) -> &'static str {
    match m & 3 {
        1 => "RSP NOT 8-BYTE ALIGNED",
        2 => "RIP WITHIN 64 KB OF RSP (code on the stack)",
        3 => "RSP NOT ALIGNED and RIP CLOSE TO RSP",
        _ => "none",
    }
}

unsafe fn l2guard_entry(n: &Nested) {
    let i = n.pc_idx as usize;
    if i > AP_MAX {
        return;
    }
    let s = match shadow_of(n, n.cur) {
        Some(s) => s,
        None => return,
    };
    let (rip, rsp, rf, cr3) = (shadow_get(s, G_RIP), shadow_get(s, G_RSP), shadow_get(s, G_RFLAGS) | 2, shadow_get(s, G_CR3));
    let (cs, cs_ar) = (shadow_get(s, G_CS_SEL), shadow_get(s, G_CS_AR));
    let v = &tab(n).vmcs[n.cur as usize];
    let m = l2guard_guard(rip, rsp, cs, cs_ar);
    let w = [
        core::arch::x86_64::_rdtsc(), rip, rsp, rf, cr3, cs, n.cur as u64, v.gpa, v.ver, v.source as u64,
        shadow_get(s, F_EXIT_REASON), m,
    ];
    let r = &ENTRY[i];
    let mut k = 0usize;
    while k < w.len() {
        r[k].store(w[k], FATAL_RLX);
        k += 1;
    }
    L2GUARD_COUNTERS[i][0].fetch_add(1, FATAL_RLX);
    launch_count(n, 1);
    if m != 0 {
        let c = L2GUARD_COUNTERS[i][2].fetch_add(1, FATAL_RLX) + 1;
        let fresh = l2guard_new(i, key(1, m, rip >> 12, rsp >> 12));
        if fresh || pot2(c) {
            shout!("| L2 ENTRY GUARD core{} ({}): {}; state the merge writes into vmcs02 from the shadow of entry {} (gpa 0x{:x} ver {} from {}, c+1 = copied from core c): rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cr3=0x{:x} cs=0x{:x} cs_ar=0x{:x}; reason in the shadow {}; entry guards on this core {}. The suspect state comes from us or from L1, not from inside L2\r\n",
                i, if fresh { "FIRST TIME" } else { "repeated [powers of two]" }, l2guard_reason(m), n.cur, v.gpa, v.ver, v.source,
                rip, rsp, rf, cr3, cs, cs_ar, shadow_get(s, F_EXIT_REASON) & 0xFFFF, c);
        }
    }
}

unsafe fn l2guard_l2(n: &Nested, p: *mut PerCpu, r: u64) {
    let i = n.pc_idx as usize;
    if i > AP_MAX {
        return;
    }
    let rip = unsafe { vmread(G_RIP) };
    let rsp = unsafe { vmread(G_RSP) };
    let rf = unsafe { vmread(G_RFLAGS) };
    let cs = unsafe { vmread(G_CS_SEL) };
    let cs_ar = unsafe { vmread(G_CS_AR) };
    L2GUARD_COUNTERS[i][1].fetch_add(1, FATAL_RLX);
    let m = l2guard_guard(rip, rsp, cs, cs_ar);
    if r == 0 {
        let info = unsafe { vmread(F_EXIT_INTR_INFO) };
        if info & 0xFF == 8 && (info >> 8) & 7 == 3 {
            unsafe { l2guard_df(n, p, info, rip, rsp, rf, cs, cs_ar, m) };
        }
    }
    if m != 0 {
        let c = L2GUARD_COUNTERS[i][3].fetch_add(1, FATAL_RLX) + 1;
        let fresh = l2guard_new(i, key(2, m | (r << 2), rip >> 12, rsp >> 12));
        if fresh || pot2(c) {
            let u = &EXIT[i];
            shout!("| L2 EXIT GUARD core{} ({}): {}; reason {} rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cs=0x{:x} cs_ar=0x{:x} cr3=0x{:x}; previous exit reason {} rip=0x{:x} rsp=0x{:x}; exit guards on this core {}\r\n",
                i, if fresh { "FIRST TIME" } else { "repeated [powers of two]" }, l2guard_reason(m), r & 0xFFFF, rip, rsp, rf, cs, cs_ar,
                unsafe { vmread(G_CR3) }, u[1].load(FATAL_RLX) & 0xFFFF, u[2].load(FATAL_RLX), u[3].load(FATAL_RLX), c);
        }
    }
    let w = [core::arch::x86_64::_rdtsc(), r, rip, rsp, rf, cs, cs_ar];
    let u = &EXIT[i];
    let mut k = 0usize;
    while k < w.len() {
        u[k].store(w[k], FATAL_RLX);
        k += 1;
    }
}

unsafe fn l2guard_df(n: &Nested, p: *mut PerCpu, info: u64, rip: u64, rsp: u64, rf: u64, cs: u64, cs_ar: u64, m: u64) {
    let i = n.pc_idx as usize;
    let cr2: u64;
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
    let now_val = core::arch::x86_64::_rdtsc();
    let times = L2GUARD_COUNTERS[i][4].fetch_add(1, FATAL_RLX) + 1;
    if !pot2(times) {
        return;
    }
    let us = |t: u64| -> u64 { if t == 0 { u64::MAX } else { now_val.wrapping_sub(t).saturating_mul(1_000_000) / TSC_HZ.max(1) } };
    let g = crate::serial::shout_take();
    if crate::serial::shout_taken(&g) {
        crate::ser!("\r\n");
    }
    let idt = unsafe { vmread(F_IDT_VECT_INFO) };
    crate::ser!("| L2 #DF on core{} (time {}): rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cs=0x{:x} cs_ar=0x{:x} ss=0x{:x} cr3=0x{:x} cr2=0x{:x}; exit_intr=0x{:x} err=0x{:x} qual=0x{:x}; idt_vectoring=0x{:x} ({}vector {} type {}) err=0x{:x}; interruptibility=0x{:x}; guard on this state: {}\r\n",
        i, times, rip, rsp, rf, cs, cs_ar, unsafe { vmread(G_SS_SEL) }, unsafe { vmread(G_CR3) }, cr2, info,
        unsafe { vmread(F_EXIT_INTR_ERR) }, unsafe { vmread(F_EXIT_QUAL) }, idt,
        if idt >> 31 & 1 == 1 { "valid, " } else { "NOT valid, " }, idt & 0xFF, (idt >> 8) & 7,
        unsafe { vmread(F_IDT_VECT_ERR) }, unsafe { vmread(G_INTERRUPTIBILITY) }, l2guard_reason(m));
    crate::ser!("| L2 #DF core{}: L2 memory now (qwords, NOTMAPPED = no translation):", i);
    for (label_name, a) in [("rip", rip), ("rsp&~7", rsp & !7), ("rsp-8", (rsp & !7).wrapping_sub(8)), ("cr2", cr2 & !7)] {
        match unsafe { read_l2_u64(a) } {
            Some(v) => crate::ser!(" {}=0x{:x}->0x{:x}", label_name, a, v),
            None => crate::ser!(" {}=0x{:x}->NOTMAPPED", label_name, a),
        }
    }
    crate::ser!("\r\n");
    let e = &ENTRY[i];
    let mut v = [0u64; 12];
    let mut k = 0usize;
    while k < 12 {
        v[k] = e[k].load(FATAL_RLX);
        k += 1;
    }
    crate::ser!("| L2 #DF core{}: last L2 entry from a merge {} us ago (entries on this core {}): rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cr3=0x{:x} cs=0x{:x}; entry {} gpa 0x{:x} ver {} from {} (c+1 = copied from core c); reason in the shadow {}; entry guard: {}; RIP equal to the #DF one: {}, RSP equal: {}\r\n",
        i, us(v[0]), L2GUARD_COUNTERS[i][0].load(FATAL_RLX), v[1], v[2], v[3], v[4], v[5], v[6] as i64, v[7], v[8], v[9], v[10] & 0xFFFF,
        l2guard_reason(v[11]), if v[1] == rip { "YES" } else { "no" }, if v[2] == rsp { "YES" } else { "no" });
    let u = &EXIT[i];
    crate::ser!("| L2 #DF core{}: previous L2 exit {} us ago (L2 exits on this core {}): reason {} rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cs=0x{:x}; guard on that state: {}\r\n",
        i, us(u[0].load(FATAL_RLX)), L2GUARD_COUNTERS[i][1].load(FATAL_RLX), u[1].load(FATAL_RLX) & 0xFFFF, u[2].load(FATAL_RLX),
        u[3].load(FATAL_RLX), u[4].load(FATAL_RLX), u[5].load(FATAL_RLX),
        l2guard_reason(l2guard_guard(u[2].load(FATAL_RLX), u[3].load(FATAL_RLX), u[5].load(FATAL_RLX), u[6].load(FATAL_RLX))));
    if let Some(s) = shadow_of(n, n.cur) {
        unsafe { mode_lines(i, "#DF", s) };
        unsafe { launch_copies(n, tab(n).vmcs[n.cur as usize].gpa, true) };
    }
    if !p.is_null() {
        unsafe { print_ring(i, "complete", ptr::addr_of!((*p).ring2), ptr::addr_of!((*p).ring2_n)) };
    }
    crate::ser!("| L2 #DF core{}: how to read it: an entry with the same RIP/RSP as the #DF or with the guard set = the bad state comes from us or L1 (merge, reinjection); clean entry and clean previous exit = L2 got there by itself (memory or TLB seen wrongly inside L2). Windows receives the #DF after this line and writes its dump\r\n", i);
    crate::serial::shout_release(g);
}

unsafe fn l2guard_hb() {
    crate::ser!("| hb6: L2 per core since boot (entries from merge, L2 exits, entry guard, exit guard, L2 #DF, reinjected into L2, reflected to L1, keys beyond the table):");
    let mut i = 0usize;
    while i <= AP_MAX {
        let c = &L2GUARD_COUNTERS[i];
        crate::ser!(" core{} {} {} {} {} {} {} {} {};", i, c[0].load(FATAL_RLX), c[1].load(FATAL_RLX), c[2].load(FATAL_RLX),
            c[3].load(FATAL_RLX), c[4].load(FATAL_RLX), c[5].load(FATAL_RLX), c[6].load(FATAL_RLX), c[7].load(FATAL_RLX));
        i += 1;
    }
    crate::ser!("\r\n");
}

static MOD: [[[core::sync::atomic::AtomicU64; 2]; MAX_VMCS]; AP_MAX + 1] =
    [const { [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; MAX_VMCS] }; AP_MAX + 1];
static LAUNCH_COUNTERS: [[core::sync::atomic::AtomicU64; 7]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 7] }; AP_MAX + 1];
static LAUNCH_SEEN: [[core::sync::atomic::AtomicU64; 64]; AP_MAX + 1] = [const { [const { core::sync::atomic::AtomicU64::new(0) }; 64] }; AP_MAX + 1];

fn launch_zero(i: usize, slot_entry: usize) {
    if i <= AP_MAX && slot_entry < MAX_VMCS {
        MOD[i][slot_entry][0].store(0, FATAL_RLX);
        MOD[i][slot_entry][1].store(0, FATAL_RLX);
    }
}

fn launch_count(n: &Nested, which_one: usize) {
    let i = n.pc_idx as usize;
    if i <= AP_MAX && n.cur >= 0 && (n.cur as usize) < MAX_VMCS && which_one < 2 {
        MOD[i][n.cur as usize][which_one].fetch_add(1, FATAL_RLX);
    }
}

fn launch_new(i: usize, k: u64) -> bool {
    let t = &LAUNCH_SEEN[i];
    let mut j = 0usize;
    while j < 64 {
        let v = t[j].load(FATAL_RLX);
        if v == k {
            return false;
        }
        if v == 0 {
            t[j].store(k, FATAL_RLX);
            return true;
        }
        j += 1;
    }
    LAUNCH_COUNTERS[i][5].fetch_add(1, FATAL_RLX);
    false
}

fn launch_via(v: u64) -> &'static str {
    match v {
        0 => "own active, no other core has a newer one",
        1 => "copied from another core",
        2 => "own closed, reactivated",
        3 => "new, zeroed shadow",
        _ => "?",
    }
}

unsafe fn launch_copies(n: &Nested, gpa: u64, print: bool) -> u64 {
    if n.pcpu == 0 {
        return 0;
    }
    let base = n.pcpu as *mut PerCpu;
    let my_own = n.tab;
    let mine_ver = match tab(n).vmcs.iter().position(|v| v.used && v.gpa == gpa) {
        Some(k) => tab(n).vmcs[k].ver,
        None => 0,
    };
    let mut m = 0u64;
    let mut j = 0usize;
    while j < MAX_CPU {
        let ctx = unsafe { ptr::read_volatile(ptr::addr_of!((*base.add(j)).ctx)) };
        if !ctx.is_null() {
            let t = unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).tab)) };
            if !t.is_null() {
                let cur_j = unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).cur)) };
                let mut k = 0usize;
                while k < MAX_VMCS {
                    let v = unsafe { ptr::read_volatile(ptr::addr_of!((*t).vmcs[k])) };
                    let s = unsafe { ptr::read_volatile(ptr::addr_of!((*t).shadow[k])) };
                    if v.used && v.gpa == gpa && !s.is_null() {
                        let (w, e) = if j <= AP_MAX { (MOD[j][k][0].load(FATAL_RLX), MOD[j][k][1].load(FATAL_RLX)) } else { (0, 0) };
                        let other_item = t != my_own;
                        if other_item && v.activate && w.wrapping_add(e) != 0 {
                            m |= 1;
                        }
                        if other_item && v.ver > mine_ver {
                            m |= 2;
                        }
                        if print {
                            let cur_state = if !v.activate { "closed" } else if cur_j == k as i32 { "active and current" } else { "active" };
                            crate::ser!("| copy of 0x{:x} on core{} entry {}{}: {} ver {} from {} (c+1 = copied from core c); VMWRITEs after publication {} entries {}; rip=0x{:x} cs=0x{:x} rsp=0x{:x} cr0=0x{:x} cr3=0x{:x} efer=0x{:x} entry=0x{:x} proc2=0x{:x} act={}\r\n",
                                gpa, j, k, if other_item { "" } else { " (THIS core)" }, cur_state, v.ver, v.source, w, e,
                                shadow_get(s, G_RIP), shadow_get(s, G_CS_SEL), shadow_get(s, G_RSP), shadow_get(s, G_CR0),
                                shadow_get(s, G_CR3), shadow_get(s, G_EFER), shadow_get(s, C_ENTRY_CTLS),
                                shadow_get(s, C_PROCBASED2), shadow_get(s, G_ACTIVITY));
                        }
                    }
                    k += 1;
                }
            }
        }
        j += 1;
    }
    m
}

unsafe fn launch_vmptrld(n: &Nested, gpa: u64, idx: usize, via: u64) {
    let i = n.pc_idx as usize;
    if i > AP_MAX || idx >= MAX_VMCS {
        return;
    }
    let m = unsafe { launch_copies(n, gpa, false) };
    if m == 0 {
        return;
    }
    let c = LAUNCH_COUNTERS[i][1].fetch_add(1, FATAL_RLX) + 1;
    let rip = unsafe { vmread(G_RIP) };
    let fresh = launch_new(i, key(1, gpa, rip, m | (via << 2)));
    if !fresh && !pot2(c) {
        return;
    }
    let copies = launch_new(i, key(4, gpa, m | (via << 2), 0));
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let hb = if p.is_null() { 0 } else { unsafe { (*p).hv_base } };
    let v = tab(n).vmcs[idx];
    let g = crate::serial::shout_take();
    if crate::serial::shout_taken(&g) {
        crate::ser!("\r\n");
    }
    crate::ser!("| CONFLICT at VMPTRLD core{} ({}): gpa 0x{:x} in entry {}, {} (ver {} from {}), site rip=0x{:x} ({}):{}{}; VMPTRLD conflicts on this core {}{}\r\n",
        i, if fresh { "FIRST TIME for gpa, site and type" } else { "repeated [powers of two]" }, gpa, idx, launch_via(via), v.ver, v.source,
        rip, HvOff(rip, hb),
        if m & 1 != 0 { " another core has an ACTIVE copy MODIFIED after publication (its content may be newer than the one used here)" } else { "" },
        if m & 2 != 0 { " another core has a copy with a higher version (must not happen under the latest-image rule)" } else { "" }, c,
        if copies { "; the copies:" } else { "; copies already printed for this gpa and type" });
    if copies {
        unsafe { launch_copies(n, gpa, true) };
    }
    crate::serial::shout_release(g);
}

unsafe fn mode_lines(i: usize, tag: &str, s: *mut u64) {
    let g = |enc: u32| shadow_get(s, enc);
    crate::ser!("| {} core{} vmcs12: cr0=0x{:x} cr4=0x{:x} efer=0x{:x} entry=0x{:x} proc2=0x{:x} act={} intr={} entry_intr=0x{:x} cs=0x{:x} base=0x{:x} limit=0x{:x} ar=0x{:x} ss_ar=0x{:x} idtr=0x{:x}/0x{:x} gdtr=0x{:x}/0x{:x} rip=0x{:x} rsp=0x{:x} rflags=0x{:x} cr3=0x{:x}\r\n",
        tag, i, g(G_CR0), g(G_CR4), g(G_EFER), g(C_ENTRY_CTLS), g(C_PROCBASED2), g(G_ACTIVITY), g(G_INTERRUPTIBILITY),
        g(C_ENTRY_INTR_INFO), g(G_CS_SEL), g(G_CS_BASE), g(G_CS_LIMIT), g(G_CS_AR), g(G_SS_AR), g(G_IDTR_BASE), g(G_IDTR_LIMIT),
        g(G_GDTR_BASE), g(G_GDTR_LIMIT), g(G_RIP), g(G_RSP), g(G_RFLAGS), g(G_CR3));
    let r = |enc: u32| unsafe { vmread(enc) };
    let cpu_mode = |cr0: u64, entry: u64, proc2: u64| -> u64 {
        (cr0 & 1) | ((cr0 >> 31) & 1) << 1 | ((entry & ENTRY_IA32E_GUEST != 0) as u64) << 2 | ((proc2 & PROC2_UNRESTRICTED != 0) as u64) << 3
    };
    let m12 = cpu_mode(g(G_CR0), g(C_ENTRY_CTLS), g(C_PROCBASED2));
    let m02 = cpu_mode(r(G_CR0), r(C_ENTRY_CTLS), r(C_PROCBASED2));
    crate::ser!("| {} core{} vmcs02: cr0=0x{:x} cr4=0x{:x} efer=0x{:x} entry=0x{:x} proc2=0x{:x} act={} entry_intr=0x{:x} cs=0x{:x} base=0x{:x} ar=0x{:x} idtr=0x{:x}/0x{:x} rip=0x{:x} cr3=0x{:x}; mode (bits UG IA32E PG PE) vmcs12 {:04b} vmcs02 {:04b}{}\r\n",
        tag, i, r(G_CR0), r(G_CR4), r(G_EFER), r(C_ENTRY_CTLS), r(C_PROCBASED2), r(G_ACTIVITY), r(C_ENTRY_INTR_INFO),
        r(G_CS_SEL), r(G_CS_BASE), r(G_CS_AR), r(G_IDTR_BASE), r(G_IDTR_LIMIT), r(G_RIP), r(G_CR3), m12, m02,
        if m12 != m02 { ": DIFFERENT MODE" } else { ": same mode" });
}

unsafe fn launch_launch(n: &Nested, reason: u32) {
    let i = n.pc_idx as usize;
    if i > AP_MAX || n.cur < 0 || n.cur as usize >= MAX_VMCS {
        return;
    }
    let s = match shadow_of(n, n.cur) {
        Some(s) => s,
        None => return,
    };
    let launch = reason == EXIT_VMLAUNCH;
    let (rip, cs, cr0_12, entry12) = (shadow_get(s, G_RIP), shadow_get(s, G_CS_SEL), shadow_get(s, G_CR0), shadow_get(s, C_ENTRY_CTLS));
    let reset = rip == 0xFFF0 && cs == 0xF000;
    let a64 = cr0_12 & 1 != 0 && entry12 & ENTRY_IA32E_GUEST != 0;
    if !launch && !reset && a64 {
        return;
    }
    if launch {
        LAUNCH_COUNTERS[i][0].fetch_add(1, FATAL_RLX);
    }
    let cpu_mode = |cr0: u64, entry: u64, proc2: u64| -> u64 {
        (cr0 & 1) | ((cr0 >> 31) & 1) << 1 | ((entry & ENTRY_IA32E_GUEST != 0) as u64) << 2 | ((proc2 & PROC2_UNRESTRICTED != 0) as u64) << 3
    };
    let differs = cpu_mode(cr0_12, entry12, shadow_get(s, C_PROCBASED2))
        != cpu_mode(unsafe { vmread(G_CR0) }, unsafe { vmread(C_ENTRY_CTLS) }, unsafe { vmread(C_PROCBASED2) });
    let v = tab(n).vmcs[n.cur as usize];
    let conf = if launch { unsafe { launch_copies(n, v.gpa, false) } } else { 0 };
    if differs {
        LAUNCH_COUNTERS[i][3].fetch_add(1, FATAL_RLX);
    }
    if reset {
        LAUNCH_COUNTERS[i][4].fetch_add(1, FATAL_RLX);
    }
    if conf != 0 {
        LAUNCH_COUNTERS[i][2].fetch_add(1, FATAL_RLX);
    }
    let flag = differs as u64 | (reset as u64) << 1 | ((!a64) as u64) << 2 | conf << 3;
    let before_val = launch && launch_new(i, key(2, v.gpa, 0, 0));
    let mut everything = false;
    if flag != 0 {
        let c = LAUNCH_COUNTERS[i][6].fetch_add(1, FATAL_RLX) + 1;
        everything = launch_new(i, key(3, v.gpa, flag, launch as u64)) || pot2(c);
    }
    if !before_val && !everything {
        return;
    }
    let (w, e) = (MOD[i][n.cur as usize][0].load(FATAL_RLX), MOD[i][n.cur as usize][1].load(FATAL_RLX));
    let tag = if launch { "VMLAUNCH" } else { "VMRESUME" };
    let g = crate::serial::shout_take();
    if crate::serial::shout_taken(&g) {
        crate::ser!("\r\n");
    }
    crate::ser!("| {} core{} gpa 0x{:x} entry {} ver {} from {} (c+1 = copied from core c); VMWRITEs after publication {} entries {}; VMLAUNCHes on this core {}:",
        tag, i, v.gpa, n.cur, v.ver, v.source, w, e, LAUNCH_COUNTERS[i][0].load(FATAL_RLX));
    if before_val {
        crate::ser!(" FIRST VMLAUNCH of this gpa on this core;");
    }
    if differs {
        crate::ser!(" DIFFERENT MODE between vmcs12 and vmcs02;");
    }
    if reset {
        crate::ser!(" RESET STATE (rip 0xfff0, cs 0xf000);");
    }
    if !a64 {
        crate::ser!(" L2 not in 64-bit mode;");
    }
    if conf & 1 != 0 {
        crate::ser!(" another core has an ACTIVE MODIFIED copy;");
    }
    if conf & 2 != 0 {
        crate::ser!(" another core has a newer CLOSED copy;");
    }
    if !everything {
        crate::ser!(" rip=0x{:x} cs=0x{:x} cr0 vmcs12 0x{:x} vmcs02 0x{:x} entry 0x{:x}/0x{:x}\r\n",
            rip, cs, cr0_12, unsafe { vmread(G_CR0) }, entry12, unsafe { vmread(C_ENTRY_CTLS) });
        crate::serial::shout_release(g);
        return;
    }
    crate::ser!(" entries reported on this core {}\r\n", LAUNCH_COUNTERS[i][6].load(FATAL_RLX));
    unsafe { mode_lines(i, tag, s) };
    if launch {
        unsafe { launch_copies(n, v.gpa, true) };
    }
    crate::ser!("| core{}: how to read it: an ACTIVE MODIFIED copy on another core whose rip differs from vmcs12 = stale image; vmcs12 in real mode (PE 0 with UG) and vmcs02 with PE or IA32E set = DIFFERENT MODE. The state that enters L2 is the vmcs02 one\r\n", i);
    crate::serial::shout_release(g);
}

unsafe fn launch_hb() {
    crate::ser!("| hb7: per core (VMLAUNCH, VMPTRLD conflicts, VMLAUNCH conflicts, entries with a different mode, entries with reset state, keys beyond the table, entries reported):");
    let mut i = 0usize;
    while i <= AP_MAX {
        let c = &LAUNCH_COUNTERS[i];
        crate::ser!(" core{} {} {} {} {} {} {} {};", i, c[0].load(FATAL_RLX), c[1].load(FATAL_RLX), c[2].load(FATAL_RLX),
            c[3].load(FATAL_RLX), c[4].load(FATAL_RLX), c[5].load(FATAL_RLX), c[6].load(FATAL_RLX));
        i += 1;
    }
    crate::ser!("\r\n");
}

unsafe fn watch_l2(n: &Nested, p: *mut PerCpu, r: u64) {
    if p.is_null() {
        return;
    }
    if r == 0 {
        let info = unsafe { vmread(F_EXIT_INTR_INFO) };
        if (info >> 8) & 7 == 2 {
            let c = unsafe { (*p).nmi }.wrapping_add(1);
            unsafe { (*p).nmi = c };
            if pot2(c) {
                shout!("| nmi: core{} NMI arrived while L2 was running (n={}): L2 rip=0x{:x} rflags=0x{:x}; an NMI right before a stop is compatible with an hvix64 fatal path stopping the other processors (not verified)\r\n",
                    n.pc_idx, c, unsafe { vmread(G_RIP) }, unsafe { vmread(G_RFLAGS) });
            }
        }
    } else if r == EXIT_PREEMPT as u64 {
        let c = unsafe { (*p).tick_l2 }.wrapping_add(1);
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).tick_l2), c) };
        if c >= 43 && (c == 43 || pot2(c)) {
            let rf = unsafe { vmread(G_RFLAGS) };
            let act = unsafe { vmread(G_ACTIVITY) };
            if !(act == 1 && rf & 0x200 != 0) {
                let t = watch_tsc();
                shout!("| alive: core{} has been running ONLY in L2 for {} ticks of our timer (~{} ms) with no other exit: L2 rip=0x{:x} rflags=0x{:x} (IF={}) activity={} cr3=0x{:x}; age of the last L1 exit = {}\r\n",
                    n.pc_idx, c, c * 23, unsafe { vmread(G_RIP) }, rf, (rf >> 9) & 1, act, unsafe { vmread(G_CR3) },
                    D157Ms(unsafe { ptr::read_volatile(ptr::addr_of!((*p).last_l1)) }, t));
            }
        }
    }
    if n.pc_idx == 0 {
        unsafe { scan_liveness(n) };
    } else {
        unsafe { guard_bsp(n, p) };
    }
}

unsafe fn fail_fast(n: &Nested, event: u8, code: u16) -> ! {
    crate::serial::sync_mode();
    let forward = if n.hits > 255 { 255u8 } else { n.hits as u8 };
    unsafe { crate::cmos::write_record(event, code, forward) };
    unsafe { last_words(n, event, code) };
    if n.pc_idx == 0 && !crate::cmos::is_off() {
        unsafe {
            let _ = dump_compact(
                n.bs,
                n.journal,
                cstr16!("THINHV-FAIL.LOG"),
                (event as u64) | ((code as u64) << 8) | ((forward as u64) << 24),
            );
        }
    }
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

unsafe fn cr_access(n: &mut Nested, regs: *mut GuestRegisters) {
    n.stats[S_CR_ACCESS] += 1;
    let q = unsafe { vmread(F_EXIT_QUAL) };
    let cr = (q & 0xF) as u32;
    let access = ((q >> 4) & 3) as u32;
    if access != 0 {
        return;
    }
    let src = ((q >> 8) & 0xF) as usize;
    let val = unsafe { reg_at_exit(regs, src) };
    if cr == 4 {
        unsafe { vmwrite(G_CR4, val | CR4_VMXE) };
        unsafe { vmwrite(C_CR4_SHADOW, val) };
        return;
    }
    let (mask_f, field_f, shadow_f) = match cr {
        0 => (C_CR0_MASK, G_CR0, C_CR0_SHADOW),
        _ => return,
    };
    let mask = unsafe { vmread(mask_f) };
    let old_field = unsafe { vmread(field_f) };
    let old_shadow = unsafe { vmread(shadow_f) };
    unsafe { vmwrite(field_f, (old_field & mask) | (val & !mask)) };
    unsafe { vmwrite(shadow_f, (val & mask) | (old_shadow & !mask)) };
}

unsafe fn vmxon_op(n: &mut Nested, regs: *mut GuestRegisters) {
    let gpa = unsafe { operand_pointer(n, regs) };
    match gpa {
        Some(pa) => {
            n.vmx_on = true;
            n.vmxon_gpa = pa;
            unsafe { ok_flags() };
        }
        None => unsafe { fail_invalid(n) },
    }
}

unsafe fn vmxoff_op(n: &mut Nested, _regs: *mut GuestRegisters) {
    if SHADOWING {
        unsafe { shadow::detach(n) };
    }
    if crate::cpuid_fast::ON {
        crate::cpuid_fast::SHARED.forget_roots();
    }
    n.vmx_on = false;
    n.vmxon_gpa = 0;
    n.cur = NO_CUR;
    for v in tab(n).vmcs.iter_mut() {
        v.used = false;
        v.launched = false;
        v.activate = false;
        v.dirty = false;
    }
    if n.vmcs02 != 0 && vmclear(n.vmcs02) {
        n.vmcs02_cleared = true;
        n.l2_launched = false;
    }
    unsafe { ok_flags() };
}

static VMCS_VER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn vmcs_ver_new() -> u64 {
    VMCS_VER.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

pub(crate) static LATEST_COUNTERS: [[core::sync::atomic::AtomicU64; 2]; AP_MAX + 1] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; AP_MAX + 1];

unsafe fn vmcs_best(n: &Nested, gpa: u64) -> Option<(usize, *mut Table, usize, vl::State)> {
    if n.pcpu == 0 {
        return None;
    }
    let my_own = n.tab;
    let base = n.pcpu as *mut PerCpu;
    let mut better: Option<(usize, *mut Table, usize, vl::State)> = None;
    let mut j = 0usize;
    while j < MAX_CPU {
        let ctx = unsafe { ptr::read_volatile(ptr::addr_of!((*base.add(j)).ctx)) };
        if !ctx.is_null() {
            let t = unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).tab)) };
            if !t.is_null() && t != my_own {
                let mut k = 0usize;
                while k < MAX_VMCS {
                    let v = unsafe { ptr::read_volatile(ptr::addr_of!((*t).vmcs[k])) };
                    if v.used
                        && v.gpa == gpa
                        && !unsafe { ptr::read_volatile(ptr::addr_of!((*t).shadow[k])) }.is_null()
                        && better.map_or(true, |m| vl::beats(v.cur_state(), m.3))
                    {
                        better = Some((j, t, k, v.cur_state()));
                    }
                    k += 1;
                }
            }
        }
        j += 1;
    }
    better
}

fn vmcs_publish(n: &Nested) {
    if n.cur < 0 || n.cur as usize >= MAX_VMCS {
        return;
    }
    let i = n.cur as usize;
    let v = tab(n).vmcs[i];
    if v.used && v.dirty {
        let s = vl::published(v.cur_state(), vmcs_ver_new());
        vmcs_put(n, i, Vmcs { ver: s.ver, dirty: s.dirty, ..v });
    }
}

unsafe fn latest_event(n: &Nested, which_one: usize, gpa: u64, mine: Option<vl::State>, source: usize, other_one: vl::State) {
    let i = n.pc_idx as usize;
    if i > AP_MAX || which_one > 1 {
        return;
    }
    let c = LATEST_COUNTERS[i][which_one].fetch_add(1, FATAL_RLX) + 1;
    let rip = unsafe { vmread(G_RIP) };
    if !launch_new(i, key(5 + which_one as u64, gpa, rip, 0)) && !pot2(c) {
        return;
    }
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let hb = if p.is_null() { 0 } else { unsafe { (*p).hv_base } };
    let m = mine.unwrap_or_default();
    shout!("| {} core{}: VMCS 0x{:x}, copy of this core {} ver {} active={} launched={}; taken the one of core{} ver {} active={} launched={} modified={}; rip=0x{:x} ({}) n={} ({})\r\n",
        if which_one == 0 { "VMPTRLD" } else { "VMCLEAR" }, i, gpa, if mine.is_some() { "SUPERSEDED" } else { "missing" }, m.ver, m.activate as u8,
        m.is_launched as u8, source, other_one.ver, other_one.activate as u8, other_one.is_launched as u8, other_one.dirty as u8, rip, HvOff(rip, hb), c,
        if which_one == 0 { "without the latest-image rule the old one would be used" } else { "without the latest-image rule the old one would be closed, or nothing" });
}

fn vmcs_put(n: &Nested, i: usize, v: Vmcs) {
    launch_zero(n.pc_idx as usize, i);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
    unsafe { ptr::write_volatile(ptr::addr_of_mut!((*n.tab).vmcs[i]), v) };
}

unsafe fn vmcs_slot_free(n: &Nested, gpa: u64) -> Option<usize> {
    let t = tab(n);
    if let Some(i) = (0..MAX_VMCS).find(|&k| !t.vmcs[k].used && !t.shadow[k].is_null()) {
        return Some(i);
    }
    let mut choice: Option<usize> = None;
    let mut double = false;
    let mut k = 0usize;
    while k < MAX_VMCS {
        let v = t.vmcs[k];
        if v.used && n.cur != k as i32 && !t.shadow[k].is_null() {
            if vl::duplicate(v.cur_state(), unsafe { vmcs_best(n, v.gpa) }.map(|a| a.3)) {
                choice = Some(k);
                double = true;
                break;
            }
            if !v.activate && choice.map_or(true, |o| t.vmcs[o].ver > v.ver) {
                choice = Some(k);
            }
        }
        k += 1;
    }
    if let Some(k) = choice {
        let v = t.vmcs[k];
        let type_no: u64 = if double {
            0
        } else if unsafe { vmcs_best(n, v.gpa) }.is_none() {
            1
        } else {
            2
        };
        let p = unsafe { pc(n as *const Nested as *mut Nested) };
        let mut c = 0u64;
        if !p.is_null() {
            unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).discards), ptr::read_volatile(ptr::addr_of!((*p).discards)) + 1) };
            c = unsafe { ptr::read_volatile(ptr::addr_of!((*p).discard)) }[0].wrapping_add(1);
            unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).discard), [c, v.gpa, gpa, v.ver, (type_no << 8) | k as u64]) };
        }
        if type_no != 0 {
            lost_record(v.gpa, n.pc_idx as usize, v.ver);
        }
        if c.leading_zeros() != c.wrapping_sub(1).leading_zeros() || unsafe { watch_new(n, key(15, v.gpa, type_no, 0)) } {
            if n.pc_idx == 0 {
                crate::ser!("| hv: VMCS 0x{:x} discarded from entry {} (closed, ver {}, {}) to make room for 0x{:x}; discards={}\r\n",
                    v.gpa, k, v.ver, type_discard(type_no), gpa, c);
            } else {
                shout!("| ap{} NOW: VMCS 0x{:x} discarded from entry {} (closed, ver {}, {}) to make room for 0x{:x}; discards={}\r\n",
                    n.pc_idx, v.gpa, k, v.ver, type_discard(type_no), gpa, c);
            }
        }
    }
    choice
}

fn type_discard(t: u64) -> &'static str {
    match t {
        0 => "copy also elsewhere",
        1 => "ONLY COPY",
        _ => "the most recent one: elsewhere only older or active copies",
    }
}

fn seq_open(t: *mut Table, i: usize) {
    unsafe {
        let s = ptr::read_volatile(ptr::addr_of!((*t).seq[i]));
        ptr::write_volatile(ptr::addr_of_mut!((*t).seq[i]), s | 1);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

fn seq_close(t: *mut Table, i: usize) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    unsafe {
        let s = ptr::read_volatile(ptr::addr_of!((*t).seq[i]));
        ptr::write_volatile(ptr::addr_of_mut!((*t).seq[i]), (s | 1).wrapping_add(1));
    }
}

unsafe fn copy_coherent(t: *const Table, k: usize, gpa: u64, ver: u64, dst: *mut u64, len: usize) -> u8 {
    let s1 = unsafe { ptr::read_volatile(ptr::addr_of!((*t).seq[k])) };
    if s1 & 1 != 0 {
        return 1;
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    let v = unsafe { ptr::read_volatile(ptr::addr_of!((*t).vmcs[k])) };
    let src = unsafe { ptr::read_volatile(ptr::addr_of!((*t).shadow[k])) };
    if !v.used || v.gpa != gpa || v.ver != ver || src.is_null() {
        return 2;
    }
    unsafe { ptr::copy_nonoverlapping(src as *const u64, dst, len) };
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    if unsafe { ptr::read_volatile(ptr::addr_of!((*t).seq[k])) } != s1 {
        return 1;
    }
    0
}

const LOST_N: usize = 64;
static LOST: [core::sync::atomic::AtomicU64; LOST_N] = [const { core::sync::atomic::AtomicU64::new(0) }; LOST_N];
static LOST_VER: [core::sync::atomic::AtomicU64; LOST_N] = [const { core::sync::atomic::AtomicU64::new(0) }; LOST_N];
static LOST_I: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn lost_record(gpa: u64, who: usize, ver: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    let k = LOST_I.fetch_add(1, Relaxed) as usize % LOST_N;
    LOST_VER[k].store(ver, Relaxed);
    LOST[k].store((gpa & !0xFFF) | (who as u64 + 1), Release);
}

fn lost_find(gpa: u64) -> Option<(usize, u64)> {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    if LOST_I.load(Relaxed) == 0 {
        return None;
    }
    let mut k = 0usize;
    while k < LOST_N {
        let v = LOST[k].load(Acquire);
        if v != 0 && v & !0xFFF == gpa {
            let ver = LOST_VER[k].load(Relaxed);
            if LOST[k].compare_exchange(v, 0, Relaxed, Relaxed).is_ok() {
                return Some(((v & 0xFFF) as usize - 1, ver));
            }
        }
        k += 1;
    }
    None
}

unsafe fn lost_check(n: &Nested, gpa: u64, in_use: u64) {
    let (who, ver) = match lost_find(gpa) {
        Some(x) => x,
        None => return,
    };
    if in_use >= ver {
        return;
    }
    let rip = unsafe { vmread(G_RIP) };
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let mut c = 0u64;
    let mut hb = 0u64;
    if !p.is_null() {
        c = unsafe { ptr::read_volatile(ptr::addr_of!((*p).lost_vmcs)) }[0].wrapping_add(1);
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).lost_vmcs), [c, gpa, who as u64, ver, in_use, rip]) };
        hb = unsafe { (*p).hv_base };
    }
    if c.leading_zeros() != c.wrapping_sub(1).leading_zeros() || unsafe { watch_new(n, key(15, gpa, 4, who as u64)) } {
        if n.pc_idx == 0 {
            crate::ser!("| hv: VMCS 0x{:x} LOST: core {} had discarded its most recent image (ver {}); this VMPTRLD restarts from {} (ver {}); rip=0x{:x} ({}) n={}\r\n",
                gpa, who, ver, if in_use == 0 { "a zeroed shadow" } else { "an older copy" }, in_use, rip, HvOff(rip, hb), c);
        } else {
            shout!("| ap{} NOW: VMCS 0x{:x} LOST: core {} had discarded its most recent image (ver {}); this VMPTRLD restarts from {} (ver {}); rip=0x{:x} ({}) n={}\r\n",
                n.pc_idx, gpa, who, ver, if in_use == 0 { "a zeroed shadow" } else { "an older copy" }, in_use, rip, HvOff(rip, hb), c);
        }
    }
}

unsafe fn seq_record(n: &Nested, gpa: u64, tests: u64, forced: bool, source: usize) {
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let mut tot = tests;
    if !p.is_null() {
        let q = unsafe { ptr::read_volatile(ptr::addr_of!((*p).seq_rip)) };
        tot = q[0].wrapping_add(tests);
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).seq_rip), [tot, q[1] + forced as u64, gpa, source as u64, q[4].max(tests)]) };
    }
    if forced || tot.leading_zeros() != tot.wrapping_sub(tests).leading_zeros() || unsafe { watch_new(n, key(0, gpa, source as u64, 0)) } {
        if n.pc_idx == 0 {
            crate::ser!("| hv: VMPTRLD gpa=0x{:x}: the entry of core {} was changing during the copy, {} retries{} (seqlock; total retries {})\r\n",
                gpa, source, tests, if forced { ", FORCED COPY after 64: it may mix two images" } else { "" }, tot);
        } else {
            shout!("| ap{} NOW: VMPTRLD gpa=0x{:x}: the entry of core {} was changing during the copy, {} retries{} (seqlock; total retries {})\r\n",
                n.pc_idx, gpa, source, tests, if forced { ", FORCED COPY after 64: it may mix two images" } else { "" }, tot);
        }
    }
}

unsafe fn occupancy_update(n: &Nested, rejection: bool) {
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    if p.is_null() {
        return;
    }
    let t = tab(n);
    let (mut u, mut a, mut c) = (0u64, 0u64, 0u64);
    let mut k = 0usize;
    while k < MAX_VMCS {
        if !t.shadow[k].is_null() {
            c += 1;
        }
        if t.vmcs[k].used {
            u += 1;
            if t.vmcs[k].activate {
                a += 1;
            }
        }
        k += 1;
    }
    let o = unsafe { ptr::read_volatile(ptr::addr_of!((*p).occ)) };
    let m = o[2].max(u);
    unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).occ), [u, a, m, c, o[4] + rejection as u64]) };
    if n.pc_idx == 0 && m > o[2] {
        crate::ser!("| hv: core0 VMCS table: new maximum of entries used {} of {} with a shadow (active {})\r\n", m, c, a);
    }
}

unsafe fn hv_object(op_gva: u64) -> u64 {
    let a = op_gva.wrapping_sub(0x188 - 0x120);
    if a & 0xFFF <= 0xFF8 {
        return match unsafe { gva_to_gpa(a) } {
            Some(g) => unsafe { ptr::read_unaligned(g as *const u64) },
            None => u64::MAX,
        };
    }
    let mut v = 0u64;
    let mut b = 0u64;
    while b < 8 {
        match unsafe { gva_to_gpa(a + b) } {
            Some(g) => v |= (unsafe { ptr::read_volatile(g as *const u8) } as u64) << (8 * b),
            None => return u64::MAX,
        }
        b += 1;
    }
    v
}

struct Ogg(u64);
impl core::fmt::Display for Ogg {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        if self.0 == u64::MAX {
            return f.write_str("hvix64 object not readable");
        }
        write!(f, "hvix64 object (if the site is hv+0x21717e): [+0x120]=0x{:x} [+0x126]={} [+0x127]={} raw=0x{:016x}",
            self.0 & 0xFFFF_FFFF, (self.0 >> 48) & 0xFF, (self.0 >> 56) & 0xFF, self.0)
    }
}

struct HvOff(u64, u64);
impl core::fmt::Display for HvOff {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let (rip, base) = (self.0, self.1);
        if base != 0 && rip >= base && rip - base < 0x415000 {
            write!(f, "hv+0x{:x}", rip - base)
        } else if base == 0 {
            f.write_str("hvix64 base not seen yet")
        } else {
            f.write_str("outside hvix64")
        }
    }
}

struct From(u8);
impl core::fmt::Display for From {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        if self.0 == 0 {
            f.write_str("written on this core")
        } else {
            write!(f, "copied from core {}", self.0 - 1)
        }
    }
}

unsafe fn vmcs_handoff(n: &Nested, regs: *mut GuestRegisters, gpa: u64, source: usize, k: usize, i: usize, activate: bool) {
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    if p.is_null() {
        return;
    }
    let rip = unsafe { vmread(G_RIP) };
    let op = unsafe { operand_gva(regs) };
    let ogg = unsafe { hv_object(op) };
    unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).migr2), [rip, op, ogg]) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
    let c = unsafe { ptr::read_volatile(ptr::addr_of!((*p).migr)) }[0].wrapping_add(1);
    let slot_entries = ((activate as u64) << 16) | ((k as u64) << 8) | i as u64;
    unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).migr), [c, gpa, source as u64, slot_entries]) };
    if n.pc_idx == 0 && (c <= 64 || c % 4096 == 0 || unsafe { seen_new(key(13, gpa, rip, ((source as u64) << 1) | activate as u64)) }) {
        let hb = unsafe { (*p).hv_base };
        crate::ser!("| hv: VMCS 0x{:x} copied from core {} ({}) to core 0 (entry {} -> {}) n={}; VMPTRLD at rip=0x{:x} ({}) operand=0x{:x}; {}\r\n",
            gpa, source, if activate { "still active there" } else { "closed" }, k, i, c, rip, HvOff(rip, hb), op, Ogg(ogg));
    }
}

unsafe fn rejection_launch(n: &Nested, reason: u32, err: u32) {
    if n.cur < 0 {
        return;
    }
    let i = n.cur as usize;
    let v = tab(n).vmcs[i];
    let rip = unsafe { vmread(G_RIP) };
    let p = unsafe { pc(n as *const Nested as *mut Nested) };
    let mut c = 0u64;
    let mut hb = 0u64;
    if !p.is_null() {
        c = unsafe { ptr::read_volatile(ptr::addr_of!((*p).rejections)) }[0].wrapping_add(1);
        let info = ((reason as u64) << 32) | ((v.activate as u64) << 16) | ((v.launched as u64) << 8) | v.source as u64;
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*p).rejections), [c, v.gpa, info, v.ver, rip]) };
        hb = unsafe { (*p).hv_base };
    }
    if n.pc_idx == 0 {
        crate::ser!("| hv: {} REJECTED (VMfailValid {}, launch state): VMCS 0x{:x} entry {} launched={} active={} ver={} content {}; rip=0x{:x} ({}) n={}\r\n",
            if reason == EXIT_VMLAUNCH { "VMLAUNCH" } else { "VMRESUME" }, err, v.gpa, i, v.launched as u8, v.activate as u8, v.ver, From(v.source), rip, HvOff(rip, hb), c);
    }
}

static mut REJECTIONS_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];

unsafe fn rejections_print(i: usize, p: *mut PerCpu) {
    if p.is_null() || i > AP_MAX {
        return;
    }
    let r = unsafe { ptr::read_volatile(ptr::addr_of!((*p).rejections)) };
    let before_val = unsafe { REJECTIONS_LAST[i] };
    if r[0] == before_val {
        return;
    }
    unsafe { REJECTIONS_LAST[i] = r[0] };
    if r[0] <= 64 || r[0] / 4096 != before_val / 4096 {
        let vml = (r[2] >> 32) as u32 == EXIT_VMLAUNCH;
        crate::ser!("| ap{}: {} REJECTED (VMfailValid {}, launch state): VMCS 0x{:x} launched={} active={} ver={} content {}; rip=0x{:x} ({}) n={} (not printed between two reports: {})\r\n",
            i, if vml { "VMLAUNCH" } else { "VMRESUME" }, if vml { ERR_VMLAUNCH_NONCLEAR } else { ERR_VMRESUME_NONLAUNCHED },
            r[1], (r[2] >> 8) & 1, (r[2] >> 16) & 1, r[3], From((r[2] & 0xFF) as u8), r[4], HvOff(r[4], unsafe { (*p).hv_base }), r[0], r[0] - before_val - 1);
    }
}

static mut MIGR_LAST: [u64; AP_MAX + 1] = [0; AP_MAX + 1];

unsafe fn migration_print(i: usize, p: *mut PerCpu) {
    if p.is_null() || i > AP_MAX {
        return;
    }
    let m = unsafe { ptr::read_volatile(ptr::addr_of!((*p).migr)) };
    let m2 = unsafe { ptr::read_volatile(ptr::addr_of!((*p).migr2)) };
    let before_val = unsafe { MIGR_LAST[i] };
    if m[0] == before_val {
        return;
    }
    unsafe { MIGR_LAST[i] = m[0] };
    if m[0] <= 64 || m[0] / 4096 != before_val / 4096 || unsafe { seen_new(key(14, m[1], m2[0], (m[2] << 1) | ((m[3] >> 16) & 1))) } {
        crate::ser!("| ap{}: VMCS 0x{:x} copied from core {} ({}) to core {} (entry {} -> {}) n={}; VMPTRLD at rip=0x{:x} ({}) operand=0x{:x}; {}\r\n",
            i, m[1], m[2], if m[3] & 0x10000 != 0 { "still active there" } else { "closed" }, i, (m[3] >> 8) & 0xFF, m[3] & 0xFF, m[0],
            m2[0], HvOff(m2[0], unsafe { (*p).hv_base }), m2[1], Ogg(m2[2]));
    }
}

static mut TAB_LAST: [[u64; 6]; AP_MAX + 1] = [[0; 6]; AP_MAX + 1];

unsafe fn table_print(i: usize, p: *mut PerCpu) {
    if p.is_null() || i > AP_MAX {
        return;
    }
    let o = unsafe { ptr::read_volatile(ptr::addr_of!((*p).occ)) };
    let s = unsafe { ptr::read_volatile(ptr::addr_of!((*p).discard)) };
    let pe = unsafe { ptr::read_volatile(ptr::addr_of!((*p).lost_vmcs)) };
    let q = unsafe { ptr::read_volatile(ptr::addr_of!((*p).seq_rip)) };
    let u = unsafe { TAB_LAST[i] };
    let hb = unsafe { (*p).hv_base };
    if o[2] > u[0] {
        crate::ser!("| ap{}: VMCS table: new maximum of entries used {} of {} with a shadow (now used {} active {})\r\n", i, o[2], o[3], o[0], o[1]);
    }
    if o[4] > u[5] && o[4].leading_zeros() != u[5].leading_zeros() {
        crate::ser!("| ap{}: VMPTRLD REJECTED with the table full ({} entries with a shadow, none free or closed): L1 received VMfailInvalid; n={} (between two reports: {})\r\n", i, o[3], o[4], o[4] - u[5]);
    }
    if s[0] > u[1] {
        let type_no = s[4] >> 8;
        if s[0].leading_zeros() != u[1].leading_zeros() || unsafe { seen_new(key(15, s[1], type_no, i as u64)) } {
            crate::ser!("| ap{}: VMCS 0x{:x} discarded from entry {} (closed, ver {}, {}) to make room for 0x{:x}; discards={} (between two reports: {})\r\n",
                i, s[1], s[4] & 0xFF, s[3], type_discard(type_no), s[2], s[0], s[0] - u[1]);
        }
    }
    if pe[0] > u[2] && (pe[0].leading_zeros() != u[2].leading_zeros() || unsafe { seen_new(key(15, pe[1], 4, ((i as u64) << 8) | pe[2])) }) {
        crate::ser!("| ap{}: VMCS 0x{:x} LOST: core {} had discarded its most recent image (ver {}); the VMPTRLD restarts from {} (ver {}); rip=0x{:x} ({}) n={} (between two reports: {})\r\n",
            i, pe[1], pe[2], pe[3], if pe[4] == 0 { "a zeroed shadow" } else { "an older copy" }, pe[4], pe[5], HvOff(pe[5], hb), pe[0], pe[0] - u[2]);
    }
    if (q[0] > u[3] || q[1] > u[4])
        && (q[1] > u[4] || q[0].leading_zeros() != u[3].leading_zeros() || unsafe { seen_new(key(0, q[2], q[3], i as u64)) })
    {
        crate::ser!("| ap{}: seqlock: VMPTRLD gpa=0x{:x} with the entry of core {} changing during the copy; total retries {} (max {} in one VMPTRLD), forced copies {}\r\n",
            i, q[2], q[3], q[0], q[4], q[1]);
    }
    unsafe { TAB_LAST[i] = [o[2], s[0], pe[0], q[0], q[1], o[4]] };
}

unsafe fn vmcs_take(n: &Nested, gpa: u64, mine: Option<vl::State>, dst: *mut u64) -> (Option<(usize, usize, vl::State)>, u64, bool, usize) {
    let mut tests = 0u64;
    let mut last_from = usize::MAX;
    loop {
        let (core_j, t_j, k, a) = match unsafe { vmcs_best(n, gpa) } {
            Some(m) if vl::choose_copy(mine, Some(m.3)) == vl::Choice::ShadowCopy => m,
            _ => return (None, tests, false, last_from),
        };
        last_from = core_j;
        let r = unsafe { copy_coherent(t_j, k, gpa, a.ver, dst, FIELDS) };
        if r == 0 {
            return (Some((core_j, k, a)), tests, false, last_from);
        }
        tests += 1;
        if tests < 64 {
            continue;
        }
        let v = unsafe { ptr::read_volatile(ptr::addr_of!((*t_j).vmcs[k])) };
        let src = unsafe { ptr::read_volatile(ptr::addr_of!((*t_j).shadow[k])) };
        if r == 1 && v.used && v.gpa == gpa && !src.is_null() {
            unsafe { ptr::copy_nonoverlapping(src as *const u64, dst, FIELDS) };
            return (Some((core_j, k, v.cur_state())), tests, true, last_from);
        }
        return (None, tests, false, last_from);
    }
}

unsafe fn vmptrld_op(n: &mut Nested, regs: *mut GuestRegisters) {
    if SHADOWING {
        unsafe { shadow::pull_to_l1(n) };
    }
    let gpa = match unsafe { operand_pointer(n, regs) } {
        Some(g) => g,
        None => return unsafe { fail_invalid(n) },
    };
    if !LEAN && crate::serial::present() && unsafe { seen_new(key(7, gpa, 0, 0)) } {
        crate::ser!("| hv: VMPTRLD gpa=0x{:x} (first time)\r\n", gpa);
    }
    if gpa & 0xFFF != 0 {
        local_fail(n, LOC_PHYS, gpa, 0);
        return unsafe { fail_valid(n, ERR_VMPTRLD_PHYS) };
    }
    if gpa == n.vmxon_gpa && gpa != 0 {
        local_fail(n, LOC_VMXON_PTR, gpa, 0);
        return unsafe { fail_valid(n, ERR_VMPTRLD_VMXON_PTR) };
    }
    match unsafe { phys_read_u32(gpa) } {
        Some(hdr) => {
            if hdr & 0x7FFF_FFFF != n.rev_id || hdr & 0x8000_0000 != 0 {
                local_fail(n, LOC_REV, gpa, hdr as u64);
                return unsafe { fail_valid(n, ERR_VMPTRLD_REV) };
            }
        }
        None => {
            local_fail(n, LOC_PHYS, gpa, 0);
            return unsafe { fail_valid(n, ERR_VMPTRLD_PHYS) };
        }
    }
    let mine = tab(n).vmcs.iter().position(|v| v.used && v.gpa == gpa);
    let mut launch_via = 0u64;
    if mine != usize::try_from(n.cur).ok() {
        vmcs_publish(n);
    }
    let ms = mine.map(|m| tab(n).vmcs[m].cur_state());
    let other_one = unsafe { vmcs_best(n, gpa) }.map(|a| a.3);
    let idx = match mine {
        Some(i) if tab(n).vmcs[i].activate && vl::choose_copy(ms, other_one) == vl::Choice::Own => i,
        _ => {
            let i = match mine {
                Some(i) => i,
                None => match unsafe { vmcs_slot_free(n, gpa) } {
                    Some(i) => i,
                    None => {
                        let cap = tab(n).shadow.iter().filter(|s| !s.is_null()).count();
                        unsafe { occupancy_update(n, true) };
                        let p = unsafe { pc(n) };
                        let c = if p.is_null() { 0 } else { unsafe { ptr::read_volatile(ptr::addr_of!((*p).occ))[4] } };
                        if crate::serial::present() && (c.leading_zeros() != c.wrapping_sub(1).leading_zeros() || unsafe { watch_new(n, key(15, gpa, 3, 0)) }) {
                            if n.pc_idx == 0 {
                                crate::ser!("| hv: VMPTRLD gpa=0x{:x} REJECTED: no free or closed entry among the {} with a shadow (all active or current), L1 receives VMfailInvalid and the current VMCS stays {}; n={}\r\n", gpa, cap, n.cur, c);
                            } else {
                                shout!("| ap{} NOW: VMPTRLD gpa=0x{:x} REJECTED: no free or closed entry among the {} with a shadow (all active or current), L1 receives VMfailInvalid and the current VMCS stays {}; n={}\r\n", n.pc_idx, gpa, cap, n.cur, c);
                            }
                        }
                        return unsafe { fail_invalid(n) };
                    }
                },
            };
            let mine_ver = match mine {
                Some(m) => tab(n).vmcs[m].ver,
                None => 0,
            };
            let dst = tab(n).shadow[i];
            seq_open(n.tab, i);
            let (choice, tests, forced, last_from) = unsafe { vmcs_take(n, gpa, ms, dst) };
            let in_use = match choice {
                Some((core_j, k, a)) => {
                    vmcs_put(n, i, Vmcs { gpa, used: true, launched: a.is_launched, activate: true, ver: a.ver, source: core_j as u8 + 1, dirty: false });
                    launch_via = 1;
                    unsafe { vmcs_handoff(n, regs, gpa, core_j, k, i, a.activate) };
                    if ms.map_or(false, |m| m.activate || a.activate) {
                        unsafe { latest_event(n, 0, gpa, ms, core_j, a) };
                    }
                    a.ver
                }
                None => match mine {
                    Some(_) => {
                        tab(n).vmcs[i].activate = true;
                        launch_zero(n.pc_idx as usize, i);
                        launch_via = 2;
                        mine_ver
                    }
                    None => {
                        unsafe { ptr::write_bytes(dst as *mut u8, 0, FIELDS * 8) };
                        vmcs_put(n, i, Vmcs { gpa, used: true, launched: false, activate: true, ver: 0, source: 0, dirty: false });
                        launch_via = 3;
                        0
                    }
                },
            };
            seq_close(n.tab, i);
            if tests != 0 {
                unsafe { seq_record(n, gpa, tests, forced, last_from) };
            }
            unsafe { lost_check(n, gpa, in_use) };
            i
        }
    };
    if !LEAN && crate::serial::present() && n.cur != idx as i32 {
        unsafe { CHANGES_VMCS += 1 };
        if unsafe { seen_new(key(8, gpa, n.cur as u64, idx as u64)) } {
            crate::ser!("| hv: VMPTRLD gpa=0x{:x} -> slot {} (was {}) changes={}\r\n", gpa, idx, n.cur, unsafe { CHANGES_VMCS });
        } else if unsafe { CHANGES_VMCS } % 65536 == 0 {
            crate::ser!("| hv: VMPTRLD [repeated VMCS switches, total {}] last gpa=0x{:x} slot {}\r\n", unsafe { CHANGES_VMCS }, gpa, idx);
        }
    }
    n.cur = idx as i32;
    if !LEAN {
        unsafe { occupancy_update(n, false) };
        unsafe { launch_vmptrld(n, gpa, idx, launch_via) };
    }
    if SHADOWING {
        unsafe { shadow::attach(n) };
    }
    unsafe { ok_flags() };
}

unsafe fn vmptrst_op(n: &mut Nested, regs: *mut GuestRegisters) {
    let gpa = match unsafe { operand_gpa(regs) } {
        Some(g) => g,
        None => return unsafe { fail_invalid(n) },
    };
    let cur = match shadow_cur_gpa(n) {
        Some(g) => g,
        None => u64::MAX,
    };
    if unsafe { phys_write_u64(gpa, cur) } {
        unsafe { ok_flags() };
    } else {
        unsafe { fail_invalid(n) };
    }
}

fn shadow_cur_gpa(n: &Nested) -> Option<u64> {
    if n.cur == NO_CUR {
        return None;
    }
    let i = n.cur as usize;
    if i < MAX_VMCS && tab(n).vmcs[i].used {
        Some(tab(n).vmcs[i].gpa)
    } else {
        None
    }
}

unsafe fn vmclear_op(n: &mut Nested, regs: *mut GuestRegisters) {
    if SHADOWING {
        unsafe { shadow::pull_to_l1(n) };
    }
    if crate::cpuid_fast::ON {
        crate::cpuid_fast::SHARED.forget();
    }
    let gpa = match unsafe { operand_pointer(n, regs) } {
        Some(g) => g,
        None => return unsafe { fail_invalid(n) },
    };
    if gpa & 0xFFF != 0 {
        local_fail(n, LOC_PHYS, gpa, 0);
        return unsafe { fail_valid(n, ERR_VMCLEAR_PHYS) };
    }
    if gpa == n.vmxon_gpa && gpa != 0 {
        local_fail(n, LOC_VMXON_PTR, gpa, 0);
        return unsafe { fail_valid(n, ERR_VMCLEAR_VMXON_PTR) };
    }
    let mut mine = tab(n).vmcs.iter().position(|v| v.used && v.gpa == gpa);
    let ms = mine.map(|m| tab(n).vmcs[m].cur_state());
    let other_one = unsafe { vmcs_best(n, gpa) }.map(|a| a.3);
    if vl::close_reload(ms, other_one) {
        let place = match mine {
            Some(i) => Some(i),
            None => unsafe { vmcs_slot_free(n, gpa) },
        };
        if let Some(i) = place {
            seq_open(n.tab, i);
            let (taken, tests, forced, last_from) = unsafe { vmcs_take(n, gpa, ms, tab(n).shadow[i]) };
            match taken {
                Some((j, _, a)) => {
                    vmcs_put(n, i, Vmcs { gpa, used: true, launched: a.is_launched, activate: true, ver: a.ver, source: j as u8 + 1, dirty: false });
                    mine = Some(i);
                    unsafe { latest_event(n, 1, gpa, ms, j, a) };
                }
                None if mine.is_none() => vmcs_put(n, i, Vmcs::empty()),
                None => {}
            }
            seq_close(n.tab, i);
            if tests != 0 {
                unsafe { seq_record(n, gpa, tests, forced, last_from) };
            }
        } else {
            shout!("| VMCLEAR core{}: VMCS 0x{:x} launched on another core and no free entry here: its launch state stays there\r\n", n.pc_idx, gpa);
        }
    }
    if let Some(i) = mine {
        let mut v = tab(n).vmcs[i];
        v.launched = false;
        v.activate = false;
        v.source = 0;
        v.dirty = false;
        v.ver = vmcs_ver_new();
        vmcs_put(n, i, v);
        if n.cur == i as i32 {
            n.cur = NO_CUR;
            if SHADOWING {
                unsafe { shadow::detach(n) };
            }
        }
        unsafe { occupancy_update(n, false) };
    }
    if n.vmcs02 != 0 && vmclear(n.vmcs02) {
        n.vmcs02_cleared = true;
        n.l2_launched = false;
    }
    unsafe { ok_flags() };
}

unsafe fn vmread_op(n: &mut Nested, regs: *mut GuestRegisters) {
    n.stats[S_VMREAD] += 1;
    if shadow_cur_gpa(n).is_none() {
        return unsafe { fail_invalid(n) };
    }
    let info = unsafe { vmread(F_EXIT_INSTR_INFO) } as u32;
    let enc = (info >> 28) & 0xF;
    let enc = unsafe { reg_at_exit(regs, enc as usize) } as u32;
    if !field_ok(enc) {
        return unsafe { fail_valid(n, ERR_UNSUPPORTED_FIELD) };
    }
    let val = match shadow_of(n, n.cur) {
        Some(p) => shadow_get(p, enc),
        None => return unsafe { fail_valid(n, ERR_UNSUPPORTED_FIELD) },
    };
    if SHADOWING {
        shadow::count(n, enc);
    }
    unsafe {
        if !LEAN && crate::serial::present() {
            let rip1 = vmread(G_RIP);
            if seen_new(key(4, enc as u64, val, rip1)) {
                crate::ser!("| hv: VMREAD enc=0x{:x} val=0x{:x} rip=0x{:x}\r\n", enc, val, rip1);
            } else {
                let core = unsafe { pc(n) };
                let mut repeats: u32 = 1;
                if !core.is_null() {
                    unsafe { (*core).dbg_vmrw += 1 };
                    repeats = unsafe { (*core).dbg_vmrw };
                }
                if repeats % 65536 == 0 {
                    crate::ser!("| hv: identical VMREAD repeats so far: {}\r\n", repeats);
                }
            }
        }
    }
    let is_reg = (info >> 10) & 1 != 0;
    if is_reg {
        let dst = ((info >> 3) & 0xF) as usize;
        unsafe { reg_set_exit(regs, dst, val) };
        unsafe { ok_flags() };
    } else {
        let gpa = match unsafe { operand_gpa(regs) } {
            Some(g) => g,
            None => return unsafe { fail_invalid(n) },
        };
        let width = if (info >> 7) & 7 == 2 { 8u64 } else { 4 };
        let ok = if width == 8 {
            unsafe { phys_write_u64(gpa, val) }
        } else {
            unsafe { phys_write_u32(gpa, val as u32) }
        };
        if ok {
            unsafe { ok_flags() };
        } else {
            unsafe { fail_invalid(n) };
        }
    }
}

unsafe fn vmwrite_op(n: &mut Nested, regs: *mut GuestRegisters) {
    n.stats[S_VMWRITE] += 1;
    if shadow_cur_gpa(n).is_none() {
        return unsafe { fail_invalid(n) };
    }
    let info = unsafe { vmread(F_EXIT_INSTR_INFO) } as u32;
    let enc_reg = (info >> 28) & 0xF;
    let enc = unsafe { reg_at_exit(regs, enc_reg as usize) } as u32;
    if !field_ok(enc) {
        return unsafe { fail_valid(n, ERR_UNSUPPORTED_FIELD) };
    }
    if field_readonly(enc) {
        return unsafe { fail_valid(n, ERR_WRITE_READONLY) };
    }
    let is_reg = (info >> 10) & 1 != 0;
    let val = if is_reg {
        let src = ((info >> 3) & 0xF) as usize;
        unsafe { reg_at_exit(regs, src) }
    } else {
        let gpa = match unsafe { operand_gpa(regs) } {
            Some(g) => g,
            None => return unsafe { fail_invalid(n) },
        };
        if (info >> 7) & 7 == 2 {
            unsafe { ptr::read_unaligned(gpa as *const u64) }
        } else {
            unsafe { ptr::read_unaligned(gpa as *const u32) as u64 }
        }
    };
    if enc == 0x6802 {
        unsafe { note_cr3(n, val) };
    }
    if SHADOWING {
        shadow::count(n, enc);
    }
    unsafe {
        if !LEAN && crate::serial::present() {
            let rip1 = vmread(G_RIP);
            unsafe {
                if enc == 0x4016 && (val >> 31) & 1 == 1 {
                    if (val & 0xFF) == 0xd1 { WR_D1 += 1 } else if (val & 0xFF) == 0x40 { WR_40 += 1 }
                } else if enc == 0x4002 {
                    if val & 4 != 0 { PROC_ON += 1 } else { PROC_OFF += 1 }
                    let core84 = unsafe { pc(n) };
                    if !core84.is_null() {
                        unsafe {
                            (*core84).last_proc = if val & 4 != 0 { 1 } else { 0 };
                            if val & 4 != 0 { (*core84).on_seq = C11_SEQ }
                        }
                    }
            if enc == 0x4002 {
                unsafe {
                    let arm86 = val & 4 != 0;
                    let n86 = if arm86 { F4002_A } else { F4002_D };
                    if n86 < 6 {
                        if arm86 { F4002_A += 1 } else { F4002_D += 1 }
                        let rip86 = vmread(G_RIP);
                        let base86 = rip86.wrapping_sub(0x332f8a);
                        let rsp86 = vmread(G_RSP);
                        crate::ser!("| 0x4002 val=0x{:x} arm={} rva:", val, if arm86 { 1 } else { 0 });
                        let mut k86 = 0u64;
                        let mut tot86 = 0u64;
                        while k86 < 48 {
                            if let Some(v86) = read_l2_u64(rsp86.wrapping_add(k86 * 8)) {
                                let rva86 = v86.wrapping_sub(base86);
                                if v86 >= 0xFFFF_8000_0000_0000 && rva86 < 0x600000 {
                                    crate::ser!(" 0x{:x}", rva86);
                                    tot86 += 1;
                                    if tot86 >= 8 { break }
                                }
                            }
                            k86 += 1;
                        }
                        crate::ser!("\r\n");
                    }
                }
            }
                }
            }
            if seen_new(key(10, enc as u64, val, rip1)) {
                crate::ser!("| hv: VMWRITE enc=0x{:x} val=0x{:x} rip=0x{:x}\r\n", enc, val, rip1);
            } else {
                let core = unsafe { pc(n) };
                let mut repeats: u64 = 1;
                if !core.is_null() {
                    unsafe { (*core).dbg_vmwr += 1 };
                    repeats = unsafe { (*core).dbg_vmwr };
                }
                if repeats % 65536 == 0 {
                    crate::ser!("| hv: identical VMWRITE repeats so far: {}\r\n", repeats);
                }
            }
        }
    }
    if let Some(p) = shadow_of(n, n.cur) {
        unsafe { ptr::write_volatile(p.add(enc as usize), val & field_mask(enc)) };
        tab(n).vmcs[n.cur as usize].dirty = true;
        if !LEAN {
            launch_count(n, 0);
        }
        unsafe { ok_flags() };
    } else {
        unsafe { fail_valid(n, ERR_UNSUPPORTED_FIELD) };
    }
}

unsafe fn rdrand64() -> (u64, u64) {
    let mut v: u64 = 0;
    let mut f: u64;
    unsafe {
        asm!(
            "rdrand {v}",
            "pushfq",
            "pop {f}",
            v = inout(reg) v,
            f = out(reg) f,
            options(nostack)
        )
    }
    (v, f & 1)
}

unsafe fn invvpid_single(vpid: u16) {
    let desc = [vpid as u64, 0u64];
    let mut rf: u64;
    unsafe {
        asm!(
            "invvpid {ty}, [{d}]",
            "pushfq",
            "pop {f}",
            ty = in(reg) 1u64,
            d = in(reg) &desc,
            f = out(reg) rf,
            options(nostack)
        )
    }
    let _ = rf;
}
unsafe fn inv_op(n: &mut Nested, regs: *mut GuestRegisters, reason: u32) {
    let info = unsafe { vmread(F_EXIT_INSTR_INFO) } as u32;
    let ty = unsafe { reg_at_exit(regs, ((info >> 28) & 0xF) as usize) };
    let gpa = match unsafe { operand_gpa(regs) } {
        Some(g) => g,
        None => return unsafe { fail_invalid(n) },
    };
    let mut desc = [0u64; 2];
    for (i, d) in desc.iter_mut().enumerate() {
        *d = unsafe { ptr::read_unaligned((gpa + i as u64 * 8) as *const u64) };
    }
    if crate::serial::present() && unsafe { INV } < 20 { unsafe { INV += 1 };
        let which_one = if reason != EXIT_INVEPT { "" } else if desc[0] == n.eptp12 { " SAME as the current L2 EPT" } else { " OTHER than the current L2 EPT" };
        crate::ser!("| hv: {} ty={} desc0=0x{:x} current_l2_eptp=0x{:x}{}\r\n", if reason == EXIT_INVEPT { "INVEPT" } else { "INVVPID" }, ty, desc[0], n.eptp12, which_one);
        if reason == EXIT_INVEPT {
            let rsp = unsafe { vmread(G_RSP) };
            crate::ser!("|   INVEPT-stack rsp=0x{:x}:", rsp);
            for slot in 0..8u64 {
                let va = rsp.wrapping_add(slot * 8);
                if let Some(pa) = unsafe { gva_to_gpa(va) } {
                    let val = unsafe { ptr::read_unaligned(pa as *const u64) };
                    if val >= 0xFFFF_8000_0000_0000 {
                        crate::ser!(" 0x{:x}", val);
                    }
                }
            }
            crate::ser!("\r\n");
        }
    }
    let rf: u64;
    if reason == EXIT_INVEPT {
        unsafe { asm!("invept {0}, [{1}]", "pushfq", "pop {2}", in(reg) ty, in(reg) &desc, out(reg) rf, options(nostack)) };
    } else {
        unsafe { invvpid_single(VPID_REAL) };
        unsafe { ok_flags() };
        return;
    }
    if rf & 0x41 == 0 {
        unsafe { ok_flags() };
    } else {
        if rf & 0x40 != 0 {
            unsafe { fail_valid(n, ERR_INVEPT_OPERAND) };
        } else {
            unsafe { fail_invalid(n) };
        }
    }
}

unsafe fn msr_read(n: &mut Nested, regs: *mut GuestRegisters) {
    let idx = unsafe { reg_at_exit(regs, 1) } as u32;
    n.msr_rd += 1;
    if n.pc_idx == 0 {
        crate::vmm::gate_note_read(idx);
    }
    if !crate::vmm::cap_msr_intercepted(idx) {
        return;
    }
    if (crate::vmm::CAP_MSR_MIN..=crate::vmm::CAP_MSR_MAX).contains(&idx) {
        let p = unsafe { pc(n as *mut Nested) };
        if !p.is_null() {
            let bit = 1u32 << (idx - crate::vmm::CAP_MSR_MIN);
            unsafe {
                (*p).msr_cap_n = (*p).msr_cap_n.wrapping_add(1);
                (*p).msr_cap_mask |= bit;
            }
        }
    }
    let v = crate::vmm::cap_msr_read(idx);
    if n.pc_idx == 0 {
        let special = idx == 0x1B || idx == 0x802;
        let mut extra = 0u64;
        let show = if special {
            let c = if idx == 0x1B {
                unsafe { RD_APICBASE_N = RD_APICBASE_N.wrapping_add(1) };
                unsafe { RD_APICBASE_N }
            } else {
                unsafe { RD_X2APIC_N = RD_X2APIC_N.wrapping_add(1) };
                unsafe { RD_X2APIC_N }
            };
            extra = c as u64;
            n.msr_rd <= 128 || c <= 32 || c % 256 == 0
        } else {
            n.msr_rd <= 128 || unsafe { seen_new(key(3, idx as u64, v, 0)) }
        };
        if crate::serial::present() && show {
            let rip_rd = unsafe { vmread(G_RIP) };
            if special {
                crate::ser!("| msr: rd 0x{:x} -> 0x{:x} rip=0x{:x} n={}\r\n", idx, v, rip_rd, extra);
            } else {
                crate::ser!("| msr: rd 0x{:x} -> 0x{:x} rip=0x{:x}\r\n", idx, v, rip_rd);
            }
        }
    }
    unsafe {
        reg_set_exit(regs, 0, v & 0xFFFF_FFFF);
        reg_set_exit(regs, 2, v >> 32);
        if !n.journal.is_null() {
            crate::journal::count(n.journal, crate::journal::CAT_MSR);
            crate::journal::push(n.journal, crate::journal::code::ENG_MSR, idx as u64);
        }
    }
    unsafe { msr_rip_fix() };
}

unsafe fn msr_rip_fix() {
    if unsafe { vmread(F_EXIT_INSTR_LEN) } == 0 {
        let rip = unsafe { vmread(G_RIP) };
        unsafe { vmwrite(G_RIP, rip.wrapping_add(2)) };
    }
}

unsafe fn msr_write(n: &mut Nested, regs: *mut GuestRegisters) {
    n.msr_wr += 1;
    if unsafe { reg_at_exit(regs, 1) } as u32 == 0x830 {
        let v58 = (unsafe { reg_at_exit(regs, 2) } << 32) | (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF);
        let i58 = unsafe { L1_W };
        unsafe {
            L1_V[i58] = v58;
            L1_T[i58] = core::arch::x86_64::_rdtsc();
            L1_W = (i58 + 1) % L1ICR_N;
            L1_N += 1;
            L1_MODES[((v58 >> 8) & 7) as usize] += 1;
        }
        crate::vmm::wrmsr(0x830, v58);
        let after_val = crate::vmm::rdmsr(0x830);
        let n_icr = unsafe {
            WR_ICR_N = WR_ICR_N.wrapping_add(1);
            WR_ICR_N
        };
        if n_icr <= 16 {
            crate::ser!(
                "| icr: written val=0x{:x} read back=0x{:x} pending={} mode={} vector=0x{:x} dest=0x{:x}\r\n",
                v58, after_val, if after_val & (1 << 12) != 0 { 1 } else { 0 }, (v58 >> 8) & 7,
                v58 & 0xFF, (v58 >> 32) & 0xFFFF_FFFF
            );
        }
    }
    if unsafe { reg_at_exit(regs, 1) } as u32 == IA32_BIOS_UPDT_TRIG {
        let _ = unsafe { microcode(regs, true) };
    }
    let idx_now = unsafe { reg_at_exit(regs, 1) } as u32;
    if idx_now == 0x1B {
        let v = (unsafe { reg_at_exit(regs, 2) } << 32) | (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF);
        let rip_w = unsafe { vmread(G_RIP) };
        crate::vmm::wrmsr(0x1B, v);
        let after_val = crate::vmm::rdmsr(0x1B);
        let n = unsafe {
            WR_APICBASE_N = WR_APICBASE_N.wrapping_add(1);
            WR_APICBASE_N
        };
        if n <= 32 || n % 256 == 0 {
            crate::ser!(
                "| apicbase: write by L1 rip=0x{:x} val=0x{:x} x2apic_requested={} after=0x{:x} x2apic_after={} sticky={} n={}\r\n",
                rip_w, v, if v & (1 << 10) != 0 { 1 } else { 0 }, after_val,
                if after_val & (1 << 10) != 0 { 1 } else { 0 },
                if (after_val & (1 << 10)) == (v & (1 << 10)) { 1 } else { 0 }, n
            );
        }
    }
    if idx_now != 0x830 && idx_now != 0x1B && idx_now != IA32_BIOS_UPDT_TRIG {
        let idx_w = idx_now;
        let v_w = (unsafe { reg_at_exit(regs, 2) } << 32) | (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF);
        let rip_w = unsafe { vmread(G_RIP) };
        let n_w = unsafe {
            WR_UNKNOWN_N = WR_UNKNOWN_N.wrapping_add(1);
            WR_UNKNOWN_N
        };
        if n_w <= 32 || n_w % 256 == 0 {
            crate::ser!(
                "| msr: write NOT performed (MSR not listed) idx=0x{:x} val=0x{:x} rip=0x{:x} n={}\r\n",
                idx_w, v_w, rip_w, n_w
            );
        }
    }
    unsafe {
        crate::journal::count(n.journal, crate::journal::CAT_MSR);
        crate::journal::push(n.journal, crate::journal::code::ENG_MSR, (1u64 << 32) | 0);
    }
    unsafe { msr_rip_fix() };
}

fn rev_microcode() -> u32 {
    crate::vmm::wrmsr(IA32_BIOS_SIGN_ID, 0);
    let _ = crate::vmm::cpuid(1, 0);
    (crate::vmm::rdmsr(IA32_BIOS_SIGN_ID) >> 32) as u32
}

unsafe fn microcode(regs: *mut GuestRegisters, speaks: bool) -> [u32; 3] {
    let lin = (unsafe { reg_at_exit(regs, 2) } << 32) | (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF);
    let rip = unsafe { vmread(G_RIP) };
    let before_val = rev_microcode();
    if speaks {
        crate::ser!("| ucode: WRMSR 0x79 by L1 rip=0x{:x} lin=0x{:x} current rev=0x{:x}\r\n", rip, lin, before_val);
    }
    let lin_h = lin.wrapping_sub(48);
    let (gpa, gpa_h) = match (unsafe { gva_to_gpa(lin) }, unsafe { gva_to_gpa(lin_h) }) {
        (Some(g), Some(gh)) if g != 0 && g < (1u64 << 46) && gh != 0 && gh < (1u64 << 46) => (g, gh),
        (a, b) => {
            if speaks {
                crate::ser!("| ucode: data or header not mapped in L1 CR3 (data {:x?}, header {:x?}): NOT loaded (as in non-root)\r\n", a, b);
            }
            return [1, before_val, before_val];
        }
    };
    let h = |o: u64| unsafe { ptr::read_unaligned((gpa_h + o) as *const u32) };
    let (ver, urev, data, sig, csum, ldr, flags, dsz, tsz) = (h(0), h(4), h(8), h(12), h(16), h(20), h(24), h(28), h(32));
    let total_count = if dsz == 0 { 2048 } else { tsz as u64 };
    if speaks {
        crate::ser!("| ucode: header lin=0x{:x} gpa=0x{:x} version={} rev=0x{:x} date=0x{:x} signature=0x{:x} checksum=0x{:x} loader={} platforms=0x{:x} data={} total={} | data gpa=0x{:x}\r\n", lin_h, gpa_h, ver, urev, data, sig, csum, ldr, flags, dsz, total_count, gpa);
    }
    if ver != 1 || ldr != 1 || total_count < 48 + 1024 || total_count > 0x10_0000 || total_count % 1024 != 0 || lin & 0xF != 0 {
        if speaks {
            crate::ser!("| ucode: invalid header or alignment: NOT loaded\r\n");
        }
        return [2, before_val, before_val];
    }
    let base_l = lin_h & !0xFFF;
    let base_p = gpa_h & !0xFFF;
    let end_pos = lin_h + total_count;
    let mut p = base_l;
    while p < end_pos {
        match unsafe { gva_to_gpa(p) } {
            Some(q) if q & !0xFFF == base_p + (p - base_l) => {}
            other_item => {
                if speaks {
                    crate::ser!("| ucode: not contiguous at lin=0x{:x} (expected 0x{:x}, found {:x?}): NOT loaded\r\n", p, base_p + (p - base_l), other_item);
                }
                return [3, before_val, before_val];
            }
        }
        p += 0x1000;
    }
    unsafe { core::arch::asm!("wbinvd", options(nostack)) };
    crate::vmm::wrmsr(IA32_BIOS_UPDT_TRIG, gpa);
    let after_val = rev_microcode();
    if crate::cpuid_fast::ON {
        crate::cpuid_fast::SHARED.forget();
    }
    if speaks {
        let (_, _, _, d7) = crate::vmm::cpuid(7, 0);
        crate::ser!("| ucode: loaded in root from gpa=0x{:x}: rev 0x{:x} -> 0x{:x}; CPUID.7.EDX=0x{:x} MD_CLEAR={}\r\n", gpa, before_val, after_val, d7, (d7 >> 10) & 1);
    }
    [4, before_val, after_val]
}

fn msr_area(addr: u64, cnt: u64) -> (u64, u64) {
    if cnt == 0 {
        return (0, 0);
    }
    if cnt > 512 || addr == 0 || addr & 0xF != 0 || addr >= (1u64 << 46) {
        return (0, 0);
    }
    (addr, cnt)
}

const FB_CELL: u64 = 16;
const FB_GAP: u64 = 2;
const FB_X0: u64 = 8;
const FB_Y0: u64 = 8;
const FB_ROWS: u64 = 5;
const FB_TICK: u64 = 4096;

const FBF_ENTERED_L2: u64 = 1 << 0;
const FBF_MERGE_FAIL: u64 = 1 << 1;
const FBF_ENTRY_FAIL: u64 = 1 << 2;
const FBF_REFL_FAIL: u64 = 1 << 3;
const FBF_LOCAL_FAIL: u64 = 1 << 4;
const FBF_NOT_EMULATED: u64 = 1 << 5;
const FBF_FB_OFF: u64 = 1 << 6;
const FBF_EXIT_L2: u64 = 1 << 7;

unsafe fn fb_px(n: &Nested, x: u64, y: u64, argb: u32) {
    let off = y * n.fb_stride * 4 + x * 4;
    unsafe { ptr::write_volatile((n.fb_base + off) as *mut u32, argb) };
}

unsafe fn fb_cell(n: &Nested, row: u64, idx: u64, on: bool) {
    let x = FB_X0 + idx * (FB_CELL + FB_GAP);
    let y = FB_Y0 + row * (FB_CELL + FB_GAP);
    let c: u32 = if on { 0xFFFF_FFFF } else { 0xFF00_0000 };
    let mut dy = 0;
    while dy < FB_CELL {
        let mut dx = 0;
        while dx < FB_CELL {
            unsafe { fb_px(n, x + dx, y + dy, c) };
            dx += 1;
        }
        dy += 1;
    }
}

unsafe fn fb_paint(n: &Nested) {
    if !n.fb_on {
        return;
    }
    let mut row = 0u64;
    while row < FB_ROWS {
        let bits: u64 = match row {
            0 => n.seen_l1 & 0xFFFF_FFFF,
            1 => (n.seen_l1 >> 32) & 0xFFFF_FFFF,
            2 => n.seen_l2 & 0xFFFF_FFFF,
            3 => (n.seen_l2 >> 32) & 0xFFFF_FFFF,
            _ => {
                let sat = |v: u64| if v > 255 { 255 } else { v };
                (n.fb_flags & 0xFF)
                    | (sat(n.hits2) << 8)
                    | (sat(n.stats[S_VMLAUNCH]) << 16)
                    | (sat(n.hits / 64) << 24)
            }
        };
        let mut i = 0u64;
        while i < 32 {
            unsafe { fb_cell(n, row, i, (bits >> i) & 1 != 0) };
            i += 1;
        }
        row += 1;
    }
}

unsafe fn fb_note(n: &mut Nested, reason: u32, from_l2: bool) {
    if !n.fb_on {
        return;
    }
    let bit = 1u64 << (reason & 63);
    let is_new = if from_l2 {
        let was = n.seen_l2 & bit == 0;
        n.seen_l2 |= bit;
        was
    } else {
        let was = n.seen_l1 & bit == 0;
        n.seen_l1 |= bit;
        was
    };
    n.fb_tick = n.fb_tick.wrapping_add(1);
    if is_new || n.fb_tick % FB_TICK == 0 {
        unsafe { fb_paint(n) };
    }
}

unsafe fn fb_flag(n: &mut Nested, flag: u64) {
    if !n.fb_on {
        return;
    }
    if n.fb_flags & flag == 0 {
        n.fb_flags |= flag;
        unsafe { fb_paint(n) };
    }
}

static GUEST_COPY: &[u32] = &[
    G_ES_SEL,
    G_CS_SEL,
    G_SS_SEL,
    G_DS_SEL,
    G_FS_SEL,
    G_GS_SEL,
    G_LDTR_SEL,
    G_TR_SEL,
    G_ES_LIMIT,
    G_CS_LIMIT,
    G_SS_LIMIT,
    G_DS_LIMIT,
    G_FS_LIMIT,
    G_GS_LIMIT,
    G_LDTR_LIMIT,
    G_TR_LIMIT,
    G_GDTR_LIMIT,
    G_IDTR_LIMIT,
    G_ES_AR,
    G_CS_AR,
    G_SS_AR,
    G_DS_AR,
    G_FS_AR,
    G_GS_AR,
    G_LDTR_AR,
    G_TR_AR,
    G_ES_BASE,
    G_CS_BASE,
    G_SS_BASE,
    G_DS_BASE,
    G_FS_BASE,
    G_GS_BASE,
    G_LDTR_BASE,
    G_TR_BASE,
    G_GDTR_BASE,
    G_IDTR_BASE,
    G_CR0,
    G_CR3,
    G_CR4,
    G_DR7,
    G_RSP,
    G_RIP,
    G_RFLAGS,
    G_SYSENTER_CS,
    G_SYSENTER_ESP,
    G_SYSENTER_EIP,
    G_DEBUGCTL,
    G_ACTIVITY,
    G_INTERRUPTIBILITY,
    G_PENDING_DBG,
    G_LINK_PTR,
];

static mut KNOWN02: [crate::fields::Known; AP_MAX + 1] = [const { crate::fields::Known::new() }; AP_MAX + 1];

/// What vmcs02 of this core holds, or None without `lean-exits`. Call it only from that core.
/// Any exit from L2 that takes the full path forgets it, because that path may write vmcs02.
unsafe fn known02<'a>(n: &Nested) -> Option<&'a mut crate::fields::Known> {
    let i = n.pc_idx as usize;
    let first = ptr::addr_of_mut!(KNOWN02) as *mut crate::fields::Known;
    (LEAN && i <= AP_MAX).then(|| unsafe { &mut *first.add(i) })
}

unsafe fn merge(n: &mut Nested) -> bool {
    let mut bad = 0u64;
    let mut first: u32 = 0;
    let mut known = unsafe { known02(n) };
    if !n.l2_launched {
        if let Some(k) = known.as_deref_mut() {
            k.forget();
        }
    }
    macro_rules! w {
        ($f:expr, $v:expr) => {
            let (f, v): (u32, u64) = ($f, $v);
            let v = v & field_mask(f);
            if LEAN && known.as_ref().is_some_and(|k| k.holds(f, v)) {
                // vmcs02 already has it.
            } else if vmwrite(f, v) {
                if let Some(k) = known.as_deref_mut() {
                    k.note(f, v);
                }
            } else {
                if let Some(k) = known.as_deref_mut() {
                    k.drop_field(f);
                }
                bad += 1;
                if bad == 1 {
                    first = $f;
                }
            }
        };
    }
    if n.vmcs02 == 0 {
        n.merge_bad = 1;
        return false;
    }
    unsafe { crate::cmos::mark(0x10) };
    let s = match shadow_of(n, n.cur) {
        Some(p) => p,
        None => {
            n.merge_bad = 2;
            return false;
        }
    };
    if !n.vmcs02_cleared {
        unsafe { crate::cmos::mark(0x11) };
    if !vmclear(n.vmcs02) {
            n.merge_bad = 3;
            return false;
        }
        n.vmcs02_cleared = true;
    }
    unsafe { crate::cmos::mark(0x12) };
    if !vmptrld(n.vmcs02) {
        n.merge_bad = 4;
        return false;
    }

    unsafe { crate::cmos::mark(0x13) };
    if upto() < 2 { n.merge_ok = 1; n.merge_bad = bad; return true; }
    let first_time = n.merge_n == 0;
    n.merge_n += 1;

    n.l1ctl = [
        shadow_get(s, C_PINBASED),
        shadow_get(s, C_PROCBASED),
        shadow_get(s, C_PROCBASED2),
        shadow_get(s, C_EXIT_CTLS),
        shadow_get(s, C_ENTRY_CTLS),
        shadow_get(s, C_EXCEPTION_BITMAP),
    ];
    if n.armed && !n.l1ctl_saved {
        n.l1ctl_saved = true;
        unsafe { crate::cmos::write_l1ctl(n.l1ctl[0], n.l1ctl[1], n.l1ctl[2]) };
    }
    n.l1msr = [
        shadow_get(s, C_EXIT_MSR_STORE_CNT),
        shadow_get(s, C_EXIT_MSR_LOAD_CNT),
        shadow_get(s, C_ENTRY_MSR_LOAD_CNT),
        0,
        0,
        0,
    ];

    let proc2_12 = shadow_get(s, C_PROCBASED2);

    let vpid12 = shadow_get(s, C_VPID) & 0xFFFF;
    let eptp02 = if proc2_12 & PROC2_EPT != 0 {
        let e = shadow_get(s, C_EPTP);
        if e & !0xFFFu64 != 0 {
            n.eptp12 = e;
            e
        } else {
            n.eptp12 = 0;
            n.eptp
        }
    } else {
        n.eptp12 = 0;
        n.eptp
    };
    let pin = adjust_ctl(shadow_get(s, C_PINBASED) | PIN_PREEMPT_TIMER, 0);
    let l1_proc = shadow_get(s, C_PROCBASED);
    let mut req = PROC_USE_MSR_BITMAP | PROC_SECONDARY | PROC_HLT_EXITING;
    req |= l1_proc & PROC_FROM_L1;
    if req & 4 != 0 {
        let rip87 = shadow_get(s, G_RIP);
        if !LEAN { unsafe {
            let mut already_on = false;
            let mut k89 = 0u64;
            while k89 < MERGE_N {
                if (RIP[k89 as usize] & !0xFFFu64) == (rip87 & !0xFFFu64) { already_on = true }
                k89 += 1;
            }
            if !already_on && MERGE_N < 8 {
                RIP[MERGE_N as usize] = rip87;
                MERGE_N += 1;
                crate::ser!("| entry with bit2 (new): rip=0x{:x} off=0x{:x}\r\n", rip87, rip87 & 0xFFF);
            }
        } }
        let off87 = rip87 & 0xFFF;
        let core104 = unsafe { pc(n) };
        if off87 == 0x35 && !core104.is_null() && unsafe { (*core104).from_call11 != 0 } {
            req &= !4;
            unsafe {
                FORCED += 1;
                (*core104).from_call11 = 0;
            }
        }
        if off87 >= 0x840 && off87 <= 0x891 && !core104.is_null() && unsafe { (*core104).from_call11 != 0 } {
            req &= !4;
            unsafe { FORCED += 1 };
        }
    }
    let io_bm_a = shadow_get(s, C_IO_BITMAP_A);
    let io_bm_b = shadow_get(s, C_IO_BITMAP_B);
    let io_bm_ok = l1_proc & PROC_USE_IO_BITMAPS != 0
        && io_bm_a != 0
        && io_bm_a & 0xFFF == 0
        && io_bm_b != 0
        && io_bm_b & 0xFFF == 0;
    if io_bm_ok {
        req |= PROC_USE_IO_BITMAPS;
    } else {
        req |= PROC_UNCOND_IO_EXITING;
    }
    let vapic = shadow_get(s, C_VIRTUAL_APIC_ADDR);
    let tpr_ok = l1_proc & PROC_TPR_SHADOW != 0 && vapic != 0 && vapic & 0xFFF == 0;
    if tpr_ok {
        req |= PROC_TPR_SHADOW;
    }
    if vpid12.wrapping_add(1) != n.stats2[S2_LAST_VPID] || eptp02 != n.stats2[S2_LAST_EPTP] {
        unsafe { invvpid_single(VPID_REAL) };
        n.stats2[S2_LAST_VPID] = vpid12.wrapping_add(1);
        n.stats2[S2_LAST_EPTP] = eptp02;
    }
    let proc = adjust_ctl(req, 1);
    let mut req2 = PROC2_EPT | PROC2_DESC_EXITING | PROC2_RDTSCP | PROC2_VPID | PROC2_INVPCID | PROC2_XSAVES;
    if proc2_12 & PROC2_RDRAND_EXITING != 0 {
        req2 |= PROC2_RDRAND_EXITING;
    }
    if proc2_12 & PROC2_MBEC != 0 {
        req2 |= PROC2_MBEC;
    }
    if proc2_12 & PROC2_UNRESTRICTED != 0 {
        req2 |= PROC2_UNRESTRICTED;
    }
    if proc2_12 & PROC2_CONCEAL_PT != 0 {
        req2 |= PROC2_CONCEAL_PT;
    }
    if proc2_12 & PROC2_PLE != 0 {
        req2 |= PROC2_PLE;
    }
    let proc2 = adjust_ctl(req2, 2);
    let cr0_force = {
        let f = crate::vmm::vmx_cap(IA32_VMX_CR0_FIXED0);
        if proc2 & PROC2_UNRESTRICTED != 0 { f & !0x8000_0001u64 } else { f }
    };
    let mut exit_want = EXIT_SAVE_DEBUG | EXIT_HOST_ADDR_SPACE;
    if shadow_get(s, C_EXIT_CTLS) & EXIT_ACK_INTR != 0 {
        exit_want |= EXIT_ACK_INTR;
    }
    let host_efer = rdmsr(IA32_EFER);
    let l1_entry = shadow_get(s, C_ENTRY_CTLS);
    let guest_efer = if l1_entry & ENTRY_LOAD_EFER != 0 {
        shadow_get(s, G_EFER)
    } else if l1_entry & ENTRY_IA32E_GUEST != 0 {
        host_efer | EFER_LMA | EFER_LME
    } else {
        host_efer & !(EFER_LMA | EFER_LME)
    };
    let mut entry_want = ENTRY_LOAD_DEBUG | (l1_entry & ENTRY_CONCEAL_PT);
    if guest_efer & EFER_LMA != 0 {
        entry_want |= ENTRY_IA32E_GUEST;
    }
    exit_want |= EXIT_SAVE_EFER;
    if guest_efer != host_efer {
        entry_want |= ENTRY_LOAD_EFER;
        exit_want |= EXIT_LOAD_EFER;
    }
    let exitc = adjust_ctl(exit_want, 3);
    let entryc = adjust_ctl(entry_want, 4);
    if crate::serial::present() && (entryc & entry_want != entry_want || exitc & exit_want != exit_want)
        && unsafe { seen_new(key(12, entry_want ^ entryc, exit_want ^ exitc, 0)) } {
        crate::ser!("| merge: WARNING the CPU does not accept all controls: entry wanted 0x{:x} got 0x{:x}, exit wanted 0x{:x} got 0x{:x}\r\n", entry_want, entryc, exit_want, exitc);
    }
    if !LEAN {
        let now_val = [pin, proc, proc2, exitc, entryc, eptp02];
        if n.eptp12 != 0 {
            unsafe { remember_eptp(n.eptp12) };
        }
        let h = pin ^ proc.rotate_left(13) ^ proc2.rotate_left(26) ^ exitc.rotate_left(39) ^ entryc.rotate_left(52) ^ eptp02.rotate_left(5) ^ l1_proc.rotate_left(7) ^ proc2_12.rotate_left(19) ^ guest_efer.rotate_left(33) ^ l1_entry.rotate_left(45);
        let core = unsafe { pc(n) };
        let ctl02_equal = if core.is_null() { true } else { unsafe { (*core).dbg_ctl02 == now_val } };
        if !ctl02_equal && crate::serial::present() && unsafe { seen_new(key(11, h, 0, 0)) } {
            crate::ser!("| merge: vmcs02 pin=0x{:x} proc=0x{:x} proc2=0x{:x} exit=0x{:x} entry=0x{:x} eptp=0x{:x} efer=0x{:x} | L1 proc=0x{:x} proc2=0x{:x} entry=0x{:x} efer_host=0x{:x}\r\n", pin, proc, proc2, exitc, entryc, eptp02, guest_efer, l1_proc, proc2_12, l1_entry, host_efer);
        }
        if !core.is_null() {
            unsafe { (*core).dbg_ctl02 = now_val };
        }
    }
    let exc = shadow_get(s, C_EXCEPTION_BITMAP);
    let m0_12 = shadow_get(s, C_CR0_MASK);
    let m4_12 = shadow_get(s, C_CR4_MASK);
    let cr0_mask = cr0_f0_fixed() | m0_12;
    let cr4_mask = cr4_f0_fixed() | m4_12;
    let cr0 = unsafe { read_cr0() };
    let cr4 = unsafe { read_cr4() };
    let cr0_sh = (cr0 & !m0_12) | (shadow_get(s, C_CR0_SHADOW) & m0_12);
    let cr4_sh = ((cr4 & !CR4_VMXE) & !m4_12) | (shadow_get(s, C_CR4_SHADOW) & m4_12);

    w!(C_PINBASED, pin);
    w!(C_PREEMPT_TIMER, TICK_L2);
    w!(C_PROCBASED, proc);
    w!(C_PROCBASED2, proc2);
    w!(C_VPID, VPID_REAL as u64);
    w!(C_EXIT_CTLS, exitc);
    w!(C_ENTRY_CTLS, entryc);
    w!(C_EXCEPTION_BITMAP, exc | (1 << 8));
    let mb12 = shadow_get(s, C_MSR_BITMAP);
    let mb02base = if mb12 != 0 && mb12 & 0xFFF == 0 { mb12 } else { n.msr_bitmap02 };
    // The ICR and EOI traps only serve the log. Without them L2 takes exactly the MSR exits L1 asks for.
    let mb02 = if LEAN {
        mb02base
    } else if TRAP_ICR && mb02base != 0 && n.msr_bitmap02 != 0 {
        let priv_pa = n.msr_bitmap02;
        if mb02base != priv_pa {
            unsafe { ptr::copy_nonoverlapping(mb02base as *const u8, priv_pa as *mut u8, 0x1000) };
        }
        unsafe {
            let p = (priv_pa + ICR_OFF as u64) as *mut u8;
            ptr::write_volatile(p, ptr::read_volatile(p) | 1);
            let e = (priv_pa + EOI_OFF as u64) as *mut u8;
            ptr::write_volatile(e, ptr::read_volatile(e) | 8);
        }
        unsafe { MB02 = priv_pa; MB12 = mb12; PRIV = priv_pa };
        priv_pa
    } else {
        unsafe { MB02 = mb02base; MB12 = mb12; PRIV = n.msr_bitmap02 };
        mb02base
    };
    w!(C_MSR_BITMAP, mb02);
    w!(C_IO_BITMAP_A, if io_bm_ok { io_bm_a } else { 0 });
    w!(C_IO_BITMAP_B, if io_bm_ok { io_bm_b } else { 0 });
    w!(C_VIRTUAL_APIC_ADDR, vapic);
    w!(C_TPR_THRESHOLD, shadow_get(s, C_TPR_THRESHOLD));
    if proc2 & PROC2_PLE != 0 {
        // Without PAUSE-loop exiting the processor may not have these fields.
        w!(C_PLE_GAP, shadow_get(s, C_PLE_GAP));
        w!(C_PLE_WINDOW, shadow_get(s, C_PLE_WINDOW));
    }
    w!(C_TSC_OFFSET, shadow_get(s, C_TSC_OFFSET));
    let ei65 = shadow_get(s, C_ENTRY_INTR_INFO);
    if !LEAN && ei65 & (1u64 << 31) != 0 {
        unsafe {
            INJ += 1;
            INJ_VEC[(ei65 & 0xFF) as usize] += 1;
        }
    }
    w!(C_ENTRY_INTR_INFO, ei65);
    w!(C_ENTRY_EXC_ERR, shadow_get(s, C_ENTRY_EXC_ERR));
    w!(C_ENTRY_INSTR_LEN, shadow_get(s, C_ENTRY_INSTR_LEN));
    let (st_addr, st_cnt) = msr_area(
        shadow_get(s, C_EXIT_MSR_STORE_ADDR),
        shadow_get(s, C_EXIT_MSR_STORE_CNT),
    );
    let (ld_addr, ld_cnt) = msr_area(
        shadow_get(s, C_EXIT_MSR_LOAD_ADDR),
        shadow_get(s, C_EXIT_MSR_LOAD_CNT),
    );
    let (en_addr, en_cnt) = msr_area(
        shadow_get(s, C_ENTRY_MSR_LOAD_ADDR),
        shadow_get(s, C_ENTRY_MSR_LOAD_CNT),
    );
    w!(C_EXIT_MSR_STORE_ADDR, st_addr);
    w!(C_EXIT_MSR_STORE_CNT, st_cnt);
    w!(C_EXIT_MSR_LOAD_ADDR, ld_addr);
    w!(C_EXIT_MSR_LOAD_CNT, ld_cnt);
    w!(C_ENTRY_MSR_LOAD_ADDR, en_addr);
    w!(C_ENTRY_MSR_LOAD_CNT, en_cnt);
    n.l1msr[3] = st_cnt;
    n.l1msr[4] = ld_cnt;
    n.l1msr[5] = en_cnt;
    w!(C_EPTP, eptp02);
    w!(C_CR0_MASK, cr0_mask);
    w!(C_CR4_MASK, cr4_mask);
    w!(C_CR0_SHADOW, cr0_sh);
    w!(C_CR4_SHADOW, cr4_sh);

    unsafe { crate::cmos::mark(0x14) };
    if upto() < 3 { n.merge_ok = 1; n.merge_bad = bad; return true; }
    n.probe[6] = shadow_get(s, G_RIP);
    for &enc in GUEST_COPY {
        w!(enc, shadow_get(s, enc));
    }
    w!(G_RFLAGS, shadow_get(s, G_RFLAGS) | 2);
    w!(G_CR0, shadow_get(s, G_CR0) | cr0_force);
    w!(G_CR4, shadow_get(s, G_CR4) | crate::vmm::vmx_cap(IA32_VMX_CR4_FIXED0));
    w!(G_EFER, guest_efer);

    unsafe { crate::cmos::mark(0x15) };
    if upto() < 4 { n.merge_ok = 1; n.merge_bad = bad; return true; }
    w!(H_CR0, cr0);
    w!(H_CR3, n.host_pml4);
    w!(H_CR4, cr4);
    w!(H_ES_SEL, 0);
    w!(H_CS_SEL, n.host_cs as u64);
    w!(H_SS_SEL, 0);
    w!(H_DS_SEL, 0);
    w!(H_FS_SEL, 0);
    w!(H_GS_SEL, 0);
    w!(H_TR_SEL, n.host_tr as u64);
    w!(H_FS_BASE, rdmsr(IA32_FS_BASE));
    w!(H_GS_BASE, rdmsr(IA32_GS_BASE));
    w!(H_TR_BASE, n.host_tss);
    w!(H_GDTR_BASE, n.host_gdt_base);
    w!(H_IDTR_BASE, u64::MAX);
    w!(H_SYSENTER_CS, 0);
    w!(H_SYSENTER_ESP, 0);
    w!(H_SYSENTER_EIP, 0);
    w!(H_RSP, n.host_rsp2);
    w!(H_RIP, n.host_rip2);
    w!(H_EFER, host_efer);

    unsafe { crate::cmos::mark(0x16) };
    if upto() < 5 { n.merge_ok = 1; n.merge_bad = bad; return true; }
    n.merge_bad = bad;
    if bad != 0 {
        n.merge_first = first;
        return false;
    }

    unsafe { crate::cmos::mark(0x17) };
    if first_time {
        let mut diff = 0u64;
        let mut ok = 0u64;
        let mut firstdiff: u32 = 0;
        for &enc in GUEST_COPY {
            let want = match enc {
                G_RFLAGS => (shadow_get(s, enc) | 2) & field_mask(enc),
                G_CR0 => (shadow_get(s, enc) | cr0_force) & field_mask(enc),
                G_CR4 => (shadow_get(s, enc) | crate::vmm::vmx_cap(IA32_VMX_CR4_FIXED0)) & field_mask(enc),
                _ => shadow_get(s, enc) & field_mask(enc),
            };
            if vmread(enc) != want {
                diff += 1;
                if firstdiff == 0 {
                    firstdiff = enc;
                }
            }
            ok += 1;
        }
        for &(enc, want) in &[
            (C_PINBASED, pin),
            (C_PROCBASED, proc),
            (C_PROCBASED2, proc2),
            (C_EXIT_CTLS, exitc),
            (C_ENTRY_CTLS, entryc),
            (C_EPTP, eptp02),
            (C_CR0_MASK, cr0_mask),
            (C_CR4_MASK, cr4_mask),
            (H_RIP, n.host_rip2),
            (H_RSP, n.host_rsp2),
            (C_MSR_BITMAP, mb02),
            (C_IO_BITMAP_A, if io_bm_ok { io_bm_a } else { 0 }),
            (C_IO_BITMAP_B, if io_bm_ok { io_bm_b } else { 0 }),
            (C_VIRTUAL_APIC_ADDR, vapic),
            (C_TPR_THRESHOLD, shadow_get(s, C_TPR_THRESHOLD)),
            (C_PLE_GAP, shadow_get(s, C_PLE_GAP)),
            (C_PLE_WINDOW, shadow_get(s, C_PLE_WINDOW)),
            (C_TSC_OFFSET, shadow_get(s, C_TSC_OFFSET)),
            (C_ENTRY_INTR_INFO, shadow_get(s, C_ENTRY_INTR_INFO)),
            (C_ENTRY_EXC_ERR, shadow_get(s, C_ENTRY_EXC_ERR)),
            (C_ENTRY_INSTR_LEN, shadow_get(s, C_ENTRY_INSTR_LEN)),
            (C_EXIT_MSR_STORE_ADDR, st_addr),
            (C_EXIT_MSR_STORE_CNT, st_cnt),
            (C_EXIT_MSR_LOAD_ADDR, ld_addr),
            (C_EXIT_MSR_LOAD_CNT, ld_cnt),
            (C_ENTRY_MSR_LOAD_ADDR, en_addr),
            (C_ENTRY_MSR_LOAD_CNT, en_cnt),
        ] {
            if proc2 & PROC2_PLE == 0 && matches!(enc, C_PLE_GAP | C_PLE_WINDOW) {
                continue;
            }
            if vmread(enc) != (want & field_mask(enc)) {
                diff += 1;
                if firstdiff == 0 {
                    firstdiff = enc;
                }
            }
            ok += 1;
        }
        n.merge_ok = ok;
        n.merge_bad = diff;
        n.merge_first = firstdiff;
        if diff != 0 {
            return false;
        }
    }

    if upto() < 6 {
        let phase = if shadow_get(s, G_ACTIVITY) != 0 {
            crate::phase::ENTRY_ACTIVITY
        } else if n.stats2[S2_TICK_TOT] != 0 {
            crate::phase::ENTRY_CALIBRATED
        } else {
            crate::phase::ENTRY_L2
        };
        unsafe { crate::cmos::crumb(phase) };
        n.merge_ok = 1; n.merge_bad = bad; return true;
    }
    unsafe { crate::cmos::mark(0x18) };
    if let Some((code, field)) = check_guest(s) {
        n.merge_bad = 0x100 + code as u64;
        n.merge_first = field;
        return false;
    }
    true
}

fn check_guest(s: *mut u64) -> Option<(u32, u32)> {
    let g = |enc: u32| shadow_get(s, enc);
    let unusable = |ar: u64| ar & (1 << 16) != 0;

    let rf = g(G_RFLAGS);
    if rf & 2 == 0 || rf & (1 << 17) != 0 || rf > 0xFFFF_FFFF {
        return Some((1, G_RFLAGS));
    }
    if g(G_ACTIVITY) != 0 {
        return Some((2, G_ACTIVITY));
    }
    if g(G_INTERRUPTIBILITY) & !0xF != 0 {
        return Some((3, G_INTERRUPTIBILITY));
    }
    let rip = g(G_RIP);
    let top = rip >> 47;
    if top != 0 && top != 0x1_FFFF {
        return Some((4, G_RIP));
    }
    let cr0 = g(G_CR0);
    if cr0 & 1 == 0 || cr0 & (1 << 31) == 0 {
        return Some((5, G_CR0));
    }
    if g(G_CR4) & (1 << 5) == 0 {
        return Some((6, G_CR4));
    }
    let cs = g(G_CS_AR);
    if unusable(cs) || cs & 0xB != 0xB || cs & (1 << 13) == 0 || cs & (1 << 14) != 0 {
        return Some((7, G_CS_AR));
    }
    let ss = g(G_SS_AR);
    if unusable(ss) || ss & 3 != 3 || ss & (1 << 4) == 0 {
        return Some((8, G_SS_AR));
    }
    for (sel, ar) in [(G_DS_SEL, G_DS_AR), (G_ES_SEL, G_ES_AR), (G_FS_SEL, G_FS_AR), (G_GS_SEL, G_GS_AR)] {
        let sv = g(sel);
        let a = g(ar);
        if sv == 0 {
            if !unusable(a) {
                return Some((9, ar));
            }
        } else if unusable(a) || a & (1 << 7) == 0 || sv & 4 != 0 {
            return Some((10, ar));
        }
    }
    let tr = g(G_TR_AR);
    if unusable(tr) || tr & 0xF != 0xB || tr & (1 << 7) == 0 || g(G_TR_LIMIT) < 0x67 || g(G_TR_SEL) & 4 != 0 {
        return Some((11, G_TR_AR));
    }
    if unusable(g(G_LDTR_AR)) && g(G_LDTR_SEL) != 0 {
        return Some((12, G_LDTR_SEL));
    }
    None
}

unsafe fn xmm_capture1(n: &mut Nested) {
    let src = n.xmm_sp1;
    if src < 0x1000 || src > (1u64 << 46) || src & 0xF != 0 {
        return;
    }
    let dst = n.xmm01.as_mut_ptr() as *mut u8;
    unsafe { ptr::copy_nonoverlapping(src as *const u8, dst, 256) };
}

unsafe fn advance_l1_rip(n: &Nested) {
    let _ = n;
    let len = unsafe { vmread(F_EXIT_INSTR_LEN) };
    let rip = unsafe { vmread(G_RIP) };
    unsafe { vmwrite(G_RIP, rip.wrapping_add(len)) };
}

unsafe fn entry_failed(n: &mut Nested, flags: u64) {
    let code = unsafe { vmread(F_VM_INSTR_ERROR) };
    shout!("| nested: ENTRY FAILED flags=0x{:016x} core{} instruction_error={} ({}) l2_entry={} cur={}\r\n",
        flags, n.pc_idx, code, watch_err(code), n.l2_entry, n.cur);
    n.l1_fail = code;
    if n.l2_entry == 1 {
        n.l2_launched = false;
    }
    let _ = vmptrld(n.vmcs01);
    if let Some(p) = shadow_of(n, n.cur) {
        unsafe { ptr::write_volatile(p.add(F_VM_INSTR_ERROR as usize), code) };
    }
    let f = (unsafe { vmread(G_RFLAGS) } & !FLAGS_MASK) | (flags & FLAGS_MASK);
    unsafe { vmwrite(G_RFLAGS, f) };
    unsafe { advance_l1_rip(n) };
    unsafe { fb_flag(n, FBF_ENTRY_FAIL) };
    unsafe {
        crate::journal::push(n.journal, crate::journal::code::ENG_ENTRY_FAILED, code);
    }
    if n.armed {
        unsafe { fail_fast(n, crate::cmos::EV_ENTRY, code as u16) }
    }
}

static mut SAMP_PREV: u64 = 0; static mut SAMP_CR3: u64 = 0;
static mut SAMP_LAST: u64 = 0;
static mut SAMP_SEC: u32 = 0;
static mut SAMP_PRINT: u64 = 0;

unsafe fn sample(n: *mut Nested) {
    let now = core::arch::x86_64::_rdtsc();
    if SAMP_LAST != 0 && now.wrapping_sub(SAMP_LAST) < TSC_HZ { return; }
    SAMP_LAST = now;
    let rip = vmread(G_RIP);
    let cr3 = vmread(G_CR3);
    let rfl = vmread(G_RFLAGS);
    let act = vmread(G_ACTIVITY);
    if SAMP_PREV != 0 && (rip >> 6) == (SAMP_PREV >> 6) {
        if SAMP_SEC < 600 { SAMP_SEC += 1; }
    } else if SAMP_CR3 != 0 && cr3 == SAMP_CR3 && (rip >> 12) == (SAMP_PREV >> 12) { if SAMP_SEC < 600 { SAMP_SEC += 1; } } else { SAMP_SEC = 0; }
    SAMP_PREV = rip; SAMP_CR3 = cr3;
    if SAMP_PRINT == 0 { SAMP_PRINT = now; }
    let every10 = now.wrapping_sub(SAMP_PRINT) >= 10u64.saturating_mul(TSC_HZ);
    if every10 { SAMP_PRINT = now; }
    if SAMP_SEC >= 10 || every10 {
        crate::ser!("| sample{}: rip_l2=0x{:x} cr3=0x{:x} rflags=0x{:x} act={} eoi={} inj={} n={} sec={}\r\n",
            if SAMP_SEC >= 10 { " STOPPED?" } else { "" }, rip, cr3, rfl, act, CLOCK_EOI_N, CLOCK_INJ_N, (*n).stats[S_EXITS], SAMP_SEC);
    }
}
static mut CPUID_FAST: [crate::cpuid_fast::Core; AP_MAX + 1] = [const { crate::cpuid_fast::Core::new() }; AP_MAX + 1];

/// What the direct CPUID answers learned on this core. Call it only from that core.
unsafe fn cpuid_fast<'a>(n: &Nested) -> Option<&'a mut crate::cpuid_fast::Core> {
    let i = n.pc_idx as usize;
    let first = ptr::addr_of_mut!(CPUID_FAST) as *mut crate::cpuid_fast::Core;
    (i <= AP_MAX).then(|| unsafe { &mut *first.add(i) })
}

/// One cache line per core, because each direct answer writes it.
#[repr(align(64))]
struct CpuidStats([core::sync::atomic::AtomicU64; 4]);

/// Per core, for the memory reader: what `cpuid_fast::Core::stats` returns.
static CPUID_STATS: [CpuidStats; AP_MAX + 1] =
    [const { CpuidStats([const { core::sync::atomic::AtomicU64::new(0) }; 4]) }; AP_MAX + 1];

fn cpuid_publish(n: &Nested, fast: &crate::cpuid_fast::Core) {
    if let Some(row) = CPUID_STATS.get(n.pc_idx as usize) {
        for (a, v) in row.0.iter().zip(fast.stats()) {
            a.store(v, FATAL_RLX);
        }
    }
}

/// Exits after which what Hyper-V said about CPUID may no longer hold.
unsafe fn cpuid_events(regs: *mut GuestRegisters, reason: u64) {
    let rcx = unsafe { reg_at_exit(regs, 1) };
    let stale = match reason {
        32 => crate::cpuid_fast::changes_cpuid(rcx as u32),
        18 => crate::cpuid_fast::hypercall_changes_cpuid(rcx),
        _ => false,
    };
    if stale {
        crate::cpuid_fast::SHARED.forget();
    }
}

/// CPUID from L2, before anything else looks at the exit. True if SEPC answered it and L2 can go on.
unsafe fn cpuid_direct(n: &mut Nested, regs: *mut GuestRegisters) -> bool {
    let (Some(vmcs), Some(fast)) = (shadow_cur_gpa(n), unsafe { cpuid_fast(n) }) else {
        return false;
    };
    let leaf = unsafe { reg_at_exit(regs, 0) } as u32;
    let sub = unsafe { reg_at_exit(regs, 1) } as u32;
    let sh = &crate::cpuid_fast::SHARED;
    let next = crate::cpuid_fast::next_rip(unsafe { vmread(G_RIP) }, unsafe { vmread(F_EXIT_INSTR_LEN) });
    // Single-stepping (by Windows or by Hyper-V), a breakpoint on this CPUID and an STI or MOV SS just
    // before it need more than a new RIP: Hyper-V handles them.
    let Some(s) = shadow_of(n, n.cur) else {
        return false;
    };
    let stepped = shadow_get(s, C_PROCBASED) & PROC_TRAP_FLAG != 0;
    let simple = !stepped && unsafe { vmread(G_RFLAGS) } & RFLAGS_TF_RF == 0 && unsafe { vmread(G_INTERRUPTIBILITY) } & 3 == 0;
    let (Some(next), true) = (next, simple) else {
        return false;
    };
    // L2 sees the bits Hyper-V owns through the read shadow.
    let cr4 = if crate::cpuid_fast::follows_cr4(leaf) {
        let owned = shadow_get(s, C_CR4_MASK);
        (unsafe { vmread(G_CR4) } & !owned) | (shadow_get(s, C_CR4_SHADOW) & owned)
    } else {
        0
    };
    let Some([a, b, c, d]) = fast.serve(sh, vmcs, n.eptp12, leaf, sub, cr4) else {
        fast.reflected(sh, vmcs, n.eptp12, leaf, sub, next, unsafe { vmread(G_RSP) });
        return false;
    };
    if !vmwrite(G_RIP, next) {
        return false;
    }
    unsafe {
        reg_set_exit(regs, 0, a as u64);
        reg_set_exit(regs, 3, b as u64);
        reg_set_exit(regs, 1, c as u64);
        reg_set_exit(regs, 2, d as u64);
    }
    n.stats2[S2_EXITS] += 1;
    cpuid_publish(n, fast);
    true
}

/// Hyper-V is about to enter L2: if that completes a CPUID, learn the answer.
unsafe fn cpuid_learn(n: &Nested, regs: *mut GuestRegisters) {
    let (Some(vmcs), Some(s), Some(fast)) = (shadow_cur_gpa(n), shadow_of(n, n.cur), unsafe { cpuid_fast(n) }) else {
        return;
    };
    if !fast.is_waiting() {
        return;
    }
    let plain = shadow_get(s, C_ENTRY_INTR_INFO) & (1 << 31) == 0;
    let answer = unsafe { [reg_at_exit(regs, 0), reg_at_exit(regs, 3), reg_at_exit(regs, 1), reg_at_exit(regs, 2)] };
    fast.entering(&crate::cpuid_fast::SHARED, vmcs, n.eptp12, shadow_get(s, G_RIP), shadow_get(s, G_RSP), plain, answer);
    cpuid_publish(n, fast);
}

pub unsafe extern "sysv64" fn exit_entry2(n: *mut Nested, regs: *mut GuestRegisters) -> u64 {
    if (LEAN || crate::cpuid_fast::ON) && !n.is_null() && !regs.is_null() {
        let n = unsafe { &mut *n };
        let reason = unsafe { vmread(F_EXIT_REASON) } & 0xFFFF_FFFF;
        if crate::cpuid_fast::ON {
            if reason == EXIT_CPUID as u64 {
                if unsafe { cpuid_direct(n, regs) } {
                    return 5;
                }
            } else {
                unsafe { cpuid_events(regs, reason) };
            }
        }
        if LEAN {
            if let Some(r) = unsafe { lean_l2(n, regs, reason) } {
                return r;
            }
            if let Some(k) = unsafe { known02(n) } {
                k.forget();
            }
        }
    }
    let p = unsafe { pc(n) };
    let (r, _) = unsafe { enters(p, true) };
    if !n.is_null() {
        unsafe { watch_l2(&*n, p, r) };
        unsafe { l2guard_l2(&*n, p, r) };
    }
    let x = unsafe { exit_entry2_c(n, regs) };
    if !n.is_null() && unsafe { (*n).pc_idx } == 0 {
        crate::serial::drain();
    }
    unsafe { watch_exits(p) };
    x
}

/// Privilege level of L2 at this exit: the DPL of SS, as the SDM defines it for VMX.
/// Call it while vmcs02 is current.
unsafe fn l2_cpl() -> u64 {
    (unsafe { vmread(G_SS_AR) } >> 5) & 3
}

/// Only the kernel can make VTL calls. Hyper-V rejects a VMCALL from CPL > 0, so it must not touch this
/// mark, which `merge` uses to drop an interrupt-window request.
unsafe fn note_vtl_call(core: *mut PerCpu, rcx: u64, rbx: u64) {
    if core.is_null() || unsafe { l2_cpl() } != 0 {
        return;
    }
    if rcx == 0x11 && rbx & 0xFF != 0 {
        unsafe { (*core).from_call11 = 1 };
    } else if rcx == 0x12 {
        unsafe { (*core).from_call11 = 0 };
    }
}

/// An exit from L2 that goes to L1, without the diagnostics of `exit_entry2_c`. None if this exit takes
/// the full path: exceptions and NMIs, entry failures, INIT, our own timer, the channel, the rare ones.
unsafe fn lean_l2(n: &mut Nested, regs: *mut GuestRegisters, reason: u64) -> Option<u64> {
    if n.stats2[S2_EXITS] < LEAN_AFTER {
        return None;
    }
    // 1 interrupt, 7 interrupt window, 10 CPUID, 12 HLT, 18 VMCALL, 28 CR access, 29 DR access, 30 I/O,
    // 31 RDMSR, 32 WRMSR, 40 PAUSE, 43 TPR, 46-47 descriptor tables, 48 EPT, 54 WBINVD, 55 XSETBV.
    if !matches!(reason, 1 | 7 | 10 | 12 | 18 | 28..=32 | 40 | 43 | 46..=48 | 54 | 55) {
        return None;
    }
    if reason == EXIT_CPUID as u64
        && n.channel != 0
        && unsafe { reg_at_exit(regs, 0) } as u32 == crate::channel_logic::LEAF
    {
        return None;
    }
    let s = shadow_of(n, n.cur)?;
    n.stats2[S2_EXITS] += 1;
    n.last_reason2 = reason;
    let core = unsafe { pc(n) };
    if !core.is_null() {
        // The reports about stopped cores would read these as "still in the last handler" and "only ticks".
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*core).watch_l0), 0);
            ptr::write_volatile(ptr::addr_of_mut!((*core).tick_l2), 0);
        }
    }
    if reason == EXIT_VMCALL as u64 {
        unsafe { note_vtl_call(core, reg_at_exit(regs, 1), reg_at_exit(regs, 3)) };
    }
    Some(unsafe { hand_to_l1(n, s, reason as u32, true) })
}

unsafe fn exit_entry2_c(n: *mut Nested, regs: *mut GuestRegisters) -> u64 {
    if !n.is_null() { sample(n); }
    if !n.is_null() && unsafe { (*n).pc_idx } == 0 {
        unsafe { ap_report(&*n) };
    }
    if !n.is_null() {
        crate::cmos::disable();
    }
    let rsn74 = unsafe { vmread(F_EXIT_REASON) } & 0xFFFF;
    if !n.is_null() && rsn74 == 32 && unsafe { reg_at_exit(regs, 1) } & 0xFFFF_FFFF == 0x830 {
        let v = unsafe { (reg_at_exit(regs, 2) << 32) | (reg_at_exit(regs, 0) & 0xFFFF_FFFF) };
        unsafe { icr(&*n, pc(n), true, v, vmread(G_RIP)) };
    }
    if !n.is_null() && unsafe { (*n).pc_idx } != 0 {
        let p = unsafe { pc(n) };
        unsafe { ap_trace(p, regs, rsn74, true) };
        if rsn74 == 33 || rsn74 == 34 {
            unsafe { ap_dump33(p) };
        }
        unsafe { mailbox_serve(p) };
    }
    if !n.is_null() && unsafe { (*n).pc_idx } == 0 {
        unsafe { ap_trace(pc(n), regs, rsn74, true) };
    }
    if !n.is_null()
        && rsn74 == EXIT_CPUID as u64
        && unsafe { (*n).channel } != 0
        && unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF == crate::channel_logic::LEAF as u64
        && unsafe { channel::serve(n, regs) }
    {
        return 5;
    }
    if !n.is_null() && rsn74 == 0 {
        let info = unsafe { vmread(F_EXIT_INTR_INFO) };
        if info & 0xFF == 8 && (info >> 8) & 7 == 3 {
            let i = unsafe { (*n).pc_idx } as usize;
            let eb12 = match shadow_of(unsafe { &*n }, unsafe { (*n).cur }) {
                Some(s) => shadow_get(s, C_EXCEPTION_BITMAP),
                None => 0,
            };
            if eb12 & (1 << 8) == 0 {
                let _ = vmwrite(C_ENTRY_INTR_INFO, 0x8000_0B08u64);
                let _ = vmwrite(C_ENTRY_EXC_ERR, 0);
                let c = if i <= AP_MAX { L2GUARD_COUNTERS[i][5].fetch_add(1, FATAL_RLX) + 1 } else { 1 };
                if pot2(c) {
                    shout!("| L2 #DF core{}: L1 does not ask for it (vmcs12 bitmap 0x{:x}): reinjected into L2 (0x80000b08, code 0), back to L2; reinjections on this core {}\r\n", i, eb12, c);
                }
                return 5;
            }
            let c = if i <= AP_MAX { L2GUARD_COUNTERS[i][6].fetch_add(1, FATAL_RLX) + 1 } else { 1 };
            if pot2(c) {
                shout!("| L2 #DF core{}: L1 asks for it (vmcs12 bitmap 0x{:x}): reflected to L1 like any exception it wants; reflected on this core {}\r\n", i, eb12, c);
            }
        }
    }
    if !unsafe { TRAPPTR_DONE } && unsafe { TRAPFRAME_DONE } && (unsafe { vmread(G_RFLAGS) } & 0x200) != 0 && unsafe { SAMPLE_TIME } >= 200_000_000_000 {
        unsafe { TRAPPTR_DONE = true };
        let r74 = unsafe { vmread(G_RSP) };
        crate::ser!("| exit reason={} with IF=1: rip=0x{:x} rsp=0x{:x} rax=0x{:x} rcx=0x{:x} rdx=0x{:x}\r\n",
            rsn74, unsafe { vmread(G_RIP) }, r74, unsafe { reg_at_exit(regs, 0) },
            unsafe { reg_at_exit(regs, 1) }, unsafe { reg_at_exit(regs, 2) });
        let b2 = unsafe { base_kernel(unsafe { vmread(G_RIP) }) };
        crate::ser!("| rva of the rip with IF=1 = 0x{:x}\r\n",
            if b2 != 0 { unsafe { vmread(G_RIP) }.wrapping_sub(b2) } else { 0 });
        let rdx91 = unsafe { reg_at_exit(regs, 2) };
        crate::ser!("| qword at the block: 0x{:x}\r\n",
            unsafe { read_l2_u64(rdx91) }.unwrap_or(0));
        let s0 = unsafe { read_l2_u64(r74) };
        let ntbase = match s0 {
            Some(v) => v.wrapping_sub(0x6acf8b),
            None => 0,
        };
        crate::ser!("| nt_base=0x{:x} slot0=0x{:x}\r\n", ntbase, s0.unwrap_or(0));
        let mut k93 = 0u64;
        while k93 < 96 {
            if let Some(v93) = unsafe { read_l2_u64(r74.wrapping_add(k93 * 8)) } {
                if v93 >= 0xFFFF_8000_0000_0000 && ntbase != 0 {
                    crate::ser!(" {}:0x{:x}", k93, v93.wrapping_sub(ntbase));
                }
            }
            k93 += 1;
        }
        crate::ser!("\r\n");
        crate::ser!("| VTL0 chain (rva inside nt):");
        let mut k91 = 0u64;
        let mut tot91 = 0u64;
        while k91 < 96 {
            if let Some(v91) = unsafe { read_l2_u64(r74.wrapping_add(k91 * 8)) } {
                if v91 >= 0xFFFF_8000_0000_0000 && b2 != 0 {
                    let rv91 = v91.wrapping_sub(b2);
                    if rv91 < 0x1_000_000 {
                        crate::ser!(" 0x{:x}", rv91);
                        tot91 += 1;
                        if tot91 >= 8 { break }
                    }
                }
            }
            k91 += 1;
        }
        crate::ser!("\r\n");
    }
    if !unsafe { VTL1_DONE } && unsafe { FRAME_ARM }
        && unsafe { vmread(G_CR3) & !0xFFFu64 } == 0x4800000
    {
        let r77 = unsafe { vmread(F_EXIT_REASON) } & 0xFFFF;
        let rax77 = unsafe { reg_at_exit(regs, 0) };
        let rcx77 = unsafe { reg_at_exit(regs, 1) };
        let is_vtlret = r77 == 18 && (rcx77 == 0x12 || rax77 == 0x12);
        if !is_vtlret {
            unsafe { VTL1_DONE = true };
            let rip77 = unsafe { vmread(G_RIP) };
            let b77 = unsafe { base_kernel(rip77) };
            crate::ser!("| VTL1 exit reason={} rip=0x{:x} rsp=0x{:x} rflags=0x{:x} rax=0x{:x} rcx=0x{:x} rdx=0x{:x} r8=0x{:x} r9=0x{:x}\r\n",
                r77, rip77, unsafe { vmread(G_RSP) }, unsafe { vmread(G_RFLAGS) },
                rax77, rcx77, unsafe { reg_at_exit(regs, 2) },
                unsafe { reg_at_exit(regs, 8) }, unsafe { reg_at_exit(regs, 9) });
            let rip78 = unsafe { vmread(G_RIP) };
            crate::ser!("| VTL1 code at rip=0x{:x}:", rip78);
            let mut c78 = 0usize;
            while c78 < 4 {
                match unsafe { read_l2_u64(rip78 + (c78 as u64) * 8) } {
                    Some(v) => crate::ser!(" 0x{:016x}", v),
                    None => crate::ser!(" NOTMAPPED"),
                }
                c78 += 1;
            }
            crate::ser!("\r\n| VTL1 regs:");
            let mut rg2 = 0usize;
            while rg2 < 16 {
                crate::ser!(" [{}]=0x{:x}", rg2, unsafe { reg_at_exit(regs, rg2) });
                rg2 += 1;
            }
            crate::ser!("\r\n");
            crate::ser!("| securekernel base=0x{:x} rva=0x{:x}\r\n", b77,
                if b77 != 0 { rip77.wrapping_sub(b77) } else { 0 });
            let s77 = unsafe { vmread(G_RSP) };
            let mut k77 = 0usize;
            while k77 < 48 {
                crate::ser!("|  sk_stk[{}]=0x{:x}\r\n", k77,
                    unsafe { read_l2_u64(s77 + (k77 as u64) * 8) }.unwrap_or(0));
                k77 += 1;
            }
        }
    }
    unsafe {
        let cr3_72 = vmread(G_CR3) & !0xFFFu64;
        let mut k72 = 0usize;
        let mut placed = false;
        while k72 < 16 {
            if CR3[k72] == cr3_72 {
                CR3N[k72] += 1;
                placed = true;
                break;
            }
            k72 += 1;
        }
        if !placed {
            let mut j72 = 0usize;
            while j72 < 16 {
                        if CR3[j72] == 0 || CR3N[j72] < 1000 {
                    CR3[j72] = cr3_72;
                    CR3N[j72] = 1;
                    CR3N[7] = CR3N[7];
                    break;
                }
                j72 += 1;
            }
        }
    }
    unsafe {
        VTL0_NOW = gva_to_gpa(0xFFFF_F780_0000_0000).is_some();
        if VTL0_NOW {
            VTL0 += 1;
        } else {
            VTL1 += 1;
        }
    }
    if !unsafe { F1 } && unsafe { VTL0_NOW } && unsafe { SAMPLE_TIME } >= 175_000_000_000 {
        let r69 = unsafe { vmread(G_RIP) };
        if r69 >= 0xFFFF_8000_0000_0000 {
            unsafe {
                TRIPLE_RIP1 = r69;
                RSP1 = vmread(G_RSP);
                CR31 = vmread(G_CR3);
                ILO1 = read_l2_u64(0xFFFF_F780_0000_0008).unwrap_or(0) & 0xFFFF_FFFF;
                IHI1 = read_l2_u64(0xFFFF_F780_0000_000C).unwrap_or(0) & 0xFFFF_FFFF;
                TIK1 = read_l2_u64(0xFFFF_F780_0000_0320).unwrap_or(0) & 0xFFFF_FFFF;
                F1 = true;
            }
            unsafe { walk_run_self_test(r69) };
            let q1 = unsafe { read_l2_u64(r69 & !7) }.unwrap_or(0);
            let q2 = unsafe { read_l2_u64((r69 & !7) + 8) }.unwrap_or(0);
            crate::ser!("| bytes at RIP (gva 0x{:x}): 0x{:016x} 0x{:016x}\r\n", r69, q1, q2);
            if unsafe { vmread(G_CR3) & !0xFFFu64 } == 0x1AE000 && !unsafe { CR3HIST_DONE } {
                unsafe { TRAPFRAME_DONE = true };
                unsafe { CR3HIST_DONE = true };
                let rsp72 = unsafe { vmread(G_RSP) };
                crate::ser!("| VTL0 stack from rsp=0x{:x}:\r\n", rsp72);
                let mut i72 = 0usize;
                while i72 < 64 {
                    unsafe { STK[i72] = read_l2_u64(rsp72 + (i72 as u64) * 8).unwrap_or(0) };
                    crate::ser!("|  stk[{}]=0x{:x}\r\n", i72, unsafe { STK[i72] });
                    i72 += 1;
                }
            }
            let mut i73 = 0usize;
            let mut found73 = false;
            while i73 + 4 < 64 {
                if unsafe { STK[i73 + 1] } == 0x10
                    && (unsafe { STK[i73 + 4] } == 0x18 || unsafe { STK[i73 + 4] } == 0)
                {
                    let rip_int = unsafe { STK[i73] };
                    let rsp_int = unsafe { STK[i73 + 3] };
                    crate::ser!("| KTRAP_FRAME at stk[{}]: interrupted_rip=0x{:x} interrupted_rsp=0x{:x} eflags=0x{:x}\r\n",
                        i73, rip_int, rsp_int, unsafe { STK[i73 + 2] });
                    let mut j73 = 0usize;
                    while j73 < 24 {
                        crate::ser!("|  int_stk[{}]=0x{:x}\r\n", j73,
                            unsafe { read_l2_u64(rsp_int + (j73 as u64) * 8).unwrap_or(0) });
                        j73 += 1;
                    }
                    found73 = true;
                    break;
                }
                i73 += 1;
            }
            if !found73 {
                crate::ser!("| no CS=0x10 / SS=0x18 pair in stk[0..63]\r\n");
            }
            let mut ptr75 = 0u64;
            let mut c75 = 0usize;
            while c75 < 3 {
                let idx75 = [18usize, 29, 11][c75];
                if unsafe { STK[idx75] } > 0xFFFF_8000_0000_0000 {
                    ptr75 = unsafe { STK[idx75] };
                    break;
                }
                c75 += 1;
            }
            if ptr75 != 0 {
                let pag75 = (ptr75 & !0xFFFu64) + 0x1000;
                crate::ser!("| tail of the interrupted stack page: ptr=0x{:x} page_top=0x{:x}\r\n", ptr75, pag75);
                let mut v75 = [0u64; 48];
                let mut i75 = 0usize;
                while i75 < 48 {
                    v75[i75] = unsafe { read_l2_u64(pag75 - ((48 - i75) as u64) * 8) }.unwrap_or(0);
                    crate::ser!("|  tail[{}]=0x{:x}\r\n", i75, v75[i75]);
                    i75 += 1;
                }
                let mut k75 = 0usize;
                while k75 + 4 < 48 {
                    if v75[k75 + 1] == 0x10 && v75[k75 + 4] == 0x18 {
                        crate::ser!("| IRETQ: rip=0x{:x} cs=0x10 eflags=0x{:x} rsp=0x{:x} ss=0x18\r\n",
                            v75[k75], v75[k75 + 2], v75[k75 + 3]);
                    }
                    k75 += 1;
                }
            }
            crate::ser!("| idt_base=0x{:x}\r\n", unsafe { vmread(G_IDTR_BASE) });
            let mut i74 = 0usize;
            let mut ok74 = false;
            while i74 < 36 {
                let p74 = unsafe { STK[i74] };
                if p74 > 0xFFFF_8000_0000_0000 {
                    let cs74 = unsafe { read_l2_u64(p74 + 0xF0) };
                    let ss74 = unsafe { read_l2_u64(p74 + 0x108) };
                    let cs_ok = cs74 == Some(0x10);
                    let ss_ok = ss74 == Some(0x18) || ss74 == Some(0);
                    if cs_ok || ss_ok {
                        crate::ser!("| candidate stk[{}]=0x{:x} cs={:?} ss={:?}\r\n", i74, p74, cs74, ss74);
                    }
                    if cs_ok && ss_ok {
                        let rip_i = unsafe { read_l2_u64(p74 + 0xE8) }.unwrap_or(0);
                        let efl_i = unsafe { read_l2_u64(p74 + 0xF8) }.unwrap_or(0);
                        let rsp_i = unsafe { read_l2_u64(p74 + 0x100) }.unwrap_or(0);
                        crate::ser!("| KTRAP_FRAME from stk[{}]: interrupted_rip=0x{:x} eflags=0x{:x} interrupted_rsp=0x{:x}\r\n",
                            i74, rip_i, efl_i, rsp_i);
                        crate::ser!("| regs:");
                        let mut rg = 0usize;
                        while rg < 16 {
                            crate::ser!(" [{}]=0x{:x}", rg, unsafe { reg_at_exit(regs, rg) });
                            rg += 1;
                        }
                        crate::ser!("\r\n");
                        let req78 = rsp_i.wrapping_add(0x278);
                        crate::ser!("| request block at 0x{:x} (rsp+0x278):\r\n", req78);
                        let mut q78 = 0usize;
                        while q78 < 32 {
                            match unsafe { read_l2_u64(req78 + (q78 as u64) * 8) } {
                                Some(v) => crate::ser!("|  req[{}]=0x{:x}\r\n", q78, v),
                                None => crate::ser!("|  req[{}]=NOT MAPPED\r\n", q78),
                            }
                            q78 += 1;
                        }
                        unsafe { FRAME_ARM = true };
                        crate::ser!("| frame region from p-0x80 to p+0x58:\r\n");
                        let mut f79 = 0usize;
                        while f79 < 31 {
                            let off = (f79 as i64 - 16) * 8;
                            let addr = (p74 as i64 + off) as u64;
                            match unsafe { read_l2_u64(addr) } {
                                Some(v) => crate::ser!("|  frame[{}] (p{:+}) = 0x{:x}\r\n", f79 as i64 - 16, off, v),
                                None => crate::ser!("|  frame[{}] (p{:+}) = NOT MAPPED\r\n", f79 as i64 - 16, off),
                            }
                            f79 += 1;
                        }
                        let b76 = unsafe { base_kernel(rip_i) };
                        crate::ser!("| base(from interrupted_rip)=0x{:x} rva=0x{:x}\r\n", b76,
                            if b76 != 0 { rip_i.wrapping_sub(b76) } else { 0 });
                        crate::ser!("| volatile regs: rax=0x{:x} rcx=0x{:x} rdx=0x{:x} r8=0x{:x} r9=0x{:x}\r\n",
                            unsafe { read_l2_u64(p74 - 0x50) }.unwrap_or(0),
                            unsafe { read_l2_u64(p74 - 0x48) }.unwrap_or(0),
                            unsafe { read_l2_u64(p74 - 0x40) }.unwrap_or(0),
                            unsafe { read_l2_u64(p74 - 0x38) }.unwrap_or(0),
                            unsafe { read_l2_u64(p74 - 0x30) }.unwrap_or(0));
                        let mut j74 = 0usize;
                        while j74 < 80 {
                            crate::ser!("|  int_stk[{}]=0x{:x}\r\n", j74,
                                unsafe { read_l2_u64(rsp_i + (j74 as u64) * 8).unwrap_or(0) });
                            j74 += 1;
                        }
                        ok74 = true;
                        break;
                    }
                }
                i74 += 1;
            }
            if !ok74 {
                crate::ser!("| no valid KTRAP_FRAME pointer in stk[0..35]\r\n");
            }
            crate::ser!("| t1 rin0 rip=0x{:x} rsp=0x{:x} cr3=0x{:x} IT=0x{:08x}{:08x} TKlo=0x{:08x}\r\n",
                unsafe { TRIPLE_RIP1 }, unsafe { RSP1 }, unsafe { CR31 },
                unsafe { IHI1 }, unsafe { ILO1 }, unsafe { TIK1 });
        }
    }
    if unsafe { F1 } && !unsafe { F2 } && unsafe { VTL0_NOW } && unsafe { SAMPLE_TIME } >= 232_000_000_000 {
        let r69b = unsafe { vmread(G_RIP) };
        if r69b >= 0xFFFF_8000_0000_0000 {
            let ilo = unsafe { read_l2_u64(0xFFFF_F780_0000_0008).unwrap_or(0) & 0xFFFF_FFFF };
            let ihi = unsafe { read_l2_u64(0xFFFF_F780_0000_000C).unwrap_or(0) & 0xFFFF_FFFF };
            let tik = unsafe { read_l2_u64(0xFFFF_F780_0000_0320).unwrap_or(0) & 0xFFFF_FFFF };
            unsafe { F2 = true };
            crate::ser!("| t2 rin0 rip=0x{:x} cr3=0x{:x} IT=0x{:08x}{:08x} TKlo=0x{:08x}\r\n",
                r69b, unsafe { vmread(G_CR3) }, ihi, ilo, tik);
            crate::ser!("| delta InterruptTime_lo={} Tick_lo={} (0 = guest time does NOT advance)\r\n",
                (ilo as u64).wrapping_sub(unsafe { ILO1 }),
                (tik as u64).wrapping_sub(unsafe { TIK1 }));
        }
    }
    unsafe {
        let c = vmread(G_CR3);
        if c != 0 {
            CR3_L2 = c;
            let e = vmread(C_EPTP);
            if e != 0 {
                EPTP_L2 = e;
            }
            SAVED += 1;
        }
    }
    if n.is_null() {
        return 4;
    }
    let n = unsafe { &mut *n };
    let reason = (unsafe { vmread(F_EXIT_REASON) } & 0xFFFF) as u32;
    if (reason as usize) < 64 {
        unsafe { HB_RAG[reason as usize] = HB_RAG[reason as usize].wrapping_add(1) };
    }
    n.stats2[S2_EXITS] += 1;
    n.last_reason2 = reason as u64;
    if reason == 32 && unsafe { reg_at_exit(regs, 1) } == 0x40000070 {
        unsafe { CLOCK_EOI_N += 1 };
    }
    if reason == EXIT_PREEMPT {
        n.stats2[S2_TICK_TOT] += 1;
        unsafe { profile_sample(vmread(G_RIP), vmread(G_RFLAGS)) };
        if n.stats2[S2_TICK_TOT] < 256 { unsafe { profile_stack(regs) }; }
    } else {
        let core = unsafe { pc(n) };
        unsafe {
            if !core.is_null() {
                (*core).last_rip_l2 = vmread(G_RIP);
            }
            if reason == 48 {
                if !core.is_null() {
                    (*core).last_gpa_l2 = vmread(F_GUEST_PHYS);
                }
            }
            if reason != 1 && !core.is_null() {
                (*core).last_reason_l2 = reason;
                (*core).last_reason_n = n.stats2[S2_EXITS];
            }
            if reason == 18 {
                let rc81 = unsafe { reg_at_exit(regs, 1) };
                let rb82 = unsafe { reg_at_exit(regs, 3) };
                let ra81 = unsafe { reg_at_exit(regs, 0) };
                unsafe { VTLRET_N += 1 };
                unsafe { note_vtl_call(core, rc81, rb82) };
                if rc81 == 0x11 {
                    if rb82 & 0xFF == 0 { unsafe { C11_BL0 += 1 } } else { unsafe { C11_BL2 += 1 } }
                    unsafe {
                        let i = (rb82 & 0xF) as usize;
                        BL_IN[i] += 1;
                        let i2 = ((rb82 >> 16) & 0xF) as usize;
                        OP_IN[i2] += 1;
                        if !core.is_null() { (*core).last_bl = (rb82 & 0xFF) as u8; }
                        BYTE2[((rb82 >> 16) & 0xFF) as usize] += 1;
                        BYTE4[((rb82 >> 32) & 0xFF) as usize] += 1;
                        C11_SEQ += 1;
                        if NQ < 8 { QWORD[NQ as usize] = rb82; NQ += 1; }
                    }
                    unsafe { CALL11 += 1 };
                } else if rc81 == 0x12 {
                    if ra81 == 0 { unsafe { RET0 += 1 } } else { unsafe { RET1 += 1 } }
                    if (rb82 >> 8) & 0xFF == 4 { unsafe { RET_B1_4 += 1 } } else { unsafe { RET_B1_OTHER += 1 } }
                    unsafe {
                        let i3 = ((rb82 >> 8) & 0xF) as usize;
                        let last_bl_seen = if core.is_null() { 0xFF } else { (*core).last_bl };
                        match last_bl_seen {
                            0 => { B1_AFTER_BL0[i3] += 1; B1_BL0[((rb82 >> 8) & 0xFF) as usize] += 1 },
                            2 => { B1_AFTER_BL2[i3] += 1; B1_BL2[((rb82 >> 8) & 0xFF) as usize] += 1 },
                            _ => B1_AFTER_OTHER[i3] += 1,
                        }
                    }
                } else {
                    if unsafe { VC < 20 } { unsafe { VC += 1 }; crate::ser!("| unexpected VMCALL: instr_len={} rip=0x{:x} rax=0x{:x} rcx=0x{:x}\r\n",
                        unsafe { vmread(F_EXIT_INSTR_LEN) }, unsafe { vmread(G_RIP) }, ra81, rc81) }
                }
                if unsafe { VTLRET_N } % 10000 == 0 && !quiet() {
                    crate::ser!("| n={} call11={} ret1={} ret0={} wr_d1={} wr40={} clr31={} procOn={} procOff={}\r\n",
                        unsafe { VTLRET_N }, unsafe { CALL11 }, unsafe { RET1 }, unsafe { RET0 },
                        unsafe { WR_D1 }, unsafe { WR_40 }, unsafe { CLR31 },
                        unsafe { PROC_ON }, unsafe { PROC_OFF });
                    crate::ser!("| c11_bl0={} c11_bl2={} ret_b1_4={} ret_b1_other={} r7_bl0={} r7_bl2={} r7_e5848={} r7_e5934={} r7_other={} vbase=0x{:x}\r\n",
                        unsafe { C11_BL0 }, unsafe { C11_BL2 }, unsafe { RET_B1_4 },
                        unsafe { RET_B1_OTHER }, unsafe { R7_BL0 }, unsafe { R7_BL2 },
                        unsafe { R7_E5848 }, unsafe { R7_E5934 }, unsafe { R7_OTHER },
                        unsafe { VBASE });
                    crate::ser!("| r7_with_arm={} r7_without_arm={}\r\n",
                        unsafe { R7_WITH_ARM }, unsafe { R7_WITHOUT_ARM });
                    crate::ser!("| forced={}\r\n", unsafe { FORCED });
                    crate::ser!("| arm after_c11={} before_c11={}\r\n",
                        unsafe { ARM_AFTER }, unsafe { ARM_BEFORE });
                    crate::ser!("| byte4 non-zero:");
                    let mut i13 = 0usize;
                    while i13 < 256 { if unsafe { BYTE4[i13] } != 0 { crate::ser!(" {:x}:{}", i13, unsafe { BYTE4[i13] }); } i13 += 1; }
                    crate::ser!("\r\n| first 8 qwords at VtlCall:");
                    let mut i14 = 0usize;
                    while i14 < 8 { if unsafe { QWORD[i14] } != 0 { crate::ser!(" 0x{:x}", unsafe { QWORD[i14] }); } i14 += 1; }
                    crate::ser!("\r\n");
                    crate::ser!("| byte2 non-zero:");
                    let mut i10 = 0usize;
                    while i10 < 256 { if unsafe { BYTE2[i10] } != 0 { crate::ser!(" {:x}:{}", i10, unsafe { BYTE2[i10] }); } i10 += 1; }
                    crate::ser!("\r\n| b1_bl2 non-zero:");
                    let mut i11 = 0usize;
                    while i11 < 256 { if unsafe { B1_BL2[i11] } != 0 { crate::ser!(" {:x}:{}", i11, unsafe { B1_BL2[i11] }); } i11 += 1; }
                    crate::ser!("\r\n| b1_bl0 non-zero:");
                    let mut i12 = 0usize;
                    while i12 < 256 { if unsafe { B1_BL0[i12] } != 0 { crate::ser!(" {:x}:{}", i12, unsafe { B1_BL0[i12] }); } i12 += 1; }
                    crate::ser!("\r\n");
                    crate::ser!("| bl_in:");
                    let mut i5 = 0usize;
                    while i5 < 16 { crate::ser!(" {}:{}", i5, unsafe { BL_IN[i5] }); i5 += 1; }
                    crate::ser!("\r\n| op_in(byte2):");
                    let mut i6 = 0usize;
                    while i6 < 16 { crate::ser!(" {:x}:{}", i6, unsafe { OP_IN[i6] }); i6 += 1; }
                    crate::ser!("\r\n| b1_after_bl0:");
                    let mut i7 = 0usize;
                    while i7 < 16 { crate::ser!(" {:x}:{}", i7, unsafe { B1_AFTER_BL0[i7] }); i7 += 1; }
                    crate::ser!("\r\n| b1_after_bl2:");
                    let mut i8 = 0usize;
                    while i8 < 16 { crate::ser!(" {:x}:{}", i8, unsafe { B1_AFTER_BL2[i8] }); i8 += 1; }
                    crate::ser!("\r\n| b1_after_other:");
                    let mut i9 = 0usize;
                    while i9 < 16 { crate::ser!(" {:x}:{}", i9, unsafe { B1_AFTER_OTHER[i9] }); i9 += 1; }
                    crate::ser!("\r\n");
                }
            }
            if reason == 7 && (unsafe { vmread(G_CR3) } & !0xFFFu64) == 0x4800000 {
                let rb7 = unsafe { reg_at_exit(regs, 3) };
                if rb7 & 0xFF == 0 { unsafe { R7_BL0 += 1 } } else { unsafe { R7_BL2 += 1 } }
                let rip7 = unsafe { vmread(G_RIP) };
                if unsafe { R7_N } < 20 {
                    unsafe { R7_N += 1 };
                    let rva104 = if unsafe { VBASE_OK } { rip7.wrapping_sub(unsafe { VBASE }) } else { 0 };
                    crate::ser!(
                        "| r7 VTL1 #{} rip=0x{:x} rva=0x{:x} bl={} rflags=0x{:x} proc02=0x{:x} ei02=0x{:x}\r\n",
                        unsafe { R7_N }, rip7, rva104, rb7 & 0xFF,
                        unsafe { vmread(G_RFLAGS) }, unsafe { vmread(C_PROCBASED) },
                        unsafe { vmread(C_ENTRY_INTR_INFO) }
                    );
                }
                if !unsafe { VBASE_OK } {
                    let b = unsafe { base_kernel(rip7) };
                    if b != 0 { unsafe { VBASE = b; VBASE_OK = true } }
                }
                if unsafe { VBASE_OK } {
                    let rva7 = rip7.wrapping_sub(unsafe { VBASE });
                    if rva7 == 0xe5848 {
                        unsafe {
                            R7_E5848 += 1;
                            let proc = if core.is_null() { 0 } else { (*core).last_proc };
                            let seq = if core.is_null() { 0 } else { (*core).on_seq };
                            if proc == 1 {
                                R7_WITH_ARM += 1;
                                if seq == C11_SEQ { ARM_AFTER += 1 } else { ARM_BEFORE += 1 }
                            } else {
                                R7_WITHOUT_ARM += 1;
                            }
                        }
                    }
                    else if rva7 == 0xe5934 { unsafe { R7_E5934 += 1 } }
                    else {
                        unsafe { R7_OTHER += 1 };
                        if !unsafe { OTHER_PRINT } {
                            unsafe { OTHER_PRINT = true };
                            crate::ser!("| r7 ELSEWHERE rva=0x{:x} rip=0x{:x} bl={}\r\n",
                                rva7, rip7, rb7 & 0xFF);
                        }
                    }
                }
            }
            let rc80 = unsafe { reg_at_exit(regs, 1) };
            if rc80 == 0x11 && unsafe { FRAME_ARM } && !unsafe { VTL1_DONE } {
                let rd80 = unsafe { reg_at_exit(regs, 2) };
                match unsafe { read_l2_u64(rd80) } {
                    Some(v) => crate::ser!("| VtlCall rdx=0x{:x} [rdx]=0x{:x} bl={} [rdx+8]=0x{:x}\r\n",
                        rd80, v, (v & 0xFF) as u8,
                        unsafe { read_l2_u64(rd80.wrapping_add(8)) }.unwrap_or(0)),
                    None => crate::ser!("| VtlCall rdx=0x{:x} [rdx]=NOT MAPPED\r\n", rd80),
                }
            }
            if reason == 2 {
                crate::ser!("| TRIPLE FAULT: rip=0x{:x} rsp=0x{:x} cr3=0x{:x} idt=0x{:x} exit_intr=0x{:x}\r\n",
                    unsafe { vmread(G_RIP) }, unsafe { vmread(G_RSP) }, unsafe { vmread(G_CR3) },
                    unsafe { vmread(F_IDT_VECT_INFO) }, unsafe { vmread(F_EXIT_INTR_INFO) });
                let mut k69 = 0u64;
                while k69 < 16 {
                    if let Some(q) = unsafe { read_l2_u64(unsafe { vmread(G_RSP) } + k69 * 8) } {
                        crate::ser!("|  stack[{}]=0x{:x}\r\n", k69, q);
                    }
                    k69 += 1;
                }
            }
            if reason == 18 {
                if !core.is_null() {
                    LAST_VMCALL_RIP = (*core).last_rip_l2;
                }
                VMCALL_N += 1;
                let rax = reg_at_exit(regs, 0);
                let rcx = reg_at_exit(regs, 1);
                let rdx = reg_at_exit(regs, 2);
                if NV < HYPERCALL_N {
                    REG[NV] = [rax, rcx, rdx, reg_at_exit(regs, 8), reg_at_exit(regs, 9)];
                }
                NV += 1;
                HA[(rax & 0xFF) as usize] += 1;
                HC[(rcx & 0xFF) as usize] += 1;
                HD[(rdx & 0xFF) as usize] += 1;
                if (rdx & 0xFFFF) == 0x99 { STARTVP_099_RDX += 1; }
                if (rcx & 0xFFFF) == 0x99 { STARTVP_099_RCX += 1; }
                if (rax & 0xFFFF) == 0x99 { STARTVP_099_RAX += 1; }
                HD_RDX[((rdx >> 8) & 0xFF) as usize] += 1;
                HD_RCX[((rcx >> 8) & 0xFF) as usize] += 1;
            }
            if reason == 32 && reg_at_exit(regs, 1) == 0x830 {
                let v = (reg_at_exit(regs, 2) << 32) | (reg_at_exit(regs, 0) & 0xFFFF_FFFF);
                let w55 = L2ICR_W;
                L2ICR_V[w55] = v;
                L2ICR_T[w55] = core::arch::x86_64::_rdtsc();
                L2ICR_W = (w55 + 1) % L2ICR_N;
                L2ICR_TOT += 1;
                MODES[((v >> 8) & 7) as usize] += 1;
            }
            if reason == 32 && reg_at_exit(regs, 1) == 0x400000b1 { STIMER += 1; }
            if reason == 32 && reg_at_exit(regs, 1) == 0x80B {
                EOI_N += 1;
            }
        }
    }
    unsafe { sample_id(n, true) };
    unsafe { crate::cmos::crumb(crate::phase::with_reason(crate::phase::EXIT_L2, reason)) };
    unsafe { fb_note(n, reason, true) };
    unsafe { fb_flag(n, FBF_EXIT_L2) };
    unsafe {
        crate::journal::hist(n.journal, true, reason);
        crate::journal::count(n.journal, crate::journal::CAT_L2_EXIT);
        if n.hits2 == 1 {
            crate::journal::push(
                n.journal,
                crate::journal::code::ENG_FIRST_L2_EXIT,
                (reason as u64) | ((vmread(F_EXIT_INSTR_LEN) & 0xFFFF) << 32),
            );
        }
    }
    if crate::serial::present() {
        let rip2 = unsafe { vmread(G_RIP) };
        let gpa2 = if reason == 48 { unsafe { vmread(F_GUEST_PHYS) } } else { 0 };
        let (level2, entry2) = if reason == 48 && n.eptp12 != 0 && gpa2 != 0 {
            unsafe { ept_descend(n.eptp12, gpa2) }
        } else {
            (0, 0)
        };
        let mut others = 0u64;
        if reason == 48 && gpa2 != 0 {
            let mut i = 0;
            while i < EPT_SEEN_N {
                let e = unsafe { EPT_SEEN[i] };
                if e != 0 && e != n.eptp12 {
                    let (lv, vv) = unsafe { ept_descend(e, gpa2) };
                    others ^= vv.rotate_left((i as u32 * 7) & 63) ^ (lv as u64) << 56;
                }
                i += 1;
            }
        }
        let intr = unsafe { vmread(F_EXIT_INTR_INFO) } & 0xFFFF_FFFF;
        let datum = match reason {
            1 => intr,
            10 => (unsafe { reg_at_exit(regs, 0) } << 32) | (unsafe { reg_at_exit(regs, 1) } & 0xFFFF_FFFF),
            31 => unsafe { reg_at_exit(regs, 1) },
            32 => (unsafe { reg_at_exit(regs, 1) } << 32) ^ (unsafe { reg_at_exit(regs, 2) } << 32) ^ (unsafe { reg_at_exit(regs, 0) } & 0xFFFF_FFFF),
            _ => 0,
        };
        let is_async = matches!(reason, 1 | 7 | 8 | 52);
        let msr2 = if reason == 32 { unsafe { reg_at_exit(regs, 1) & 0xFFFF_FFFF } } else { 0 };
        let msr_timer = reason == 32 && matches!(msr2, 0x6E0 | 0x838 | 0x4000_00B0..=0x4000_00B7);
        let rip_k = if is_async { 0 } else { rip2 };
        let datum_k = if msr_timer { msr2 } else { datum };
        let is_new = unsafe { seen_new_l2(key(2, reason as u64, rip_k, gpa2 ^ entry2.rotate_left(23) ^ others.rotate_left(11) ^ datum_k.rotate_left(3))) };
        let print = n.stats2[S2_EXITS] <= 96 || is_new;
        unsafe { SILENCE_L2 = !print };
        if !print {
            let c2 = unsafe { pc(n) };
            if !c2.is_null() {
                unsafe { (*c2).dbg_l2_rip += 1 };
            }
            if !c2.is_null() && { let r = unsafe { (*c2).dbg_l2_rip }; r.is_power_of_two() || r % (1 << 20) == 0 } {
                crate::ser!("| nested: EXIT-L2 [repeats of facts already seen: {}, total L2 exits {}] last reason={} rip=0x{:x}\r\n", unsafe { (*c2).dbg_l2_rip }, n.stats2[S2_EXITS], reason, rip2);
            }
        } else {
            {
                crate::ser!("| nested: EXIT-L2 reason={} rip=0x{:x}", reason, rip2);
            if reason == 1 {
                crate::ser!(" vector=0x{:x} intr_info=0x{:x}", intr & 0xFF, intr);
            }
            match reason {
                48 => {
                    crate::ser!(" gpa=0x{:x} qual=0x{:x} lin=0x{:x} eptp=0x{:x} ept_level={} entry=0x{:x}", gpa2, unsafe { vmread(F_EXIT_QUAL) }, unsafe { vmread(F_GUEST_LINEAR) }, n.eptp12, level2, entry2);
                    let mut i = 0;
                    while i < EPT_SEEN_N {
                        let e = unsafe { EPT_SEEN[i] };
                        if e != 0 && e != n.eptp12 {
                            let (lv, vv) = unsafe { ept_descend(e, gpa2) };
                            crate::ser!(" | other_eptp=0x{:x} level={} entry=0x{:x}", e, lv, vv);
                        }
                        i += 1;
                    }
                }
                10 => crate::ser!(" leaf=0x{:x} sub=0x{:x}", unsafe { reg_at_exit(regs, 0) }, unsafe { reg_at_exit(regs, 1) }),
                31 => crate::ser!(" rdmsr ecx=0x{:x}", unsafe { reg_at_exit(regs, 1) }),
                32 => crate::ser!(" wrmsr ecx=0x{:x} val=0x{:x}", unsafe { reg_at_exit(regs, 1) }, unsafe { (reg_at_exit(regs, 2) << 32) | (reg_at_exit(regs, 0) & 0xffff_ffff) }),
                _ => {}
            }
            crate::serial::put_str("\r\n");
            }
        }
    }
    if n.ntrace2 < 16 {
        let i = n.ntrace2 as usize;
        n.trace2[i] = [
            reason as u64,
            unsafe { vmread(F_EXIT_QUAL) } & 0xFFFF_FFFF,
            unsafe { vmread(F_EXIT_INSTR_LEN) } & 0xFFFF_FFFF,
            unsafe { vmread(F_EXIT_INSTR_INFO) } & 0xFFFF_FFFF,
            unsafe { vmread(G_RIP) },
            unsafe { vmread(F_GUEST_LINEAR) },
            unsafe { vmread(F_EXIT_INTR_INFO) } & 0xFFFF_FFFF,
            unsafe { vmread(F_IDT_VECT_INFO) } & 0xFFFF_FFFF,
        ];
        n.ntrace2 += 1;
    }
    unsafe { crate::cmos::mark(0x10) };
    let s = match shadow_of(n, n.cur) {
        Some(p) => p,
        None => {
            n.stats2[S2_NOSHADOW] += 1;
            if n.armed {
                unsafe { fail_fast(n, crate::cmos::EV_NOCONTEXT, 1) }
            }
            return 4;
        }
    };
    if reason == 52 && (shadow_get(s, C_PINBASED) & PIN_PREEMPT_TIMER) == 0 && unsafe { T52 < 5 } {
        unsafe {
            T52 += 1;
            crate::ser!("| timer 52 discarded (L1 does not arm it): n={} rip=0x{:x}\r\n",
                n.stats2[S2_TICK_TOT], vmread(G_RIP));
        }
    }
    if reason == 52 && (shadow_get(s, C_PINBASED) & PIN_PREEMPT_TIMER) == 0 {
        unsafe { crate::cmos::crumb(crate::phase::RESUMED_TICK) };
        return 5;
    }
    unsafe { hand_to_l1(n, s, reason, false) }
}

/// Turns this exit from L2 into a VM exit of L1: saves L2 into vmcs12, loads the host state of L1 into
/// vmcs01. `lean` leaves the diagnostics out and remembers what vmcs02 holds for the next `merge`.
unsafe fn hand_to_l1(n: &mut Nested, s: *mut u64, reason: u32, lean: bool) -> u64 {
    let mut known = if lean { unsafe { known02(n) } } else { None };
    for &enc in &[
        F_EXIT_REASON,
        F_EXIT_QUAL,
        F_EXIT_INTR_INFO,
        F_EXIT_INTR_ERR,
        F_IDT_VECT_INFO,
        F_IDT_VECT_ERR,
        F_EXIT_INSTR_LEN,
        F_EXIT_INSTR_INFO,
        F_GUEST_LINEAR,
        F_GUEST_PHYS,
    ] {
        let v = unsafe { vmread(enc) };
        unsafe { ptr::write_volatile(s.add(enc as usize), v) };
    }
    if shadow_get(s, F_EXIT_REASON) & (1 << 31) == 0 {
        let ei = shadow_get(s, C_ENTRY_INTR_INFO);
        if !lean {
            unsafe { CLR31 += 1 };
        }
        if ei & (1 << 31) != 0 {
            if let Some(k) = known.as_deref_mut() {
                k.drop_field(C_ENTRY_INTR_INFO); // The processor cleared its valid bit.
            }
            if !lean && ei & 0xFF == 0xd1 {
                unsafe { CLOCK_INJ_N += 1 };
            }
            unsafe { ptr::write_volatile(s.add(C_ENTRY_INTR_INFO as usize), ei & !(1u64 << 31)) };
            if !lean && crate::serial::present() && unsafe { seen_new(key(9, ei, reason as u64, 0)) } {
                crate::ser!("| nested: entry_intr_info 0x{:x} -> 0x{:x} valid bit cleared at exit {} (VMCS slot {})\r\n", ei, ei & !(1u64 << 31), reason, n.cur);
            }
        }
    }
    for &enc in GUEST_COPY {
        let v = unsafe { vmread(enc) } & field_mask(enc);
        unsafe { ptr::write_volatile(s.add(enc as usize), v) };
        if let Some(k) = known.as_deref_mut() {
            k.note(enc, v);
        }
    }
    unsafe {
        let e12 = shadow_get(s, C_ENTRY_CTLS);
        let entry02 = vmread(C_ENTRY_CTLS);
        let ia32e = entry02 & ENTRY_IA32E_GUEST;
        ptr::write_volatile(s.add(C_ENTRY_CTLS as usize), (e12 & !ENTRY_IA32E_GUEST) | ia32e);
        let efer = vmread(G_EFER);
        if shadow_get(s, C_EXIT_CTLS) & EXIT_SAVE_EFER != 0 {
            ptr::write_volatile(s.add(G_EFER as usize), efer);
        }
        if let Some(k) = known.as_deref_mut() {
            k.note(C_ENTRY_CTLS, entry02);
            k.note(G_EFER, efer);
        }
    }
    if SHADOWING {
        unsafe { shadow::push(n) };
    }
    if !vmptrld(n.vmcs01) {
        n.stats2[S2_NOVMCS01] += 1;
        if n.armed {
            unsafe { fail_fast(n, crate::cmos::EV_NOCONTEXT, 2) }
        }
        return 4;
    }
    unsafe { reflect(n, s) };
    n.stats2[S2_REFL] += 1;
    unsafe {
        crate::journal::count(n.journal, crate::journal::CAT_REFLECT);
        if n.stats2[S2_REFL] == 1 {
            crate::journal::push(n.journal, crate::journal::code::ENG_REFLECT, reason as u64);
        }
    }
    unsafe { crate::cmos::crumb(crate::phase::with_reason(crate::phase::REFLECTED, reason)) };
    3
}

unsafe fn sample_id(n: &Nested, is_from_l2: bool) {
    if SAMPLE_LAST == 0 {
        return;
    }
    let now_val = core::arch::x86_64::_rdtsc();
    let step_no = now_val.wrapping_sub(SAMPLE_LAST);
    SAMPLE_LAST = now_val;
    if step_no < SAMPLE_JUMP {
        SAMPLE_TIME += step_no;
    }
if !unsafe { DONE } {
    unsafe {
        S1[0] = read_l2_u64(KUSD + 0x8).unwrap_or(0) & 0xFFFF_FFFF;
        S1[1] = read_l2_u64(KUSD + 0xC).unwrap_or(0) & 0xFFFF_FFFF;
        S1[2] = read_l2_u64(KUSD + 0x320).unwrap_or(0) & 0xFFFF_FFFF;
        S1[3] = read_l2_u64(KUSD + 0x324).unwrap_or(0) & 0xFFFF_FFFF;
        RIP1 = vmread(G_RIP);
        RFL1 = vmread(G_RFLAGS);
        PROC1 = vmread(C_PROCBASED);
        DONE = true;
    }
}
if SAMPLE_TIME < SAMPLE_T1 {
        return;
    }
    if !is_from_l2 {
        return;
    }
    let tick = n.stats2[S2_TICK_TOT];
    let all_l2 = n.stats2[S2_EXITS];
    let l1 = n.stats[S_EXITS];
    let Some((tick_0, all_0, l1_0)) = SAMPLE_BASE else {
        SAMPLE_BASE = Some((tick, all_l2, l1));
        return;
    };
    const THRESHOLDS_S: [u64; 8] = [30, 60, 120, 180, 300, 600, 900, 1200];
    let idx94 = unsafe { CHAIN_N } as usize;
    if idx94 >= 8 {
        return;
    }
    if SAMPLE_TIME < THRESHOLDS_S[idx94] * TSC_HZ {
        return;
    }
    let d_tick = tick - tick_0;
    let d_l2 = all_l2 - all_0 - d_tick;
    let classe = match d_l2 {
        0 => 0,
        1..=99 => 1,
        100..=9999 => 2,
        _ => 3,
    };
    let l1_rip = d_l2 == 0 && !is_from_l2;
    let core = unsafe { pc(n as *const Nested as *mut Nested) };
    let (u_rip, u_gpa, u_rag, u_rag_n) = if core.is_null() {
        (0u64, 0u64, 0u32, 0u64)
    } else {
        unsafe { ((*core).last_rip_l2, (*core).last_gpa_l2, (*core).last_reason_l2, (*core).last_reason_n) }
    };
    let rip = if d_l2 != 0 { u_rip } else { vmread(G_RIP) };
    let reason_no = if d_l2 != 0 && u_rag_n <= all_0 { 1 } else { u_rag };
    let activity = is_from_l2 && vmread(G_ACTIVITY) != 0;
    let third = (reason_no as u8 & 0x3F) | ((activity as u8) << 6) | ((l1_rip as u8) << 7);
    let gpa = u_gpa;
    let (level_no, e) = if n.eptp12 != 0 && gpa != 0 { ept_descend(n.eptp12, gpa) } else { (0, 0) };
    let same = level_no != 0 && e & 7 != 0 && ept_leaf_pa(level_no, e, gpa) >> 12 == gpa >> 12;
    let before_val = (level_no & 7) | ((same as u8) << 3) | (((n.eptp12 == 0) as u8) << 6) | (((gpa != 0) as u8) << 7);
    let (c0, c1, c2) = if l1_rip {
        let v = (rip & 0x7F_FFFF) | (((vmread(G_ACTIVITY) != 0) as u64) << 23);
        (v as u8, (v >> 8) as u8, (v >> 16) as u8)
    } else {
        (before_val, e as u8, (e >> 8) as u8)
    };
    crate::cmos::write_extra([c0, c1, c2, third, rip as u8]);
    crate::cmos::crumb(crate::phase::sample_id(classe, d_tick != 0, l1 != l1_0));
    if is_from_l2 {
        unsafe { dump_ring1_stall(n) };
    }
    if crate::serial::present() {
        crate::ser!("| sample: non-destructive snapshot (60/180/300/600 s) class={} exit_l2={} tick={} l1_exits={} reason={} rip=0x{:x} gpa=0x{:x} level={} entry=0x{:x} idx={}\r\n", classe, d_l2, d_tick, l1 - l1_0, reason_no, rip, gpa, level_no, e, n.pc_idx);
        unsafe {
            let mut dn = n.t_n;
            let mut dt = n.t_tot;
            let mut dtime = SAMPLE_TIME;
            if let Some((n0, t0, p0)) = COST_0 {
                dn = dn.saturating_sub(n0);
                dt = dt.saturating_sub(t0);
                dtime = dtime.saturating_sub(p0);
            }
            COST_0 = Some((n.t_n, n.t_tot, SAMPLE_TIME));
            if dn > 0 {
                let cycle_count = dt / dn;
                let us1000 = cycle_count.saturating_mul(1000) / (TSC_HZ / 1_000_000);
                let pct = if dtime > 0 { dt.saturating_mul(100) / dtime } else { 0 };
                crate::ser!(
                    "| cost: measured_l1_exits={} our_cycles_per_exit={} us_x1000={} our_time_share={}% (window={} ms) idx={}\r\n",
                    dn, cycle_count, us1000, pct, dtime / (TSC_HZ / 1000), n.pc_idx
                );
            } else {
                crate::ser!("| cost: no L1 exit measured in this window\r\n");
            }
            if idx94 == 0 {
                let cycles_per_write = crate::cmos::cost_io(4);
                let us1000 = cycles_per_write.saturating_mul(1000) / (TSC_HZ / 1_000_000);
                crate::ser!(
                    "| cost: one CMOS write (index+data) = {} cycles, us_x1000={}\r\n",
                    cycles_per_write, us1000
                );
            }
        }
        unsafe {
            let rsp95 = vmread(G_RSP);
            match read_l2_u64(rsp95) {
                Some(s0) => {
                    let mut ntb = unsafe { NT };
                    if ntb == 0 {
                        if s0 & 0xFFF == 0xF8B {
                            ntb = s0.wrapping_sub(0x6acf8b);
                        } else if unsafe { vmread(G_RIP) } & 0xFFF == 0xECC {
                            ntb = unsafe { vmread(G_RIP) }.wrapping_sub(0x6acecc);
                        } else {
                            ntb = unsafe { base_kernel(vmread(G_RIP)) };
                        }
                        unsafe { NT = ntb };
                    }
                    crate::ser!("| chain n={} nt=0x{:x} rip=0x{:x} rsp=0x{:x}:",
                        CHAIN_N, ntb, vmread(G_RIP), rsp95);
                    let mut k95 = 0u64;
                    while k95 < 96 {
                        if let Some(v95) = read_l2_u64(rsp95.wrapping_add(k95 * 8)) {
                            if v95 >= 0xFFFF_8000_0000_0000 {
                                let r95 = v95.wrapping_sub(ntb);
                                if r95 < 0x1_000_000 { crate::ser!(" {}:0x{:x}", k95, r95); }
                            }
                        }
                        k95 += 1;
                    }
                    crate::ser!("\r\n");
                }
                None => crate::ser!("| chain n={} slot0 NOT MAPPED\r\n", CHAIN_N),
            }
        }
        let ms = SAMPLE_TIME / (TSC_HZ / 1000);
        let eoi_s = if SAMPLE_TIME > 0 { CLOCK_EOI_N * TSC_HZ / SAMPLE_TIME } else { 0 };
        let inj_s = if SAMPLE_TIME > 0 { CLOCK_INJ_N * TSC_HZ / SAMPLE_TIME } else { 0 };
        crate::ser!("| sample: clock HV_EOI={} ({}/s) 0xd1_injections={} ({}/s) in {} ms\r\n", CLOCK_EOI_N, eoi_s, CLOCK_INJ_N, inj_s, ms);
        crate::ser!("| profiler: {} samples ({} lost). Hottest L2 RIPs:\r\n", PROF_TOT, PROF_LOST);
        let mut seen_facts = [false; PROF_N];
        let mut line_text = 0;
        while line_text < 16 {
            let mut best = PROF_N;
            let mut bestc = 0u32;
            let mut i = 0;
            while i < PROF_N {
                if !seen_facts[i] && PROF_RIP[i] != 0 && PROF_CNT[i] > bestc {
                    bestc = PROF_CNT[i];
                    best = i;
                }
                i += 1;
            }
            if best == PROF_N {
                break;
            }
            seen_facts[best] = true;
            crate::ser!("|  prof rip=0x{:x} n={} if0={}\r\n", PROF_RIP[best], PROF_CNT[best], PROF_IF0[best]);
            line_text += 1;
        }
        let b = PSTK_BASE;
        let rva = |a: u64| if b != 0 && a >= b && a < b + 0x100_0000 { a - b } else { a };
        crate::ser!("| profiler-stack: {} captured (ring {}), base=0x{:x}\r\n", PSTK_TOT, PSTK_N, b);
        let mut s = 0;
        while s < PSTK_N {
            if PSTK_RIP[s] != 0 {
                let r = PSTK_REG[s];
                crate::ser!("| pstk[{}] rip=0x{:x} rva=0x{:x} r8=0x{:x} rbx=0x{:x} rsi=0x{:x} r12=0x{:x} r13=0x{:x} r15=0x{:x}\r\n",
                    s, PSTK_RIP[s], rva(PSTK_RIP[s]), r[0], r[1], r[2], r[3], r[4], r[5]);
                if is_from_l2 {
                    let rate = read_l2_u64(r[4] + 0xc0).unwrap_or(0);
                    let d8 = read_l2_u64(r[4] + 0xd8).unwrap_or(0);
                    crate::ser!("|   timer rate=0x{:x} [r13+0xd8]=0x{:x} (target-r8=rbx-r8=0x{:x})\r\n",
                        rate, d8, r[1].wrapping_sub(r[0]));
                    let rr = read_l2_u64(r[4] + 0x70).unwrap_or(0);
                    let fl = read_l2_u64(r[4] + 0xe0).unwrap_or(0);
                    crate::ser!("|   a1 read=0x{:x} rva=0x{:x} flags=0x{:x}\r\n", rr, rva(rr), fl);
                }
                let mut i = 0;
                while i < PSTK_D {
                    let v = PSTK_STACK[s][i];
                    if v >= 0xFFFF_8000_0000_0000 {
                        crate::ser!("|   stack[+0x{:x}]=0x{:x} rva=0x{:x}\r\n", i * 8, v, rva(v));
                    }
                    i += 1;
                }
            }
            s += 1;
        }
        let pm1: u32;
        asm!("in eax, dx", in("dx") 0x1808u16, out("eax") pm1, options(nomem, nostack, preserves_flags));
        let t0 = rdtsc();
        while rdtsc().wrapping_sub(t0) < 3_000_000 {}
        let pm2: u32;
        asm!("in eax, dx", in("dx") 0x1808u16, out("eax") pm2, options(nomem, nostack, preserves_flags));
        crate::ser!("| PM(0x1808) L0: 0x{:x} -> 0x{:x} delta={} (expected ~3579 in ~1ms)\r\n",
            pm1 & 0xFFFFFF, pm2 & 0xFFFFFF, pm2.wrapping_sub(pm1) & 0xFFFFFF);
        let tsc_per_pm = (TSC_HZ / 3_579_545).max(1);
        let n49 = if TOT as usize >= STALL_N { STALL_N } else { STALL_W };
        crate::ser!("| stall: {} samples in HalpTimerStallExecutionProcessor (ring {}):\r\n", TOT, STALL_N);
        let mut k = 0usize;
        let mut prev: (u64, u32, u64) = (0, 0, 0);
        while k < n49 {
            let idx = if TOT as usize >= STALL_N { (STALL_W + k) % STALL_N } else { k };
            let (t, pm, rsi, r8) = (TSC[idx], PM[idx], RSI[idx], R8[idx]);
            if k > 0 {
                let dt = t.wrapping_sub(prev.0);
                let dpm = pm.wrapping_sub(prev.1) & 0xFF_FFFF;
                let drsi = rsi.wrapping_sub(prev.2) & 0xFF_FFFF;
                let expected = dt / tsc_per_pm;
                crate::ser!("|   d_tsc={} d_pm_real={} d_rsi_L2={} (expected pm ~{})\r\n", dt, dpm, drsi, expected);
            }
            crate::ser!("|  stall[{}] tsc=0x{:x} pm=0x{:x} rsi=0x{:x} r8=0x{:x} elapsed_rsi-r8=0x{:x}\r\n",
                k, t, pm, rsi, r8, rsi.wrapping_sub(r8) & 0xFF_FFFF);
            prev = (t, pm, rsi);
            k += 1;
        }
        let pin_c = unsafe { vmread(C_PINBASED) };
        let pt_c = unsafe { vmread(C_PREEMPT_TIMER) };
        crate::ser!("| sampler: TICK_L2={} ticks_seen={} merge={} pin=0x{:x} bit6_preempt={} C_PREEMPT_TIMER=0x{:x}\r\n",
            TICK_L2, tick, n.merge_n, pin_c, (pin_c >> 6) & 1, pt_c);
        if is_from_l2 {
            let kb = if PSTK_BASE != 0 { PSTK_BASE } else { unsafe { base_kernel(vmread(G_RIP)) } };
                KBASE = kb;
                crate::ser!("| ntoskrnl base=0x{:x}\r\n", kb);
            if kb != 0 {
                let mz = unsafe { read_l2_u64(kb) }.unwrap_or(0);
                crate::ser!("| pagewalk self-test: [base]&0xffff=0x{:x} (expected 0x5a4d = 'MZ')\r\n", mz & 0xFFFF);
                let q1 = unsafe { read_l2_u64(kb + Q_VPSTART_EN) }.unwrap_or(0);
                let q2 = unsafe { read_l2_u64(kb + Q_START_VP) }.unwrap_or(0);
                let sb = unsafe { read_l2_u64(kb + Q_STARTUP_BLOCK) }.unwrap_or(0);
                crate::ser!("| AP path: HalpHvVpStartEnabled_q[rva 0x{:x}]=0x{:x} -> {}\r\n",
                    Q_VPSTART_EN, q1,
                    if q1 != 0 { "Hyper-V path: patched indirect call" } else { "classic APIC path (controller callback)" });
                crate::ser!("| AP path: HalpHvStartVirtualProcessor_q[rva 0x{:x}]=0x{:x} -> {}\r\n",
                    Q_START_VP, q2,
                    if q2 != 0 { "indirect call: does NOT write MSR 0x40000074" } else { "would write MSR 0x40000074 (VP start)" });
                if !plausible(q1) || !plausible(q2) {
                    crate::ser!("| WARNING: implausible value, the RVA does not belong to this ntoskrnl\r\n");
                }
                crate::ser!("| startup block[rva 0x{:x}]=0x{:x}{}\r\n", Q_STARTUP_BLOCK, sb,
                    if plausible(sb) { "" } else { " NOT plausible: RVA to be reviewed" });
                if sb != 0 && plausible(sb) {
                    let flag = unsafe { read_l2_u64(sb + 4) }.unwrap_or(0) & 0xFF;
                    crate::ser!("| startup flag[+4]=0x{:x} -> {}\r\n", flag,
                        if flag == 0 { "the processor NEVER showed up: endless wait confirmed" } else { "the processor showed up" });
                }
                if LAST_VMCALL_RIP != 0 {
                    crate::ser!("| hypercall: {} L2 VMCALLs, last rip=0x{:x} bytes:", VMCALL_N, LAST_VMCALL_RIP);
                    let mut i = 0u64;
                    while i < 64 {
                        let b = unsafe { read_l2_u8(LAST_VMCALL_RIP + i) }.unwrap_or(0xEE);
                        crate::ser!(" {:02x}", b);
                        i += 1;
                    }
                    crate::ser!("\r\n");
                    let m = if NV < HYPERCALL_N { NV } else { HYPERCALL_N };
                    crate::ser!("| first {} VMCALLs: n rax rcx rdx r8 r9\r\n", m);
                    let mut k = 0;
                    while k < m {
                        let r = unsafe { REG[k] };
                        crate::ser!("|  vmcall[{}] 0x{:x} 0x{:x} 0x{:x} 0x{:x} 0x{:x}\r\n",
                            k, r[0], r[1], r[2], r[3], r[4]);
                        k += 1;
                    }
                    for (label_name, h) in [("RAX", 0usize), ("RCX", 1), ("RDX", 2)] {
                        crate::ser!("| histogram {} (low value : count):", label_name);
                        let mut v = 0usize;
                        let mut lines = 0;
                        while v < 256 {
                            let c = unsafe {
                                match h { 0 => HA[v], 1 => HC[v], _ => HD[v] }
                            };
                            if c != 0 {
                                crate::ser!(" {:02x}:{}", v, c);
                                lines += 1;
                                if lines >= 12 { crate::ser!(" ..."); break; }
                            }
                            v += 1;
                        }
                        crate::ser!("\r\n");
                    }
                } else {
                    crate::ser!("| hypercall: no L2 VMCALL recorded\r\n");
                }
            }
        } else {
            crate::ser!("| vmcs02 not current at the sample, L2 variables NOT read\r\n");
        }
        crate::ser!("| L2 ICR: {} writes of 0x830 from L2; modes:", L2ICR_TOT);
        let mut mi = 0usize;
        while mi < 8 {
            let c = unsafe { MODES[mi] };
            if c != 0 {
                crate::ser!(" {}={}", l2icr_mode(mi as u64), c);
            }
            mi += 1;
        }
        crate::ser!("\r\n");
        let n55 = if L2ICR_TOT as usize >= L2ICR_N { L2ICR_N } else { L2ICR_W };
        let mut k55 = 0usize;
        let mut prev55 = 0u64;
        while k55 < n55 {
            let idx55 = if L2ICR_TOT as usize >= L2ICR_N { (L2ICR_W + k55) % L2ICR_N } else { k55 };
            let (v, t) = unsafe { (L2ICR_V[idx55], L2ICR_T[idx55]) };
            let dt55 = if k55 > 0 { t.wrapping_sub(prev55) } else { 0 };
            crate::ser!("|  L2 ICR[{}] val=0x{:x} dest=0x{:x} mode={} vector=0x{:x} shorthand={} level={} trig={} d_tsc={}\r\n",
                k55, v, v >> 32, l2icr_mode((v >> 8) & 7), v & 0xFF, (v >> 18) & 3, (v >> 14) & 1, (v >> 15) & 1, dt55);
            prev55 = t;
            k55 += 1;
        }
        if L2ICR_TOT == 0 {
            crate::ser!("| L2 ICR: no trapped write of 0x830 (did the bitmap bit take effect?)\r\n");
        }
        crate::ser!("| MSR bitmap: written_in_vmcs02=0x{:x} L1=0x{:x} our_private=0x{:x}\r\n", MB02, MB12, PRIV);
        let pc56 = unsafe { vmread(C_PROCBASED) };
        crate::ser!("| PROC=0x{:x} use_msr_bitmap={}\r\n", pc56, (pc56 & PROC_USE_MSR_BITMAP != 0) as u8);
        crate::ser!("| StartVirtualProcessor (0x0099): RDX={} RCX={} RAX={} of {} VMCALLs\r\n",
            unsafe { STARTVP_099_RDX }, unsafe { STARTVP_099_RCX }, unsafe { STARTVP_099_RAX }, unsafe { VMCALL_N });
        crate::ser!("| video: fb_on={} base=0x{:x} stride={} panel x0={} y0={} cell={} lines={}\r\n",
            n.fb_on as u8, n.fb_base, n.fb_stride, FB_X0, FB_Y0, FB_CELL, FB_ROWS);
        if n.fb_on && n.fb_base != 0 && n.fb_stride > 0 && n.fb_stride <= 8192 {
            let mut y59 = 8u64;
            while y59 < 48 {
                let mut x59 = 8u64;
                while x59 < 168 {
                    unsafe { fb_px(n, x59, y59, 0xFFFF_00FF) };
                    x59 += 1;
                }
                y59 += 1;
            }
            crate::ser!("| video: 160x40 test rectangle painted at (8,8) (magenta)\r\n");
        } else {
            crate::ser!("| video: invalid geometry or panel off, no rectangle painted\r\n");
        }
        let ilo2 = unsafe { read_l2_u64(KUSD + 0x8).unwrap_or(0) & 0xFFFF_FFFF };
        let ihi2 = unsafe { read_l2_u64(KUSD + 0xC).unwrap_or(0) & 0xFFFF_FFFF };
        let tlo2 = unsafe { read_l2_u64(KUSD + 0x320).unwrap_or(0) & 0xFFFF_FFFF };
        let thi2 = unsafe { read_l2_u64(KUSD + 0x324).unwrap_or(0) & 0xFFFF_FFFF };
                crate::ser!("| saved L2 CR3=0x{:x} EPTP=0x{:x} saves={}\r\n",
            unsafe { CR3_L2 }, unsafe { EPTP_L2 }, unsafe { SAVED });
        crate::ser!("| CR3 histogram:");
        let mut q72 = 0usize;
        while q72 < 8 {
            if unsafe { CR3[q72] } != 0 {
                crate::ser!(" 0x{:x}:{}", unsafe { CR3[q72] }, unsafe { CR3N[q72] });
            }
            q72 += 1;
        }
        crate::ser!("\r\n");
        crate::ser!("| VTL: exits seen in VTL0 (KUSER_SHARED_DATA mapped)={} in VTL1={}\r\n",
            unsafe { VTL0 }, unsafe { VTL1 });
        crate::ser!("| EPT translation: {} succeeded, {} failed (in the L2 pagewalk)\r\n",
            unsafe { EPT_OK }, unsafe { EPT_MISS });
        crate::ser!("| t1 InterruptTime=0x{:08x}{:08x} Tick=0x{:08x}{:08x} rip=0x{:x} IF={} PROC2rec=0x{:x}\r\n",
            unsafe { S1[1] }, unsafe { S1[0] }, unsafe { S1[3] }, unsafe { S1[2] },
            unsafe { RIP1 }, (unsafe { RFL1 } >> 9) & 1, unsafe { PROC1 });
        crate::ser!("| t2 InterruptTime=0x{:08x}{:08x} Tick=0x{:08x}{:08x} rip=0x{:x} IF={} PROC=0x{:x}\r\n",
            ihi2, ilo2, thi2, tlo2, unsafe { vmread(G_RIP) }, (unsafe { vmread(G_RFLAGS) } >> 9) & 1,
            unsafe { vmread(C_PROCBASED) });
        crate::ser!("| delta InterruptTime={} Tick={} (in 1/32 of a second if not 0)\r\n",
            (ilo2 as u64).wrapping_sub(unsafe { S1[0] }),
            (tlo2 as u64).wrapping_sub(unsafe { S1[2] }));
        crate::ser!("| proc_based bit2 INTR_WINDOW = {} (vmcs02; the merge derives it from L1)\r\n",
            (unsafe { vmread(C_PROCBASED) } & 4 != 0) as u8);
        crate::ser!("| injections into L2: {} total; STIMER0 (0x400000b1) written by L2: {} times\r\n", unsafe { INJ }, unsafe { STIMER });
        let mut v65 = 0usize;
        let mut r65 = 0;
        crate::ser!("| injected vectors:");
        while v65 < 256 {
            let c65 = unsafe { INJ_VEC[v65] };
            if c65 != 0 { crate::ser!(" 0x{:x}:{}", v65, c65); r65 += 1; if r65 >= 10 { break; } }
            v65 += 1;
        }
        if r65 == 0 { crate::ser!(" none"); }
        crate::ser!("\r\n");
        let b62 = unsafe { PSTK_BASE };
        if b62 != 0 {
            let knp = unsafe { read_l2_u64(b62 + 0xfc6a80) }.unwrap_or(0) & 0xFFFF_FFFF;
            let cap = unsafe { read_l2_u64(b62 + 0xe10208) }.unwrap_or(0) & 0xFFFF_FFFF;
            let sta = unsafe { read_l2_u64(b62 + 0xe0a774) }.unwrap_or(0) & 0xFFFF_FFFF;
            crate::ser!("| processors: KeNumberProcessors={} ProcessorCap={} ProcessorsStarted={} base=0x{:x}\r\n",
                knp, cap, sta, b62);
        } else {
            crate::ser!("| ntoskrnl base not known, counts not read\r\n");
        }
        let w60 = (unsafe { PSTK_W } + PSTK_N - 1) % PSTK_N;
        let b60 = unsafe { PSTK_BASE };
        crate::ser!("| msr_wr_L1={} PSTK_TOT={} rip=0x{:x} rsp=0x{:x} base=0x{:x}\r\n",
            n.msr_wr, unsafe { PSTK_TOT },
            unsafe { PSTK_RIP[w60] }, unsafe { PSTK_RSP[w60] }, b60);
        if unsafe { PSTK_TOT } == 0 {
            crate::ser!("| no stack captured, the sampler never saw a stop\r\n");
        }
        let mut i60 = 0usize;
        let mut n60 = 0usize;
        while i60 < PSTK_D {
            let q60 = unsafe { PSTK_STACK[w60][i60] };
            if q60 != 0 {
                crate::ser!("|  stack[{}]=0x{:x}", i60, q60);
                if b60 != 0 && q60 > b60 && q60.wrapping_sub(b60) < 0x2000000 {
                    crate::ser!("  ~nt+0x{:x}", q60.wrapping_sub(b60));
                }
                crate::ser!("\r\n");
                n60 += 1;
                if n60 >= 24 {
                    break;
                }
            }
            i60 += 1;
        }
        crate::ser!("| L1 ICR: {} writes of 0x830; modes:", unsafe { L1_N });
        let mut m58 = 0usize;
        while m58 < 8 {
            let c = unsafe { L1_MODES[m58] };
            if c != 0 { crate::ser!(" {}={}", l2icr_mode(m58 as u64), c); }
            m58 += 1;
        }
        crate::ser!("\r\n");
        let n58 = if unsafe { L1_N } as usize >= L1ICR_N { L1ICR_N } else { unsafe { L1_W } };
        let mut k58 = 0usize;
        let mut p58 = 0u64;
        while k58 < n58 {
            let i58 = if unsafe { L1_N } as usize >= L1ICR_N { (unsafe { L1_W } + k58) % L1ICR_N } else { k58 };
            let (v58, t58) = unsafe { (L1_V[i58], L1_T[i58]) };
            let dt58 = if k58 > 0 { t58.wrapping_sub(p58) } else { 0 };
            crate::ser!("|  L1 ICR[{}] val=0x{:x} dest=0x{:x} mode={} vector=0x{:x} shorthand={} d_tsc={}\r\n",
                k58, v58, v58 >> 32, l2icr_mode((v58 >> 8) & 7), v58 & 0xFF, (v58 >> 18) & 3, dt58);
            p58 = t58;
            k58 += 1;
        }
        if unsafe { L1_N } == 0 {
            crate::ser!("| L1 ICR: no write of 0x830 from L1 (the vmcs01 bit did not take effect, or hvix64 does not write the ICR)\r\n");
        }
        crate::ser!("| high byte of the 16 bits (codes >= 0x100) - RDX:");        let mut h57 = 0usize;
        let mut r57 = 0;
        while h57 < 256 {
            let c = unsafe { HD_RDX[h57] };
            if c != 0 { crate::ser!(" {:02x}:{}", h57, c); r57 += 1; if r57 >= 8 { crate::ser!(" ..."); break; } }
            h57 += 1;
        }
        crate::ser!(" - RCX:");
        let mut h58 = 0usize;
        let mut r58 = 0;
        while h58 < 256 {
            let c = unsafe { HD_RCX[h58] };
            if c != 0 { crate::ser!(" {:02x}:{}", h58, c); r58 += 1; if r58 >= 8 { crate::ser!(" ..."); break; } }
            h58 += 1;
        }
        crate::ser!("\r\n");
        if MB02 != 0 {
            let b830 = unsafe { ptr::read_volatile((MB02 + ICR_OFF as u64) as *const u8) };
            let beoi = unsafe { ptr::read_volatile((MB02 + EOI_OFF as u64) as *const u8) };
            crate::ser!("| byte[+0x906]=0x{:x} (bit0 enables 0x830) byte[+0x901]=0x{:x} (bit3 enables 0x80B)\r\n", b830, beoi);
        }
        crate::ser!("| positive control: {} writes of 0x80B (EOI) against {} of 0x830 (ICR)\r\n", unsafe { EOI_N }, unsafe { L2ICR_TOT });
    }
    unsafe {
        CHAIN_N += 1;
        SAMPLE_BASE = None;
        COST_0 = None;
    }
}

unsafe fn reflect(n: &mut Nested, s: *mut u64) {
    n.nrefl = 0;
    macro_rules! h {
        ($f:expr) => {
            shadow_get(s, $f)
        };
    }
    rw(n, G_RIP, h!(H_RIP));
    rw(n, G_RSP, h!(H_RSP));
    rw(n, G_RFLAGS, RFLAGS_HOST);
    rw(n, G_CR0, h!(H_CR0) | crate::vmm::vmx_cap(IA32_VMX_CR0_FIXED0));
    rw(n, G_CR3, h!(H_CR3));
    rw(n, G_CR4, h!(H_CR4) | crate::vmm::vmx_cap(IA32_VMX_CR4_FIXED0));
    let dr0 = unsafe { pc(n) };
    let dr7 = if !dr0.is_null() && unsafe { (*dr0).dr0_state } == 1 { 0x40F } else { 0x400 };
    rw(n, G_DR7, dr7);
    rw(n, G_ES_SEL, h!(H_ES_SEL));
    rw(n, G_CS_SEL, h!(H_CS_SEL));
    rw(n, G_SS_SEL, h!(H_SS_SEL));
    rw(n, G_DS_SEL, h!(H_DS_SEL));
    rw(n, G_FS_SEL, h!(H_FS_SEL));
    rw(n, G_GS_SEL, h!(H_GS_SEL));
    rw(n, G_ES_BASE, 0);
    rw(n, G_CS_BASE, 0);
    rw(n, G_SS_BASE, 0);
    rw(n, G_DS_BASE, 0);
    rw(n, G_FS_BASE, h!(H_FS_BASE));
    rw(n, G_GS_BASE, h!(H_GS_BASE));
    rw(n, G_ES_LIMIT, 0xFFFF);
    rw(n, G_CS_LIMIT, 0xFFFF);
    rw(n, G_SS_LIMIT, 0xFFFF);
    rw(n, G_DS_LIMIT, 0xFFFF);
    rw(n, G_FS_LIMIT, 0xFFFF);
    rw(n, G_GS_LIMIT, 0xFFFF);
    rw(n, G_LDTR_SEL, 0);
    rw(n, G_LDTR_BASE, 0);
    rw(n, G_LDTR_LIMIT, 0xFFFF);
    rw(n, G_LDTR_AR, AR_UNUSABLE);
    rw(n, G_TR_SEL, h!(H_TR_SEL));
    rw(n, G_TR_BASE, h!(H_TR_BASE));
    rw(n, G_TR_LIMIT, 0x67);
    rw(n, G_TR_AR, AR_TSS_BUSY);
    rw(n, G_GDTR_BASE, h!(H_GDTR_BASE));
    rw(n, G_GDTR_LIMIT, 0xFFFF);
    rw(n, G_IDTR_BASE, h!(H_IDTR_BASE));
    rw(n, G_IDTR_LIMIT, 0xFFFF);
    rw(n, G_ES_AR, AR_DATA);
    rw(n, G_CS_AR, AR_CODE64);
    rw(n, G_SS_AR, AR_DATA);
    rw(n, G_DS_AR, AR_DATA);
    rw(n, G_FS_AR, AR_DATA);
    rw(n, G_GS_AR, AR_DATA);
    rw(n, G_ACTIVITY, 0);
    rw(n, G_INTERRUPTIBILITY, 0);
    rw(n, G_PENDING_DBG, 0);
    rw(n, G_SYSENTER_CS, h!(H_SYSENTER_CS));
    rw(n, G_SYSENTER_ESP, h!(H_SYSENTER_ESP));
    rw(n, G_SYSENTER_EIP, h!(H_SYSENTER_EIP));
    if !LEAN {
        unsafe { reflect_reflect(n, s) };
    }
}

unsafe fn rw(n: &mut Nested, f: u32, v: u64) {
    if (n.nrefl as usize) < REFL_MAX {
        let old = unsafe { vmread(f) };
        // L1 comes back to the same host state it left with, so most fields already match.
        if LEAN && old == v {
            return;
        }
        n.refl_f[n.nrefl as usize] = f;
        n.refl_v[n.nrefl as usize] = old;
        n.nrefl += 1;
    }
    unsafe { vmwrite(f, v) };
}

pub unsafe extern "sysv64" fn reflect_failed(n: *mut Nested) -> u64 {
    if n.is_null() {
        return 3;
    }
    let n = unsafe { &mut *n };
    let p = unsafe { pc(n as *mut Nested) };
    if !p.is_null() {
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*p).l0_rsn), 0xFFFF | (1u64 << 32));
            ptr::write_volatile(ptr::addr_of_mut!((*p).watch_l0), watch_tsc());
        }
    }
    let code = unsafe { vmread(F_VM_INSTR_ERROR) };
    n.refl_fail = code;
    unsafe { restore(n) };
    fail_valid(n, (code & 0xFFFF) as u32);
    unsafe { advance_l1_rip(n) };
    unsafe { fb_flag(n, FBF_REFL_FAIL) };
    unsafe {
        crate::journal::push(n.journal, crate::journal::code::ENG_REFLECT_FAILED, code);
    }
    if n.armed {
        unsafe { fail_fast(n, crate::cmos::EV_REFLECT, code as u16) }
    }
    unsafe { watch_exits(p) };
    3
}

unsafe fn restore(n: &mut Nested) {
    let mut i = n.nrefl as usize;
    while i > 0 {
        i -= 1;
        unsafe { vmwrite(n.refl_f[i], n.refl_v[i]) };
    }
    n.nrefl = 0;
}

unsafe fn i_vmxon(pa: u64) -> u64 {
    let rf: u64;
    unsafe { asm!("vmxon [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmptrld(pa: u64) -> u64 {
    let rf: u64;
    unsafe { asm!("vmptrld [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmclear(pa: u64) -> u64 {
    let rf: u64;
    unsafe { asm!("vmclear [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmptrst(out: &mut u64) -> u64 {
    let rf: u64;
    unsafe { asm!("vmptrst [{0}]", "pushfq", "pop {1}", in(reg) out, out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmxoff() -> u64 {
    let rf: u64;
    unsafe { asm!("vmxoff", "pushfq", "pop {0}", out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmresume() -> u64 {
    let rf: u64;
    unsafe { asm!("vmresume", "pushfq", "pop {0}", out(reg) rf, options(nostack)) };
    rf
}
unsafe fn i_vmwrite(f: u64, v: u64) -> u64 {
    let rf: u64;
    unsafe {
        asm!("vmwrite {0}, {1}", "pushfq", "pop {2}",
             in(reg) f, in(reg) v, out(reg) rf, options(nostack, nomem));
    }
    rf
}
unsafe fn i_vmread(f: u64) -> (u64, u64) {
    let v: u64;
    let rf: u64;
    unsafe {
        asm!("vmread {0}, {1}", "pushfq", "pop {2}",
             out(reg) v, in(reg) f, out(reg) rf, options(nostack, nomem));
    }
    (v, rf)
}

fn op_ok(rf: u64) -> bool {
    rf & 0x41 == 0
}
fn op_failvalid(rf: u64) -> bool {
    rf & 1 == 0 && rf & 0x40 != 0
}
fn op_failinvalid(rf: u64) -> bool {
    rf & 1 != 0
}

const MAX_FAILS: usize = 24;
const FAIL_PAUSE_SECS: u64 = 30;
const OK_PAUSE_SECS: u64 = 5;
const PAUSE_SECS: u64 = 30;

fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

fn pause_secs(s: u64) {
    let cycles = s.saturating_mul(3_500_000_000);
    let t0 = rdtsc();
    while rdtsc().wrapping_sub(t0) < cycles {
        core::hint::spin_loop();
    }
}

struct Report {
    pass: u32,
    fail: u32,
    failed: [&'static str; MAX_FAILS],
    nfailed: usize,
    seq: u32,
}

impl Report {
    fn new() -> Self {
        Self { pass: 0, fail: 0, failed: [""; MAX_FAILS], nfailed: 0, seq: 0 }
    }

    fn check(&mut self, what: &'static str, cond: bool) {
        if cond {
            self.pass += 1;
        } else {
            self.fail += 1;
            if self.nfailed < MAX_FAILS {
                self.failed[self.nfailed] = what;
                self.nfailed += 1;
            }
        }
        self.seq += 1;
    }
}

pub unsafe fn selftest(bs: &BootServices, n: *mut Nested) -> bool {
    let mut r = Report::new();
    if !n.is_null() {
        unsafe {
            crate::journal::push((*n).journal, crate::journal::code::ST_START, 1);
        }
    }
    let mut txt = alloc::string::String::new();
    log::info!("nested: self-test N1 (thinhv acts as L1)");

    let (vmxon_pa, vmcs_pa, bad_pa) = match unsafe { alloc3(bs) } {
        Some(t) => t,
        None => {
            log::error!("nested: test page allocation failed");
            pause_secs(PAUSE_SECS);
            return false;
        }
    };
    let rev = (unsafe { rdmsr(IA32_VMX_BASIC) } as u32) & 0x7FFF_FFFF;
    unsafe {
        ptr::write_volatile(vmxon_pa as *mut u32, rev);
        ptr::write_volatile(vmcs_pa as *mut u32, rev);
        ptr::write_volatile(bad_pa as *mut u32, rev ^ 0x0BAD_F00D);
    }
    log::info!("nested: rev_id=0x{:X} vmxon=0x{:X} vmcs=0x{:X}", rev, vmxon_pa, vmcs_pa);

    let rf = unsafe { i_vmxon(vmxon_pa) };

    r.check("vmxon", op_ok(rf));
    if !op_ok(rf) {
        log::error!("nested: vmxon rf=0x{:X}: stopping here", rf);
        pause_secs(PAUSE_SECS);
        return false;
    }

    let rf = unsafe { i_vmptrld(vmcs_pa + 0x100) };
    r.check("misaligned vmptrld -> failValid", op_failvalid(rf));

    let rf = unsafe { i_vmptrld(bad_pa) };
    r.check("vmptrld with wrong rev_id -> failValid", op_failvalid(rf));

    let rf = unsafe { i_vmptrld(vmcs_pa) };
    r.check("vmptrld", op_ok(rf));

    let rf = unsafe { i_vmwrite(0x681E, 0x1122_3344_5566_7788) };
    r.check("vmwrite GUEST_RIP", op_ok(rf));
    let (v, rf) = unsafe { i_vmread(0x681E) };
    r.check("vmread GUEST_RIP round-trip", op_ok(rf) && v == 0x1122_3344_5566_7788);

    let rf = unsafe { i_vmwrite(0x0800, 0xFFFF_FFFF_0000_1234) };
    r.check("vmwrite 16-bit field", op_ok(rf));
    let (v, rf) = unsafe { i_vmread(0x0800) };
    r.check("vmread 16-bit masked to 0x1234", op_ok(rf) && v == 0x1234);

    let rf = unsafe { i_vmwrite(0x4002, 0xFFFF_FFFF_0000_0004) };
    r.check("vmwrite 32-bit field", op_ok(rf));
    let (v, rf) = unsafe { i_vmread(0x4002) };
    r.check("vmread 32-bit masked to 0x4", op_ok(rf) && v == 0x4);

    let rf = unsafe { i_vmwrite(0x4402, 1) };
    r.check("vmwrite read-only -> failValid", op_failvalid(rf));
    let (_, rf) = unsafe { i_vmread(0xFFF) };
    r.check("vmread invalid encoding -> failValid", op_failvalid(rf));

    let mut cur: u64 = 0;
    let rf = unsafe { i_vmptrst(&mut cur) };
    r.check("vmptrst returns the current vmcs", op_ok(rf) && cur == vmcs_pa);

    let rf = unsafe { i_vmclear(vmcs_pa) };
    r.check("vmclear", op_ok(rf));
    let mut cur2: u64 = 0;
    let rf = unsafe { i_vmptrst(&mut cur2) };
    r.check("no current VMCS after vmclear", op_ok(rf) && cur2 == u64::MAX);

    let rf = unsafe { i_vmwrite(0x681E, 1) };
    r.check("vmwrite without current VMCS -> failInvalid", op_failinvalid(rf));
    let rf = unsafe { i_vmptrld(vmcs_pa) };
    r.check("vmptrld after vmclear", op_ok(rf));

    let rf = unsafe { i_vmresume() };
    r.check("vmresume on a non-launched VMCS -> failValid", op_failvalid(rf));

    let rf = unsafe { i_vmxoff() };
    r.check("vmxoff", op_ok(rf));
    unsafe { crate::vmm::stage_no(bs, n, 1) };

    let fc = unsafe { rdmsr(IA32_FEATURE_CONTROL) };
    r.check(
        "msr: 0x3A locked and VMXON outside SMX",
        fc & 1 != 0 && fc & (1 << 2) != 0 && fc & (1 << 1) == 0,
    );
    let c2 = unsafe { rdmsr(IA32_VMX_PROCBASED_CTLS2) };
    let c2lo = c2 & 0xFFFF_FFFF;
    let c2hi = (c2 >> 32) & 0xFFFF_FFFF;
    r.check(
        "msr: 0x48B without contradictory forced bits",
        c2lo & !c2hi == 0,
    );
    let cp = unsafe { rdmsr(IA32_VMX_PROCBASED_CTLS) };
    let required = PROC_TPR_SHADOW | PROC_USE_IO_BITMAPS;
    r.check(
        "msr: 0x482 exposes TPR shadow and I/O bitmap",
        (cp >> 32) & required == required,
    );
    let tproc = unsafe { rdmsr(IA32_VMX_TRUE_PROCBASED_CTLS) };
    r.check(
        "msr: 0x48E exposes TPR shadow and I/O bitmap",
        (tproc >> 32) & required == required,
    );
    let coherent = |v: u64| -> bool {
        let lo = v & 0xFFFF_FFFF;
        let hi = (v >> 32) & 0xFFFF_FFFF;
        lo & !hi == 0
    };
    let v482 = unsafe { rdmsr(IA32_VMX_PROCBASED_CTLS) };
    let v48b = unsafe { rdmsr(IA32_VMX_PROCBASED_CTLS2) };
    r.check("msr: 0x482 consistent (forced within allowed)", coherent(v482));
    r.check("msr: 0x48B consistent (forced within allowed)", coherent(v48b));
    r.check("msr: 0x48E consistent (forced within allowed)", coherent(tproc));
    let vmf = unsafe { rdmsr(IA32_VMX_VMFUNC_CAP) };
    r.check("msr: 0x491 is zero (VMFUNC not offered)", vmf == 0);
    r.check("msr: 0x48B does not offer VMFUNC", (c2 >> 32) & (1 << 13) == 0);
    if !n.is_null() {
        r.check("msr: reads emulated by the engine", unsafe { (*n).msr_rd } >= 4);
    unsafe { crate::vmm::stage_no(bs, n, 2) };
    }

    txt.push_str("thinhv nested self-test N1+N2\r\n");
    {
        let mut s = alloc::string::String::from("msr capabilities (seen by L1):");
        let mut idx = 0x480u32;
        while idx <= 0x491 {
            s.push_str(&alloc::format!(" {:03X}=0x{:X}", idx, unsafe { rdmsr(idx) }));
            idx += 1;
        }
        s.push_str("\r\n");
        txt.push_str(&s);
    }
    let n1_pass = r.pass;
    let n1_total = r.pass + r.fail;
    txt.push_str(&alloc::format!(
        "msr seen by L1: 0x3A=0x{:X} 0x482=0x{:X} 0x48B=0x{:X} 0x491=0x{:X}\r\n",
        fc, cp, c2, vmf
    ));
    {
        let mut s = alloc::string::String::from("gate: native against presented:");
        let pairs: [(u32, u64); 5] = [
            (0x3A, fc),
            (0x482, cp),
            (0x48B, c2),
            (0x48E, tproc),
            (0x491, vmf),
        ];
        let mut k = 0usize;
        while k < pairs.len() {
            let (idx, presented) = pairs[k];
            let mut native_val = 0u64;
            let mut is_seen = false;
            if !n.is_null() {
                let jj = unsafe { (*n).journal };
                let tot = unsafe { crate::journal::entries(jj) } as usize;
                let mut i = 0usize;
                while i + 1 < tot {
                    if let Some((c1, a1)) = unsafe { crate::journal::entry_at(jj, i) } {
                        if let Some((c2v, a2)) = unsafe { crate::journal::entry_at(jj, i + 1) } {
                            if c1 == crate::journal::code::NATIVE
                                && c2v == crate::journal::code::NATIVE
                                && a1 as u32 == idx
                            {
                                native_val = a2;
                                is_seen = true;
                                break;
                            }
                        }
                    }
                    i += 1;
                }
            }
            s.push_str(&alloc::format!(
                " 0x{:03X} native=0x{:X} presented=0x{:X}{}",
                idx,
                native_val,
                presented,
                if is_seen && native_val == presented { "" } else { " (MASKED)" }
            ));
            k += 1;
        }
        s.push_str("\r\n");
        txt.push_str(&s);
    }
    {
        let outcome = crate::gate::verdict(&crate::vmm::cap_msr_read);
        let field_enc = crate::gate::field_rejected(&outcome);
        match &outcome {
            crate::gate::Outcome::Passes => txt.push_str(
                "gate: PASS - L1 can take the VBS/Hyper-V path (offer derived from support)\r\n",
            ),
            crate::gate::Outcome::Pair { field_enc, missing, force } => txt.push_str(&alloc::format!(
                "gate: FAIL on 0x{:03X} (missing permission 0x{:X}, forced obligation 0x{:X}) - L1 will not try VBS\r\n",
                field_enc, missing, force
            )),
            crate::gate::Outcome::Single { msr, bit } => txt.push_str(&alloc::format!(
                "gate: FAIL on single test 0x{:03X} (bit 0x{:X})\r\n",
                msr, bit
            )),
            crate::gate::Outcome::Basic { revision, memtype } => txt.push_str(&alloc::format!(
                "gate: FAIL on 0x480 (revision 0x{:X}, memory type {})\r\n",
                revision, memtype
            )),
        }
        if !n.is_null() {
            unsafe {
                crate::journal::push(
                    (*n).journal,
                    crate::journal::code::GATE,
                    ((outcome.passes() as u64) << 32) | field_enc as u64,
                );
            }
        }
        r.check("gate: verdict consistent with the offer", outcome.passes());
    unsafe { crate::vmm::stage_no(bs, n, 3) };
        {
            unsafe { crate::vmm::stage_no(bs, n, 4) };
            let (viol, nv) = crate::gate::list(&crate::vmm::cap_msr_read);
            unsafe { crate::vmm::stage_no(bs, n, 5) };
            txt.push_str(&alloc::format!(
                "gate: requirements not met: {}\r\n",
                nv
            ));
            let mut k = 0usize;
            while k < nv {
                let v = viol[k];
                let mut names = alloc::string::String::new();
                if v.msr == 0x48B {
                    let mut b = 0u32;
                    while b < 32 {
                        if v.diff & (1u64 << b) != 0 {
                            names.push_str(&alloc::format!(
                                " [{} {}]",
                                b,
                                crate::vmxdef::name_control2(b)
                            ));
                        }
                        b += 1;
                    }
                }
                txt.push_str(&alloc::format!(
                    "gate:   #{} 0x{:03X} {}: bit 0x{:X}{} (contract 0x{:X}, seen 0x{:X})\r\n",
                    k + 1,
                    v.msr,
                    v.type_no.label_name(),
                    v.diff,
                    names,
                    v.contract,
                    v.is_seen
                ));
                if !n.is_null() {
                    unsafe {
                        crate::journal::push(
                            (*n).journal,
                            crate::journal::code::GATE_DET,
                            ((v.msr as u64) << 40)
                                | (((v.type_no as u64) & 0xFF) << 32)
                                | (v.diff & 0xFFFF_FFFF),
                        );
                    }
                }
                k += 1;
            }
            unsafe { crate::vmm::stage_no(bs, n, 6) };
            r.check(
                "gate: list consistent with the verdict",
                (nv == 0) == outcome.passes(),
            );
        }
    }
    if !n.is_null() {
        let nn = unsafe { &*n };
        unsafe { crate::vmm::stage_no(bs, n, 7) };
        txt.push_str(&alloc::format!(
            "capability: basic=0x{:X} pin=0x{:X} proc=0x{:X} proc2=0x{:X} ept_vpid=0x{:X} misc=0x{:X} true_proc=0x{:X}\r\n",
            nn.caps[0], nn.caps[1], nn.caps[2], nn.caps[3], nn.caps[6], nn.caps[5], nn.caps[4]
        ));
        txt.push_str(&alloc::format!(
            "vmcs01 controls: pin=0x{:X} proc=0x{:X} proc2=0x{:X} exit=0x{:X} entry=0x{:X} ept={}\r\n",
            nn.caps[7], nn.caps[8], nn.caps[9], nn.caps[10], nn.caps[11],
            if nn.caps[9] & PROC2_EPT != 0 { 1 } else { 0 }
        ));
        txt.push_str(&alloc::format!(
            "msr intercepted: rd={} wr={}\r\n",
            nn.msr_rd, nn.msr_wr
        ));
        {
            let mut s = alloc::string::String::from("gate msrs read:");
            let mut seen = 0u32;
            let mut any_one = true;
            if !n.is_null() {
                let jj = unsafe { (*n).journal };
                let tot = unsafe { crate::journal::entries(jj) } as usize;
                let mut k = 0usize;
                while k < tot {
                    if let Some((cod, arg)) = unsafe { crate::journal::entry_at(jj, k) } {
                        if cod == crate::journal::code::ENG_MSR {
                            let idx = arg as u32;
                            if (0x480..=0x492).contains(&idx) {
                                let bit = 1u32 << (idx - 0x480);
                                if seen & bit == 0 {
                                    seen |= bit;
                                    s.push_str(&alloc::format!(" {:03X}", idx));
                                    any_one = false;
                                }
                            }
                        }
                    }
                    k += 1;
                }
            }
            if any_one {
                s.push_str(" none");
            }
            s.push_str("\r\n");
            txt.push_str(&s);
        }
        txt.push_str(&alloc::format!(
            "trampoline: hits={} rets={} last_reason={}\r\n",
            nn.hits, nn.rets, nn.last_reason
        ));
        txt.push_str(&alloc::format!("exits recorded: {}\r\n", nn.ntrace));
        let mut i = 0usize;
        while i < (nn.ntrace as usize).min(16) {
            let tt = nn.trace[i];
            txt.push_str(&alloc::format!(
                "exit {}: reason={} info=0x{:X} qual=0x{:X} cr3=0x{:X} rflags=0x{:X}\r\n",
                i, tt[0], tt[1], tt[2], tt[3], tt[4]
            ));
            i += 1;
        }
    }

    let mut n2_ran = false;
    if r.nfailed != 0 {
        txt.push_str("N2: skipped (N1 not green)\r\n");
        log::error!("nested: N2 skipped, N1 is not green");
    } else if !unsafe { marker_present(bs, cstr16!("THINHV-N2.ON")) } {
        txt.push_str("N2: skipped (no THINHV-N2.ON marker)\r\n");
        log::info!("nested: N2 skipped, no marker");
    } else {
        let _ = unsafe { write_log(bs, cstr16!("THINHV-N2A.LOG"), "thinhv N2: bench started (before the first VM entry into L2)\r\n") };
        log::info!("nested: N2 bench, merge + first VM entry into L2");
        unsafe { n2_run(bs, n, &mut r, &mut txt) };
        n2_ran = true;
    }

    #[cfg(feature = "exit-test")]
    if r.nfailed == 0 && !n.is_null() {
        unsafe { exit_test::run(bs, &mut *n, &mut r, &mut txt) };
    }

    let total = r.pass + r.fail;
    let n2_pass = r.pass - n1_pass;
    let n2_total = total - n1_total;

    if !n.is_null() {
        let nn = unsafe { &*n };
        txt.push_str(&alloc::format!(
            "black box: fb=0x{:X} {}x{} on={} | l1 seen=0x{:X} l2 seen=0x{:X} | not emulated={} vmcalls={} | flag=0x{:X}\r\n",
            nn.fb_base, nn.fb_w, nn.fb_h,
            if nn.fb_on { 1 } else { 0 },
            nn.seen_l1, nn.seen_l2, nn.unhandled, nn.vmcalls, nn.fb_flags
        ));
        r.check("bb: no L1 exit left unemulated", nn.unhandled == 0);
        if !nn.fb_on {
            txt.push_str("black box: panel off (framebuffer not available)\r\n");
        } else if n2_ran {
            let waits = (1u64 << EXIT_CPUID) | (1u64 << EXIT_VMCALL) | (1u64 << EXIT_HLT);
            txt.push_str(&alloc::format!(
                "black box: expected from L2 0x{:X}, seen 0x{:X}\r\n",
                waits,
                nn.seen_l2 & waits
            ));
            r.check("bb: the panel saw the bench exits", nn.seen_l2 & waits == waits);
        }
    }

    if !n.is_null() {
        let nn = unsafe { &*n };
        let g = nn as *const Nested as u64;
        let (level_no, e) = unsafe { ept_descend(nn.eptp, g) };
        txt.push_str(&alloc::format!("ept: walk on 0x{:X}: level {} entry 0x{:X}\r\n", g, level_no, e));
        r.check("ept: identity walk: the box translates to itself", level_no != 0 && e & 7 == 7 && ept_leaf_pa(level_no, e, g) == g);
        let (level2, e2) = unsafe { ept_descend(nn.eptp, 1u64 << 45) };
        r.check("ept: identity walk: 1<<45 is not mapped", level2 == 4 && e2 & 7 == 0);
        let top = nn.ram_top;
        txt.push_str(&alloc::format!("ram: measured top 0x{:x} (0 = not measured)\r\n", top));
        let sz = core::mem::size_of::<Nested>();
        txt.push_str(&alloc::format!(
            "box: Nested {} bytes of 0xF00 (margin {})\r\n", sz, 0xF00 - sz));
        r.check("ram: top measured from the UEFI map", top > 0 && top < (1u64 << 46));
        unsafe {
            let c0 = pc(n);
            if !c0.is_null() {
                (*c0).cr3_l1 = 0;
                (*c0).cr3_l1n = 0;
                (*c0).cr3_k = [0; ROLE_K];
                (*c0).cr3_kn = [0; ROLE_K];
                note_cr3(n, 0x1111_1000);
                note_cr3(n, 0x2222_2000);
                note_cr3(n, 0x2222_2000);
                note_cr3(n, 0x3333_3000);
                note_cr3(n, 0x1111_1000);
                let ok = (*c0).cr3_l1 == 0x1111_1000
                    && (*c0).cr3_l1n == 2
                    && (*c0).cr3_k[0] == 0x2222_2000
                    && (*c0).cr3_kn[0] == 2
                    && (*c0).cr3_k[1] == 0x3333_3000
                    && (*c0).cr3_kn[1] == 1
                    && (*c0).cr3_k[2] == 0;
                txt.push_str(&alloc::format!(
                    "cr3: write-once per core l1=0x{:x}:{} k0=0x{:x}:{} k1=0x{:x}:{} k2=0x{:x}\r\n",
                    (*c0).cr3_l1, (*c0).cr3_l1n, (*c0).cr3_k[0], (*c0).cr3_kn[0], (*c0).cr3_k[1], (*c0).cr3_kn[1], (*c0).cr3_k[2]));
                r.check("cr3: per-core capture (write-once, kernels never overwritten)", ok);
                (*c0).cr3_l1 = 0;
                (*c0).cr3_l1n = 0;
                (*c0).cr3_k = [0; ROLE_K];
                (*c0).cr3_kn = [0; ROLE_K];
            }
        }
        if top > 0 {
            let cr3 = unsafe { read_cr3() } & !0xFFFu64;
            let gva = nn as *const Nested as u64;
            let inside = unsafe { walk(cr3, gva, top, false) };
            let su = if let Some(pa) = inside {
                pa == gva
            } else {
                false
            };
            txt.push_str(&alloc::format!(
                "walk: with cap 0x{:x}: cr3=0x{:x} gva=0x{:x} -> {}\r\n",
                top, cr3, gva,
                match inside {
                    Some(_) => if su { "to itself" } else { "elsewhere" },
                    None => "not translated",
                }));
            r.check("walk: with the real cap it translates (no false rejection)", su);
            let cap_low = if cr3 > 0x1000 { cr3 - 0x1000 } else { 0 };
            let outside = unsafe { walk(cr3, gva, cap_low, false) };
            txt.push_str(&alloc::format!(
                "walk: same walk with cap 0x{:x} (below the CR3) -> {}\r\n",
                cap_low, if outside.is_some() { "translated (CHECK OFF)" } else { "rejected" }));
            r.check("walk: a physical address beyond the RAM cap is rejected", outside.is_none());
        }
        if top > 0 {
            let cr3 = unsafe { read_cr3() } & !0xFFFu64;
            let mapped = nn as *const Nested as u64;
            let not_mapped = 0x0000_DEAD_0000_0000u64;
            let nt0 = unsafe { KBASE };
            let sk0 = unsafe { VBASE };
            unsafe { KBASE = mapped; VBASE = not_mapped; }
            let (a, pa_nt, pa_sk) = unsafe { role(cr3, top) };
            unsafe { KBASE = not_mapped; VBASE = mapped; }
            let (b, pb_nt, pb_sk) = unsafe { role(cr3, top) };
            unsafe { KBASE = nt0; VBASE = sk0; }
            txt.push_str(&alloc::format!(
                "role: with nt mapped -> vtl0={} nt={:x?} sk={:x?}; with sk mapped -> vtl0={} nt={:x?} sk={:x?}\r\n",
                a, pa_nt, pa_sk, b, pb_nt, pb_sk));
            r.check("role: the VTL role follows nt/sk and swaps when the bases swap",
                a == 1 && b == 2 && pa_nt.is_some() && pa_sk.is_none() && pb_nt.is_none() && pb_sk.is_some());
        }
        let pc_base = nn.pcpu;
        let pc_ptr = unsafe { pc(n) } as u64;
        let pc_ok = pc_base != 0
            && pc_ptr == pc_base
            && (nn.ram_top == 0 || pc_ptr < nn.ram_top)
            && unsafe { !pc(n).is_null() && (*pc(n)).idx == 0 && (*pc(n)).ctx == n };
        txt.push_str(&alloc::format!(
            "percpu: base=0x{:x} {} pages ({} bytes per core, {} cores) pc(n)=0x{:x} idx={} ctx={}\r\n",
            pc_base, PC_PAGES, core::mem::size_of::<PerCpu>(), MAX_CPU, pc_ptr,
            if pc_ptr == 0 { 0xFFFFu16 } else { unsafe { (*pc(n)).idx } },
            if unsafe { (*pc(n)).ctx } == n { "ok" } else { "DIFFERENT" }));
        r.check("percpu: pc(n) finds PerCpu 0 inside the allocated runtime page", pc_ok);
        r.check("percpu: the per-CPU page covers MAX_CPU elements", PC_PAGES * 0x1000 >= MAX_CPU * core::mem::size_of::<PerCpu>());
        {
            let mut src = [0x1111u64, 0x2222, 0x3333, 0x4444];
            let mut dst = [0u64; 4];
            let mut tt = Table { vmcs: [Vmcs::empty(); MAX_VMCS], shadow: [ptr::null_mut(); MAX_VMCS], seq: [0; MAX_VMCS] };
            tt.vmcs[3] = Vmcs { gpa: 0x5000, used: true, launched: false, activate: false, ver: 7, source: 0, dirty: false };
            tt.shadow[3] = src.as_mut_ptr();
            let pt: *mut Table = &mut tt;
            seq_open(pt, 3);
            let odd = unsafe { (*pt).seq[3] } & 1 == 1;
            let r_open = unsafe { copy_coherent(pt, 3, 0x5000, 7, dst.as_mut_ptr(), 4) };
            seq_close(pt, 3);
            let is_even = unsafe { (*pt).seq[3] } == 2;
            let r_ok = unsafe { copy_coherent(pt, 3, 0x5000, 7, dst.as_mut_ptr(), 4) };
            let copied = dst == src;
            let r_gpa = unsafe { copy_coherent(pt, 3, 0x6000, 7, dst.as_mut_ptr(), 4) };
            let r_ver = unsafe { copy_coherent(pt, 3, 0x5000, 8, dst.as_mut_ptr(), 4) };
            lost_record(0x7000, 2, 9);
            let pr = lost_find(0x7000);
            let pr2 = lost_find(0x7000);
            txt.push_str(&alloc::format!(
                "seqlock: odd={} r_open={} even={} r_ok={} copied={} r_gpa={} r_ver={} lost={:?} again={:?}\r\n",
                odd, r_open, is_even, r_ok, copied, r_gpa, r_ver, pr, pr2));
            r.check("seqlock: seq_open makes the generation odd", odd);
            r.check("seqlock: a coherent copy on an odd generation returns 1", r_open == 1);
            r.check("seqlock: seq_close goes back to even, two ahead", is_even);
            r.check("seqlock: a coherent copy on a stable entry copies and returns 0", r_ok == 0 && copied);
            r.check("seqlock: a coherent copy with a different gpa returns 2", r_gpa == 2);
            r.check("seqlock: a coherent copy with a different version returns 2", r_ver == 2);
            r.check("seqlock: the lost-VMCS lookup finds the discarded VMCS and consumes it", pr == Some((2, 9)) && pr2.is_none());
        }
        let bl_initial = unsafe { if pc(n).is_null() { 0u8 } else { (*pc(n)).last_bl } };
        txt.push_str(&alloc::format!(
            "percpu: last_bl at init = 0x{:02x} (expected 0xff), PerCpu {} bytes\r\n",
            bl_initial, core::mem::size_of::<PerCpu>()));
        r.check("percpu: last_bl starts at 0xff (non-zero initialization written by init)", bl_initial == 0xFF);
        if nn.ap_pool != 0 {
            let ap = unsafe { &*(nn.ap_pool as *const ApPool) };
            let a1 = ap.box_pa[1];
            let a2 = ap.stack_pa[1];
            let a3 = ap.vmxon_pa[1];
            let a4 = ap.vmcs01_pa[1];
            let a7 = ap.vmcs02_pa[1];
            let a5 = ap.tab_pa[1];
            let a6 = ap.shadow_pa[1][0];
            let inside = nn.ram_top == 0 || (a1 < nn.ram_top && ap.shadow_pa[1][AP_SHADOW - 1] < nn.ram_top);
            let rev_ok = unsafe {
                ptr::read_volatile(a3 as *const u32) == nn.rev_id
                    && ptr::read_volatile(a4 as *const u32) == nn.rev_id
                    && ptr::read_volatile(a7 as *const u32) == nn.rev_id
            };
            let ap_ok = a1 != 0 && a2 != 0 && a3 != 0 && a4 != 0 && a5 != 0 && a6 != 0 && a7 != 0
                && (a1 & 0xFFF) == 0 && (a2 & 0xFFF) == 0 && (a3 & 0xFFF) == 0
                && a1 != a2 && a2 != a3 && a3 != a4 && a4 != a5 && a5 != a6 && a4 != a7
                && ap.shadow_pa[1][0] != ap.shadow_pa[1][AP_SHADOW - 1]
                && inside
                && unsafe { ptr::read_volatile(a1 as *const u64) == 0 }
                && rev_ok;
            let pc1 = unsafe { (nn.pcpu as *mut PerCpu).add(1) };
            let step_ok = unsafe {
                let before_val = ptr::read_volatile(core::ptr::addr_of!((*pc1).ap_step));
                ptr::write_volatile(core::ptr::addr_of_mut!((*pc1).ap_step), 4u32);
                let read_val = ptr::read_volatile(core::ptr::addr_of!((*pc1).ap_step));
                ptr::write_volatile(core::ptr::addr_of_mut!((*pc1).ap_step), before_val);
                let pc0step = ptr::read_volatile(core::ptr::addr_of!((*(nn.pcpu as *mut PerCpu)).ap_step));
                before_val == 0 && read_val == 4 && pc0step == 0
            };
            txt.push_str(&alloc::format!(
                "ap: AP 1 box=0x{:x} stack=0x{:x} vmxon=0x{:x} vmcs01=0x{:x} vmcs02=0x{:x} tab=0x{:x} shadow0=0x{:x} shadow{} =0x{:x} rev_ok={} ap_step={}\r\n",
                a1, a2, a3, a4, a7, a5, a6, AP_SHADOW - 1, ap.shadow_pa[1][AP_SHADOW - 1],
                if rev_ok { "yes" } else { "NO" }, if step_ok { "ok" } else { "NO" }));
            r.check("ap: AP 1 structures pre-allocated, distinct, aligned, inside RAM, rev_id at the head of vmxon/vmcs01/vmcs02", ap_ok);
            r.check("ap: ap_step of core 1 writable and distinct from core 0", step_ok);
        } else {
            txt.push_str("ap: AP pool NOT allocated (init found no memory)\r\n");
            r.check("ap: AP 1 structures pre-allocated, distinct, aligned, inside RAM, rev_id at the head of vmxon/vmcs01/vmcs02", false);
            r.check("ap: ap_step of core 1 writable and distinct from core 0", false);
        }
        unsafe { crate::serial::set_owner(false) };
        let not_owner = !crate::serial::owner();
        unsafe { crate::serial::set_owner(true) };
        let owner_ok = not_owner && crate::serial::owner();
        txt.push_str(&alloc::format!("uart: port owner switches: {}\r\n", if owner_ok { "yes" } else { "NO" }));
        r.check("uart: the port owner can be removed and restored", owner_ok);
        let ring_ok = crate::serial::test_ring();
        txt.push_str(&alloc::format!("tx: transmit ring: {}\r\n", if ring_ok { "yes" } else { "NO" }));
        r.check("tx: transmit ring (15 bytes of 16, index wrap, order, remove)", ring_ok);
        let (channel_ok, channel_bitmap) = channel::run_self_test_n1();
        txt.push_str(&alloc::format!("channel: in-band channel logic: self-test 0x{:x} ({})\r\n", channel_bitmap, if channel_ok { "yes" } else { "NO" }));
        r.check("channel: in-band channel logic (marker, key, interpreter, request)", channel_ok);
    }

    if !n.is_null() {
        let nn = unsafe { &*n };
        unsafe {
            crate::journal::push(
                nn.journal,
                crate::journal::code::ST_END,
                (r.pass as u64) | ((r.fail as u64) << 32),
            )
        };
        txt.push_str(&alloc::format!(
            "host: vmx_on={} cur={} vmcs01=0x{:X} vmcs02=0x{:X} cleared={} l2={} eptp=0x{:X} eptp12=0x{:X} msr_bitmap=0x{:X} msr_bitmap02=0x{:X}\r\n",
            if nn.vmx_on { 1 } else { 0 },
            nn.cur,
            nn.vmcs01,
            nn.vmcs02,
            if nn.vmcs02_cleared { 1 } else { 0 },
            if nn.l2_launched { 1 } else { 0 },
            nn.eptp,
            nn.eptp12,
            nn.msr_bitmap,
            nn.msr_bitmap02
        ));
        txt.push_str(&alloc::format!(
            "host: ctx=0x{:X} (Nested box: counters, trace2, vmcs12 shadow copy)\r\n",
            nn as *const Nested as u64
        ));
        txt.push_str(&alloc::format!(
            "host: pml4=0x{:X} gdt=0x{:X} tss=0x{:X} cs=0x{:X} tr=0x{:X} rsp2=0x{:X} rip2=0x{:X} enter_l2=0x{:X} regs02=0x{:X}\r\n",
            nn.host_pml4,
            nn.host_gdt_base,
            nn.host_tss,
            nn.host_cs as u64,
            nn.host_tr as u64,
            nn.host_rsp2,
            nn.host_rip2,
            nn.enter_l2,
            nn.regs02 as u64
        ));
        {
            let s = crate::vmm::cmos_self();
            let okk = s & 1 != 0;
            let mask = (s >> 8) & 0xFF;
            let l = s >> 16;
            txt.push_str(&alloc::format!(
                "cmos: channel {} cell_mask=0x{:X} read={:02X}{:02X}{:02X}{:02X}{:02X}{:02X}\r\n",
                if okk { "writes and reads back" } else { "BROKEN (does not read back the pattern)" },
                mask,
                (l & 0xFF) as u8, ((l >> 8) & 0xFF) as u8, ((l >> 16) & 0xFF) as u8,
                ((l >> 24) & 0xFF) as u8, ((l >> 32) & 0xFF) as u8, ((l >> 40) & 0xFF) as u8
            ));
            let pr = crate::vmm::cmos_probe();
            txt.push_str(&alloc::format!(
                "cmos: test area 0x{:X}: {} cell_mask=0x{:X} (original content restored)\r\n",
                pr & 0xFF,
                if (pr >> 8) & 1 == 1 { "writable" } else { "not writable" },
                (pr >> 16) & 0xFF
            ));
            txt.push_str(&alloc::format!(
                "cmos: writable cells 0x{:02X}..0x{:02X} = 0x{:04X} (bit i = cell 0x{:02X}+i)\r\n",
                0x35u32, 0x3Fu32, (pr >> 32) & 0xFFFF, 0x35u32
            ));
            r.check("cmos: the channel writes and reads back", okk);
        }
        let pp = nn.prev_payload;
        if nn.prev_event == crate::cmos::EV_L1CTL {
            let p2 = (pp[1] as u64) | ((pp[2] as u64) << 8) | ((pp[3] as u64) << 16);
            txt.push_str(&alloc::format!(
                "cmos: controls requested by L1 at first merge: pin={} proc2[0..23]=0x{:06X} proc={} (bit: TPR={} IOBM={} CR3ld={} CR3st={} RDTSC={} MOVDR={} INVLPG={} HLT={} | pin: extintr={} nmi={} vnmi={} timer={})\r\n",
                pp[0], p2, pp[4],
                (pp[4] >> 0) & 1, (pp[4] >> 1) & 1, (pp[4] >> 2) & 1, (pp[4] >> 3) & 1,
                (pp[4] >> 4) & 1, (pp[4] >> 5) & 1, (pp[4] >> 6) & 1, (pp[4] >> 7) & 1,
                (pp[0] >> 0) & 1, (pp[0] >> 1) & 1, (pp[0] >> 2) & 1, (pp[0] >> 3) & 1
            ));
        }
        let pc = nn.prev_cmos;
        unsafe {
            let raw = crate::cmos::cached_raw();
            txt.push_str(&alloc::format!(
                "cmos: raw marker cells = 0x43:0x{:X} 0x44:0x{:X} (record event: 0x37:0x{:X})\r\n",
                raw[0], raw[1], raw[2]));
            let (r, segment) = crate::phase::explain(raw[2]);
            txt.push_str(&alloc::format!(
                "cmos: phase of the previous boot: 0x37=0x{:02X} reason={:?}: {}\r\n",
                raw[2], r, segment));
            txt.push_str(&alloc::format!("build: {}\r\n", BUILD_LABEL));
            {
                let round = crate::dbg::boot_round();
                let (req, got, uf, pm, pc, pwo, pwr, prd, vm) = crate::dbg::diag();
                txt.push_str(&alloc::format!(
                    "dbg: boot_round={} (DRAM-persistent channel {} if round>1)\r\n",
                    round,
                    if round > 1 { "VALIDATED" } else { "not validated yet" }
                ));
                let mode = match uf {
                    1 => "FIXED+RESERVED",
                    2 => "FIXED+RuntimeData (type fallback)",
                    _ => "FALLBACK AnyPages",
                };
                txt.push_str(&alloc::format!(
                    "dbg: alloc requested=0x{:x} obtained=0x{:x} ({}), before zeroing: magic=0x{:016x} cap=0x{:x} wo=0x{:x} wr=0x{:x} rd={}, val_mask=0x{:x} (bit0=magic bit1=cap bit2=wo bit3=wr)\r\n",
                    req, got, mode, pm, pc, pwo, pwr, prd, vm
                ));
            }
            match crate::cmos::cached_mark() {
                Some(st) => txt.push_str(&alloc::format!(
                    "cmos: merge marker of the previous boot = 0x{:X}\r\n", st)),
                None => txt.push_str("cmos: merge marker of the previous boot: missing\r\n"),
            }
        }
        if pc == 0 {
            txt.push_str("cmos: post-mortem of the previous boot: none\r\n");
        } else {
            let ev = (pc & 0xFF) as u8;
            txt.push_str(&alloc::format!(
                "cmos: post-mortem of the previous boot: event={} ({}) code=0x{:X} exits_before_stop={}\r\n",
                ev,
                crate::cmos::event_name(ev),
                (pc >> 8) & 0xFFFF,
                (pc >> 24) & 0xFF
            ));
            if ev == crate::cmos::EV_EXIT1 {
                let rip = (pp[0] as u64)
                    | ((pp[1] as u64) << 8)
                    | ((pp[2] as u64) << 16)
                    | ((pp[3] as u64) << 24)
                    | ((pp[4] as u64) << 32);
                txt.push_str(&alloc::format!(
                    "cmos: last exit after arming: reason={} rip=0x{:X} exits counted after arming={}\r\n",
                    (pc >> 8) & 0xFFFF,
                    rip,
                    (pc >> 24) & 0xFF
                ));
            }
            if ev == crate::cmos::EV_PRE_START {
                txt.push_str(&alloc::format!(
                    "cmos: probe before start_image survived the reset: the CMOS keeps data, and no exit came after the marker (journal at the marker: {} entries)\r\n",
                    (pc >> 8) & 0xFFFF
                ));
            }
        }
        unsafe { crate::vmm::stage_no(bs, n, 8) };
        let mut jt = alloc::string::String::new();
        unsafe { crate::journal::to_text(nn.journal, &mut jt) };
        txt.push_str(&jt);
        unsafe {
            r.check("j: valid boot journal", crate::journal::magic_ok(nn.journal));
            r.check(
                "j: no entry lost",
                crate::journal::truncated(nn.journal) == 0,
            );
            let seq = [
                crate::journal::code::VMM_PRECLI,
                crate::journal::code::VMM_VMXON,
                crate::journal::code::VMM_VMCS,
                crate::journal::code::VMM_SETUP,
                crate::journal::code::VMM_PRELAUNCH,
                crate::journal::code::ST_START,
            ];
            let mut missing = 0u64;
            for c in seq {
                if !crate::journal::has(nn.journal, c) {
                    missing += 1;
                    txt.push_str(&alloc::format!("j: entry 0x{:02X} missing\r\n", c));
                }
            }
            r.check("j: complete host sequence", missing == 0);
        }
    }

    for i in 0..r.nfailed {
        txt.push_str(&alloc::format!("FAIL {} of {}: {}\r\n", i + 1, r.nfailed, r.failed[i]));
    }
    txt.push_str(&unsafe { watchdog_dump() });
    txt.push_str(&alloc::format!(
        "N1: {}/{} OK, {} FAIL\r\n",
        r.pass,
        r.pass + r.fail,
        r.nfailed
    ));
    unsafe { crate::vmm::stage_no(bs, n, 9) };
    let wrote = unsafe { write_log(bs, cstr16!("THINHV-N1.LOG"), &txt) };

    if wrote {
        log::info!("nested: log WRITTEN to an internal volume (THINHV-N1.LOG)");
    } else {
        log::info!("nested: log NOT written: no writable volume");
    }
    if !n.is_null() {
        unsafe {
            crate::journal::push((*n).journal, crate::journal::code::ST_REPORT, if wrote { 1 } else { 0 });
            (*n).armed = true;
        }
        log::info!("nested: fail-fast armed (post-mortem in CMOS)");
    }
    if n2_ran {
        log::info!(
            "nested: ===== N1 {}/{} OK, N2 {}/{} OK, {} FAIL =====",
            n1_pass, n1_total, n2_pass, n2_total, r.nfailed
        );
    } else {
        log::info!(
            "nested: ===== N1 {}/{} OK, N2 skipped, {} FAIL =====",
            n1_pass, n1_total, r.nfailed
        );
    }
    for i in 0..r.nfailed {
        log::error!("nested: FAIL {}/{} {}", i + 1, r.nfailed, r.failed[i]);
    }
    if wrote {
        pause_secs(OK_PAUSE_SECS);
    } else {
        log::info!("nested: holding {} s so the screen can be photographed", FAIL_PAUSE_SECS);
        pause_secs(FAIL_PAUSE_SECS);
    }
    r.nfailed == 0
}

#[repr(C)]
struct L1Ctx {
    regs02: GuestRegisters,
    bench_rsp: u64,
    cont_rip: u64,
    vmcs12_pa: u64,
}

const L1CTX_STACK_OFF: u64 = 0xFC0;

const L2_MAGIC: u64 = 0x4C32_4F4B_0000_0001;
const N2_XMM_L2: u64 = 0x584D_4D32_0000_0015;
const N2_XMM_L1: u64 = 0x584D_4D31_0000_0015;

extern "C" {
    fn l1_exit_stub();
    fn l2_payload();
    fn l2_at_cpuid();
}

extern "sysv64" {
    fn l1_run(ctx: *mut L1Ctx, launch: u64) -> u64;
}

global_asm!(
    r#"
.macro L1_LOAD_GPRS
    mov rax, [rdi + {o_rax}]
    mov rbx, [rdi + {o_rbx}]
    mov rcx, [rdi + {o_rcx}]
    mov rdx, [rdi + {o_rdx}]
    mov rbp, [rdi + {o_rbp}]
    mov rsi, [rdi + {o_rsi}]
    mov r8,  [rdi + {o_r8}]
    mov r9,  [rdi + {o_r9}]
    mov r10, [rdi + {o_r10}]
    mov r11, [rdi + {o_r11}]
    mov r12, [rdi + {o_r12}]
    mov r13, [rdi + {o_r13}]
    mov r14, [rdi + {o_r14}]
    mov r15, [rdi + {o_r15}]
    mov rdi, [rdi + {o_rdi}]
.endm
.global l1_run
l1_run:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov [rdi + {ctx_bench_rsp}], rsp
    lea rax, [rip + 8f]
    mov [rdi + {ctx_cont_rip}], rax
    lea rax, [rdi + {ctx_vmcs12}]
    cmp qword ptr [rax], 0
    je 6f
    vmptrld [rax]
6:
    mov rax, {n2_xmm_l1}
    movq xmm1, rax
    test rsi, rsi
    jz 7f
    L1_LOAD_GPRS
    vmlaunch
    jmp 9f
7:
    L1_LOAD_GPRS
    vmresume
9:
    pushfq
    pop rax
    mov rdx, 0x8000000000000000
    or rax, rdx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
8:
    xor eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.global l1_exit_stub
l1_exit_stub:
    mov rdi, rsp
    sub rdi, {ctx_stack_off}
    mov [rdi + {o_rax}], rax
    mov [rdi + {o_rcx}], rcx
    mov [rdi + {o_rdx}], rdx
    mov [rdi + {o_rbx}], rbx
    mov [rdi + {o_rbp}], rbp
    mov [rdi + {o_rsi}], rsi
    mov [rdi + {o_r8}], r8
    mov [rdi + {o_r9}], r9
    mov [rdi + {o_r10}], r10
    mov [rdi + {o_r11}], r11
    mov [rdi + {o_r12}], r12
    mov [rdi + {o_r13}], r13
    mov [rdi + {o_r14}], r14
    mov [rdi + {o_r15}], r15
    mov [rdi + {o_rdi}], rdi
    movq qword ptr [r12 + 24], xmm0
    mov rsp, [rdi + {ctx_bench_rsp}]
    xor eax, eax
    jmp qword ptr [rdi + {ctx_cont_rip}]
.global l2_payload
l2_payload:
    mov rax, {l2_magic}
    mov [r12 + 0], rax
    mov qword ptr [r12 + 8], 1
    xor eax, eax
.global l2_at_cpuid
l2_at_cpuid:
    cpuid
.global l2_after_cpuid
l2_after_cpuid:
    mov [r12 + 16], rax
    mov qword ptr [r12 + 8], 2
    vmcall
.global l2_after_vmcall
l2_after_vmcall:
    mov qword ptr [r12 + 8], 3
    movq qword ptr [r12 + 32], xmm1
    mov rax, {n2_xmm_l2}
    movq xmm0, rax
.global l2_at_hlt
l2_at_hlt:
    hlt
.global l2_after_hlt
l2_after_hlt:
    mov qword ptr [r12 + 8], 4
1:
    jmp 1b
"#,
    o_rax = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rax),
    o_rcx = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rcx),
    o_rdx = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rdx),
    o_rbx = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rbx),
    o_rbp = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rbp),
    o_rsi = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rsi),
    o_rdi = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, rdi),
    o_r8 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r8),
    o_r9 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r9),
    o_r10 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r10),
    o_r11 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r11),
    o_r12 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r12),
    o_r13 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r13),
    o_r14 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r14),
    o_r15 = const core::mem::offset_of!(L1Ctx, regs02) + core::mem::offset_of!(GuestRegisters, r15),
    ctx_bench_rsp = const core::mem::offset_of!(L1Ctx, bench_rsp),
    ctx_cont_rip = const core::mem::offset_of!(L1Ctx, cont_rip),
    ctx_vmcs12 = const core::mem::offset_of!(L1Ctx, vmcs12_pa),
    ctx_stack_off = const L1CTX_STACK_OFF,
    l2_magic = const L2_MAGIC,
    n2_xmm_l2 = const N2_XMM_L2,
    n2_xmm_l1 = const N2_XMM_L1,
);

unsafe fn setup_vmcs12(ctx: *mut L1Ctx, l2_stack: u64, mailbox: u64) -> u32 {
    let mut bad = 0u32;
    macro_rules! w {
        ($f:expr, $v:expr) => {
            if !op_ok(unsafe { i_vmwrite($f as u64, $v) }) {
                bad += 1;
            }
        };
    }
    let sels = [
        read_selector(0),
        read_selector(1),
        read_selector(2),
        read_selector(3),
        read_selector(4),
        read_selector(5),
    ];
    let fs_base = rdmsr(IA32_FS_BASE);
    let gs_base = rdmsr(IA32_GS_BASE);
    let cr0 = read_cr0();
    let cr3 = read_cr3();
    let cr4 = read_cr4();
    let tr = read_tr();
    let tss = tr_base();
    let (gdt_limit, gdt_base) = sgdt();
    let (idt_limit, idt_base) = sidt();

    w!(G_CR0, cr0);
    w!(G_CR3, cr3);
    w!(G_CR4, cr4);
    w!(G_DR7, read_dr7());
    w!(G_RSP, l2_stack + 0x800);
    w!(G_RIP, l2_payload as *const () as u64);
    w!(G_RFLAGS, 0x2);
    for (i, sel) in sels.iter().enumerate() {
        let off = (i as u64) * 2;
        w!((G_ES_SEL as u64) + off, *sel as u64);
        w!((G_ES_LIMIT as u64) + off, lsl(*sel) as u64);
        w!((G_ES_AR as u64) + off, vmx_ar(lar(*sel)) as u64);
    }
    w!(G_ES_BASE, 0);
    w!(G_CS_BASE, 0);
    w!(G_SS_BASE, 0);
    w!(G_DS_BASE, 0);
    w!(G_FS_BASE, fs_base);
    w!(G_GS_BASE, gs_base);
    w!(G_LDTR_SEL, 0);
    w!(G_LDTR_BASE, 0);
    w!(G_LDTR_LIMIT, 0xFFFF);
    w!(G_LDTR_AR, AR_UNUSABLE);
    w!(G_TR_SEL, tr as u64);
    w!(G_TR_BASE, tss);
    w!(G_TR_LIMIT, 0x67);
    w!(G_TR_AR, vmx_ar(lar(tr)) as u64);
    w!(G_GDTR_BASE, gdt_base);
    w!(G_GDTR_LIMIT, gdt_limit as u64);
    w!(G_IDTR_BASE, idt_base);
    w!(G_IDTR_LIMIT, idt_limit as u64);
    w!(G_SYSENTER_CS, rdmsr(IA32_SYSENTER_CS));
    w!(G_SYSENTER_ESP, rdmsr(IA32_SYSENTER_ESP));
    w!(G_SYSENTER_EIP, rdmsr(IA32_SYSENTER_EIP));
    w!(G_DEBUGCTL, rdmsr(IA32_DEBUGCTL));
    w!(G_ACTIVITY, 0);
    w!(G_INTERRUPTIBILITY, 0);
    w!(G_PENDING_DBG, 0);
    w!(G_LINK_PTR, u64::MAX);
    w!(C_ENTRY_CTLS, ENTRY_IA32E_GUEST | ENTRY_LOAD_DEBUG);

    w!(H_RIP, l1_exit_stub as *const () as u64);
    w!(H_RSP, ctx as u64 + L1CTX_STACK_OFF);
    w!(H_CR0, cr0);
    w!(H_CR3, cr3);
    w!(H_CR4, cr4);
    w!(H_ES_SEL, sels[0] as u64);
    w!(H_CS_SEL, sels[1] as u64);
    w!(H_SS_SEL, sels[2] as u64);
    w!(H_DS_SEL, sels[3] as u64);
    w!(H_FS_SEL, sels[4] as u64);
    w!(H_GS_SEL, sels[5] as u64);
    w!(H_FS_BASE, fs_base);
    w!(H_GS_BASE, gs_base);
    w!(H_TR_SEL, tr as u64);
    w!(H_TR_BASE, tss);
    w!(H_GDTR_BASE, gdt_base);
    w!(H_IDTR_BASE, idt_base);
    w!(H_SYSENTER_CS, 0);
    w!(H_SYSENTER_ESP, 0);
    w!(H_SYSENTER_EIP, 0);

    w!(C_PROCBASED, PROC_HLT_EXITING);
    w!(C_EXCEPTION_BITMAP, 0);

    let ctx = unsafe { &mut *ctx };
    ctx.regs02 = GuestRegisters::default();
    ctx.regs02.rax = 0;
    ctx.regs02.r12 = mailbox;
    bad
}

unsafe fn marker(bs: &BootServices, name: &CStr16, text: &str) {
    unsafe { asm!("sti", options(nomem, nostack)) };
    let _ = unsafe { write_log(bs, name, text) };
    unsafe { asm!("cli", options(nomem, nostack)) };
}

unsafe fn n2_run(bs: &BootServices, n: *mut Nested, r: &mut Report, txt: &mut alloc::string::String) {
    let nn = match unsafe { n.as_mut() } {
        Some(x) => x,
        None => {
            txt.push_str("N2: null engine context\r\n");
            return;
        }
    };
    let mut pages = [0u64; 5];
    for p in pages.iter_mut() {
        match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
            Ok(pa) => {
                unsafe { ptr::write_bytes(pa as *mut u8, 0, 0x1000) };
                *p = pa;
            }
            Err(_) => {
                txt.push_str("N2: page allocation failed\r\n");
                return;
            }
        }
    }
    let (vmxon_pa, vmcs12_pa, l2_stack, mailbox, ctx_pa) = (pages[0], pages[1], pages[2], pages[3], pages[4]);
    let rev = (unsafe { rdmsr(IA32_VMX_BASIC) } as u32) & 0x7FFF_FFFF;
    unsafe {
        ptr::write_volatile(vmxon_pa as *mut u32, rev);
        ptr::write_volatile(vmcs12_pa as *mut u32, rev);
    }
    let ctx = ctx_pa as *mut L1Ctx;
    unsafe {
        ptr::write_bytes(ctx as *mut u8, 0, 0x1000);
        (*ctx).vmcs12_pa = vmcs12_pa;
    }
    let (cpuid0_eax, _, _, _) = cpuid(0, 0);

    let rf = unsafe { i_vmxon(vmxon_pa) };
    r.check("n2: vmxon", op_ok(rf));
    if !op_ok(rf) {
        txt.push_str(&alloc::format!("N2: vmxon failed rf=0x{:X}\r\n", rf));
        return;
    }
    let rf = unsafe { i_vmptrld(vmcs12_pa) };
    r.check("n2: vmptrld vmcs12", op_ok(rf));
    if !op_ok(rf) {
        txt.push_str(&alloc::format!("N2: vmptrld failed rf=0x{:X}\r\n", rf));
        let _ = unsafe { i_vmxoff() };
        unsafe { asm!("sti", options(nomem, nostack)) };
        return;
    }
    let bad = unsafe { setup_vmcs12(ctx, l2_stack, mailbox) };
    r.check("n2: vmcs12 configured", bad == 0);
    let vmcs12_idx = nn.cur;

    nn.ntrace = 0;
    nn.loc_code = 0;
    nn.loc_gva = 0;
    nn.loc_val = 0;
    nn.loc_info = 0;
    nn.loc_qual = 0;
    let mut iters = 0u32;
    let mut reasons = [0xFFFFu64; 8];
    let mut failed_entry = false;
    let mut resume = true;
    while resume && iters < 8 {
        let launch = if iters == 0 { 1 } else { 0 };
        let st = unsafe { l1_run(ctx, launch) };
        nn.probe[0] = st;
        if st & (1 << 63) != 0 {
            failed_entry = true;
            break;
        }
        iters += 1;
        if iters == 1 {
            let m = alloc::format!(
                "B: first l1_run returned, st=0x{:X} hits={} rets={} hits2={} rets2={}\r\n",
                st, nn.hits, nn.rets, nn.hits2, nn.rets2
            );
            unsafe { marker(bs, cstr16!("THINHV-N2B.LOG"), &m) };
        }
        let (v, _rf) = unsafe { i_vmread(F_EXIT_REASON as u64) };
        nn.probe[1] = v;
        if let Some(sp) = shadow_of(nn, vmcs12_idx) {
            nn.probe[5] = shadow_get(sp, F_EXIT_REASON) & 0xFFFF;
        }
        let reason = v & 0xFFFF;
        reasons[(iters - 1) as usize] = reason;
        match reason as u32 {
            EXIT_CPUID => {
                let (a, b, c, d) = cpuid(
                    unsafe { (*ctx).regs02.rax as u32 },
                    unsafe { (*ctx).regs02.rcx as u32 },
                );
                unsafe {
                    (*ctx).regs02.rax = a as u64;
                    (*ctx).regs02.rbx = b as u64;
                    (*ctx).regs02.rcx = c as u64;
                    (*ctx).regs02.rdx = d as u64;
                }
                let (len, _) = unsafe { i_vmread(F_EXIT_INSTR_LEN as u64) };
                let (rip, _) = unsafe { i_vmread(G_RIP as u64) };
                unsafe { i_vmwrite(G_RIP as u64, rip.wrapping_add(len)) };
                resume = true;
            }
            EXIT_VMCALL => {
                let (len, _) = unsafe { i_vmread(F_EXIT_INSTR_LEN as u64) };
                let (rip, _) = unsafe { i_vmread(G_RIP as u64) };
                unsafe { i_vmwrite(G_RIP as u64, rip.wrapping_add(len)) };
                resume = true;
            }
            EXIT_RDRAND => {
                let info = unsafe { i_vmread(F_EXIT_INSTR_INFO as u64) }.0 as u32;
                let (len, _) = unsafe { i_vmread(F_EXIT_INSTR_LEN as u64) };
                let (rip, _) = unsafe { i_vmread(G_RIP as u64) };
                let (val, cf) = unsafe { rdrand64() };
                if info & (1 << 10) != 0 && len != 0 && cf != 0 {
                    let idx = ((info >> 3) & 0xF) as u64;
                    unsafe { (*ctx).regs02.set_reg(idx, val) };
                    let (rf, _) = unsafe { i_vmread(G_RFLAGS as u64) };
                    unsafe {
                        i_vmwrite(G_RFLAGS as u64, rf | 1);
                        i_vmwrite(G_RIP as u64, rip.wrapping_add(len));
                    }
                    resume = true;
                } else {
                    let m = alloc::format!(
                        "RDRAND not emulated: info=0x{:X} len={} cf={}\r\n", info, len, cf
                    );
                    unsafe { marker(bs, cstr16!("THINHV-RDRAND.LOG"), &m) };
                    resume = false;
                }
            }
            _ => resume = false,
        }
    }
    nn.probe[2] = iters as u64;
    nn.probe[3] = reasons[0];
    nn.probe[4] = reasons[1];
    let m = alloc::format!(
        "C: loop done, iter={} failed_entry={} reasons=[{} {} {}] hits={} stats=[{} {} {} {}]\r\n",
        iters, failed_entry as u64, reasons[0], reasons[1], reasons[2],
        nn.hits, nn.stats[0], nn.stats[1], nn.stats[2], nn.stats[6]
    );
    unsafe { marker(bs, cstr16!("THINHV-N2C.LOG"), &m) };

    let rf = unsafe { i_vmclear(vmcs12_pa) };
    r.check("n2: vmclear", op_ok(rf));
    nn.l2_launched = false;
    let rf = unsafe { i_vmxoff() };
    r.check("n2: vmxoff", op_ok(rf));
    unsafe { asm!("sti", options(nomem, nostack)) };

    let mb = mailbox as *const u64;
    let (m0, m1, m2) = unsafe {
        (ptr::read_volatile(mb), ptr::read_volatile(mb.add(1)), ptr::read_volatile(mb.add(2)))
    };
    let (m3, m4) = unsafe { (ptr::read_volatile(mb.add(3)), ptr::read_volatile(mb.add(4))) };
    txt.push_str(&alloc::format!("N2 xmm: L2->L1=0x{:X} L1->L2=0x{:X}\r\n", m3, m4));
    txt.push_str(&alloc::format!(
        "N2 merge: {} fields checked, {} differ, first=0x{:X}, merge={}\r\n",
        nn.merge_ok, nn.merge_bad, nn.merge_first, nn.merge_n
    ));
    txt.push_str(&alloc::format!(
        "N2 entry: {} (1=vmlaunch 2=vmresume), failed entries={}, failed vmresume to L1={}\r\n",
        nn.l2_entry, nn.l1_fail, nn.refl_fail
    ));
    txt.push_str(&alloc::format!(
        "N2 trampoline2: hits={} rets={} last_reason={} exit={}\r\n",
        nn.hits2, nn.rets2, nn.last_reason2, nn.ntrace2
    ));
    txt.push_str(&alloc::format!(
        "N2 controls requested by L1: pin=0x{:X} proc=0x{:X} proc2=0x{:X} exit=0x{:X} entry=0x{:X} exc=0x{:X}\r\n",
        nn.l1ctl[0], nn.l1ctl[1], nn.l1ctl[2], nn.l1ctl[3], nn.l1ctl[4], nn.l1ctl[5]
    ));
    txt.push_str(&alloc::format!(
        "N2 L1 MSR lists: requested store={} load={} entry_load={} | accepted store={} load={} entry_load={}\r\n",
        nn.l1msr[0], nn.l1msr[1], nn.l1msr[2], nn.l1msr[3], nn.l1msr[4], nn.l1msr[5]
    ));
    txt.push_str(&alloc::format!(
        "N2 L1 EPT: uses_ept={} eptp12=0x{:X} (our eptp=0x{:X})\r\n",
        if nn.eptp12 != 0 { 1 } else { 0 }, nn.eptp12, nn.eptp
    ));
    let mut i = 0usize;
    while i < (nn.ntrace2 as usize).min(8) {
        let t = nn.trace2[i];
        txt.push_str(&alloc::format!(
            "N2 exit {}: reason={} qual=0x{:X} len={} info=0x{:X} rip=0x{:X} lin=0x{:X} intr=0x{:X} idt=0x{:X}\r\n",
            i, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]
        ));
        i += 1;
    }
    txt.push_str(&alloc::format!(
        "N2 mailbox: magic=0x{:X} phase={} cpuid.eax=0x{:X} (expected 0x{:X})\r\n",
        m0, m1, m2, cpuid0_eax
    ));
    txt.push_str(&alloc::format!("N2 L1 exits in the run: {}\r\n", nn.ntrace));
    let mut i = 0usize;
    while i < (nn.ntrace as usize).min(16) {
        let t = nn.trace[i];
        txt.push_str(&alloc::format!(
            "N2 L1[{}]: reason={} info=0x{:X} qual=0x{:X} cr3=0x{:X} rflags=0x{:X}\r\n",
            i, t[0], t[1], t[2], t[3], t[4]
        ));
        i += 1;
    }
    txt.push_str(&alloc::format!(
        "N2 local failure: code={} gva=0x{:X} val=0x{:X} info=0x{:X} qual=0x{:X}\r\n",
        nn.loc_code, nn.loc_gva, nn.loc_val, nn.loc_info, nn.loc_qual
    ));
    txt.push_str(&alloc::format!(
        "N2 probes: l1_run=0x{:X} vmread_exit_reason=0x{:X} iter={} reasons[0]={} reasons[1]={} failed_entry={} shadow_exit_reason={} last_entry_rip=0x{:X}\r\n",
        nn.probe[0], nn.probe[1], nn.probe[2], nn.probe[3], nn.probe[4], failed_entry as u64, nn.probe[5], nn.probe[6]
    ));
    txt.push_str(&alloc::format!(
        "N2 L1 counters: hits={} rets={} last_reason={} stats=[{} {} {} {} {} {} {} {}]\r\n",
        nn.hits, nn.rets, nn.last_reason,
        nn.stats[0], nn.stats[1], nn.stats[2], nn.stats[3], nn.stats[4], nn.stats[5], nn.stats[6], nn.stats[7]
    ));
    txt.push_str(&alloc::format!(
        "vpid: last L1 guest at the merge: VPID=0x{:X} EPTP=0x{:X} (real one in use: 0x{:X})\r\n",
        nn.stats2[S2_LAST_VPID].saturating_sub(1),
        nn.stats2[S2_LAST_EPTP],
        VPID_REAL
    ));
    txt.push_str(&alloc::format!(
        "N2 L2 counters: hits={} rets={} last_reason={} stats=[{} {} {} {} {} {} {} {}]\r\n",
        nn.hits2, nn.rets2, nn.last_reason2,
        nn.stats2[0], nn.stats2[1], nn.stats2[2], nn.stats2[3], nn.stats2[4], nn.stats2[5], nn.stats2[6], nn.stats2[7]
    ));
    if let Some(sp) = shadow_of(nn, vmcs12_idx) {
        txt.push_str(&alloc::format!(
            "N2 shadow: exit_reason=0x{:X} instr_len={} rip=0x{:X} qual=0x{:X}\r\n",
            shadow_get(sp, F_EXIT_REASON),
            shadow_get(sp, F_EXIT_INSTR_LEN),
            shadow_get(sp, G_RIP),
            shadow_get(sp, F_EXIT_QUAL)
        ));
    }
    if let Some(sp) = shadow_of(nn, vmcs12_idx) {
        txt.push_str(&alloc::format!(
            "N2 L2 state: cr0=0x{:X} cr4=0x{:X} rflags=0x{:X} dr7=0x{:X} cs_ar=0x{:X} ss_ar=0x{:X} ds_ar=0x{:X} es_ar=0x{:X} fs_ar=0x{:X} gs_ar=0x{:X} ldtr_ar=0x{:X} tr_sel=0x{:X} tr_ar=0x{:X} tr_lim=0x{:X} tr_base=0x{:X} act={} intr=0x{:X} rip=0x{:X}\r\n",
            shadow_get(sp, G_CR0), shadow_get(sp, G_CR4), shadow_get(sp, G_RFLAGS), shadow_get(sp, G_DR7),
            shadow_get(sp, G_CS_AR), shadow_get(sp, G_SS_AR), shadow_get(sp, G_DS_AR), shadow_get(sp, G_ES_AR),
            shadow_get(sp, G_FS_AR), shadow_get(sp, G_GS_AR), shadow_get(sp, G_LDTR_AR),
            shadow_get(sp, G_TR_SEL), shadow_get(sp, G_TR_AR), shadow_get(sp, G_TR_LIMIT), shadow_get(sp, G_TR_BASE),
            shadow_get(sp, G_ACTIVITY), shadow_get(sp, G_INTERRUPTIBILITY), shadow_get(sp, G_RIP)
        ));
    }

    r.check("n2: merge without differing fields", nn.merge_bad == 0);
    r.check("n2: first VM entry into L2 succeeded", !failed_entry && iters >= 1);
    r.check("n2: L2 executed (magic in the mailbox)", m0 == L2_MAGIC);
    r.check("n2: three exits from L2 (cpuid, vmcall, hlt)", nn.ntrace2 == 3);
    r.check("n2: exit 0 = CPUID", reasons[0] == EXIT_CPUID as u64);
    r.check("n2: exit 1 = VMCALL", reasons[1] == EXIT_VMCALL as u64);
    r.check("n2: exit 2 = HLT", reasons[2] == EXIT_HLT as u64);
    r.check(
        "n2: RIP of the CPUID exit = CPUID instruction",
        nn.trace2[0][4] == l2_at_cpuid as *const () as u64,
    );
    r.check("n2: CPUID emulated by L1 reached L2", m2 == cpuid0_eax as u64);
    r.check("n2: payload phases completed (3)", m1 == 3);
    r.check("n2: L1 sees L2 XMMs at exit", m3 == N2_XMM_L2);
    r.check("n2: L2 sees L1 XMMs at entry", m4 == N2_XMM_L1);
    if failed_entry {
        txt.push_str(&alloc::format!(
            "N2: VM entry failed, vmcs02 VM_INSTRUCTION_ERROR = 0x{:X}\r\n",
            nn.l1_fail
        ));
    }
}

pub(crate) unsafe fn marker_present(bs: &BootServices, name: &CStr16) -> bool {
    use uefi::proto::media::file::{File, FileAttribute, FileMode};
    use uefi::proto::media::fs::SimpleFileSystem;
    use uefi::table::boot::SearchType;
    use uefi::Identify;

    let Ok(handles) = bs.locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID)) else {
        return false;
    };
    for &h in handles.iter() {
        let Ok(mut fs) = bs.open_protocol_exclusive::<SimpleFileSystem>(h) else {
            continue;
        };
        let Ok(mut root) = fs.open_volume() else {
            continue;
        };
        if root.open(name, FileMode::Read, FileAttribute::empty()).is_ok() {
            return true;
        }
    }
    false
}

const COMPACT_LEN: usize = 4096;
const COMPACT_ROWS: usize = 60;

struct CompactBuf {
    b: [u8; COMPACT_LEN],
    n: usize,
    lost: bool,
}

impl CompactBuf {
    const fn new() -> Self {
        Self { b: [0u8; COMPACT_LEN], n: 0, lost: false }
    }
    fn as_str(&self) -> &str {
        match core::str::from_utf8(&self.b[..self.n]) {
            Ok(s) => s,
            Err(_) => "",
        }
    }
}

impl core::fmt::Write for CompactBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.b.len() - self.n;
        if s.len() > room {
            self.lost = true;
            return Ok(());
        }
        self.b[self.n..self.n + s.len()].copy_from_slice(s.as_bytes());
        self.n += s.len();
        Ok(())
    }
}

fn render_compact(jr: *mut crate::journal::Journal, extra: u64) -> CompactBuf {
    use core::fmt::Write as _;
    let mut b = CompactBuf::new();
    let _ = write!(b, "thinhv: journal snapshot (extra=0x{:X})\r\n", extra);
    let _ = write!(
        b,
        "buffer={} bytes: if the text ends halfway, the journal was too long\r\n",
        COMPACT_LEN
    );
    let (n, trunc) = unsafe { crate::journal::usage(jr) };
    let cats = unsafe { crate::journal::cat_counts(jr) };
    let _ = write!(
        b,
        "entries={} lost={} | l1_exit={} l2_exit={} merge={} entry={} reflect={} msr={}\r\n",
        n,
        trunc,
        cats[crate::journal::CAT_L1_EXIT],
        cats[crate::journal::CAT_L2_EXIT],
        cats[crate::journal::CAT_MERGE],
        cats[crate::journal::CAT_ENTRY],
        cats[crate::journal::CAT_REFLECT],
        cats[crate::journal::CAT_MSR]
    );
    let mut i = 0usize;
    while i < 64 {
        let (l1, l2) = unsafe { crate::journal::hist_at(jr, i) };
        if l1 != 0 || l2 != 0 {
            let _ = write!(b, "  hist[{}] L1={} L2={}\r\n", i, l1, l2);
        }
        i += 1;
    }
    let tot = n as usize;
    let from = if tot > COMPACT_ROWS { tot - COMPACT_ROWS } else { 0 };
    if from != 0 {
        let _ = write!(b, "  (first {} entries omitted)\r\n", from);
    }
    let mut k = from;
    while k < tot {
        if let Some((cod, arg)) = unsafe { crate::journal::entry_at(jr, k) } {
            let _ = write!(
                b,
                "  j[{}] 0x{:02X} {:<26} arg=0x{:X}\r\n",
                k,
                cod,
                crate::journal::name(cod),
                arg
            );
        }
        k += 1;
    }
    b
}

unsafe fn dump_compact(
    bs: *const BootServices,
    jr: *mut crate::journal::Journal,
    name: &CStr16,
    extra: u64,
) -> bool {
    if bs.is_null() {
        return false;
    }
    let b = render_compact(jr, extra);
    unsafe { write_log(&*bs, name, b.as_str()) }
}

pub(crate) unsafe fn snapshot(
    bs: &BootServices,
    jr: *mut crate::journal::Journal,
    name: &CStr16,
) -> bool {
    let mut t = alloc::string::String::new();
    unsafe { crate::journal::to_text(jr, &mut t) };
    unsafe { write_log(bs, name, &t) }
}

unsafe fn is_boot_volume(root: &mut uefi::proto::media::file::Directory) -> bool {
    use uefi::proto::media::file::{File, FileAttribute, FileMode, FileType};

    if let Ok(fh) = root.open(cstr16!("\\EFI\\THINHV"), FileMode::Read, FileAttribute::empty()) {
        if matches!(fh.into_type(), Ok(FileType::Dir(_))) {
            return true;
        }
    }
    if let Ok(fh) = root.open(
        cstr16!("\\EFI\\THINHV\\bootx64.efi"),
        FileMode::Read,
        FileAttribute::empty(),
    ) {
        if matches!(fh.into_type(), Ok(FileType::Regular(_))) {
            return true;
        }
    }
    false
}

pub(crate) unsafe fn write_log(bs: &BootServices, name: &CStr16, text: &str) -> bool {
    use uefi::proto::media::file::{File, FileAttribute, FileMode, FileType};
    use uefi::proto::media::fs::SimpleFileSystem;
    use uefi::table::boot::SearchType;
    use uefi::Identify;

    let Ok(handles) = bs.locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID)) else {
        return false;
    };
    for &h in handles.iter() {
        let Ok(mut fs) = bs.open_protocol_exclusive::<SimpleFileSystem>(h) else {
            continue;
        };
        let Ok(mut root) = fs.open_volume() else {
            continue;
        };
        if unsafe { is_boot_volume(&mut root) } {
            continue;
        }
        if let Ok(fh) = root.open(name, FileMode::ReadWrite, FileAttribute::empty()) {
            if let Ok(FileType::Regular(f)) = fh.into_type() {
                let _ = f.delete();
            }
        }
        let Ok(fh) = root.open(
            name,
            FileMode::CreateReadWrite,
            FileAttribute::empty(),
        ) else {
            continue;
        };
        let Ok(FileType::Regular(mut f)) = fh.into_type() else {
            continue;
        };
        if f.write(text.as_bytes()).is_ok() {
            let _ = f.flush();
            return true;
        }
    }
    false
}

unsafe fn alloc3(bs: &BootServices) -> Option<(u64, u64, u64)> {
    let mut out = [0u64; 3];
    for o in out.iter_mut() {
        let pa = bs
            .allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1)
            .ok()?;
        unsafe { ptr::write_bytes(pa as *mut u8, 0, 0x1000) };
        *o = pa;
    }
    Some((out[0], out[1], out[2]))
}
