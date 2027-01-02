use core::arch::{asm, global_asm};
use core::mem::offset_of;
use uefi::table::boot::{AllocateType, BootServices, MemoryType};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GuestRegisters {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl GuestRegisters {
    pub fn set_reg(&mut self, i: u64, v: u64) {
        match i & 0xF {
            0 => self.rax = v,
            1 => self.rcx = v,
            2 => self.rdx = v,
            3 => self.rbx = v,
            4 => self.rsp = v,
            5 => self.rbp = v,
            6 => self.rsi = v,
            7 => self.rdi = v,
            8 => self.r8 = v,
            9 => self.r9 = v,
            10 => self.r10 = v,
            11 => self.r11 = v,
            12 => self.r12 = v,
            13 => self.r13 = v,
            14 => self.r14 = v,
            _ => self.r15 = v,
        }
    }
}

#[inline]
pub(crate) fn rdmsr(msr: u32) -> u64 {
    let (hi, lo): (u32, u32);
    unsafe { asm!("rdmsr", in("ecx") msr, out("edx") hi, out("eax") lo, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

#[inline]
pub(crate) fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    unsafe { asm!("wrmsr", in("ecx") msr, in("edx") hi, in("eax") lo, options(nomem, nostack)) };
}

#[inline]
pub(crate) fn read_cr0() -> u64 {
    let v;
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack)) };
    v
}
#[inline]
fn write_cr0(v: u64) {
    unsafe { asm!("mov cr0, {}", in(reg) v, options(nomem, nostack)) };
}
#[inline]
pub(crate) fn read_cr3() -> u64 {
    let v;
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack)) };
    v
}
#[inline]
pub(crate) fn read_cr4() -> u64 {
    let v;
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack)) };
    v
}
#[inline]
fn write_cr4(v: u64) {
    unsafe { asm!("mov cr4, {}", in(reg) v, options(nomem, nostack)) };
}
#[inline]
pub(crate) fn read_dr7() -> u64 {
    let v;
    unsafe { asm!("mov {}, dr7", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
pub(crate) fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let mut a = leaf;
    let b: u32;
    let mut c = sub;
    let d: u32;
    unsafe {
        asm!(
            "mov {tmp:r}, rbx",
            "cpuid",
            "mov {b:e}, ebx",
            "mov rbx, {tmp:r}",
            tmp = out(reg) _,
            b = out(reg) b,
            inout("eax") a,
            inout("ecx") c,
            out("edx") d,
            options(nostack, nomem),
        );
    }
    (a, b, c, d)
}

#[inline]
pub(crate) fn read_selector(which: u8) -> u16 {
    let s: u16;
    unsafe {
        match which {
            0 => asm!("mov {0:x}, es", out(reg) s, options(nomem, nostack)),
            1 => asm!("mov {0:x}, cs", out(reg) s, options(nomem, nostack)),
            2 => asm!("mov {0:x}, ss", out(reg) s, options(nomem, nostack)),
            3 => asm!("mov {0:x}, ds", out(reg) s, options(nomem, nostack)),
            4 => asm!("mov {0:x}, fs", out(reg) s, options(nomem, nostack)),
            _ => asm!("mov {0:x}, gs", out(reg) s, options(nomem, nostack)),
        }
    }
    s
}

#[inline]
pub(crate) fn lar(sel: u16) -> Option<u32> {
    let ar: u64;
    let rflags: u64;
    unsafe {
        asm!("lar {0}, {1}", "pushfq", "pop {2}",
             out(reg) ar, in(reg) sel as u64, out(reg) rflags, options(nostack));
    }
    if rflags & 0x40 != 0 { Some(ar as u32) } else { None }
}

#[inline]
pub(crate) fn lsl(sel: u16) -> u32 {
    let limit: u64;
    let rflags: u64;
    unsafe {
        asm!("lsl {0}, {1}", "pushfq", "pop {2}",
             out(reg) limit, in(reg) sel as u64, out(reg) rflags, options(nostack));
    }
    if rflags & 0x40 != 0 { limit as u32 } else { 0 }
}

#[inline]
pub(crate) fn vmx_ar(native: Option<u32>) -> u32 {
    match native {
        None => 1 << 16,
        Some(ar) => (ar >> 8) & 0b1111_0000_1111_1111,
    }
}

fn str_sel() -> u16 {
    let v: u16;
    unsafe { asm!("str {0:x}", out(reg) v, options(nomem, nostack)) };
    v
}

fn tss_from_gdt(base: u64, lim: u16, sel: u16) -> Option<(u64, u64, u64)> {
    use core::ptr;
    if sel == 0 || (sel & 4) != 0 {
        return None;
    }
    let off = (sel & 0xFFF8) as u64;
    if off + 16 > lim as u64 + 1 {
        return None;
    }
    let d0 = unsafe { ptr::read_volatile((base + off) as *const u64) };
    let d1 = unsafe { ptr::read_volatile((base + off + 8) as *const u64) };
    let ar = ((d0 >> 40) & 0xFF) as u64;
    let type_no = ar & 0x0F;
    let is_present = ar & 0x80 != 0;
    let system = ar & 0x10 == 0;
    if !is_present || !system || (type_no != 0x9 && type_no != 0xB) {
        return None;
    }
    let limit_val = (d0 & 0xFFFF) | (((d0 >> 48) & 0xF) << 16);
    let base32 = ((d0 >> 16) & 0xFFFF) | (((d0 >> 32) & 0xFF) << 16) | (((d0 >> 56) & 0xFF) << 24);
    let base64 = base32 | ((d1 & 0xFFFF_FFFF) << 32);
    Some((base64, limit_val, ar))
}

#[inline]
pub(crate) fn sgdt() -> (u16, u64) {
    let mut buf = [0u8; 10];
    unsafe { asm!("sgdt [{}]", in(reg) buf.as_mut_ptr(), options(nostack)) };
    (u16::from_le_bytes([buf[0], buf[1]]), u64::from_le_bytes(buf[2..10].try_into().unwrap()))
}
#[inline]
pub(crate) fn sidt() -> (u16, u64) {
    let mut buf = [0u8; 10];
    unsafe { asm!("sidt [{}]", in(reg) buf.as_mut_ptr(), options(nostack)) };
    (u16::from_le_bytes([buf[0], buf[1]]), u64::from_le_bytes(buf[2..10].try_into().unwrap()))
}

#[inline]
pub(crate) fn read_tr() -> u16 {
    let s: u16;
    unsafe { asm!("str {0:x}", out(reg) s, options(nomem, nostack)) };
    s
}

pub(crate) fn tr_base() -> u64 {
    let (limit, base) = sgdt();
    let sel = read_tr();
    if sel & 4 != 0 {
        return 0;
    }
    let idx = ((sel >> 3) as u64) & 0x1FFF;
    if base == 0 || (idx * 8 + 16) > (limit as u64 + 1) {
        return 0;
    }
    let p = (base + idx * 8) as *const u64;
    let lo = unsafe { core::ptr::read_unaligned(p) };
    let hi = unsafe { core::ptr::read_unaligned(p.add(1)) };
    ((lo >> 16) & 0x00FF_FFFF) | (((lo >> 56) & 0xFF) << 24) | ((hi & 0xFFFF_FFFF) << 32)
}

#[inline]
fn vmxon(pa: u64) -> bool {
    let rflags: u64;
    unsafe {
        asm!("vmxon [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rflags, options(nostack));
    }
    rflags & 0x41 == 0
}
#[inline]
fn vmxoff() {
    unsafe { asm!("vmxoff", options(nomem, nostack)) };
}
#[inline]
pub(crate) fn vmclear(pa: u64) -> bool {
    let rflags: u64;
    unsafe {
        asm!("vmclear [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rflags, options(nostack));
    }
    rflags & 0x41 == 0
}
#[inline]
pub(crate) fn vmptrld(pa: u64) -> bool {
    let rflags: u64;
    unsafe {
        asm!("vmptrld [{0}]", "pushfq", "pop {1}", in(reg) &pa, out(reg) rflags, options(nostack));
    }
    rflags & 0x41 == 0
}
#[inline]
pub(crate) fn vmwrite(field: u32, val: u64) -> bool {
    let rflags: u64;
    unsafe {
        asm!("vmwrite {0}, {1}", "pushfq", "pop {2}",
             in(reg) field as u64, in(reg) val, out(reg) rflags, options(nostack, nomem));
    }
    rflags & 0x41 == 0
}
#[inline]
pub(crate) fn vmread(field: u32) -> u64 {
    let out: u64;
    unsafe {
        asm!("vmread {0}, {1}", out(reg) out, in(reg) field as u64, options(nostack, nomem));
    }
    out
}

use crate::vmxdef::*;

const IA32_MTRRCAP: u32 = 0xFE;
const IA32_MTRR_DEF_TYPE: u32 = 0x2FF;
const IA32_MTRR_PHYSBASE0: u32 = 0x200;
const IA32_MTRR_FIX64K_00000: u32 = 0x250;
const IA32_MTRR_FIX16K_80000: u32 = 0x258;
const IA32_MTRR_FIX16K_A0000: u32 = 0x259;
const IA32_MTRR_FIX4K_C0000: u32 = 0x268;

fn alloc_runtime(bs: &BootServices, bytes: usize, code: bool) -> *mut u8 {
    let pages = (bytes + 0xFFF) / 0x1000;
    let ty = if code { MemoryType::RUNTIME_SERVICES_CODE } else { MemoryType::RUNTIME_SERVICES_DATA };
    let addr = bs
        .allocate_pages(AllocateType::AnyPages, ty, pages)
        .expect("thinhv: runtime page allocation failed");
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, pages * 0x1000) };
    addr as *mut u8
}

pub(crate) fn cap_msr_mask(v: u64, mask: u32) -> u64 {
    let lo = (v as u32) & !mask;
    let hi = ((v >> 32) as u32) & !mask;
    ((hi as u64) << 32) | lo as u64
}

pub(crate) const CAP_MSR_MIN: u32 = 0x480;
pub(crate) const CAP_MSR_MAX: u32 = 0x491;

pub(crate) fn cap_msr_intercepted(idx: u32) -> bool {
    idx == IA32_FEATURE_CONTROL
        || idx == 0x1B
        || idx == 0x802
        || (CAP_MSR_MIN..=CAP_MSR_MAX).contains(&idx)
}

static mut GATE_OPEN: bool = false;
static mut GATE_READS: u32 = 0;
const CMOS_PROBE_BASE: u8 = 0x40;
static mut CMOS_SELF: u64 = 0;
static mut CMOS_PROBE: u64 = 0;

pub(crate) fn gate_open() -> bool {
    unsafe { GATE_OPEN }
}

pub(crate) fn set_gate_open(is_open: bool) {
    unsafe { GATE_OPEN = is_open };
}

#[allow(dead_code)]
pub(crate) fn gate_reads() -> u32 {
    unsafe { core::ptr::read_volatile(&raw const GATE_READS) }
}

pub(crate) fn gate_note_read(idx: u32) {
    if (CAP_MSR_MIN..=CAP_MSR_MAX).contains(&idx) {
        unsafe {
            let p = &raw mut GATE_READS;
            core::ptr::write_volatile(p, core::ptr::read_volatile(p) | (1 << (idx - CAP_MSR_MIN)));
        }
    }
}

pub(crate) fn cmos_self() -> u64 {
    unsafe { core::ptr::read_volatile(&raw const CMOS_SELF) }
}

pub(crate) fn cmos_probe() -> u64 {
    unsafe { core::ptr::read_volatile(&raw const CMOS_PROBE) }
}

pub(crate) fn cap_msr_read(idx: u32) -> u64 {
    match idx {
        IA32_FEATURE_CONTROL => (rdmsr(idx) | 1 | (1 << 2)) & !(1u64 << 1),
        0x1B => rdmsr(0x1B),
        0x802 => {
            if rdmsr(0x1B) & (1 << 10) != 0 {
                rdmsr(0x802)
            } else {
                ((cpuid(1, 0).1 >> 24) & 0xFF) as u64
            }
        }
        IA32_VMX_TRUE_PROCBASED_CTLS => {
            if rdmsr(IA32_VMX_BASIC) & (1 << 55) != 0 {
                cap_msr_mask(rdmsr(idx), CAP_MASK_PRIMARY)
            } else {
                0
            }
        }
        IA32_VMX_PROCBASED_CTLS => cap_msr_mask(rdmsr(idx), CAP_MASK_PRIMARY),
        IA32_VMX_PROCBASED_CTLS2 => {
            cap_msr_mask(rdmsr(idx), CAP_MASK_SECONDARY)
        }

        IA32_VMX_VMFUNC_CAP => {
            if cap_msr_read(IA32_VMX_PROCBASED_CTLS2) & (1 << (32 + 13)) != 0 {
                rdmsr(idx)
            } else {
                0
            }
        }
        _ => {
            if (CAP_MSR_MIN..=CAP_MSR_MAX).contains(&idx) {
                rdmsr(idx)
            } else {
                0
            }
        }
    }
}

fn msr_bitmap_set(base: u64, idx: u32, read: bool, write: bool) {
    if idx >= 0x2000 {
        return;
    }
    let byte = (idx / 8) as u64;
    let bit = 1u8 << (idx % 8);
    unsafe {
        if read {
            let p = (base + byte) as *mut u8;
            *p |= bit;
        }
        if write {
            let p = (base + 0x800 + byte) as *mut u8;
            *p |= bit;
        }
    }
}

fn msr_bitmap_test(base: u64, idx: u32, write: bool) -> bool {
    if idx >= 0x2000 {
        return false;
    }
    let byte = (idx / 8) as u64;
    let bit = 1u8 << (idx % 8);
    let off = if write { 0x800u64 } else { 0u64 };
    unsafe { *((base + off + byte) as *const u8) & bit != 0 }
}

fn capture_fb(bs: &BootServices, jr: *mut crate::journal::Journal) -> crate::nested::FbInfo {
    use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
    use uefi::table::boot::SearchType;
    use uefi::Identify;

    let mut out = crate::nested::FbInfo::NONE;
    log::info!("vmm: looking for GraphicsOutput");
    let Ok(handles) = bs.locate_handle_buffer(SearchType::ByProtocol(&GraphicsOutput::GUID)) else {
        log::warn!("vmm: no GraphicsOutput");
        return out;
    };
    log::info!("vmm: GraphicsOutput found: {}", handles.len());
    unsafe {
        crate::journal::push(
            jr,
            crate::journal::code::VMM_GOP,
            (handles.len() as u64) << 32,
        )
    };
    let serves_w = 8 + 32 * 18;
    let serves_h = 8 + 5 * 18;
    let mut idx = 0usize;
    for &h in handles.iter() {
        let geo = {
            match bs.open_protocol_exclusive::<GraphicsOutput>(h) {
                Err(_) => None,
                Ok(mut gop) => {
                    let mode = gop.current_mode_info();
                    let (w, hh) = mode.resolution();
                    let stride = mode.stride();
                    let pf = mode.pixel_format();
                    let fmt = match pf {
                        PixelFormat::Rgb => 0u8,
                        PixelFormat::Bgr => 1,
                        PixelFormat::Bitmask => 2,
                        PixelFormat::BltOnly => 3,
                    };
                    let base = if pf != PixelFormat::BltOnly {
                        gop.frame_buffer().as_mut_ptr() as u64
                    } else {
                        0
                    };
                    Some((w, hh, stride, fmt, base))
                }
            }
        };
        match geo {
            None => log::warn!("vmm: GOP[{}] cannot be opened exclusively", idx),
            Some((w, hh, stride, fmt, base)) => {
                log::info!(
                    "vmm: GOP[{}] {}x{} stride={} fmt={} fb=0x{:X}",
                    idx,
                    w,
                    hh,
                    stride,
                    fmt,
                    base
                );
                unsafe {
                    crate::journal::push(
                        jr,
                        crate::journal::code::VMM_GOP,
                        ((idx as u64) << 56)
                            | (((fmt as u64) & 0xFF) << 48)
                            | (((w as u64) & 0xFFF) << 32)
                            | (((hh as u64) & 0xFFF) << 20)
                            | ((stride as u64) & 0xFFFFF),
                    )
                };
                if out.base == 0 && fmt != 3 && w >= serves_w && hh >= serves_h {
                    out.width = w as u32;
                    out.height = hh as u32;
                    out.stride = stride as u32;
                    out.base = base;
                }
            }
        }
        idx += 1;
    }
    out
}

/// A VMX capability MSR (0x480 to 0x491). These never change, so with `lean-exits` each is read once:
/// entering L2 needs about fifteen of them.
pub(crate) fn vmx_cap(msr: u32) -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static READ: [AtomicU64; 18] = [const { AtomicU64::new(0) }; 18];
    let place = READ.get(msr.wrapping_sub(CAP_MSR_MIN) as usize);
    let (true, Some(place)) = (crate::nested::LEAN, place) else {
        return rdmsr(msr);
    };
    match place.load(Relaxed) {
        0 => {
            let v = rdmsr(msr);
            place.store(v, Relaxed);
            v
        }
        v => v,
    }
}

pub(crate) fn adjust_ctl(requested: u64, which: u8) -> u64 {
    let basic = vmx_cap(IA32_VMX_BASIC);
    let have_true = basic & (1 << 55) != 0;
    let msr = match (which, have_true) {
        (0, true) => IA32_VMX_TRUE_PINBASED_CTLS,
        (0, false) => IA32_VMX_PINBASED_CTLS,
        (1, true) => IA32_VMX_TRUE_PROCBASED_CTLS,
        (1, false) => IA32_VMX_PROCBASED_CTLS,
        (3, true) => IA32_VMX_TRUE_EXIT_CTLS,
        (3, false) => IA32_VMX_EXIT_CTLS,
        (4, true) => IA32_VMX_TRUE_ENTRY_CTLS,
        (4, false) => IA32_VMX_ENTRY_CTLS,
        _ => IA32_VMX_PROCBASED_CTLS2,
    };
    let cap = vmx_cap(msr);
    let allowed0 = cap as u32;
    let allowed1 = (cap >> 32) as u32;
    (((requested as u32) | allowed0) & allowed1) as u64
}

struct MtrrState {
    enabled: bool,
    fixed_enabled: bool,
    default_type: u64,
    var: [(u64, u64, u64); 24],
    nvar: usize,
}

fn read_mtrrs() -> MtrrState {
    let def = rdmsr(IA32_MTRR_DEF_TYPE);
    let cap = rdmsr(IA32_MTRRCAP);
    let vcnt = (cap & 0xFF) as usize;
    let fixed_supported = cap & (1 << 8) != 0;
    let mut var = [(0u64, 0u64, 0u64); 24];
    let mut nvar = 0;
    for i in 0..vcnt.min(24) {
        let base_msr = rdmsr(IA32_MTRR_PHYSBASE0 + (i as u32) * 2);
        let mask_msr = rdmsr(IA32_MTRR_PHYSBASE0 + 1 + (i as u32) * 2);
        if mask_msr & (1 << 11) == 0 {
            continue;
        }
        var[nvar] = (base_msr & !0xFFF, mask_msr & !0xFFF, base_msr & 0xFF);
        nvar += 1;
    }
    MtrrState {
        enabled: def & (1 << 11) != 0,
        fixed_enabled: fixed_supported && (def & (1 << 10) != 0),
        default_type: def & 0xFF,
        var,
        nvar,
    }
}

fn fixed_mtrr_type(pa: u64) -> u64 {
    let (msr, idx) = if pa < 0x80000 {
        (IA32_MTRR_FIX64K_00000, pa / 0x10000)
    } else if pa < 0xA0000 {
        (IA32_MTRR_FIX16K_80000, (pa - 0x80000) / 0x4000)
    } else if pa < 0xC0000 {
        (IA32_MTRR_FIX16K_A0000, (pa - 0xA0000) / 0x4000)
    } else {
        let i = (pa - 0xC0000) / 0x1000;
        (IA32_MTRR_FIX4K_C0000 + (i / 8) as u32, i % 8)
    };
    (rdmsr(msr) >> (idx * 8)) & 0xFF
}

fn mtrr_type_at(m: &MtrrState, pa: u64) -> u64 {
    if !m.enabled {
        return 0;
    }
    if pa < 0x100000 && m.fixed_enabled {
        return fixed_mtrr_type(pa);
    }
    let mut res: Option<u64> = None;
    for i in 0..m.nvar {
        let (base, mask, t) = m.var[i];
        if (pa & mask) == (base & mask) {
            res = Some(match res {
                None => t,
                Some(cur) if cur == 0 || t == 0 => 0,
                Some(cur) if cur == t => cur,
                Some(_) => 0,
            });
        }
    }
    res.unwrap_or(m.default_type)
}

fn mtrr_type_range(m: &MtrrState, pa: u64, size: u64) -> u64 {
    let a = mtrr_type_at(m, pa);
    let b = mtrr_type_at(m, pa + size - 1);
    if a == b { a } else { 0 }
}

fn build_identity(bs: &BootServices, ept: bool) -> u64 {
    let pml4 = alloc_runtime(bs, 0x1000, false) as *mut u64;
    let pdpt = alloc_runtime(bs, 0x1000, false) as *mut u64;
    let pd_base = alloc_runtime(bs, 512 * 0x1000, false) as *mut u64;
    let nonleaf: u64 = if ept { 0x7 } else { 0x3 };
    let mtrr = if ept { Some(read_mtrrs()) } else { None };
    let first_pt = if ept { alloc_runtime(bs, 0x1000, false) as *mut u64 } else { core::ptr::null_mut() };

    unsafe {
        *pml4 = (pdpt as u64) | nonleaf;
        for i in 0..512usize {
            let pd = pd_base.add(i * 512);
            *pdpt.add(i) = (pd as u64) | nonleaf;
            for j in 0..512usize {
                let pa = ((i as u64) * 512 + j as u64) * 0x20_0000;
                match &mtrr {
                    None => *pd.add(j) = pa | 0x3 | (1 << 7),
                    Some(m) if pa == 0 => {
                        *pd.add(j) = (first_pt as u64) | 0x7;
                        for k in 0..512usize {
                            let ppa = (k as u64) * 0x1000;
                            let mt = mtrr_type_at(m, ppa);
                            *first_pt.add(k) = ppa | 0x7 | (mt << 3);
                        }
                    }
                    Some(m) => {
                        let mt = mtrr_type_range(m, pa, 0x20_0000);
                        *pd.add(j) = pa | 0x7 | (mt << 3) | (1 << 7);
                    }
                }
            }
        }
    }
    pml4 as u64
}

fn build_host_gdt(bs: &BootServices) -> (u64, u16, u64, u16, u16) {
    let gdt = alloc_runtime(bs, 0x1000, false) as *mut u64;
    let tss = alloc_runtime(bs, 0x1000, false) as u64;
    unsafe {
        *gdt.add(0) = 0;
        *gdt.add(1) = 0x00AF_9B00_0000_FFFF;
        let (lo, hi) = tss_descriptor(tss, 0x67);
        *gdt.add(2) = lo;
        *gdt.add(3) = hi;
    }
    (gdt as u64, (4 * 8 - 1) as u16, tss, 1 << 3, 2 << 3)
}

fn tss_descriptor(base: u64, limit: u32) -> (u64, u64) {
    let mut lo: u64 = 0;
    lo |= (limit as u64) & 0xFFFF;
    lo |= (base & 0xFF_FFFF) << 16;
    lo |= 0xB << 40;
    lo |= 1 << 47;
    lo |= (((limit as u64) >> 16) & 0xF) << 48;
    lo |= ((base >> 24) & 0xFF) << 56;
    let hi = (base >> 32) & 0xFFFF_FFFF;
    (lo, hi)
}

fn build_guest_gdt(bs: &BootServices) -> (u64, u16, u64, u16) {
    let (cur_limit, cur_base) = sgdt();
    let cur_bytes = cur_limit as usize + 1;
    let cur_entries = cur_bytes / 8;
    let gdt = alloc_runtime(bs, 0x1000, false) as *mut u64;
    let tss = alloc_runtime(bs, 0x1000, false) as u64;
    unsafe {
        core::ptr::copy_nonoverlapping(cur_base as *const u64, gdt, cur_entries);
        let (lo, hi) = tss_descriptor(tss, 0x67);
        *gdt.add(cur_entries) = lo;
        *gdt.add(cur_entries + 1) = hi;
    }
    let tr_index = cur_entries as u16;
    let new_limit = ((cur_entries + 2) * 8 - 1) as u16;
    (gdt as u64, new_limit, tss, tr_index << 3)
}

extern "efiapi" {
    fn thinhv_capture(regs: *mut GuestRegisters) -> u64;
    fn thinhv_launch(regs: *const GuestRegisters);
    fn thinhv_trampoline();
    fn thinhv_trampoline_end();
    fn thinhv_trampoline2();
}

extern "sysv64" {
    fn thinhv_enter_l2(
        regs: *const GuestRegisters,
        ctx: *mut crate::nested::Nested,
        launch: u64,
    ) -> u64;
}

global_asm!(
    r#"
.global thinhv_capture
thinhv_capture:
    mov [rcx + {rax}], rax
    mov [rcx + {rcx}], rcx
    mov [rcx + {rdx}], rdx
    mov [rcx + {rbx}], rbx
    mov [rcx + {rbp}], rbp
    mov [rcx + {rsi}], rsi
    mov [rcx + {rdi}], rdi
    mov [rcx + {r8}],  r8
    mov [rcx + {r9}],  r9
    mov [rcx + {r10}], r10
    mov [rcx + {r11}], r11
    mov [rcx + {r12}], r12
    mov [rcx + {r13}], r13
    mov [rcx + {r14}], r14
    mov [rcx + {r15}], r15
    pushfq
    pop  rax
    mov  [rcx + {rflags}], rax
    mov  rax, rsp
    add  rax, 8
    mov  [rcx + {rsp}], rax
    mov  rax, [rsp]
    mov  [rcx + {rip}], rax
    xor  eax, eax
    ret
.global thinhv_launch
thinhv_launch:
    mov rax, [rcx + {rax}]
    mov rbx, [rcx + {rbx}]
    mov rdx, [rcx + {rdx}]
    mov rbp, [rcx + {rbp}]
    mov rsi, [rcx + {rsi}]
    mov rdi, [rcx + {rdi}]
    mov r8,  [rcx + {r8}]
    mov r9,  [rcx + {r9}]
    mov r10, [rcx + {r10}]
    mov r11, [rcx + {r11}]
    mov r12, [rcx + {r12}]
    mov r13, [rcx + {r13}]
    mov r14, [rcx + {r14}]
    mov r15, [rcx + {r15}]
    mov rcx, [rcx + {rcx}]
    vmlaunch
    ret
.global thinhv_trampoline
thinhv_trampoline:
    mov [rsp], r15
    mov r15, [rsp + 48]
    mov [r15 + {rax}], rax
    mov [r15 + {rcx}], rcx
    mov [r15 + {rdx}], rdx
    mov [r15 + {rbx}], rbx
    mov [r15 + {rbp}], rbp
    mov [r15 + {rsi}], rsi
    mov [r15 + {rdi}], rdi
    mov [r15 + {r8}],  r8
    mov [r15 + {r9}],  r9
    mov [r15 + {r10}], r10
    mov [r15 + {r11}], r11
    mov [r15 + {r12}], r12
    mov [r15 + {r13}], r13
    mov [r15 + {r14}], r14
    mov rax, [rsp]
    mov [r15 + {r15}], rax
    mov r11, [rsp + 32]
    test r11, r11
    jz 31f
    mov rdx, 0x4402
    vmread rax, rdx
    movzx eax, ax
    mov [r11 + {last_reason}], rax
    rdtsc
    shl rdx, 32
    or  rax, rdx
    mov [r11 + {t_ent}], rax
    cmp byte ptr [rip + {cmos_off}], 0
    jne 35f
    cmp byte ptr [r11 + {armed}], 0
    je 35f
    mov rax, [r11 + {pm_n}]
    inc qword ptr [r11 + {pm_n}]
    test rax, 0xFFF
    jnz 35f
    mov rdx, {g_rip}
    vmread r8, rdx
    mov rdx, 0x4402
    vmread r9, rdx
    movzx r9d, r9w
    cmp r9d, 52
    je 35f
    mov al, {p_magic0}
    out 0x70, al
    mov al, r8b
    out 0x71, al
    mov al, {p_magic1}
    out 0x70, al
    mov rdx, r8
    shr rdx, 8
    mov al, dl
    out 0x71, al
    mov al, {p_count}
    out 0x70, al
    mov rdx, rax
    shr rdx, 12
    mov al, dl
    out 0x71, al
    mov rdx, r8
    mov al, {p_rip0}
    out 0x70, al
    mov al, dl
    out 0x71, al
    shr rdx, 8
    mov al, {p_rip1}
    out 0x70, al
    mov al, dl
    out 0x71, al
    shr rdx, 8
    mov al, {p_rip2}
    out 0x70, al
    mov al, dl
    out 0x71, al
    shr rdx, 8
    mov al, {p_rip3}
    out 0x70, al
    mov al, dl
    out 0x71, al
    shr rdx, 8
    mov al, {p_rip4}
    out 0x70, al
    mov al, dl
    out 0x71, al
    mov al, {p_event}
    out 0x70, al
    mov al, r9b
    out 0x71, al
    mov al, {p_reason_lo}
    out 0x70, al
    mov al, r9b
    out 0x71, al
    mov al, {p_reason_hi}
    out 0x70, al
    mov rdx, r9
    shr rdx, 8
    mov al, dl
    out 0x71, al
    mov al, {p_magic1}
    out 0x70, al
    mov al, {magic1}
    out 0x71, al
    mov al, {p_magic0}
    out 0x70, al
    mov al, {magic0}
    out 0x71, al
35:
31:
    mov rdx, 0x4402
    vmread rax, rdx
    movzx eax, ax
    cmp eax, 10
    jne 39f
    cmp qword ptr [rsp + 32], 0
    je 2f
    jmp 30f
39:
    cmp eax, 13
    je 3f
    cmp eax, 55
    je 4f
    cmp eax, 31
    je 8f
    cmp eax, 32
    je 9f
    cmp eax, 18
    je 7f
    cmp eax, 3
    je 30f
    cmp eax, 4
    je 30f
    cmp eax, 28
    je 30f
    cmp eax, 19
    jb 5f
    cmp eax, 27
    jbe 30f
    cmp eax, 50
    je 30f
    cmp eax, 53
    je 30f
    cmp eax, 59
    je 30f
    cmp eax, 52
    je 30f
    jmp 5f
30:
    cli
    mov r11, [rsp + 24]
    mov rdi, [rsp + 32]
    mov rsi, r15
    test rdi, rdi
    jz 32f
    inc qword ptr [rdi + {hits}]
32:
    sub rsp, 256
    test rdi, rdi
    jz 34f
    mov [rdi + {xmm_sp1}], rsp
34:
    movdqu [rsp + 0x00], xmm0
    movdqu [rsp + 0x10], xmm1
    movdqu [rsp + 0x20], xmm2
    movdqu [rsp + 0x30], xmm3
    movdqu [rsp + 0x40], xmm4
    movdqu [rsp + 0x50], xmm5
    movdqu [rsp + 0x60], xmm6
    movdqu [rsp + 0x70], xmm7
    movdqu [rsp + 0x80], xmm8
    movdqu [rsp + 0x90], xmm9
    movdqu [rsp + 0xA0], xmm10
    movdqu [rsp + 0xB0], xmm11
    movdqu [rsp + 0xC0], xmm12
    movdqu [rsp + 0xD0], xmm13
    movdqu [rsp + 0xE0], xmm14
    movdqu [rsp + 0xF0], xmm15
    call r11
    movdqu xmm0, [rsp + 0x00]
    movdqu xmm1, [rsp + 0x10]
    movdqu xmm2, [rsp + 0x20]
    movdqu xmm3, [rsp + 0x30]
    movdqu xmm4, [rsp + 0x40]
    movdqu xmm5, [rsp + 0x50]
    movdqu xmm6, [rsp + 0x60]
    movdqu xmm7, [rsp + 0x70]
    movdqu xmm8, [rsp + 0x80]
    movdqu xmm9, [rsp + 0x90]
    movdqu xmm10, [rsp + 0xA0]
    movdqu xmm11, [rsp + 0xB0]
    movdqu xmm12, [rsp + 0xC0]
    movdqu xmm13, [rsp + 0xD0]
    movdqu xmm14, [rsp + 0xE0]
    movdqu xmm15, [rsp + 0xF0]
    add rsp, 256
    mov rdi, [rsp + 32]
    test rdi, rdi
    jz 33f
    inc qword ptr [rdi + {rets}]
33:
    cmp eax, 3
    je 50f
    jmp 5f
2:
    mov eax, [r15 + {rax}]
    mov ecx, [r15 + {rcx}]
    jmp 23f
23:
    cpuid
24:
    mov [r15 + {rax}], rax
    mov [r15 + {rbx}], rbx
    mov [r15 + {rcx}], rcx
    mov [r15 + {rdx}], rdx
    jmp 5f
20:
    mov eax, 0x40000005
    mov [r15 + {rax}], rax
    mov eax, 0x7263694D
    mov [r15 + {rbx}], rax
    mov eax, 0x666F736F
    mov [r15 + {rcx}], rax
    mov eax, 0x76482074
    mov [r15 + {rdx}], rax
    jmp 5f
21:
    mov eax, 0x31237648
    mov [r15 + {rax}], rax
    xor eax, eax
    mov [r15 + {rbx}], rax
    mov [r15 + {rcx}], rax
    mov [r15 + {rdx}], rax
    jmp 5f
22:
    xor eax, eax
    mov [r15 + {rax}], rax
    mov [r15 + {rbx}], rax
    mov [r15 + {rcx}], rax
    mov [r15 + {rdx}], rax
    jmp 5f
25:
    mov eax, 0x585D
    mov [r15 + {rax}], rax
    mov eax, 0x000A0000
    mov [r15 + {rbx}], rax
    xor eax, eax
    mov [r15 + {rcx}], rax
    mov [r15 + {rdx}], rax
    jmp 5f
3:
    wbinvd
    jmp 5f
4:
    mov rax, cr4
    or  rax, 0x40000
    mov cr4, rax
    mov ecx, [r15 + {rcx}]
    mov eax, [r15 + {rax}]
    mov edx, [r15 + {rdx}]
    xsetbv
    jmp 5f
5:
    mov rdx, 0x440C
    vmread rax, rdx
    mov rdx, 0x681E
    vmread rcx, rdx
    add rcx, rax
    vmwrite rdx, rcx
50:
    mov r11, [rsp + 32]
    test r11, r11
    jz 52f
    mov rcx, [r11 + {t_ent}]
    test rcx, rcx
    jz 52f
    rdtsc
    shl rdx, 32
    or  rax, rdx
    sub rax, rcx
    add qword ptr [r11 + {t_tot}], rax
    inc qword ptr [r11 + {t_n}]
52:
    mov rax, [r15 + {rax}]
    mov rcx, [r15 + {rcx}]
    mov rdx, [r15 + {rdx}]
    mov rbx, [r15 + {rbx}]
    mov rbp, [r15 + {rbp}]
    mov rsi, [r15 + {rsi}]
    mov rdi, [r15 + {rdi}]
    mov r8,  [r15 + {r8}]
    mov r9,  [r15 + {r9}]
    mov r10, [r15 + {r10}]
    mov r11, [r15 + {r11}]
    mov r12, [r15 + {r12}]
    mov r13, [r15 + {r13}]
    mov r14, [r15 + {r14}]
    mov r15, [rsp]
    vmresume
6:
    mov r11, [rsp + 32]
    test r11, r11
    jz 61f
    mov rdx, 0x4400
    vmread rax, rdx
    shl rax, 32
    or  rax, 1
    mov [r11 + {vmf}], rax
61:
    hlt
    jmp 61b
7:
    mov r11, [rsp + 32]
    test r11, r11
    jz 71f
    cmp byte ptr [r11 + {under_hv}], 0
    je 30b
71:
    mov rax, [r15 + {rax}]
    mov rbx, [r15 + {rbx}]
    mov rcx, [r15 + {rcx}]
    mov rdx, [r15 + {rdx}]
    mov rbp, [r15 + {rbp}]
    mov rsi, [r15 + {rsi}]
    mov rdi, [r15 + {rdi}]
    mov r8,  [r15 + {r8}]
    mov r9,  [r15 + {r9}]
    mov r10, [r15 + {r10}]
    mov r11, [r15 + {r11}]
    mov r12, [r15 + {r12}]
    mov r13, [r15 + {r13}]
    mov r14, [r15 + {r14}]
    vmcall
    mov [r15 + {rax}], rax
    mov [r15 + {rbx}], rbx
    mov [r15 + {rcx}], rcx
    mov [r15 + {rdx}], rdx
    mov [r15 + {rbp}], rbp
    mov [r15 + {rsi}], rsi
    mov [r15 + {rdi}], rdi
    mov [r15 + {r8}],  r8
    mov [r15 + {r9}],  r9
    mov [r15 + {r10}], r10
    mov [r15 + {r11}], r11
    mov [r15 + {r12}], r12
    mov [r15 + {r13}], r13
    mov [r15 + {r14}], r14
    jmp 5b
8:
    mov ecx, [r15 + {rcx}]
    cmp ecx, {cap_msr_min}
    jb 36f
    cmp ecx, {cap_msr_max}
    jbe 30b
36:
    cmp ecx, {msr_fc}
    je 30b
    cmp ecx, {msr_apicbase}
    je 30b
    cmp ecx, {msr_x2apicid}
    je 30b
    cmp ecx, {cap_msr_min}
    jb 37f
    cmp ecx, {cap_msr_max}
    ja 37f
    test r11, r11
    jz 37f
    mov rax, [r11 + {pcpu}]
    test rax, rax
    jz 37f
    movzx edx, word ptr [r11 + {pc_idx}]
    imul rdx, rdx, {pc_size}
    add rax, rdx
    inc dword ptr [rax + {pc_pass_n}]
    mov [rax + {pc_pass_last}], ecx
37:
    rdmsr
    mov [r15 + {rax}], rax
    mov [r15 + {rdx}], rdx
    jmp 5b
80:
    mov rcx, [rsp + 8]
    mov eax, ecx
    mov [r15 + {rax}], rax
    shr rcx, 32
    mov [r15 + {rdx}], rcx
    jmp 5b
81:
    mov rcx, [rsp + 16]
    mov rax, rcx
    and eax, 0xFFFFFFFE
    mov [r15 + {rax}], rax
    shr rcx, 32
    mov [r15 + {rdx}], rcx
    jmp 5b
82:
    xor eax, eax
    mov [r15 + {rax}], rax
    mov [r15 + {rdx}], rax
    jmp 5b
9:
    mov ecx, [r15 + {rcx}]
    cmp ecx, {msr_fc}
    je 30b
    cmp ecx, {msr_proc}
    je 30b
    cmp ecx, {msr_proc2}
    je 30b
    cmp ecx, {msr_trueproc}
    je 30b
    cmp ecx, {msr_vmfunc}
    je 30b
    cmp ecx, {msr_apicbase}
    je 30b
    cmp ecx, {msr_ucode}
    je 30b
    jmp 30b
90:
    mov eax, [r15 + {rax}]
    mov edx, [r15 + {rdx}]
    shl rdx, 32
    or  rdx, rax
    mov [rsp + 8], rdx
    jmp 5b
91:
    mov eax, [r15 + {rax}]
    mov edx, [r15 + {rdx}]
    shl rdx, 32
    or  rdx, rax
    mov [rsp + 16], rdx
    jmp 5b
92:
    jmp 5b
.macro THINHV_LOAD_GPRS_RDI
    mov rax, [rdi + {rax}]
    mov rbx, [rdi + {rbx}]
    mov rcx, [rdi + {rcx}]
    mov rdx, [rdi + {rdx}]
    mov rbp, [rdi + {rbp}]
    mov rsi, [rdi + {rsi}]
    mov r8,  [rdi + {r8}]
    mov r9,  [rdi + {r9}]
    mov r10, [rdi + {r10}]
    mov r11, [rdi + {r11}]
    mov r12, [rdi + {r12}]
    mov r13, [rdi + {r13}]
    mov r14, [rdi + {r14}]
    mov r15, [rdi + {r15}]
    mov rdi, [rdi + {rdi}]
.endm
.macro THINHV_LOAD_GPRS_R15
    mov rax, [r15 + {rax}]
    mov rbx, [r15 + {rbx}]
    mov rcx, [r15 + {rcx}]
    mov rdx, [r15 + {rdx}]
    mov rbp, [r15 + {rbp}]
    mov rsi, [r15 + {rsi}]
    mov rdi, [r15 + {rdi}]
    mov r8,  [r15 + {r8}]
    mov r9,  [r15 + {r9}]
    mov r10, [r15 + {r10}]
    mov r11, [r15 + {r11}]
    mov r12, [r15 + {r12}]
    mov r13, [r15 + {r13}]
    mov r14, [r15 + {r14}]
    mov r15, [r15 + {r15}]
.endm
.macro THINHV_SAVE_XMM
    movdqu [rsp + 0x00], xmm0
    movdqu [rsp + 0x10], xmm1
    movdqu [rsp + 0x20], xmm2
    movdqu [rsp + 0x30], xmm3
    movdqu [rsp + 0x40], xmm4
    movdqu [rsp + 0x50], xmm5
    movdqu [rsp + 0x60], xmm6
    movdqu [rsp + 0x70], xmm7
    movdqu [rsp + 0x80], xmm8
    movdqu [rsp + 0x90], xmm9
    movdqu [rsp + 0xA0], xmm10
    movdqu [rsp + 0xB0], xmm11
    movdqu [rsp + 0xC0], xmm12
    movdqu [rsp + 0xD0], xmm13
    movdqu [rsp + 0xE0], xmm14
    movdqu [rsp + 0xF0], xmm15
.endm
.macro THINHV_REST_XMM
    movdqu xmm0, [rsp + 0x00]
    movdqu xmm1, [rsp + 0x10]
    movdqu xmm2, [rsp + 0x20]
    movdqu xmm3, [rsp + 0x30]
    movdqu xmm4, [rsp + 0x40]
    movdqu xmm5, [rsp + 0x50]
    movdqu xmm6, [rsp + 0x60]
    movdqu xmm7, [rsp + 0x70]
    movdqu xmm8, [rsp + 0x80]
    movdqu xmm9, [rsp + 0x90]
    movdqu xmm10, [rsp + 0xA0]
    movdqu xmm11, [rsp + 0xB0]
    movdqu xmm12, [rsp + 0xC0]
    movdqu xmm13, [rsp + 0xD0]
    movdqu xmm14, [rsp + 0xE0]
    movdqu xmm15, [rsp + 0xF0]
.endm
.macro THINHV_LOAD_XMM_L1
    movdqu xmm0, [r11 + {xmm01} + 0x00]
    movdqu xmm1, [r11 + {xmm01} + 0x10]
    movdqu xmm2, [r11 + {xmm01} + 0x20]
    movdqu xmm3, [r11 + {xmm01} + 0x30]
    movdqu xmm4, [r11 + {xmm01} + 0x40]
    movdqu xmm5, [r11 + {xmm01} + 0x50]
    movdqu xmm6, [r11 + {xmm01} + 0x60]
    movdqu xmm7, [r11 + {xmm01} + 0x70]
    movdqu xmm8, [r11 + {xmm01} + 0x80]
    movdqu xmm9, [r11 + {xmm01} + 0x90]
    movdqu xmm10, [r11 + {xmm01} + 0xA0]
    movdqu xmm11, [r11 + {xmm01} + 0xB0]
    movdqu xmm12, [r11 + {xmm01} + 0xC0]
    movdqu xmm13, [r11 + {xmm01} + 0xD0]
    movdqu xmm14, [r11 + {xmm01} + 0xE0]
    movdqu xmm15, [r11 + {xmm01} + 0xF0]
.endm
.global thinhv_enter_l2
thinhv_enter_l2:
    mov r11, rsi
    vmptrld [r11 + {vmcs02_ofs}]
    test rdx, rdx
    jz 70f
    THINHV_LOAD_XMM_L1
    THINHV_LOAD_GPRS_RDI
    vmlaunch
    jmp 71f
70:
    THINHV_LOAD_XMM_L1
    THINHV_LOAD_GPRS_RDI
    vmresume
71:
    pushfq
    pop rax
    ret
.global thinhv_trampoline2
thinhv_trampoline2:
    mov [rsp], r15
    mov r15, [rsp + 48]
    mov [r15 + {rax}], rax
    mov [r15 + {rcx}], rcx
    mov [r15 + {rdx}], rdx
    mov [r15 + {rbx}], rbx
    mov [r15 + {rbp}], rbp
    mov [r15 + {rsi}], rsi
    mov [r15 + {rdi}], rdi
    mov [r15 + {r8}],  r8
    mov [r15 + {r9}],  r9
    mov [r15 + {r10}], r10
    mov [r15 + {r11}], r11
    mov [r15 + {r12}], r12
    mov [r15 + {r13}], r13
    mov [r15 + {r14}], r14
    mov rax, [rsp]
    mov [r15 + {r15}], rax
    cli
    mov rdi, [rsp + 32]
    test rdi, rdi
    jz 59f
    test byte ptr [rdi + {hits2}], 0xFF
    jnz 59f
    cmp byte ptr [rip + {cmos_off}], 0
    jne 59f
    mov al, {p_event}
    out 0x70, al
    mov al, {phase_host}
    out 0x71, al
59:
    mov r11, [rsp + 24]
    mov rdi, [rsp + 32]
    mov rsi, r15
    test rdi, rdi
    jz 60f
    inc qword ptr [rdi + {hits2}]
60:
    sub rsp, 256
    THINHV_SAVE_XMM
    call r11
    THINHV_REST_XMM
    add rsp, 256
    mov rdi, [rsp + 32]
    test rdi, rdi
    jz 61f
    inc qword ptr [rdi + {rets2}]
61:
    cmp eax, 5
    je 66f
    cmp eax, 3
    jne 64f
62:
    THINHV_LOAD_GPRS_R15
    vmresume
    mov r15, [rsp + 48]
    mov r11, [rsp + 40]
    mov rdi, [rsp + 32]
    sub rsp, 256
    THINHV_SAVE_XMM
    call r11
    THINHV_REST_XMM
    add rsp, 256
    mov r15, [rsp + 48]
    THINHV_LOAD_GPRS_R15
    vmresume
66:
    THINHV_LOAD_GPRS_R15
    vmresume
64:
    hlt
    jmp 64b
.global thinhv_trampoline_end
thinhv_trampoline_end:
"#,
    rax = const offset_of!(GuestRegisters, rax),
    rcx = const offset_of!(GuestRegisters, rcx),
    rdx = const offset_of!(GuestRegisters, rdx),
    rbx = const offset_of!(GuestRegisters, rbx),
    rbp = const offset_of!(GuestRegisters, rbp),
    rsi = const offset_of!(GuestRegisters, rsi),
    rdi = const offset_of!(GuestRegisters, rdi),
    r8 = const offset_of!(GuestRegisters, r8),
    r9 = const offset_of!(GuestRegisters, r9),
    r10 = const offset_of!(GuestRegisters, r10),
    r11 = const offset_of!(GuestRegisters, r11),
    r12 = const offset_of!(GuestRegisters, r12),
    r13 = const offset_of!(GuestRegisters, r13),
    r14 = const offset_of!(GuestRegisters, r14),
    r15 = const offset_of!(GuestRegisters, r15),
    rip = const offset_of!(GuestRegisters, rip),
    rflags = const offset_of!(GuestRegisters, rflags),
    rsp = const offset_of!(GuestRegisters, rsp),
    hits = const offset_of!(crate::nested::Nested, hits),
    rets = const offset_of!(crate::nested::Nested, rets),
    last_reason = const offset_of!(crate::nested::Nested, last_reason),
    hits2 = const offset_of!(crate::nested::Nested, hits2),
    rets2 = const offset_of!(crate::nested::Nested, rets2),
    xmm_sp1 = const offset_of!(crate::nested::Nested, xmm_sp1),
    xmm01 = const offset_of!(crate::nested::Nested, xmm01),
    vmcs02_ofs = const offset_of!(crate::nested::Nested, vmcs02),
    msr_fc = const IA32_FEATURE_CONTROL,
    msr_proc = const IA32_VMX_PROCBASED_CTLS,
    msr_proc2 = const IA32_VMX_PROCBASED_CTLS2,
    msr_trueproc = const IA32_VMX_TRUE_PROCBASED_CTLS,
    msr_vmfunc = const IA32_VMX_VMFUNC_CAP,
    msr_ucode = const IA32_BIOS_UPDT_TRIG,
    cap_msr_min = const CAP_MSR_MIN,
    cap_msr_max = const CAP_MSR_MAX,
    pcpu = const offset_of!(crate::nested::Nested, pcpu),
    pc_idx = const offset_of!(crate::nested::Nested, pc_idx),
    pc_size = const core::mem::size_of::<crate::nested::PerCpu>(),
    pc_pass_n = const offset_of!(crate::nested::PerCpu, msr_pass_n),
    pc_pass_last = const offset_of!(crate::nested::PerCpu, msr_pass_last),
    msr_apicbase = const 0x1Bu32,
    msr_x2apicid = const 0x802u32,
    under_hv = const offset_of!(crate::nested::Nested, under_hv),
    armed = const offset_of!(crate::nested::Nested, armed),
    pm_n = const offset_of!(crate::nested::Nested, pm_n),
    t_ent = const offset_of!(crate::nested::Nested, t_ent),
    t_tot = const offset_of!(crate::nested::Nested, t_tot),
    t_n = const offset_of!(crate::nested::Nested, t_n),
    vmf = const offset_of!(crate::nested::Nested, stats2) + 7 * 8,
    g_rip = const crate::vmxdef::G_RIP,
    magic0 = const crate::cmos::MAGIC0,
    magic1 = const crate::cmos::MAGIC1,
    p_magic0 = const crate::cmos::P_MAGIC0,
    p_magic1 = const crate::cmos::P_MAGIC1,
    p_event = const crate::cmos::P_EVENT,
    phase_host = const crate::phase::HOST_L2,
    p_reason_lo = const crate::cmos::P_REASON_LO,
    p_reason_hi = const crate::cmos::P_REASON_HI,
    p_count = const crate::cmos::P_COUNT,
    p_rip0 = const crate::cmos::P_RIP0,
    p_rip1 = const crate::cmos::P_RIP1,
    p_rip2 = const crate::cmos::P_RIP2,
    p_rip3 = const crate::cmos::P_RIP3,
    p_rip4 = const crate::cmos::P_RIP4,
    cmos_off = sym crate::cmos::OFF,
);

pub fn virtualize(
    bs: &BootServices,
    rt: Option<&crate::rtimg::RuntimeImage>,
    jr: *mut crate::journal::Journal,
) -> bool {
    use crate::journal::{code, push};
    let (_, _, ecx1, _) = cpuid(1, 0);
    if ecx1 & (1 << 5) == 0 {
        log::warn!("thinhv: VMX not supported, normal chainload");
        return false;
    }
    let under_hv = ecx1 & (1 << 31) != 0;
    log::info!("vmm: enter (VMX ok, under_hv={}, j={})", if under_hv { 1 } else { 0 }, unsafe { crate::journal::entries(jr) });
    unsafe { push(jr, code::VMM_ENTER, ecx1 as u64) };
    let prev = unsafe { crate::cmos::take_prev() };
    let prev_cmos = if prev.ok {
        let v = (prev.event as u64)
            | ((prev.code as u64) << 8)
            | ((prev.hits as u64) << 24)
            | (1u64 << 32);
        log::info!(
            "vmm: post-mortem of the previous boot: event={} ({}) code=0x{:X} exit={}",
            prev.event,
            crate::cmos::event_name(prev.event),
            prev.code,
            prev.hits
        );
        unsafe { push(jr, code::CMOS_PREV, v) };
        v
    } else {
        log::info!("vmm: no post-mortem from the previous boot");
        0
    };
    let chk = unsafe { crate::cmos::self_check_detail() };
    let (probe_ok, probe_mask, _, _) = unsafe { crate::cmos::test_area(CMOS_PROBE_BASE) };
    let cells = unsafe { crate::cmos::test_cells() };
    unsafe {
        core::ptr::write_volatile(
            &raw mut CMOS_SELF,
            (chk.ok as u64)
                | ((chk.mask_fail as u64) << 8)
                | (u64::from_le_bytes([
                    chk.read_val[0], chk.read_val[1], chk.read_val[2], chk.read_val[3], chk.read_val[4],
                    chk.read_val[5], 0, 0,
                ]) << 16),
        );
        core::ptr::write_volatile(
            &raw mut CMOS_PROBE,
            (CMOS_PROBE_BASE as u64)
                | ((probe_ok as u64) << 8)
                | ((probe_mask as u64) << 16)
                | ((cells as u64) << 32),
        );
    }
    log::info!(
        "vmm: CMOS channel {} mask=0x{:X} | area 0x{:X}: {} mask=0x{:X} | cells 0x{:04X}",
        if chk.ok { "verified (writes and reads back)" } else { "BROKEN: does not read back what it writes" },
        chk.mask_fail,
        CMOS_PROBE_BASE,
        if probe_ok { "writable" } else { "not writable" },
        probe_mask,
        cells
    );
    unsafe {
        push(
            jr,
            code::CMOS_CHECK,
            (chk.ok as u64)
                | ((chk.mask_fail as u64) << 8)
                | ((probe_ok as u64) << 16)
                | ((probe_mask as u64) << 24)
                | ((CMOS_PROBE_BASE as u64) << 32),
        )
    };
    let bb = unsafe { crate::nested::marker_present(bs, uefi::cstr16!("THINHV-BB.ON")) };
    let fb = if bb {
        log::info!("vmm: black box enabled (THINHV-BB.ON)");
        unsafe { push(jr, code::VMM_FB, 1) };
        capture_fb(bs, jr)
    } else {
        log::info!("vmm: black box disabled (no THINHV-BB.ON)");
        unsafe { push(jr, code::VMM_FB, 0) };
        crate::nested::FbInfo::NONE
    };
    log::info!("vmm: after FB (j={})", unsafe { crate::journal::entries(jr) });

    let vmxon_region = alloc_runtime(bs, 0x1000, false) as *mut u32;
    let vmcs_region = alloc_runtime(bs, 0x1000, false) as *mut u32;
    let msr_bitmap = alloc_runtime(bs, 0x1000, false) as u64;
    let basic = rdmsr(IA32_VMX_BASIC);
    let usa_true = basic & (1 << 55) != 0;
    msr_bitmap_set(msr_bitmap, IA32_FEATURE_CONTROL, true, false);
    msr_bitmap_set(msr_bitmap, IA32_BIOS_UPDT_TRIG, false, true);
    msr_bitmap_set(msr_bitmap, 0x830, false, true);
    msr_bitmap_set(msr_bitmap, 0x1B, true, true);
    msr_bitmap_set(msr_bitmap, 0x802, true, false);
    crate::ser!(
        "| msr: vmcs01 traps: ICR 0x830 write armed={} (byte 0x{:x}); apic_base 0x1b read armed={} write armed={}; x2apic 0x802 read armed={}\r\n",
        msr_bitmap_test(msr_bitmap, 0x830, true),
        0x800u32 + 0x830 / 8,
        msr_bitmap_test(msr_bitmap, 0x1B, false),
        msr_bitmap_test(msr_bitmap, 0x1B, true),
        msr_bitmap_test(msr_bitmap, 0x802, false)
    );
    let mut trapped = 0u32;
    for idx in CAP_MSR_MIN..=CAP_MSR_MAX {
        if matches!(idx, 0x48D..=0x490) && !usa_true {
            continue;
        }
        msr_bitmap_set(msr_bitmap, idx, true, false);
        trapped += 1;
    }
    crate::ser!(
        "| msr: capability 0x{:x}..0x{:x}: the bitmap traps {} indexes (0x48d..0x490 included={}); assembly: same interval to the engine\r\n",
        CAP_MSR_MIN,
        CAP_MSR_MAX,
        trapped,
        if usa_true { 1 } else { 0 }
    );
    let gate_on = unsafe { crate::nested::marker_present(bs, uefi::cstr16!("THINHV-GATE.ON")) };
    set_gate_open(gate_on);
    unsafe { push(jr, code::GATE_MODE, if gate_on { 1 } else { 0 }) };
    log::info!(
        "vmm: gate {} (THINHV-GATE.ON {})",
        if gate_on { "OPEN for an experiment" } else { "derived from support" },
        if gate_on { "present" } else { "missing" }
    );
    let eptp_pml4 = build_identity(bs, true);
    let host_pml4 = build_identity(bs, false);
    let host_stack = alloc_runtime(bs, 32 * 0x1000, false) as u64;
    let host_stack_top = host_stack + 32 * 0x1000 - 64;
    let regs_box = alloc_runtime(bs, 0x1000, false) as *mut GuestRegisters;
    let host_stack2 = alloc_runtime(bs, 32 * 0x1000, false) as u64;
    let host_stack2_top = host_stack2 + 32 * 0x1000 - 64;
    let regs02_box = alloc_runtime(bs, 0x1000, false) as *mut GuestRegisters;

    let (guest_gdt_base, guest_gdt_limit, guest_tss, guest_tr_sel) = build_guest_gdt(bs);
    let (host_gdt_base, _host_gdt_limit, host_tss, host_cs, host_tr) = build_host_gdt(bs);

    let tramp_src = thinhv_trampoline as *const () as *const u8;
    let tramp_len = (thinhv_trampoline_end as *const () as usize) - tramp_src as usize;
    assert!(tramp_len > 0 && tramp_len < 0x1000, "thinhv: trampoline of unexpected size");
    let tramp = alloc_runtime(bs, 0x1000, true) as *mut u8;
    unsafe { core::ptr::copy_nonoverlapping(tramp_src, tramp, tramp_len) };
    let host_rip = tramp as u64;
    let tramp_at = |f: *const ()| -> u64 {
        tramp as u64 + (f as usize).wrapping_sub(thinhv_trampoline as *const () as usize) as u64
    };
    let host_rip2 = tramp_at(thinhv_trampoline2 as *const ());
    let enter_l2 = tramp_at(thinhv_enter_l2 as *const ());
    log::info!("vmm: GDT and trampoline ready (j={})", unsafe { crate::journal::entries(jr) });
    unsafe { push(jr, code::VMM_TRAMP, host_rip) };

    let eptp = eptp_pml4 | 6 | (3 << 3);

    unsafe {
        *(host_stack_top as *mut u64) = 0;
        *((host_stack_top + 48) as *mut u64) = regs_box as u64;
        *(host_stack2_top as *mut u64) = 0;
        *((host_stack2_top + 48) as *mut u64) = regs02_box as u64;
    }

    let nested_ctx = unsafe {
        crate::nested::init(
            bs,
            crate::nested::HostEnv {
                vmcs01: vmcs_region as u64,
                eptp,
                msr_bitmap,
                host_pml4,
                host_gdt_base,
                host_tss,
                host_cs,
                host_tr,
                host_rsp2: host_stack2_top,
                host_rip2,
                enter_l2,
                regs02: regs02_box,
                fb,
                under_hv,
                journal: jr,
                prev_cmos,
                prev_payload: prev.payload,
                prev_event: prev.event,
            },
        )
    };
    unsafe { push(jr, code::VMM_ENGINE, nested_ctx as u64) };
    let nested_engine: u64 = match rt {
        Some(r) => r.at(crate::nested::exit_entry as *const ()) as u64,
        None => crate::nested::exit_entry as *const () as u64,
    };
    let nested_engine2: u64 = match rt {
        Some(r) => r.at(crate::nested::exit_entry2 as *const ()) as u64,
        None => crate::nested::exit_entry2 as *const () as u64,
    };
    let reflect_failed: u64 = match rt {
        Some(r) => r.at(crate::nested::reflect_failed as *const ()) as u64,
        None => crate::nested::reflect_failed as *const () as u64,
    };
    unsafe {
        *((host_stack_top + 24) as *mut u64) = nested_engine;
        *((host_stack_top + 32) as *mut u64) = nested_ctx as u64;
        *((host_stack2_top + 24) as *mut u64) = nested_engine2;
        *((host_stack2_top + 32) as *mut u64) = nested_ctx as u64;
        *((host_stack2_top + 40) as *mut u64) = reflect_failed;
    }
    log::info!("vmm: engine ready ctx=0x{:X} (j={})", nested_ctx as u64, unsafe { crate::journal::entries(jr) });

    let multi = unsafe { crate::nested::marker_present(bs, uefi::cstr16!("\\EFI\\THINHV\\MULTI-CORE.ON")) };
    crate::ser!("| vmm: multi-core {}\r\n", if multi { "ON (MULTI-CORE.ON)" } else { "off (no MULTI-CORE.ON)" });
    {
        let ab = rdmsr(0x1B);
        let fc = rdmsr(IA32_FEATURE_CONTROL);
        let vb = rdmsr(IA32_VMX_BASIC) as u32;
        let (_, _, ecx1, _) = cpuid(1, 0);
        crate::ser!(
            "| bsp: state apic_base=0x{:x} x2apic={} feat_ctl=0x{:x} vmx={} vmx_basic=0x{:x} cpuid_ecx=0x{:x}\r\n",
            ab, if ab & (1 << 10) != 0 { 1 } else { 0 }, fc,
            if ecx1 & (1 << 5) != 0 { 1 } else { 0 }, vb, ecx1
        );
    }
    if multi {
        let n_ap = unsafe {
            prepare_aps(
                bs, rt, nested_ctx, host_rip, eptp, msr_bitmap, host_pml4,
                guest_gdt_base, guest_gdt_limit, guest_tss, guest_tr_sel,
                host_gdt_base, host_tss, host_cs, host_tr,
                nested_engine2, reflect_failed,
            )
        };
        if n_ap == 0 {
            crate::ser!("| vmm: ApBoot NOT prepared (pool or pages missing)\r\n");
        } else {
            crate::ser!("| vmm: ApBoot prepared for {} APs (MULTI-CORE-ALL.ON decides how many)\r\n", n_ap);
            let mut k = 1usize;
            while k <= n_ap {
                let b = ap_boot_of(k);
                if !b.is_null() {
                    let bb = unsafe { &*b };
                    crate::ser!("| vmm: ApBoot[{}] @0x{:x} pc=0x{:x} ctx=0x{:x} stack=0x{:x} vmcs01=0x{:x}\r\n",
                        k, b as u64, bb.pc, bb.ctx, bb.host_stack_top, bb.vmcs01_pa);
                }
                k += 1;
            }
            unsafe { push(jr, code::VMM_TRAMP, ap_boot_ptr() as u64) };
        }
    }

    let mut regs = GuestRegisters::default();
    let already = unsafe { thinhv_capture(&mut regs) };
    if already != 0 {
        unsafe { crate::nested::selftest(bs, nested_ctx) };
        return true;
    }
    regs.rax = 1;
    unsafe { *regs_box = regs };
    log::info!("vmm: pre-cli, VMX sequence (j={})", unsafe { crate::journal::entries(jr) });
    unsafe { push(jr, code::VMM_PRECLI, regs.rip) };
    let _ = unsafe { flush_journal(bs, jr, "snapshot pre-cli") };

    unsafe { asm!("cli", options(nomem, nostack)) };
    unsafe { crate::cmos::stage(crate::cmos::STAGE_POST_CLI) };
    crate::dbg::write("vmm: post-cli, VMX sequence\r\n");

    let fc = rdmsr(IA32_FEATURE_CONTROL);
    unsafe { push(jr, code::VMM_FEATURE_CONTROL, fc) };
    if fc & 1 == 0 {
        wrmsr(IA32_FEATURE_CONTROL, fc | 1 | (1 << 2));
    } else if fc & (1 << 2) == 0 {
        log::error!("thinhv: VMX locked by the BIOS (FEATURE_CONTROL)");
        crate::ser!("| virt: FEATURE_CONTROL locked by the BIOS (fc=0x{:x})\r\n", fc);
        unsafe { asm!("sti", options(nomem, nostack)) };
        let _ = unsafe { flush_journal(bs, jr, "FEATURE_CONTROL locked") };
        return false;
    }

    let cr0_f0 = rdmsr(IA32_VMX_CR0_FIXED0);
    let cr0_f1 = rdmsr(IA32_VMX_CR0_FIXED1);
    let cr4_f0 = rdmsr(IA32_VMX_CR4_FIXED0);
    let cr4_f1 = rdmsr(IA32_VMX_CR4_FIXED1);
    crate::ser!("| virt: before VMXON cr0=0x{:x} cr4=0x{:x} vmx already on={} fc=0x{:x}\r\n",
        read_cr0(), read_cr4(), (read_cr4() & CR4_VMXE) != 0, fc);
    write_cr0((read_cr0() | cr0_f0) & cr0_f1);
    write_cr4(((read_cr4() | cr4_f0) & cr4_f1) | CR4_VMXE);
    unsafe { push(jr, code::VMM_CR, read_cr4()) };

    let rev = (rdmsr(IA32_VMX_BASIC) as u32) & 0x7FFF_FFFF;
    unsafe {
        *vmxon_region = rev;
        *vmcs_region = rev;
    }

    unsafe { crate::cmos::stage(crate::cmos::STAGE_VMXON) };
    if !vmxon(vmxon_region as u64) {
        crate::dbg::write("vmm: VMXON FAILED\r\n");
        log::error!("thinhv: VMXON failed");
        crate::ser!("| virt: VMXON FAILED fc=0x{:x} cr4=0x{:x} rev=0x{:x}\r\n", fc, read_cr4(), rev);
        unsafe { asm!("sti", options(nomem, nostack)) };
        let _ = unsafe { flush_journal(bs, jr, "VMXON failed") };
        return false;
    }
    crate::dbg::write("vmm: VMXON ok\r\n");
    unsafe { push(jr, code::VMM_VMXON, vmxon_region as u64) };
    if !vmclear(vmcs_region as u64) || !vmptrld(vmcs_region as u64) {
        crate::dbg::write("vmm: VMCLEAR/VMPTRLD FAILED\r\n");
        log::error!("thinhv: VMCLEAR/VMPTRLD failed");
        crate::ser!("| virt: VMCLEAR/VMPTRLD FAILED (vmxon ok)\r\n");
        vmxoff();
        unsafe { asm!("sti", options(nomem, nostack)) };
        let _ = unsafe { flush_journal(bs, jr, "VMCLEAR/VMPTRLD failed") };
        return false;
    }
    crate::dbg::write("vmm: VMCS loaded\r\n");
    unsafe { push(jr, code::VMM_VMCS, vmcs_region as u64) };

    if setup_vmcs(&regs, SetupCtx {
        eptp,
        msr_bitmap,
        host_pml4,
        host_stack_top,
        host_rip,
        guest_gdt_base,
        guest_gdt_limit,
        guest_tss,
        guest_tr_sel,
        host_gdt_base,
        host_tss,
        host_cs,
        host_tr,
        mode: 0,
    }).is_err() {
        crate::dbg::write("vmm: setup_vmcs FAILED\r\n");
        crate::ser!("| virt: setup_vmcs FAILED\r\n");
        vmxoff();
        unsafe { asm!("sti", options(nomem, nostack)) };
        let _ = unsafe { flush_journal(bs, jr, "setup_vmcs failed") };
        return false;
    }
    crate::serial::init();
    crate::serial::put_str("\r\n| ===== thinhv: serial channel active =====\r\n");
    crate::dbg::write("vmm: VMCS setup ok, pre-VMLAUNCH\r\n");
    unsafe { crate::cmos::stage(crate::cmos::STAGE_VMCS) };
    unsafe {
        for idx in [
            IA32_FEATURE_CONTROL,
            IA32_VMX_PROCBASED_CTLS,
            IA32_VMX_PROCBASED_CTLS2,
            IA32_VMX_TRUE_PROCBASED_CTLS,
            IA32_VMX_VMFUNC_CAP,
        ] {
            push(jr, code::NATIVE, idx as u64);
            push(jr, code::NATIVE, rdmsr(idx));
        }
    }
    unsafe { push(jr, code::VMM_SETUP, 0) };

    let basic = rdmsr(IA32_VMX_BASIC);
    let have_true = basic & (1 << 55) != 0;
    unsafe {
        crate::nested::note_caps(
            nested_ctx,
            [
                basic,
                rdmsr(IA32_VMX_PINBASED_CTLS),
                rdmsr(IA32_VMX_PROCBASED_CTLS),
                rdmsr(IA32_VMX_PROCBASED_CTLS2),
                if have_true { rdmsr(IA32_VMX_TRUE_PROCBASED_CTLS) } else { 0 },
                rdmsr(IA32_VMX_MISC),
                rdmsr(IA32_VMX_EPT_VPID_CAP),
                vmread(C_PINBASED),
                vmread(C_PROCBASED),
                vmread(C_PROCBASED2),
                vmread(C_EXIT_CTLS),
                vmread(C_ENTRY_CTLS),
            ],
        );
    }

    unsafe { push(jr, code::VMM_PRELAUNCH, host_rip) };
    crate::serial::put_str("| vmm: about to VMLAUNCH L1, host_rip=");
    crate::serial::hex16(host_rip);
    crate::serial::put_str("\r\n");
    unsafe { thinhv_launch(regs_box) };
    crate::serial::put_str("| vmm: L1 VMLAUNCH FAILED (returned to the caller)\r\n");

    crate::dbg::write("vmm: VMLAUNCH FAILED (see VM-instr error in the log)\r\n");
    let vm_err = vmread(0x4400);
    crate::ser!("| virt: VMLAUNCH failed, vm_instr_error=0x{:x}\r\n", vm_err);
    vmxoff();
    unsafe { asm!("sti", options(nomem, nostack)) };
    log::error!("thinhv: VMLAUNCH failed, VM-instr error = {}", vm_err);
    unsafe { push(jr, code::VMM_LAUNCH_FAILED, vm_err) };
    let _ = unsafe { flush_journal(bs, jr, "VMLAUNCH failed") };
    false
}

pub unsafe fn stage_no(bs: &BootServices, n: *mut crate::nested::Nested, k: u8) {
    use uefi::CStr16;
    if n.is_null() {
        return;
    }
    let jr = unsafe { (*n).journal };
    let name: &CStr16 = match k {
        1 => uefi::cstr16!("THINHV-T1.LOG"),
        2 => uefi::cstr16!("THINHV-T2.LOG"),
        3 => uefi::cstr16!("THINHV-T3.LOG"),
        4 => uefi::cstr16!("THINHV-T4.LOG"),
        5 => uefi::cstr16!("THINHV-T5.LOG"),
        6 => uefi::cstr16!("THINHV-T6.LOG"),
        7 => uefi::cstr16!("THINHV-T7.LOG"),
        8 => uefi::cstr16!("THINHV-T8.LOG"),
        _ => uefi::cstr16!("THINHV-T9.LOG"),
    };
    let mut t = alloc::string::String::new();
    t.push_str("thinhv: self-test stage\r\n");
    unsafe { crate::journal::to_text(jr, &mut t) };
    unsafe { crate::nested::write_log(bs, name, &t) };
}
unsafe fn flush_journal(bs: &BootServices, jr: *mut crate::journal::Journal, note: &str) -> bool {
    let mut t = alloc::string::String::new();
    t.push_str("thinhv: boot journal (");
    t.push_str(note);
    t.push_str(")\r\n");
    unsafe { crate::journal::to_text(jr, &mut t) };
    unsafe { crate::nested::write_log(bs, uefi::cstr16!("THINHV-BOOT.LOG"), &t) }
}

#[repr(C)]
pub struct ApBoot {
    pub magic: u64,
    pub idx: u32,
    pub cur_state: u32,
    pub pc: u64,
    pub ctx: u64,
    pub regs_box: u64,
    pub host_stack_top: u64,
    pub host_rip: u64,
    pub vmxon_pa: u64,
    pub vmcs01_pa: u64,
    pub eptp: u64,
    pub msr_bitmap: u64,
    pub host_pml4: u64,
    pub guest_gdt_base: u64,
    pub guest_gdt_limit: u64,
    pub guest_tss: u64,
    pub guest_tr_sel: u64,
    pub host_gdt_base: u64,
    pub host_tss: u64,
    pub host_cs: u64,
    pub host_tr: u64,
    pub rev: u32,
    pub vm_err: u32,
    pub cr3_waiting: u64,
    pub apic_madt: [u32; 8],
    pub apic_madt_n: u32,
}

pub const AP_MAGIC: u64 = 0x4150_4431_3331_0001;

const AP_BOOT_N: usize = 8;
static mut AP_BOOT: [u64; AP_BOOT_N] = [0; AP_BOOT_N];
static mut AP_PREPARED: usize = 0;

pub fn ap_boot_of(i: usize) -> *mut ApBoot {
    if i < AP_BOOT_N {
        unsafe { AP_BOOT[i] as *mut ApBoot }
    } else {
        core::ptr::null_mut()
    }
}

pub fn ap_boot_ptr() -> *mut ApBoot {
    ap_boot_of(1)
}

pub fn multiprocessor() -> bool {
    unsafe { AP_PREPARED != 0 }
}

pub fn ap_count() -> usize {
    unsafe { AP_PREPARED }
}

pub unsafe fn ap_virtualized(out: &mut [(u32, u32); 8]) -> usize {
    let mut n = 0usize;
    let mut k = 1usize;
    while k <= ap_count() && n < out.len() {
        let b = ap_boot_of(k);
        let pc = if b.is_null() { core::ptr::null() } else { unsafe { (*b).pc as *const crate::nested::PerCpu } };
        if !pc.is_null() && unsafe { (*pc).self_test } & 1 != 0 {
            out[n] = unsafe { ((*pc).apic_cpuid, (*pc).apic_x2) };
            n += 1;
        }
        k += 1;
    }
    n
}

pub unsafe fn ap_compare_madt(apic: [u32; 8], n: u32) {
    let n = n.min(8) as usize;
    let how_many_n = ap_count();
    if how_many_n == 0 {
        return;
    }
    let mut k = 1usize;
    while k <= how_many_n {
        let b = ap_boot_of(k);
        if !b.is_null() {
            unsafe {
                (*b).apic_madt = apic;
                (*b).apic_madt_n = n as u32;
            }
            let pc = unsafe { (*b).pc as *const crate::nested::PerCpu };
            if !pc.is_null() {
                let (c1, cx2, st, boot_state) = unsafe {
                    ((*pc).apic_cpuid, (*pc).apic_x2, (*pc).self_test, (*pc).boot_state)
                };
                let id = if cx2 != 0 { cx2 } else { c1 };
                let mut is_found = false;
                let mut q = 0usize;
                while q < n {
                    if apic[q] == id || apic[q] == c1 {
                        is_found = true;
                    }
                    q += 1;
                }
                crate::ser!(
                    "| ap{}: selftest=0x{:x} (1=L1 2=cpuid 4=cr3 8=cr3 same as BSP 16=x2apic) apic_cpuid=0x{:x} apic_x2=0x{:x} boot=0x{:x} madt_n={} found={}\r\n",
                    k,
                    st,
                    c1,
                    cx2,
                    boot_state,
                    n,
                    if is_found { 1 } else { 0 }
                );
            }
        }
        k += 1;
    }
    let mut q = 0usize;
    while q < n {
        crate::ser!("| madt[{}]=0x{:x}\r\n", q, apic[q]);
        q += 1;
    }
    crate::serial::await_empty();
}

#[allow(clippy::too_many_arguments)]
unsafe fn prepare_aps(
    bs: &BootServices,
    rt: Option<&crate::rtimg::RuntimeImage>,
    bsp: *mut crate::nested::Nested,
    host_rip: u64,
    eptp: u64,
    msr_bitmap: u64,
    host_pml4: u64,
    guest_gdt_base: u64,
    guest_gdt_limit: u16,
    guest_tss: u64,
    guest_tr_sel: u16,
    host_gdt_base: u64,
    host_tss: u64,
    host_cs: u16,
    host_tr: u16,
    engine2: u64,
    reflect_failed: u64,
) -> usize {
    if bsp.is_null() {
        return 0;
    }
    let at = |f: *const ()| -> u64 {
        match rt {
            Some(r) => r.at(f) as u64,
            None => f as u64,
        }
    };
    let engine1 = at(crate::nested::exit_entry_ap as *const ());
    let pool = unsafe { (*bsp).ap_pool as *const crate::nested::ApPool };
    if pool.is_null() {
        return 0;
    }
    let how_many_n = unsafe { (*pool).prepared as usize };
    let pc_base = unsafe { (*bsp).pcpu } as *mut crate::nested::PerCpu;
    if pc_base.is_null() {
        return 0;
    }
    let mut done = 0usize;
    let mut i = 1usize;
    while i <= how_many_n && i < AP_BOOT_N {
        let ctx = unsafe { crate::nested::ap_prepare(bsp, i, engine1, engine2, reflect_failed) };
        if ctx.is_null() {
            break;
        }
        let page = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1)
        {
            Ok(a) => {
                unsafe { core::ptr::write_bytes(a as *mut u8, 0, 0x1000) };
                a
            }
            Err(_) => break,
        };
        let b = page as *mut ApBoot;
        let bitmap_ap = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
            Ok(a) => {
                unsafe {
                    core::ptr::write_bytes(a as *mut u8, 0, 0x1000);
                    core::ptr::copy_nonoverlapping(msr_bitmap as *const u8, a as *mut u8, 0x800);
                }
                msr_bitmap_set(a, IA32_BIOS_UPDT_TRIG, false, true);
                a
            }
            Err(_) => msr_bitmap,
        };
        crate::ser!(
            "| msr: AP {} bitmap: write 0x79 (microcode) armed={} own={}\r\n",
            i,
            msr_bitmap_test(bitmap_ap, IA32_BIOS_UPDT_TRIG, true),
            bitmap_ap != msr_bitmap
        );
        unsafe {
            (*b).magic = AP_MAGIC;
            (*b).idx = i as u32;
            (*b).pc = pc_base.add(i) as u64;
            (*b).ctx = ctx as u64;
            (*b).regs_box = (*pool).regs_pa[i];
            (*b).host_stack_top = (*pc_base.add(i)).host_stack;
            (*b).host_rip = host_rip;
            (*b).vmxon_pa = (*pool).vmxon_pa[i];
            (*b).vmcs01_pa = (*pool).vmcs01_pa[i];
            (*b).eptp = eptp;
            (*b).msr_bitmap = bitmap_ap;
            (*b).host_pml4 = host_pml4;
            (*b).guest_gdt_base = guest_gdt_base;
            (*b).guest_gdt_limit = guest_gdt_limit as u64;
            (*b).guest_tss = guest_tss;
            (*b).guest_tr_sel = guest_tr_sel as u64;
            (*b).host_gdt_base = host_gdt_base;
            (*b).host_tss = host_tss;
            (*b).host_cs = host_cs as u64;
            (*b).host_tr = host_tr as u64;
            (*b).rev = (rdmsr(IA32_VMX_BASIC) as u32) & 0x7FFF_FFFF;
            (*b).cr3_waiting = read_cr3();
            AP_BOOT[i] = b as u64;
        }
        done += 1;
        i += 1;
    }
    unsafe { AP_PREPARED = done };
    crate::ser!(
        "| ap: MSR read bitmap aligned with the BSP for {} APs (native writes)\r\n",
        done
    );
    done
}

pub extern "efiapi" fn ap_init_vmx(arg: *mut core::ffi::c_void) {
    let b = arg as *mut ApBoot;
    if b.is_null() {
        return;
    }
    if unsafe { (*b).magic } != AP_MAGIC {
        return;
    }
    unsafe { asm!("cli", options(nomem, nostack)) };
    let p = unsafe { (*b).pc as *mut crate::nested::PerCpu };
    if !p.is_null() {
        unsafe { (*p).boot_state = 1 };
    }
    let mut regs = GuestRegisters::default();
    let already_on = unsafe { thinhv_capture(&mut regs) };
    if already_on != 0 {
        if !p.is_null() {
            let mut st = 1u32;
            let (maxleaf, _, _, _) = cpuid(0, 0);
            let (_, ebx1, _, _) = cpuid(1, 0);
            let apic1 = (ebx1 >> 24) & 0xFF;
            st |= 2;
            let mut apic2 = 0u32;
            if maxleaf >= 0xB {
                let (_, ebx_b, _, edx_b) = cpuid(0xB, 0);
                if ebx_b & 0xFFFF != 0 {
                    apic2 = edx_b;
                    st |= 16;
                }
            }
            let cr3 = read_cr3();
            st |= 4;
            let waiting = unsafe { (*b).cr3_waiting };
            if cr3 == waiting {
                st |= 8;
            }
            let apic_base = rdmsr(0x1B);
            let feat = rdmsr(IA32_FEATURE_CONTROL);
            let vbasic = rdmsr(IA32_VMX_BASIC) as u32;
            let (_, _, ecx1, _) = cpuid(1, 0);
            unsafe {
                (*p).apic_cpuid = apic1;
                (*p).apic_x2 = apic2;
                (*p).self_test = st;
                (*p).boot_state = 4;
                (*p).apic_base = apic_base;
                (*p).feat_ctl = feat;
                (*p).vmx_basic = vbasic;
                (*p).cpuid_ecx = ecx1;
            }
        }
        return;
    }
    if !p.is_null() {
        unsafe { (*p).boot_state = 2 };
    }
    if !unsafe { ap_vmx_sequence(b, &regs) } {
        if !p.is_null() {
            unsafe { (*p).boot_state = 0xEE };
        }
        return;
    }
    regs.rax = 1;
    unsafe { core::ptr::write_volatile((*b).regs_box as *mut GuestRegisters, regs) };
    if !p.is_null() {
        unsafe { (*p).boot_state = 3 };
    }
    let rbox = unsafe { (*b).regs_box as *const GuestRegisters };
    unsafe { thinhv_launch(rbox) };
    let e = unsafe { vmread(0x4400) } as u32;
    unsafe {
        (*b).vm_err = e;
        if !p.is_null() {
            (*p).boot_state = 0xEF;
            (*p).vm_err = e;
        }
        vmxoff();
    }
}

unsafe fn ap_vmx_sequence(b: *mut ApBoot, regs: &GuestRegisters) -> bool {
    let fc = rdmsr(IA32_FEATURE_CONTROL);
    if fc & 1 == 0 {
        wrmsr(IA32_FEATURE_CONTROL, fc | 1 | (1 << 2));
    } else if fc & (1 << 2) == 0 {
        return false;
    }
    let cr0_f0 = rdmsr(IA32_VMX_CR0_FIXED0);
    let cr0_f1 = rdmsr(IA32_VMX_CR0_FIXED1);
    let cr4_f0 = rdmsr(IA32_VMX_CR4_FIXED0);
    let cr4_f1 = rdmsr(IA32_VMX_CR4_FIXED1);
    write_cr0((read_cr0() | cr0_f0) & cr0_f1);
    write_cr4(((read_cr4() | cr4_f0) & cr4_f1) | CR4_VMXE);
    if !vmxon((*b).vmxon_pa) {
        return false;
    }
    if !vmclear((*b).vmcs01_pa) || !vmptrld((*b).vmcs01_pa) {
        vmxoff();
        return false;
    }
    let ctx = SetupCtx {
        eptp: (*b).eptp,
        msr_bitmap: (*b).msr_bitmap,
        host_pml4: (*b).host_pml4,
        host_stack_top: (*b).host_stack_top,
        host_rip: (*b).host_rip,
        guest_gdt_base: (*b).guest_gdt_base,
        guest_gdt_limit: (*b).guest_gdt_limit as u16,
        guest_tss: (*b).guest_tss,
        guest_tr_sel: (*b).guest_tr_sel as u16,
        host_gdt_base: (*b).host_gdt_base,
        host_tss: (*b).host_tss,
        host_cs: (*b).host_cs as u16,
        host_tr: (*b).host_tr as u16,
        mode: 1,
    };
    if setup_vmcs(regs, ctx).is_err() {
        vmxoff();
        return false;
    }
    true
}

struct SetupCtx {
    eptp: u64,
    msr_bitmap: u64,
    host_pml4: u64,
    host_stack_top: u64,
    host_rip: u64,
    guest_gdt_base: u64,
    guest_gdt_limit: u16,
    guest_tss: u64,
    guest_tr_sel: u16,
    host_gdt_base: u64,
    host_tss: u64,
    host_cs: u16,
    host_tr: u16,
    mode: u8,
}

fn setup_vmcs(regs: &GuestRegisters, ctx: SetupCtx) -> Result<(), u32> {
    let w = |f: u32, v: u64| -> Result<(), u32> {
        if vmwrite(f, v) { Ok(()) } else { Err(f) }
    };

    let (mut guest_gdt_base, mut guest_gdt_limit, guest_tss, guest_tr_sel) =
        (ctx.guest_gdt_base, ctx.guest_gdt_limit, ctx.guest_tss, ctx.guest_tr_sel);
    if ctx.mode == 1 {
        let (gl, gb) = sgdt();
        guest_gdt_limit = gl;
        guest_gdt_base = gb;
    }
    let (idt_limit, idt_base) = sidt();

    w(G_CR0, read_cr0())?;
    w(G_CR3, read_cr3())?;
    w(G_CR4, read_cr4())?;
    w(G_EFER, rdmsr(IA32_EFER) & !EFER_LMA)?;
    w(G_DR7, read_dr7())?;
    w(G_RSP, regs.rsp)?;
    w(G_RIP, regs.rip)?;
    w(G_RFLAGS, regs.rflags)?;

    let es = read_selector(0);
    let cs = read_selector(1);
    let ss = read_selector(2);
    let ds = read_selector(3);
    let fs = read_selector(4);
    let gs = read_selector(5);

    w(G_ES_SEL, es as u64)?;
    w(G_CS_SEL, cs as u64)?;
    w(G_SS_SEL, ss as u64)?;
    w(G_DS_SEL, ds as u64)?;
    w(G_FS_SEL, fs as u64)?;
    w(G_GS_SEL, gs as u64)?;
    w(G_LDTR_SEL, 0)?;
    w(G_TR_SEL, guest_tr_sel as u64)?;

    w(G_ES_LIMIT, lsl(es) as u64)?;
    w(G_CS_LIMIT, lsl(cs) as u64)?;
    w(G_SS_LIMIT, lsl(ss) as u64)?;
    w(G_DS_LIMIT, lsl(ds) as u64)?;
    w(G_FS_LIMIT, lsl(fs) as u64)?;
    w(G_GS_LIMIT, lsl(gs) as u64)?;
    w(G_LDTR_LIMIT, 0xFFFF)?;
    w(G_TR_LIMIT, 0x67)?;

    w(G_ES_AR, vmx_ar(lar(es)) as u64)?;
    w(G_CS_AR, vmx_ar(lar(cs)) as u64)?;
    w(G_SS_AR, vmx_ar(lar(ss)) as u64)?;
    w(G_DS_AR, vmx_ar(lar(ds)) as u64)?;
    w(G_FS_AR, vmx_ar(lar(fs)) as u64)?;
    w(G_GS_AR, vmx_ar(lar(gs)) as u64)?;
    w(G_LDTR_AR, 1 << 16)?;
    w(G_TR_AR, 0x8B)?;

    w(G_ES_BASE, 0)?;
    w(G_CS_BASE, 0)?;
    w(G_SS_BASE, 0)?;
    w(G_DS_BASE, 0)?;
    w(G_FS_BASE, rdmsr(IA32_FS_BASE))?;
    w(G_GS_BASE, rdmsr(IA32_GS_BASE))?;
    w(G_LDTR_BASE, 0)?;
    w(G_TR_BASE, guest_tss)?;

    w(G_GDTR_BASE, guest_gdt_base)?;
    w(G_GDTR_LIMIT, guest_gdt_limit as u64)?;
    if ctx.mode == 1 {
        let sel = str_sel();
        match tss_from_gdt(guest_gdt_base, guest_gdt_limit, sel) {
            Some((b, l, a)) => {
                w(G_TR_SEL, sel as u64)?;
                w(G_TR_BASE, b)?;
                w(G_TR_LIMIT, l)?;
                w(G_TR_AR, a)?;
            }
            None => {}
        }
    }
    w(G_IDTR_BASE, idt_base)?;
    w(G_IDTR_LIMIT, idt_limit as u64)?;

    w(G_DEBUGCTL, rdmsr(IA32_DEBUGCTL))?;
    w(G_SYSENTER_CS, rdmsr(IA32_SYSENTER_CS))?;
    w(G_SYSENTER_ESP, rdmsr(IA32_SYSENTER_ESP))?;
    w(G_SYSENTER_EIP, rdmsr(IA32_SYSENTER_EIP))?;
    w(G_LINK_PTR, u64::MAX)?;
    w(G_ACTIVITY, 0)?;
    w(G_INTERRUPTIBILITY, 0)?;
    w(G_PENDING_DBG, 0)?;

    let (host_gdt_base, host_tss, host_cs, host_tr) = (ctx.host_gdt_base, ctx.host_tss, ctx.host_cs, ctx.host_tr);

    w(H_CR0, read_cr0())?;
    w(H_CR3, ctx.host_pml4)?;
    w(H_CR4, read_cr4())?;
    w(H_ES_SEL, 0)?;
    w(H_CS_SEL, host_cs as u64)?;
    w(H_SS_SEL, 0)?;
    w(H_DS_SEL, 0)?;
    w(H_FS_SEL, 0)?;
    w(H_GS_SEL, 0)?;
    w(H_TR_SEL, host_tr as u64)?;
    w(H_FS_BASE, rdmsr(IA32_FS_BASE))?;
    w(H_GS_BASE, rdmsr(IA32_GS_BASE))?;
    w(H_TR_BASE, host_tss)?;
    w(H_GDTR_BASE, host_gdt_base)?;
    w(H_IDTR_BASE, u64::MAX)?;
    w(H_SYSENTER_CS, 0)?;
    w(H_SYSENTER_ESP, 0)?;
    w(H_SYSENTER_EIP, 0)?;
    w(H_RSP, ctx.host_stack_top)?;
    w(H_RIP, ctx.host_rip)?;

    w(C_PINBASED, adjust_ctl(0, 0))?;
    w(C_PROCBASED, adjust_ctl(PROC_USE_MSR_BITMAP | PROC_SECONDARY, 1))?;
    let proc2 = PROC2_EPT
        | PROC2_RDTSCP
        | PROC2_INVPCID
        | PROC2_XSAVES
        | if ctx.mode == 1 { PROC2_UNRESTRICTED } else { 0 };
    w(C_PROCBASED2, adjust_ctl(proc2, 2))?;
    w(C_EXIT_CTLS, adjust_ctl(EXIT_SAVE_DEBUG | EXIT_HOST_ADDR_SPACE, 3))?;
    w(C_ENTRY_CTLS, adjust_ctl(ENTRY_LOAD_DEBUG | ENTRY_IA32E_GUEST, 4))?;
    w(C_EXCEPTION_BITMAP, if ctx.mode == 1 { 0 } else { 2 })?;
    w(C_MSR_BITMAP, ctx.msr_bitmap)?;
    w(C_EPTP, ctx.eptp)?;

    let (cr0_mask, cr4_mask) = if ctx.mode == 1 {
        (0, CR4_VMXE)
    } else {
        (cr0_f0_fixed(), cr4_f0_fixed())
    };
    w(C_CR0_MASK, cr0_mask)?;
    w(C_CR4_MASK, cr4_mask)?;
    w(C_CR0_SHADOW, read_cr0())?;
    w(C_CR4_SHADOW, read_cr4() & !CR4_VMXE)?;
    Ok(())
}

pub(crate) fn cr0_f0_fixed() -> u64 {
    vmx_cap(IA32_VMX_CR0_FIXED0) | !vmx_cap(IA32_VMX_CR0_FIXED1)
}
pub(crate) fn cr4_f0_fixed() -> u64 {
    vmx_cap(IA32_VMX_CR4_FIXED0) | !vmx_cap(IA32_VMX_CR4_FIXED1)
}
