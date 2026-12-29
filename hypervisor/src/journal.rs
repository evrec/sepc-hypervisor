use alloc::string::String;
use core::ptr;
use uefi::table::boot::{AllocateType, BootServices, MemoryType};

pub const MAGIC: u64 = 0x4A52_4E4C_4F47_3031;

pub const CAP: usize = 300;

pub const CAT_L1_EXIT: usize = 0;
pub const CAT_L2_EXIT: usize = 1;
pub const CAT_MERGE: usize = 2;
pub const CAT_ENTRY: usize = 3;
pub const CAT_REFLECT: usize = 4;
pub const CAT_MSR: usize = 5;
pub const CAT_N: usize = 8;

pub mod code {
    pub const MAIN_ENTER: u32 = 0x01;
    pub const RT_VERDICT: u32 = 0x02;
    pub const BOOTMGFW_CHOSEN: u32 = 0x03;
    pub const CMOS_PREV: u32 = 0x0A;
    pub const CMOS_CHECK: u32 = 0x0C;
pub const NATIVE: u32 = 0x36;pub const GATE_DET: u32 = 0x35;pub const GATE: u32 = 0x33;
    pub const GATE_MODE: u32 = 0x34;
    pub const VMM_ENTER: u32 = 0x10;
    pub const VMM_GOP: u32 = 0x11;
    pub const VMM_FB: u32 = 0x12;
    pub const VMM_ALLOC: u32 = 0x13;
    pub const VMM_TRAMP: u32 = 0x14;
    pub const VMM_ENGINE: u32 = 0x15;
    pub const VMM_CAPTURE: u32 = 0x16;
    pub const VMM_PRECLI: u32 = 0x17;
    pub const VMM_FEATURE_CONTROL: u32 = 0x18;
    pub const VMM_CR: u32 = 0x19;
    pub const VMM_VMXON: u32 = 0x1A;
    pub const VMM_VMCS: u32 = 0x1B;
    pub const VMM_SETUP: u32 = 0x1C;
    pub const VMM_CAPS: u32 = 0x1D;
    pub const VMM_PRELAUNCH: u32 = 0x1E;
    pub const VMM_LAUNCH_FAILED: u32 = 0x1F;
    pub const MAIN_AFTER_VIRT: u32 = 0x04;
    pub const MAIN_LOAD_IMAGE: u32 = 0x05;
    pub const MAIN_GUEST: u32 = 0x06;
    pub const MAIN_PRE_LOAD: u32 = 0x07;
    pub const MAIN_POST_LOAD: u32 = 0x08;
    pub const MAIN_PRE_START: u32 = 0x09;
    pub const MAIN_POST_START: u32 = 0x0B;

    pub const ENG_FIRST_L1_EXIT: u32 = 0x20;
    pub const ENG_FIRST_L2_EXIT: u32 = 0x21;
    pub const ENG_MERGE: u32 = 0x22;
    pub const ENG_ENTRY: u32 = 0x23;
    pub const ENG_ENTRY_FAILED: u32 = 0x24;
    pub const ENG_REFLECT: u32 = 0x25;
    pub const ENG_REFLECT_FAILED: u32 = 0x26;
    pub const ENG_UNHANDLED: u32 = 0x27;
    pub const ENG_MSR: u32 = 0x28;
    pub const ENG_POST_ARM: u32 = 0x29;
    pub const ENG_POST_ARM_RIP: u32 = 0x2A;

    pub const ST_START: u32 = 0x30;
    pub const ST_END: u32 = 0x31;
    pub const ST_REPORT: u32 = 0x32;
}

#[repr(C)]
pub struct Journal {
    magic: u64,
    arg: [u64; CAP],
    n: u32,
    trunc: u32,
    cat: [u32; CAT_N],
    hist_l1: [u16; 64],
    hist_l2: [u16; 64],
    cod: [u32; CAP],
}

const _: () = assert!(core::mem::size_of::<Journal>() <= 0x1000);

pub unsafe fn init(bs: &BootServices) -> *mut Journal {
    let pa = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 1) {
        Ok(pa) => pa,
        Err(_) => return ptr::null_mut(),
    };
    unsafe {
        ptr::write_bytes(pa as *mut u8, 0, 0x1000);
        (*(pa as *mut Journal)).magic = MAGIC;
    }
    pa as *mut Journal
}

pub unsafe fn push(j: *mut Journal, cod: u32, arg: u64) {
    if j.is_null() {
        return;
    }
    let j = unsafe { &mut *j };
    let i = j.n as usize;
    if i >= CAP {
        j.trunc = j.trunc.saturating_add(1);
        return;
    }
    j.cod[i] = cod;
    j.arg[i] = arg;
    j.n += 1;
}

pub unsafe fn count(j: *mut Journal, cat: usize) {
    if j.is_null() || cat >= CAT_N {
        return;
    }
    let j = unsafe { &mut *j };
    j.cat[cat] = j.cat[cat].saturating_add(1);
}

pub unsafe fn magic_ok(j: *const Journal) -> bool {
    if j.is_null() {
        return false;
    }
    unsafe { (*j).magic == MAGIC && (*j).n > 0 }
}

pub unsafe fn truncated(j: *const Journal) -> u32 {
    if j.is_null() {
        return 0;
    }
    unsafe { (*j).trunc }
}

pub unsafe fn has(j: *const Journal, cod: u32) -> bool {
    if j.is_null() {
        return false;
    }
    let j = unsafe { &*j };
    let mut i = 0usize;
    while i < (j.n as usize).min(CAP) {
        if j.cod[i] == cod {
            return true;
        }
        i += 1;
    }
    false
}

pub unsafe fn entries(j: *const Journal) -> u32 {
    if j.is_null() {
        return 0;
    }
    unsafe { (*j).n }
}

pub unsafe fn hist(j: *mut Journal, from_l2: bool, reason: u32) {
    if j.is_null() || reason >= 64 {
        return;
    }
    let j = unsafe { &mut *j };
    let h = if from_l2 { &mut j.hist_l2 } else { &mut j.hist_l1 };
    let i = reason as usize;
    h[i] = h[i].saturating_add(1);
}

fn code_name(c: u32) -> &'static str {
    use code::*;
    match c {
        MAIN_ENTER => "main enter",
        RT_VERDICT => "runtime copy",
        BOOTMGFW_CHOSEN => "bootmgfw chosen",
        CMOS_PREV => "post-mortem CMOS",
        CMOS_CHECK => "CMOS channel self-test (bit0 ok, 8..15 cells, 16 test ok, 24..31 mask, 32..39 base)",
        VMM_ENTER => "vmm enter",
        VMM_GOP => "GOP",
        VMM_FB => "framebuffer",
        VMM_ALLOC => "host structures",
        VMM_TRAMP => "trampoline",
        VMM_ENGINE => "engine",
        VMM_CAPTURE => "host state captured",
        VMM_PRECLI => "pre-cli",
        VMM_FEATURE_CONTROL => "feature control",
        VMM_CR => "CR0/CR4",
        VMM_VMXON => "vmxon",
        VMM_VMCS => "vmclear/vmptrld",
        VMM_SETUP => "setup vmcs01",
        VMM_CAPS => "capability",
        VMM_PRELAUNCH => "pre-vmlaunch",
        VMM_LAUNCH_FAILED => "VMLAUNCH failed",
        MAIN_AFTER_VIRT => "guest after virtualize",
        MAIN_LOAD_IMAGE => "load_image",
        MAIN_GUEST => "guest restarted",
        MAIN_PRE_LOAD => "pre load_image",
        MAIN_POST_LOAD => "load_image done",
        MAIN_PRE_START => "pre start_image",
        MAIN_POST_START => "start_image returned",
        ENG_FIRST_L1_EXIT => "first L1 exit",
        ENG_FIRST_L2_EXIT => "first L2 exit",
        ENG_MERGE => "merge",
        ENG_ENTRY => "entry into L2",
        ENG_ENTRY_FAILED => "entry into L2 failed",
        ENG_REFLECT => "reflection",
        ENG_REFLECT_FAILED => "reflection failed",
        ENG_UNHANDLED => "exit not emulated",
        ENG_MSR => "msr intercepted",
        ENG_POST_ARM => "first exit after arming",
        ENG_POST_ARM_RIP => "rip after arming",
        ST_START => "self-test start",
        ST_END => "self-test end",
        ST_REPORT => "report written",
        GATE => "gate capability",
        GATE_DET => "gate: requirement not met",
        NATIVE => "msr: native value (root, pre-launch)",
        GATE_MODE => "gate mode",
        _ => "?",
    }
}

pub unsafe fn to_text(j: *const Journal, out: &mut String) {
    if j.is_null() {
        out.push_str("journal: not allocated\r\n");
        return;
    }
    let j = unsafe { &*j };
    out.push_str(&alloc::format!(
        "journal: entries={} lost={} magic=0x{:X}\r\n",
        j.n,
        j.trunc,
        j.magic
    ));
    out.push_str(&alloc::format!(
        "journal categories: l1_exit={} l2_exit={} merge={} entry={} reflect={} msr={}\r\n",
        j.cat[CAT_L1_EXIT],
        j.cat[CAT_L2_EXIT],
        j.cat[CAT_MERGE],
        j.cat[CAT_ENTRY],
        j.cat[CAT_REFLECT],
        j.cat[CAT_MSR]
    ));
    let mut msg = String::new();
    let mut i = 0usize;
    while i < 64 {
        if j.hist_l1[i] != 0 || j.hist_l2[i] != 0 {
            msg.push_str(&alloc::format!(
                "  hist[{:2}] L1={} L2={}\r\n",
                i,
                j.hist_l1[i],
                j.hist_l2[i]
            ));
        }
        i += 1;
    }
    if !msg.is_empty() {
        out.push_str("journal exit histogram:\r\n");
        out.push_str(&msg);
    }
    let mut k = 0usize;
    while k < (j.n as usize).min(CAP) {
        out.push_str(&alloc::format!(
            "  j[{}] 0x{:02X} {:<26} arg=0x{:X}\r\n",
            k,
            j.cod[k],
            code_name(j.cod[k]),
            j.arg[k]
        ));
        k += 1;
    }
}

pub fn name(cod: u32) -> &'static str {
    code_name(cod)
}

pub unsafe fn entry_at(j: *const Journal, i: usize) -> Option<(u32, u64)> {
    if j.is_null() {
        return None;
    }
    let j = unsafe { &*j };
    if i >= (j.n as usize).min(CAP) {
        return None;
    }
    Some((j.cod[i], j.arg[i]))
}

pub unsafe fn cat_counts(j: *const Journal) -> [u32; CAT_N] {
    let mut out = [0u32; CAT_N];
    if j.is_null() {
        return out;
    }
    let j = unsafe { &*j };
    out.copy_from_slice(&j.cat);
    out
}

pub unsafe fn usage(j: *const Journal) -> (u32, u32) {
    if j.is_null() {
        return (0, 0);
    }
    let j = unsafe { &*j };
    (j.n, j.trunc)
}

pub unsafe fn hist_at(j: *const Journal, reason: usize) -> (u16, u16) {
    if j.is_null() || reason >= 64 {
        return (0, 0);
    }
    let j = unsafe { &*j };
    (j.hist_l1[reason], j.hist_l2[reason])
}

