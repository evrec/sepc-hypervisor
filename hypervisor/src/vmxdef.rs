#![allow(dead_code)]

pub(crate) const IA32_FEATURE_CONTROL: u32 = 0x3A;
pub(crate) const IA32_BIOS_UPDT_TRIG: u32 = 0x79;
pub(crate) const IA32_BIOS_SIGN_ID: u32 = 0x8B;
pub(crate) const IA32_SYSENTER_CS: u32 = 0x174;
pub(crate) const IA32_SYSENTER_ESP: u32 = 0x175;
pub(crate) const IA32_SYSENTER_EIP: u32 = 0x176;
pub(crate) const IA32_DEBUGCTL: u32 = 0x1D9;
pub(crate) const IA32_VMX_BASIC: u32 = 0x480;
pub(crate) const IA32_VMX_PINBASED_CTLS: u32 = 0x481;
pub(crate) const IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
pub(crate) const IA32_VMX_EXIT_CTLS: u32 = 0x483;
pub(crate) const IA32_VMX_ENTRY_CTLS: u32 = 0x484;
pub(crate) const IA32_VMX_MISC: u32 = 0x485;
pub(crate) const IA32_VMX_CR0_FIXED0: u32 = 0x486;
pub(crate) const IA32_VMX_CR0_FIXED1: u32 = 0x487;
pub(crate) const IA32_VMX_CR4_FIXED0: u32 = 0x488;
pub(crate) const IA32_VMX_CR4_FIXED1: u32 = 0x489;
pub(crate) const IA32_VMX_PROCBASED_CTLS2: u32 = 0x48B;
pub(crate) const IA32_VMX_EPT_VPID_CAP: u32 = 0x48C;
pub(crate) const IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x48D;
pub(crate) const IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x48E;
pub(crate) const IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x48F;
pub(crate) const IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x490;
pub(crate) const IA32_VMX_VMFUNC_CAP: u32 = 0x491;
pub(crate) const IA32_FS_BASE: u32 = 0xC000_0100;
pub(crate) const IA32_GS_BASE: u32 = 0xC000_0101;

pub(crate) const G_ES_SEL: u32 = 0x0800;
pub(crate) const G_CS_SEL: u32 = 0x0802;
pub(crate) const G_SS_SEL: u32 = 0x0804;
pub(crate) const G_DS_SEL: u32 = 0x0806;
pub(crate) const G_FS_SEL: u32 = 0x0808;
pub(crate) const G_GS_SEL: u32 = 0x080A;
pub(crate) const G_LDTR_SEL: u32 = 0x080C;
pub(crate) const G_TR_SEL: u32 = 0x080E;
pub(crate) const G_LINK_PTR: u32 = 0x2800;
pub(crate) const G_DEBUGCTL: u32 = 0x2802;
pub(crate) const G_ES_LIMIT: u32 = 0x4800;
pub(crate) const G_CS_LIMIT: u32 = 0x4802;
pub(crate) const G_SS_LIMIT: u32 = 0x4804;
pub(crate) const G_DS_LIMIT: u32 = 0x4806;
pub(crate) const G_FS_LIMIT: u32 = 0x4808;
pub(crate) const G_GS_LIMIT: u32 = 0x480A;
pub(crate) const G_LDTR_LIMIT: u32 = 0x480C;
pub(crate) const G_TR_LIMIT: u32 = 0x480E;
pub(crate) const G_GDTR_LIMIT: u32 = 0x4810;
pub(crate) const G_IDTR_LIMIT: u32 = 0x4812;
pub(crate) const G_ES_AR: u32 = 0x4814;
pub(crate) const G_CS_AR: u32 = 0x4816;
pub(crate) const G_SS_AR: u32 = 0x4818;
pub(crate) const G_DS_AR: u32 = 0x481A;
pub(crate) const G_FS_AR: u32 = 0x481C;
pub(crate) const G_GS_AR: u32 = 0x481E;
pub(crate) const G_LDTR_AR: u32 = 0x4820;
pub(crate) const G_TR_AR: u32 = 0x4822;
pub(crate) const G_INTERRUPTIBILITY: u32 = 0x4824;
pub(crate) const G_ACTIVITY: u32 = 0x4826;
pub(crate) const G_SYSENTER_CS: u32 = 0x482A;
pub(crate) const G_CR0: u32 = 0x6800;
pub(crate) const G_CR3: u32 = 0x6802;
pub(crate) const G_CR4: u32 = 0x6804;
pub(crate) const G_ES_BASE: u32 = 0x6806;
pub(crate) const G_CS_BASE: u32 = 0x6808;
pub(crate) const G_SS_BASE: u32 = 0x680A;
pub(crate) const G_DS_BASE: u32 = 0x680C;
pub(crate) const G_FS_BASE: u32 = 0x680E;
pub(crate) const G_GS_BASE: u32 = 0x6810;
pub(crate) const G_LDTR_BASE: u32 = 0x6812;
pub(crate) const G_TR_BASE: u32 = 0x6814;
pub(crate) const G_GDTR_BASE: u32 = 0x6816;
pub(crate) const G_IDTR_BASE: u32 = 0x6818;
pub(crate) const G_DR7: u32 = 0x681A;
pub(crate) const G_RSP: u32 = 0x681C;
pub(crate) const G_RIP: u32 = 0x681E;
pub(crate) const G_RFLAGS: u32 = 0x6820;
pub(crate) const G_PENDING_DBG: u32 = 0x6822;
pub(crate) const G_SYSENTER_ESP: u32 = 0x6824;
pub(crate) const G_SYSENTER_EIP: u32 = 0x6826;

pub(crate) const H_ES_SEL: u32 = 0x0C00;
pub(crate) const H_CS_SEL: u32 = 0x0C02;
pub(crate) const H_SS_SEL: u32 = 0x0C04;
pub(crate) const H_DS_SEL: u32 = 0x0C06;
pub(crate) const H_FS_SEL: u32 = 0x0C08;
pub(crate) const H_GS_SEL: u32 = 0x0C0A;
pub(crate) const H_TR_SEL: u32 = 0x0C0C;
pub(crate) const H_SYSENTER_CS: u32 = 0x4C00;
pub(crate) const H_CR0: u32 = 0x6C00;
pub(crate) const H_CR3: u32 = 0x6C02;
pub(crate) const H_CR4: u32 = 0x6C04;
pub(crate) const H_FS_BASE: u32 = 0x6C06;
pub(crate) const H_GS_BASE: u32 = 0x6C08;
pub(crate) const H_TR_BASE: u32 = 0x6C0A;
pub(crate) const H_GDTR_BASE: u32 = 0x6C0C;
pub(crate) const H_IDTR_BASE: u32 = 0x6C0E;
pub(crate) const H_SYSENTER_ESP: u32 = 0x6C10;
pub(crate) const H_SYSENTER_EIP: u32 = 0x6C12;
pub(crate) const H_RSP: u32 = 0x6C14;
pub(crate) const H_RIP: u32 = 0x6C16;

pub(crate) const C_PINBASED: u32 = 0x4000;
pub(crate) const G_PAT: u32 = 0x2804;
pub(crate) const G_EFER: u32 = 0x2806;
pub(crate) const G_PDPTE0: u32 = 0x280A;
pub(crate) const G_PDPTE1: u32 = 0x280C;
pub(crate) const G_PDPTE2: u32 = 0x280E;
pub(crate) const G_PDPTE3: u32 = 0x2810;
pub(crate) const C_PROCBASED: u32 = 0x4002;
pub(crate) const C_EXCEPTION_BITMAP: u32 = 0x4004;
pub(crate) const C_EXIT_CTLS: u32 = 0x400C;
pub(crate) const C_ENTRY_CTLS: u32 = 0x4012;
pub(crate) const C_VPID: u32 = 0x0000;
pub(crate) const C_PROCBASED2: u32 = 0x401E;
pub(crate) const C_PREEMPT_TIMER: u32 = 0x482E;
pub(crate) const PIN_PREEMPT_TIMER: u64 = 1 << 6;
pub(crate) const C_MSR_BITMAP: u32 = 0x2004;
pub(crate) const C_EPTP: u32 = 0x201A;
pub(crate) const C_CR0_MASK: u32 = 0x6000;
pub(crate) const C_CR4_MASK: u32 = 0x6002;
pub(crate) const C_CR0_SHADOW: u32 = 0x6004;
pub(crate) const C_CR4_SHADOW: u32 = 0x6006;
pub(crate) const C_IO_BITMAP_A: u32 = 0x2000;
pub(crate) const C_IO_BITMAP_B: u32 = 0x2002;
pub(crate) const C_EXIT_MSR_STORE_ADDR: u32 = 0x2006;
pub(crate) const C_EXIT_MSR_LOAD_ADDR: u32 = 0x2008;
pub(crate) const C_ENTRY_MSR_LOAD_ADDR: u32 = 0x200A;
pub(crate) const C_TSC_OFFSET: u32 = 0x2010;
pub(crate) const C_VIRTUAL_APIC_ADDR: u32 = 0x2012;
pub(crate) const C_TPR_THRESHOLD: u32 = 0x401C;
pub(crate) const C_PLE_GAP: u32 = 0x4020;
pub(crate) const C_PLE_WINDOW: u32 = 0x4022;
pub(crate) const C_EXIT_MSR_STORE_CNT: u32 = 0x400E;
pub(crate) const C_EXIT_MSR_LOAD_CNT: u32 = 0x4010;
pub(crate) const C_ENTRY_MSR_LOAD_CNT: u32 = 0x4014;
pub(crate) const C_ENTRY_INTR_INFO: u32 = 0x4016;
pub(crate) const C_ENTRY_EXC_ERR: u32 = 0x4018;
pub(crate) const C_ENTRY_INSTR_LEN: u32 = 0x401A;

pub(crate) const PROC_USE_TSC_OFFSET: u64 = 1 << 3;
pub(crate) const PROC_TPR_SHADOW: u64 = 1 << 21;
pub(crate) const PROC_INTR_WINDOW: u64 = 1 << 2;
pub(crate) const PROC_NMI_WINDOW: u64 = 1 << 22;
pub(crate) const PROC_HLT_EXITING: u64 = 1 << 7;
pub(crate) const PROC_UNCOND_IO_EXITING: u64 = 1 << 24;
pub(crate) const PROC_USE_IO_BITMAPS: u64 = 1 << 25;
pub(crate) const PROC_USE_MSR_BITMAP: u64 = 1 << 28;
pub(crate) const PROC_SECONDARY: u64 = 1 << 31;
pub(crate) const PROC2_EPT: u64 = 1 << 1;
pub(crate) const PROC2_DESC_EXITING: u64 = 1 << 2;
pub(crate) const PROC2_VPID: u64 = 1 << 5;
pub(crate) const PROC2_RDRAND_EXITING: u64 = 1 << 11;
pub(crate) const PROC2_RDTSCP: u64 = 1 << 3;
pub(crate) const PROC2_INVPCID: u64 = 1 << 12;
pub(crate) const PROC2_VMFUNC: u64 = 1 << 13;
pub(crate) const PROC2_VMCS_SHADOWING: u64 = 1 << 14;
pub(crate) const PROC2_PML: u64 = 1 << 17;
pub(crate) const PROC2_VE: u64 = 1 << 18;
pub(crate) const PROC2_XSAVES: u64 = 1 << 20;
pub(crate) const PROC2_UNRESTRICTED: u64 = 1 << 7;
pub(crate) const PROC2_PLE: u64 = 1 << 10;
pub(crate) const PROC2_CONCEAL_PT: u64 = 1 << 19;
pub(crate) const PROC2_MBEC: u64 = 1 << 22;
pub(crate) const PROC2_PT_USE_GPA: u64 = 1 << 24;
pub(crate) const PROC2_TSC_SCALING: u64 = 1 << 25;
pub(crate) const PROC2_USER_WAIT_PAUSE: u64 = 1 << 26;
pub(crate) const PROC2_ENCLV: u64 = 1 << 27;
pub(crate) const PROC2_PCONFIG: u64 = 1 << 28;
pub(crate) const PROC2_HLAT: u64 = 1 << 29;

pub(crate) const CAP_MASK_PRIMARY: u32 = 0;
pub(crate) const CAP_MASK_SECONDARY: u32 = mask_secondary();

pub struct Control2 {
    pub bit: u8,
    pub label_name: &'static str,
    pub supported: bool,
    pub test: &'static str,
}

pub(crate) fn name_control2(bit: u32) -> &'static str {
    let mut i = 0;
    while i < CONTROLS2.len() {
        if CONTROLS2[i].bit as u32 == bit {
            return CONTROLS2[i].label_name;
        }
        i += 1;
    }
    "?"
}
pub(crate) const CONTROLS2: [Control2; 32] = [
    Control2 { bit: 0, label_name: "virtualize APIC accesses", supported: false, test: "the merge does not copy the L1 virtual-APIC page" },
    Control2 { bit: 1, label_name: "EPT", supported: true, test: "L1 EPTP in vmcs02 over an identity EPT" },
    Control2 { bit: 2, label_name: "descriptor-table exiting", supported: true, test: "proc2 forced by the merge; L2 exit 46 is reflected with the exit fields and the guest state" },
    Control2 { bit: 3, label_name: "RDTSCP", supported: true, test: "proc2 forced by the merge; L2 exit 51 is reflected" },
    Control2 { bit: 4, label_name: "virtualize x2APIC mode", supported: false, test: "same reason as bit 0" },
    Control2 { bit: 5, label_name: "VPID", supported: true, test: "vmcs02 forces PROC2_VPID and uses one dedicated real VPID; L1 INVVPID is translated" },
    Control2 { bit: 6, label_name: "WBINVD exiting", supported: false, test: "L2 exit 54 must be emulated, not reflected" },
    Control2 { bit: 7, label_name: "unrestricted guest", supported: true, test: "copied if L1 enables it; handled by relaxing the CR0 PE/PG fixed bits in the merge" },
    Control2 { bit: 8, label_name: "APIC-register virtualization", supported: false, test: "the merge does not copy the virtual-APIC page" },
    Control2 { bit: 9, label_name: "virtual-interrupt delivery", supported: false, test: "posted interrupts and EOI bitmaps are missing" },
    Control2 { bit: 10, label_name: "PAUSE-loop exiting", supported: true, test: "copied if L1 enables it, with PLE_GAP/PLE_WINDOW; exit 40 is reflected" },
    Control2 { bit: 11, label_name: "RDRAND exiting", supported: true, test: "required by hvix64: the merge copies it if L1 enables it and exit 57 is emulated" },
    Control2 { bit: 12, label_name: "INVPCID", supported: true, test: "proc2 forced by the merge; L2 exit 58 is reflected" },
    Control2 { bit: 13, label_name: "VMFUNC", supported: false, test: "exit 59 is a no-op: offering it would be wrong" },
    Control2 { bit: 14, label_name: "VMCS shadowing", supported: false, test: "would break VMREAD/VMWRITE emulation" },
    Control2 { bit: 15, label_name: "ENCLS exiting", supported: false, test: "ENCLS-exiting bitmap not copied" },
    Control2 { bit: 16, label_name: "RDSEED exiting", supported: false, test: "L2 exit 57 is not emulated" },
    Control2 { bit: 17, label_name: "PML", supported: false, test: "PML address not copied" },
    Control2 { bit: 18, label_name: "EPT-violation #VE", supported: false, test: "VM-exception information address not copied" },
    Control2 { bit: 19, label_name: "conceal VMX from Intel PT", supported: true, test: "passive (Intel PT is not running), copied if L1 enables it" },
    Control2 { bit: 20, label_name: "XSAVES/XRSTORS", supported: true, test: "proc2 forced by the merge" },
    Control2 { bit: 21, label_name: "reserved", supported: false, test: "not offered" },
    Control2 { bit: 22, label_name: "mode-based execute control for EPT", supported: true, test: "the merge copies it if L1 enables it; EPTP02 = EPTP12, so the hardware applies the user/kernel execute bits written by hvix64" },
    Control2 { bit: 23, label_name: "reserved", supported: false, test: "not offered" },
    Control2 { bit: 24, label_name: "PT uses guest physical addresses", supported: false, test: "Intel PT not emulated" },
    Control2 { bit: 25, label_name: "TSC scaling", supported: false, test: "TSC multiplier not copied" },
    Control2 { bit: 26, label_name: "user wait pause", supported: false, test: "not needed and not emulated" },
    Control2 { bit: 27, label_name: "ENCLV exiting", supported: false, test: "not emulated" },
    Control2 { bit: 28, label_name: "PCONFIG", supported: false, test: "not emulated" },
    Control2 { bit: 29, label_name: "HLAT", supported: false, test: "not emulated" },
    Control2 { bit: 30, label_name: "reserved", supported: false, test: "not offered" },
    Control2 { bit: 31, label_name: "reserved", supported: false, test: "not offered" },
];

const fn mask_secondary() -> u32 {
    let mut m = 0u32;
    let mut i = 0;
    while i < CONTROLS2.len() {
        if !CONTROLS2[i].supported {
            m |= 1u32 << CONTROLS2[i].bit;
        }
        i += 1;
    }
    m
}

const fn bit_covered() -> u32 {
    let mut m = 0u32;
    let mut i = 0;
    while i < CONTROLS2.len() {
        m |= 1u32 << CONTROLS2[i].bit;
        i += 1;
    }
    m
}
const _: () = assert!(bit_covered() == 0xFFFF_FFFF, "CONTROLS2: each bit 0..31 exactly once");

pub(crate) const CONTROLS1: [Control2; 32] = [
    Control2 { bit: 0, label_name: "reserved", supported: false, test: "the hardware does not allow it" },
    Control2 { bit: 1, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 2, label_name: "interrupt-window exiting", supported: true, test: "copied if L1 enables it, exit 7 reflected" },
    Control2 { bit: 3, label_name: "use TSC offsetting", supported: true, test: "copied if L1 enables it; C_TSC_OFFSET is always copied and vmcs01 uses no offset" },
    Control2 { bit: 4, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 5, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 6, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 7, label_name: "HLT exiting", supported: true, test: "forced by the merge, exit 12 reflected" },
    Control2 { bit: 8, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 9, label_name: "INVLPG exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 10, label_name: "MWAIT exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 11, label_name: "RDPMC exiting", supported: true, test: "copied if L1 enables it, exit 15 reflected" },
    Control2 { bit: 12, label_name: "RDTSC exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 13, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 14, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 15, label_name: "CR3-load exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 16, label_name: "CR3-store exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 17, label_name: "reserved", supported: false, test: "the hardware does not allow it" },
    Control2 { bit: 18, label_name: "reserved", supported: false, test: "the hardware does not allow it" },
    Control2 { bit: 19, label_name: "CR8-load exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 20, label_name: "CR8-store exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 21, label_name: "use TPR shadow", supported: true, test: "copied if L1 enables it with a valid virtual-APIC page" },
    Control2 { bit: 22, label_name: "NMI-window exiting", supported: true, test: "copied if L1 enables it, exit 8 reflected" },
    Control2 { bit: 23, label_name: "MOV-DR exiting", supported: true, test: "copied if L1 enables it, exit 29 reflected" },
    Control2 { bit: 24, label_name: "unconditional I/O exiting", supported: true, test: "forced when L1 does not use the bitmaps" },
    Control2 { bit: 25, label_name: "use I/O bitmaps", supported: true, test: "copied with the L1 bitmaps if valid" },
    Control2 { bit: 26, label_name: "reserved to 1", supported: true, test: "fixed to 1" },
    Control2 { bit: 27, label_name: "monitor trap flag", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 28, label_name: "use MSR bitmaps", supported: true, test: "L1 bitmap if valid, otherwise ours" },
    Control2 { bit: 29, label_name: "MONITOR exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 30, label_name: "PAUSE exiting", supported: false, test: "not copied; L1 does not ask for it" },
    Control2 { bit: 31, label_name: "activate secondary controls", supported: true, test: "forced; the secondary ones follow CONTROLS2" },
];

pub(crate) const PROC_FROM_L1: u64 = PROC_INTR_WINDOW | PROC_NMI_WINDOW | (1 << 3) | (1 << 11) | (1 << 23);

const fn primary_supported() -> u64 {
    let mut m = 0u64;
    let mut i = 0;
    while i < CONTROLS1.len() {
        if CONTROLS1[i].supported {
            m |= 1u64 << CONTROLS1[i].bit;
        }
        i += 1;
    }
    m
}
const fn primary_covered() -> u32 {
    let mut m = 0u32;
    let mut i = 0;
    while i < CONTROLS1.len() {
        m |= 1u32 << CONTROLS1[i].bit;
        i += 1;
    }
    m
}
const _: () = assert!(primary_covered() == 0xFFFF_FFFF, "CONTROLS1: each bit 0..31 exactly once");
const _: () = assert!(PROC_FROM_L1 & !primary_supported() == 0, "PROC_FROM_L1: only bits supported in CONTROLS1");

#[allow(dead_code)]
pub(crate) const CONTROLS_NOT_HONORED: u32 = mask_secondary();

pub(crate) const ENTRY_LOAD_DEBUG: u64 = 1 << 2;
pub(crate) const ENTRY_IA32E_GUEST: u64 = 1 << 9;
pub(crate) const ENTRY_LOAD_EFER: u64 = 1 << 15;
pub(crate) const ENTRY_CONCEAL_PT: u64 = 1 << 17;
pub(crate) const EXIT_SAVE_EFER: u64 = 1 << 20;
pub(crate) const EXIT_LOAD_EFER: u64 = 1 << 21;
pub(crate) const H_EFER: u32 = 0x2C02;
pub(crate) const IA32_EFER: u32 = 0xC000_0080;
pub(crate) const EFER_LME: u64 = 1 << 8;
pub(crate) const EFER_LMA: u64 = 1 << 10;
pub(crate) const EXIT_SAVE_DEBUG: u64 = 1 << 2;
pub(crate) const EXIT_HOST_ADDR_SPACE: u64 = 1 << 9;
pub(crate) const EXIT_ACK_INTR: u64 = 1 << 15;

pub(crate) const CR4_VMXE: u64 = 1 << 13;
pub(crate) const CR0_PG: u64 = 1 << 31;
pub(crate) const CR0_NE: u64 = 1 << 5;

pub(crate) const F_VM_INSTR_ERROR: u32 = 0x4400;
pub(crate) const F_EXIT_REASON: u32 = 0x4402;
pub(crate) const F_EXIT_INTR_INFO: u32 = 0x4404;
pub(crate) const F_EXIT_INTR_ERR: u32 = 0x4406;
pub(crate) const F_IDT_VECT_INFO: u32 = 0x4408;
pub(crate) const F_IDT_VECT_ERR: u32 = 0x440A;
pub(crate) const F_EXIT_INSTR_LEN: u32 = 0x440C;
pub(crate) const F_EXIT_INSTR_INFO: u32 = 0x440E;
pub(crate) const F_GUEST_PHYS: u32 = 0x2400;
pub(crate) const F_EXIT_QUAL: u32 = 0x6400;
pub(crate) const F_GUEST_LINEAR: u32 = 0x640A;
