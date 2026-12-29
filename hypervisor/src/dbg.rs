use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use uefi::table::boot::{AllocateType, BootServices, MemoryType};
use uefi::{guid, Guid};

const MAGIC: u64 = 0x3147_4244_564E_4854;
pub const THINHV_DBG_GUID: Guid = guid!("1d6a3f2e-9c47-4b8a-a1e3-7f20c5d9b6e4");
const CAP: usize = 0xF000;

#[repr(C)]
struct Hdr {
    magic: u64,
    cap: u32,
    write_off: u32,
    wrapped: u32,
    round: u32,
    diag_pa_req: u64,
    diag_pa_got: u64,
    diag_used_fixed: u32,
    diag_pre_m: u64,
    diag_pre_cap: u32,
    diag_pre_wo: u32,
    diag_pre_wr: u32,
    diag_pre_rd: u32,
    diag_val_mask: u32,
}

static RING: AtomicPtr<Hdr> = AtomicPtr::new(core::ptr::null_mut());

const FIXED_PA: u64 = 0x1_0000_0000;

pub fn init(bs: &BootServices) -> u64 {
    let total = core::mem::size_of::<Hdr>() + CAP;
    let pages = (total + 0xFFF) / 0x1000;
    let (addr, used_fixed) = match bs.allocate_pages(AllocateType::Address(FIXED_PA), MemoryType::RESERVED, pages) {
        Ok(a) => (a, 1u32),
        Err(_) => match bs.allocate_pages(AllocateType::Address(FIXED_PA), MemoryType::RUNTIME_SERVICES_DATA, pages) {
            Ok(a) => (a, 2u32),
            Err(_) => match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, pages) {
                Ok(a) => (a, 0u32),
                Err(_) => return 0,
            },
        },
    };
    unsafe {
        let h = addr as *mut Hdr;
        let pre_m = core::ptr::read_volatile(&(*h).magic as *const u64);
        let pre_cap = core::ptr::read_volatile(&(*h).cap as *const u32);
        let pre_wo = core::ptr::read_volatile(&(*h).write_off as *const u32);
        let pre_wr = core::ptr::read_volatile(&(*h).wrapped as *const u32);
        let pre_rd = core::ptr::read_volatile(&(*h).round as *const u32);
        let magic_ok = pre_m == MAGIC;
        let cap_ok = pre_cap == CAP as u32;
        let wo_ok = pre_wo <= CAP as u32;
        let wr_ok = pre_wr <= 1;
        let val_mask = (magic_ok as u32)
            | ((cap_ok as u32) << 1)
            | ((wo_ok as u32) << 2)
            | ((wr_ok as u32) << 3);
        let prev_round = if magic_ok && cap_ok && wo_ok && wr_ok { pre_rd } else { 0 };
        core::ptr::write_bytes(addr as *mut u8, 0, pages * 0x1000);
        (*h).magic = MAGIC;
        (*h).cap = CAP as u32;
        (*h).write_off = 0;
        (*h).wrapped = 0;
        (*h).round = prev_round.wrapping_add(1);
        (*h).diag_pa_req = FIXED_PA;
        (*h).diag_pa_got = addr;
        (*h).diag_used_fixed = used_fixed;
        (*h).diag_pre_m = pre_m;
        (*h).diag_pre_cap = pre_cap;
        (*h).diag_pre_wo = pre_wo;
        (*h).diag_pre_wr = pre_wr;
        (*h).diag_pre_rd = pre_rd;
        (*h).diag_val_mask = val_mask;
        RING.store(h, Ordering::SeqCst);
        let _ = bs.install_configuration_table(&THINHV_DBG_GUID, addr as *const c_void);
    }
    addr
}

pub fn boot_round() -> u32 {
    let h = RING.load(Ordering::SeqCst);
    if h.is_null() {
        return 0;
    }
    unsafe { (*h).round }
}

pub fn diag() -> (u64, u64, u32, u64, u32, u32, u32, u32, u32) {
    let h = RING.load(Ordering::SeqCst);
    if h.is_null() {
        return (0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    unsafe {
        (
            (*h).diag_pa_req,
            (*h).diag_pa_got,
            (*h).diag_used_fixed,
            (*h).diag_pre_m,
            (*h).diag_pre_cap,
            (*h).diag_pre_wo,
            (*h).diag_pre_wr,
            (*h).diag_pre_rd,
            (*h).diag_val_mask,
        )
    }
}

pub fn write(s: &str) {
    let h = RING.load(Ordering::SeqCst);
    if h.is_null() {
        return;
    }
    unsafe {
        let cap = (*h).cap as usize;
        if cap == 0 {
            return;
        }
        let data = (h as *mut u8).add(core::mem::size_of::<Hdr>());
        let mut off = (*h).write_off as usize;
        for &b in s.as_bytes() {
            *data.add(off) = b;
            off += 1;
            if off >= cap {
                off = 0;
                (*h).wrapped = 1;
            }
        }
        (*h).write_off = off as u32;
    }
}
