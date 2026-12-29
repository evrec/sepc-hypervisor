use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use uefi::proto::loaded_image::LoadedImage;
use uefi::table::boot::{AllocateType, BootServices, MemoryType};
use uefi::Handle;

const PE32P_MAGIC: u16 = 0x020B;
const PE_SIGNATURE: u32 = 0x0000_4550;
const DIR_BASERELOC: usize = 5;
const REL_BASED_ABSOLUTE: u16 = 0;
const REL_BASED_HIGHLOW: u16 = 3;
const REL_BASED_DIR64: u16 = 10;
const PAGE: usize = 0x1000;
const MAX_IMAGE: usize = 64 * 1024 * 1024;

static mut FAIL_RVA: u64 = 0;
static mut FAIL_VAL: u64 = 0;
static mut IMG_CTX: (u64, u64, u64) = (0, 0, 0);

pub fn last_fail() -> (u64, u64) {
    unsafe { (FAIL_RVA, FAIL_VAL) }
}

pub fn last_ctx() -> (u64, u64, u64) {
    unsafe { IMG_CTX }
}

/// Boot-attestation verdict, published once `self_test` has run so it can be
/// surfaced long after boot (e.g. through the in-band channel). Layout:
///   bit 0  = image self-test passed
///   bit 1  = scratch (writable-static) check passed
///   bit 2  = attestation completed (distinguishes "ran and failed" from "never ran")
///   bits 32..63 = relocations applied
pub const ATTEST_OK: u64 = 1 << 0;
pub const ATTEST_SCRATCH_OK: u64 = 1 << 1;
pub const ATTEST_DONE: u64 = 1 << 2;

static ATTEST: AtomicU64 = AtomicU64::new(0);

pub fn attest_word() -> u64 {
    ATTEST.load(Ordering::Relaxed)
}

pub struct RuntimeImage {
    pub base: *mut u8,
    pub size: usize,
    pub orig_base: u64,
    pub relocs: u32,
}

#[inline]
unsafe fn rd_u16(p: *const u8, off: usize) -> u16 {
    unsafe { ptr::read_unaligned(p.add(off).cast::<u16>()) }
}
#[inline]
unsafe fn rd_u32(p: *const u8, off: usize) -> u32 {
    unsafe { ptr::read_unaligned(p.add(off).cast::<u32>()) }
}
#[inline]
unsafe fn rd_u64(p: *const u8, off: usize) -> u64 {
    unsafe { ptr::read_unaligned(p.add(off).cast::<u64>()) }
}
#[inline]
unsafe fn wr_u32(p: *mut u8, off: usize, v: u32) {
    unsafe { ptr::write_unaligned(p.add(off).cast::<u32>(), v) }
}
#[inline]
unsafe fn wr_u64(p: *mut u8, off: usize, v: u64) {
    unsafe { ptr::write_unaligned(p.add(off).cast::<u64>(), v) }
}

impl RuntimeImage {
    pub fn at<T>(&self, orig: *const T) -> *mut T {
        let rva = (orig as u64).wrapping_sub(self.orig_base);
        unsafe { self.base.add(rva as usize).cast::<T>() }
    }

    pub fn bounds(&self) -> (u64, u64) {
        (self.base as u64, self.base as u64 + self.size as u64)
    }
}

pub unsafe fn relocate(bs: &BootServices, image: Handle) -> Result<RuntimeImage, &'static str> {
    let (img_base, img_size) = {
        let li = bs
            .open_protocol_exclusive::<LoadedImage>(image)
            .map_err(|_| "LoadedImage cannot be opened")?;
        li.info()
    };
    if img_base.is_null() {
        return Err("LoadedImage.ImageBase is null");
    }
    let src = img_base as *const u8;

    let e_lfanew = unsafe { rd_u32(src, 0x3C) } as usize;
    if e_lfanew < 0x40 || e_lfanew + 0x100 > 0x1000 {
        return Err("e_lfanew out of range");
    }
    if unsafe { rd_u32(src, e_lfanew) } != PE_SIGNATURE {
        return Err("PE signature missing");
    }
    let opt = e_lfanew + 24;
    if unsafe { rd_u16(src, opt) } != PE32P_MAGIC {
        return Err("not PE32+");
    }
    let size_of_image = unsafe { rd_u32(src, opt + 0x38) } as usize;
    let num_rva = unsafe { rd_u32(src, opt + 0x6C) } as usize;
    if size_of_image == 0 || size_of_image > MAX_IMAGE || size_of_image % PAGE != 0 {
        return Err("SizeOfImage invalid or misaligned");
    }
    if img_size < size_of_image as u64 {
        return Err("LoadedImage.ImageSize < SizeOfImage");
    }
    if num_rva <= DIR_BASERELOC {
        return Err("DataDirectory without .reloc");
    }
    let reloc_rva = unsafe { rd_u32(src, opt + 0x70 + DIR_BASERELOC * 8) } as usize;
    let reloc_size = unsafe { rd_u32(src, opt + 0x70 + DIR_BASERELOC * 8 + 4) } as usize;
    if reloc_rva == 0 || reloc_size < 8 || reloc_rva + reloc_size > size_of_image {
        return Err(".reloc table outside the image");
    }

    let pages = size_of_image / PAGE;
    let dst_base = bs
        .allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_CODE, pages)
        .map_err(|_| "AllocatePages RUNTIME_SERVICES_CODE failed")?;
    let dst = dst_base as *mut u8;
    unsafe { ptr::copy_nonoverlapping(src, dst, size_of_image) };

    let old = img_base as u64;
    let new = dst_base;
    unsafe { IMG_CTX = (rd_u64(src, opt + 0x18), old, size_of_image as u64) };
    let mut shifted: u64 = 0;

    let mut relocs = 0u32;
    let mut p = reloc_rva;
    let end = reloc_rva + reloc_size;
    unsafe {
        while p + 8 <= end {
            let page_rva = rd_u32(dst, p) as usize;
            let block = rd_u32(dst, p + 4) as usize;
            if block < 8 || p + block > end {
                let _ = bs.free_pages(dst_base, pages);
                return Err("inconsistent .reloc block");
            }
            let count = (block - 8) / 2;
            for i in 0..count {
                let e = rd_u16(dst, p + 8 + i * 2);
                let ty = e >> 12;
                let off = (e & 0x0FFF) as usize;
                let target = page_rva + off;
                match ty {
                    REL_BASED_ABSOLUTE => {}
                    REL_BASED_DIR64 => {
                        if target + 8 > size_of_image {
                            let _ = bs.free_pages(dst_base, pages);
                            return Err("DIR64 reloc beyond SizeOfImage");
                        }
                        let v = rd_u64(dst, target);
                        let rva = v.wrapping_sub(old);
                        if v == 0 {
                        } else if rva < size_of_image as u64 {
                            wr_u64(dst, target, new + rva);
                        } else if shifted == 0 || v == shifted {
                            shifted = v;
                            wr_u64(dst, target, 0);
                        } else {
                            FAIL_RVA = target as u64;
                            FAIL_VAL = v;
                            let _ = bs.free_pages(dst_base, pages);
                            return Err("DIR64 reloc to non-image memory");
                        }
                        relocs += 1;
                    }
                    REL_BASED_HIGHLOW => {
                        if target + 4 > size_of_image {
                            let _ = bs.free_pages(dst_base, pages);
                            return Err("HIGHLOW reloc beyond SizeOfImage");
                        }
                        let v = rd_u32(dst, target) as u64;
                        let rva = v.wrapping_sub(old);
                        if v == 0 {
                        } else if rva < size_of_image as u64 {
                            wr_u32(dst, target, (new + rva) as u32);
                        } else if shifted == 0 || v == shifted {
                            shifted = v;
                            wr_u32(dst, target, 0);
                        } else {
                            FAIL_RVA = target as u64;
                            FAIL_VAL = v;
                            let _ = bs.free_pages(dst_base, pages);
                            return Err("HIGHLOW reloc to non-image memory");
                        }
                        relocs += 1;
                    }
                    _ => {
                        let _ = bs.free_pages(dst_base, pages);
                        return Err("unhandled relocation type");
                    }
                }
            }
            p += block;
        }
    }

    Ok(RuntimeImage {
        base: dst,
        size: size_of_image,
        orig_base: old,
        relocs,
    })
}

const PROBE_SENTINEL: u64 = 0xDEAD_BEEF_DEAD_BEEF;
const SCRATCH_INIT: u64 = 0xA5A5_5A5A_1234_5678;

static PROBE_STRS: [&[u8]; 4] = [b"thinhv", b"nested-vmx", b"rt-image", b"reloc"];

static mut PROBE_SCRATCH: u64 = SCRATCH_INIT;

#[inline(never)]
fn probe_helper(n: u64) -> u64 {
    n.wrapping_mul(0x9E37_79B9_7F4A_7C55) ^ (n << 7) ^ (n >> 3)
}

#[unsafe(no_mangle)]
pub extern "C" fn thinhv_rt_probe(seed: u64, lo: u64, hi: u64) -> u64 {
    let mut h = seed ^ 0x9E37_79B9_7F4A_7C55;
    for s in PROBE_STRS.iter() {
        let a = s.as_ptr() as u64;
        if a < lo || a.wrapping_add(s.len() as u64) > hi {
            return PROBE_SENTINEL;
        }
        for &b in s.iter() {
            h = h.wrapping_mul(0x100_0000_01B3).wrapping_add(b as u64);
        }
        h ^= probe_helper(s.len() as u64);
    }
    h
}

#[unsafe(no_mangle)]
pub extern "C" fn thinhv_rt_scratch_check() -> u64 {
    let p = &raw mut PROBE_SCRATCH;
    unsafe {
        let before = ptr::read_volatile(p);
        ptr::write_volatile(p, before ^ 0xFFFF_FFFF);
        let after = ptr::read_volatile(p);
        ptr::write_volatile(p, before);
        if before == SCRATCH_INIT && after == before ^ 0xFFFF_FFFF {
            1
        } else {
            0
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct TestReport {
    pub ok: bool,
    pub copy_sum: u64,
    pub orig_sum: u64,
    pub scratch_ok: bool,
    pub delta: i64,
}

pub fn self_test(img: &RuntimeImage) -> TestReport {
    let mut r = TestReport {
        delta: img.base as i64 - img.orig_base as i64,
        ..Default::default()
    };

    let orig_probe = thinhv_rt_probe as *const ();
    let orig_scratch = thinhv_rt_scratch_check as *const ();
    let copy_probe = img.at(orig_probe);
    let copy_scratch = img.at(orig_scratch);

    let (clo, chi) = img.bounds();
    let olo = img.orig_base;
    let ohi = olo + img.size as u64;

    let f_orig: extern "C" fn(u64, u64, u64) -> u64 = unsafe { core::mem::transmute(orig_probe) };
    let f_copy: extern "C" fn(u64, u64, u64) -> u64 = unsafe { core::mem::transmute(copy_probe) };
    let s_orig: extern "C" fn() -> u64 = unsafe { core::mem::transmute(orig_scratch) };
    let s_copy: extern "C" fn() -> u64 = unsafe { core::mem::transmute(copy_scratch) };

    let seed = 0x0123_4567_89AB_CDEFu64;
    r.orig_sum = f_orig(seed, olo, ohi);
    r.copy_sum = f_copy(seed, clo, chi);
    let second = f_copy(seed ^ 0xFFFF_FFFF, clo, chi);
    r.scratch_ok = s_copy() == 1;

    let orig_ok = r.orig_sum != PROBE_SENTINEL && r.orig_sum != 0 && s_orig() == 1;

    r.ok = orig_ok && sums_match(&r) && second != PROBE_SENTINEL && r.scratch_ok && img.relocs > 0;

    let word = ATTEST_DONE
        | if r.ok { ATTEST_OK } else { 0 }
        | if r.scratch_ok { ATTEST_SCRATCH_OK } else { 0 }
        | ((img.relocs as u64) << 32);
    ATTEST.store(word, Ordering::Relaxed);

    r
}

fn sums_match(r: &TestReport) -> bool {
    r.copy_sum != PROBE_SENTINEL && r.copy_sum != 0 && r.copy_sum == r.orig_sum
}
