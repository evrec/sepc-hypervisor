#![no_main]
#![no_std]

extern crate alloc;

mod channel_logic;
mod cmos;
mod cpuid_fast;
mod fields;
mod dbg;
mod phase;
mod gate;
mod journal;
mod mp;
mod nested;
mod pcr_logic;
mod pcr_report;
mod rtimg;
mod serial;
mod vmcs_logic;
mod vmm;
mod vmxdef;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use uefi::prelude::*;
use uefi::proto::device_path::build::{media::FilePath, DevicePathBuilder};
use uefi::proto::device_path::text::{AllowShortcuts, DevicePathToText, DisplayOnly};
use uefi::proto::device_path::{DeviceSubType, DeviceType, DevicePath};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileMode, FileType};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::table::boot::{BootServices, LoadImageSource, SearchType};
use uefi::table::runtime::{RuntimeServices, VariableVendor};
use uefi::{cstr16, CStr16, CString16, Identify};

const BOOTMGFW: &CStr16 = cstr16!("\\EFI\\Microsoft\\Boot\\bootmgfw.efi");
const LOGNAME: &CStr16 = cstr16!("thinhv.log");

fn rec(buf: &mut String, line: &str) {
    log::info!("{}", line);
    buf.push_str(line);
    buf.push_str("\r\n");
}

fn write_log(bs: &BootServices, device: Handle, text: &str) {
    let mut fs = match bs.open_protocol_exclusive::<SimpleFileSystem>(device) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut root = match fs.open_volume() {
        Ok(r) => r,
        Err(_) => return,
    };
    if let Ok(h) = root.open(LOGNAME, FileMode::ReadWrite, FileAttribute::empty()) {
        if let Ok(FileType::Regular(f)) = h.into_type() {
            let _ = f.delete();
        }
    }
    if let Ok(h) = root.open(LOGNAME, FileMode::CreateReadWrite, FileAttribute::empty()) {
        if let Ok(FileType::Regular(mut f)) = h.into_type() {
            let _ = f.write(text.as_bytes());
            let _ = f.flush();
        }
    }
}

fn marker_file(bs: &BootServices, label_name: &uefi::CStr16) -> bool {
    let Ok(handles) = bs.locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID)) else {
        return false;
    };
    for h in handles.iter() {
        let Ok(mut fs) = bs.open_protocol_exclusive::<SimpleFileSystem>(*h) else { continue };
        let Ok(mut root) = fs.open_volume() else { continue };
        if root
            .open(
                label_name,
                FileMode::Read,
                FileAttribute::empty(),
            )
            .is_ok()
        {
            return true;
        }
    }
    false
}

fn marker_single_core(bs: &BootServices) -> bool {
    marker_file(bs, cstr16!("\\EFI\\THINHV\\SINGLE-CORE.ON"))
}

const APIC_MAX: usize = 8;

pub static mut APIC_AP: [u32; APIC_MAX] = [0; APIC_MAX];
pub static mut APIC_AP_N: u32 = 0;
pub static mut APIC_ESP: [u32; APIC_MAX] = [0; APIC_MAX];
pub static mut APIC_ESP_N: u32 = 0;

fn count_exposed(bs: &BootServices) -> u32 {
    if marker_file(bs, cstr16!("\\EFI\\THINHV\\EXPOSE-5.ON")) {
        return 5;
    }
    if marker_file(bs, cstr16!("\\EFI\\THINHV\\EXPOSE-4.ON")) {
        return 4;
    }
    if marker_file(bs, cstr16!("\\EFI\\THINHV\\EXPOSE-3.ON")) {
        return 3;
    }
    if marker_file(bs, cstr16!("\\EFI\\THINHV\\EXPOSE-2.ON")) {
        return 2;
    }
    if marker_file(bs, cstr16!("\\EFI\\THINHV\\EXPOSE-1.ON")) {
        return 1;
    }
    0
}

unsafe fn patch_madt(p: *mut u8, exposed: u32, ok: &[(u32, u32)]) -> (u32, u32) {
    let len = u32::from_le_bytes(*(p.add(4) as *const [u8; 4])) as usize;
    if !(44..=0x10000).contains(&len) {
        return (0, 0);
    }
    let mut off = 44usize;
    let mut held = false;
    let mut hidden = 0u32;
    let mut exposed_done = 0u32;
    let mut types = [(0u8, 0u32); 8];
    let mut ntypes = 0usize;
    while off + 2 <= len {
        let ty = *p.add(off);
        let l = *p.add(off + 1) as usize;
        if l < 2 || off + l > len {
            break;
        }
        let mut q = 0usize;
        let mut is_known = false;
        while q < ntypes {
            if types[q].0 == ty {
                types[q].1 += 1;
                is_known = true;
            }
            q += 1;
        }
        if !is_known && ntypes < types.len() {
            types[ntypes] = (ty, 1);
            ntypes += 1;
        }
        let f = if ty == 0 && l >= 8 {
            Some(p.add(off + 4) as *mut u32)
        } else if ty == 9 && l >= 16 {
            Some(p.add(off + 8) as *mut u32)
        } else {
            None
        };
        if let Some(f) = f {
            if !held && (*f & 1) != 0 {
                held = true;
            } else if *f != 0 {
                let id = if ty == 0 {
                    *p.add(off + 3) as u32
                } else {
                    u32::from_le_bytes(*(p.add(off + 4) as *const [u8; 4]))
                };
                if (APIC_AP_N as usize) < APIC_MAX && id != 0 {
                    APIC_AP[APIC_AP_N as usize] = id;
                    APIC_AP_N += 1;
                }
                let virt = ok.iter().any(|&(c1, x2)| id == c1 || (x2 != 0 && id == x2));
                if (*f & 1) != 0 && exposed_done < exposed && id != 0 && !virt {
                    crate::ser!(
                        "| madt: apic=0x{:x} enabled but NOT virtualized by thinhv: stays hidden\r\n",
                        id
                    );
                }
                if (*f & 1) != 0 && exposed_done < exposed && id != 0 && virt {
                    exposed_done += 1;
                    if (APIC_ESP_N as usize) < APIC_MAX {
                        APIC_ESP[APIC_ESP_N as usize] = id;
                        APIC_ESP_N += 1;
                    }
                } else {
                    *f = 0;
                    hidden += 1;
                }
            }
        }
        off += l;
    }
    crate::ser!("| madt: types");
    let mut q = 0usize;
    while q < ntypes {
        crate::ser!(" {}={}", types[q].0, types[q].1);
        q += 1;
    }
    if ntypes == types.len() {
        crate::ser!(" (+others not listed)");
    }
    crate::ser!("\r\n");
    if hidden > 0 {
        *p.add(9) = 0;
        let mut s: u8 = 0;
        for k in 0..len {
            s = s.wrapping_add(*p.add(k));
        }
        *p.add(9) = 0u8.wrapping_sub(s);
    }
    (hidden, exposed_done)
}

unsafe fn hide_ap(st: &SystemTable<Boot>, exposed: u32, ok: &[(u32, u32)]) -> (u32, u32, u32) {
    let mut seen_facts = [0u64; 8];
    let mut n_seen = 0usize;
    let mut tables = 0u32;
    let mut hidden = 0u32;
    let mut exposed_done = 0u32;
    for e in st.config_table().iter() {
        let g = e.guid;
        if g != uefi::table::cfg::ACPI_GUID && g != uefi::table::cfg::ACPI2_GUID {
            continue;
        }
        let rsdp = e.address as *const u8;
        if core::slice::from_raw_parts(rsdp, 8) != b"RSD PTR " {
            continue;
        }
        let rev = *rsdp.add(15);
        let rsdt = u32::from_le_bytes(*(rsdp.add(16) as *const [u8; 4])) as u64;
        let rlen = *rsdp.add(20) as usize;
        let xsdt = if rev >= 2 && rlen >= 36 {
            u64::from_le_bytes(*(rsdp.add(24) as *const [u8; 8]))
        } else {
            0
        };
        for (ptr, is64) in [(xsdt, true), (rsdt, false)] {
            if ptr < 0x1000 {
                continue;
            }
            let h = ptr as *const u8;
            let signature: &[u8] = if is64 { b"XSDT" } else { b"RSDT" };
            if core::slice::from_raw_parts(h, 4) != signature {
                continue;
            }
            let tlen = u32::from_le_bytes(*(h.add(4) as *const [u8; 4])) as usize;
            if !(36..=0x10000).contains(&tlen) {
                continue;
            }
            let step_no = if is64 { 8 } else { 4 };
            let n = (tlen - 36) / step_no;
            for i in 0..n {
                let off = 36 + i * step_no;
                let t = if is64 {
                    u64::from_le_bytes(*(h.add(off) as *const [u8; 8]))
                } else {
                    u32::from_le_bytes(*(h.add(off) as *const [u8; 4])) as u64
                };
                if t < 0x1000 {
                    continue;
                }
                let mut dup = false;
                for k in 0..n_seen {
                    if seen_facts[k] == t {
                        dup = true;
                    }
                }
                if dup {
                    continue;
                }
                if n_seen < seen_facts.len() {
                    seen_facts[n_seen] = t;
                    n_seen += 1;
                }
                let pp = t as *mut u8;
                if core::slice::from_raw_parts(pp as *const u8, 4) != b"APIC" {
                    continue;
                }
                tables += 1;
                let (n, e) = patch_madt(pp, exposed.saturating_sub(exposed_done), ok);
                hidden += n;
                exposed_done += e;
            }
        }
    }
    (tables, hidden, exposed_done)
}

fn dp_text(bs: &BootServices, dp: &DevicePath) -> Option<String> {
    let h = bs.get_handle_for_protocol::<DevicePathToText>().ok()?;
    let dpt = bs.open_protocol_exclusive::<DevicePathToText>(h).ok()?;
    let s = dpt
        .convert_device_path_to_text(bs, dp, DisplayOnly(false), AllowShortcuts(false))
        .ok()?;
    Some(format!("{}", &*s))
}

fn get_var(rt: &RuntimeServices, name: &CStr16) -> Option<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    buf.resize(1024, 0);
    loop {
        match rt.get_variable(name, &VariableVendor::GLOBAL_VARIABLE, &mut buf) {
            Ok((data, _)) => return Some(data.to_vec()),
            Err(e) => {
                if e.status() == Status::BUFFER_TOO_SMALL && buf.len() < 65536 {
                    let n = buf.len() * 4;
                    buf.resize(n, 0);
                } else {
                    return None;
                }
            }
        }
    }
}

fn utf16_eq(bytes: &[u8], s: &str) -> bool {
    let mut it = bytes.chunks_exact(2);
    let mut sc = s.chars();
    loop {
        match (it.next(), sc.next()) {
            (Some(b), Some(c)) => {
                if u16::from_le_bytes([b[0], b[1]]) as u32 != c as u32 {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn firmware_windows_path(rt: &RuntimeServices) -> Option<Vec<u8>> {
    let order = get_var(rt, cstr16!("BootOrder"))?;
    for i in 0..(order.len() / 2) {
        let id = u16::from_le_bytes([order[i * 2], order[i * 2 + 1]]);
        let name = match CString16::try_from(format!("Boot{id:04X}").as_str()) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let data = match get_var(rt, &name) {
            Some(d) => d,
            None => continue,
        };
        if data.len() < 6 {
            continue;
        }
        let fplen = u16::from_le_bytes([data[4], data[5]]) as usize;
        let mut j = 6;
        while j + 1 < data.len() && !(data[j] == 0 && data[j + 1] == 0) {
            j += 2;
        }
        let dp_start = j + 2;
        if utf16_eq(&data[6..j], "Windows Boot Manager") {
            let dp_end = dp_start + fplen;
            if dp_end <= data.len() {
                return Some(data[dp_start..dp_end].to_vec());
            }
        }
    }
    None
}

fn has_bootmgfw(bs: &BootServices, h: Handle) -> bool {
    let mut fs = match bs.open_protocol_exclusive::<SimpleFileSystem>(h) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut root = match fs.open_volume() {
        Ok(r) => r,
        Err(_) => return false,
    };
    root.open(BOOTMGFW, FileMode::Read, FileAttribute::empty()).is_ok()
}

fn find_windows_volume(bs: &BootServices, ours: Handle) -> Option<Handle> {
    if has_bootmgfw(bs, ours) {
        return Some(ours);
    }
    let handles = bs
        .locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID))
        .ok()?;
    for &h in handles.iter() {
        if h != ours && has_bootmgfw(bs, h) {
            return Some(h);
        }
    }
    None
}

fn build_bootmgfw_path(bs: &BootServices, vol: Handle) -> Option<Vec<u8>> {
    let dp = bs.open_protocol_exclusive::<DevicePath>(vol).ok()?;
    let mut storage = Vec::new();
    {
        let mut b = DevicePathBuilder::with_vec(&mut storage);
        for node in dp.node_iter() {
            b = b.push(&node).ok()?;
        }
        b.push(&FilePath { path_name: BOOTMGFW }).ok()?.finalize().ok()?;
    }
    Some(storage)
}

fn hd_signature(dp: &DevicePath) -> Option<[u8; 16]> {
    for node in dp.node_iter() {
        if node.full_type() == (DeviceType::MEDIA, DeviceSubType::MEDIA_HARD_DRIVE) {
            let d = node.data();
            if d.len() >= 36 {
                let mut g = [0u8; 16];
                g.copy_from_slice(&d[20..36]);
                return Some(g);
            }
        }
    }
    None
}

fn volume_with_signature(bs: &BootServices, sig: [u8; 16]) -> Option<Handle> {
    let handles = bs
        .locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID))
        .ok()?;
    for &h in handles.iter() {
        if let Ok(dp) = bs.open_protocol_exclusive::<DevicePath>(h) {
            if hd_signature(&dp) == Some(sig) && has_bootmgfw(bs, h) {
                return Some(h);
            }
        }
    }
    None
}

#[entry]
fn efi_main(image: Handle, mut st: SystemTable<Boot>) -> Status {
    crate::serial::init();
    crate::serial::put_str("\r\n| thinhv: EFI started, serial ready\r\n");
    crate::ser!("| thinhv: build {} uart=0x{:x}\r\n", crate::nested::BUILD_LABEL, crate::serial::base());
    unsafe { crate::cmos::capture_mark() };
    let rt_img = unsafe { rtimg::relocate(st.boot_services(), image) };
    crate::ser!("| thinhv: runtime image base=0x{:x} outcome={}\r\n",
        rt_img.as_ref().map(|i| i.base as u64).unwrap_or(0),
        if rt_img.is_ok() { 1 } else { 0 });

    uefi::helpers::init(&mut st).unwrap();
    let _ = st.stdout().clear();

    let bs = st.boot_services();
    let rt = st.runtime_services();
    let mut logb = String::new();
    rec(&mut logb, "thinhv: starting Windows...");
    if pcr_report::ON {
        // Before SEPC does anything else, so that the table shows the firmware's work only.
        let table = pcr_report::run(bs, image);
        logb.push_str(&table);
        let saved = unsafe { nested::write_log(bs, cstr16!("THINHV-PCR.LOG"), &table) };
        rec(&mut logb, if saved { "pcr: table saved in THINHV-PCR.LOG" } else { "pcr: table not saved, no writable volume" });
    }

    let jr = unsafe { journal::init(bs) };
    unsafe { journal::push(jr, journal::code::MAIN_ENTER, rt_img.as_ref().map(|i| i.base as u64).unwrap_or(0)) };

    match &rt_img {
        Ok(img) => {
            let t = rtimg::self_test(img);
            rec(
                &mut logb,
                &format!(
                    "rt: copy 0x{:X} @0x{:X} (orig 0x{:X}), relocs={}, delta={:+}, test={}, sum 0x{:X}/0x{:X}, data={}",
                    img.size,
                    img.base as u64,
                    img.orig_base,
                    img.relocs,
                    t.delta,
                    if t.ok { "OK" } else { "FAILED" },
                    t.copy_sum,
                    t.orig_sum,
                    if t.scratch_ok { "ok" } else { "ko" },
                ),
            );
        }
        Err(why) => {
            let (frva, fval) = rtimg::last_fail();
            let (fpref, fold, fsize) = rtimg::last_ctx();
            rec(
                &mut logb,
                &format!(
                    "rt: copy NOT available ({}, rva=0x{:X} val=0x{:X}, pref=0x{:X} load=0x{:X} size=0x{:X})",
                    why, frva, fval, fpref, fold, fsize
                ),
            )
        }
    }

    let dbg_pa = dbg::init(bs);
    let dbg_round = dbg::boot_round();
    rec(&mut logb, &format!("dbg: ring @0x{:x}, boot_round={} (DRAM-persistent channel {} if round>1)",
        dbg_pa, dbg_round, if dbg_round > 1 { "VALIDATED" } else { "not validated yet" }));
    dbg::write("thinhv: init, pre-bring-up\r\n");
    unsafe {
        journal::push(
            jr,
            journal::code::RT_VERDICT,
            if rt_img.is_ok() { 1 } else { 0 },
        )
    };

    let our_device = {
        let li = bs
            .open_protocol_exclusive::<LoadedImage>(image)
            .expect("LoadedImage not available");
        li.device().expect("image without device handle")
    };

    let dp_bytes = 'choose: {
        if has_bootmgfw(bs, our_device) {
            if let Some(full) = build_bootmgfw_path(bs, our_device) {
                rec(&mut logb, "bootmgfw on our own ESP, full path.");
                break 'choose full;
            }
        }
        if let Some(fw) = firmware_windows_path(rt) {
            let fw_dp = unsafe { DevicePath::from_ffi_ptr(fw.as_ptr().cast()) };
            if let Some(sig) = hd_signature(fw_dp) {
                if let Some(vol) = volume_with_signature(bs, sig) {
                    if let Some(full) = build_bootmgfw_path(bs, vol) {
                        rec(&mut logb, "firmware: found the default Windows volume, full path.");
                        break 'choose full;
                    }
                }
            }
            rec(&mut logb, "firmware WBM not resolved to a volume, falling back to search.");
        } else {
            rec(&mut logb, "no Windows Boot Manager in the firmware, searching the volumes...");
        }
        let win_vol = match find_windows_volume(bs, our_device) {
            Some(h) => h,
            None => {
                rec(&mut logb, "ERROR: no bootmgfw.efi found.");
                write_log(bs, our_device, &logb);
                bs.stall(8_000_000);
                return Status::NOT_FOUND;
            }
        };
        let which = if win_vol == our_device { "our ESP" } else { "other volume" };
        rec(&mut logb, &format!("fallback: bootmgfw on {which}."));
        match build_bootmgfw_path(bs, win_vol) {
            Some(v) => break 'choose v,
            None => {
                rec(&mut logb, "ERROR: cannot build the volume device path.");
                write_log(bs, our_device, &logb);
                bs.stall(8_000_000);
                return Status::NOT_FOUND;
            }
        }
    };

    let boot_path = unsafe { DevicePath::from_ffi_ptr(dp_bytes.as_ptr().cast()) };
    if let Some(t) = dp_text(bs, boot_path) {
        rec(&mut logb, &format!("starting: {t}"));
    }
    unsafe { journal::push(jr, journal::code::BOOTMGFW_CHOSEN, dp_bytes.len() as u64) };

    let phase_before = unsafe { crate::cmos::cached_raw() }[2];
    if phase_before != 0 {
        let (extra, reg_b) = unsafe { crate::cmos::read_extra() };
        let (reason_no, segment) = phase::explain(phase_before);
        let text_buf = format!(
            "build: {}\r\n0x37=0x{:02X} reason={:?}: {}\r\nalarms: 0x01=0x{:02X} 0x03=0x{:02X} 0x05=0x{:02X}\r\ncells: 0x35=0x{:02X} 0x36=0x{:02X}\r\nreg_b=0x{:02X}\r\n",
            nested::BUILD_LABEL, phase_before, reason_no, segment, extra[0], extra[1], extra[2], extra[3], extra[4], reg_b
        );
        rec(&mut logb, "thinhv: reading the previous boot.");
        rec(&mut logb, &text_buf);
        let now_val = rt.get_time().ok();
        let label_name = format!(
            "THINHV-PHASE-{:02}{:02}{:02}.LOG",
            now_val.map_or(0, |t| t.hour()),
            now_val.map_or(0, |t| t.minute()),
            now_val.map_or(0, |t| t.second())
        );
        let written = CString16::try_from(label_name.as_str())
            .map(|n| unsafe { nested::write_log(bs, &n, &text_buf) })
            .unwrap_or(false);
        if written {
            unsafe { crate::cmos::crumb(0) };
        }
        crate::ser!("| phase: previous boot 0x{:02X} reason={:?} -> {}\r\n", phase_before, reason_no, label_name);
        if marker_file(bs, cstr16!("\\EFI\\THINHV\\DO-NOT-VIRTUALIZE.ON")) {
            rec(&mut logb, "thinhv: DO-NOT-VIRTUALIZE.ON present, Windows starts without VMX.");
        return match bs.load_image(
            image,
            LoadImageSource::FromDevicePath {
                device_path: boot_path,
                from_boot_manager: false,
            },
        ) {
            Ok(win) => bs.start_image(win).status(),
            Err(e) => e.status(),
        };
        }
    }
    unsafe { crate::cmos::write_extra([0x5A, 0xA5, 0x3C, 0x5A, 0xA5]) };

    crate::serial::put_str("| thinhv: calling virtualize (VMXON + EPT + VMLAUNCH)\r\n");
    if vmm::virtualize(bs, rt_img.as_ref().ok(), jr) {
        dbg::write("thinhv: VMX active, guest resume ok\r\n");
        rec(&mut logb, "thinhv: VMX active, Windows will boot inside the VM.");
        unsafe { journal::push(jr, journal::code::MAIN_AFTER_VIRT, 1) };
        unsafe { journal::push(jr, journal::code::MAIN_GUEST, 1) };
        unsafe { mp::start_ap(bs) };
        unsafe { nested::snapshot(bs, jr, cstr16!("THINHV-M1.LOG")) };
    } else {
        dbg::write("thinhv: VMX not activated\r\n");
        rec(&mut logb, "thinhv: VMX not activated, normal chainload.");
        unsafe { journal::push(jr, journal::code::MAIN_AFTER_VIRT, 0) };
    }

    unsafe { journal::push(jr, journal::code::MAIN_PRE_LOAD, 1) };
    unsafe { nested::snapshot(bs, jr, cstr16!("THINHV-M2.LOG")) };

    let win = match bs.load_image(
        image,
        LoadImageSource::FromDevicePath {
            device_path: boot_path,
            from_boot_manager: false,
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            let line = format!("load_image failed: {:?}", e.status());
            log::error!("{}", line);
            logb.push_str(&line);
            logb.push_str("\r\n");
            write_log(bs, our_device, &logb);
            bs.stall(8_000_000);
            return e.status();
        }
    };
    unsafe { journal::push(jr, journal::code::MAIN_LOAD_IMAGE, 1) };
    unsafe { journal::push(jr, journal::code::MAIN_POST_LOAD, 1) };
    unsafe { nested::snapshot(bs, jr, cstr16!("THINHV-M3.LOG")) };

    unsafe { journal::push(jr, journal::code::MAIN_PRE_START, 1) };
    unsafe { nested::snapshot(bs, jr, cstr16!("THINHV-M4.LOG")) };
    let slot_entries = unsafe { journal::entries(jr) } as u16;
    unsafe { crate::cmos::write_record(crate::cmos::EV_PRE_START, slot_entries, 0) };
        if marker_single_core(bs) {
            let esp = count_exposed(bs);
            let mut ok = [(0u32, 0u32); 8];
            let nok = if vmm::multiprocessor() { unsafe { vmm::ap_virtualized(&mut ok) } } else { 0 };
            let mut q = 0usize;
            while q < nok {
                crate::ser!("| madt: AP virtualized (self-test in L1) apic_cpuid=0x{:x} apic_x2=0x{:x}\r\n", ok[q].0, ok[q].1);
                q += 1;
            }
            let (t, n, e) = unsafe { hide_ap(&st, esp, &ok[..nok]) };
            crate::ser!(
                "| madt: tables={} processors hidden={} exposed={} (SINGLE-CORE.ON; EXPOSE-N.ON asks for {}; virtualized APs {}: only a virtualized AP is exposed)\r\n",
                t, n, e, esp, nok
            );
            if e < esp {
                crate::ser!(
                    "| madt: exposed {} of {} requested: virtualized APs are {} (MULTI-CORE.ON prepares 1, MULTI-CORE-ALL.ON {}); the extra hidden ones have the 'NOT virtualized' line above\r\n",
                    e, esp, nok, crate::nested::AP_MAX
                );
            }
            let (mut q, qn) = (0usize, unsafe { APIC_ESP_N as usize });
            while q < qn && q < APIC_MAX {
                crate::ser!("| madt: exposed apic=0x{:x}\r\n", unsafe { APIC_ESP[q] });
                q += 1;
            }
        } else {
            crate::ser!("| madt: untouched (no SINGLE-CORE.ON)\r\n");
        }
    if vmm::multiprocessor() {
        unsafe { vmm::ap_compare_madt(APIC_AP, APIC_AP_N) };
    }
    crate::serial::put_str("| thinhv: start_image of bootmgfw (Windows is in charge from here)\r\n");
    let st = bs.start_image(win).status();
    crate::serial::put_str("| thinhv: start_image RETURNED (error)\r\n");
    unsafe {
        journal::push(
            jr,
            journal::code::MAIN_POST_START,
            if st.is_success() { 0 } else { 1 },
        )
    };
    unsafe { nested::snapshot(bs, jr, cstr16!("THINHV-M5.LOG")) };
    st
}
