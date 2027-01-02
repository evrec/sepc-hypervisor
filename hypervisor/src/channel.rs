use super::*;
use crate::channel_logic as cl;
use core::sync::atomic::{AtomicU64, Ordering};

const MAX_INT: usize = 128;
/// How many fields `info` lists among those that still exit.
const MOST_LEFT: usize = 16;

#[repr(C)]
struct Config {
    key: [u8; 32],
    n_int: u64,
    intervals: [[u64; 2]; MAX_INT],
}
const _: () = assert!(core::mem::size_of::<Config>() <= 4096);

const PAGES: usize = 1 + 2 * (AP_MAX + 1);

const CYCLES_EXECUTE: u64 = TSC_HZ / 100;

static SERVED: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static COUNT_BY_CMD: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static COUNT_BY_REJECTION: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

const RLX: Ordering = Ordering::Relaxed;

fn power_of_two(x: u64) -> bool {
    x != 0 && x & (x - 1) == 0
}

fn text_rejection(m: usize) -> &'static str {
    match m {
        1 => "RDX not 4 KB aligned, null or in the kernel half",
        2 => "L2 CR4.LA57 set (4-level paging only)",
        3 => "L2 walk: page not present, not user, not writable or never written (A/D)",
        4 => "EPT: page not readable and writable, or outside RAM",
        5 => "header: magic, version, PENDING state or key mismatch",
        6 => "core index beyond AP_MAX",
        _ => "channel area missing",
    }
}

fn text_cmd(c: u32) -> &'static str {
    match c {
        cl::CMD_INFO => "INFO",
        cl::CMD_READ_PHYS => "READ_PHYS",
        cl::CMD_READ_VIRT => "READ_VIRT",
        cl::CMD_CR3 => "CR3",
        cl::CMD_PERCPU => "PERCPU",
        cl::CMD_PERCPU_MAP => "PERCPU_MAP",
        cl::CMD_VMREAD => "VMREAD",
        cl::CMD_EXECUTE => "EXECUTE",
        _ => "unknown",
    }
}

unsafe fn read_file_marker(bs: &BootServices, buf: &mut [u8; 256]) -> Option<(usize, usize)> {
    use uefi::proto::media::file::{File, FileAttribute, FileMode};
    use uefi::proto::media::fs::SimpleFileSystem;
    use uefi::table::boot::SearchType;
    use uefi::Identify;

    let label_name = cstr16!("\\EFI\\THINHV\\DEV-CHANNEL.ON");
    let Ok(handles) = bs.locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystem::GUID)) else {
        return None;
    };
    for (k, &h) in handles.iter().enumerate() {
        let Ok(mut fs) = bs.open_protocol_exclusive::<SimpleFileSystem>(h) else {
            continue;
        };
        let Ok(mut root) = fs.open_volume() else {
            continue;
        };
        let Ok(f) = root.open(label_name, FileMode::Read, FileAttribute::empty()) else {
            continue;
        };
        let Some(mut rf) = f.into_regular_file() else {
            continue;
        };
        let n = rf.read(&mut buf[..]).unwrap_or(0);
        return Some((n.min(buf.len()), k));
    }
    None
}

fn is_ram(t: MemoryType) -> bool {
    t == MemoryType::LOADER_CODE
        || t == MemoryType::LOADER_DATA
        || t == MemoryType::BOOT_SERVICES_CODE
        || t == MemoryType::BOOT_SERVICES_DATA
        || t == MemoryType::RUNTIME_SERVICES_CODE
        || t == MemoryType::RUNTIME_SERVICES_DATA
        || t == MemoryType::CONVENTIONAL
        || t == MemoryType::ACPI_RECLAIM
        || t == MemoryType::ACPI_NON_VOLATILE
        || t == MemoryType::PERSISTENT_MEMORY
}

unsafe fn intervals_ram(bs: &BootServices, dst: &mut [[u64; 2]; MAX_INT]) -> usize {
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
    let mut n = 0usize;
    let mut discarded = 0u32;
    if let Ok(m) = bs.memory_map(buf) {
        for d in m.entries() {
            if !is_ram(d.ty) {
                continue;
            }
            let end_pos = d.phys_start.saturating_add(d.page_count.saturating_mul(0x1000));
            if !cl::add_interval(&mut dst[..], &mut n, d.phys_start, end_pos) {
                discarded += 1;
            }
        }
    }
    unsafe {
        let _ = bs.free_pages(pa, page_total);
    }
    if discarded != 0 {
        crate::ser!("| channel: {} RAM descriptors did not fit in the {} intervals: the channel cannot read that memory (ERR_ADDRESS)\r\n", discarded, MAX_INT);
    }
    n
}

fn zero(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { ptr::write_volatile(x, 0) };
    }
}

pub unsafe fn prepare(bs: &BootServices) -> u64 {
    let mut buf = [0u8; 256];
    let Some((read_count, vol)) = (unsafe { read_file_marker(bs, &mut buf) }) else {
        crate::ser!("| in-band channel: off (no \\EFI\\THINHV\\DEV-CHANNEL.ON on any volume). CPUID leaf 0x13371337 stays an ordinary CPUID, reflected to hvix64\r\n");
        return 0;
    };
    let key = cl::read_marker(&buf[..read_count]);
    zero(&mut buf);
    let Some(mut key) = key else {
        crate::ser!("| in-band channel: off (marker on volume {}, {} bytes: 'off' or no 64-digit hex key). Leaf 0x13371337 stays a CPUID reflected to hvix64\r\n", vol, read_count);
        return 0;
    };
    let area = match bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, PAGES) {
        Ok(a) => a,
        Err(e) => {
            zero(&mut key);
            crate::ser!("| in-band channel: off (allocation of {} pages failed: {:?})\r\n", PAGES, e.status());
            return 0;
        }
    };
    unsafe { ptr::write_bytes(area as *mut u8, 0, PAGES * 0x1000) };
    let cfg = area as *mut Config;
    unsafe { (*cfg).key = key };
    zero(&mut key);
    let n_int = unsafe { intervals_ram(bs, &mut (*cfg).intervals) };
    if n_int == 0 {
        unsafe {
            ptr::write_bytes(area as *mut u8, 0, 0x1000);
            let _ = bs.free_pages(area, PAGES);
        }
        crate::ser!("| in-band channel: off (memory map not read: without RAM intervals the channel reads nothing)\r\n");
        return 0;
    }
    unsafe { (*cfg).n_int = n_int as u64 };
    crate::ser!("| in-band channel: ON (marker on volume {}; CPUID with EAX=0x13371337 from L2 and RDX = user mailbox page; area of {} pages at 0x{:x}; {} readable RAM intervals). The key is never printed\r\n", vol, PAGES, area, n_int);
    let mut k = 0usize;
    while k < n_int {
        let r = unsafe { (*cfg).intervals[k] };
        crate::ser!("| channel RAM {}: 0x{:x}-0x{:x} ({} MB)\r\n", k, r[0], r[1], (r[1] - r[0]) >> 20);
        k += 1;
    }
    area
}

struct Ram<'a> {
    int: &'a [[u64; 2]],
}

impl cl::Physical for Ram<'_> {
    fn read_u64(&mut self, pa: u64) -> Option<u64> {
        if pa & 7 != 0 || !cl::in_ram(self.int, pa, 8) {
            return None;
        }
        Some(unsafe { ptr::read_volatile(pa as *const u64) })
    }
}

unsafe fn copy_phys(int: &[[u64; 2]], pa: u64, dst: &mut [u8]) -> bool {
    if !cl::in_ram(int, pa, dst.len() as u64) {
        return false;
    }
    unsafe { ptr::copy_nonoverlapping(pa as *const u8, dst.as_mut_ptr(), dst.len()) };
    true
}

unsafe fn read_size(int: &[[u64; 2]], pa: u64, t: u8) -> Option<u64> {
    if pa % (t.max(1) as u64) != 0 || !cl::in_ram(int, pa, t as u64) {
        return None;
    }
    Some(unsafe {
        match t {
            1 => ptr::read_volatile(pa as *const u8) as u64,
            2 => ptr::read_volatile(pa as *const u16) as u64,
            4 => ptr::read_volatile(pa as *const u32) as u64,
            8 => ptr::read_volatile(pa as *const u64),
            _ => return None,
        }
    })
}

struct Engine<'a> {
    int: &'a [[u64; 2]],
    caller_cr3: u64,
}

impl cl::Machine for Engine<'_> {
    fn read_phys(&mut self, pa: u64, size_bytes: u8) -> Option<u64> {
        unsafe { read_size(self.int, pa, size_bytes) }
    }
    fn read_virt(&mut self, cr3: u64, gva: u64, size_bytes: u8) -> Option<u64> {
        let cr3 = if cr3 == 0 { self.caller_cr3 } else { cr3 };
        let pa = cl::walk_read(&mut Ram { int: self.int }, cr3, gva)?;
        unsafe { read_size(self.int, pa, size_bytes) }
    }
    fn vmread(&mut self, enc: u64) -> Option<u64> {
        if enc > u32::MAX as u64 {
            return None;
        }
        let (v, ok) = vmread_ok(enc as u32);
        if ok {
            Some(v)
        } else {
            None
        }
    }
    fn rdtsc(&mut self) -> u64 {
        rdtsc()
    }
    fn rdmsr(&mut self, msr: u32) -> Option<u64> {
        if !cl::msr_allowed(msr) {
            return None;
        }
        Some(rdmsr(msr))
    }
    fn cpuid(&mut self, leaf_no: u32, below: u32) -> [u32; 4] {
        let (a, b, c, d) = cpuid(leaf_no, below);
        [a, b, c, d]
    }
}

unsafe fn block_info(n: *mut Nested, cr3: u64, out: &mut [u8]) -> u32 {
    let p = unsafe { pc(n) };
    cl::put_u32(out, 0x00, 1);
    cl::put_u32(out, 0x04, (AP_MAX + 1) as u32);
    cl::put_u64(out, 0x08, TSC_HZ);
    cl::put_u64(out, 0x10, rdtsc());
    cl::put_u64(out, 0x18, unsafe { (*n).ram_top });
    cl::put_u64(out, 0x20, unsafe { (*n).eptp12 });
    cl::put_u64(out, 0x28, cr3);
    cl::put_u64(out, 0x30, unsafe { ptr::read_volatile(ptr::addr_of!(KBASE)) });
    cl::put_u64(out, 0x38, unsafe { ptr::read_volatile(ptr::addr_of!(VBASE)) });
    cl::put_u64(out, 0x40, if p.is_null() { 0 } else { unsafe { ptr::read_volatile(ptr::addr_of!((*p).hv_base)) } });
    cl::put_u64(out, 0x48, unsafe { ptr::read_volatile(ptr::addr_of!(CLOCK_EOI_N)) });
    cl::put_u64(out, 0x50, unsafe { ptr::read_volatile(ptr::addr_of!(CLOCK_INJ_N)) });
    cl::put_u64(out, 0x58, SERVED.load(RLX));
    cl::put_u64(out, 0x60, REJECTED.load(RLX));
    cl::put_u64(out, 0x68, crate::rtimg::attest_word());
    let mut k = 0usize;
    while k < 64 {
        cl::put_u32(out, 0x70 + 4 * k, unsafe { ptr::read_volatile(ptr::addr_of!(HB_RAG[k])) });
        k += 1;
    }
    let lab = BUILD_LABEL.as_bytes();
    let m = lab.len().min(32);
    if let (Some(d), Some(s)) = (out.get_mut(0x170..0x170 + m), lab.get(..m)) {
        d.copy_from_slice(s);
    }
    let base = unsafe { (*n).pcpu } as *mut PerCpu;
    let mut i = 0usize;
    while i <= AP_MAX {
        let o = 0x190 + i * 240;
        let (mut active, mut e1, mut e2, mut rf) = (0u64, 0u64, 0u64, 0u64);
        if !base.is_null() {
            let pi = unsafe { base.add(i) };
            let boot_state = unsafe { ptr::read_volatile(ptr::addr_of!((*pi).boot_state)) };
            active = (i == 0 || boot_state != 0) as u64;
            let ctx = unsafe { ptr::read_volatile(ptr::addr_of!((*pi).ctx)) };
            if !ctx.is_null() {
                unsafe {
                    e1 = ptr::read_volatile(ptr::addr_of!((*ctx).stats[S_EXITS]));
                    e2 = ptr::read_volatile(ptr::addr_of!((*ctx).stats2[S2_EXITS]));
                    rf = ptr::read_volatile(ptr::addr_of!((*ctx).stats2[S2_REFL]));
                }
            }
        }
        cl::put_u64(out, o, active);
        cl::put_u64(out, o + 8, e1);
        cl::put_u64(out, o + 16, e2);
        cl::put_u64(out, o + 24, rf);
        cl::put_u64(out, o + 32, COST[i][0].load(RLX));
        cl::put_u64(out, o + 40, COST[i][1].load(RLX));
        let mut j = 0usize;
        while j < 8 {
            cl::put_u64(out, o + 48 + 8 * j, COUNTERS[i][j].load(RLX));
            cl::put_u64(out, o + 112 + 8 * j, L2GUARD_COUNTERS[i][j].load(RLX));
            if j < 7 {
                cl::put_u64(out, o + 176 + 8 * j, LAUNCH_COUNTERS[i][j].load(RLX));
            }
            j += 1;
        }
        cl::put_u32(out, o + 232, LATEST_COUNTERS[i][0].load(RLX) as u32);
        cl::put_u32(out, o + 236, LATEST_COUNTERS[i][1].load(RLX) as u32);
        i += 1;
    }
    // After the per-core blocks: is the direct CPUID path built in, then its counters for each core.
    let end = 0x190 + (AP_MAX + 1) * 240;
    cl::put_u64(out, end, crate::cpuid_fast::ON as u64);
    for (i, row) in CPUID_STATS.iter().enumerate() {
        for (j, a) in row.0.iter().enumerate() {
            cl::put_u64(out, end + 8 + 32 * i + 8 * j, a.load(RLX));
        }
    }
    // Then what is built in and in use (bit 0 lean exits, 1 shadowing, 2 shadowing supported by the CPU,
    // 3 shadowing used), VMREAD and VMWRITE exits of each core, and the fields that still cause most.
    let end = end + 8 + 32 * (AP_MAX + 1);
    let mut shadow_state = 0;
    for i in 0..=AP_MAX {
        let ctx = if base.is_null() { ptr::null_mut() } else { unsafe { ptr::read_volatile(ptr::addr_of!((*base.add(i)).ctx)) } };
        if !ctx.is_null() {
            shadow_state |= shadow::state(unsafe { &*ctx });
        }
    }
    cl::put_u64(out, end, super::LEAN as u64 | (super::SHADOWING as u64) << 1
        | shadow_state << 2);
    for i in 0..=AP_MAX {
        let ctx = if base.is_null() { ptr::null_mut() } else { unsafe { ptr::read_volatile(ptr::addr_of!((*base.add(i)).ctx)) } };
        if !ctx.is_null() {
            cl::put_u64(out, end + 8 + 16 * i, unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).stats[S_VMREAD])) });
            cl::put_u64(out, end + 16 + 16 * i, unsafe { ptr::read_volatile(ptr::addr_of!((*ctx).stats[S_VMWRITE])) });
        }
    }
    let end = end + 8 + 16 * (AP_MAX + 1);
    let mut most = [(0u32, 0u32); MOST_LEFT];
    shadow::most_left(&mut most);
    for (i, (field, exits)) in most.into_iter().enumerate() {
        cl::put_u32(out, end + 8 * i, field);
        cl::put_u32(out, end + 4 + 8 * i, exits);
    }
    (end + 8 * MOST_LEFT) as u32
}

unsafe fn block_cr3(n: *mut Nested, out: &mut [u8]) -> u32 {
    let p = unsafe { pc(n) };
    let top = unsafe { (*n).ram_top };
    cl::put_u32(out, 0, ROLE_K as u32);
    if !p.is_null() {
        cl::put_u64(out, 8, unsafe { ptr::read_volatile(ptr::addr_of!((*p).cr3_l1)) });
        cl::put_u64(out, 16, unsafe { ptr::read_volatile(ptr::addr_of!((*p).cr3_l1n)) });
        let mut k = 0usize;
        while k < ROLE_K {
            let o = 24 + 40 * k;
            let c = unsafe { ptr::read_volatile(ptr::addr_of!((*p).cr3_k[k])) };
            cl::put_u64(out, o, c);
            cl::put_u64(out, o + 8, unsafe { ptr::read_volatile(ptr::addr_of!((*p).cr3_kn[k])) });
            if c != 0 {
                let (vtl_role, p_nt, p_sk) = unsafe { role(c, top) };
                if let Some(x) = out.get_mut(o + 16..o + 19) {
                    x[0] = vtl_role;
                    x[1] = p_nt.is_some() as u8;
                    x[2] = p_sk.is_some() as u8;
                }
                cl::put_u64(out, o + 24, p_nt.unwrap_or(0));
                cl::put_u64(out, o + 32, p_sk.unwrap_or(0));
            }
            k += 1;
        }
    }
    let o = 24 + 40 * ROLE_K;
    let mut k = 0usize;
    while k < 16 {
        cl::put_u64(out, o + 16 * k, unsafe { ptr::read_volatile(ptr::addr_of!(CR3[k])) });
        cl::put_u64(out, o + 16 * k + 8, unsafe { ptr::read_volatile(ptr::addr_of!(CR3N[k])) });
        k += 1;
    }
    cl::put_u64(out, o + 256, unsafe { ptr::read_volatile(ptr::addr_of!(OUTSIDE)) });
    (o + 264) as u32
}

unsafe fn read_phys(int: &[[u64; 2]], pa: u64, len: u64, out: &mut [u8]) -> (u32, u32) {
    if len == 0 || len > out.len() as u64 {
        return (cl::ST_ERR_ARGUMENTS, 0);
    }
    let Some(dst) = out.get_mut(..len as usize) else {
        return (cl::ST_ERR_ARGUMENTS, 0);
    };
    if !unsafe { copy_phys(int, pa, dst) } {
        return (cl::ST_ERR_ADDRESS, 0);
    }
    (cl::ST_OK, len as u32)
}

unsafe fn read_virt(int: &[[u64; 2]], cr3: u64, gva: u64, len: u64, out: &mut [u8]) -> (u32, u32) {
    if len == 0 || len > out.len() as u64 {
        return (cl::ST_ERR_ARGUMENTS, 0);
    }
    let Some(dst) = out.get_mut(..len as usize) else {
        return (cl::ST_ERR_ARGUMENTS, 0);
    };
    let mut ram = Ram { int };
    let done = cl::read_by_pages(
        dst,
        gva,
        &mut |g| cl::walk_read(&mut ram, cr3, g),
        &mut |pa, piece| unsafe { copy_phys(int, pa, piece) },
    );
    if (done as u64) < len {
        (cl::ST_ERR_ADDRESS, done as u32)
    } else {
        (cl::ST_OK, len as u32)
    }
}

unsafe fn percpu(n: *mut Nested, core: u64, off: u64, len: u64, out: &mut [u8]) -> (u32, u32) {
    let sz = core::mem::size_of::<PerCpu>() as u64;
    if core > AP_MAX as u64 || len == 0 || len > out.len() as u64 || off >= sz || len > sz - off {
        return (cl::ST_ERR_ARGUMENTS, 0);
    }
    let base = unsafe { (*n).pcpu } as *const u8;
    if base.is_null() {
        return (cl::ST_ERR_ADDRESS, 0);
    }
    let src = unsafe { base.add(core as usize * sz as usize + off as usize) };
    let mut k = 0usize;
    while k < len as usize {
        if let Some(d) = out.get_mut(k) {
            *d = unsafe { ptr::read_volatile(src.add(k)) };
        }
        k += 1;
    }
    (cl::ST_OK, len as u32)
}

macro_rules! map_percpu {
    ($($f:ident : $t:ty),* $(,)?) => {
        const MAP: &[(&str, usize, usize)] = &[
            $({
                const fn _type(p: &PerCpu) -> &$t {
                    &p.$f
                }
                (stringify!($f), core::mem::offset_of!(PerCpu, $f), core::mem::size_of::<$t>())
            }),*
        ];
    };
}

map_percpu!(
    idx: u16, ctx: *mut Nested, host_stack: u64, hv_base: u64, dr0_state: u8, last_rip_l2: u64,
    last_gpa_l2: u64, last_reason_l2: u32, last_reason_n: u64, dbg_vmrw: u32, dbg_vmwr: u64,
    dbg_l2_rip: u64, dbg_ctl02: [u64; 6], from_call11: u8, last_bl: u8, last_proc: u8,
    on_seq: u64, cr3_l1: u64, cr3_l1n: u64, cr3_k: [u64; ROLE_K], cr3_kn: [u64; ROLE_K], vtl0_now: u8,
    ap_step: u32, boot_state: u32, init_n: u32, sipi_n: u32, others_n: u32, msr_cap_n: u32, msr_cap_mask: u32,
    msr_pass_n: u32, msr_pass_last: u32, vm_err: u32, others_reason: u32, ia32e: u8, cpu_mode: u8, mode_n: u32,
    ia32e_n: u32, apic_base: u64, feat_ctl: u64, vmx_basic: u32, cpuid_ecx: u32, apic_cpuid: u32,
    apic_x2: u32, self_test: u32, ring: [[u64; 5]; 16], ring_n: u64, ucode_ap: [u32; 4],
    ring2: [[u64; 5]; 16], ring2_n: u64, trace_off: u8, mailbox_req: [u64; 3], mailbox_n: u64,
    mailbox_done: u64, mailbox_result: [u64; 18], ctls33_n: u64, e33: [u64; 32], migr: [u64; 4], discards: u64,
    migr2: [u64; 3], rejections: [u64; 5], discard: [u64; 5], occ: [u64; 5], lost_vmcs: [u64; 6],
    seq_rip: [u64; 5], watch_l0: u64, l0_rsn: u64, last_l1: u64, last_l2: u64,
    tick_l2: u64, watch_seen: [u64; 32], seen_n: u64, vmfail: [u64; 4], watch_wd: [u64; 4],
    guard: [u64; 4], nmi: u64, dr: u64, t_probe: u64, pending_init: [u64; 6],
    icr: [u64; 2],
);

const fn map_contiguous() -> bool {
    let mut i = 0usize;
    let mut end_pos = 0usize;
    while i < MAP.len() {
        let (_, off, sz) = MAP[i];
        if off < end_pos || off - end_pos >= 8 {
            return false;
        }
        end_pos = off + sz;
        i += 1;
    }
    let tot = core::mem::size_of::<PerCpu>();
    tot >= end_pos && tot - end_pos < 8
}
const _: () = assert!(map_contiguous());
const _: () = assert!(8 + MAP.len() * 32 <= cl::PAYLOAD_MAX);

fn block_map(out: &mut [u8]) -> u32 {
    cl::put_u32(out, 0, core::mem::size_of::<PerCpu>() as u32);
    cl::put_u32(out, 4, MAP.len() as u32);
    let mut i = 0usize;
    while i < MAP.len() {
        let (label_name, off, sz) = MAP[i];
        let o = 8 + 32 * i;
        let b = label_name.as_bytes();
        let m = b.len().min(24);
        if let (Some(d), Some(s)) = (out.get_mut(o..o + m), b.get(..m)) {
            d.copy_from_slice(s);
        }
        cl::put_u32(out, o + 24, off as u32);
        cl::put_u32(out, o + 28, sz as u32);
        i += 1;
    }
    (8 + 32 * MAP.len()) as u32
}

fn vmread_list(entry_kind: &[u8], out: &mut [u8]) -> (u32, u32) {
    let how_many_n = cl::u32_a(entry_kind, 0).unwrap_or(0) as usize;
    if how_many_n == 0 || how_many_n > 64 {
        return (cl::ST_ERR_ARGUMENTS, 0);
    }
    let mut k = 0usize;
    while k < how_many_n {
        let Some(enc) = cl::u32_a(entry_kind, 4 + 4 * k) else {
            return (cl::ST_ERR_ARGUMENTS, 0);
        };
        let (v, ok) = vmread_ok(enc);
        cl::put_u32(out, 16 * k, enc);
        cl::put_u32(out, 16 * k + 4, ok as u32);
        cl::put_u64(out, 16 * k + 8, if ok { v } else { 0 });
        k += 1;
    }
    (cl::ST_OK, (16 * how_many_n) as u32)
}

fn execute(int: &[[u64; 2]], cr3: u64, steps: u64, entry_kind: &[u8], out: &mut [u8]) -> (u32, u32) {
    let steps = if steps == 0 { cl::STEPS_DEFAULT } else { steps };
    if steps > cl::STEPS_MAX || out.len() < cl::HEAD_EXECUTE {
        return (cl::ST_ERR_ARGUMENTS, 0);
    }
    let (head_pos, rest) = out.split_at_mut(cl::HEAD_EXECUTE);
    let mut m = Engine { int, caller_cr3: cr3 };
    let e = cl::execute(entry_kind, rest, &mut m, steps, CYCLES_EXECUTE);
    cl::write_head_execute(head_pos, &e);
    (cl::ST_OK, (cl::HEAD_EXECUTE + e.out_len) as u32)
}

fn reject(reason_text: usize, core: usize, rdx: u64) -> bool {
    REJECTED.fetch_add(1, RLX);
    let c = match COUNT_BY_REJECTION.get(reason_text) {
        Some(a) => a.fetch_add(1, RLX) + 1,
        None => 0,
    };
    if power_of_two(c) {
        crate::ser!("| channel: CPUID 0x13371337 rejected on core{} (reason {}: {}), RDX=0x{:x}: reflected to hvix64 like any CPUID, caller page untouched [reason seen {} times]\r\n", core, reason_text, text_rejection(reason_text), rdx, c);
    }
    false
}

pub unsafe fn serve(n: *mut Nested, regs: *mut GuestRegisters) -> bool {
    let t0 = rdtsc();
    let area = unsafe { (*n).channel };
    let core = unsafe { (*n).pc_idx } as usize;
    let rdx = unsafe { reg_at_exit(regs, 2) };
    if area == 0 {
        return reject(7, core, rdx);
    }
    if core > AP_MAX {
        return reject(6, core, rdx);
    }
    if rdx == 0 || rdx & 0xFFF != 0 || rdx >= 0x0000_8000_0000_0000 {
        return reject(1, core, rdx);
    }
    if unsafe { vmread(G_CR4) } & (1 << 12) != 0 {
        return reject(2, core, rdx);
    }
    let cfg = area as *const Config;
    let n_int = (unsafe { (*cfg).n_int } as usize).min(MAX_INT);
    let int: &[[u64; 2]] = unsafe { core::slice::from_raw_parts(ptr::addr_of!((*cfg).intervals) as *const [u64; 2], n_int) };
    let eptp = unsafe { vmread(C_EPTP) };
    let cr3 = unsafe { vmread(G_CR3) };
    let mut ram = Ram { int };
    let Some(gpa) = cl::walk_l2(&mut ram, eptp, cr3, rdx) else {
        return reject(3, core, rdx);
    };
    let pa = match cl::walk_ept(&mut ram, eptp, gpa, true) {
        Some(p) if p & 0xFFF == 0 && cl::in_ram(int, p, 4096) => p,
        _ => return reject(4, core, rdx),
    };
    let copy_shadow = area + 0x1000 * (1 + 2 * core) as u64;
    let output = copy_shadow + 0x1000;
    unsafe { ptr::copy_nonoverlapping(pa as *const u8, copy_shadow as *mut u8, 0x1000) };
    let pag = unsafe { core::slice::from_raw_parts(copy_shadow as *const u8, 0x1000) };
    let key = unsafe { &(*cfg).key };
    let Some(req) = cl::read_request(pag, key) else {
        unsafe { ptr::write_bytes((copy_shadow + cl::OFF_KEY as u64) as *mut u8, 0, 32) };
        return reject(5, core, rdx);
    };
    let out = unsafe { core::slice::from_raw_parts_mut(output as *mut u8, 0x1000) };
    out.fill(0);
    if let (Some(d), Some(s)) = (out.get_mut(..cl::PAYLOAD), pag.get(..cl::PAYLOAD)) {
        d.copy_from_slice(s);
    }
    let entry_kind = pag.get(cl::PAYLOAD..).unwrap_or(&[]);
    let (head_pos, payload_buf) = out.split_at_mut(cl::PAYLOAD);
    let (cur_state, out_len) = match req.cmd {
        cl::CMD_INFO => (cl::ST_OK, unsafe { block_info(n, cr3, payload_buf) }),
        cl::CMD_READ_PHYS => unsafe { read_phys(int, req.arg0, req.arg1, payload_buf) },
        cl::CMD_READ_VIRT => {
            let c = if req.arg0 == 0 { cr3 } else { req.arg0 };
            unsafe { read_virt(int, c, req.arg1, req.arg2, payload_buf) }
        }
        cl::CMD_CR3 => (cl::ST_OK, unsafe { block_cr3(n, payload_buf) }),
        cl::CMD_PERCPU => unsafe { percpu(n, req.arg0, req.arg1, req.arg2, payload_buf) },
        cl::CMD_PERCPU_MAP => (cl::ST_OK, block_map(payload_buf)),
        cl::CMD_VMREAD => vmread_list(entry_kind, payload_buf),
        cl::CMD_EXECUTE => execute(int, cr3, req.arg0, entry_kind, payload_buf),
        _ => (cl::ST_ERR_COMMAND, 0),
    };
    cl::complete_header(head_pos, cur_state, out_len, core as u32, rdtsc());
    unsafe {
        ptr::copy_nonoverlapping(output as *const u8, pa as *mut u8, 0x1000);
        ptr::write_bytes((copy_shadow + cl::OFF_KEY as u64) as *mut u8, 0, 32);
    }
    unsafe {
        reg_set_exit(regs, 0, cur_state as u64);
        reg_set_exit(regs, 3, core as u64);
        reg_set_exit(regs, 1, out_len as u64);
        reg_set_exit(regs, 2, req.seq as u64);
        let length = vmread(F_EXIT_INSTR_LEN);
        vmwrite(G_RIP, vmread(G_RIP).wrapping_add(length));
        let ib = vmread(G_INTERRUPTIBILITY);
        if ib & 3 != 0 {
            vmwrite(G_INTERRUPTIBILITY, ib & !3);
        }
    }
    let tot = SERVED.fetch_add(1, RLX) + 1;
    let i_cmd = if (1..=8).contains(&req.cmd) { req.cmd as usize } else { 0 };
    let c = COUNT_BY_CMD[i_cmd].fetch_add(1, RLX) + 1;
    if power_of_two(c) {
        crate::ser!("| channel: core{} {} (cmd {}) seq {} state {} bytes {} in {} cycles, back to L2 without going through hvix64 [command served {} times, {} calls served in total]\r\n", core, text_cmd(req.cmd), req.cmd, req.seq, cur_state, out_len, rdtsc().wrapping_sub(t0), c, tot);
    }
    true
}

pub fn run_self_test_n1() -> (bool, u32) {
    let bit = cl::run_self_test();
    (bit == 0, bit)
}
