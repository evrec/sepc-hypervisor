use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const COM1: u16 = 0x3F8;

const AX_BUS: u32 = 5;
const AX_DEV: u32 = 0;
const AX_ID: u32 = 0x9100_125B;

static BASE: AtomicU16 = AtomicU16::new(0);

#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags)) };
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags)) };
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) };
    v
}

unsafe fn pci_rw(bus: u32, dev: u32, func: u32, off: u32, write: Option<u32>) -> u32 {
    unsafe {
        let old = inl(0xCF8);
        outl(0xCF8, 0x8000_0000 | (bus << 16) | (dev << 11) | (func << 8) | (off & 0xFC));
        let v = match write {
            Some(w) => { outl(0xCFC, w); w }
            None => inl(0xCFC),
        };
        outl(0xCF8, old);
        v
    }
}

unsafe fn ax_io_bar() -> Option<u16> {
    unsafe {
        if pci_rw(AX_BUS, AX_DEV, 0, 0x00, None) != AX_ID {
            return None;
        }
        for i in 0..6u32 {
            let bar = pci_rw(AX_BUS, AX_DEV, 0, 0x10 + 4 * i, None);
            if bar & 1 == 1 && bar & 0xFFFC != 0 {
                return Some((bar & 0xFFFC) as u16);
            }
        }
        None
    }
}

pub fn base() -> u16 {
    let b = BASE.load(Ordering::Relaxed);
    if b != 0 {
        return b;
    }
    let b = match unsafe { ax_io_bar() } {
        Some(p) if scratch_ok(p) => p,
        _ => COM1,
    };
    BASE.store(b, Ordering::Relaxed);
    b
}

unsafe fn ax_enable_io() {
    unsafe {
        if pci_rw(AX_BUS, AX_DEV, 0, 0x00, None) != AX_ID {
            return;
        }
        let c = pci_rw(AX_BUS, AX_DEV, 0, 0x04, None) & 0xFFFF;
        pci_rw(AX_BUS, AX_DEV, 0, 0x04, Some(c | 1));
        for dev in 0..32u32 {
            for func in 0..8u32 {
                let id = pci_rw(0, dev, func, 0x00, None);
                if id & 0xFFFF == 0xFFFF {
                    continue;
                }
                let hdr = (pci_rw(0, dev, func, 0x0C, None) >> 16) & 0x7F;
                let sec = (pci_rw(0, dev, func, 0x18, None) >> 8) & 0xFF;
                if hdr == 1 && sec == AX_BUS {
                    let c = pci_rw(0, dev, func, 0x04, None) & 0xFFFF;
                    pci_rw(0, dev, func, 0x04, Some(c | 1));
                }
            }
        }
    }
}

pub fn init() {
    unsafe {
        if OWNER_APIC == u32::MAX {
            OWNER_APIC = apic_here();
        }
        ax_enable_io();
        BASE.store(0, Ordering::Relaxed);
        configure(base());
        let _ = revalidate();
    }
}

unsafe fn configure(p: u16) {
    unsafe {
        outb(p + 1, 0x00);
        outb(p + 3, 0x80);
        outb(p + 0, 0x01);
        outb(p + 1, 0x00);
        outb(p + 3, 0x03);
        outb(p + 2, 0xC7);
        outb(p + 4, 0x03);
    }
}

fn restore_if_needed(p: u16) {
    unsafe {
        let lcr = inb(p + 3);
        let dlab = lcr & 0x80 != 0;
        if !dlab {
            outb(p + 3, 0x80);
        }
        let dll = inb(p + 0);
        let dlm = inb(p + 1);
        if !dlab {
            outb(p + 3, lcr);
        }
        if lcr == 0x03 && dll == 0x01 && dlm == 0x00 {
            return;
        }
        configure(p);
        static mut ANNOUNCES: u32 = 0;
        let n = ANNOUNCES;
        ANNOUNCES = n + 1;
        if n < 8 {
            for b in "| uart: the guest reprogrammed it, set back to 115200\r\n".as_bytes() {
                put_at(p, *b);
            }
        }
    }
}

#[inline]
fn put_at(p: u16, b: u8) {
    unsafe {
        let mut i = 0u32;
        while i < 200_000 {
            if inb(p + 5) & 0x20 != 0 {
                break;
            }
            i += 1;
        }
        outb(p, b);
        CONT = CONT.wrapping_add(1);
        if CONT & 63 == 0 {
            rx_absorb();
        }
    }
}

static mut OWNER: u8 = 1;
static mut OWNER_APIC: u32 = u32::MAX;

fn apic_here() -> u32 {
    unsafe { core::arch::x86_64::__cpuid(1) }.ebx >> 24
}

pub fn set_owner(v: bool) {
    unsafe { OWNER = if v { 1 } else { 0 } }
}

pub fn take_owner() -> u32 {
    unsafe {
        let before_val = OWNER_APIC;
        OWNER_APIC = apic_here();
        before_val
    }
}

pub fn release_owner(before_val: u32) {
    unsafe { OWNER_APIC = before_val }
}

pub fn owner() -> bool {
    unsafe { OWNER != 0 && (OWNER_APIC == u32::MAX || apic_here() == OWNER_APIC) }
}

static SHOUT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SHOUT_LOST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn shout_take() -> Option<u32> {
    if owner() {
        return None;
    }
    let io = apic_here() + 1;
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    loop {
        if SHOUT
            .compare_exchange(0, io, core::sync::atomic::Ordering::Acquire, core::sync::atomic::Ordering::Relaxed)
            .is_ok()
        {
            fatal_count(&SER_TURN, io - 1, t0);
            return Some(take_owner());
        }
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) > 150_000_000 {
            SHOUT_LOST.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            fatal_count(&SER_TURN, io - 1, t0);
            return Some(u32::MAX - 1);
        }
        core::hint::spin_loop();
    }
}

pub fn shout_release(g: Option<u32>) {
    match g {
        None => {}
        Some(x) if x == u32::MAX - 1 => {}
        Some(before_val) => {
            await_empty();
            release_owner(before_val);
            SHOUT.store(0, core::sync::atomic::Ordering::Release);
        }
    }
}

pub fn shout_taken(g: &Option<u32>) -> bool {
    matches!(g, Some(x) if *x != u32::MAX - 1)
}

static SER_CYCLES: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];
static SER_BYTE: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];
static SER_TURN: [core::sync::atomic::AtomicU64; 16] = [const { core::sync::atomic::AtomicU64::new(0) }; 16];

#[inline]
fn fatal_count(v: &[core::sync::atomic::AtomicU64; 16], apic: u32, t0: u64) {
    let dt = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0);
    v[(apic & 15) as usize].fetch_add(dt, core::sync::atomic::Ordering::Relaxed);
}

pub fn fatal_ser(a: usize) -> (u64, u64, u64) {
    let r = core::sync::atomic::Ordering::Relaxed;
    let a = a & 15;
    (SER_CYCLES[a].load(r), SER_BYTE[a].load(r), SER_TURN[a].load(r))
}

pub fn shout_lost() -> u32 {
    SHOUT_LOST.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn await_empty() {
    if TX_ON.load(Ordering::Relaxed) && are_bsp() {
        flush_all();
    }
    let p = base();
    let mut i = 0u32;
    while i < 500_000 {
        unsafe {
            if (inb(p + 5) & 0x40) != 0 {
                return;
            }
        }
        i += 1;
    }
}

pub fn put(b: u8) {
    if TX_ON.load(Ordering::Relaxed) && are_bsp() {
        append(&[b]);
        return;
    }
    if !owner() {
        return;
    }
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    put_at(base(), b);
    let a = apic_here();
    fatal_count(&SER_CYCLES, a, t0);
    SER_BYTE[(a & 15) as usize].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

pub fn put_str(s: &str) {
    if TX_ON.load(Ordering::Relaxed) && are_bsp() {
        append(s.as_bytes());
        return;
    }
    if !owner() {
        return;
    }
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let mut sent = 0u64;
    let p = base();
    if !s.is_empty() {
        restore_if_needed(p);
    }
    for b in s.as_bytes() {
        if !owner() {
            break;
        }
        put_at(p, *b);
        sent += 1;
    }
    let a = apic_here();
    fatal_count(&SER_CYCLES, a, t0);
    SER_BYTE[(a & 15) as usize].fetch_add(sent, core::sync::atomic::Ordering::Relaxed);
}

pub struct Ring<const N: usize> {
    buf: core::cell::UnsafeCell<[u8; N]>,
    head_pos: AtomicUsize,
    tail: AtomicUsize,
}

unsafe impl<const N: usize> Sync for Ring<N> {}

impl<const N: usize> Ring<N> {
    pub const fn is_new() -> Self {
        Self { buf: core::cell::UnsafeCell::new([0; N]), head_pos: AtomicUsize::new(0), tail: AtomicUsize::new(0) }
    }

    #[inline]
    pub fn in_tail(&self) -> usize {
        self.head_pos.load(Ordering::Acquire).wrapping_sub(self.tail.load(Ordering::Acquire)) & (N - 1)
    }

    pub fn put_value(&self, s: &[u8]) -> bool {
        let t = self.head_pos.load(Ordering::Relaxed);
        let c = self.tail.load(Ordering::Acquire);
        let used_count = t.wrapping_sub(c) & (N - 1);
        if s.len() > N - 1 - used_count {
            return false;
        }
        let b = self.buf.get() as *mut u8;
        let mut i = t;
        for &x in s {
            unsafe { b.add(i).write_volatile(x) };
            i = (i + 1) & (N - 1);
        }
        self.head_pos.store(i, Ordering::Release);
        true
    }

    pub fn look_at(&self, out: &mut [u8]) -> usize {
        let c = self.tail.load(Ordering::Relaxed);
        let t = self.head_pos.load(Ordering::Acquire);
        let b = self.buf.get() as *const u8;
        let mut i = c;
        let mut k = 0;
        while k < out.len() && i != t {
            out[k] = unsafe { b.add(i).read_volatile() };
            i = (i + 1) & (N - 1);
            k += 1;
        }
        k
    }

    pub fn remove(&self, k: usize) {
        let c = self.tail.load(Ordering::Relaxed);
        self.tail.store((c + k) & (N - 1), Ordering::Release);
    }
}

const TX_N: usize = 32 * 1024;
pub const TX_CAPACITY: usize = TX_N - 1;
static TX: Ring<TX_N> = Ring::is_new();
static TX_ON: AtomicBool = AtomicBool::new(false);
static TX_LOCK: AtomicBool = AtomicBool::new(false);
static TX_BSP: AtomicU32 = AtomicU32::new(u32::MAX);
static TX_LAST: AtomicU64 = AtomicU64::new(0);
static TX_NEWLINE: AtomicBool = AtomicBool::new(true);
static TX_FULL: AtomicU64 = AtomicU64::new(0);
static TX_FULL_CYCLES: AtomicU64 = AtomicU64::new(0);
static TX_LOST: AtomicU64 = AtomicU64::new(0);
static TX_SENT: AtomicU64 = AtomicU64::new(0);
static TX_BURSTS: AtomicU64 = AtomicU64::new(0);
static TX_RESCUES: AtomicU64 = AtomicU64::new(0);
static TX_RESCUE_BYTE: AtomicU64 = AtomicU64::new(0);
static TX_MAX: AtomicUsize = AtomicUsize::new(0);
const TX_STEP: u64 = 1_450_000;
const TX_FIFO: usize = 16;
const TX_TURN: u64 = 150_000_000;

#[inline]
fn are_bsp() -> bool {
    apic_here() == TX_BSP.load(Ordering::Relaxed)
}

pub fn enable_ring() {
    if TX_ON.load(Ordering::Relaxed) {
        return;
    }
    TX_BSP.store(apic_here(), Ordering::Relaxed);
    TX_NEWLINE.store(true, Ordering::Relaxed);
    TX_ON.store(true, Ordering::Release);
}

fn send(wait: bool, bsp: bool) -> usize {
    let p = base();
    unsafe {
        if wait {
            let mut i = 0u32;
            while i < 200_000 && inb(p + 5) & 0x20 == 0 {
                i += 1;
            }
        } else if inb(p + 5) & 0x20 == 0 {
            return 0;
        }
    }
    let mut v = [0u8; TX_FIFO];
    let k = TX.look_at(&mut v);
    if k == 0 {
        return 0;
    }
    if TX_NEWLINE.load(Ordering::Relaxed) {
        restore_if_needed(p);
    }
    let mut done = 0usize;
    while done < k {
        if bsp && SHOUT.load(Ordering::Acquire) != 0 {
            break;
        }
        unsafe { outb(p, v[done]) };
        done += 1;
        if bsp {
            unsafe {
                CONT = CONT.wrapping_add(1);
                if CONT & 63 == 0 {
                    rx_absorb();
                }
            }
        }
    }
    if done > 0 {
        TX_NEWLINE.store(v[done - 1] == b'\n', Ordering::Relaxed);
        TX.remove(done);
        TX_SENT.fetch_add(done as u64, Ordering::Relaxed);
        TX_BURSTS.fetch_add(1, Ordering::Relaxed);
    }
    done
}

#[inline]
pub fn drain() {
    if !TX_ON.load(Ordering::Relaxed) || TX.in_tail() == 0 {
        return;
    }
    drain_now();
}

#[inline(never)]
fn drain_now() {
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    if t0.wrapping_sub(TX_LAST.load(Ordering::Relaxed)) < TX_STEP {
        return;
    }
    TX_LAST.store(t0, Ordering::Relaxed);
    if SHOUT.load(Ordering::Acquire) != 0 {
        return;
    }
    if TX_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    let _ = send(false, true);
    TX_LOCK.store(false, Ordering::Release);
    fatal_count(&SER_CYCLES, TX_BSP.load(Ordering::Relaxed), t0);
}

fn flush_here() -> bool {
    let start_pos = unsafe { core::arch::x86_64::_rdtsc() };
    let mut done = 0usize;
    while TX.in_tail() > 0 && done <= TX_N {
        let t1 = unsafe { core::arch::x86_64::_rdtsc() };
        loop {
            if SHOUT.load(Ordering::Acquire) == 0
                && TX_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                break;
            }
            let now_val = unsafe { core::arch::x86_64::_rdtsc() };
            if now_val.wrapping_sub(t1) > TX_TURN || now_val.wrapping_sub(start_pos) > 20 * TX_TURN {
                return false;
            }
            core::hint::spin_loop();
        }
        let k = send(true, true);
        TX_LOCK.store(false, Ordering::Release);
        if k == 0 && SHOUT.load(Ordering::Acquire) == 0 {
            break;
        }
        done += k;
    }
    true
}

pub fn flush_all() -> bool {
    if !are_bsp() {
        return false;
    }
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let ok = flush_here();
    fatal_count(&SER_CYCLES, TX_BSP.load(Ordering::Relaxed), t0);
    ok
}

pub fn sync_mode() {
    if !TX_ON.load(Ordering::Relaxed) || !are_bsp() {
        return;
    }
    let _ = flush_all();
    TX_ON.store(false, Ordering::Release);
}

fn append(s: &[u8]) {
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    let a = TX_BSP.load(Ordering::Relaxed);
    if !TX.put_value(s) {
        TX_FULL.fetch_add(1, Ordering::Relaxed);
        let _ = flush_here();
        if !TX.put_value(s) {
            if SHOUT.load(Ordering::Acquire) == 0 && TX.in_tail() == 0 {
                let p = base();
                for &b in s {
                    put_at(p, b);
                }
            } else {
                TX_LOST.fetch_add(s.len() as u64, Ordering::Relaxed);
            }
        }
        TX_FULL_CYCLES.fetch_add(unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0), Ordering::Relaxed);
    }
    let q = TX.in_tail();
    if q > TX_MAX.load(Ordering::Relaxed) {
        TX_MAX.store(q, Ordering::Relaxed);
    }
    fatal_count(&SER_CYCLES, a, t0);
    SER_BYTE[(a & 15) as usize].fetch_add(s.len() as u64, Ordering::Relaxed);
}

pub fn rescue_ring() -> u64 {
    if !TX_ON.load(Ordering::Acquire) || TX.in_tail() == 0 {
        return 0;
    }
    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
    while TX_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0) > TX_TURN / 10 {
            return 0;
        }
        core::hint::spin_loop();
    }
    let mut n = 0u64;
    while n <= TX_N as u64 {
        let k = send(true, false);
        if k == 0 {
            break;
        }
        n += k as u64;
    }
    TX_LOCK.store(false, Ordering::Release);
    TX_RESCUES.fetch_add(1, Ordering::Relaxed);
    TX_RESCUE_BYTE.fetch_add(n, Ordering::Relaxed);
    fatal_count(&SER_CYCLES, apic_here(), t0);
    n
}

pub fn ring_state() -> [u64; 10] {
    let r = Ordering::Relaxed;
    [
        TX_ON.load(r) as u64,
        TX.in_tail() as u64,
        TX_MAX.swap(0, r) as u64,
        TX_FULL.load(r),
        TX_FULL_CYCLES.load(r),
        TX_LOST.load(r),
        TX_SENT.load(r),
        TX_BURSTS.load(r),
        TX_RESCUES.load(r),
        TX_RESCUE_BYTE.load(r),
    ]
}

pub fn test_ring() -> bool {
    let r: Ring<16> = Ring::is_new();
    let mut v = [0u8; 16];
    let seq: [u8; 10] = [10, 11, 12, 13, 14, 15, 16, 17, 18, 19];
    let mut ok = r.put_value(&[1u8; 15]) && !r.put_value(&[2]) && r.in_tail() == 15;
    ok = ok && r.look_at(&mut v[..10]) == 10 && v[..10] == [1u8; 10];
    r.remove(10);
    ok = ok && r.in_tail() == 5 && r.put_value(&seq) && !r.put_value(&[0]);
    let k = r.look_at(&mut v);
    ok = ok && k == 15 && v[..5] == [1u8; 5] && v[5..15] == seq;
    r.remove(15);
    ok && r.in_tail() == 0 && r.look_at(&mut v) == 0
}

fn scratch_ok(p: u16) -> bool {
    unsafe {
        let old = inb(p + 7);
        outb(p + 7, 0xAE);
        let a = inb(p + 7) == 0xAE;
        outb(p + 7, 0x51);
        let b = inb(p + 7) == 0x51;
        outb(p + 7, old);
        a && b
    }
}

static mut PRESENT: u8 = 0;
static mut PRESENT_TSC: u64 = 0;

pub fn revalidate() -> bool {
    if !owner() {
        return unsafe { PRESENT == 1 };
    }
    let v = scratch_ok(base());
    unsafe {
        PRESENT = if v { 1 } else { 2 };
        PRESENT_TSC = core::arch::x86_64::_rdtsc();
    }
    v
}

pub fn revalidate_if_old(dt: u64) {
    let t = unsafe { core::arch::x86_64::_rdtsc() };
    let old_one = unsafe { PRESENT_TSC };
    if old_one == 0 || t.wrapping_sub(old_one) > dt {
        let _ = revalidate();
    }
}

pub fn present() -> bool {
    unsafe {
        if PRESENT != 0 {
            return PRESENT == 1;
        }
    }
    revalidate()
}

pub fn rx_ready() -> bool {
    unsafe { inb(base() + 5) & 1 != 0 }
}

pub fn rx_byte() -> Option<u8> {
    unsafe {
        if inb(base() + 5) & 1 != 0 {
            Some(inb(base()))
        } else {
            None
        }
    }
}

const RX_RING: usize = 512;
static mut RING: [u8; RX_RING] = [0; RX_RING];
static mut RING_H: usize = 0;
static mut RING_T: usize = 0;
static mut RING_LOST: u32 = 0;
static mut CONT: u32 = 0;

pub fn rx_absorb() {
    if !owner() || !present() {
        return;
    }
    let p = base();
    let mut i = 0;
    while i < 8 {
        unsafe {
            if inb(p + 5) & 1 == 0 {
                break;
            }
            let b = inb(p);
            let h = RING_H;
            let n = if h + 1 == RX_RING { 0 } else { h + 1 };
            if n == RING_T {
                RING_LOST = RING_LOST.wrapping_add(1);
            } else {
                RING[h] = b;
                RING_H = n;
            }
        }
        i += 1;
    }
}

pub fn rx_read() -> Option<u8> {
    unsafe {
        if RING_H == RING_T {
            return None;
        }
        let b = RING[RING_T];
        RING_T = if RING_T + 1 == RX_RING { 0 } else { RING_T + 1 };
        Some(b)
    }
}

pub fn rx_lost() -> u32 {
    unsafe { RING_LOST }
}

pub fn hex16(v: u64) {
    put_str("0x");
    let mut i = 15i32;
    while i >= 0 {
        let nib = ((v >> (i * 4)) & 0xF) as u8;
        put(if nib < 10 { b'0' + nib } else { b'a' + nib - 10 });
        i -= 1;
    }
}

pub fn hex(v: u64) {
    put_str("0x");
    let mut start = false;
    let mut i = 15i32;
    while i >= 0 {
        let nib = ((v >> (i * 4)) & 0xF) as u8;
        if nib != 0 || start || i == 0 {
            start = true;
            put(if nib < 10 { b'0' + nib } else { b'a' + nib - 10 });
        }
        i -= 1;
    }
}

pub fn dec(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        put(b'0');
        return;
    }
    while v > 0 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        put(buf[n]);
    }
}

pub struct W;

impl core::fmt::Write for W {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        put_str(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! ser {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = write!($crate::serial::W, $($arg)*);
    }};
}
