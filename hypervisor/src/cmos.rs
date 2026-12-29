use core::arch::asm;

const BASE: u8 = 0x35;
pub(crate) const MAGIC0: u8 = 0xA7;
pub(crate) const MAGIC1: u8 = 0x5C;

pub(crate) const C_MAGIC0: u8 = BASE;
pub(crate) const C_MAGIC1: u8 = BASE + 1;
pub(crate) const C_EVENT: u8 = BASE + 2;
pub(crate) const C_REASON_LO: u8 = BASE + 3;
pub(crate) const C_REASON_HI: u8 = BASE + 4;
pub(crate) const C_COUNT: u8 = BASE + 5;
pub(crate) const C_RIP0: u8 = BASE + 6;
pub(crate) const C_RIP1: u8 = BASE + 7;
pub(crate) const C_RIP2: u8 = BASE + 8;
pub(crate) const C_RIP3: u8 = BASE + 9;
pub(crate) const C_RIP4: u8 = BASE + 10;

pub(crate) const P_MAGIC0: u8 = 0x80 | C_MAGIC0;
pub(crate) const P_MAGIC1: u8 = 0x80 | C_MAGIC1;
pub(crate) const P_EVENT: u8 = 0x80 | C_EVENT;
pub(crate) const P_REASON_LO: u8 = 0x80 | C_REASON_LO;
pub(crate) const P_REASON_HI: u8 = 0x80 | C_REASON_HI;
pub(crate) const P_COUNT: u8 = 0x80 | C_COUNT;
pub(crate) const P_RIP0: u8 = 0x80 | C_RIP0;
pub(crate) const P_RIP1: u8 = 0x80 | C_RIP1;
pub(crate) const P_RIP2: u8 = 0x80 | C_RIP2;
pub(crate) const P_RIP3: u8 = 0x80 | C_RIP3;
pub(crate) const P_RIP4: u8 = 0x80 | C_RIP4;

pub const EV_UNHANDLED: u8 = 1;
pub const EV_MERGE: u8 = 2;
pub const EV_ENTRY: u8 = 3;
pub const EV_REFLECT: u8 = 4;
pub const EV_NOCONTEXT: u8 = 5;
pub const EV_NOREGS: u8 = 6;
pub const EV_L1CTL: u8 = 7;

pub const EV_STUCK: u8 = 0x5A;

pub unsafe fn crumb(v: u8) {
    static mut CRUMB_N: u64 = 0;
    unsafe {
        if CRUMB_N > 25_000 {
            return;
        }
        CRUMB_N += 1;
    }
    wr(C_EVENT, v);
}

pub unsafe fn stuck() {
    crumb(EV_STUCK);
}

pub const EV_EXIT1: u8 = 8;

pub const EV_PRE_START: u8 = 9;

pub static OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn disable() {
    OFF.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub fn is_off() -> bool {
    OFF.load(core::sync::atomic::Ordering::Relaxed)
}

unsafe fn rd(i: u8) -> u8 {
    if is_off() {
        return 0xFF;
    }
    let v: u8;
    unsafe {
        asm!("out dx, al", in("dx") 0x70u16, in("al") 0x80u8 | (i & 0x7F), options(nomem, nostack));
        asm!("in al, dx", in("dx") 0x71u16, out("al") v, options(nomem, nostack));
    }
    v
}

unsafe fn wr(i: u8, v: u8) {
    if is_off() {
        return;
    }
    unsafe {
        asm!("out dx, al", in("dx") 0x70u16, in("al") 0x80u8 | (i & 0x7F), options(nomem, nostack));
        asm!("out dx, al", in("dx") 0x71u16, in("al") v, options(nomem, nostack));
    }
}

pub unsafe fn cost_io(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let t0 = core::arch::x86_64::_rdtsc();
    let mut i = 0;
    while i < n {
        unsafe { wr(C_COUNT, 0x5A) };
        i += 1;
    }
    let t1 = core::arch::x86_64::_rdtsc();
    (t1.wrapping_sub(t0)) / n
}

const ALARMS: [u8; 3] = [0x01, 0x03, 0x05];
const RTC_A: u8 = 0x0A;
const RTC_B: u8 = 0x0B;
const RTC_UIP: u8 = 0x80;
const RTC_AIE: u8 = 0x20;

unsafe fn await_rtc() {
    for _ in 0..0x4000 {
        if unsafe { rd(RTC_A) } & RTC_UIP == 0 {
            return;
        }
    }
}

pub unsafe fn read_extra() -> ([u8; 5], u8) {
    unsafe {
        await_rtc();
        (
            [rd(ALARMS[0]), rd(ALARMS[1]), rd(ALARMS[2]), rd(C_MAGIC0), rd(C_MAGIC1)],
            rd(RTC_B),
        )
    }
}

pub unsafe fn write_extra(v: [u8; 5]) {
    unsafe {
        if rd(RTC_B) & RTC_AIE == 0 {
            await_rtc();
            wr(ALARMS[0], v[0]);
            wr(ALARMS[1], v[1]);
            wr(ALARMS[2], v[2]);
        }
        wr(C_MAGIC0, v[3]);
        wr(C_MAGIC1, v[4]);
    }
}

#[derive(Clone, Copy)]
pub struct Prev {
    pub ok: bool,
    pub event: u8,
    pub code: u16,
    pub hits: u8,
    pub payload: [u8; 5],
}

impl Prev {
    pub const NONE: Prev = Prev { ok: false, event: 0, code: 0, hits: 0, payload: [0; 5] };
}

const MARK_MAGIC: u8 = 0x44;
const MARK_STEP: u8 = 0x43;
const MARK_SIG: u8 = 0xA5;

pub unsafe fn mark(step: u8) {
    let _ = step;
}

static mut MARK_CACHED: Option<u8> = None;

pub unsafe fn capture_mark() {
    unsafe {
        MARK_CACHED = read_mark();
        MARK_RAW = [rd(MARK_STEP), rd(MARK_MAGIC), rd(0x37)];
    }
}

static mut MARK_RAW: [u8; 3] = [0; 3];

pub unsafe fn cached_raw() -> [u8; 3] {
    unsafe { MARK_RAW }
}

pub unsafe fn cached_mark() -> Option<u8> {
    unsafe { MARK_CACHED }
}

pub unsafe fn read_mark() -> Option<u8> {
    let sig = unsafe { rd(MARK_SIG) };
    if sig != MARK_SIG {
        return None;
    }
    Some(unsafe { rd(MARK_STEP) })
}

pub unsafe fn take_prev() -> Prev {
    let m0 = unsafe { rd(BASE) };
    let m1 = unsafe { rd(BASE + 1) };
    if m0 != MAGIC0 || m1 != MAGIC1 {
        return Prev::NONE;
    }
    let mut payload = [0u8; 5];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = unsafe { rd(BASE + 6 + i as u8) };
    }
    let p = Prev {
        ok: true,
        event: unsafe { rd(BASE + 2) },
        code: (unsafe { rd(BASE + 3) }) as u16 | ((unsafe { rd(BASE + 4) }) as u16) << 8,
        hits: unsafe { rd(BASE + 5) },
        payload,
    };
    unsafe { clear() };
    p
}

pub unsafe fn clear() {
    unsafe {
        wr(C_COUNT, 0);
        wr(BASE, 0);
        wr(BASE + 1, 0);
    }
}

pub unsafe fn write_record(event: u8, code: u16, hits: u8) {
    unsafe {
        wr(BASE + 2, event);
        wr(BASE + 3, (code & 0xFF) as u8);
        wr(BASE + 4, (code >> 8) as u8);
        wr(BASE + 5, hits);
        wr(BASE + 1, MAGIC1);
        wr(BASE, MAGIC0);
    }
}

#[derive(Clone, Copy)]
pub struct Check {
    pub ok: bool,
    pub mask_fail: u8,
    pub read_val: [u8; 6],
}

const PATTERN: [(u8, u8); 6] = [
    (C_MAGIC0, 0x5A),
    (C_MAGIC1, 0xA5),
    (C_EVENT, 0xEE),
    (C_REASON_LO, 0x11),
    (C_REASON_HI, 0x22),
    (C_COUNT, 0x7E),
];

pub unsafe fn self_check_detail() -> Check {
    unsafe {
        for (i, v) in PATTERN {
            wr(i, v);
        }
    }
    let mut mask = 0u8;
    let mut read_val = [0u8; 6];
    for (k, (i, v)) in PATTERN.iter().enumerate() {
        let r = unsafe { rd(*i) };
        read_val[k] = r;
        if r != *v {
            mask |= 1 << k;
        }
    }
    unsafe { clear() };
    Check { ok: mask == 0, mask_fail: mask, read_val }
}

pub unsafe fn test_area(base: u8) -> (bool, u8, [u8; 6], [u8; 6]) {
    let mut original = [0u8; 6];
    for k in 0..6u8 {
        original[k as usize] = unsafe { rd(base + k) };
    }
    unsafe {
        for (k, (_, v)) in PATTERN.iter().enumerate() {
            wr(base + k as u8, *v);
        }
    }
    let mut mask = 0u8;
    let mut read_val = [0u8; 6];
    for (k, (_, v)) in PATTERN.iter().enumerate() {
        let r = unsafe { rd(base + k as u8) };
        read_val[k] = r;
        if r != *v {
            mask |= 1 << k;
        }
    }
    unsafe {
        for k in 0..6u8 {
            wr(base + k, original[k as usize]);
        }
    }
    (mask == 0, mask, read_val, original)
}
#[allow(dead_code)]
pub unsafe fn self_check() -> bool {
    const PATTERN: [(u8, u8); 6] = [
        (C_MAGIC0, 0x5A),
        (C_MAGIC1, 0xA5),
        (C_EVENT, 0xEE),
        (C_REASON_LO, 0x11),
        (C_REASON_HI, 0x22),
        (C_COUNT, 0x7E),
    ];
    unsafe {
        for (i, v) in PATTERN {
            wr(i, v);
        }
    }
    let mut ok = true;
    for (i, v) in PATTERN {
        if unsafe { rd(i) } != v {
            ok = false;
        }
    }
    unsafe { clear() };
    ok
}

pub unsafe fn write_l1ctl(pin: u64, proc: u64, proc2: u64) {
    let mut pa = 0u8;
    for (i, b) in [21u32, 25, 15, 16, 4, 23, 9, 7].iter().enumerate() {
        if proc & (1u64 << b) != 0 {
            pa |= 1 << i;
        }
    }
    let mut pb = 0u8;
    for (i, b) in [0u32, 3, 5, 6].iter().enumerate() {
        if pin & (1u64 << b) != 0 {
            pb |= 1 << i;
        }
    }
    unsafe {
        wr(BASE + 6, pb);
        wr(BASE + 7, (proc2 & 0xFF) as u8);
        wr(BASE + 8, ((proc2 >> 8) & 0xFF) as u8);
        wr(BASE + 9, ((proc2 >> 16) & 0xFF) as u8);
        wr(BASE + 10, pa);
        wr(BASE + 2, EV_L1CTL);
        wr(BASE + 3, 0);
        wr(BASE + 4, 0);
        wr(BASE + 5, 0);
        wr(BASE + 1, MAGIC1);
        wr(BASE, MAGIC0);
    }
}

pub unsafe fn test_cells() -> u16 {
    let mut mask = 0u16;
    let mut i = 0u8;
    while i < 16 {
        let idx = C_MAGIC0 + i;
        let orig = unsafe { rd(idx) };
        let pat = 0xA5u8 ^ i.wrapping_mul(0x11);
        unsafe { wr(idx, pat) };
        if unsafe { rd(idx) } == pat {
            mask |= 1 << i;
        }
        unsafe { wr(idx, orig) };
        i += 1;
    }
    mask
}
pub unsafe fn stage(s: u8) {
    unsafe {
        wr(C_MAGIC0, MAGIC0);
        wr(C_MAGIC1, MAGIC1);
        wr(C_EVENT, s);
    }
}

pub const STAGE_POST_CLI: u8 = 1;
pub const STAGE_VMXON: u8 = 2;
pub const STAGE_VMCS: u8 = 3;
pub const STAGE_PRE_LAUNCH: u8 = 4;
pub const STAGE_LAUNCH_FAIL: u8 = 5;
pub const STAGE_SELFTEST: u8 = 6;
pub const STAGE_REPORT: u8 = 7;
pub fn event_name(e: u8) -> &'static str {
    match e {
        EV_UNHANDLED => "L1 exit not emulated",
        EV_MERGE => "merge into vmcs02 failed",
        EV_ENTRY => "VM entry into L2 failed",
        EV_REFLECT => "reflection to L1 failed",
        EV_NOCONTEXT => "engine without context/VMCS",
        EV_NOREGS => "engine without GPR box",
        EV_L1CTL => "controls requested by L1 at first merge",
        EV_EXIT1 => "last exit after arming",
        EV_PRE_START => "marker before start_image",
        _ => "?",
    }
}

#[allow(dead_code)]
pub unsafe fn write_exit(reason: u32, rip: u64, count: u8) {
    let r = rip.to_le_bytes();
    unsafe {
        wr(C_RIP0, r[0]);
        wr(C_RIP1, r[1]);
        wr(C_RIP2, r[2]);
        wr(C_RIP3, r[3]);
        wr(C_RIP4, r[4]);
        wr(C_EVENT, EV_EXIT1);
        wr(C_REASON_LO, (reason & 0xFF) as u8);
        wr(C_REASON_HI, ((reason >> 8) & 0xFF) as u8);
        wr(C_COUNT, count);
        wr(C_MAGIC1, MAGIC1);
        wr(C_MAGIC0, MAGIC0);
    }
}

