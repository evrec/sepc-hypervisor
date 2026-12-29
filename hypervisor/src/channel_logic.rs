pub const LEAF: u32 = 0x1337_1337;
pub const MAGIC: u64 = 0x424D_5648_4E49_4854;
pub const VERSION: u32 = 1;

pub const OFF_MAGIC: usize = 0x00;
pub const OFF_VERSION: usize = 0x08;
pub const OFF_CMD: usize = 0x0C;
pub const OFF_STATE: usize = 0x10;
pub const OFF_SEQ: usize = 0x14;
pub const OFF_ARG0: usize = 0x18;
pub const OFF_ARG1: usize = 0x20;
pub const OFF_ARG2: usize = 0x28;
pub const OFF_OUT_LEN: usize = 0x30;
pub const OFF_CORE: usize = 0x34;
pub const OFF_TSC: usize = 0x38;
pub const OFF_KEY: usize = 0x40;
pub const PAYLOAD: usize = 0x80;
pub const PAYLOAD_MAX: usize = 4096 - PAYLOAD;

pub const ST_PENDING: u32 = 1;
pub const ST_OK: u32 = 2;
pub const ST_ERR_ADDRESS: u32 = 3;
#[allow(dead_code)]
pub const ST_ERR_ALIGNMENT: u32 = 4;
pub const ST_ERR_COMMAND: u32 = 5;
pub const ST_ERR_ARGUMENTS: u32 = 6;

pub const CMD_INFO: u32 = 1;
pub const CMD_READ_PHYS: u32 = 2;
pub const CMD_READ_VIRT: u32 = 3;
pub const CMD_CR3: u32 = 4;
pub const CMD_PERCPU: u32 = 5;
pub const CMD_PERCPU_MAP: u32 = 6;
pub const CMD_VMREAD: u32 = 7;
pub const CMD_EXECUTE: u32 = 8;

pub const ES_END: u32 = 0;
pub const ES_STEPS: u32 = 1;
pub const ES_TIME: u32 = 2;
pub const ES_OP: u32 = 3;
pub const ES_PC: u32 = 4;
pub const ES_REGISTER: u32 = 5;
pub const ES_ADDRESS: u32 = 6;
pub const ES_MSR: u32 = 7;
pub const ES_FULL: u32 = 8;
pub const ES_SIZE: u32 = 9;

pub const STEPS_DEFAULT: u64 = 100_000;
pub const STEPS_MAX: u64 = 2_000_000;
pub const HEAD_EXECUTE: usize = 152;

const MASK_PA: u64 = 0x000F_FFFF_FFFF_F000;

pub fn u32_a(p: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = p.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

pub fn u64_a(p: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = p.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

pub fn put_u32(p: &mut [u8], off: usize, v: u32) {
    if let Some(b) = off.checked_add(4).and_then(|f| p.get_mut(off..f)) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

pub fn put_u64(p: &mut [u8], off: usize, v: u64) {
    if let Some(b) = off.checked_add(8).and_then(|f| p.get_mut(off..f)) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

fn find_it(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn value_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn read_marker(text_buf: &[u8]) -> Option<[u8; 32]> {
    if find_it(text_buf, b"off").is_some() {
        return None;
    }
    let i = find_it(text_buf, b"hexkey=")?.checked_add(7)?;
    let digits = text_buf.get(i..i.checked_add(64)?)?;
    if let Some(&after_val) = text_buf.get(i + 64) {
        if value_hex(after_val).is_some() {
            return None;
        }
    }
    let mut k = [0u8; 32];
    for (j, byte) in k.iter_mut().enumerate() {
        let high = value_hex(*digits.get(2 * j)?)?;
        let low = value_hex(*digits.get(2 * j + 1)?)?;
        *byte = (high << 4) | low;
    }
    if k.iter().all(|&b| b == 0) {
        return None;
    }
    Some(k)
}

pub fn key_equal(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

pub struct Request {
    pub cmd: u32,
    pub seq: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
}

pub fn read_request(p: &[u8], key: &[u8; 32]) -> Option<Request> {
    if p.len() < 4096 {
        return None;
    }
    if u64_a(p, OFF_MAGIC)? != MAGIC || u32_a(p, OFF_VERSION)? != VERSION || u32_a(p, OFF_STATE)? != ST_PENDING {
        return None;
    }
    if !key_equal(key, p.get(OFF_KEY..OFF_KEY + 32)?) {
        return None;
    }
    Some(Request {
        cmd: u32_a(p, OFF_CMD)?,
        seq: u32_a(p, OFF_SEQ)?,
        arg0: u64_a(p, OFF_ARG0)?,
        arg1: u64_a(p, OFF_ARG1)?,
        arg2: u64_a(p, OFF_ARG2)?,
    })
}

pub fn complete_header(p: &mut [u8], cur_state: u32, out_len: u32, core: u32, tsc: u64) {
    put_u32(p, OFF_STATE, cur_state);
    put_u32(p, OFF_OUT_LEN, out_len);
    put_u32(p, OFF_CORE, core);
    put_u64(p, OFF_TSC, tsc);
    if let Some(k) = p.get_mut(OFF_KEY..OFF_KEY + 32) {
        k.fill(0);
    }
}

pub trait Physical {
    fn read_u64(&mut self, pa: u64) -> Option<u64>;
}

fn span_width(level_no: u32) -> u64 {
    1u64 << (12 + 9 * (level_no - 1))
}

fn index(a: u64, level_no: u32) -> u64 {
    (a >> (12 + 9 * (level_no - 1))) & 0x1FF
}

pub fn walk_ept(m: &mut impl Physical, eptp: u64, gpa: u64, serves_w: bool) -> Option<u64> {
    if gpa >> 48 != 0 {
        return None;
    }
    let mut tab = eptp & MASK_PA;
    if tab == 0 {
        return None;
    }
    let mut level_no = 4u32;
    while level_no >= 1 {
        let e = m.read_u64(tab.wrapping_add(index(gpa, level_no) * 8))?;
        if e & 1 == 0 || (serves_w && e & 2 == 0) {
            return None;
        }
        let large = e & 0x80 != 0;
        if level_no == 4 && large {
            return None;
        }
        if level_no == 1 || large {
            let span = span_width(level_no);
            return Some((e & MASK_PA & !(span - 1)) | (gpa & (span - 1)));
        }
        tab = e & MASK_PA;
        level_no -= 1;
    }
    None
}

pub fn walk_l2(m: &mut impl Physical, eptp: u64, cr3: u64, gva: u64) -> Option<u64> {
    if gva >= 0x0000_8000_0000_0000 {
        return None;
    }
    let mut tab = cr3 & MASK_PA;
    let mut level_no = 4u32;
    while level_no >= 1 {
        let entry_gpa = tab.wrapping_add(index(gva, level_no) * 8);
        let entry_pa = walk_ept(m, eptp, entry_gpa, false)?;
        let e = m.read_u64(entry_pa)?;
        if e & 0x7 != 0x7 {
            return None;
        }
        let large = e & 0x80 != 0;
        if level_no == 4 && large {
            return None;
        }
        if level_no == 1 || large {
            if e & 0x60 != 0x60 {
                return None;
            }
            let span = span_width(level_no);
            return Some((e & MASK_PA & !(span - 1)) | (gva & (span - 1)));
        }
        tab = e & MASK_PA;
        level_no -= 1;
    }
    None
}

pub fn read_by_pages(
    dst: &mut [u8],
    gva: u64,
    translate_gva: &mut impl FnMut(u64) -> Option<u64>,
    read_fn: &mut impl FnMut(u64, &mut [u8]) -> bool,
) -> usize {
    let mut done = 0usize;
    while done < dst.len() {
        let g = gva.wrapping_add(done as u64);
        let in_page = 4096 - (g & 0xFFF) as usize;
        let n = in_page.min(dst.len() - done);
        let pa = match translate_gva(g) {
            Some(p) => p,
            None => break,
        };
        let piece = match dst.get_mut(done..done + n) {
            Some(x) => x,
            None => break,
        };
        if !read_fn(pa, piece) {
            break;
        }
        done += n;
    }
    done
}

pub fn walk_read(m: &mut impl Physical, cr3: u64, gva: u64) -> Option<u64> {
    let high = gva >> 47;
    if high != 0 && high != 0x1_FFFF {
        return None;
    }
    let mut tab = cr3 & MASK_PA;
    let mut level_no = 4u32;
    while level_no >= 1 {
        let e = m.read_u64(tab.wrapping_add(index(gva, level_no) * 8))?;
        if e & 1 == 0 {
            return None;
        }
        let large = e & 0x80 != 0;
        if level_no == 4 && large {
            return None;
        }
        if level_no == 1 || large {
            let span = span_width(level_no);
            return Some((e & MASK_PA & !(span - 1)) | (gva & (span - 1)));
        }
        tab = e & MASK_PA;
        level_no -= 1;
    }
    None
}

pub fn in_ram(intervals: &[[u64; 2]], pa: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let end_pos = match pa.checked_add(len) {
        Some(f) => f,
        None => return false,
    };
    intervals.iter().any(|r| r[0] <= pa && end_pos <= r[1])
}

pub fn add_interval(v: &mut [[u64; 2]], n: &mut usize, start_pos: u64, end_pos: u64) -> bool {
    if end_pos <= start_pos {
        return false;
    }
    let used_count = (*n).min(v.len());
    for r in v.iter_mut().take(used_count) {
        if start_pos <= r[1] && end_pos >= r[0] {
            r[0] = r[0].min(start_pos);
            r[1] = r[1].max(end_pos);
            return true;
        }
    }
    match v.get_mut(used_count) {
        Some(r) => {
            *r = [start_pos, end_pos];
            *n = used_count + 1;
            true
        }
        None => false,
    }
}

pub trait Machine {
    fn read_phys(&mut self, pa: u64, size_bytes: u8) -> Option<u64>;
    fn read_virt(&mut self, cr3: u64, gva: u64, size_bytes: u8) -> Option<u64>;
    fn vmread(&mut self, enc: u64) -> Option<u64>;
    fn rdtsc(&mut self) -> u64;
    fn rdmsr(&mut self, msr: u32) -> Option<u64>;
    fn cpuid(&mut self, leaf_no: u32, below: u32) -> [u32; 4];
}

pub fn msr_allowed(msr: u32) -> bool {
    matches!(msr,
        0x10 | 0x1B | 0x3A | 0xCE | 0xE7 | 0xE8 | 0x198 | 0x199 | 0x19C | 0x1A0 | 0x277
        | 0x480..=0x491
        | 0xC000_0080 | 0xC000_0100..=0xC000_0102)
}

pub struct Outcome {
    pub exit_code: u32,
    pub pc: u32,
    pub steps: u64,
    pub cycle_count: u64,
    pub reg: [u64; 16],
    pub out_len: usize,
}

fn size_bytes(imm: u64) -> Option<u8> {
    match imm {
        1 | 2 | 4 | 8 => Some(imm as u8),
        _ => None,
    }
}

pub fn execute(prog: &[u8], out: &mut [u8], m: &mut impl Machine, max_steps: u64, max_cycles: u64) -> Outcome {
    let n_istr = (prog.len() / 16) as u64;
    let mut r = [0u64; 16];
    let mut pc: u64 = 0;
    let mut steps: u64 = 0;
    let mut out_len: usize = 0;
    let t0 = m.rdtsc();
    let exit_code = loop {
        if steps >= max_steps {
            break ES_STEPS;
        }
        if steps != 0 && steps & 63 == 0 && m.rdtsc().wrapping_sub(t0) >= max_cycles {
            break ES_TIME;
        }
        if pc >= n_istr {
            break ES_PC;
        }
        let base = (pc as usize) * 16;
        let x: [u8; 16] = match prog.get(base..base + 16).and_then(|s| s.try_into().ok()) {
            Some(x) => x,
            None => break ES_PC,
        };
        let (op, d, a, b) = (x[0], x[1] as usize, x[2] as usize, x[3] as usize);
        let mut imm_b = [0u8; 8];
        imm_b.copy_from_slice(&x[8..16]);
        let imm = u64::from_le_bytes(imm_b);
        steps += 1;
        if d > 15 || a > 15 || b > 15 {
            break ES_REGISTER;
        }
        let mut next_one = pc + 1;
        match op {
            0x00 => break ES_END,
            0x01 => r[d] = imm,
            0x02 => r[d] = r[a],
            0x03 => r[d] = r[a].wrapping_add(r[b]),
            0x04 => r[d] = r[a].wrapping_sub(r[b]),
            0x05 => r[d] = r[a].wrapping_mul(r[b]),
            0x06 => r[d] = r[a] & r[b],
            0x07 => r[d] = r[a] | r[b],
            0x08 => r[d] = r[a] ^ r[b],
            0x09 => r[d] = r[a] << (r[b] & 63),
            0x0A => r[d] = r[a] >> (r[b] & 63),
            0x0B => r[d] = r[a].wrapping_add(imm),
            0x10 => next_one = imm,
            0x11 => {
                if r[a] == r[b] {
                    next_one = imm
                }
            }
            0x12 => {
                if r[a] != r[b] {
                    next_one = imm
                }
            }
            0x13 => {
                if r[a] < r[b] {
                    next_one = imm
                }
            }
            0x14 => {
                if r[a] >= r[b] {
                    next_one = imm
                }
            }
            0x20 | 0x21 => {
                let t = match size_bytes(imm) {
                    Some(t) => t,
                    None => break ES_SIZE,
                };
                let ind = r[a];
                if ind % (t as u64) != 0 {
                    break ES_ADDRESS;
                }
                let v = if op == 0x20 { m.read_phys(ind, t) } else { m.read_virt(r[b], ind, t) };
                match v {
                    Some(v) => r[d] = v,
                    None => break ES_ADDRESS,
                }
            }
            0x30 => match m.vmread(imm) {
                Some(v) => {
                    r[d] = v;
                    r[a] = 1;
                }
                None => {
                    r[d] = 0;
                    r[a] = 0;
                }
            },
            0x31 => r[d] = m.rdtsc(),
            0x32 => {
                if imm > u32::MAX as u64 || !msr_allowed(imm as u32) {
                    break ES_MSR;
                }
                match m.rdmsr(imm as u32) {
                    Some(v) => r[d] = v,
                    None => break ES_MSR,
                }
            }
            0x33 => {
                if d > 12 {
                    break ES_REGISTER;
                }
                let q = m.cpuid(r[a] as u32, r[b] as u32);
                r[d] = q[0] as u64;
                r[d + 1] = q[1] as u64;
                r[d + 2] = q[2] as u64;
                r[d + 3] = q[3] as u64;
            }
            0x40 => {
                let t = match size_bytes(imm) {
                    Some(t) => t as usize,
                    None => break ES_SIZE,
                };
                let end_pos = out_len + t;
                match out.get_mut(out_len..end_pos) {
                    Some(dst) => dst.copy_from_slice(&r[a].to_le_bytes()[..t]),
                    None => break ES_FULL,
                }
                out_len = end_pos;
            }
            _ => break ES_OP,
        }
        pc = next_one;
    };
    let cycle_count = m.rdtsc().wrapping_sub(t0);
    Outcome { exit_code, pc: pc.min(u32::MAX as u64) as u32, steps, cycle_count, reg: r, out_len }
}

pub fn write_head_execute(dst: &mut [u8], e: &Outcome) {
    put_u32(dst, 0, e.exit_code);
    put_u32(dst, 4, e.pc);
    put_u64(dst, 8, e.steps);
    put_u64(dst, 16, e.cycle_count);
    for (i, v) in e.reg.iter().enumerate() {
        put_u64(dst, 24 + i * 8, *v);
    }
}

struct MachineTest {
    tsc: u64,
}

impl Machine for MachineTest {
    fn read_phys(&mut self, pa: u64, _size: u8) -> Option<u64> {
        if pa < 0x1000 { Some(pa ^ 0x5A) } else { None }
    }
    fn read_virt(&mut self, _cr3: u64, _gva: u64, _size: u8) -> Option<u64> {
        None
    }
    fn vmread(&mut self, _enc: u64) -> Option<u64> {
        None
    }
    fn rdtsc(&mut self) -> u64 {
        self.tsc = self.tsc.wrapping_add(7);
        self.tsc
    }
    fn rdmsr(&mut self, _msr: u32) -> Option<u64> {
        Some(0)
    }
    fn cpuid(&mut self, _leaf: u32, _below: u32) -> [u32; 4] {
        [0; 4]
    }
}

fn write_istr(p: &mut [u8], i: usize, op: u8, d: u8, a: u8, b: u8, imm: u64) {
    if let Some(x) = p.get_mut(i * 16..i * 16 + 16) {
        x.fill(0);
        x[0] = op;
        x[1] = d;
        x[2] = a;
        x[3] = b;
        x[8..16].copy_from_slice(&imm.to_le_bytes());
    }
}

pub fn run_self_test() -> u32 {
    let mut f = 0u32;
    let mut text_buf = [b'\n'; 7 + 64 + 1];
    text_buf[..7].copy_from_slice(b"hexkey=");
    for c in text_buf[7..7 + 64].chunks_mut(2) {
        c.copy_from_slice(b"5c");
    }
    if read_marker(&text_buf) != Some([0x5c; 32]) {
        f |= 1;
    }
    if read_marker(b"off\r\n").is_some() {
        f |= 1 << 1;
    }
    let mut different = [0x5cu8; 32];
    different[17] = 0x5d;
    if !key_equal(&[0x5c; 32], &[0x5c; 32]) || key_equal(&[0x5c; 32], &different) {
        f |= 1 << 2;
    }
    let mut p = [0u8; 16 * 8];
    let mut out = [0u8; 16];
    write_istr(&mut p, 0, 0x01, 1, 0, 0, 1);
    write_istr(&mut p, 1, 0x01, 3, 0, 0, 11);
    write_istr(&mut p, 2, 0x03, 2, 2, 1, 0);
    write_istr(&mut p, 3, 0x0B, 1, 1, 0, 1);
    write_istr(&mut p, 4, 0x13, 0, 1, 3, 2);
    write_istr(&mut p, 5, 0x40, 0, 2, 0, 8);
    let e = execute(&p, &mut out, &mut MachineTest { tsc: 0 }, 1000, u64::MAX);
    if e.exit_code != ES_END || e.reg[2] != 55 || e.out_len != 8 || out[0] != 55 {
        f |= 1 << 3;
    }
    write_istr(&mut p, 0, 0x10, 0, 0, 0, 0);
    if execute(&p, &mut out, &mut MachineTest { tsc: 0 }, 300, u64::MAX).exit_code != ES_STEPS {
        f |= 1 << 4;
    }
    write_istr(&mut p, 0, 0x7F, 0, 0, 0, 0);
    if execute(&p, &mut out, &mut MachineTest { tsc: 0 }, 300, u64::MAX).exit_code != ES_OP {
        f |= 1 << 5;
    }
    write_istr(&mut p, 0, 0x32, 1, 0, 0, 0x8B);
    if execute(&p, &mut out, &mut MachineTest { tsc: 0 }, 300, u64::MAX).exit_code != ES_MSR {
        f |= 1 << 6;
    }
    let mut pag = [0u8; 4096];
    put_u64(&mut pag, OFF_MAGIC, MAGIC);
    put_u32(&mut pag, OFF_VERSION, VERSION);
    put_u32(&mut pag, OFF_CMD, CMD_INFO);
    put_u32(&mut pag, OFF_STATE, ST_PENDING);
    if let Some(k) = pag.get_mut(OFF_KEY..OFF_KEY + 32) {
        k.fill(0x5c);
    }
    if read_request(&pag, &[0x5c; 32]).map(|r| r.cmd) != Some(CMD_INFO) {
        f |= 1 << 7;
    }
    if read_request(&pag, &different).is_some() {
        f |= 1 << 8;
    }
    f
}
