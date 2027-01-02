//! `exit-test`: thousands of exits from a small L2 through a small L1, before Windows starts.
//!
//! Two virtual machines take turns, as VTL0 and VTL1 do. At every exit L1 checks registers, RIP and the
//! VMCS fields it wrote before. Then the same path is timed, and so are the direct CPUID answers.

use super::*;

// Without `lean-exits` every exit writes to the serial port, so fewer have to do.
const ROUNDS: u64 = if LEAN { 3000 } else { 600 };
const TIMED: usize = if LEAN { 2001 } else { 101 };
const LOOP: u64 = if LEAN { 1000 } else { 100 };

global_asm!(
    r#"
.global exit_test_l2
exit_test_l2:
    mov eax, r13d
    mov ecx, r14d
.global exit_test_cpuid
exit_test_cpuid:
    cpuid
    add r15, rax
    dec rbp
    jnz exit_test_l2
    vmcall
    jmp exit_test_l2
"#
);

extern "C" {
    fn exit_test_l2();
    fn exit_test_cpuid();
}

struct Vm {
    ctx: *mut L1Ctx,
    vmcs12: u64,
    stack: u64,
    launched: bool,
    sum: u64,
    left: u64,
    fs: u64,
    rsp: u64,
}

fn read(f: u32) -> u64 {
    unsafe { i_vmread(f as u64) }.0
}

fn write(f: u32, v: u64) {
    unsafe { i_vmwrite(f as u64, v) };
}

/// One CPUID exit of `vm`, handled as L1. Number of wrong values.
unsafe fn round(vm: &mut Vm, i: u64) -> u32 {
    let st = unsafe { l1_run(vm.ctx, !vm.launched as u64) };
    if st != 0 {
        return 1000;
    }
    let regs = unsafe { &mut (*vm.ctx).regs02 };
    let mut bad = 0;
    let mut check = |ok: bool| bad += !ok as u32;
    check(read(F_EXIT_REASON) == EXIT_CPUID as u64);
    check(read(G_RIP) == exit_test_cpuid as *const () as u64);
    check(read(F_EXIT_INSTR_LEN) == 2);
    check(regs.rax == regs.r13 && regs.rcx == regs.r14);
    check(regs.r15 == vm.sum && regs.rbp == vm.left);
    check(!vm.launched || (read(G_FS_BASE) == vm.fs && read(G_RSP) == vm.rsp));
    vm.launched = true;
    let answer = (i * 7 + vm.vmcs12) & 0xFFFF_FFFF;
    regs.rax = answer;
    regs.r14 = i;
    vm.sum = vm.sum.wrapping_add(answer);
    vm.left -= 1;
    // A field that exits even with shadowing, and one that does not.
    vm.fs = (i % 977) << 12;
    vm.rsp = vm.stack + (i % 100) * 8;
    write(G_FS_BASE, vm.fs);
    write(G_RSP, vm.rsp);
    write(C_EXCEPTION_BITMAP, (i & 1) << 6);
    check(read(C_EXCEPTION_BITMAP) == (i & 1) << 6 && read(G_RSP) == vm.rsp);
    write(G_RIP, read(G_RIP) + 2);
    bad
}

fn median(v: &mut [u64]) -> u64 {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Runs `LOOP` CPUIDs of a leaf, answered as Hyper-V would when they reach L1. How many did, and the
/// TSC cycles of each CPUID on average; None if L2 got something wrong.
unsafe fn cpuid_loop(vm: &mut Vm, leaf: u64, answer: [u64; 4]) -> Option<(u64, u64)> {
    unsafe {
        (*vm.ctx).regs02.r13 = leaf;
        (*vm.ctx).regs02.r14 = 0;
        (*vm.ctx).regs02.r15 = 0;
        (*vm.ctx).regs02.rbp = LOOP;
    }
    write(G_RIP, exit_test_l2 as *const () as u64);
    let t0 = rdtsc();
    let mut reached = 0;
    loop {
        if unsafe { l1_run(vm.ctx, 0) } != 0 {
            return None;
        }
        let regs = unsafe { &mut (*vm.ctx).regs02 };
        match read(F_EXIT_REASON) as u32 {
            EXIT_CPUID => {
                reached += 1;
                [regs.rax, regs.rbx, regs.rcx, regs.rdx] = answer;
                write(G_RIP, read(G_RIP) + read(F_EXIT_INSTR_LEN));
            }
            EXIT_VMCALL if regs.r15 == LOOP * answer[0] && regs.rdx == answer[3] => {
                return Some((reached, (rdtsc() - t0) / LOOP));
            }
            _ => return None,
        }
    }
}

/// VMREAD and VMWRITE exits so far. Volatile: the exits change them behind the compiler's back.
fn accesses(n: *const Nested) -> (u64, u64) {
    unsafe { (ptr::read_volatile(&raw const (*n).stats[S_VMREAD]), ptr::read_volatile(&raw const (*n).stats[S_VMWRITE])) }
}

pub unsafe fn run(bs: &BootServices, n: &mut Nested, r: &mut Report, txt: &mut alloc::string::String) {
    let Ok(pages) = bs.allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, 8) else {
        return r.check("exit-test: memory", false);
    };
    unsafe { ptr::write_bytes(pages as *mut u8, 0, 8 * 0x1000) };
    let rev = (rdmsr(IA32_VMX_BASIC) as u32) & 0x7FFF_FFFF;
    let vmxon = pages;
    let mailbox = pages + 0x1000;
    unsafe { ptr::write_volatile(vmxon as *mut u32, rev) };
    let mut ok = op_ok(unsafe { i_vmxon(vmxon) });
    let mut vms = [0u64, 1].map(|k| {
        let base = pages + 0x2000 + k * 0x3000;
        let (ctx, vmcs12, stack) = (base as *mut L1Ctx, base + 0x1000, base + 0x2000);
        unsafe {
            ptr::write_volatile(vmcs12 as *mut u32, rev);
            (*ctx).vmcs12_pa = vmcs12;
            ok &= op_ok(i_vmptrld(vmcs12)) && setup_vmcs12(ctx, stack, mailbox) == 0;
            (*ctx).regs02.r13 = 0x1234_0000 + k;
            (*ctx).regs02.rbp = 1 << 40;
        }
        write(G_RIP, exit_test_l2 as *const () as u64);
        write(C_PROCBASED, PROC_HLT_EXITING | PROC_SECONDARY);
        write(C_PROCBASED2, PROC2_EPT);
        write(C_EPTP, n.eptp);
        Vm { ctx, vmcs12, stack, launched: false, sum: 0, left: 1 << 40, fs: 0, rsp: 0 }
    });
    r.check("exit-test: two VMs ready", ok);

    let before = accesses(n);
    let mut bad = 0;
    let mut i = 0;
    while ok && bad == 0 && i < ROUNDS {
        if i == ROUNDS / 2 {
            // L1 moves a VM: VMCLEAR, then VMLAUNCH.
            ok = op_ok(unsafe { i_vmclear(vms[0].vmcs12) });
            vms[0].launched = false;
        }
        bad = unsafe { round(&mut vms[(i / 3 % 2) as usize], i) };
        i += 1;
    }
    let after = accesses(n);
    let used = unsafe { ptr::read_volatile(&raw const n.shadow_used) };
    txt.push_str(&alloc::format!(
        "exit-test: {} rounds, {} wrong values; VMREAD exits {}, VMWRITE exits {}; lean {} shadowing supported {} used {}\r\n",
        i, bad, after.0 - before.0, after.1 - before.1, LEAN as u8, (n.shadow_pages != 0) as u8, used as u8
    ));
    r.check("exit-test: shadowing in use if the CPU has it", n.shadow_pages == 0 || used);
    r.check("exit-test: registers and VMCS fields right at every exit", ok && bad == 0 && i == ROUNDS);

    if ok && bad == 0 {
        let vm = &mut vms[0];
        ok = op_ok(unsafe { i_vmptrld(vm.vmcs12) });
        unsafe { (*vm.ctx).vmcs12_pa = 0 }; // From here on `l1_run` does not execute VMPTRLD.
        let mut t = alloc::vec![0u64; TIMED];
        for (k, t) in t.iter_mut().enumerate() {
            let a = rdtsc();
            bad += unsafe { round(vm, k as u64) };
            *t = rdtsc() - a;
        }
        r.check("exit-test: the same, timed", ok && bad == 0);
        txt.push_str(&alloc::format!("exit-test: L2 -> L1 -> L2 with 9 VMREAD and 5 VMWRITE in L1: median {} cycles\r\n", median(&mut t)));

        // Leaf 0x40000003 says that this VM may create partitions: direct answers are then allowed.
        let root = unsafe { cpuid_loop(vm, 0x4000_0003, [1, 1, 0, 0]) };
        let fast = unsafe { cpuid_loop(vm, 0, [0x16, 2, 3, 4]) };
        let other = unsafe { cpuid_loop(vm, 0xB, [5, 6, 7, 8]) };
        txt.push_str(&alloc::format!("exit-test: {} CPUID each, (answered by L1, cycles): leaf 0x40000003 {:?}, leaf 0 {:?}, leaf 0xB {:?}\r\n",
            LOOP, root, fast, other));
        let direct = |x: Option<(u64, u64)>| x.is_some_and(|(reached, _)| if crate::cpuid_fast::ON { reached < LOOP / 10 } else { reached == LOOP });
        r.check("exit-test: CPUID leaf 0 answered by the right level", direct(fast));
        r.check("exit-test: CPUID leaf 0xB always answered by L1", other.is_some_and(|(reached, _)| reached == LOOP));
    }
    for vm in &vms {
        unsafe { i_vmclear(vm.vmcs12) };
    }
    r.check("exit-test: vmxoff", op_ok(unsafe { i_vmxoff() }));
    unsafe { asm!("sti", options(nomem, nostack)) };
    for line in txt.lines().filter(|l| l.starts_with("exit-test")) {
        log::info!("{}", line);
    }
}
