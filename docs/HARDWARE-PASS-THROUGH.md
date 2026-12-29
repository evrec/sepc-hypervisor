# Keeping the hardware real

SEPC sits below Hyper-V, but it tries to change as little as possible of the machine Hyper-V sees. The rule is **pass-through by default**: unless SEPC has to emulate something, the real processor gives the answer. SEPC does not pretend to be absent, and it does not pretend to be another product.

This page shows the code that does it, lists the known exceptions, and says what the design does not prove. Source links point to commit `d7069f2`. Each claim has one of three levels of evidence:

- **Source**: read in the code of this repository
- **Measured**: observed on a binary or on the test machine
- **Inferred**: follows from the code, but not recorded at run time

## 1. The processor answers CPUID

On Intel, `CPUID` always exits to the hypervisor when a guest runs it, so SEPC cannot stay out of the way. It does the next best thing: it runs the same instruction, on the same core, with the same leaf and subleaf, and returns all four registers unchanged. This is the path for Hyper-V ([`nested.rs`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L1958-L1968)):

```rust
if reason == EXIT_CPUID {
    let leaf = unsafe { reg_get(regs, 0) } as u32;
    let sub = unsafe { reg_get(regs, 1) } as u32;
    let (a, b, c, d) = crate::vmm::cpuid(leaf, sub);
    unsafe {
        reg_set(regs, 0, a as u64);
        reg_set(regs, 3, b as u64);
        reg_set(regs, 1, c as u64);
        reg_set(regs, 2, d as u64);
        n.cpuid_n += 1;
    }
```

[`vmm::cpuid`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L98-L119) is a wrapper around the bare instruction. The other two paths do the same: [the other cores before Hyper-V takes them over](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L641-L650), and [the assembly path](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L943-L954) used when there is no nested context.

As a result (**source**):

- SEPC does not set the "hypervisor present" bit, `CPUID.1:ECX[31]`. Hyper-V reads what the processor returns, which is 0 on a physical machine.
- SEPC adds no hypervisor leaves at `0x40000000` and no vendor signature.
- SEPC does not filter any CPU feature out of `CPUID`.

`CPUID` from Windows is reflected to Hyper-V, which answers it as it normally does. That is why Windows still sees the Microsoft hypervisor. [The one exception](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L7021-L7028) is leaf `0x13371337`, and only when the memory reader is turned on and the caller presents its key.

## 2. Memory is where it says it is

SEPC's own EPT maps the first 512 GiB one to one, readable, writable and executable, with the memory types taken from the MTRRs ([`build_identity`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L596-L634)):

```rust
let mt = mtrr_type_range(m, pa, 0x20_0000);
*pd.add(j) = pa | 0x7 | (mt << 3) | (1 << 7);
```

When Hyper-V enters Windows, SEPC uses the EPT that Hyper-V built, as it is ([`merge`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L6516-L6531)):

```rust
let e = shadow_get(s, C_EPTP);
if e & !0xFFFu64 != 0 {
    n.eptp12 = e;
    e
}
```

No page is hidden or redirected, and that includes SEPC's own pages (**source**). This has a cost: SEPC's memory is not protected from Hyper-V.

## 3. The clock is not adjusted

SEPC does not intercept `RDTSC` and applies no TSC offset of its own. [The controls for Hyper-V](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L2334) ask for neither:

```rust
w(C_PROCBASED, adjust_ctl(PROC_USE_MSR_BITMAP | PROC_SECONDARY, 1))?;
```

For Windows, [`merge`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L6696) copies the offset that Hyper-V chose:

```rust
w!(C_TSC_OFFSET, shadow_get(s, C_TSC_OFFSET));
```

So the time SEPC spends handling an exit stays visible. A `CPUID` from Windows takes 6.6 µs, against 0.42 µs without SEPC (**measured**, see the [README](../README.md#status)). A timing check can notice that, and SEPC does not try to cover it up.

## 4. Where SEPC does step in

Pass-through is the default, not an absolute. These are the known exceptions (**source**):

| What | What SEPC does | Why |
|---|---|---|
| VMX instructions | Emulates them. `VMREAD` and `VMWRITE` work on [a copy of the VMCS in memory](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L5861-L5918). To run Windows, SEPC [merges that copy with its own settings](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L6451) and adds a few exits it needs, such as `HLT`. Right after a VTL call, it also [holds back an interrupt-window request](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L6552-L6563) at two code locations | Hyper-V runs as a guest, so it cannot own VMX root mode |
| VMX capability MSRs | [Clears the secondary controls](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmxdef.rs#L191-L224) it does not support, such as VMCS shadowing, VMFUNC, PML and virtual-interrupt delivery. The other values come from the processor, including a few primary controls that SEPC does not support and Hyper-V does not ask for, such as `RDTSC` exiting | Hyper-V must not turn on a feature that would not work |
| `IA32_FEATURE_CONTROL` | [Reads as locked, with VMX enabled outside SMX and disabled inside it](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L353) | Hyper-V needs VMX to be enabled |
| `CR4.VMXE` | [Shows the value the guest last wrote](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L2347-L2355) | The real bit is already on, because SEPC uses it |
| `CPUID` bits that mirror `CR4`, such as `OSXSAVE` | Reflect SEPC's own `CR4`, because SEPC is the one running the instruction (**inferred**) | Known gap, not a choice |
| Microcode, APIC base and x2APIC ICR writes | [Intercepts them](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L1512-L1516), then performs them on the real hardware. A microcode update is validated first | The microcode address has to be translated; the other two are recorded for diagnostics |
| ACPI processor table (MADT) | [Hides the cores SEPC has not taken over](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/main.rs#L116). With `-AllCores On`, every core that passes its self-test stays visible | Windows must not run on a core outside SEPC |
| Debug registers | If a serial port is present, [arms two breakpoints on Hyper-V's fatal error path](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/nested.rs#L1983-L2014) | Crash diagnostics |

SEPC also writes boot logs, a few CMOS cells and serial output, as the README describes.

## 5. What Hyper-V asks about the layer below

Hyper-V itself checks whether another hypervisor is underneath. The code is in `hvix64.exe` 10.0.26100.9974, at offset `0x31DFA0` (**measured** by disassembly; add the module base to the offsets when you open the file in IDA):

```asm
31dfbd  call 0x31df44            ; CPUID.1:ECX[31]: is there a hypervisor?
31dfc6  mov  eax, 0x40000001
31dfcd  cpuid
31dfd5  cmp  eax, 0x31237648     ; "Hv#1"
31dfda  sete al
```

If the answer is yes, the function at `0x31BA6C` decides whether to use an **enlightened VMCS**:

```asm
31bc31  mov  eax, 0x4000000a     ; nested virtualization features
31bc3d  cpuid
31bc74  test [rbp-0x19], r9d     ; leaf 0x40000004, bit 14: "use enlightened VMCS"
31bc7d  and  ecx, 0xff00         ; supported enlightened VMCS version, high byte
31bc83  cmp  ecx, 0x100
```

Build 10.0.26100.9711 has the same checks `0x20` bytes lower. The leaves and bits are documented by Microsoft in [Feature and Interface Discovery](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery).

**What this shows.** Hyper-V is designed to run on top of another hypervisor that declares itself. In return, it can read and write VMCS fields in ordinary memory instead of going through the layer below each time. KVM already offers this to Hyper-V, through QEMU's [`hv-evmcs`](https://qemu.googlesource.com/qemu/+/refs/heads/master/docs/system/i386/hyperv.rst) option.

**What this does not show.** It is not evidence that Hyper-V knows about SEPC. SEPC returns the processor's own values and never adds "I am a hypervisor", so Hyper-V concludes that it is on bare hardware and this branch does not run (**inferred** from the code in section 1).

You can check this on your own machine. With a serial port attached, SEPC logs each new `CPUID` answer it gives Hyper-V, in lines that start with `| cpuid: L1 leaf=`. Look at bit 31 of `ecx` for leaf `0x1`.

If you search the source for `Hv#1` (`0x31237648`), you will find it in [`vmm.rs`](https://github.com/evrec/sepc-hypervisor/blob/d7069f29d6ab7498357c9c8fa82029e9f7d5852b/hypervisor/src/vmm.rs#L955-L988). Those four blocks are left over from an early experiment that announced a partial Hyper-V interface to Windows. Nothing jumps to them, so they never run. In that experiment, all four partial variants stopped Windows with bug check `0x5D`, while plain pass-through reached the desktop (**measured**, on the test machine).

## 6. What you can say about SEPC today

- It does not alter `CPUID` answers to hide itself.
- It does not hide memory pages.
- It does not adjust the clock, so timing checks can notice it.

## 7. Next step: declare itself

*Planned, not implemented.*

Today SEPC is silent: it hides nothing about itself, but it does not announce itself either. The next step is to declare SEPC to Hyper-V through the interface Microsoft documents, and to support [enlightened VMCS](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/nested-virtualization). That would be one deliberate exception to pass-through, and it would bring two things:

1. **Transparency.** Announcing yourself through a documented interface is the opposite of hiding.
2. **Speed.** Most of Hyper-V's VMCS accesses, one of the main costs today, would no longer go through SEPC. How much time this saves has to be measured.
