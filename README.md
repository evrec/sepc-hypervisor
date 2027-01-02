> [!WARNING]
> **Attenzione: questa build è attualmente in sviluppo. Si prega di non avviarla se non sapete quello che state facendo.**

# SEPC

SEPC is a Type-1 hypervisor for Intel VT-x, written in Rust. It starts from UEFI before Windows, then boots Windows with **Hyper-V running nested inside it**. From below, it can read the physical and virtual memory of the running system. No driver is loaded in Windows.

> **Research code.** It changes how a machine boots, and freezes are a known problem. Use a test machine you own, with a backup and a recovery USB stick.

## How it works

| Level | What runs there | Role |
|---|---|---|
| L0 | SEPC (`thinhv.efi`) | owns VMX root mode on every core |
| L1 | Hyper-V (`hvix64.exe`) | believes it owns the hardware |
| L2 | Windows, VTL0 and VTL1 | runs as usual, with VBS available |

1. The firmware starts `\EFI\THINHV\bootx64.efi`. SEPC allocates memory that survives `ExitBootServices`, enters VMX operation, turns the running firmware into a guest and starts the Windows boot manager.
2. When Hyper-V executes VMX instructions, SEPC emulates them. For each L2 entry it merges Hyper-V's VMCS with its own and runs Windows on the result.
3. Exits from Windows are reflected to Hyper-V, except those SEPC must handle itself.
4. Guest memory is identity-mapped through EPT. SEPC sets no hooks and hides no pages.

### Source layout

| Path | Content |
|---|---|
| `hypervisor/src/main.rs` | UEFI entry point, switches, boot manager launch |
| `hypervisor/src/vmm.rs` | VMX setup, EPT, L1 exits |
| `hypervisor/src/nested.rs` | nested VMX: instruction emulation, VMCS merge, exit reflection, all cores |
| `hypervisor/src/cpuid_fast.rs` | optional direct answers to `CPUID` from Windows |
| `hypervisor/src/pcr_report.rs`, `pcr_logic.rs` | optional comparison of the PCRs with the event log at boot |
| `hypervisor/src/vmcs_logic.rs` | which core's copy of a VMCS is current |
| `hypervisor/src/channel.rs`, `channel_logic.rs` | in-band memory reader |
| `hypervisor/src/serial.rs`, `journal.rs`, `cmos.rs`, `dbg.rs` | serial output, boot journal, post-mortem data |
| `tools/memreader.py` | command-line memory reader for Windows |
| `tools/exit-cost.rs` | times an exit from Windows, to compare SEPC with Hyper-V alone |
| `tools/esp-setup.ps1` | installs the binary and manages its switches |

## Requirements

- An Intel CPU with VT-x and EPT, virtualization enabled in the firmware, and **at most 6 logical processors** (`AP_MAX` in `nested.rs`)
- 64-bit Windows 11 with Hyper-V enabled (`hypervisorlaunchtype Auto`)
- Rust stable and Python 3
- Secure Boot off, or `thinhv.efi` signed with a key enrolled in your firmware

It has only been tested on one machine: Core i5-9400F (6 cores), ASUS Prime Z390-P, Windows 11 build 26200. There is no AMD support.

## Build and install

```powershell
cd hypervisor
cargo build --release
cd ..
```

`cargo build --release --features fast` builds an experimental variant with cheaper exits. It passes `exit-test` in a virtual machine with one core, but is **not yet tested on hardware** or with Hyper-V. It joins three options, all off by default, that can also be built one at a time:

- `lean-exits`: on the exits that every trip from Windows to Hyper-V and back goes through, SEPC skips its diagnostics and writes only the VMCS fields that changed. The first 4096 exits of each core, one Hyper-V exit in 1024 and the rare kinds of exit keep the full path.
- `vmcs-shadowing`: Hyper-V reads and writes its most used VMCS fields in hardware, without an exit to SEPC. On a CPU without VMCS shadowing it does nothing.
- `cpuid-fastpath`: SEPC itself answers the `CPUID` leaves listed in `cpuid_fast.rs`, which are constant by definition. It reads each one from Hyper-V once per core and VMCS, computes the bits that follow `CR4` at every reply, and drops what it read after the events that can change it. Every other leaf goes to Hyper-V. Child VMs always go through Hyper-V. Adding `cpuid-check` compares an answer with Hyper-V's now and then, for test builds.

None of them changes the TSC or any other clock. `memreader.py info` shows what is in use, the direct `CPUID` replies, and the VMCS fields that still cause exits. `--features exit-test` adds a test at boot: thousands of exits through a small L1 and L2 of its own, checked and timed, with the result on screen and in the self-test log.

To measure the gain, build `rustc -O tools/exit-cost.rs` and run it after starting the PC in each of the three ways: `exit-cost hyperv` with SEPC off, `exit-cost sepc` with the default build, `exit-cost sepc-fast` with the `fast` build. Each run prints the results so far, compared with Hyper-V alone.

`--features pcr-report` shows a table at boot, before SEPC does anything else: for PCR 0 to 15, the SHA-256 value read from the TPM and the one recomputed from the event log. Rows that differ are marked. The screen shows the first 8 bytes for 10 seconds; the full values go to `THINHV-PCR.LOG`, on a volume without `\EFI\THINHV`, and to the serial port. It only reads: no PCR is extended and the log is not changed. Equal values do not prove that the TPM or the log is genuine, because both come through the firmware. Only a quote signed by the TPM and checked on another machine does.

From an elevated PowerShell, copy the binary to the EFI system partition, enable all cores and turn on the memory reader:

```powershell
.\tools\esp-setup.ps1 -Install hypervisor\target\x86_64-unknown-uefi\release\thinhv.efi -AllCores On -Channel On
```

Then add a firmware boot entry for `\EFI\THINHV\bootx64.efi`, from your firmware setup or a UEFI boot manager. **Keep Windows Boot Manager as the default entry** and pick SEPC by hand from the boot menu. If SEPC freezes, reset the machine and it starts plain Windows again.

`-Status` shows what is installed. `-AllCores Off` and `-Channel Off` revert the switches, which take effect at the next boot. To uninstall, remove the boot entry and delete `\EFI\THINHV`.

SEPC writes `THINHV-*.LOG` files to a writable volume during boot, stores post-mortem data in a few CMOS cells and prints to the serial port.

## Reading memory

From an elevated shell, on Windows booted under SEPC:

```powershell
python -I tools\memreader.py info
python -I tools\memreader.py virt 0 0xfffff78000000000 128
python -I tools\memreader.py walk 0 0xfffff78000000000
python -I tools\memreader.py phys 0x1000 64
```

This is `info` answering from this release, with Windows running on 6 cores:

![Output of memreader.py info: build sepc-2026-12-29, six active cores with their exit counters](images/memreader-info.png)

The `virt` example reads `KUSER_SHARED_DATA` at its kernel address. A CR3 of `0` means the address space of the calling process; pass another CR3 to read a different one.

The reader places a request in a locked page and executes `CPUID` with leaf `0x13371337`. SEPC answers only if the page carries the 256-bit key that `-Channel On` generates. The key is stored in `C:\ProgramData\sepc\channel-key.txt`, readable by administrators only. Anyone who has it can read all memory, so keep it private and turn the channel off when you do not need it. The channel cannot write guest memory.

## Status

This release (`sepc-2026-12-29`) boots Windows to the desktop with 6 cores on the machine above, and its memory reader answers. The figures below were measured on the development build it comes from, which has the same logic:

| Measurement | Result |
|---|---|
| Memory reader round trip | 5.4 µs median, 2.4 ms worst of 1000 |
| `CPUID` from Windows | 6.6 µs, against 0.42 µs without SEPC |
| Time spent in SEPC | 4.7 to 7.8% of each core over a 6 s window |

**Known limits**

- **Freezes during Windows startup.** With 6 cores, 9 of 9 recorded freezes came 22 to 28 seconds after the kernel started. The suspected trigger is the small VM that the Windows container service creates at that point, but the root cause is still open. The workaround is `sc.exe config CmService start= disabled`, which also disables Windows Sandbox and Windows containers. `start= auto` restores it. Avoid WSL, Docker and Hyper-V VMs for now.
- **Stability is not proven yet.** With the workaround, only two boots to the desktop have been recorded: one with the development build and one with this release.
- **It is detectable.** Timing checks can notice the extra cost of exits. Hiding is not a goal.
- **`info` reports `nt_base` and `sk_base` as zero** when running under Hyper-V.

## Credits

The VMX bring-up in `vmm.rs` is adapted from [illusion-rs](https://github.com/memN0ps/illusion-rs) by memN0ps. The capture and launch design follows Satoshi Tanda's [Hypervisor-101-in-Rust](https://github.com/tandasat/Hypervisor-101-in-Rust) and [Hello-VT-rp](https://github.com/tandasat/Hello-VT-rp). All three projects use the MIT license; the notices for the code adapted here are in `THIRD-PARTY-NOTICES.txt`.

## License

Copyright (c) 2026 evrec. SEPC is released under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). For any noncommercial purpose, such as hobby projects, learning or research, you can run it, study it, change it and share your own version. Every copy you share must come with the license text or its link, and with the `Required Notice:` lines at the top of `LICENSE.md`. If you publish results obtained with SEPC, please credit "SEPC by evrec" and link to this repository.

### Commercial use

**Any commercial use needs written permission from evrec first.** The license does not cover it in any form, for example:

- selling SEPC or a modified version, alone or as part of another product
- using it for a paid service, for consulting or for any other paid work
- using it inside a business, even if nothing is sold
- building a commercial product that downloads, links or launches SEPC, even if it only points to this repository and does not ship a copy

To ask for permission, [open an issue](https://github.com/evrec/sepc-hypervisor/issues/new?title=Commercial%20license) before you start. Issues are public, so leave out confidential details.

Schools, universities, charities and public bodies can use SEPC under the terms of the license without asking.

### Contributions

By opening a pull request, you agree that evrec can also license your contribution under other terms, including commercial ones.
