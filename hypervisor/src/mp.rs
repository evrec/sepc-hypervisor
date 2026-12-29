use core::ffi::c_void;
use core::time::Duration;
use uefi::proto::pi::mp::MpServices;
use uefi::table::boot::BootServices;

const WAITING_MS: u64 = 2_000;

pub unsafe fn start_ap(bs: &BootServices) {
    if !crate::vmm::multiprocessor() {
        crate::ser!("| mp: not prepared (no MULTI-CORE.ON), no AP started\r\n");
        return;
    }
    let handle = match bs.get_handle_for_protocol::<MpServices>() {
        Ok(h) => h,
        Err(e) => {
            crate::ser!("| mp: EFI_MP_SERVICES_PROTOCOL missing ({:?})\r\n", e.status());
            return;
        }
    };
    let mp = match bs.open_protocol_exclusive::<MpServices>(handle) {
        Ok(p) => p,
        Err(e) => {
            crate::ser!("| mp: open_protocol_exclusive failed ({:?})\r\n", e.status());
            return;
        }
    };
    let (total, enabled_count) = match mp.get_number_of_processors() {
        Ok(c) => (c.total, c.enabled),
        Err(e) => {
            crate::ser!("| mp: GetNumberOfProcessors error ({:?})\r\n", e.status());
            return;
        }
    };
    crate::ser!("| mp: processors total={} enabled={}\r\n", total, enabled_count);
    if total < 2 {
        crate::ser!("| mp: single processor, nothing to start\r\n");
        return;
    }
    let how_many_n = crate::vmm::ap_count();
    crate::ser!("| mp: APs with structures ready: {} (MULTI-CORE-ALL.ON = all)\r\n", how_many_n);
    let mut started = 0u32;
    let mut i = 1usize;
    while i <= how_many_n && i < total {
        match mp.get_processor_info(i) {
            Ok(info) => crate::ser!(
                "| mp: core {} apic=0x{:x} bsp={} enabled={} healthy={}\r\n",
                i,
                info.processor_id,
                if info.is_bsp() { 1 } else { 0 },
                if info.is_enabled() { 1 } else { 0 },
                if info.is_healthy() { 1 } else { 0 }
            ),
            Err(e) => {
                crate::ser!("| mp: GetProcessorInfo({}) error ({:?})\r\n", i, e.status());
                i += 1;
                continue;
            }
        }
        if mp.get_processor_info(i).map(|x| x.is_bsp()).unwrap_or(false) {
            crate::ser!("| mp: core {} is the BSP, not starting it\r\n", i);
            i += 1;
            continue;
        }
        let arg = crate::vmm::ap_boot_of(i) as *mut c_void;
        let outcome = mp.startup_this_ap(
            i,
            crate::vmm::ap_init_vmx,
            arg,
            None,
            Some(Duration::from_millis(WAITING_MS)),
        );
        match outcome {
            Ok(()) => started += 1,
            Err(e) => crate::ser!("| mp: StartupThisAP({}) error ({:?})\r\n", i, e.status()),
        }
        let b = crate::vmm::ap_boot_of(i);
        if !b.is_null() {
            let bb = unsafe { &*b };
            let p = bb.pc as *const crate::nested::PerCpu;
            let (boot_state, vm_err, init_n, sipi_n) = if p.is_null() {
                (0, 0, 0, 0)
            } else {
                unsafe { ((*p).boot_state, (*p).vm_err, (*p).init_n, (*p).sipi_n) }
            };
            crate::ser!(
                "| mp: core {} outcome=0x{:x} (1=entry 2=vmxon 3=pre-launch 4=in L1 ee=failed ef=vm-entry) vm_err=0x{:x} init={} sipi={}\r\n",
                i, boot_state, vm_err, init_n, sipi_n
            );
            crate::serial::await_empty();
        }
        i += 1;
    }
    crate::ser!("| mp: cores started: {} of {}\r\n", started, total);
    crate::serial::await_empty();
}
