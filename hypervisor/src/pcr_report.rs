//! At boot, compares each PCR with the value its event log accounts for. Built with `pcr-report`.
//!
//! It only reads: TPM2_PCR_Read and the log, through the firmware's TCG2 protocol. It extends no PCR
//! and changes neither the log nor anything the firmware or Windows reads later.
//!
//! A difference means that the log does not explain the PCR: an extend without an event, an event
//! without an extend, or a firmware bug. Equal values do not prove that either is genuine, because
//! both come through the same firmware. Only a quote signed by the TPM, checked elsewhere, does.

use crate::pcr_logic::{Digest, Replay, PCRS};
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use uefi::prelude::*;
use uefi::proto::tcg::v2::Tcg;
use uefi::table::boot::{OpenProtocolAttributes, OpenProtocolParams};

pub const ON: bool = cfg!(feature = "pcr-report");

const TPM_ALG_SHA256: u16 = 0x000B;
/// Long enough to read or photograph the table.
const PAUSE_US: usize = 10_000_000;

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// TPM2_PCR_Read of one SHA-256 PCR, without a session.
fn pcr_read(tcg: &mut Tcg, pcr: usize) -> Result<Digest, &'static str> {
    let mut sel = [0u8; 3];
    sel[pcr / 8] = 1 << (pcr % 8);
    #[rustfmt::skip]
    let cmd = [
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0, 0, 0, 20,            // command size
        0, 0, 0x01, 0x7E,       // TPM_CC_PCR_Read
        0, 0, 0, 1,             // one selection
        0x00, 0x0B,             // SHA-256
        3, sel[0], sel[1], sel[2],
    ];
    let mut rsp = [0u8; 256];
    tcg.submit_command(&cmd, &mut rsp).map_err(|_| "the firmware did not pass the command on")?;
    if rsp[6..10] != [0; 4] {
        return Err("the TPM returned an error");
    }
    // header 10, update counter 4, selection count 4 + 6, digest count 4, digest size 2, digest 32
    if rsp[24..28] != [0, 0, 0, 1] || rsp[28..30] != [0, 32] {
        return Err("no SHA-256 bank");
    }
    let mut d = [0; 32];
    d.copy_from_slice(&rsp[30..62]);
    Ok(d)
}

/// The log replayed, and whether it is complete enough to compare.
fn replay(tcg: &mut Tcg) -> Result<Replay, &'static str> {
    let log = tcg.get_event_log_v2().map_err(|_| "the firmware gives no TPM 2.0 event log")?;
    if log.is_truncated() {
        return Err("the event log is truncated");
    }
    let mut r = Replay::new();
    for e in log.iter() {
        let digest = e.digests().into_iter().find(|(alg, _)| alg.0 == TPM_ALG_SHA256).map(|(_, d)| d);
        if !r.event(e.pcr_index().0, e.event_type().0, digest, e.event_data()) {
            return Err("an event has no SHA-256 digest");
        }
    }
    Ok(r)
}

/// Prints the table on the screen (values shortened) and returns it in full for the log file.
pub fn run(bs: &BootServices, image: Handle) -> String {
    let mut full = String::new();
    let mut line = |screen: &str, file: &str| {
        // Without the logger's prefix a row fits in 80 columns.
        uefi::println!("{screen}");
        crate::ser!("| {}\r\n", file);
        let _ = write!(full, "{file}\r\n");
    };
    let handle = bs.get_handle_for_protocol::<Tcg>().ok();
    // GetProtocol, not exclusive: the firmware keeps using the protocol.
    let tcg = handle.and_then(|handle| {
        let params = OpenProtocolParams { handle, agent: image, controller: None };
        unsafe { bs.open_protocol::<Tcg>(params, OpenProtocolAttributes::GetProtocol) }.ok()
    });
    let Some(mut tcg) = tcg else {
        line("pcr: no TPM 2.0 interface", "pcr: no TPM 2.0 interface");
        return full;
    };
    // The log first: whatever is measured in between shows up as a difference, never as a match.
    let expected = replay(&mut tcg);
    if let Err(why) = &expected {
        let t = format!("pcr: nothing to compare with, {why}");
        line(&t, &t);
    }
    line("PCR  TPM               event log", "pcr  TPM value, value from the event log (SHA-256)");
    let (mut compared, mut different) = (0, 0);
    for i in 0..PCRS {
        let real = match pcr_read(&mut tcg, i) {
            Ok(d) => d,
            Err(why) => {
                let t = format!("{i:>3}  not read: {why}");
                line(&t, &t);
                continue;
            }
        };
        let Ok(r) = &expected else {
            line(&format!("{i:>3}  {}", Hex(&real[..8])), &format!("{i:>3}  {}", Hex(&real)));
            continue;
        };
        let log = r.value(i);
        compared += 1;
        let verdict = if real == *log {
            "same"
        } else {
            different += 1;
            "DIFFERENT <<<"
        };
        line(
            &format!("{i:>3}  {}  {}  {verdict}", Hex(&real[..8]), Hex(&log[..8])),
            &format!("{i:>3}  {}  {}  {verdict} ({} events)", Hex(&real), Hex(log), r.events(i)),
        );
    }
    let t = format!("pcr: {compared} compared, {different} different");
    line(&t, &t);
    bs.stall(PAUSE_US);
    full
}
