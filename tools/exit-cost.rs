//! What one exit from Windows costs, to compare Hyper-V alone with SEPC under it.
//!
//! Build: `rustc -O tools/exit-cost.rs`. Run it once for each way the PC was started, with a name:
//! `exit-cost hyperv`, `exit-cost sepc`, `exit-cost sepc-fast`. Each run adds a line to `exit-cost.txt`
//! in the current folder and prints all of them, compared with the one called `hyperv`.
//!
//! Two CPUID leaves are timed: 0, which SEPC may answer itself, and 0xB, which always goes to Hyper-V.
//! Without a hypervisor, or with Hyper-V alone, they cost about the same.

use std::arch::x86_64::{__cpuid_count, _rdtsc};
use std::{env, fs, hint::black_box, io::Write, time::Instant};

const BATCH: u32 = 100;
const BATCHES: usize = 2000;
const FILE: &str = "exit-cost.txt";

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThread() -> isize;
    fn SetThreadAffinityMask(thread: isize, mask: usize) -> usize;
    fn SetThreadPriority(thread: isize, priority: i32) -> i32;
}

/// Median and 99th percentile, in ns, and median in TSC ticks, of one CPUID.
fn cost(leaf: u32) -> [f64; 3] {
    let mut ns = Vec::with_capacity(BATCHES);
    let mut ticks = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let (t, c) = (Instant::now(), unsafe { _rdtsc() });
        for _ in 0..BATCH {
            black_box(__cpuid_count(black_box(leaf), 0));
        }
        ticks.push((unsafe { _rdtsc() } - c) as f64 / BATCH as f64);
        ns.push(t.elapsed().as_nanos() as f64 / BATCH as f64);
    }
    ns.sort_by(f64::total_cmp);
    ticks.sort_by(f64::total_cmp);
    [ns[BATCHES / 2], ns[BATCHES * 99 / 100], ticks[BATCHES / 2]]
}

fn main() {
    let Some(name) = env::args().nth(1).filter(|n| !n.contains(char::is_whitespace)) else {
        eprintln!("usage: exit-cost NAME   (hyperv, sepc, sepc-fast)");
        std::process::exit(2);
    };
    unsafe {
        // Core 1: core 0 takes more interrupts.
        if SetThreadAffinityMask(GetCurrentThread(), 2) == 0 {
            eprintln!("warning: not pinned to a core");
        }
        SetThreadPriority(GetCurrentThread(), 2);
    }
    cost(0); // Warm up, and let SEPC read its answers.
    let (a, b) = (cost(0), cost(0xB));
    let line = [a, b].concat().iter().map(|v| format!("{v:.1}")).collect::<Vec<_>>().join(" ");
    let saved = fs::OpenOptions::new().create(true).append(true).open(FILE).and_then(|mut f| writeln!(f, "{name} {line}"));
    if let Err(e) = saved {
        eprintln!("warning: {FILE} not written: {e}");
    }

    let text = fs::read_to_string(FILE).unwrap_or_else(|_| format!("{name} {line}\n"));
    let rows: Vec<(&str, Vec<f64>)> = text
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let name = w.next()?;
            let v: Vec<f64> = w.filter_map(|x| x.parse().ok()).collect();
            (v.len() == 6).then_some((name, v))
        })
        .collect();
    let base = rows.iter().rev().find(|r| r.0 == "hyperv").map(|r| r.1.clone());
    println!("{:<12} {:>32} {:>32}", "", "CPUID 0 (ns: median, 99%; ticks)", "CPUID 0xB (ns: median, 99%; ticks)");
    for (name, v) in &rows {
        let times = |i: usize| base.as_ref().map_or(String::new(), |b| format!("x{:.1}", v[i] / b[i]));
        println!(
            "{name:<12} {:>9.0} {:>8.0} {:>7.0} {:>5} {:>9.0} {:>8.0} {:>7.0} {:>5}",
            v[0], v[1], v[2], times(0), v[3], v[4], v[5], times(3)
        );
    }
}
