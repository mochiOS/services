#[path = "support/process_activity.rs"]
mod process_activity;

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn native_counter_accumulates_concurrent_threads_and_survives_retirement() {
    let source = include_str!("../../../core/src/task/process.rs");
    let start = source.find("pub struct ProcessObject {").unwrap();
    let end = source[start..]
        .find("#[derive(Clone, Copy, Debug, PartialEq, Eq)]")
        .unwrap()
        + start;
    let mut program = process_activity::module();
    program.push_str(
        r#"
mod native {
use std::sync::{Arc, atomic::{AtomicU8, AtomicU64, Ordering}};
type ProcessId = u64;
mod mnu_abi {
    pub const PROCESS_STATE_RUNNING: u32 = 1;
    pub const PROCESS_STATE_EXITED: u32 = 2;
}
"#,
    );
    program.push_str(&source[start..end]);
    program.push_str(
        r#"
pub fn exercise() {
    let process = Arc::new(ProcessObject::new(101));
    let foreign = Arc::new(ProcessObject::new(102));
    assert_eq!(process.cpu_ticks(), 0);
    let threads: Vec<_> = (0..8).map(|_| {
        let owner = Arc::clone(&process);
        std::thread::spawn(move || {
            for tick in 0..10000 { owner.note_cpu_tick(tick % 2 == 0); }
        })
    }).collect();
    for thread in threads { thread.join().unwrap(); }
    assert_eq!(process.cpu_ticks(), 80000);
    assert_eq!(process.user_cpu_ticks(), 40000);
    assert_eq!(process.kernel_cpu_ticks(), 40000);
    assert_eq!(Arc::strong_count(&process), 1, "thread references were reclaimed");
    assert_eq!(foreign.cpu_ticks(), 0, "native process counters are independent");
    process.mark_exited(7);
    assert_eq!(process.cpu_ticks(), 80000, "native exit does not reset accounting");
    assert_eq!(process.exit_code(), 7);
    process.user_cpu_ticks.store(u64::MAX - 1, Ordering::Relaxed);
    process.note_cpu_tick(true);
    process.note_cpu_tick(true);
    assert_eq!(process.user_cpu_ticks(), u64::MAX);
    assert_eq!(process.kernel_cpu_ticks(), 40000);
    assert_eq!(process.cpu_ticks(), u64::MAX, "overflow cannot make CPU time decrease");
}
}
fn main() { native::exercise(); }
"#,
    );
    let directory = std::env::temp_dir().join(format!(
        "mochios-process-cpu-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let executable = directory.join("probe");
    program.insert_str(0, include_str!("support/unmeasured_memory.inc"));
    let mut compiler = Command::new("rustc")
        .args(["--edition=2021", "-Awarnings", "-"])
        .arg("-o")
        .arg(&executable)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    compiler
        .stdin
        .take()
        .unwrap()
        .write_all(program.as_bytes())
        .unwrap();
    let compiled = compiler.wait_with_output().unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executed = Command::new(&executable).output().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
}

#[test]
fn timer_records_both_clocks_and_native_readers_use_stable_owner_accounting() {
    let thread = include_str!("../../../core/src/task/thread.rs");
    let tick = thread
        .split("pub fn note_cpu_tick(")
        .nth(1)
        .unwrap()
        .split("pub fn set_in_syscall(")
        .next()
        .unwrap();
    assert!(tick.contains("self.cpu_ticks.saturating_add(1)"));
    assert!(tick.contains("process.note_cpu_tick(user_mode)"));
    assert!(tick.contains("if let Some(process) = &self.process_object"));
    let push = thread
        .split("pub fn push(")
        .nth(1)
        .unwrap()
        .split("pub fn get(")
        .next()
        .unwrap();
    assert!(push.contains("p.process_object()"));
    assert!(
        push.find("thread.process_object = Some(object)").unwrap()
            < push.find("*slot = Some(thread)").unwrap()
    );
    let clock = include_str!("../../../core/src/syscall/time.rs");
    let cpu = clock
        .split("mnu_abi::ClockId::ProcessCpu =>")
        .nth(1)
        .unwrap()
        .split("mnu_abi::ClockId::Realtime =>")
        .next()
        .unwrap();
    assert!(cpu.contains("current_thread_id()"));
    assert!(cpu.contains("thread.process_cpu_ticks()"));
    assert!(!cpu.contains("for_each_thread"));
    let metrics = include_str!("../../../core/src/syscall/process.rs");
    assert!(metrics.contains("let cpu_ticks = proc.process_object().cpu_ticks()"));
}

#[test]
fn both_timer_sources_classify_the_interrupted_cpu_mode_before_switching_address_spaces() {
    let source = include_str!("../../../core/src/arch/x86_64/timer.rs");
    assert!(source.contains("timer_entry!(timer_interrupt_handler, 0)"));
    assert!(source.contains("timer_entry!(local_timer_interrupt_handler, 1)"));
    let handler = source
        .split("fn handle_timer(")
        .nth(1)
        .unwrap()
        .split("/// 現在")
        .next()
        .unwrap();
    let mode = handler.find("frame.iret.cs & 3 == 3").unwrap();
    assert!(mode < handler.find("kpti_enter_for_trap(user_mode)").unwrap());
    assert!(mode < handler.find("frame.iret.cs =").unwrap());
    assert!(handler.contains("scheduler_tick(user_mode)"));
    let scheduler = include_str!("../../../core/src/task/scheduler.rs");
    let tick = scheduler
        .split("fn scheduler_tick(")
        .nth(1)
        .unwrap()
        .split("let should_schedule")
        .next()
        .unwrap();
    assert!(tick.contains("with_thread_at_slot_mut(slot, account_tick)"));
    assert!(tick.contains("with_thread_mut(id, account_tick)"));
    assert_eq!(tick.matches("thread.note_cpu_tick(user_mode)").count(), 1);
    assert!(
        tick.find("thread.note_cpu_tick(user_mode)").unwrap()
            < tick.find("thread.in_syscall()").unwrap()
    );
}

#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod timer_probe;

#[test]
fn bootstrap_keeps_one_scheduler_timer_and_shares_the_period_with_secondaries() {
    let smp = include_str!("../../../core/src/arch/x86_64/smp.rs");
    let init = include_str!("../../../core/src/interrupt/mod.rs");
    let kernel = include_str!("../../../core/src/kernel.rs");

    assert!(init.contains("enable_hypervisor_scheduler_timer()"));
    assert!(init.contains("init_pit();"));
    assert!(init.contains("enable_timer_interrupt();"));
    assert!(kernel.contains("crate::smp::enable_local_scheduler_timer()"));

    let mut program = String::from(r#"
use std::sync::atomic::{AtomicU64, Ordering};
static APIC_TIMER_INITIAL_COUNT: AtomicU64 = AtomicU64::new(0);
static FREQUENCY: AtomicU64 = AtomicU64::new(0);
static ARM_COUNT: AtomicU64 = AtomicU64::new(0);
mod hypervisor_guest {
    pub fn is_active() -> bool { super::FREQUENCY.load(super::Ordering::Relaxed) != 0 }
    pub fn tsc_frequency_khz() -> u32 { super::FREQUENCY.load(super::Ordering::Relaxed) as u32 }
}
mod interrupt { pub mod timer { pub fn ticks_per_second() -> u64 { 500 } } }
mod mem { pub mod tlb_shootdown { pub fn mark_current_cpu_online() {} } }
fn init_local_apic() {}
fn prepare_secondary_timer() {
    assert!(!hypervisor_guest::is_active());
    APIC_TIMER_INITIAL_COUNT.store(125000, Ordering::Release);
}
fn enable_local_scheduler_timer() -> bool {
    assert_ne!(APIC_TIMER_INITIAL_COUNT.load(Ordering::Acquire), 0);
    ARM_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}
"#);
    program.push_str(&timer_probe::definition(smp, "fn enable_hypervisor_scheduler_timer("));
    let startup = timer_probe::between(smp, "pub fn start_secondary_cpus()", "    if unsafe { install_trampoline");
    let after_single = startup.split("return;").last().unwrap().split_once('}').unwrap().1;
    program.push_str("fn start_timers() {");
    program.push_str(after_single);
    program.push_str(r#"
}
fn main() {
    assert!(!enable_hypervisor_scheduler_timer());
    start_timers();
    assert_eq!(ARM_COUNT.load(Ordering::Relaxed), 0);
    assert!(enable_local_scheduler_timer());
    assert_eq!(ARM_COUNT.load(Ordering::Relaxed), 1);

    FREQUENCY.store(3200000, Ordering::Relaxed);
    ARM_COUNT.store(0, Ordering::Relaxed);
    assert!(enable_hypervisor_scheduler_timer());
    start_timers();
    assert_eq!(ARM_COUNT.load(Ordering::Relaxed), 1);
    assert_eq!(APIC_TIMER_INITIAL_COUNT.load(Ordering::Acquire), 400000);
    assert!(enable_local_scheduler_timer());
    assert_eq!(ARM_COUNT.load(Ordering::Relaxed), 2);
}
"#);
    timer_probe::run(&program);
}
