#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn remote_wake_is_sent_after_queue_unlock_and_preserves_wake_latches() {
    let mut program = String::from(r#"
#![allow(dead_code)]
use std::sync::{Mutex, MutexGuard};
#[derive(Clone,Copy,PartialEq,Eq,Debug)] enum ThreadState { Sleeping, Blocked, Ready, Running, Terminated }
#[derive(Clone,Copy,PartialEq)] struct ThreadId(u64);
struct Thread { state: ThreadState, cpu: Option<usize>, pending: bool, interactive: bool }
impl Thread {
    fn state(&self) -> ThreadState { self.state }
    fn cpu_affinity(&self) -> Option<usize> { self.cpu }
    fn note_interactive_wakeup(&mut self) { self.interactive = true; }
    fn id(&self) -> ThreadId { ThreadId(1) }
    fn take_pending_wakeup(&mut self) -> bool { std::mem::take(&mut self.pending) }
    fn is_scheduling_suspended(&self) -> bool { false }
    fn note_voluntary_yield(&mut self) {}
    fn set_pending_wakeup(&mut self) { self.pending = true; }
}
fn current_thread_slot() -> Option<usize> { Some(0) }
fn current_thread_id() -> Option<ThreadId> { Some(ThreadId(1)) }
struct Queue(Thread);
impl Queue {
    fn slot_index(&self, id: ThreadId) -> Option<usize> { (id.0 == 1).then_some(0) }
    fn get_slot(&self, _: usize) -> Option<&Thread> { Some(&self.0) }
    fn get_slot_mut(&mut self, _: usize) -> Option<&mut Thread> { Some(&mut self.0) }
    fn set_state_at_slot(&mut self, _: usize, state: ThreadState) { self.0.state = state; }
}
struct Lock(Mutex<Queue>);
impl Lock { fn lock(&self) -> MutexGuard<'_, Queue> { self.0.lock().unwrap() } }
static THREAD_QUEUE: Lock = Lock(Mutex::new(Queue(Thread {
    state: ThreadState::Sleeping, cpu: Some(1), pending: false, interactive: false,
})));
static INTERRUPTS: Mutex<Vec<(u32,u8)>> = Mutex::new(Vec::new());
mod percpu { pub const MAX_CPUS: usize = 2; pub fn current_cpu_id() -> usize { 0 } }
mod smp {
    pub fn send_fixed_ipi(cpu: u32, vector: u8) -> bool {
        assert!(crate::THREAD_QUEUE.0.try_lock().is_ok(), "IPI was sent under the queue lock");
        crate::INTERRUPTS.lock().unwrap().push((cpu,vector));
        true
    }
}
"#);
    program.push_str(probe::between(
        include_str!("../../../core/src/task/scheduler.rs"),
        "pub fn wake_thread(",
        "/// 現在のスレッドをスリープ状態にする。",
    ));
    let scheduler = include_str!("../../../core/src/task/scheduler.rs");
    program.push_str(probe::between(scheduler, "static WAKE_PENDING:", "fn running_slot("));
    program.push_str(&probe::definition(scheduler, "fn running_slot(")
        .replace("super::thread::ThreadQueue", "Queue"));
    program.push_str(&probe::definition(scheduler, "pub fn sleep_thread_unless_woken("));
    program.push_str(r#"
fn main() {
    for state in [ThreadState::Sleeping, ThreadState::Blocked, ThreadState::Ready, ThreadState::Running, ThreadState::Terminated] {
        for cpu in [None, Some(0), Some(1)] {
            for registered in [false, true] {
                THREAD_QUEUE.lock().0 = Thread { state, cpu, pending: false, interactive: false };
                for pending in &WAKE_PENDING { pending.store(0, std::sync::atomic::Ordering::Relaxed); }
                INTERRUPTS.lock().unwrap().clear();
                if registered { wake_registered_waiter(ThreadId(1)); } else { wake_thread(ThreadId(1)); }
                let queue = THREAD_QUEUE.lock();
                let transitioned = matches!(state, ThreadState::Sleeping | ThreadState::Blocked);
                assert_eq!(queue.0.state, if transitioned { ThreadState::Ready } else { state });
                assert_eq!(queue.0.interactive, transitioned);
                assert_eq!(wake_pending(), transitioned && cpu == Some(0));
                assert_eq!(WAKE_PENDING[1].load(std::sync::atomic::Ordering::Relaxed) == REMOTE_WAKE, transitioned && cpu == Some(1));
                assert_eq!(queue.0.pending, state == ThreadState::Ready || state == ThreadState::Running && registered);
                assert_eq!(*INTERRUPTS.lock().unwrap(), if transitioned && cpu == Some(1) { vec![(1,WAKE_VECTOR)] } else { vec![] });
            }
        }
    }
    INTERRUPTS.lock().unwrap().clear();
    record_wake(0);
    assert!(wake_pending() && !remote_wake_pending());
    WAKE_PENDING[0].store(REMOTE_WAKE, std::sync::atomic::Ordering::Relaxed);
    record_wake(0);
    assert!(remote_wake_pending());
    wake_registered_waiter(ThreadId(99));
    assert!(INTERRUPTS.lock().unwrap().is_empty());

    let id = ThreadId(1);
    THREAD_QUEUE.lock().0 = Thread { state: ThreadState::Running, cpu: Some(1), pending: false, interactive: false };
    wake_registered_waiter(id);
    assert!(!sleep_thread_unless_woken(id));
    assert_eq!(THREAD_QUEUE.lock().0.state, ThreadState::Running);
    assert!(sleep_thread_unless_woken(id));
    assert_eq!(THREAD_QUEUE.lock().0.state, ThreadState::Sleeping);
    wake_registered_waiter(id);
    assert_eq!(THREAD_QUEUE.lock().0.state, ThreadState::Ready);
    assert_eq!(*INTERRUPTS.lock().unwrap(), vec![(1, WAKE_VECTOR)]);
}
"#);
    probe::run(&program);
}

#[test]
fn remote_wake_only_preempts_running_user_work() {
    let scheduler = include_str!("../../../core/src/task/scheduler.rs");
    let mut program = String::from(r#"
use std::sync::Mutex;
#[derive(Clone,Copy,PartialEq)] enum ThreadState { Running, Blocked }
struct Thread { state: ThreadState, syscall: bool, preempted: bool }
impl Thread {
    fn state(&self) -> ThreadState { self.state }
    fn in_syscall(&self) -> bool { self.syscall }
    fn note_timer_preemption(&mut self, user: bool) { self.preempted = user; }
}
static CURRENT: Mutex<Thread> = Mutex::new(Thread {
    state: ThreadState::Running, syscall: false, preempted: false,
});
static SWITCHED: Mutex<bool> = Mutex::new(false);
fn is_scheduler_enabled() -> bool { true }
fn current_thread_id() -> Option<u64> { Some(1) }
fn with_thread_mut(id: u64, f: impl FnOnce(&mut Thread) -> bool) -> Option<bool> {
    assert_eq!(id, 1);
    Some(f(&mut CURRENT.lock().unwrap()))
}
fn schedule_and_switch() {
    assert!(CURRENT.try_lock().unwrap().preempted);
    *SWITCHED.lock().unwrap() = true;
}
mod percpu { pub const MAX_CPUS: usize = 1; pub fn current_cpu_id() -> usize { 0 } }
"#);
    program.push_str(probe::between(scheduler, "static WAKE_PENDING:", "fn running_slot("));
    program.push_str(&probe::definition(scheduler, "pub(crate) fn reschedule_on_wake("));
    program.push_str(r#"
fn main() {
    for flags in 0..16 {
        let user = flags & 1 != 0;
        let pending = flags & 2 != 0;
        let syscall = flags & 4 != 0;
        let running = flags & 8 != 0;
        WAKE_PENDING[0].store(if pending { REMOTE_WAKE } else { 0 }, std::sync::atomic::Ordering::Relaxed);
        *CURRENT.lock().unwrap() = Thread {
            state: if running { ThreadState::Running } else { ThreadState::Blocked },
            syscall,
            preempted: false,
        };
        *SWITCHED.lock().unwrap() = false;
        reschedule_on_wake(user);
        let expected = user && pending && !syscall && running;
        assert_eq!(CURRENT.lock().unwrap().preempted, expected);
        assert_eq!(*SWITCHED.lock().unwrap(), expected);
    }
}
"#);
    probe::run(&program);
}

#[test]
fn syscall_return_handles_wakes_and_rechecks_exit_after_switch() {
    let entry = include_str!("../../../core/src/syscall/entry_dispatch.rs");
    let mut program = String::from(r#"
use std::cell::Cell;
#[derive(Clone, Copy, PartialEq)]
enum ThreadState { Running, Terminated }
struct Thread { active: bool, state: ThreadState }
impl Thread {
    fn state(&self) -> ThreadState { self.state }
    fn in_syscall(&self) -> bool { self.active }
    fn set_in_syscall(&mut self, active: bool) { self.active = active; }
}
thread_local! {
    static THREAD: std::cell::RefCell<Thread> = std::cell::RefCell::new(Thread {
        active: false, state: ThreadState::Running,
    });
    static FLAGS: Cell<u8> = Cell::new(0);
    static SWITCHES: Cell<usize> = Cell::new(0);
}
mod task {
    pub(crate) use super::{Thread, ThreadState};
    use super::{THREAD, FLAGS, SWITCHES};
    pub fn current_thread_id() -> Option<usize> { Some(7) }
    pub fn current_thread_slot() -> Option<usize> { (FLAGS.get() & 1 != 0).then_some(2) }
    pub fn with_thread<R>(id: usize, f: impl FnOnce(&Thread) -> R) -> Option<R> {
        assert_eq!(id, 7);
        Some(THREAD.with_borrow(f))
    }
    pub fn with_thread_mut<R>(id: usize, f: impl FnOnce(&mut Thread) -> R) -> Option<R> {
        assert_eq!(id, 7);
        Some(THREAD.with_borrow_mut(f))
    }
    pub fn with_thread_at_slot_mut<R>(slot: usize, f: impl FnOnce(&mut Thread) -> R) -> Option<R> {
        assert_eq!(slot, 2);
        Some(THREAD.with_borrow_mut(f))
    }
    pub mod scheduler {
        pub fn remote_wake_pending() -> bool { crate::FLAGS.get() & 2 != 0 }
    }
    pub fn schedule_and_switch() {
        SWITCHES.set(SWITCHES.get() + 1);
        THREAD.with_borrow_mut(|t| {
            assert!(t.active && t.state == ThreadState::Running);
            if FLAGS.get() & 8 != 0 { t.state = ThreadState::Terminated; }
        });
    }
    pub fn exit_current_task(_: u64) -> ! { std::panic::panic_any(7u32) }
}
fn dispatch(_: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
    THREAD.with_borrow_mut(|t| {
        assert!(t.active);
        if FLAGS.get() & 4 != 0 { t.state = ThreadState::Terminated; }
    });
    42
}
mod entry {
"#);
    program.push_str(&probe::definition(entry, "fn dispatch_from_user("));
    program.push_str(r#"
}
fn main() {
    for flags in 0..16 {
        FLAGS.set(flags);
        SWITCHES.set(0);
        THREAD.with_borrow_mut(|t| { t.active = false; t.state = ThreadState::Running; });
        let switched = flags & 6 == 2;
        let terminated = flags & 4 != 0 || (switched && flags & 8 != 0);
        let result = std::panic::catch_unwind(|| entry::dispatch_from_user(1, [0; 6]));
        if terminated {
            assert_eq!(result.unwrap_err().downcast_ref::<u32>(), Some(&7));
        } else {
            assert_eq!(result.unwrap(), 42);
        }
        assert_eq!(SWITCHES.get(), usize::from(switched));
        assert_eq!(THREAD.with_borrow(|t| t.active), terminated);
    }
}
"#);
    probe::run(&program);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn idle_keeps_wake_pending_until_the_halt_or_switch_completes() {
    let source = include_str!("../../../core/src/arch/interrupts.rs");
    let mut program = String::from(r#"
use std::cell::Cell;
thread_local! {
    static ENABLED: Cell<bool> = Cell::new(true);
    static WAITED: Cell<bool> = Cell::new(false);
}
mod selected {
    pub mod interrupts {
        pub fn enable_and_wait() {
            assert!(!crate::ENABLED.replace(true));
            crate::WAITED.set(true);
        }
    }
}
mod interrupts {
    fn disable() { assert!(crate::ENABLED.replace(false)); }
    fn enable() { assert!(!crate::ENABLED.replace(true)); }
"#);
    program.push_str(&probe::definition(source, "fn idle_once("));
    program.push_str(r#"
}
fn main() {
    for switched in [true, false] {
        WAITED.set(false);
        interrupts::idle_once(|| {
            assert!(!ENABLED.get());
            switched
        });
        assert!(ENABLED.get());
        assert_eq!(WAITED.get(), !switched);
    }
}
"#);
    probe::run(&program);
}

#[test]
fn cpu_time_slices_advance_independently_after_global_enable() {
    let source = include_str!("../../../core/src/task/scheduler.rs");
    let mut program = String::from(r#"
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex as SpinLock;
struct Once<T>(std::sync::OnceLock<T>);
impl<T> Once<T> {
    const fn new() -> Self { Self(std::sync::OnceLock::new()) }
    fn call_once(&self, init: impl FnOnce() -> T) -> &T { self.0.get_or_init(init) }
}
mod config {
    pub struct Kernel { pub scheduler: Config }
    pub struct Config;
    impl Config { pub fn default_time_slice_ticks(&self) -> u64 { 3 } }
    pub fn kernel() -> Kernel { Kernel { scheduler: Config } }
}
mod percpu {
    pub const MAX_CPUS: usize = 2;
    thread_local! { pub static CPU: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    pub fn current_cpu_id() -> usize { CPU.get() }
}
"#);
    program.push_str(probe::between(source, "struct Scheduler {", "fn classify_thread("));
    program.push_str(probe::between(source, "#[repr(align(64))]", "/// タイマー割り込み時"));
    program.push_str(r#"
fn main() {
    let mut first = scheduler().lock().unwrap();
    assert!(!first.tick());
    init_scheduler();
    assert!(!first.tick());
    std::thread::spawn(|| {
        percpu::CPU.set(1);
        let mut second = scheduler().try_lock().unwrap();
        assert!(!second.tick());
        second.reset_slice();
        second.set_time_slice(2);
        assert!(!second.tick());
        assert!(second.tick());
        second.set_time_slice(0);
        assert!(second.tick());
    }).join().unwrap();
    assert!(!first.tick());
    assert!(first.tick());
}
"#);
    probe::run(&program);
}
