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
                for pending in &WAKE_PENDING { pending.store(false, std::sync::atomic::Ordering::Relaxed); }
                INTERRUPTS.lock().unwrap().clear();
                if registered { wake_registered_waiter(ThreadId(1)); } else { wake_thread(ThreadId(1)); }
                let queue = THREAD_QUEUE.lock();
                let transitioned = matches!(state, ThreadState::Sleeping | ThreadState::Blocked);
                assert_eq!(queue.0.state, if transitioned { ThreadState::Ready } else { state });
                assert_eq!(queue.0.interactive, transitioned);
                assert_eq!(wake_pending(), transitioned && cpu == Some(0));
                assert_eq!(WAKE_PENDING[1].load(std::sync::atomic::Ordering::Relaxed), transitioned && cpu == Some(1));
                assert_eq!(queue.0.pending, state == ThreadState::Ready || state == ThreadState::Running && registered);
                assert_eq!(*INTERRUPTS.lock().unwrap(), if transitioned && cpu == Some(1) { vec![(1,WAKE_VECTOR)] } else { vec![] });
            }
        }
    }
    INTERRUPTS.lock().unwrap().clear();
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
        WAKE_PENDING[0].store(pending, std::sync::atomic::Ordering::Relaxed);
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
