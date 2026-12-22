#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn idle_cpu_only_takes_saved_user_work_after_local_work() {
    let source = include_str!("../../../core/src/task/thread.rs");
    let mut program = String::from(
        r#"
type ReadyBitmap = u128;
#[derive(Clone, Copy, PartialEq)] enum ThreadState { Running, Ready }
#[derive(Clone, Copy)] struct Id(u64);
impl Id { fn as_u64(self) -> u64 { self.0 } }
mod percpu {
    pub fn thread_is_cpu_referenced(id: u64) -> bool { id == 1 }
}
#[derive(Clone, Copy)]
struct Thread {
    id: Id, state: ThreadState, cpu_affinity: Option<usize>, cpu_pinned: bool,
    user_preempted: bool, idle: bool, user_entry: u64, in_syscall: bool, held: bool,
}
impl Thread {
    fn id(&self) -> Id { self.id }
    fn is_scheduling_suspended(&self) -> bool { self.held }
"#,
    );
    let affinity = probe::between(source, "    pub fn cpu_affinity(", "    /// コンテキスト");
    program.push_str(&affinity.replace("pub(super)", "pub"));
    program.push_str(
        r#"
}
struct Queue { slots: [Thread; 4], ready_bitmap: ReadyBitmap, rr_cursor: usize }
impl Queue {
    const MAX_THREADS: usize = 128;
    fn get_slot(&self, slot: usize) -> Option<&Thread> { self.slots.get(slot) }
"#,
    );
    program.push_str(probe::between(
        source,
        "    pub fn next_ready_slot_for_cpu_after(",
        "    /// 指定スロットの状態を更新",
    ));
    program.push_str(
        r#"
}
fn main() {
    let mut user = Thread {
        id: Id(2), state: ThreadState::Ready, cpu_affinity: None, cpu_pinned: false,
        user_preempted: false, idle: false, user_entry: 4096, in_syscall: false, held: false,
    };
    user.note_dispatch(0);
    user.note_timer_preemption(true);
    let outgoing = Thread { id: Id(1), ..user };
    let idle = Thread { id: Id(3), cpu_affinity: Some(1), idle: true, ..user };
    let local = Thread { id: Id(4), cpu_affinity: Some(1), ..user };
    let mut q = Queue { slots: [outgoing, user, idle, local], ready_bitmap: 15, rr_cursor: 0 };
    assert_eq!(q.next_ready_slot_for_cpu_after(None, 1), Some(3));
    q.slots[3].cpu_affinity = None;
    assert_eq!(q.next_ready_slot_for_cpu_after(Some(127), 1), Some(3));
    q.ready_bitmap = 7;
    let mut pinned = user;
    pinned.set_cpu_affinity(Some(0));
    let mut kernel = user;
    kernel.note_timer_preemption(false);
    for blocked in [
        pinned, kernel, Thread { held: true, ..user }, Thread { in_syscall: true, ..user },
        Thread { user_entry: 0, ..user }, Thread { state: ThreadState::Running, ..user },
        Thread { idle: true, ..user },
    ] {
        q.slots[1] = blocked;
        assert_eq!(q.next_ready_slot_for_cpu_after(Some(2), 1), Some(2));
    }
    q.slots[1] = user;
    assert_eq!(q.next_ready_slot_for_cpu_after(Some(2), 1), Some(1));
    assert_eq!(q.rr_cursor, 2);
    q.slots[1].note_dispatch(1);
    assert_eq!(q.slots[1].cpu_affinity(), Some(1));
    q.ready_bitmap = 2;
    assert_eq!(q.next_ready_slot_for_cpu_after(None, 0), None);
    assert_eq!(q.next_ready_slot_for_cpu_after(None, 1), Some(1));
}
"#,
    );
    probe::run(&program);
}
