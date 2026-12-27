//! Only restart an exited shell. Retain its tree until logout: children
//! may still have open documents. Bound both restarts and retained owners.
#[derive(Default)]
pub(crate) struct ShellRecovery {
    next_probe: u64,
    attempts: usize,
    pub(crate) retired: Vec<u64>,
}

impl ShellRecovery {
    pub(crate) fn due(&mut self, now: u64) -> bool {
        if self.attempts >= 4 || now < self.next_probe {
            return false;
        }
        self.next_probe = now.saturating_add(500);
        true
    }

    pub(crate) fn attempt(&mut self, now: u64) {
        self.next_probe = now.saturating_add(1000 << self.attempts);
        self.attempts += 1;
    }
}

#[test]
fn polling_does_not_spend_the_session_restart_budget() {
    let mut recovery = ShellRecovery::default();
    for i in 0..100 {
        assert!(recovery.due(i * 500));
    }
    let mut now = 50000;
    for delay in [1000, 2000, 4000, 8000] {
        assert!(recovery.due(now));
        recovery.attempt(now);
        now += delay;
        assert!(!recovery.due(now - 1));
    }
    assert!(!recovery.due(u64::MAX));
}
