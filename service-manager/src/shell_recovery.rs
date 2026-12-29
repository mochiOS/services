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

/// A restarted shell can restore the user's desktop, but cannot attest to
/// the original boot. Never wait inside the session supervision loop.
pub(crate) struct TrialWindow {
    deadline: Option<u64>,
}

impl TrialWindow {
    pub(crate) fn new(start: Option<u64>) -> Self {
        Self { deadline: start.and_then(|ms| ms.checked_add(30_000)) }
    }

    /// None keeps supervision running. A false result starts trust sync
    /// without committing this slot or staging another upgrade.
    pub(crate) fn poll(
        &self,
        now: Option<u64>,
        same_session: bool,
        desktop_running: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let (Some(now), Some(deadline)) = (now, self.deadline) else {
            return Some(false);
        };
        if !same_session {
            return Some(false);
        }
        if now < deadline {
            return None;
        }
        Some(desktop_running())
    }
}

#[test]
fn trial_needs_the_original_live_desktop_after_the_full_window() {
    let window = TrialWindow::new(Some(42));
    assert_eq!(window.poll(Some(30_041), true, || panic!()), None);
    assert_eq!(window.poll(Some(30_042), true, || true), Some(true));
    assert_eq!(window.poll(Some(30_043), true, || false), Some(false));
    assert_eq!(window.poll(Some(30_043), false, || panic!()), Some(false));
    assert_eq!(window.poll(None, true, || true), Some(false));
    for start in [None, Some(u64::MAX)] {
        assert_eq!(TrialWindow::new(start).poll(Some(u64::MAX), true, || true), Some(false));
    }
}
