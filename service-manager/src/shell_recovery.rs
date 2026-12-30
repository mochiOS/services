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
    start: Option<u64>,
    span: Option<(u64, u64)>,
}

const FIRST_MS: u64 = 15_000;
const OBSERVE_MS: u64 = 30_000;
const MAX_REFRESH_GAP_MS: u64 = 6_000;
const FRESH_MS: u64 = 2_000;

impl TrialWindow {
    pub(crate) fn new(start: Option<u64>) -> Self {
        Self { start, span: None }
    }

    pub(crate) fn record_progress(&mut self, completed: u64, received: u64) {
        // Count UI work, not time spent in the manager's mailbox.
        if !received.checked_sub(completed).is_some_and(|age| age <= FRESH_MS) {
            return;
        }
        match self.span {
            None if self.start.is_some_and(|start| completed >= start && completed - start <= FIRST_MS) => {
                self.span = Some((completed, completed));
            }
            Some((first, last)) if completed > last && completed - last <= MAX_REFRESH_GAP_MS => {
                self.span = Some((first, completed));
            }
            _ => {}
        }
    }

    /// None keeps supervision running. A false result starts trust sync
    /// without committing this slot or staging another upgrade.
    pub(crate) fn poll(
        &self,
        now: Option<u64>,
        same_session: bool,
        desktop_running: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let (Some(now), Some(start)) = (now, self.start) else {
            return Some(false);
        };
        if !same_session {
            return Some(false);
        }
        let Some((first, last)) = self.span else {
            let Some(deadline) = start.checked_add(FIRST_MS + FRESH_MS) else { return Some(false) };
            return (now > deadline).then_some(false);
        };
        let Some(age) = now.checked_sub(last) else { return Some(false) };
        // A timely refresh may still be queued when supervision runs.
        if age > MAX_REFRESH_GAP_MS + FRESH_MS {
            return Some(false);
        }
        if last - first < OBSERVE_MS || age > FRESH_MS {
            return None;
        }
        Some(desktop_running())
    }
}

#[test]
fn trial_needs_the_original_live_desktop_after_the_full_window() {
    let mut window = TrialWindow::new(Some(42));
    for n in 0..30 {
        let t = 1_042 + n * 1_000;
        window.record_progress(t, t);
        assert_eq!(window.poll(Some(t), true, || panic!()), None);
    }
    window.record_progress(31_042, 31_042);
    assert_eq!(window.poll(Some(31_042), true, || true), Some(true));
    assert_eq!(window.poll(Some(31_043), true, || false), Some(false));
    assert_eq!(window.poll(Some(31_043), false, || panic!()), Some(false));
    assert_eq!(window.poll(None, true, || true), Some(false));
    for start in [None, Some(u64::MAX)] {
        assert_eq!(TrialWindow::new(start).poll(Some(u64::MAX), true, || true), Some(false));
    }
}

#[test]
fn live_process_without_fresh_event_loop_progress_cannot_confirm() {
    let mut window = TrialWindow::new(Some(0));
    window.record_progress(1_000, 4_000);
    window.record_progress(5_000, 4_000);
    assert_eq!(window.poll(Some(17_001), true, || true), Some(false));
    window.record_progress(30_000, 30_000);
    assert_eq!(window.poll(Some(30_001), true, || true), Some(false));

    let mut stalled = TrialWindow::new(Some(0));
    stalled.record_progress(1_000, 1_000);
    stalled.record_progress(7_000, 7_000);
    assert_eq!(stalled.poll(Some(13_000), true, || true), None);
    stalled.record_progress(13_001, 13_001);
    stalled.record_progress(31_000, 31_000);
    assert_eq!(stalled.poll(Some(31_000), true, || true), Some(false));
}

#[test]
fn progress_events_are_distinct_from_session_commands() {
    use mochi_user_platform::session_control::*;
    let event = desktop_progress(17, 40_001);
    assert_eq!(decode_desktop_progress(&event), Ok((17, 40_001)));
    assert!(decode_request(&event).is_err());
    assert!(decode_response(&event).is_err());
    assert!(decode_desktop_progress(&event[..16]).is_err());
    assert!(decode_desktop_progress(&desktop_progress(0, 10)).is_err());
    let reply = encode_response(Response { action: Action::Lock, session_id: 17, status: 0 });
    assert!(decode_desktop_progress(&reply).is_err());
}

#[test]
fn trial_measures_work_after_start_and_allows_bounded_delivery_delay() {
    let mut window = TrialWindow::new(Some(100));
    window.record_progress(99, 101);
    assert!(window.span.is_none());
    assert_eq!(window.poll(Some(17_100), true, || panic!()), None);
    window.record_progress(15_100, 17_100);
    for n in 1..=5 {
        let t = 15_100 + n * 6_000;
        assert_eq!(window.poll(Some(t + 2_000), true, || panic!()), None);
        window.record_progress(t, t + 2_000);
    }
    assert_eq!(window.poll(Some(47_100), true, || true), Some(true));
}
