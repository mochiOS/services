//! Per-window deadlines for the synchronous Linux display transport.
//! Input can wake an idle window, but never forces a query per pointer event.
const INTERACTIVE_MS: u64 = 16;
const IDLE_MS: u64 = 200;
const RESPONSE_WINDOW_MS: u64 = 100;

#[derive(Default)]
pub(crate) struct FrameClock {
    next: u64,
    earliest: u64,
    responsive_until: u64,
}

impl FrameClock {
    pub(crate) fn input(&mut self, now: u64) {
        self.responsive_until = now.saturating_add(RESPONSE_WINDOW_MS);
        self.next = self.earliest;
    }

    /// Reserve a query before IPC. A failed request falls back to idle cadence.
    pub(crate) fn begin(&mut self, now: u64) -> bool {
        if now < self.next {
            return false;
        }
        self.earliest = now.saturating_add(INTERACTIVE_MS);
        self.next = now.saturating_add(IDLE_MS);
        true
    }

    pub(crate) fn observed(&mut self, now: u64, changed: bool) {
        if changed || now < self.responsive_until {
            self.next = self.earliest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_window_keeps_idle_rate() {
        let mut clock = FrameClock::default();
        assert!(clock.begin(0));
        clock.observed(0, false);
        assert!(!clock.begin(199));
        assert!(clock.begin(200));
    }

    #[test]
    fn motion_bursts_wake_only_the_target_and_do_not_starve_frames() {
        let mut clock = FrameClock::default();
        let mut other = FrameClock::default();
        assert!(clock.begin(0) && other.begin(0));
        for ms in 1..=64 {
            clock.input(ms);
            assert_eq!(clock.begin(ms), ms % 16 == 0);
            assert!(!other.begin(ms));
        }
    }

    #[test]
    fn delayed_response_and_animation_remain_responsive_then_back_off() {
        let mut clock = FrameClock::default();
        assert!(clock.begin(0));
        clock.input(61);
        for ms in [61, 77, 93, 109, 125, 141, 157, 173] {
            assert!(clock.begin(ms));
            clock.observed(ms, ms >= 157);
        }
        assert!(clock.begin(189));
        clock.observed(189, false);
        assert!(!clock.begin(205));
        assert!(clock.begin(389));
    }

    #[test]
    fn failed_query_does_not_spin() {
        let mut clock = FrameClock::default();
        assert!(clock.begin(3));
        assert!(!clock.begin(202));
        assert!(clock.begin(203));
        clock.input(204);
        assert!(!clock.begin(204));
    }
}
