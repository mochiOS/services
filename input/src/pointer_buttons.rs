//! Only the input source that asserted a button can release its contribution.
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum PointerSource {
    MDriver,
    Driver(u64),
}

#[derive(Default)]
pub(crate) struct PointerButtons {
    pressed: BTreeMap<PointerSource, u8>,
}

impl PointerButtons {
    pub(crate) fn current(&self) -> u8 {
        self.pressed.values().fold(0, |all, buttons| all | buttons)
    }

    pub(crate) fn update(&mut self, source: PointerSource, buttons: u8) -> (u8, u8) {
        let previous = self.current();
        let buttons = buttons & 7;
        if buttons == 0 {
            self.pressed.remove(&source);
        } else {
            self.pressed.insert(source, buttons);
        }
        (previous, self.current())
    }

    pub(crate) fn remove_dead_drivers(&mut self, is_alive: impl Fn(u64) -> bool) -> (u8, u8) {
        let previous = self.current();
        self.pressed.retain(|source, _| match source {
            PointerSource::MDriver => true,
            PointerSource::Driver(endpoint) => is_alive(*endpoint),
        });
        (previous, self.current())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_a_second_device_does_not_release_the_tablet_button() {
        let mut buttons = PointerButtons::default();
        let tablet = PointerSource::Driver(7);
        assert_eq!(buttons.update(tablet, 1), (0, 1));
        assert_eq!(buttons.update(PointerSource::MDriver, 0), (1, 1));
        assert_eq!(buttons.update(PointerSource::Driver(8), 0), (1, 1));
        assert_eq!(buttons.update(tablet, 0), (1, 0));
    }

    #[test]
    fn a_seat_button_stays_pressed_until_every_holding_device_releases() {
        let mut buttons = PointerButtons::default();
        assert_eq!(buttons.update(PointerSource::MDriver, 3), (0, 3));
        assert_eq!(buttons.update(PointerSource::Driver(7), 5), (3, 7));
        assert_eq!(buttons.update(PointerSource::MDriver, 0), (7, 5));
        assert_eq!(buttons.update(PointerSource::Driver(7), 0), (5, 0));
    }

    #[test]
    fn retiring_a_driver_only_removes_its_pressed_buttons() {
        let mut buttons = PointerButtons::default();
        buttons.update(PointerSource::MDriver, 2);
        buttons.update(PointerSource::Driver(7), 3);
        buttons.update(PointerSource::Driver(8), 4);
        assert_eq!(
            buttons.remove_dead_drivers(|endpoint| endpoint == 8),
            (7, 6)
        );
        assert_eq!(buttons.remove_dead_drivers(|_| false), (6, 2));
        assert_eq!(buttons.update(PointerSource::MDriver, 0), (2, 0));
    }
}
