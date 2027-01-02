//! Linux 由来の入力。通常操作だけを扱い、承認用の情報は受け取らない。

pub(crate) fn pointer(device: u32, values: [u64; 4]) -> Result<[i32; 4], ()> {
    let [dx, dy, wheel, buttons] = values;
    if device != 0 || buttons > 7 {
        return Err(());
    }

    // Linux は符号付きの移動量を u32 に変換し、上位 32 ビットをゼロにする。
    let delta = |value| u32::try_from(value).map(|bits| bits as i32).map_err(|_| ());
    Ok([delta(dx)?, delta(dy)?, delta(wheel)?, buttons as i32])
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Event {
    Pointer([i32; 4]),
    Key(Key),
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    pub scan: u8,
    pub extended: bool,
    pub released: bool,
}

// Linux の EV_KEY 番号を既存のキー配列に対応付ける。
// プレフィックスや修飾状態を VM から直接受け取らない。
fn scancode(code: u8) -> Option<(u8, bool)> {
    let extended = match code {
        1..=54 | 56..=68 | 87 | 88 => return Some((code, false)),
        97 => 0x1d,
        100 => 0x38,
        102 => 0x47,
        103 => 0x48,
        104 => 0x49,
        105 => 0x4b,
        106 => 0x4d,
        107 => 0x4f,
        108 => 0x50,
        109 => 0x51,
        110 => 0x52,
        111 => 0x53,
        _ => return None,
    };
    Some((extended, true))
}

#[derive(Default)]
pub(crate) struct Keys(u128);

impl Keys {
    pub fn decode(&mut self, values: [u64; 4]) -> Result<Option<Event>, ()> {
        const LOW: u64 = u32::MAX as u64;
        match values {
            [1, xy, wheel_buttons, 0] => {
                let report = [xy & LOW, xy >> 32, wheel_buttons & LOW, wheel_buttons >> 32];
                pointer(0, report).map(|data| Some(Event::Pointer(data)))
            }
            [2, key, 0, 0] if (1..=127).contains(&(key & LOW)) && key >> 32 <= 2 => {
                Ok(self.update(key as u8, (key >> 32) as u8).map(Event::Key))
            }
            _ => Err(()),
        }
    }

    fn update(&mut self, code: u8, value: u8) -> Option<Key> {
        let (scan, extended) = scancode(code)?;
        let bit = 1u128 << code;
        match (self.0 & bit != 0, value) {
            (false, 1) => self.0 |= bit,
            (true, 0) => self.0 &= !bit,
            (true, 2) if !matches!(code, 29 | 42 | 54 | 56 | 58 | 97 | 100) => {}
            _ => return None,
        }
        Some(Key {
            scan,
            extended,
            released: value == 0,
        })
    }

    pub fn modifiers(&self) -> (bool, bool, bool) {
        let held = |code: u8| self.0 & (1u128 << code) != 0;
        (
            held(42) || held(54),
            held(29) || held(97),
            held(56) || held(100),
        )
    }

    pub fn release_next(&mut self) -> Option<Key> {
        if self.0 == 0 {
            return None;
        }
        self.update(self.0.trailing_zeros() as u8, 0)
    }
}

// 通常入力の疎通確認。キー番号、座標、受信時刻は保存しない。
#[derive(Default)]
pub(crate) struct Reception {
    key_pair: bool,
    moved: bool,
    clicked: bool,
    buttons: i32,
}

impl Reception {
    fn complete(&self) -> bool {
        self.key_pair && self.moved && self.clicked
    }

    pub(crate) fn observe(&mut self, event: &Event) -> bool {
        if self.complete() {
            return false;
        }

        match *event {
            // Keys が押下済みのキーの解放だけを返す。欠落時の補完は数えない。
            Event::Key(key) => self.key_pair |= key.released,
            Event::Pointer([dx, dy, _, buttons]) => {
                self.moved |= dx != 0 || dy != 0;
                self.clicked |= self.buttons & !buttons != 0;
                self.buttons = buttons;
            }
            Event::Lost => *self = Self::default(),
        }
        self.complete()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reception_requires_live_key_and_button_releases_and_motion_only_once() {
        let mut keys = Keys::default();
        let mut reception = Reception::default();
        let press = [2, (1 << 32) | 30, 0, 0];
        let release = [2, 30, 0, 0];
        let down = [1, 0, 1 << 32, 0];
        let up = [1, 0, 0, 0];
        let motion = [1, 1, 0, 0];

        assert_eq!(keys.decode(release), Ok(None));
        for record in [down, press, motion] {
            assert!(!reception.observe(&keys.decode(record).unwrap().unwrap()));
        }
        assert!(!reception.observe(&Event::Lost));
        assert!(keys.release_next().unwrap().released);

        for record in [up, press, release, motion, down] {
            assert!(!reception.observe(&keys.decode(record).unwrap().unwrap()));
        }
        assert!(reception.observe(&keys.decode(up).unwrap().unwrap()));
        assert!(!reception.observe(&Event::Lost));
        for record in [press, release, down, up, motion] {
            assert!(!reception.observe(&keys.decode(record).unwrap().unwrap()));
        }
    }

    #[test]
    fn accepts_linux_signed_deltas_and_all_three_buttons() {
        let values = [0xffff_ffff, 0x7fff_ffff, 0x8000_0000, 7];
        assert_eq!(pointer(0, values), Ok([-1, i32::MAX, i32::MIN, 7]));
    }

    #[test]
    fn rejects_unknown_devices_and_noncanonical_values_before_narrowing() {
        assert!(pointer(1, [0; 4]).is_err());
        assert!(pointer(0, [0, 0, 0, 9]).is_err());
        for index in 0..4 {
            let mut values = [0, 0, 0, 1];
            values[index] |= 1 << 32;
            assert!(pointer(0, values).is_err());
        }
    }

    #[test]
    fn decodes_packed_pointer_without_losing_signed_values() {
        let mut keys = Keys::default();
        let event = keys.decode([1, 0xffff_ffff_0000_0001, 0x7_8000_0000, 0]);
        assert_eq!(event, Ok(Some(Event::Pointer([1, -1, i32::MIN, 7]))));
        assert!(keys.decode([1, 0, 8 << 32, 0]).is_err());
        assert!(keys.decode([1, 0, 0, 1]).is_err());
    }

    #[test]
    fn malformed_keys_cannot_alias_valid_keys_or_change_modifiers() {
        let mut keys = Keys::default();
        for values in [
            [2, 0, 0, 0],
            [2, (1 << 32) | 298, 0, 0],
            [2, (3 << 32) | 42, 0, 0],
            [2, (1 << 32) | 42, 1, 0],
            [2, (1 << 32) | 42, 0, 1],
            [3, (1 << 32) | 42, 0, 0],
        ] {
            assert!(keys.decode(values).is_err());
        }
        assert_eq!(keys.modifiers(), (false, false, false));
        assert_eq!(keys.release_next(), None);
    }

    #[test]
    fn repeat_requires_a_live_press_and_never_toggles_caps_lock() {
        let mut keys = Keys::default();
        let press = [2, (1 << 32) | 103, 0, 0];
        let repeat = [2, (2 << 32) | 103, 0, 0];
        let up = Some(Event::Key(Key {
            scan: 0x48,
            extended: true,
            released: false,
        }));
        assert_eq!(keys.decode(repeat), Ok(None));
        assert_eq!(keys.decode(press).unwrap(), up);
        assert_eq!(keys.decode(press), Ok(None));
        assert_eq!(keys.decode(repeat).unwrap(), up);
        assert!(keys.decode([2, (1 << 32) | 58, 0, 0]).unwrap().is_some());
        assert_eq!(keys.decode([2, (2 << 32) | 58, 0, 0]), Ok(None));
    }

    #[test]
    fn loss_releases_both_sides_without_reviving_old_repeats() {
        let mut keys = Keys::default();
        for code in [42, 54, 97, 100, 30] {
            assert!(keys.decode([2, (1 << 32) | code, 0, 0]).unwrap().is_some());
        }
        assert!(keys.decode([2, 54, 0, 0]).unwrap().is_some());
        assert_eq!(keys.modifiers(), (true, true, true));
        let mut count = 0;
        while let Some(key) = keys.release_next() {
            assert!(key.released);
            count += 1;
        }
        assert_eq!(count, 4);
        assert_eq!(keys.modifiers(), (false, false, false));
        assert_eq!(keys.decode([2, (2 << 32) | 30, 0, 0]), Ok(None));
    }
}
