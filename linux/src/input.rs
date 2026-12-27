pub(crate) const fn x11_keycode(key: u16) -> Option<u8> {
    Some(match key {
        1 => 9,
        2 => 22,
        3 => 23,
        4 => 36,
        5 => 65,
        6 => 50,
        7 => 62,
        8 => 37,
        9 => 105,
        10 => 64,
        11 => 108,
        12 => 66,
        32 => 38,
        33 => 56,
        34 => 54,
        35 => 40,
        36 => 26,
        37 => 41,
        38 => 42,
        39 => 43,
        40 => 31,
        41 => 44,
        42 => 45,
        43 => 46,
        44 => 58,
        45 => 57,
        46 => 32,
        47 => 33,
        48 => 24,
        49 => 27,
        50 => 39,
        51 => 28,
        52 => 30,
        53 => 55,
        54 => 25,
        55 => 53,
        56 => 29,
        57 => 52,
        58 => 19,
        59 => 10,
        60 => 11,
        61 => 12,
        62 => 13,
        63 => 14,
        64 => 15,
        65 => 16,
        66 => 17,
        67 => 18,
        68 => 20,
        69 => 21,
        70 => 34,
        71 => 35,
        72 => 47,
        73 => 48,
        74 => 49,
        75 => 51,
        76 => 59,
        77 => 60,
        78 => 61,
        79 => 119,
        80 => 110,
        81 => 115,
        82 => 113,
        83 => 114,
        84 => 111,
        85 => 116,
        86 => 112,
        87 => 117,
        _ => return None,
    })
}

pub(crate) const EVENT_POINTER_BUTTON: u32 = 5;

// The compositor appends a press serial to button events. Linux clients only
// consume the original fields and never use that serial for a window grab.
pub(crate) fn surface_event(bytes: &[u8]) -> Option<&[u8; 24]> {
    let prefix: &[u8; 24] = bytes.first_chunk()?;
    match bytes.len() {
        24 => Some(prefix),
        32 if prefix[..4] == EVENT_POINTER_BUTTON.to_le_bytes() => Some(prefix),
        _ => None,
    }
}

pub(crate) fn button_event(detail: u32) -> Option<(u8, i32)> {
    let button = match u8::try_from(detail & 0xffff).ok()? {
        0 => return None,
        2 => 3,
        3 => 2,
        other => other,
    };
    match (detail >> 16) & 3 {
        1 => Some((button, 1)),
        2 => Some((button, 0)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_serial_preserves_legacy_fields_and_surface_identity() {
        let mut wire = [0u8; 32];
        wire[..4].copy_from_slice(&5u32.to_le_bytes());
        wire[4..8].copy_from_slice(&(-3i32).to_le_bytes());
        wire[12..16].copy_from_slice(&0x10002u32.to_le_bytes());
        wire[16..24].copy_from_slice(&123u64.to_le_bytes());
        wire[24..].copy_from_slice(&456u64.to_le_bytes());
        assert_eq!(surface_event(&wire).unwrap().as_slice(), &wire[..24]);
        assert_eq!(surface_event(&wire), surface_event(&wire[..24]));
        for size in [0, 23, 25, 31] {
            assert!(surface_event(&wire[..size]).is_none());
        }
        wire[0] = 6;
        assert!(surface_event(&wire).is_none());
        assert!(surface_event(&wire[..24]).is_some());
    }

    #[test]
    fn maps_x11_button_edges_without_truncating_button_ids() {
        for (source, target) in [(1, 1), (2, 3), (3, 2)] {
            assert_eq!(button_event(0x10000 | source), Some((target, 1)));
            assert_eq!(button_event(0x20000 | source), Some((target, 0)));
        }
        for invalid in [0, 1, 0x10000, 0x10101, 0x30001] {
            assert_eq!(button_event(invalid), None);
        }
    }

    #[test]
    fn maps_letters_digits_modifiers_and_navigation_to_xorg_keycodes() {
        assert_eq!(x11_keycode(32), Some(38));
        assert_eq!(x11_keycode(57), Some(52));
        assert_eq!(x11_keycode(59), Some(10));
        assert_eq!(x11_keycode(58), Some(19));
        assert_eq!(x11_keycode(6), Some(50));
        assert_eq!(x11_keycode(9), Some(105));
        assert_eq!(x11_keycode(82), Some(113));
        assert_eq!(x11_keycode(87), Some(117));
    }

    #[test]
    fn rejects_unknown_keycodes() {
        assert_eq!(x11_keycode(0), None);
        assert_eq!(x11_keycode(u16::MAX), None);
    }
}
