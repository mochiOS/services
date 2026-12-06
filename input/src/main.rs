use std::fs;

use input::ime;
mod consent_input;
mod physical_input;
mod pointer_buttons;
use pointer_buttons::{PointerButtons, PointerSource};
mod raw_input;
mod touch_contacts;
use mochi_user_platform as platform;

const SETTINGS_PATH: &str = "/var/config/input/settings.conf";
fn poll_pointer() -> Result<Option<[i32; 4]>, ()> {
    use mochios_mdriver_protocol::control::{
        MDRIVER_CONTROL_READ_POINTER, MDRIVER_CONTROL_STATUS_END, MDRIVER_CONTROL_STATUS_OK,
    };
    let response = platform::device::control(
        "device.input",
        platform::device::DeviceControlRequest {
            operation: MDRIVER_CONTROL_READ_POINTER,
            ..Default::default()
        },
    );
    match response {
        Ok(response) if response.status == MDRIVER_CONTROL_STATUS_OK => {
            Ok(Some(response.values.map(|value| value as u32 as i32)))
        }
        Ok(response) if response.status == MDRIVER_CONTROL_STATUS_END => Ok(None),
        Ok(response) => {
            platform::logln!("input.service: mDriver input status={}", response.status);
            Err(())
        }
        Err(error) => {
            platform::logln!(
                "input.service: mDriver input unavailable errno={:?}",
                error.errno()
            );
            Err(())
        }
    }
}

#[derive(Clone, Copy)]
struct InputPreferences {
    mouse_speed: f32,
    natural_scrolling: bool,
}

impl InputPreferences {
    fn load() -> Self {
        let mut preferences = Self {
            mouse_speed: 1.0,
            natural_scrolling: true,
        };
        let Ok(text) = fs::read_to_string(SETTINGS_PATH) else {
            return preferences;
        };
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "mouse_speed" => {
                    if let Ok(value) = value.trim().parse::<f32>()
                        && value.is_finite()
                    {
                        preferences.mouse_speed = value.clamp(0.25, 3.0);
                    }
                }
                "natural_scrolling" => {
                    preferences.natural_scrolling = value.trim() == "true";
                }
                _ => {}
            }
        }
        preferences
    }

    fn pointer_delta(self, delta: i32) -> i32 {
        ((delta as f32) * self.mouse_speed).round() as i32
    }

    fn wheel_delta(self, delta: i32) -> i32 {
        if self.natural_scrolling {
            delta
        } else {
            -delta
        }
    }
}

fn decode_alpha(scancode: u8, shift: bool, caps: bool) -> Option<char> {
    let ch = match scancode {
        0x10 => 'q',
        0x11 => 'w',
        0x12 => 'e',
        0x13 => 'r',
        0x14 => 't',
        0x15 => 'y',
        0x16 => 'u',
        0x17 => 'i',
        0x18 => 'o',
        0x19 => 'p',
        0x1e => 'a',
        0x1f => 's',
        0x20 => 'd',
        0x21 => 'f',
        0x22 => 'g',
        0x23 => 'h',
        0x24 => 'j',
        0x25 => 'k',
        0x26 => 'l',
        0x2c => 'z',
        0x2d => 'x',
        0x2e => 'c',
        0x2f => 'v',
        0x30 => 'b',
        0x31 => 'n',
        0x32 => 'm',
        _ => return None,
    };
    Some(if shift ^ caps {
        ch.to_ascii_uppercase()
    } else {
        ch
    })
}

fn decode_symbol(scancode: u8, shift: bool) -> Option<char> {
    Some(match (scancode, shift) {
        (0x02, false) => '1',
        (0x03, false) => '2',
        (0x04, false) => '3',
        (0x05, false) => '4',
        (0x06, false) => '5',
        (0x07, false) => '6',
        (0x08, false) => '7',
        (0x09, false) => '8',
        (0x0a, false) => '9',
        (0x0b, false) => '0',
        (0x02, true) => '!',
        (0x03, true) => '@',
        (0x04, true) => '#',
        (0x05, true) => '$',
        (0x06, true) => '%',
        (0x07, true) => '^',
        (0x08, true) => '&',
        (0x09, true) => '*',
        (0x0a, true) => '(',
        (0x0b, true) => ')',
        (0x0c, false) => '-',
        (0x0c, true) => '_',
        (0x0d, false) => '=',
        (0x0d, true) => '+',
        (0x1a, false) => '[',
        (0x1a, true) => '{',
        (0x1b, false) => ']',
        (0x1b, true) => '}',
        (0x27, false) => ';',
        (0x27, true) => ':',
        (0x28, false) => '\'',
        (0x28, true) => '"',
        (0x29, false) => '`',
        (0x29, true) => '~',
        (0x2b, false) => '\\',
        (0x2b, true) => '|',
        (0x33, false) => ',',
        (0x33, true) => '<',
        (0x34, false) => '.',
        (0x34, true) => '>',
        (0x35, false) => '/',
        (0x35, true) => '?',
        (0x39, _) => ' ',
        _ => return None,
    })
}

mod keymap;
use keymap::keycode_for_scancode;

#[derive(Clone, Copy, Default)]
struct KeyboardState {
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps_lock: bool,
    extended_prefix: bool,
}

impl KeyboardState {
    fn modifiers(self) -> u32 {
        let mut out = 0u32;
        if self.shift {
            out |= platform::input::MOD_SHIFT;
        }
        if self.ctrl {
            out |= platform::input::MOD_CTRL;
        }
        if self.alt {
            out |= platform::input::MOD_ALT;
        }
        if self.caps_lock {
            out |= platform::input::MOD_CAPS_LOCK;
        }
        out
    }
}

#[derive(Default)]
struct MouseState {
    buttons: PointerButtons,
    absolute_x: u16,
    absolute_y: u16,
    has_absolute: bool,
}

const INPUT_EVENT_SIZE: usize = core::mem::size_of::<platform::input::InputEvent>();
const MAX_SUBSCRIBERS: usize = 8;
const RELIABLE_SEND_RETRIES: usize = 256;

static mut INPUT_WAIT_BUF: [u8; ime::MAX_REQUEST_LEN] = [0; ime::MAX_REQUEST_LEN];

fn input_wait_buf() -> &'static mut [u8] {
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(INPUT_WAIT_BUF).cast::<u8>(),
            ime::MAX_REQUEST_LEN,
        )
    }
}

fn encode_input_event(
    kind: u16,
    flags: u16,
    keycode: u16,
    detail: u16,
    codepoint: u32,
    value_x: i32,
    value_y: i32,
    value_z: i32,
    modifiers: u32,
) -> [u8; INPUT_EVENT_SIZE] {
    let mut out = [0u8; INPUT_EVENT_SIZE];
    out[0..2].copy_from_slice(&kind.to_le_bytes());
    out[2..4].copy_from_slice(&flags.to_le_bytes());
    out[4..6].copy_from_slice(&keycode.to_le_bytes());
    out[6..8].copy_from_slice(&detail.to_le_bytes());
    out[8..12].copy_from_slice(&codepoint.to_le_bytes());
    out[12..16].copy_from_slice(&value_x.to_le_bytes());
    out[16..20].copy_from_slice(&value_y.to_le_bytes());
    out[20..24].copy_from_slice(&value_z.to_le_bytes());
    out[24..28].copy_from_slice(&modifiers.to_le_bytes());
    out
}

fn publish_touch(subscribers: &[u64; MAX_SUBSCRIBERS], contact: platform::input::RawTouchContact) {
    let bytes = encode_input_event(
        platform::input::EVENT_KIND_TOUCH_CONTACT,
        0,
        0,
        contact.phase as u16,
        contact.id,
        i32::from(contact.x),
        i32::from(contact.y),
        0,
        0,
    );
    send_event_reliably(subscribers, &bytes);
}

fn send_event(subscribers: &[u64; MAX_SUBSCRIBERS], bytes: &[u8]) {
    for subscriber in subscribers
        .iter()
        .copied()
        .filter(|subscriber| subscriber_permits(*subscriber, bytes))
    {
        let _ = platform::ipc::send(subscriber, bytes);
    }
}

fn send_event_reliably(subscribers: &[u64; MAX_SUBSCRIBERS], bytes: &[u8]) {
    for subscriber in subscribers
        .iter()
        .copied()
        .filter(|subscriber| subscriber_permits(*subscriber, bytes))
    {
        for _ in 0..RELIABLE_SEND_RETRIES {
            match platform::ipc::send(subscriber, bytes) {
                Ok(_) => break,
                Err(error)
                    if error.native_error() == Some(mochi_user_syscall::NativeError::NotReady) =>
                {
                    platform::thread::yield_now();
                }
                Err(_) => break,
            }
        }
    }
}

fn sign_extend_mouse_delta(delta: u8, sign: bool) -> i32 {
    if sign {
        i32::from(delta) - 256
    } else {
        i32::from(delta)
    }
}

fn decode_mouse_wheel(byte: u8) -> i32 {
    i32::from((byte << 4) as i8 >> 4)
}

fn process_mouse_packet(
    packet: &[u8],
    source: PointerSource,
    state: &mut MouseState,
    subscribers: &[u64; MAX_SUBSCRIBERS],
    preferences: InputPreferences,
) {
    if packet.len() < 3 {
        return;
    }
    let b0 = packet[0];
    if (b0 & 0x08) == 0 || (b0 & 0xc0) != 0 {
        return;
    }

    process_relative_pointer(
        [
            sign_extend_mouse_delta(packet[1], (b0 & 0x10) != 0),
            -sign_extend_mouse_delta(packet[2], (b0 & 0x20) != 0),
            packet.get(3).copied().map(decode_mouse_wheel).unwrap_or(0),
            i32::from(b0 & 0x07),
        ],
        source,
        state,
        subscribers,
        preferences,
    );
}

#[cfg(test)]
mod pointer_tests {
    use super::*;

    #[test]
    fn relative_reports_preserve_buttons_and_large_signed_motion() {
        let mut mouse = MouseState::default();
        let preferences = InputPreferences {
            mouse_speed: 1.0,
            natural_scrolling: true,
        };
        process_relative_pointer(
            [-2048, 4096, -1, 5],
            PointerSource::MDriver,
            &mut mouse,
            &[0; MAX_SUBSCRIBERS],
            preferences,
        );
        assert_eq!(mouse.buttons.current(), 5);
        process_relative_pointer(
            [0, 0, 0, 0], PointerSource::MDriver, &mut mouse, &[0; MAX_SUBSCRIBERS], preferences,
        );
        assert_eq!(mouse.buttons.current(), 0);
        let event = encode_input_event(
            platform::input::EVENT_KIND_POINTER_MOVE,
            0,
            0,
            0,
            0,
            -2048,
            4096,
            0,
            0,
        );
        assert_eq!(i32::from_le_bytes(event[12..16].try_into().unwrap()), -2048);
        assert_eq!(i32::from_le_bytes(event[16..20].try_into().unwrap()), 4096);
    }

    #[test]
    fn legacy_mouse_packet_keeps_sign_and_wheel_conventions() {
        assert_eq!(sign_extend_mouse_delta(255, true), -1);
        assert_eq!(decode_mouse_wheel(15), -1);
        let mut mouse = MouseState::default();
        process_mouse_packet(
            &[9, 0, 0, 15],
            PointerSource::Driver(1),
            &mut mouse,
            &[0; MAX_SUBSCRIBERS],
            InputPreferences {
                mouse_speed: 1.0,
                natural_scrolling: true,
            },
        );
        assert_eq!(mouse.buttons.current(), 1);
    }
}

fn process_relative_pointer(
    [dx, dy, wheel, buttons]: [i32; 4],
    source: PointerSource,
    state: &mut MouseState,
    subscribers: &[u64; MAX_SUBSCRIBERS],
    preferences: InputPreferences,
) {
    use platform::input::*;
    let dx = preferences.pointer_delta(dx);
    let dy = preferences.pointer_delta(dy);
    if dx != 0 || dy != 0 {
        let event = encode_input_event(EVENT_KIND_POINTER_MOVE, 0, 0, 0, 0, dx, dy, 0, 0);
        send_event(subscribers, &event);
        // A relative move changes the seat position even if the next tablet
        // report repeats the last absolute coordinates.
        state.has_absolute = false;
    }

    send_pointer_wheel(wheel, subscribers, preferences);

    let (previous, current) = state.buttons.update(source, buttons as u8);
    send_pointer_button_changes(previous, current, subscribers);
}

fn send_pointer_wheel(
    wheel: i32,
    subscribers: &[u64; MAX_SUBSCRIBERS],
    preferences: InputPreferences,
) {
    use platform::input::EVENT_KIND_POINTER_WHEEL;

    if wheel != 0 {
        let event = encode_input_event(
            EVENT_KIND_POINTER_WHEEL,
            0,
            0,
            0,
            0,
            0,
            preferences.wheel_delta(wheel).saturating_mul(40),
            0,
            0,
        );
        send_event(subscribers, &event);
    }
}

fn send_pointer_button_changes(previous: u8, current: u8, subscribers: &[u64; MAX_SUBSCRIBERS]) {
    use platform::input::*;

    let changed = previous ^ current;
    if changed == 0 {
        return;
    }
    for (mask, button) in [
        (0x01, POINTER_BUTTON_LEFT),
        (0x02, POINTER_BUTTON_RIGHT),
        (0x04, POINTER_BUTTON_MIDDLE),
    ] {
        if (changed & mask) == 0 {
            continue;
        }
        let pressed = (current & mask) != 0;
        let event = encode_input_event(
            EVENT_KIND_POINTER_BUTTON,
            if pressed { FLAG_PRESS } else { FLAG_RELEASE },
            0,
            button,
            0,
            0,
            0,
            0,
            0,
        );
        send_event_reliably(subscribers, &event);
    }
}

fn process_absolute_pointer(
    packet: &[u8],
    source: PointerSource,
    state: &mut MouseState,
    subscribers: &[u64; MAX_SUBSCRIBERS],
) {
    use platform::input::*;

    if packet.len() < 6 {
        return;
    }

    let buttons = packet[0] & 0x07;
    let x = u16::from_le_bytes([packet[2], packet[3]]);
    let y = u16::from_le_bytes([packet[4], packet[5]]);

    if !state.has_absolute || state.absolute_x != x || state.absolute_y != y {
        let event = encode_input_event(
            EVENT_KIND_POINTER_ABSOLUTE,
            0,
            0,
            0,
            0,
            i32::from(x),
            i32::from(y),
            0,
            0,
        );
        send_event(subscribers, &event);
        state.absolute_x = x;
        state.absolute_y = y;
        state.has_absolute = true;
    }

    let (previous, current) = state.buttons.update(source, buttons);
    send_pointer_button_changes(previous, current, subscribers);
}

fn process_keyboard_byte(
    byte: u8,
    synthetic: bool,
    state: &mut KeyboardState,
    subscribers: &[u64; MAX_SUBSCRIBERS],
    input_method: &mut ime::InputMethod,
) {
    use platform::input::*;

    if byte == 0xe0 {
        state.extended_prefix = true;
        return;
    }

    let is_break = (byte & 0x80) != 0;
    let scancode = byte & 0x7f;
    let extended = state.extended_prefix;
    state.extended_prefix = false;

    let pressed_caps_lock = matches!((scancode, extended, is_break), (0x3a, false, false));
    if pressed_caps_lock {
        if state.shift {
            state.caps_lock = !state.caps_lock;
        } else {
            input_method.toggle();
        }
    }
    match (scancode, extended) {
        (0x2a | 0x36, false) => state.shift = !is_break,
        (0x1d, _) => state.ctrl = !is_break,
        (0x38, _) => state.alt = !is_break,
        _ => {}
    }

    let Some(keycode) = keycode_for_scancode(scancode, extended) else {
        return;
    };

    let mut codepoint = 0u32;

    if !is_break {
        if let Some(ch) = decode_alpha(scancode, state.shift, state.caps_lock)
            .or_else(|| decode_symbol(scancode, state.shift))
        {
            codepoint = ch as u32;
        }
    }

    let event = encode_input_event(
        EVENT_KIND_KEY,
        (if is_break { FLAG_RELEASE } else { FLAG_PRESS })
            | if synthetic { FLAG_SYNTHETIC } else { 0 },
        keycode,
        0,
        codepoint,
        0,
        0,
        0,
        state.modifiers(),
    );
    send_event_reliably(subscribers, &event);
}

fn has_global_input(endpoint: u64) -> bool {
    endpoint != 0
        && (platform::capability::check_thread(endpoint, "input.keyboard.global") == Ok(1)
            || platform::capability::check_thread(endpoint, "input.pointer.global") == Ok(1))
}

fn subscriber_permits(endpoint: u64, bytes: &[u8]) -> bool {
    let Some(kind) = bytes.get(..2) else {
        return false;
    };
    let capability = if u16::from_le_bytes([kind[0], kind[1]]) == platform::input::EVENT_KIND_KEY {
        "input.keyboard.global"
    } else {
        "input.pointer.global"
    };
    endpoint != 0 && platform::capability::check_thread(endpoint, capability) == Ok(1)
}

fn handle_subscribe_message(
    subscribers: &mut [u64; MAX_SUBSCRIBERS],
    sender: u64,
    buf: &[u8],
) -> u8 {
    if buf.len() != 16 || buf[4..8] != [0; 4] {
        return 22;
    }
    let opcode = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if opcode != platform::input::SUBSCRIBE_OPCODE {
        return 22;
    }
    let subscriber = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let owner = platform::ipc::endpoint_owner_process(sender)
        .ok()
        .filter(|id| *id != 0);
    if owner.is_none()
        || owner != platform::ipc::endpoint_owner_process(subscriber).ok()
        || !has_global_input(sender)
        || !has_global_input(subscriber)
    {
        return 13;
    }
    if subscribers.contains(&subscriber) {
        return 0;
    }
    if let Some(slot) = subscribers.iter_mut().find(|current| **current == 0) {
        *slot = subscriber;
        0
    } else {
        28
    }
}

fn main() {
    let _ = platform::logger::init_from_env();
    platform::logln!("input.service: start");

    let Some(ready_target) = platform::service_ready::take_bootstrap_target() else {
        platform::logln!("input.service: missing ready target");
        platform::process::exit(1);
    };

    let endpoint = match platform::ipc::create() {
        Ok(endpoint) => endpoint,
        Err(_) => {
            let _ = platform::service_ready::notify(ready_target, 1);
            platform::logln!("input.service: endpoint create failed");
            platform::process::exit(1);
        }
    };
    if endpoint == 0 {
        platform::logln!("input.service: missing endpoint");
        platform::process::exit(1);
    }

    let raw_endpoint = platform::ipc::create_handle().unwrap_or_else(|_| {
        let _ = platform::service_ready::notify(ready_target, 1);
        platform::process::exit(1)
    });

    let mut keyboard = KeyboardState::default();
    let mut input_method = ime::InputMethod::start_system_dictionary().unwrap_or_else(|error| {
        platform::logln!("input.service: IME worker creation failed: {}", error);
        ime::InputMethod::unavailable()
    });
    let mut hardware_input = true;
    let mut mouse = MouseState::default();
    let input_preferences = InputPreferences::load();
    let mut subscribers = [0u64; MAX_SUBSCRIBERS];
    let mut consent_input = consent_input::Authority::default();
    let mut contacts = touch_contacts::TouchContacts::default();
    // Native services log through their inherited logger endpoint, not the
    // debug-only fallback stdout/stderr descriptors. Logging must not panic.
    let _ = platform::logger::write_status_fmt(format_args!(
        "input.service: notifying READY\n"
    ));
    if platform::service_ready::notify(ready_target, 0).is_err() {
        platform::logln!("input.service: ready notification failed");
        platform::process::exit(1);
    }
    let _ = platform::logger::write_status_fmt(format_args!("input.service: READY sent\n"));

    loop {
        // Endpoint generations retire on exit/exec. Recheck authority again at
        // delivery so dropping a global grant cannot retain a subscription.
        for subscriber in &mut subscribers {
            if *subscriber != 0
                && (!platform::ipc::endpoint_alive(*subscriber) || !has_global_input(*subscriber))
            {
                *subscriber = 0;
            }
        }
        contacts.cancel_dead_sources(platform::ipc::endpoint_alive, |contact| {
            publish_touch(&subscribers, contact);
        });
        let (previous, current) = mouse.buttons.remove_dead_drivers(platform::ipc::endpoint_alive);
        if previous != current {
            send_pointer_button_changes(previous, current, &subscribers);
            consent_input.pointer(current);
        }
        let mut pointer_received = false;
        if hardware_input {
            match poll_pointer() {
                Ok(Some(report)) => {
                    process_relative_pointer(
                        report,
                        PointerSource::MDriver,
                        &mut mouse,
                        &subscribers,
                        input_preferences,
                    );
                    consent_input.pointer(mouse.buttons.current());
                    pointer_received = true;
                }
                Ok(None) => {}
                Err(()) => {
                    hardware_input = false;
                    let (previous, current) = mouse.buttons.update(PointerSource::MDriver, 0);
                    send_pointer_button_changes(previous, current, &subscribers);
                    consent_input.pointer(current);
                }
            }
        }
        let buf = input_wait_buf();
        buf.fill(0);
        let mut attached = platform::ipc::IpcObjectHandles::default();
        let message = if hardware_input {
            platform::ipc::try_wait_object_handles(buf, &mut attached)
        } else {
            platform::ipc::wait_object_handles(endpoint, buf, &mut attached)
        };
        let Ok(msg) = message else {
            if hardware_input && !pointer_received {
                let _ = platform::thread::sleep_milliseconds(8);
            } else {
                platform::thread::yield_now();
            }
            continue;
        };
        let sender = msg >> 32;
        let len = (msg & 0xffff_ffff) as usize;
        if len == 0 || len > buf.len() {
            raw_input::close_handles(&attached);
            let _ = platform::ipc::reply(sender, &[0]);
            continue;
        }

        if !attached.is_user_delivery() || attached.count != 0 {
            raw_input::close_handles(&attached);
            let _ = platform::ipc::reply(sender, &22u64.to_le_bytes());
            continue;
        }

        if len >= 4 && buf[..4] == platform::input::RAW_ENDPOINT_OPCODE.to_le_bytes() {
            let status = if buf[..len] != platform::input::RAW_ENDPOINT_REQUEST {
                22u64
            } else if platform::capability::check_thread(sender, "capabilities.manage") != Ok(1) {
                13
            } else {
                0
            };
            let mut reply = platform::ipc::IpcObjectHandles::default();
            if status == 0 {
                reply.count = 1;
                reply.handles[0] = platform::ipc::IpcObjectHandle {
                    handle: raw_endpoint,
                    reserved: 0,
                    rights: platform::handle::HANDLE_RIGHT_SEND
                        | platform::handle::HANDLE_RIGHT_DUPLICATE
                        | platform::handle::HANDLE_RIGHT_TRANSFER,
                };
            }
            let _ = platform::ipc::reply_object_handles(sender, &status.to_le_bytes(), &reply);
            continue;
        }

        if len >= 4
            && buf[..4] == platform::capability::input_authority::CONTROL_OPCODE.to_le_bytes()
        {
            let reply = consent_input.control(sender, &buf[..len]);
            if platform::ipc::reply(sender, &reply).is_err() {
                consent_input.reply_failed(sender);
            }
            continue;
        }

        if buf[..len] == platform::input::IME_WARMUP_REQUEST {
            let status =
                if platform::capability::check_thread(sender, "capabilities.manage") == Ok(1) {
                    input_method.warmup();
                    0u64
                } else {
                    platform::syscall::NativeError::AccessDenied.into_raw()
                };
            let _ = platform::ipc::reply(sender, &status.to_le_bytes());
            continue;
        }

        if ime::is_convert_request(&buf[..len]) {
            input_method.warmup();
            let response = input_method.handle(&buf[..len]);
            let _ = platform::ipc::reply(sender, &response);
            continue;
        }

        if ime::is_status_request(&buf[..len]) {
            let _ = platform::ipc::reply(sender, &input_method.state_response());
            continue;
        }

        if ime::is_toggle_request(&buf[..len]) {
            if has_global_input(sender)
                || platform::capability::check_thread(sender, "settings.write") == Ok(1)
            {
                input_method.toggle();
                let _ = platform::ipc::reply(sender, &input_method.state_response());
            } else {
                let _ = platform::ipc::reply(sender, &13u64.to_le_bytes());
            }
            continue;
        }

        if len >= 16
            && u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
                == platform::input::SUBSCRIBE_OPCODE
        {
            let status = handle_subscribe_message(&mut subscribers, sender, &buf[..len]);
            let _ = platform::ipc::reply(sender, &[status]);
            continue;
        }

        let Some(packet) = raw_input::decode(&buf[..len], &attached) else {
            let _ = platform::ipc::reply(sender, &13u64.to_le_bytes());
            continue;
        };
        match packet {
            raw_input::Packet::Keyboard { byte, synthetic } => {
                consent_input.keyboard(byte, synthetic);
                process_keyboard_byte(
                    byte,
                    synthetic,
                    &mut keyboard,
                    &subscribers,
                    &mut input_method,
                );
            }
            raw_input::Packet::Mouse(packet) => {
                process_mouse_packet(
                    &packet, PointerSource::Driver(sender), &mut mouse, &subscribers, input_preferences,
                );
                consent_input.pointer(mouse.buttons.current());
            }
            raw_input::Packet::Absolute(packet) => {
                process_absolute_pointer(&packet, PointerSource::Driver(sender), &mut mouse, &subscribers);
                consent_input.pointer(mouse.buttons.current());
            }
            raw_input::Packet::Touch(contact) => {
                if let Some(contact) = contacts.update(sender, contact) {
                    publish_touch(&subscribers, contact);
                }
            }
            raw_input::Packet::Wheel(ticks) => {
                send_pointer_wheel(i32::from(ticks), &subscribers, input_preferences);
            }
        }
        let _ = platform::ipc::reply(sender, &[0]);
    }
}
