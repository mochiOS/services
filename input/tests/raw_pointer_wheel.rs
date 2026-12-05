use mochi_user_platform::{input, ipc};

#[allow(dead_code)]
#[path = "../src/raw_input.rs"]
mod raw_input;

fn authorized_delivery() -> ipc::IpcObjectHandles {
    ipc::IpcObjectHandles {
        delivery_flags: ipc::IPC_DELIVERY_ENDPOINT_HANDLE,
        ..Default::default()
    }
}

#[test]
fn signed_wheel_ticks_round_trip_independently_of_position_and_buttons() {
    let delivery = authorized_delivery();
    for ticks in [i16::MIN, -128, -1, 0, 1, 128, i16::MAX] {
        assert_eq!(
            raw_input::decode(&input::raw_pointer_wheel(ticks), &delivery),
            Some(raw_input::Packet::Wheel(ticks)),
        );
    }
    let position = [input::RAW_KIND_POINTER_ABSOLUTE, 0, 0, 0, 1, 0, 10, 0, 20, 0, 0, 0];
    assert_eq!(
        raw_input::decode(&position, &delivery),
        Some(raw_input::Packet::Absolute([1, 0, 10, 0, 20, 0, 0, 0])),
    );
}

#[test]
fn scroll_does_not_bypass_raw_endpoint_authority_or_packet_validation() {
    let wheel = input::raw_pointer_wheel(1);
    assert_eq!(raw_input::decode(&wheel, &Default::default()), None);
    let unexpected_attachment = ipc::IpcObjectHandles {
        count: 1,
        ..authorized_delivery()
    };
    assert_eq!(raw_input::decode(&wheel, &unexpected_attachment), None);
    let authorized = authorized_delivery();
    for byte in [1, 2, 3, 6, 7] {
        let mut malformed = wheel;
        malformed[byte] = 1;
        assert_eq!(raw_input::decode(&malformed, &authorized), None);
    }
    assert_eq!(raw_input::decode(&wheel[..7], &authorized), None);
}
