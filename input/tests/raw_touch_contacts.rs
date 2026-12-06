use mochi_user_platform::{
    input::{RawTouchContact, TouchPhase},
    ipc,
};

#[allow(dead_code)]
#[path = "../src/raw_input.rs"]
mod raw_input;
#[path = "../src/touch_contacts.rs"]
mod touch_contacts;

fn contact(id: u32, phase: TouchPhase) -> RawTouchContact {
    RawTouchContact {
        id,
        phase,
        x: 15,
        y: u16::MAX,
    }
}

#[test]
fn only_a_verified_raw_endpoint_can_deliver_a_contact() {
    let source = contact(0, TouchPhase::Started);
    let raw = source.encode();
    assert_eq!(raw_input::decode(&raw, &Default::default()), None);
    let delivery = ipc::IpcObjectHandles {
        delivery_flags: ipc::IPC_DELIVERY_ENDPOINT_HANDLE,
        ..Default::default()
    };
    assert_eq!(
        raw_input::decode(&raw, &delivery),
        Some(raw_input::Packet::Touch(source))
    );
    let mut malformed = raw;
    malformed[1] = 0xff;
    assert_eq!(raw_input::decode(&malformed, &delivery), None);
    assert_eq!(raw_input::decode(&raw[..11], &delivery), None);
}

#[test]
fn distinct_devices_keep_independent_lifetimes_and_disconnect_cancels_touches() {
    let mut active = touch_contacts::TouchContacts::default();
    assert_eq!(active.update(9, contact(0, TouchPhase::Moved)), None);
    let first = active.update(1, contact(0, TouchPhase::Started)).unwrap();
    let second = active.update(2, contact(0, TouchPhase::Started)).unwrap();
    assert_ne!(first.id, second.id);
    assert_eq!(active.update(2, contact(0, TouchPhase::Started)), None);
    assert_eq!(
        active.update(1, contact(0, TouchPhase::Moved)).unwrap().id,
        first.id
    );
    let mut cancelled = Vec::new();
    active.cancel_dead_sources(|endpoint| endpoint == 2, |contact| cancelled.push(contact));
    assert_eq!(
        cancelled,
        [RawTouchContact {
            phase: TouchPhase::Cancelled,
            ..first
        }]
    );
    assert_eq!(active.update(1, contact(0, TouchPhase::Ended)), None);
    assert_eq!(
        active.update(2, contact(0, TouchPhase::Ended)).unwrap().id,
        second.id
    );
    assert_eq!(active.update(2, contact(0, TouchPhase::Ended)), None);
}
