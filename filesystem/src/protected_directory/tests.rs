use super::*;

fn reply(payload: &[u8]) -> Vec<u8> {
    let mut result = header(5, payload.len(), 1).to_vec();
    result.extend_from_slice(payload);
    result
}

// IPM の system_port_full_epoch と同じ要求と応答を使う。
#[test]
fn system_port_full_epoch() {
    let frame = [
        0x45, 0x41, 0x30, 0x31, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x4a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x8a, 0x82, 0x0b, 0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x00, 0x77, 0x3a, 0x3a, 0x65, 0x61, 0x3a, 0x3a, 0x63, 0x6f, 0x72,
        0x65, 0x3a, 0x3a, 0x66, 0x69, 0x6c, 0x65, 0x5f, 0x63, 0x72, 0x65, 0x61,
        0x74, 0x65, 0x01, 0x82, 0x01, 0x01, 0x82, 0x08, 0x1b, 0xfe, 0xdc, 0xba,
        0x98, 0x76, 0x54, 0x32, 0x10, 0xf6, 0x82, 0x11, 0x01, 0x83, 0x82, 0x03,
        0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x61, 0x61, 0x82,
        0x01, 0x01,
    ];
    let receipt = [
        0x45, 0x41, 0x30, 0x31, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x83, 0x00, 0x01, 0x86, 0x82, 0x0b, 0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76,
        0x54, 0x32, 0x10, 0x01, 0x02, 0x01, 0x00, 0xf6,
    ];

    let request = Request::encode(0xfedc_ba98_7654_3210, Change::Create, 3, "a", 1).unwrap();
    let mut encoded = vec![0; HEADER + request.payload.len()];
    request.write_frame(&mut encoded, 1);
    assert_eq!(encoded, frame);
    assert_eq!(request.outcome(1, &receipt), Outcome::Committed);
    let old = Request::encode(0x10, Change::Create, 3, "a", 1).unwrap();
    assert_eq!(old.outcome(1, &receipt), Outcome::Unknown);
}

#[test]
fn create_and_unlink_match_the_system_port() {
    for (action, operation, right, args) in [
        (Change::Create, "file_create", 8, 0x83),
        (Change::Unlink, "file_unlink", 9, 0x82),
    ] {
        let mut body = vec![0x8a, 0x82, 11, 7, 1, 0, 0x77];
        body.extend_from_slice(b"::ea::core::");
        body.extend_from_slice(operation.as_bytes());
        body.extend_from_slice(&[
            1, 0x82, 1, 1, 0x82, right, 7, 0xf6, 0x82, 17, 1, args, 0x82, 3, 7, 0x61, b'a',
        ]);
        if action == Change::Create {
            body.extend_from_slice(&[0x82, 1, 1]);
        }

        let request = Request::encode(7, action, 3, "a", 1).unwrap();
        let mut encoded = vec![0; HEADER + request.payload.len()];
        request.write_frame(&mut encoded, 1);
        assert_eq!(&encoded[..12], &[69, 65, 48, 49, 1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&encoded[12..16], &(body.len() as u32).to_le_bytes());
        assert_eq!(&encoded[16..24], &1u64.to_le_bytes());
        assert_eq!(&encoded[24..], body);
    }
}

#[test]
fn a_retry_keeps_the_request_key_but_requires_its_own_reply() {
    let request = Request::encode(7, Change::Create, 3, "a", 1).unwrap();
    let mut first = vec![0; HEADER + request.payload.len()];
    let mut retry = first.clone();
    request.write_frame(&mut first, 1);
    request.write_frame(&mut retry, 2);
    assert_eq!(first[HEADER..], retry[HEADER..]);
    assert_ne!(first[..HEADER], retry[..HEADER]);

    let mut receipt = reply(&[0x83, 0, 1, 0x86, 0x82, 11, 7, 1, 2, 1, 0, 0xf6]);
    assert_eq!(request.outcome(2, &receipt), Outcome::Unknown);
    receipt[16..24].copy_from_slice(&2u64.to_le_bytes());
    assert_eq!(request.outcome(2, &receipt), Outcome::Committed);
    receipt[HEADER + 7] = 2;
    assert_eq!(request.outcome(2, &receipt), Outcome::Unknown);
}

#[test]
fn only_the_complete_matching_receipt_commits() {
    let request = Request::encode(7, Change::Create, 3, "a", 1).unwrap();
    let mut receipt = reply(&[0x83, 0, 1, 0x86, 0x82, 11, 7, 1, 2, 1, 0, 0xf6]);
    assert_eq!(request.outcome(1, &receipt), Outcome::Committed);
    for i in 0..receipt.len() {
        assert_eq!(request.outcome(1, &receipt[..i]), Outcome::Unknown);
        receipt[i] ^= 1;
        assert_ne!(request.outcome(1, &receipt), Outcome::Committed);
        receipt[i] ^= 1;
    }

    receipt[32..35].copy_from_slice(&[0, 2, 1]);
    assert_eq!(request.outcome(1, &receipt), Outcome::Rejected(1));
    receipt[32..35].copy_from_slice(&[2, 2, 6]);
    assert_eq!(request.outcome(1, &receipt), Outcome::Failed(6));
    receipt[32..35].copy_from_slice(&[3, 0, 7]);
    assert_eq!(request.outcome(1, &receipt), Outcome::Unknown);
    let missing = reply(&[0x83, 1, 0, 0xf6]);
    assert_eq!(request.outcome(1, &missing), Outcome::NoResult);
    assert_eq!(request.outcome(2, &missing), Outcome::Unknown);
}

#[test]
fn lookup_errors_do_not_settle_the_operation() {
    let request = Request::encode(7, Change::Create, 3, "a", 1).unwrap();
    for phase in [0, 2] {
        let mut receipt = reply(&[0x83, 0, 1, 0x86, 0x82, 11, 7, 1, phase, 2, 10, 0xf6]);
        let expected = if phase == 0 { Outcome::Rejected(10) } else { Outcome::Failed(10) };
        assert_eq!(request.outcome(1, &receipt), expected);

        for reason in [11, 12] {
            receipt[34] = reason;
            assert_eq!(request.outcome(1, &receipt), Outcome::Unknown);
        }
    }
}

#[test]
fn a_read_receipt_does_not_replace_the_body() {
    let file = FileRef { id: 20, generation: 7 };
    let request = Request::content(7, 1, file, false, READ).unwrap();
    let mut frame = reply(&[0x83, 0, 1, 0x86, 0x82, 13, 7, 1, 2, 1, 0, 0xf6]);
    assert_eq!(request.content_reply(1, &frame, true), (Outcome::ReceiptOnly, None));
    assert_eq!(request.content_reply(1, &[], true), (Outcome::Unknown, None));

    frame.extend_from_slice(&[42; 256]);
    assert_eq!(request.content_reply(1, &frame, true), (Outcome::Unknown, None));

    let mut payload = vec![0x83, 0, 1, 0x86, 0x82, 13, 7, 1, 2, 1, 0, 0x59, 1, 0];
    payload.extend_from_slice(&[42; 256]);
    let mut frame = reply(&payload);
    assert_eq!(request.content_reply(1, &frame, true), (Outcome::Committed, Some([42; 256])));
    assert_eq!(request.content_reply(1, &frame, false), (Outcome::Unknown, None));
    frame.pop();
    assert_eq!(request.content_reply(1, &frame, true), (Outcome::Unknown, None));
}

#[test]
fn only_creation_accepts_the_current_file_reference() {
    let create = Request::encode(7, Change::Create, 3, "a", 1).unwrap();
    let unlink = Request::encode(7, Change::Unlink, 3, "a", 1).unwrap();
    let receipt = |value: &[u8]| {
        let mut body = vec![0x83, 0, 1, 0x86, 0x82, 11, 7, 1, 2, 1, 0];
        body.extend_from_slice(value);
        reply(&body)
    };

    let valid = receipt(&[0x82, 20, 7]);
    assert_eq!(create.outcome(1, &valid), Outcome::Created(FileRef { id: 20, generation: 7 }));
    assert_eq!(unlink.outcome(1, &valid), Outcome::Unknown);
    for value in [&[0x82, 20, 6][..], &[0x82, 0, 7], &[0x82, 24, 20, 7], &[0x82, 20, 7, 0]] {
        assert_eq!(create.outcome(1, &receipt(value)), Outcome::Unknown);
    }
}

#[test]
fn file_reference_can_exceed_the_plain_reply_limit() {
    let request = Request::encode(u64::MAX, Change::Create, 3, "a", u64::MAX).unwrap();
    let mut body = vec![0x83, 0, 1, 0x86];
    reference(&mut body, SCOPE, u64::MAX);
    number(&mut body, 0, u64::MAX);
    body.extend_from_slice(&[2, 1, 0]);
    reference(&mut body, u64::from(u32::MAX), u64::MAX);

    let mut frame = header(5, body.len(), u64::MAX).to_vec();
    frame.extend_from_slice(&body);
    assert!(frame.len() > DIRECTORY_REPLY_LIMIT && frame.len() <= HEADER + request.payload.len());
    let file = FileRef { id: u64::from(u32::MAX), generation: u64::MAX };
    assert_eq!(request.outcome(u64::MAX, &frame), Outcome::Created(file));
}

#[test]
fn name_limits_count_utf8_bytes_and_preserve_the_epoch() {
    for invalid in ["", ".", "..", "a/b", "a\0b", &"名".repeat(86)] {
        assert!(Request::encode(1, Change::Create, 1, invalid, 1).is_none());
    }
    let request = Request::encode(u64::MAX, Change::Create, 256, &"名".repeat(85), 256).unwrap();
    assert!(HEADER + request.payload.len() <= DIRECTORY_FRAME_LIMIT);
    assert_eq!(&request.payload[3..12], &[27, 255, 255, 255, 255, 255, 255, 255, 255]);
    assert_eq!(&request.payload[12..15], &[25, 1, 0]);
    assert!(request.payload.ends_with(&[0x82, 1, 1]));
}
