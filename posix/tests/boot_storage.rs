//! The initial process requires an inherited connection. No discovery or
//! physical disk number may substitute for a missing connection.
use mnu_abi::domain::{HEADER, Header, MAX_FRAME};

#[test]
fn bounded_frame_roundtrip() {
    let request = Header {
        generation: 7,
        request: 8,
        operation: 2,
        argument: u64::MAX,
        status: 0,
    };
    let mut bytes = vec![0; MAX_FRAME];
    request.write(&mut bytes).unwrap();
    let read = Header::read(&bytes).unwrap();
    assert_eq!(
        (read.generation, read.request, read.operation, read.argument),
        (7, 8, 2, u64::MAX)
    );
    assert_eq!(MAX_FRAME - HEADER, 4096);
    for end in 0..HEADER {
        assert!(Header::read(&bytes[..end]).is_none());
        assert!(request.write(&mut bytes[..end]).is_none());
    }
}
