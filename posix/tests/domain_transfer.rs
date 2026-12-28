//! Exercise the production framing and block client against a deterministic peer.
#![allow(dead_code)]
extern crate alloc;
use mochi_user_platform::{handle, process, storage, syscall};

#[path = "../../../user/crates/platform/src/block.rs"]
mod block;
#[path = "../../../user/crates/platform/src/domain.rs"]
mod domain;

use block::{Device, Interrupted, MAX_BYTES, SECTOR};
use domain::Failure;
use mnu_abi::domain::{HEADER, Header, MAX_FRAME, MAX_PAYLOAD};
use std::cell::RefCell;

#[derive(Clone, Copy, Default)]
enum Reply {
    #[default]
    Success,
    Lost,
    Stale,
    WrongRequest,
    Short,
    Rejected,
}

#[derive(Default)]
struct Peer {
    maximum: usize,
    writes: Vec<(u64, usize)>,
    read_only: bool,
    fail_at: usize,
    reply: Reply,
}

thread_local! {
    static PEER: RefCell<Peer> = RefCell::default();
}

mod ipc {
    use super::*;
    pub use mochi_user_platform::ipc::{IpcObjectHandles, reply, wait_object_handles};

    pub fn call(endpoint: u64, input: &[u8], output: &mut [u8]) -> Result<u64, ()> {
        assert_eq!(endpoint, 7);
        assert_eq!(input.len(), output.len());
        assert!(input.len() <= MAX_FRAME && input.len() <= 8192);
        PEER.with_borrow_mut(|peer| {
            let mut header = Header::read(input).unwrap();
            assert_eq!(header.generation, if header.operation == 0 { 0 } else { 9 });
            header.generation = 9;
            header.argument = match header.operation {
                0 => peer.maximum as u64,
                block::INFO => 1024 | if peer.read_only { block::READ_ONLY } else { 0 },
                block::ORIGIN => 2048,
                block::WRITE => {
                    let size = input.len() - HEADER;
                    assert!(size <= peer.maximum && size % SECTOR == 0);
                    peer.writes.push((header.argument, size));
                    if peer.writes.len() == peer.fail_at {
                        match peer.reply {
                            Reply::Success => {}
                            Reply::Lost => return Err(()),
                            Reply::Stale => header.generation -= 1,
                            Reply::WrongRequest => header.request += 1,
                            Reply::Short => return Ok((input.len() - 1) as u64),
                            Reply::Rejected => header.status = -5,
                        }
                    }
                    0
                }
                _ => panic!("unexpected operation"),
            };
            header.write(output).unwrap();
            Ok(output.len() as u64)
        })
    }
}

fn open(maximum: usize, fail_at: usize, reply: Reply) -> Result<Device, Failure> {
    PEER.replace(Peer {
        maximum,
        fail_at,
        reply,
        ..Peer::default()
    });
    Device::open(7, false)
}

#[test]
fn negotiated_limit_covers_header_and_only_whole_sectors() {
    assert_eq!(MAX_PAYLOAD, 4096);
    assert!(open(SECTOR - 1, 0, Reply::Success).is_err());
    assert!(open(MAX_PAYLOAD + 1, 0, Reply::Success).is_err());
    for (maximum, count) in [(MAX_PAYLOAD, 64), (1535, 256), (SECTOR, 512)] {
        let disk = open(maximum, 0, Reply::Success).unwrap();
        assert!(disk.write(0, &[]).is_err());
        assert!(disk.write(0, &vec![0; MAX_BYTES + SECTOR]).is_err());
        disk.write(512, &vec![0xaa; MAX_BYTES]).unwrap();
        PEER.with_borrow(|peer| {
            assert_eq!(peer.writes.len(), count);
            let mut next = 512;
            for &(sector, length) in &peer.writes {
                assert_eq!(sector, next);
                next += (length / SECTOR) as u64;
            }
            assert_eq!(next, 1024);
        });
    }
}

#[test]
fn interrupted_write_reports_confirmed_prefix_without_retry() {
    for reply in [
        Reply::Lost,
        Reply::Stale,
        Reply::WrongRequest,
        Reply::Short,
        Reply::Rejected,
    ] {
        let disk = open(MAX_PAYLOAD, 4, reply).unwrap();
        let failure = match reply {
            Reply::Rejected => Failure::Rejected(-5),
            _ => Failure::Unknown,
        };
        assert_eq!(
            disk.write(0, &vec![0; MAX_BYTES]),
            Err(Interrupted {
                completed: 3 * MAX_PAYLOAD,
                failure,
            })
        );
        PEER.with_borrow(|peer| assert_eq!(peer.writes.len(), 4));
    }
}

#[test]
fn the_mount_requires_the_exact_access_mode_before_any_io() {
    for read_only in [false, true] {
        PEER.replace(Peer {
            maximum: MAX_PAYLOAD,
            read_only,
            ..Peer::default()
        });
        assert!(Device::open(7, !read_only).is_err());
        let device = Device::open(7, read_only).unwrap();
        if read_only {
            assert!(device.write(0, &[0; SECTOR]).is_err());
        }
        PEER.with_borrow(|peer| assert!(peer.writes.is_empty()));
    }
}
