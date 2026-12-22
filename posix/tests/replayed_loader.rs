//! Execute the shared recording/replay backend, including adversarial transcripts.
use mochios_posix_client::{
    ObjectHandleAttachment,
    image_preparation::{
        Backend, Environment, Preparation, Source,
        replay::{Recording, Replay, original},
    },
    newlib_errno::*,
};
use std::{cell::RefCell, collections::BTreeMap};
thread_local! {static IMAGES:RefCell<(u32,BTreeMap<u32,Vec<u8>>)>=RefCell::new((1,BTreeMap::new()));}
thread_local! {
    static READS: RefCell<Vec<(u32, usize, usize)>> = const { RefCell::new(Vec::new()) };
    static HINT: std::cell::Cell<Option<(u32, usize)>> = const { std::cell::Cell::new(None) };
}
struct Memory;
fn image(bytes: &[u8]) -> u32 {
    IMAGES.with_borrow_mut(|s| {
        let id = s.0;
        s.0 += 1;
        s.1.insert(id, bytes.to_vec());
        id
    })
}
fn static_elf() -> Vec<u8> {
    let mut bytes = elf();
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes
}

fn elf() -> Vec<u8> {
    let mut b = vec![0; 512];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    for (at, n) in [(24, 256u64), (32, 64)] {
        b[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }
    for (at, n) in [(52, 64u16), (54, 56), (56, 1)] {
        b[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    for (at, n) in [(96, 512u64), (104, 4096), (112, 4096)] {
        b[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }
    b[256] = 0xc3;
    b
}
unsafe impl Backend for Memory {
    fn critical<T>(f: impl FnOnce() -> T) -> T {
        f()
    }
    fn allocate(n: usize) -> *mut u8 {
        unsafe {
            let p = std::alloc::alloc(std::alloc::Layout::from_size_align(n + 16, 16).unwrap());
            if p.is_null() {
                return p;
            }
            p.cast::<usize>().write(n);
            p.add(16)
        }
    }
    unsafe fn deallocate(p: *mut u8) {
        if !p.is_null() {
            unsafe {
                let base = p.sub(16);
                let n = base.cast::<usize>().read();
                std::alloc::dealloc(
                    base,
                    std::alloc::Layout::from_size_align(n + 16, 16).unwrap(),
                )
            }
        }
    }
    fn close(h: u32) {
        IMAGES.with_borrow_mut(|s| {
            assert!(s.1.remove(&h).is_some());
        });
    }
    fn capture_length_hint_for(&self, h: u32) -> Option<usize> {
        HINT.with(|hint| hint.take().map(|(handle, n)| {
            assert_eq!(handle, h);
            n
        }))
    }
    fn read_at(&self, h: u32, b: &mut [u8], at: usize) -> Result<usize, i32> {
        READS.with_borrow_mut(|reads| reads.push((h, at, b.len())));
        IMAGES.with_borrow(|s| {
            let data = s.1.get(&h).ok_or(EIO)?;
            let at = at.min(data.len());
            let n = b.len().min(data.len() - at);
            b[..n].copy_from_slice(&data[at..at + n]);
            Ok(n)
        })
    }
    fn open_library(&self, _: &[u8]) -> Result<ObjectHandleAttachment<u32>, i32> {
        Err(ENOENT)
    }
    fn validate_library(&self, _: ObjectHandleAttachment<u32>) -> Result<(), i32> {
        Ok(())
    }
    fn validate_captured(&self, s: Source<'_>, b: &[u8]) -> Result<(), i32> {
        if matches!(s, Source::Root) && (b == elf() || b == static_elf())
            || matches!(
                s,
                Source::Dependency {
                    path: b"/approved/lib.so",
                    ..
                }
            ) && b == b"library"
        {
            Ok(())
        } else {
            Err(EACCES)
        }
    }
    fn entropy(&self, b: &mut [u8]) -> Result<(), i32> {
        b.fill(9);
        Ok(())
    }
    fn create_image(&self, n: usize) -> Result<u32, i32> {
        Ok(image(&vec![0; n]))
    }
    fn write_at(&self, h: u32, b: &[u8], at: usize) -> Result<usize, i32> {
        IMAGES.with_borrow_mut(|s| {
            let data = s.1.get_mut(&h).ok_or(EIO)?;
            let n = b.len().min(31);
            let out = data.get_mut(at..at + n).ok_or(EIO)?;
            out.copy_from_slice(&b[..n]);
            Ok(n)
        })
    }
    fn readonly_image(&self, h: u32) -> Result<u32, i32> {
        let b = IMAGES.with_borrow(|s| s.1[&h].clone());
        Ok(image(&b))
    }
}
#[test]
fn replay_reconstructs_the_exact_common_loader_output_and_reclaims_handles() {
    let root = image(&elf());
    let recorded = Recording::new(Memory, Environment::default()).unwrap();
    let mut first = Preparation::default();
    let prepared = first
        .prepare(&recorded, root, Environment::default(), Default::default())
        .unwrap();
    let expected = prepared.bytes.to_vec();
    let record = recorded.with_bytes(|b| b.to_vec());
    let replay = Replay::new(&Memory, &record).unwrap();
    let mut second = Preparation::default();
    let result = second
        .prepare(&replay, root, replay.environment(), Default::default())
        .unwrap();
    replay.finish().unwrap();
    assert_eq!(result.bytes, expected);
    let before = IMAGES.with_borrow(|s| s.0);
    let replay = Replay::new(&Memory, &record).unwrap();
    let mut owner = Preparation::default();
    let measured = replay.measure(&mut owner, Default::default()).unwrap();
    assert_eq!(measured.bytes, expected);
    assert_eq!(measured.loaded_objects, result.loaded_objects);
    assert_eq!(IMAGES.with_borrow(|s| s.0), before);
    assert!(matches!(replay.measure(&mut owner, Default::default()), Err(EINVAL)));

    recorded.entropy(&mut [0; 8]).unwrap();
    recorded.with_bytes(|bytes| {
        let replay = Replay::new(&Memory, bytes).unwrap();
        assert!(matches!(
            replay.measure(&mut Preparation::default(), Default::default()),
            Err(EACCES)
        ));
    });
    drop(first);
    drop(second);
    Memory::close(root);
    IMAGES.with_borrow(|s| assert!(s.1.is_empty()));
}
#[test]
fn exec_keeps_validation_and_only_records_transformed_roots() {
    for bytes in [static_elf(), elf()] {
        for size in [1, bytes.len(), bytes.len() + 1] {
            let root = image(&bytes);
            let recorder = Recording::for_exec(Memory, Environment::default(), Some((root, size)))
                .unwrap();
            let mut owner = Preparation::default();
            let prepared = owner.prepare(&recorder, root, Environment::default(), Default::default())
                .unwrap();
            assert_eq!(prepared.source, bytes);
            recorder.with_bytes(|record| {
                if prepared.source == prepared.bytes {
                    assert_eq!(record.len(), 20);
                } else {
                    assert_eq!(original(record).unwrap(), bytes);
                }
            });
            Memory::close(root);
        }
    }

    let recorder = Recording::for_exec(Memory, Environment::default(), None).unwrap();
    let mut changed = static_elf();
    changed[256] ^= 1;
    assert_eq!(recorder.validate_captured(Source::Root, &changed), Err(EACCES));
}

#[test]
fn bounded_exec_hint_starts_with_a_full_read_and_still_checks_eof() {
    let bytes = static_elf();
    let root = image(&bytes);
    let recorded = Recording::for_exec(Memory, Environment::default(), Some((root, bytes.len()))).unwrap();
    READS.with_borrow_mut(Vec::clear);
    let mut owner = Preparation::default();
    let prepared = owner.prepare(&recorded, root, Environment::default(), Default::default()).unwrap();
    assert_eq!(prepared.source, bytes);
    READS.with_borrow(|reads| {
        assert_eq!(reads.as_slice(), &[(root, 0, bytes.len()), (root, bytes.len(), 1)]);
    });
    Memory::close(root);
}

#[test]
fn recorded_size_hints_neither_truncate_nor_extend_the_source() {
    for size in [0, 1, 511, 512, 513, usize::MAX] {
        let root = image(&elf());
        HINT.with(|hint| hint.set(Some((root, size))));
        let recorded = Recording::new(Memory, Environment::default()).unwrap();
        let mut owner = Preparation::default();
        let prepared = owner
            .prepare(&recorded, root, Environment::default(), Default::default())
            .unwrap();
        assert_eq!(prepared.source, elf());
        assert!(HINT.with(|hint| hint.get().is_none()));
        Memory::close(root);
    }
}
#[test]
fn root_library_paths_entropy_order_and_trailing_operations_are_not_trusted() {
    let rec = Recording::new(
        Memory,
        Environment {
            library_path: Some(b"/approved"),
            ..Default::default()
        },
    )
    .unwrap();
    rec.validate_captured(Source::Root, &elf()).unwrap();
    let mut random = [0; 8];
    rec.entropy(&mut random).unwrap();
    let dep = Source::Dependency {
        needed: b"lib.so",
        path: b"/approved/lib.so",
    };
    rec.validate_captured(dep, b"library").unwrap();
    let bytes = rec.with_bytes(|b| b.to_vec());
    for n in [0, 7, 19, bytes.len() - 1] {
        assert!(Replay::new(&Memory, &bytes[..n]).is_err());
    }
    let r = Replay::new(&Memory, &bytes).unwrap();
    assert!(r.finish().is_err());
    assert!(r.entropy(&mut random).is_err());
    r.validate_captured(Source::Root, r.root()).unwrap();
    r.entropy(&mut random).unwrap();
    assert_eq!(r.open_library(b"/unapproved/lib.so"), Err(ENOENT));
    let file = r.open_library(b"/approved/lib.so").unwrap();
    r.validate_library(file).unwrap();
    r.validate_captured(dep, b"library").unwrap();
    r.finish().unwrap();
    Memory::close(file.handle);
    let mut tampered = bytes.clone();
    let original_offset = original(&bytes).unwrap().as_ptr() as usize - bytes.as_ptr() as usize;
    tampered[original_offset + 256] ^= 1;
    let r = Replay::new(&Memory, &tampered).unwrap();
    assert_eq!(r.validate_captured(Source::Root, r.root()), Err(EACCES));
    let last = bytes.len() - 1;
    let mut bad = bytes.clone();
    bad[last] ^= 1;
    let r = Replay::new(&Memory, &bad).unwrap();
    r.validate_captured(Source::Root, r.root()).unwrap();
    r.entropy(&mut random).unwrap();
    assert_eq!(r.validate_captured(dep, b"librarx"), Err(EACCES));
}

#[test]
fn transcript_environment_and_event_budgets_fail_closed() {
    for value in [b"bad\0value".as_slice(), &vec![b'x'; 65537]] {
        assert!(matches!(
            Recording::new(
                Memory,
                Environment {
                    library_path: Some(value),
                    ..Default::default()
                }
            ),
            Err(E2BIG)
        ));
    }
    let recording = Recording::new(Memory, Environment::default()).unwrap();
    recording.validate_captured(Source::Root, &elf()).unwrap();
    let mut random = [0; 8];
    for _ in 1..8200 {
        recording.entropy(&mut random).unwrap();
    }
    assert_eq!(recording.entropy(&mut random), Err(EFBIG));
    let mut bytes = recording.with_bytes(|b| b.to_vec());
    assert!(Replay::new(&Memory, &bytes).is_ok());
    let last = bytes[bytes.len() - 24..].to_vec();
    bytes.extend_from_slice(&last);
    assert!(Replay::new(&Memory, &bytes).is_err());
    let mut duplicate_root = Recording::new(Memory, Environment::default())
        .unwrap()
        .with_bytes(|b| b.to_vec());
    let root = Recording::new(Memory, Environment::default()).unwrap();
    root.validate_captured(Source::Root, &elf()).unwrap();
    let events = root.with_bytes(|b| b[20..].to_vec());
    duplicate_root.extend_from_slice(&events);
    duplicate_root.extend_from_slice(&events);
    assert!(Replay::new(&Memory, &duplicate_root).is_err());
}

#[test]
fn transcript_growth_preserves_exactly_the_initialized_events() {
    let rec = Recording::new(Memory, Environment::default()).unwrap();
    let root = elf();
    let path = b"/approved/lib.so";
    let dep = Source::Dependency { needed: b"lib.so", path };
    let payload = b"library";
    const EVENTS: usize = 4097;
    rec.validate_captured(Source::Root, &root).unwrap();
    for _ in 0..EVENTS {
        rec.validate_captured(dep, payload).unwrap();
    }
    rec.with_bytes(|record| {
        let event_size = 16 + path.len() + payload.len();
        assert_eq!(record.len(), 20 + 16 + root.len() + EVENTS * event_size);
        let replay = Replay::new(&Memory, record).unwrap();
        replay.validate_captured(Source::Root, &root).unwrap();
        for _ in 0..EVENTS {
            assert_eq!(replay.replay_dependency(path).unwrap(), Some(payload.as_slice()));
            replay.validate_captured(dep, payload).unwrap();
        }
        replay.finish().unwrap();
    });
}

#[test]
fn dependency_snapshots_are_bound_to_path_order_and_authenticated_bytes() {
    let path = b"/approved/lib.so";
    let dep = Source::Dependency { needed: b"lib.so", path };
    let rec = Recording::new(Memory, Environment::default()).unwrap();
    rec.validate_captured(Source::Root, &elf()).unwrap();
    rec.validate_captured(dep, b"library").unwrap();
    let mut record = rec.with_bytes(|bytes| bytes.to_vec());
    let replay = Replay::new(&Memory, &record).unwrap();
    assert_eq!(replay.replay_dependency(path), Err(ENOENT));
    replay.validate_captured(Source::Root, replay.root()).unwrap();
    assert_eq!(replay.replay_dependency(b"/other/lib.so"), Err(ENOENT));
    let snapshot = replay.replay_dependency(path).unwrap().unwrap();
    assert_eq!(snapshot, b"library");
    assert_eq!(replay.replay_dependency(path), Ok(Some(snapshot)));
    assert_eq!(replay.validate_captured(dep, b"wrong"), Err(EACCES));
    assert_eq!(replay.finish(), Err(EACCES));
    replay.validate_captured(dep, snapshot).unwrap();
    replay.finish().unwrap();

    *record.last_mut().unwrap() ^= 1;
    let bad = Replay::new(&Memory, &record).unwrap();
    bad.validate_captured(Source::Root, bad.root()).unwrap();
    let snapshot = bad.replay_dependency(path).unwrap().unwrap();
    assert_eq!(bad.validate_captured(dep, snapshot), Err(EACCES));
    assert_eq!(bad.finish(), Err(EACCES));
}

#[test]
fn broker_link_matches_normal_loader_without_publishing_intermediate_objects() {
    let pool = elf();
    let root = image(&pool);
    let mut ordinary = Preparation::default();
    let expected = ordinary.prepare(&Memory, root, Environment::default(), Default::default()).unwrap();
    let before = IMAGES.with_borrow(|s| s.0);
    let mut broker = Preparation::default();
    let linked = broker.measure_captured(
        &Memory, &pool, &pool, Environment::default(), Default::default(),
    ).unwrap();
    assert_eq!(linked.bytes, expected.bytes);
    assert_eq!(linked.executable, expected.executable);
    assert_eq!(linked.lifecycle, expected.lifecycle);
    assert_eq!(linked.tls, expected.tls);
    assert_eq!(linked.indirect, expected.indirect);
    assert_eq!(linked.loaded_objects, expected.loaded_objects);
    assert_eq!(IMAGES.with_borrow(|s| s.0), before);
    drop(ordinary);
    Memory::close(root);
    IMAGES.with_borrow(|s| assert!(s.1.is_empty()));
}

#[test]
fn broker_link_rejects_a_changed_root_before_publishing_anything() {
    let mut bytes = elf();
    bytes[256] ^= 1;
    let before = IMAGES.with_borrow(|s| s.0);
    let mut broker = Preparation::default();
    assert!(matches!(broker.measure_captured(
        &Memory, &bytes, &bytes, Environment::default(), Default::default(),
    ), Err(EACCES)));
    assert_eq!(IMAGES.with_borrow(|s| s.0), before);
}

#[derive(Default)]
struct Destination {
    storage: Vec<u8>,
    skip: bool,
    short: bool,
}

impl mochios_posix_client::image_preparation::LinkTarget for Destination {
    fn allocate(&mut self, length: usize) -> Result<Option<&mut [u8]>, i32> {
        if self.skip { return Ok(None); }
        assert!(self.storage.is_empty());
        self.storage.resize(length - usize::from(self.short), 0xad);
        Ok(Some(&mut self.storage))
    }
}

#[test]
fn broker_can_emit_directly_into_an_exact_destination_or_fall_back() {
    let root = elf();
    let mut ordinary = Preparation::default();
    let expected = ordinary.measure_captured(
        &Memory, &root, &root, Environment::default(), Default::default(),
    ).unwrap();
    for skip in [false, true] {
        let mut target = Destination { skip, ..Default::default() };
        let mut broker = Preparation::default();
        let linked = broker.measure_captured_into(
            &Memory, &root, &root, Environment::default(), Default::default(), &mut target,
        ).unwrap();
        assert_eq!(linked.in_place, !skip);
        assert_eq!(linked.bytes, expected.bytes);
        let address = linked.bytes.as_ptr();
        let (objects, executable) = (linked.loaded_objects, linked.executable);
        assert_eq!(target.storage.is_empty(), skip);
        if !skip { assert_eq!(address, target.storage.as_ptr()); }
        assert_eq!(objects, expected.loaded_objects);
        assert_eq!(executable, expected.executable);
    }
}

#[test]
fn broker_rejects_bad_input_before_allocating_and_refuses_short_destinations() {
    let root = elf();
    let mut target = Destination { short: true, ..Default::default() };
    let mut invalid = root.clone();
    invalid[256] ^= 1;
    for (bytes, error) in [(&invalid, EACCES), (&root, EIO)] {
        let mut broker = Preparation::default();
        let result = broker.measure_captured_into(
            &Memory, bytes, bytes, Environment::default(), Default::default(), &mut target,
        );
        assert!(matches!(result, Err(code) if code == error));
        if error == EACCES { assert!(target.storage.is_empty()); }
    }
}
