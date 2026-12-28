// The kernel fixture provides the parent's real handle table, launch context,
// export and installation paths. Only service discovery and IPC are simulated.
use crate as platform;
use crate as mochios_posix_client;
use launch_arguments::INHERITED_HANDLE_PREFIX;

#[derive(Debug)]
struct SysError;
impl SysError {
    fn from_raw(_: i64) -> Self {
        Self
    }
}
const EINVAL: i64 = -1;

mod handle {
    use super::*;
    pub type Handle = u32;
    pub const HANDLE_RIGHT_DUPLICATE: u64 = HandleRights::DUPLICATE.bits();
    pub const HANDLE_RIGHT_SIGNAL: u64 = HandleRights::SIGNAL.bits();
    pub const HANDLE_RIGHT_WAIT: u64 = HandleRights::WAIT.bits();
    pub const HANDLE_RIGHT_SEND: u64 = HandleRights::SEND.bits();
    pub const HANDLE_RIGHT_TRANSFER: u64 = HandleRights::TRANSFER.bits();

    pub fn inherited(key: u64) -> Result<u32, SysError> {
        u32::try_from(launch_get(key)).map_err(|_| SysError)
    }

    pub fn close(raw: u32) {
        task::with_process_mut(19, |parent| {
            let handle = ObjectHandle::from_raw(raw).unwrap();
            assert!(parent.table.close(handle));
            parent.launch_context_mut().remove_handle(handle);
        })
        .unwrap();
    }
}

mod ipc {
    pub fn create() -> Result<u64, super::SysError> {
        Ok(71)
    }
}

mod plugkit {
    pub fn forward(_: &mut Vec<String>, _: &str) {}
    pub fn inherited() -> impl Iterator<Item = (u64, u32)> {
        std::iter::empty()
    }
}

#[derive(PartialEq)]
enum FixedService {
    Posix,
    Filesystem,
}
fn fixed_service_spec(service: FixedService) -> FixedService {
    service
}
mod process {
    use super::*;

    pub fn open_handle_for_endpoint(endpoint: u64, bits: u64) -> Result<u32, SysError> {
        assert_eq!(endpoint, 71);
        let rights = HandleRights::from_bits(bits).unwrap();
        let entry = ObjectHandleEntry::new(KernelObject::Process(Arc::new(endpoint)), rights);
        let handle = ObjectHandle::from_raw(93).unwrap();
        PROCESS.with_borrow_mut(|p| assert!(p.table.insert_at(handle, entry)));
        Ok(handle.raw())
    }

    pub fn exit(_: i32) -> ! {
        panic!("unexpected exit")
    }
}

fn check_posix(arguments: &[String]) -> Result<(), SysError> {
    let filesystem = mochios_filesystem_protocol::CONTROL_HANDLE_KEY;
    let bootstrap = mochios_posix_protocol::BOOTSTRAP_PROCESS_HANDLE_KEY;
    let control = RELAY.union(HandleRights::DUPLICATE).bits();
    let wait = HandleRights::WAIT.union(HandleRights::SIGNAL).bits();
    assert_eq!(
        arguments,
        [
            format!("{INHERITED_HANDLE_PREFIX}{filesystem}:55:{control}"),
            format!("{INHERITED_HANDLE_PREFIX}{bootstrap}:93:{wait}"),
        ]
    );
    Ok(())
}

thread_local! {
    static MOUNT_OWNER: RefCell<Option<task::Process>> = const { RefCell::new(None) };
}

static ENDPOINTS: std::sync::OnceLock<[u32; 5]> = std::sync::OnceLock::new();
const PORTS: [u32; 5] = [43, 3, 26, 7, 90];
const SEND: HandleRights = HandleRights::SEND;
const RELAY: HandleRights = SEND.union(HandleRights::TRANSFER);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Stage {
    Capability,
    Manager,
    Filesystem,
    Drivers,
    Update,
}

impl Stage {
    fn keys(self) -> &'static [u64] {
        use block::*;
        match self {
            Self::Capability | Self::Manager => &[
                SYSTEM,
                DATA,
                REGISTRATION,
                storage::CATALOG,
                storage::UPDATE,
            ],
            Self::Filesystem => &[SYSTEM, DATA, storage::CATALOG],
            Self::Drivers => &[REGISTRATION],
            Self::Update => &[storage::UPDATE],
        }
    }

    fn rights(self) -> HandleRights {
        match self {
            Self::Capability | Self::Manager => RELAY,
            _ => SEND,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    Missing(u64),
    Denied(u64),
    Collision(u64),
    Alias(u64),
    Spawn,
}

fn spawn(args: &[String], stage: Stage, fault: Fault) -> Result<(), SysError> {
    let specs: Vec<_> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix(INHERITED_HANDLE_PREFIX))
        .map(|encoded| {
            let mut fields = encoded.split(':').map(|n| n.parse::<u64>().unwrap());
            let key = fields.next().unwrap();
            let source =
                ObjectHandle::from_raw(fields.next().unwrap().try_into().unwrap()).unwrap();
            let rights = HandleRights::from_bits(fields.next().unwrap()).unwrap();
            assert_eq!(fields.next(), None);
            assert_eq!(rights, stage.rights());
            InheritedHandleSpec {
                key,
                source,
                target: 0,
                rights,
            }
        })
        .collect();
    assert_eq!(
        specs.iter().map(|s| s.key).collect::<Vec<_>>(),
        stage.keys()
    );
    let exported = production::live(Some(19), &specs);
    match fault {
        Fault::Missing(_) => {
            assert_eq!(stage, Stage::Capability);
            assert_eq!(exported.err(), Some(Error::InvalidArgument));
            return Err(SysError);
        }
        Fault::Denied(_) => {
            assert_eq!(exported.err(), Some(Error::AccessDenied));
            return Err(SysError);
        }
        _ => {}
    }
    let grants = exported.unwrap();
    let mut child = task::Process::unpublished();
    if let Fault::Collision(key) = fault {
        child
            .launch_context_mut()
            .install(key, ObjectHandle::from_raw(80).unwrap())
            .unwrap();
        assert_eq!(
            production::install_handles(&mut child, &grants),
            Err(Error::AlreadyExists)
        );
        return Err(SysError);
    }
    production::install_handles(&mut child, &grants).unwrap();
    for key in block::BOOT_KEYS {
        let handle = child.launch_context().get(key);
        assert_eq!(handle.is_some(), stage.keys().contains(&key));
        if let Some(handle) = handle {
            let entry = child.table.get(handle).unwrap();
            assert_eq!(**object(&entry), key);
            assert_eq!(entry.rights(), stage.rights());
        }
    }
    if stage == Stage::Filesystem && fault == Fault::None {
        assert!(MOUNT_OWNER.replace(Some(child)).is_none());
    }
    if fault == Fault::Spawn {
        return Err(SysError);
    }
    Ok(())
}

fn exercise(stage: Stage, fault: Fault) {
    let resources = block::BOOT_KEYS.map(Arc::new);
    PROCESS.set(task::Process::new());
    task::with_process_mut(19, |parent| {
        for (&raw, resource) in PORTS.iter().zip(&resources) {
            let key = **resource;
            if fault == Fault::Missing(key) {
                continue;
            }
            if fault == Fault::Alias(key) {
                let first = ObjectHandle::from_raw(PORTS[0]).unwrap();
                parent.launch_context_mut().install(key, first).unwrap();
                continue;
            }
            let handle = ObjectHandle::from_raw(raw).unwrap();
            let rights = if fault == Fault::Denied(key) {
                SEND
            } else {
                RELAY
            };
            let entry = ObjectHandleEntry::new(KernelObject::Resource(resource.clone()), rights);
            assert!(parent.table.insert_at(handle, entry));
            parent.launch_context_mut().install(key, handle).unwrap();
        }
    })
    .unwrap();
    assert_eq!(
        launch(stage, fault).is_ok(),
        fault == Fault::None,
        "{stage:?} {fault:?}"
    );
    if stage == Stage::Filesystem && fault == Fault::None {
        let owner = MOUNT_OWNER.take().unwrap();
        let data = owner.launch_context().get(block::DATA).unwrap();
        // The manager has already relinquished its grant. No second mount
        // may start while the first child still has a live reference.
        assert!(launch(stage, Fault::None).is_err());
        assert_eq!(
            production::live(Some(19), &[spec(PORTS[1], SEND)]).err(),
            Some(Error::InvalidArgument)
        );
        let parent = PROCESS.replace(owner);
        assert_eq!(
            production::live(Some(19), &[spec(data.raw(), SEND)]).err(),
            Some(Error::AccessDenied)
        );
        drop(PROCESS.replace(parent));
    }
    // A failed relay releases exactly its acquired prefix. The supervisor
    // keeps registration for a replacement driver manager.
    let keys = stage.keys();
    let acquired = keys
        .iter()
        .position(|&k| fault == Fault::Missing(k) || fault == Fault::Alias(k))
        .unwrap_or(keys.len());
    for resource in &resources {
        let key = **resource;
        let closed =
            !matches!(stage, Stage::Capability | Stage::Drivers) && keys[..acquired].contains(&key);
        let retained = !closed && fault != Fault::Missing(key) && fault != Fault::Alias(key);
        assert_eq!(
            Arc::strong_count(resource),
            1 + usize::from(retained),
            "{stage:?} {fault:?} {key}"
        );
    }
    if stage == Stage::Drivers && fault == Fault::Spawn {
        launch(stage, Fault::None).unwrap();
    }
    PROCESS.set(task::Process::new());
    assert!(resources.iter().all(|r| Arc::strong_count(r) == 1));
}

fn boot_inheritance() {
    ENDPOINTS.set(PORTS).unwrap();
    filesystem_handoff();
    for stage in [
        Stage::Capability,
        Stage::Manager,
        Stage::Filesystem,
        Stage::Drivers,
        Stage::Update,
    ] {
        exercise(stage, Fault::None);
        exercise(stage, Fault::Spawn);
        for &key in stage.keys() {
            exercise(stage, Fault::Missing(key));
            exercise(stage, Fault::Denied(key));
            exercise(stage, Fault::Collision(key));
            if matches!(stage, Stage::Manager | Stage::Filesystem) && key != block::SYSTEM {
                exercise(stage, Fault::Alias(key));
            }
        }
    }
    // POSIX gets the filesystem control handle, never either raw volume.
    namespace(FixedService::Posix, Fault::None).unwrap();
    for package in [PACKAGE_PACKAGE_ID, SIGNATURE_PACKAGE_ID] {
        forward_package(package, vec![], |args| {
            assert!(args.is_empty());
            Ok(())
        })
        .unwrap();
    }
}

// The final receiver must reject partial, aliased and mixed-generation
// pairs before mounting anything. The real Device access-mode checks run
// separately against the framed peer in domain_transfer.
struct MountedRegion(u64);

thread_local! {
    static OPEN_REGIONS: Cell<usize> = const { Cell::new(0) };
}

impl MountedRegion {
    fn open(handle: u32, immutable: bool) -> Result<Self, SysError> {
        let generation = match (handle, immutable) {
            (1, true) | (2, false) => 10,
            (3, false) => 11,
            _ => return Err(SysError),
        };
        OPEN_REGIONS.set(OPEN_REGIONS.get() + 1);
        Ok(Self(generation))
    }

    fn generation(&self) -> u64 {
        self.0
    }
}

impl Drop for MountedRegion {
    fn drop(&mut self) {
        OPEN_REGIONS.set(OPEN_REGIONS.get() - 1);
    }
}

fn filesystem_handoff() {
    for (system, data) in [
        (0, 2),
        (1, 0),
        (1, 1),
        (2, 1),
        (1, 3),
        (4, 2),
        (1, 4),
        (1, 2),
    ] {
        PROCESS.set(task::Process::new());
        task::with_process_mut(19, |parent| {
            for (key, raw) in [(block::SYSTEM, system), (block::DATA, data)] {
                if let Some(handle) = ObjectHandle::from_raw(raw) {
                    if parent.table.get(handle).is_none() {
                        let entry =
                            ObjectHandleEntry::new(KernelObject::Resource(Arc::new(key)), SEND);
                        assert!(parent.table.insert_at(handle, entry));
                    }
                    parent.launch_context_mut().install(key, handle).unwrap();
                }
            }
        })
        .unwrap();
        let pair = open_volumes();
        assert_eq!(pair.is_some(), (system, data) == (1, 2));
        drop(pair);
        assert_eq!(OPEN_REGIONS.get(), 0);
    }
    PROCESS.set(task::Process::new());
}
