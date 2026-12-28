//! 最初の実行ファイルを読む前に起動する。各端点の役割は要求でなく
//! 起動時に固定し、マウント後も同じワーカーが処理する。
use mnu_abi::domain::BOOT_CONNECTION;
use mochi_user_platform::{
    self as platform, block,
    domain::{Connection, Failure},
};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

struct Backend {
    link: crate::media::Media,
    system_sectors: u64,
    data_sectors: u64,
    order: Mutex<platform::storage::UpdateReservation>,
    registration: block::Registration,
}

#[derive(Clone, Copy)]
enum Role {
    System,
    Data,
    Registration,
    Catalog,
    Update,
}

impl Backend {
    fn serve(
        &self,
        role: Role,
        sender: u64,
        op: u64,
        argument: u64,
        data: &mut [u8],
    ) -> Result<u64, Failure> {
        if op == 0 && argument == 0 && data.is_empty() {
            return Ok(self.link.maximum() as u64);
        }
        let region = match role {
            Role::System => block::Region {
                sectors: self.system_sectors,
                read_only: true,
            },
            Role::Data => block::Region {
                sectors: self.data_sectors,
                read_only: false,
            },
            Role::Update => {
                return self.order.lock().map_err(|_| Failure::Unknown)?.dispatch(
                    sender,
                    op,
                    argument,
                    data,
                    platform::ipc::endpoint_alive,
                    |op, argument, bytes| self.link.exchange(op, argument, bytes),
                );
            }
            Role::Catalog => {
                use platform::storage::{CONTROL, REGION_FLUSH, REGION_READ, REGION_WRITE};
                let id = (op >> 32) as u32;
                let allowed = if op == CONTROL {
                    argument == 0
                        && data.len() == 40
                        && matches!(
                            u16::from_le_bytes([data[0], data[1]]),
                            mnu_abi::STORAGE_CONTROL_LIST_DEVICE
                                | mnu_abi::STORAGE_CONTROL_LIST_AUXILIARY
                                | mnu_abi::STORAGE_CONTROL_INSPECT
                                | mnu_abi::STORAGE_CONTROL_OPEN_REGION
                                | mnu_abi::STORAGE_CONTROL_CLOSE_REGION
                        )
                } else {
                    id & 0x8000_0000 != 0
                };
                let valid = match u64::from(op as u32) {
                    CONTROL => op == CONTROL,
                    REGION_READ | REGION_WRITE => {
                        !data.is_empty() && data.len() % block::SECTOR == 0
                    }
                    REGION_FLUSH => argument == 0 && data.is_empty(),
                    _ => false,
                };
                if !allowed || !valid {
                    return Err(Failure::Invalid);
                }
                let _order = self.order.lock().map_err(|_| Failure::Unknown)?;
                return self.link.exchange(op, argument, data);
            }
            Role::Registration
                if op == platform::storage::CONTROL && argument == 0 && data.len() == 40 =>
            {
                let operation = u16::from_le_bytes([data[0], data[1]]);
                if !matches!(
                    operation,
                    mnu_abi::STORAGE_CONTROL_INSPECT
                        | mnu_abi::STORAGE_CONTROL_CREATE_PARTITION
                        | mnu_abi::STORAGE_CONTROL_DELETE_PARTITION
                        | mnu_abi::STORAGE_CONTROL_INSTALL_PARTITION
                ) || self.registration.claim(
                    block::QUERY,
                    sender,
                    platform::ipc::endpoint_alive,
                )? != 2
                {
                    return Err(Failure::Invalid);
                }
                let _order = self.order.lock().map_err(|_| Failure::Unknown)?;
                return self.link.exchange(op, 0, data);
            }
            Role::Registration if data.is_empty() => {
                if argument != self.link.generation() {
                    return Err(Failure::Invalid);
                }
                let result = self.registration.claim(op, sender, platform::ipc::endpoint_alive);
                #[cfg(all(feature = "cext-acceptance", not(feature = "system-only-test")))]
                if op == block::COMMIT && result == Ok(2) {
                    // The first manager must recover a committed transition
                    // whose outcome was not conveyed to its caller.
                    static LOSE_FIRST: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(true);
                    if LOSE_FIRST.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        return Err(Failure::Unknown);
                    }
                }
                return result;
            }
            Role::Registration => return Err(Failure::Invalid),
        };
        if !region.permits(op, argument, data.len()) || data.len() > self.link.maximum() {
            return Err(Failure::Invalid);
        }
        let command = match op {
            block::INFO => {
                return Ok(region.sectors
                    | if region.read_only {
                        block::READ_ONLY
                    } else {
                        0
                    });
            }
            block::ORIGIN => {
                if region.read_only {
                    7
                } else {
                    8
                }
            }
            block::READ if region.read_only => 2,
            block::READ => 3,
            block::WRITE => 4,
            block::FLUSH => 5,
            block::DIRECTORY_EPOCH | block::DIRECTORY_SUBMIT => op,
            _ => return Err(Failure::Invalid),
        };
        let _order = self.order.lock().map_err(|_| Failure::Unknown)?;
        self.link.exchange(command, argument, data)
    }

    fn worker(self: Arc<Self>, role: Role) -> Result<u32, Failure> {
        let (ready, started) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("boot-media".into())
            .spawn(move || {
                let Ok(endpoint) = platform::ipc::create_handle() else {
                    return;
                };
                if ready.send(endpoint).is_err() {
                    return;
                }
                platform::domain::serve(
                    endpoint,
                    self.link.generation(),
                    |sender, op, argument, bytes| self.serve(role, sender, op, argument, bytes),
                );
            })
            .map_err(|_| Failure::Invalid)?;
        started.recv().map_err(|_| Failure::Invalid)
    }
}

static ENDPOINTS: OnceLock<[u32; block::BOOT_KEYS.len()]> = OnceLock::new();

pub(super) fn start() -> Result<(), Failure> {
    let endpoint = platform::handle::inherited(BOOT_CONNECTION).map_err(|_| Failure::Invalid)?;
    let link = crate::media::Media::open(Connection::connect(endpoint)?)?;
    let description = link.exchange(1, 0, &mut [])?;
    let system_sectors = u64::from(description as u32);
    let data_sectors = if cfg!(feature = "system-only-test") {
        0
    } else {
        if description >> 32 != 1 {
            return Err(Failure::Invalid);
        }
        let count = link.exchange(6, 0, &mut [])?;
        if count == 0 || count > u64::MAX / block::SECTOR as u64 {
            return Err(Failure::Invalid);
        }
        count
    };
    if system_sectors == 0 || link.maximum() < block::SECTOR {
        return Err(Failure::Invalid);
    }
    let backend = Arc::new(Backend {
        link,
        system_sectors,
        data_sectors,
        order: Mutex::default(),
        registration: block::Registration::default(),
    });
    if cfg!(feature = "system-only-test") {
        let system = backend.worker(Role::System)?;
        return ENDPOINTS
            .set([system, 0, 0, 0, 0])
            .map_err(|_| Failure::Invalid);
    }
    let ports = [
        Arc::clone(&backend).worker(Role::System)?,
        Arc::clone(&backend).worker(Role::Data)?,
        Arc::clone(&backend).worker(Role::Registration)?,
        Arc::clone(&backend).worker(Role::Catalog)?,
        backend.worker(Role::Update)?,
    ];
    ENDPOINTS.set(ports).map_err(|_| Failure::Invalid)
}

pub(super) fn system() -> Option<u32> {
    ENDPOINTS.get().map(|ports| ports[0])
}

pub(super) fn append(arguments: &mut Vec<String>) {
    use mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX;
    let Some(ports) = ENDPOINTS.get() else {
        platform::process::exit(1);
    };
    let rights = platform::handle::HANDLE_RIGHT_SEND | platform::handle::HANDLE_RIGHT_TRANSFER;
    for (key, handle) in block::BOOT_KEYS.into_iter().zip(ports) {
        arguments.push(format!("{INHERITED_HANDLE_PREFIX}{key}:{handle}:{rights}"));
    }
}

/// A temporary manager relinquishes its registration by exiting. The next
/// manager must adopt the same live provider without spawning another one.
#[cfg(all(feature = "cext-acceptance", not(feature = "system-only-test")))]
pub(super) fn check_handoff() {
    let &[system, data, registration, _, _] = ENDPOINTS.get().unwrap();
    let raw = Connection::connect(system).unwrap();
    let system = block::Device::open(system, true).unwrap();
    let data = block::Device::open(data, false).unwrap();
    let mut first = vec![0; block::MAX_BYTES];
    system.read(0, &mut first).unwrap();
    assert!(system.write(0, &[0; block::SECTOR]).is_err());

    // Bypass the client-side read-only check to exercise the server as well.
    let mut sector = [0; block::SECTOR];
    sector.copy_from_slice(&first[..block::SECTOR]);
    assert!(matches!(
        raw.exchange(block::WRITE, 0, &mut sector),
        Err(Failure::Rejected(_))
    ));

    for expected in [Err(Failure::Unknown), Ok(2)] {
        let (ready, started) = mpsc::sync_channel(0);
        let (done, finish) = mpsc::sync_channel(0);
        let manager = std::thread::spawn(move || {
            let link = Connection::connect(registration).unwrap();
            let owner = link.generation();
            assert_eq!(link.exchange(block::RESERVE, owner, &mut []), Ok(1));
            ready.send(()).unwrap();
            finish.recv().unwrap();
            assert_eq!(link.exchange(block::COMMIT, owner, &mut []), expected);
            assert_eq!(link.exchange(block::QUERY, owner, &mut []), Ok(2));
        });
        started.recv().unwrap();
        let other = Connection::connect(registration).unwrap();
        assert!(matches!(
            other.exchange(block::RESERVE, other.generation(), &mut []),
            Err(Failure::Rejected(_))
        ));
        let mut sector = [0; block::SECTOR];
        let last = data.sectors() - 1;
        data.read(last, &mut sector).unwrap();
        let original = sector;
        // The acceptance image is disposable and Data is still unmounted.
        data.write(last, &original).unwrap();
        data.flush().unwrap();
        sector.fill(0);
        data.read(last, &mut sector).unwrap();
        assert_eq!(sector, original);
        done.send(()).unwrap();
        let mut second = vec![0; block::MAX_BYTES];
        system.read(0, &mut second).unwrap();
        assert!(first == second);
        manager.join().unwrap();
    }
}
