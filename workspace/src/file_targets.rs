//! Exact destination authority. Only native Handle attachments select a target;
//! the retained directory and one basename never come from a later request.
use super::{OwnedObjectHandle, PosixClient, SyscallEndpointTransport, error, platform, protocol};
use mochios_posix_client::{FileRevision as Revision, ObjectHandleAttachment, OpenAtBase, RenameGuard, StatAtBase, file_revision};
use mochios_posix_protocol as p;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use workspace_service::save_transaction::{Backend, Transaction};

type Client = PosixClient<SyscallEndpointTransport>;
// ProviderObjectIdentify returns negative values for errors. Keep bit 63 clear.
const TAG: u64 = 1 << 60;
const SEQUENCE_LIMIT: u64 = 1 << 60;
const _: () = assert!(TAG & (SEQUENCE_LIMIT - 1) == 0);
const _: () = assert!(TAG | (SEQUENCE_LIMIT - 1) <= i64::MAX as u64);
const LIMIT: usize = 256;
pub const RIGHTS: u64 = mnu_abi::HANDLE_RIGHT_CONTROL
    | mnu_abi::HANDLE_RIGHT_DUPLICATE
    | mnu_abi::HANDLE_RIGHT_TRANSFER;
pub const FILE_RIGHTS: u64 = mnu_abi::HANDLE_RIGHT_READ
    | mnu_abi::HANDLE_RIGHT_WRITE
    | mnu_abi::HANDLE_RIGHT_SEEK
    | mnu_abi::HANDLE_RIGHT_DUPLICATE
    | mnu_abi::HANDLE_RIGHT_TRANSFER;

struct Stage {
    file: ObjectHandleAttachment<u32>,
    _owned: OwnedObjectHandle,
}

struct Target {
    expected: Option<Revision>,
    parent: ObjectHandleAttachment<u32>,
    _owned: OwnedObjectHandle,
    save: Transaction<Stage>,
}

struct DirectoryBackend<'a> {
    expected: &'a mut Option<Revision>,
    client: &'a Client,
    parent: ObjectHandleAttachment<u32>,
}
impl Backend for DirectoryBackend<'_> {
    type File = Stage;
    type Error = u64;
    fn create(&mut self, name: &str, mode: u32) -> Result<Stage, u64> {
        let file = self
            .client
            .open_at(
                OpenAtBase::Directory(self.parent),
                p::OPEN_READ
                    | p::OPEN_WRITE
                    | p::OPEN_CREATE
                    | p::OPEN_EXCLUSIVE
                    | p::OPEN_NOFOLLOW
                    | p::OPEN_BENEATH,
                mode,
                name,
            )
            .map_err(error::posix_errno)?;
        Ok(Stage {
            file,
            _owned: OwnedObjectHandle(file.handle),
        })
    }
    fn sync_file(&mut self, file: &Stage) -> Result<(), u64> {
        self.client.fsync(file.file).map_err(error::posix_errno)
    }
    fn rename(&mut self, stage: &Stage, from: &str, to: &str) -> Result<(), u64> {
        let source = self.client.fstat(stage.file).map_err(error::posix_errno)?;
        let guard = RenameGuard {
            source: file_revision(source).ok_or(5u64)?,
            destination: *self.expected,
        };
        *self.expected = self.client
            .rename_at_checked(
                StatAtBase::Directory(self.parent),
                from,
                StatAtBase::Directory(self.parent),
                to,
                Some(guard),
            )
            .map_err(error::posix_errno)?;
        Ok(())
    }
    fn remove(&mut self, stage: &Stage, name: &str) -> Result<(), u64> {
        let status = self.client.fstat(stage.file).map_err(error::posix_errno)?;
        let node = file_revision(status).ok_or(5u64)?.node_id;
        match self.client.unlink_at_checked(StatAtBase::Directory(self.parent), 0, name, Some(node)) {
            // A missing or replaced name is no longer ours to clean up.
            Ok(()) | Err(mochios_posix_client::ClientError::Remote(-2 | -116)) => Ok(()),
            // Sticky directories may refuse removal before reporting a stale
            // identity. Only release the stage if a read confirms the change.
            Err(mochios_posix_client::ClientError::Remote(-1)) => {
                match self.client.stat_at(StatAtBase::Directory(self.parent), p::STAT_NOFOLLOW, name) {
                    Ok(now) if (now.device, now.inode) != (status.device, status.inode) => Ok(()),
                    Err(mochios_posix_client::ClientError::Remote(-2)) => Ok(()),
                    _ => Err(1),
                }
            }
            Err(error) => Err(error::posix_errno(error)),
        }
    }
    fn sync_directory(&mut self) -> Result<(), u64> {
        self.client.fsync(self.parent).map_err(error::posix_errno)
    }
}

pub struct Targets {
    endpoint: Option<u32>,
    next: u64,
    targets: BTreeMap<u64, Target>,
}

impl Targets {
    pub fn new() -> Self {
        Self {
            endpoint: platform::ipc::create_handle().ok(),
            next: 1,
            targets: BTreeMap::new(),
        }
    }

    fn begin(target: &mut Target, client: &Client) -> Result<ObjectHandleAttachment<u32>, u64> {
        let mut random = [0; 16];
        platform::random::fill(&mut random).map_err(error::native_errno)?;
        let name = format!(".mochios-save-{}", super::hex_encode(&random));
        let mut backend = DirectoryBackend {
            client,
            parent: target.parent,
            expected: &mut target.expected,
        };
        let file = target.save.begin(&mut backend, name)?.file;
        let handle = match platform::handle::duplicate(file.handle, file.rights & FILE_RIGHTS) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = target.save.abort(&mut backend);
                return Err(error::native_errno(error));
            }
        };
        let delivered = ObjectHandleAttachment {
            handle,
            rights: file.rights & FILE_RIGHTS,
        };
        Ok(delivered)
    }

    fn abort(target: &mut Target, client: &Client) -> Result<(), u64> {
        target.save.abort(&mut DirectoryBackend {
            client,
            parent: target.parent,
            expected: &mut target.expected,
        })
    }

    fn commit(target: &mut Target, client: &Client) -> Result<(), u64> {
        if target.save.commit(&mut DirectoryBackend {
            client,
            parent: target.parent,
            expected: &mut target.expected,
        })? {
            Ok(())
        } else {
            Err(22)
        }
    }

    /// Opens the selection under a retained home root, then pins its parent.
    /// A writable destination is a separate native object, never a directory
    /// Handle or a process-wide capability lent to the application.
    pub fn select(
        &mut self,
        client: &Client,
        path: &str,
        mode: u16,
    ) -> Result<
        (
            ObjectHandleAttachment<u32>,
            Option<ObjectHandleAttachment<u32>>,
        ),
        (&'static str, u64),
    > {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|p| fs::canonicalize(p).ok())
            .ok_or(("Invalid file or folder.", 13u64))?;
        let relative = Path::new(path).strip_prefix(&home).map_err(|_| ("Select a folder in your home directory.", 13u64))?;
        let name = relative
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !matches!(*s, "." | ".."))
            .ok_or(("Invalid file or folder.", 22u64))?
            .to_owned();
        let root = client
            .open_at(
                OpenAtBase::ProcessRoot,
                p::OPEN_READ | p::OPEN_DIRECTORY | p::OPEN_NOFOLLOW,
                0,
                home.as_os_str().as_encoded_bytes(),
            )
            .map_err(|e| ("Cannot open the home folder.", error::posix_errno(e)))?;
        let _root = OwnedObjectHandle(root.handle);
        let parent_path = relative
            .parent()
            .filter(|s| !s.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = client
            .open_at(
                OpenAtBase::Directory(root),
                p::OPEN_READ | p::OPEN_DIRECTORY | p::OPEN_BENEATH,
                0,
                parent_path.as_os_str().as_encoded_bytes(),
            )
            .map_err(|e| ("Cannot open the selected folder.", error::posix_errno(e)))?;
        let owned = OwnedObjectHandle(parent.handle);
        let flags = p::OPEN_READ | p::OPEN_NOFOLLOW | p::OPEN_NONBLOCK | p::OPEN_BENEATH;
        let opened = if mode == protocol::FILE_PANEL_MODE_SAVE {
            None
        } else {
            let file = if mode == protocol::FILE_PANEL_MODE_EDIT {
                match client.open_at(
                    OpenAtBase::Directory(parent),
                    flags | p::OPEN_WRITE,
                    0,
                    &name,
                ) {
                    Err(mochios_posix_client::ClientError::Remote(-13 | -30)) => {
                        client.open_at(OpenAtBase::Directory(parent), flags, 0, &name)
                    }
                    result => result,
                }
            } else {
                client.open_at(OpenAtBase::Directory(parent), flags, 0, &name)
            }
            .map_err(|e| ("Cannot open the selected file.", error::posix_errno(e)))?;
            let owner = OwnedObjectHandle(file.handle);
            let metadata = client.fstat(file).map_err(|e| ("Cannot inspect the selected file.", error::posix_errno(e)))?;
            if metadata.mode & 0o170000 != 0o100000 {
                return Err(("Cannot use this destination.", 13));
            }
            Some((file, owner))
        };
        let writable = mode == protocol::FILE_PANEL_MODE_SAVE
            || opened
                .as_ref()
                .is_some_and(|(file, _)| file.rights & mnu_abi::HANDLE_RIGHT_WRITE != 0);
        if !writable {
            let (file, owner) = opened.ok_or(("Invalid file or folder.", 22u64))?;
            std::mem::forget(owner);
            return Ok((
                ObjectHandleAttachment {
                    handle: file.handle,
                    rights: file.rights & (FILE_RIGHTS & !mnu_abi::HANDLE_RIGHT_WRITE),
                },
                None,
            ));
        }
        if self.targets.len() >= LIMIT || self.next >= SEQUENCE_LIMIT {
            return Err(("Cannot use this destination.", 28));
        }
        let id = TAG | self.next;
        self.next += 1;
        let native =
            platform::handle::create_provider_object(self.endpoint.ok_or(("Invalid file or folder.", 11u64))?, id, RIGHTS)
                .map_err(|e| ("Cannot create the save target.", error::native_errno(e)))?;
        let native_owner = OwnedObjectHandle(native);
        let (mode, expected) = if let Some((file, _)) = opened.as_ref() {
            let status = client.fstat(*file).map_err(|e| ("Cannot inspect file access.", error::posix_errno(e)))?;
            (status.mode & 0o777, Some(file_revision(status).ok_or(("Cannot inspect the file revision.", 5u64))?))
        } else {
            match client.stat_at(StatAtBase::Directory(parent), p::STAT_NOFOLLOW, &name) {
                Ok(status) if status.mode & 0o170000 == 0o100000 => (status.mode & 0o777, Some(file_revision(status).ok_or(("Cannot inspect the file revision.", 5u64))?)),
                Err(mochios_posix_client::ClientError::Remote(-2)) => (0o600, None),
                Ok(_) => return Err(("Cannot use this destination.", 13)),
                Err(error) => return Err(("Cannot inspect the destination.", error::posix_errno(error))),
            }
        };
        let mut target = Target {
            expected,
            parent,
            _owned: owned,
            save: Transaction::new(name, mode),
        };
        let file = match opened {
            Some((file, owner)) => {
                std::mem::forget(owner);
                Ok(ObjectHandleAttachment {
                    handle: file.handle,
                    rights: file.rights & (FILE_RIGHTS & !mnu_abi::HANDLE_RIGHT_WRITE),
                })
            }
            None => Self::begin(&mut target, client),
        };
        let file = match file {
            Ok(file) => file,
            Err(error) => return Err(("Cannot prepare a temporary file.", error)),
        };
        self.targets.insert(id, target);
        std::mem::forget(native_owner);
        Ok((
            file,
            Some(ObjectHandleAttachment {
                handle: native,
                rights: RIGHTS,
            }),
        ))
    }

    pub fn release(
        &mut self,
        bytes: &[u8],
        objects: &platform::ipc::IpcObjectHandles,
        client: &Client,
    ) -> bool {
        if objects.delivery_flags != mnu_abi::IPC_DELIVERY_NATIVE_OBJECT || objects.count != 0 {
            return false;
        }
        let Ok((header, payload)) = mnu_abi::provider::RequestHeader::decode(bytes) else {
            return false;
        };
        if header.object_id & !(SEQUENCE_LIMIT - 1) != TAG {
            return false;
        }
        if header.opcode == mnu_abi::provider::OP_RELEASE && payload.is_empty() {
            if let Some(mut target) = self.targets.remove(&header.object_id) {
                let _ = Self::abort(&mut target, client);
            }
        }
        true
    }

    pub fn execute(
        &mut self,
        opcode: u16,
        payload: &[u8],
        objects: &platform::ipc::IpcObjectHandles,
        client: &Client,
    ) -> Result<Option<ObjectHandleAttachment<u32>>, u64> {
        if !payload.is_empty() || !objects.is_user_delivery() || objects.count != 1 {
            return Err(22);
        }
        let object = objects.handles[0];
        if object.handle == 0
            || object.reserved != 0
            || object.rights != mnu_abi::HANDLE_RIGHT_CONTROL
        {
            return Err(13);
        }
        let id = platform::handle::identify_provider_object(object.handle)
            .map_err(error::native_errno)?;
        let target = self.targets.get_mut(&id).ok_or(13u64)?;
        match opcode {
            protocol::OP_FILE_TARGET_BEGIN => Self::begin(target, client).map(Some),
            protocol::OP_FILE_TARGET_COMMIT => Self::commit(target, client).map(|_| None),
            protocol::OP_FILE_TARGET_ABORT => Self::abort(target, client).map(|_| None),
            _ => Err(22),
        }
    }
}
