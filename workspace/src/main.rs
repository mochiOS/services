use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mochi_user_platform as platform;
use mochios_posix_client::{
    Client as PosixClient, ObjectHandleAttachment, SyscallEndpointTransport,
};
use mochios_workspace_protocol as protocol;

mod error;
mod session;
mod file_targets;
mod association_confirmation;
mod crash_notifications;
use error::{io_errno as errno, posix_errno as posix_client_errno};

const CLIPBOARD_READ: &str = "clipboard.read";
const CLIPBOARD_WRITE: &str = "clipboard.write";
const ASSOCIATIONS_READ: &str = "file-association.read";
const ASSOCIATIONS_WRITE: &str = "file-association.write";
const DATABASE_MAGIC: &[u8; 8] = b"MWASSOC1";
const APPLICATIONS_ROOT: &str = "/applications";
const SYSTEM_APPLICATIONS_ROOT: &str = "/system/applications";
const CAPABILITY_SERVICE_NAME: &str = "capability.service";
const COMPOSITOR_SERVICE_NAME: &str = "compositor.service";
const FILES_ENTRY_PATH: &str = "/system/applications/Files.app/entry.elf";
const COMPOSITOR_BEGIN_PROCESS_MODAL: u32 = 124;
const COMPOSITOR_END_PROCESS_MODAL: u32 = 125;
const SPAWN_APP_OPCODE: u32 = 0x4150_5053;
const SPAWN_APP_HEADER_LEN: usize = 24;
const EXEC_MANIFEST_ENV_PREFIX: &str = "__MNU_EXEC_ENV=";
const SESSION_ENVIRONMENT_NAMES: [&str; 4] = ["HOME", "USER", "LOGNAME", "SHELL"];
const MAX_PENDING_FILE_PANELS: usize = 64;
const NOTIFICATIONS_MAGIC: &[u8; 8] = b"MWNOTI1\0";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Association {
    extension: String,
    content_type: String,
    bundle_id: String,
    roles: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstalledApplication {
    name: String,
    bundle_id: String,
    entry_path: String,
    associations: Vec<Association>,
}

#[derive(Debug)]
struct ClipboardTransaction {
    id: u64,
    owner_process: u64,
    content_type: String,
    expected: usize,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct PendingFilePanel {
    requester_endpoint: Option<u64>,
    grant_endpoint: u64,
    requester_process: u64,
    request_id: u64,
    selection_delivered: bool,
    picker_process: u64,
    token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
    mode: u16,
    allowed_content_types: String,
    object_reply: bool,
    requester_image: platform::syscall::ProcessImageInfo,
}

#[derive(Debug)]
struct RegisteredControlCenterCard {
    owner: (u8, [u8; 32], Vec<u8>),
    bundle_id: String,
    item_id: String,
    title: String,
    body: String,
}

#[derive(Debug)]
struct OwnedObjectHandle(platform::handle::Handle);

impl OwnedObjectHandle {
    fn raw(&self) -> platform::handle::Handle {
        self.0
    }
}

impl Drop for OwnedObjectHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            let _ = platform::handle::close(self.0);
            self.0 = 0;
        }
    }
}

#[derive(Debug)]
struct PendingDocument {
    handle: OwnedObjectHandle,
    path: String,
    content_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NotificationRecord {
    id: u64,
    created_at: u64,
    read: bool,
    bundle_id: String,
    title: String,
    body: String,
}

struct WorkspaceService {
    endpoint: u64,
    posix: PosixClient<SyscallEndpointTransport>,
    session: session::Session,
    clipboard_generation: u64,
    clipboard_content_type: String,
    clipboard: Vec<u8>,
    transaction: Option<ClipboardTransaction>,
    next_transaction: u64,
    associations: Vec<Association>,
    association_path: PathBuf,
    pending_file_panels: Vec<PendingFilePanel>,
    next_file_panel_token: u64,
    file_targets: file_targets::Targets,
    pending_associations: Vec<association_confirmation::Pending>,
    application_endpoints: BTreeMap<u64, u64>,
    pending_documents: BTreeMap<u64, PendingDocument>,
    control_center_cards: BTreeMap<(String, String), RegisteredControlCenterCard>,
    notifications: Vec<NotificationRecord>,
    next_notification_id: u64,
    notification_path: PathBuf,
    notification_settings_path: PathBuf,
    notification_focus_enabled: bool,
    notification_disabled_applications: BTreeSet<String>,
}

impl WorkspaceService {
    fn load(
        endpoint: u64,
        posix: PosixClient<SyscallEndpointTransport>,
        session: session::Session,
    ) -> Self {
        let association_path = association_path();
        let associations = fs::read(&association_path)
            .ok()
            .and_then(|bytes| decode_associations(&bytes).ok())
            .unwrap_or_default();
        let notification_path = workspace_user_path("notifications.db");
        let notifications = fs::read(&notification_path)
            .ok()
            .and_then(|bytes| decode_notifications(&bytes).ok())
            .unwrap_or_default();
        let notification_settings_path = workspace_user_path("notification-settings.db");
        let (notification_focus_enabled, notification_disabled_applications) =
            fs::read(&notification_settings_path)
                .ok()
                .and_then(|bytes| {
                    let settings = protocol::decode_notification_settings(&bytes).ok()?;
                    Some((
                        settings.focus_enabled,
                        settings
                            .disabled_bundle_ids
                            .lines()
                            .map(str::to_owned)
                            .collect(),
                    ))
                })
                .unwrap_or_default();
        let next_notification_id = notifications
            .iter()
            .map(|notification| notification.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        Self {
            endpoint,
            posix,
            session,
            clipboard_generation: 0,
            clipboard_content_type: String::new(),
            clipboard: Vec::new(),
            transaction: None,
            next_transaction: 1,
            associations,
            association_path,
            pending_file_panels: Vec::new(),
            next_file_panel_token: 1,
            file_targets: file_targets::Targets::new(),
            pending_associations: Vec::new(),
            application_endpoints: BTreeMap::new(),
            pending_documents: BTreeMap::new(),
            control_center_cards: BTreeMap::new(),
            notifications,
            next_notification_id,
            notification_path,
            notification_settings_path,
            notification_focus_enabled,
            notification_disabled_applications,
        }
    }

    fn handle(
        &mut self,
        sender: u64,
        request: protocol::Message<'_>,
        handles: &mut platform::ipc::IpcObjectHandles,
    ) {
        if !self.session.permits(&self.posix, sender) {
            // Foreign sessions receive no clipboard generation or other
            // session state, including through denied/unknown operations.
            let mut reply = [0u8; protocol::HEADER_LEN + 24];
            if let Ok(length) = protocol::encode_status(
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
                0,
                &mut reply,
            ) {
                let _ = platform::ipc::reply(sender, &reply[..length]);
            }
            return;
        }
        self.expire_associations();
        let capability = match request.opcode {
            protocol::OP_CLIPBOARD_SNAPSHOT | protocol::OP_CLIPBOARD_READ => CLIPBOARD_READ,
            protocol::OP_CLIPBOARD_SET_BEGIN
            | protocol::OP_CLIPBOARD_SET_CHUNK
            | protocol::OP_CLIPBOARD_SET_COMMIT => CLIPBOARD_WRITE,
            protocol::OP_ASSOCIATION_RESOLVE
            | protocol::OP_ASSOCIATION_HANDLERS
            | protocol::OP_DOCUMENT_OPEN => ASSOCIATIONS_READ,
            protocol::OP_FILE_PANEL
            | protocol::OP_ASSOCIATION_REQUEST
            | protocol::OP_ASSOCIATION_REMOVE_REQUEST
            | protocol::OP_ASSOCIATION_CONFIRM
            | protocol::OP_FILE_PANEL_OBJECT
            | protocol::OP_FILE_PANEL_COMPLETE
            | protocol::OP_FILE_PANEL_FINISH
            | protocol::OP_FILE_PANEL_RETRY
            | protocol::OP_FILE_TARGET_BEGIN
            | protocol::OP_FILE_TARGET_COMMIT
            | protocol::OP_FILE_TARGET_ABORT
            | protocol::OP_APPLICATION_REGISTER
            | protocol::OP_APPLICATION_ACTIVATE => "ipc.client",
            protocol::OP_APPLICATION_LAUNCH | protocol::OP_CONTROL_CENTER_CARD_REFRESH => "process.spawn",
            protocol::OP_CONTROL_CENTER_CARD_REGISTER => "control-center.register",
            protocol::OP_CONTROL_CENTER_CARD_SNAPSHOT => "control-center.read",
            protocol::OP_NOTIFICATION_POST => "notification.send",
            protocol::OP_NOTIFICATION_SNAPSHOT
            | protocol::OP_NOTIFICATION_SETTINGS_SNAPSHOT => "control-center.read",
            protocol::OP_NOTIFICATION_MARK_ALL_READ
            | protocol::OP_NOTIFICATION_REMOVE
            | protocol::OP_NOTIFICATION_CLEAR
            | protocol::OP_NOTIFICATION_FOCUS_SET
            | protocol::OP_NOTIFICATION_APPLICATION_SET => "notification.manage",
            protocol::OP_ASSOCIATION_SET | protocol::OP_ASSOCIATION_REMOVE => ASSOCIATIONS_WRITE,
            _ => {
                self.reply_status(
                    sender,
                    request.request_id,
                    mochi_user_syscall::EINVAL as i32,
                    0,
                );
                return;
            }
        };
        if platform::capability::check_thread(sender, capability) != Ok(1) {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        }

        match request.opcode {
            protocol::OP_CLIPBOARD_SET_BEGIN => self.clipboard_begin(sender, request),
            protocol::OP_CLIPBOARD_SET_CHUNK => self.clipboard_chunk(sender, request),
            protocol::OP_CLIPBOARD_SET_COMMIT => self.clipboard_commit(sender, request),
            protocol::OP_CLIPBOARD_SNAPSHOT => self.clipboard_snapshot(sender, request),
            protocol::OP_CLIPBOARD_READ => self.clipboard_read(sender, request),
            protocol::OP_ASSOCIATION_SET | protocol::OP_ASSOCIATION_REMOVE => self.reply_status(sender, request.request_id, -95, 0),
            protocol::OP_ASSOCIATION_REQUEST | protocol::OP_ASSOCIATION_REMOVE_REQUEST => {
                if handles.count != 0 { self.reply_status(sender, request.request_id, -22, 0); }
                else { self.request_association(sender, request, request.opcode == protocol::OP_ASSOCIATION_REMOVE_REQUEST); }
            }
            protocol::OP_ASSOCIATION_CONFIRM => self.confirm_association(sender, request),
            protocol::OP_ASSOCIATION_RESOLVE => self.association_resolve(sender, request),
            protocol::OP_ASSOCIATION_HANDLERS => self.association_handlers(sender, request),
            protocol::OP_DOCUMENT_OPEN => self.document_open(sender, request, handles),
            protocol::OP_FILE_PANEL => self.file_panel(sender, request),
            protocol::OP_FILE_PANEL_OBJECT => self.file_panel(sender, request),
            protocol::OP_FILE_PANEL_COMPLETE => self.file_panel_complete(sender, request),
            protocol::OP_FILE_PANEL_FINISH => self.file_panel_finish(sender, request),
            protocol::OP_FILE_PANEL_RETRY => self.file_panel_retry(sender, request),
            protocol::OP_FILE_TARGET_BEGIN | protocol::OP_FILE_TARGET_COMMIT | protocol::OP_FILE_TARGET_ABORT => {
                match self.file_targets.execute(request.opcode, request.payload, handles, &self.posix) {
                    Ok(Some(file)) => {
                        let mut reply = [0; protocol::HEADER_LEN];
                        let length = protocol::encode(protocol::OP_FILE_TARGET_FILE, request.request_id, 0, &[], &mut reply).expect("fixed header");
                        let mut outgoing = platform::ipc::IpcObjectHandles::default();
                        outgoing.count = 1;
                        outgoing.handles[0] = platform::ipc::IpcObjectHandle { handle: file.handle, reserved: 0, rights: file.rights };
                        let _ = platform::ipc::reply_object_handles(sender, &reply[..length], &outgoing);
                        let _ = platform::handle::close(file.handle);
                    }
                    Ok(None) => self.reply_status(sender, request.request_id, 0, 0),
                    Err(status) => self.reply_status(sender, request.request_id, -(status as i32), 0),
                }
            }
            protocol::OP_APPLICATION_REGISTER => self.application_register(sender, request),
            protocol::OP_APPLICATION_ACTIVATE => self.application_activate(sender, request),
            protocol::OP_CONTROL_CENTER_CARD_REFRESH => {
                let result = if platform::capability::check_thread(sender, "control-center.read") == Ok(1)
                    && platform::execution_peer::capture_builtin(sender, b"org.mochios.binder").is_ok()
                {
                    refresh_card(request.payload)
                } else {
                    Err(platform::syscall::EACCES)
                };
                match result {
                    Ok(pid) => self.reply_status(sender, request.request_id, 0, pid),
                    Err(code) => self.reply_status(sender, request.request_id, code as i32, 0),
                }
            }
            protocol::OP_APPLICATION_LAUNCH => {
                let result = std::str::from_utf8(request.payload)
                    .ok()
                    .filter(|id| valid_identifier(id, protocol::MAX_BUNDLE_ID_LEN))
                    .ok_or(platform::syscall::EINVAL)
                    .and_then(|id| {
                        installed_applications()
                            .into_iter()
                            .find(|app| app.bundle_id == id)
                            .ok_or(platform::syscall::ENOENT)
                    })
                    .and_then(|app| launch_application(&app));
                match result {
                    Ok(pid) => self.reply_status(sender, request.request_id, 0, pid),
                    Err(code) => self.reply_status(sender, request.request_id, code as i32, 0),
                }
            }
            protocol::OP_CONTROL_CENTER_CARD_REGISTER => {
                self.control_center_card_register(sender, request)
            }
            protocol::OP_CONTROL_CENTER_CARD_SNAPSHOT => {
                self.control_center_card_snapshot(sender, request)
            }
            protocol::OP_NOTIFICATION_POST => self.notification_post(sender, request),
            protocol::OP_NOTIFICATION_SNAPSHOT => self.notification_snapshot(sender, request),
            protocol::OP_NOTIFICATION_MARK_ALL_READ => {
                self.notification_mark_all_read(sender, request)
            }
            protocol::OP_NOTIFICATION_REMOVE => self.notification_remove(sender, request),
            protocol::OP_NOTIFICATION_CLEAR => self.notification_clear(sender, request),
            protocol::OP_NOTIFICATION_SETTINGS_SNAPSHOT => {
                self.notification_settings_snapshot(sender, request)
            }
            protocol::OP_NOTIFICATION_FOCUS_SET => self.notification_focus_set(sender, request),
            protocol::OP_NOTIFICATION_APPLICATION_SET => {
                self.notification_application_set(sender, request)
            }
            _ => unreachable!(),
        }
    }

    fn control_center_card_register(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(card) = protocol::decode_control_center_card(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        if !valid_control_center_card(card) {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let Ok(peer) = platform::execution_peer::capture(sender) else {
            self.reply_status(sender, request.request_id, mochi_user_syscall::EACCES as i32, 0);
            return;
        };
        let identity = &peer.context;
        if identity.package_id.get(..identity.package_id_len as usize) != Some(card.bundle_id.as_bytes()) {
            self.reply_status(sender, request.request_id, mochi_user_syscall::EACCES as i32, 0);
            return;
        }
        // A provider may exit between refreshes. Bind updates to the measured
        // publisher and package across restarts rather than a recycled PID.
        let owner = (identity.provenance, identity.subject_key_id,
            identity.developer_id[..identity.developer_id_len as usize].to_vec());
        let key = (card.bundle_id.to_owned(), card.item_id.to_owned());
        if self
            .control_center_cards
            .get(&key)
            .is_some_and(|existing| existing.owner != owner)
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        }
        let registered = RegisteredControlCenterCard {
            owner,
            bundle_id: key.0.clone(),
            item_id: key.1.clone(),
            title: card.title.to_owned(),
            body: card.body.to_owned(),
        };
        self.control_center_cards.insert(key, registered);
        self.reply_status(sender, request.request_id, 0, 0);
    }

    fn control_center_card_snapshot(&self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let mut payload = vec![0u8; 4];
        let mut encoded_count = 0u16;
        for card in self
            .control_center_cards
            .values()
            .take(protocol::MAX_CONTROL_CENTER_CARDS)
        {
            let mut encoded = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
            let Ok(length) = protocol::encode_control_center_card(
                protocol::ControlCenterCard {
                    bundle_id: &card.bundle_id,
                    item_id: &card.item_id,
                    title: &card.title,
                    body: &card.body,
                },
                &mut encoded,
            ) else {
                continue;
            };
            let Ok(length_u32) = u32::try_from(length) else {
                continue;
            };
            if payload.len().saturating_add(4).saturating_add(length)
                > protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN
            {
                break;
            }
            payload.extend_from_slice(&length_u32.to_le_bytes());
            payload.extend_from_slice(&encoded[..length]);
            encoded_count = encoded_count.saturating_add(1);
        }
        payload[..2].copy_from_slice(&encoded_count.to_le_bytes());
        self.reply(
            sender,
            protocol::OP_CONTROL_CENTER_CARD_SNAPSHOT_RESULT,
            request.request_id,
            &payload,
        );
    }

    fn notification_post(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(notification) = protocol::decode_notification(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let Ok(context) = platform::process::thread_security_context(sender) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        };
        let package_len = context.package_id_len as usize;
        let package = context
            .package_id
            .get(..package_len)
            .and_then(|bytes| core::str::from_utf8(bytes).ok());
        if notification.id != 0
            || notification.created_at != 0
            || notification.read
            || package != Some(notification.bundle_id)
            || notification.title.chars().any(char::is_control)
            || notification
                .body
                .chars()
                .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        if self
            .notification_disabled_applications
            .contains(notification.bundle_id)
        {
            self.reply_status(sender, request.request_id, 0, 0);
            return;
        }

        let id = self.next_notification_id.max(1);
        let record = NotificationRecord {
            id,
            created_at: platform::time::ticks().unwrap_or(0),
            read: false,
            bundle_id: notification.bundle_id.to_owned(),
            title: notification.title.to_owned(),
            body: notification.body.to_owned(),
        };
        let result = update_notifications(&self.notification_path, &mut self.notifications, |items| {
            items.push(record);
            let excess = items.len().saturating_sub(protocol::MAX_NOTIFICATIONS);
            items.drain(..excess);
        });
        if result.is_err() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EIO as i32,
                0,
            );
            return;
        }
        self.next_notification_id = id.saturating_add(1);
        self.reply_status(sender, request.request_id, 0, id);
    }

    fn notification_snapshot(&self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let mut payload = vec![0u8; 4];
        let mut encoded_count = 0u16;
        for notification in self.notifications.iter().rev() {
            let mut encoded = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
            let Ok(length) = protocol::encode_notification(
                protocol::Notification {
                    id: notification.id,
                    created_at: notification.created_at,
                    read: notification.read,
                    bundle_id: &notification.bundle_id,
                    title: &notification.title,
                    body: &notification.body,
                },
                &mut encoded,
            ) else {
                continue;
            };
            if payload.len().saturating_add(4).saturating_add(length)
                > protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN
            {
                break;
            }
            payload.extend_from_slice(&(length as u32).to_le_bytes());
            payload.extend_from_slice(&encoded[..length]);
            encoded_count = encoded_count.saturating_add(1);
        }
        payload[..2].copy_from_slice(&encoded_count.to_le_bytes());
        self.reply(
            sender,
            protocol::OP_NOTIFICATION_SNAPSHOT_RESULT,
            request.request_id,
            &payload,
        );
    }

    fn notification_mark_all_read(&mut self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        self.mutate_notifications(sender, request.request_id, |items| {
            for notification in items {
                notification.read = true;
            }
        });
    }

    fn notification_remove(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(bytes) = <[u8; 8]>::try_from(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let id = u64::from_le_bytes(bytes);
        self.mutate_notifications(sender, request.request_id, |items| {
            items.retain(|notification| notification.id != id);
        });
    }

    fn notification_clear(&mut self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        self.mutate_notifications(sender, request.request_id, Vec::clear);
    }

    fn notification_settings_snapshot(&self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let disabled_bundle_ids = self
            .notification_disabled_applications
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        let mut payload = vec![0u8; protocol::MAX_NOTIFICATION_SETTINGS_LEN];
        let Ok(length) = protocol::encode_notification_settings(
            protocol::NotificationSettings {
                focus_enabled: self.notification_focus_enabled,
                disabled_bundle_ids: &disabled_bundle_ids,
            },
            &mut payload,
        ) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EIO as i32,
                0,
            );
            return;
        };
        self.reply(
            sender,
            protocol::OP_NOTIFICATION_SETTINGS_SNAPSHOT_RESULT,
            request.request_id,
            &payload[..length],
        );
    }

    fn notification_focus_set(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok([enabled]) = <[u8; 1]>::try_from(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        if enabled > 1 {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let previous = self.notification_focus_enabled;
        self.notification_focus_enabled = enabled != 0;
        let status = if self.save_notification_settings().is_ok() {
            0
        } else {
            self.notification_focus_enabled = previous;
            mochi_user_syscall::EIO as i32
        };
        self.reply_status(sender, request.request_id, status, 0);
    }

    fn notification_application_set(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(setting) = protocol::decode_notification_application_setting(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let was_disabled = self
            .notification_disabled_applications
            .contains(setting.bundle_id);
        if setting.enabled {
            self.notification_disabled_applications
                .remove(setting.bundle_id);
        } else {
            self.notification_disabled_applications
                .insert(setting.bundle_id.to_owned());
        }
        let status = if self.save_notification_settings().is_ok() {
            0
        } else {
            if was_disabled {
                self.notification_disabled_applications
                    .insert(setting.bundle_id.to_owned());
            } else {
                self.notification_disabled_applications
                    .remove(setting.bundle_id);
            }
            mochi_user_syscall::EIO as i32
        };
        self.reply_status(sender, request.request_id, status, 0);
    }

    fn save_notification_settings(&self) -> io::Result<()> {
        let disabled_bundle_ids = self
            .notification_disabled_applications
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        let mut bytes = vec![0u8; protocol::MAX_NOTIFICATION_SETTINGS_LEN];
        let length = protocol::encode_notification_settings(
            protocol::NotificationSettings {
                focus_enabled: self.notification_focus_enabled,
                disabled_bundle_ids: &disabled_bundle_ids,
            },
            &mut bytes,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "notification settings"))?;
        persist_private_file(&self.notification_settings_path, &bytes[..length])
    }

    fn mutate_notifications(
        &mut self,
        sender: u64,
        request_id: u64,
        update: impl FnOnce(&mut Vec<NotificationRecord>),
    ) {
        let result = update_notifications(&self.notification_path, &mut self.notifications, update);
        let status = if result.is_ok() {
            0
        } else {
            mochi_user_syscall::EIO as i32
        };
        self.reply_status(sender, request_id, status, 0);
    }

    fn application_register(&mut self, sender: u64, request: protocol::Message<'_>) {
        if request.payload.len() != 8 {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let endpoint = protocol::read_u64(request.payload, 0).ok();
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        let endpoint_process =
            endpoint.and_then(|value| platform::ipc::endpoint_owner_process(value).ok());
        match (endpoint, sender_process, endpoint_process) {
            (Some(endpoint), Some(process), Some(owner))
                if endpoint != 0 && process != 0 && process == owner =>
            {
                self.application_endpoints.insert(process, endpoint);
                self.deliver_pending_document(process);
                self.reply_status(sender, request.request_id, 0, 0);
            }
            _ => self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            ),
        }
    }

    fn deliver_pending_document(&mut self, process: u64) {
        let Some(endpoint) = self.application_endpoints.get(&process).copied() else {
            return;
        };
        let Some(document) = self.pending_documents.get(&process) else {
            return;
        };
        let mut message = vec![
            0u8;
            protocol::DOCUMENT_DELIVERY_PREFIX_LEN
                + document.path.len()
                + document.content_type.len()
        ];
        let Ok(length) = protocol::encode_document_delivery(
            &document.path,
            &document.content_type,
            &mut message,
        ) else {
            platform::logln!("workspace.service: dropping invalid document delivery pid={process}");
            self.pending_documents.remove(&process);
            return;
        };
        let mut handles = platform::ipc::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0] = platform::ipc::IpcObjectHandle {
            handle: document.handle.raw(),
            reserved: 0,
            rights: platform::handle::HANDLE_RIGHT_READ | platform::handle::HANDLE_RIGHT_SEEK,
        };
        if platform::ipc::send_object_handles(endpoint, &message[..length], &handles).is_ok() {
            self.pending_documents.remove(&process);
        } else {
            self.application_endpoints.remove(&process);
            self.pending_documents.remove(&process);
        }
    }

    fn application_activate(&mut self, sender: u64, request: protocol::Message<'_>) {
        if request.payload.len() != 8 {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let Ok(process) = protocol::read_u64(request.payload, 0) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        match self.signal_application_reopen(process) {
            Ok(_) => self.reply_status(sender, request.request_id, 0, 0),
            Err(status) => {
                self.reply_status(sender, request.request_id, -(status as i32), 0);
            }
        }
    }

    fn signal_application_reopen(&mut self, process: u64) -> Result<(), u64> {
        let Some(endpoint) = self.application_endpoints.get(&process).copied() else {
            return Err(error::status_errno(mochi_user_syscall::ENOENT as i64));
        };
        const REOPEN: [u8; 16] = *b"MAPPREOPEN\0\0\0\0\0\0";
        platform::ipc::send(endpoint, &REOPEN)
            .map(|_| ())
            .map_err(|error| {
                self.application_endpoints.remove(&process);
                error::native_errno(error)
            })
    }

    fn clipboard_begin(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Some((total, content_type)) = decode_clipboard_begin(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let Ok(owner_process) = platform::ipc::endpoint_owner_process(sender) else {
            self.reply_status(
                sender,
                request.request_id,
                mochios_posix_protocol::STATUS_EPERM,
                0,
            );
            return;
        };
        let transaction_id = self.next_transaction;
        self.next_transaction = self.next_transaction.wrapping_add(1).max(1);
        self.transaction = Some(ClipboardTransaction {
            id: transaction_id,
            owner_process,
            content_type,
            expected: total,
            bytes: Vec::with_capacity(total),
        });
        self.reply_status(sender, request.request_id, 0, transaction_id);
    }

    fn clipboard_chunk(&mut self, sender: u64, request: protocol::Message<'_>) {
        let owner_process = platform::ipc::endpoint_owner_process(sender).ok();
        let transaction_id = protocol::read_u64(request.payload, 0).ok();
        let offset = protocol::read_u64(request.payload, 8)
            .ok()
            .and_then(|value| usize::try_from(value).ok());
        let bytes = request.payload.get(16..);
        let Some(transaction) = self.transaction.as_mut() else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::ENOENT as i32,
                0,
            );
            return;
        };
        if transaction_id != Some(transaction.id)
            || owner_process != Some(transaction.owner_process)
            || offset != Some(transaction.bytes.len())
            || bytes.is_none_or(|bytes| bytes.is_empty() || bytes.len() > protocol::MAX_CHUNK_BYTES)
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let bytes = bytes.unwrap_or_default();
        if transaction.bytes.len().saturating_add(bytes.len()) > transaction.expected {
            self.reply_status(
                sender,
                request.request_id,
                protocol::STATUS_CAPACITY_EXCEEDED,
                0,
            );
            return;
        }
        transaction.bytes.extend_from_slice(bytes);
        let written = transaction.bytes.len() as u64;
        self.reply_status(sender, request.request_id, 0, written);
    }

    fn clipboard_commit(&mut self, sender: u64, request: protocol::Message<'_>) {
        let owner_process = platform::ipc::endpoint_owner_process(sender).ok();
        let transaction_id = protocol::read_u64(request.payload, 0).ok();
        if request.payload.len() != 8
            || self.transaction.as_ref().map(|transaction| transaction.id) != transaction_id
            || self
                .transaction
                .as_ref()
                .map(|transaction| transaction.owner_process)
                != owner_process
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let transaction = self.transaction.take().expect("validated transaction");
        if transaction.bytes.len() != transaction.expected {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        self.clipboard = transaction.bytes;
        self.clipboard_content_type = transaction.content_type;
        self.clipboard_generation = self.clipboard_generation.wrapping_add(1).max(1);
        self.reply_status(sender, request.request_id, 0, self.clipboard.len() as u64);
    }

    fn clipboard_snapshot(&self, sender: u64, request: protocol::Message<'_>) {
        if !request.payload.is_empty() {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let content_type = self.clipboard_content_type.as_bytes();
        let mut payload = Vec::with_capacity(24 + content_type.len());
        payload.extend_from_slice(&self.clipboard_generation.to_le_bytes());
        payload.extend_from_slice(&(self.clipboard.len() as u64).to_le_bytes());
        payload.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
        payload.extend_from_slice(&[0; 6]);
        payload.extend_from_slice(content_type);
        self.reply(
            sender,
            protocol::OP_CLIPBOARD_METADATA,
            request.request_id,
            &payload,
        );
    }

    fn clipboard_read(&self, sender: u64, request: protocol::Message<'_>) {
        let generation = protocol::read_u64(request.payload, 0).ok();
        let offset = protocol::read_u64(request.payload, 8)
            .ok()
            .and_then(|value| usize::try_from(value).ok());
        let length = protocol::read_u32(request.payload, 16)
            .ok()
            .map(|value| value as usize);
        if request.payload.len() != 24
            || generation != Some(self.clipboard_generation)
            || offset.is_none()
            || length.is_none()
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let offset = offset.unwrap_or(usize::MAX);
        let length = length.unwrap_or(0).min(protocol::MAX_CHUNK_BYTES);
        if offset > self.clipboard.len() {
            self.reply_status(
                sender,
                request.request_id,
                mochios_posix_protocol::STATUS_ERANGE,
                0,
            );
            return;
        }
        let end = offset.saturating_add(length).min(self.clipboard.len());
        let mut payload = Vec::with_capacity(16 + end - offset);
        payload.extend_from_slice(&self.clipboard_generation.to_le_bytes());
        payload.extend_from_slice(&(offset as u64).to_le_bytes());
        payload.extend_from_slice(&self.clipboard[offset..end]);
        self.reply(
            sender,
            protocol::OP_CLIPBOARD_CHUNK,
            request.request_id,
            &payload,
        );
    }

    fn association_resolve(&self, sender: u64, request: protocol::Message<'_>) {
        let Some((extension, content_type, roles)) = decode_association_key(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let applications = installed_applications();
        let Some(bundle_id) = resolve_bundle(
            &self.associations,
            &applications,
            &extension,
            &content_type,
            roles,
        ) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::ENOENT as i32,
                0,
            );
            return;
        };
        let bundle = bundle_id.as_bytes();
        let mut payload = Vec::with_capacity(8 + bundle.len());
        payload.extend_from_slice(&roles.to_le_bytes());
        payload.extend_from_slice(&(bundle.len() as u16).to_le_bytes());
        payload.extend_from_slice(&[0; 4]);
        payload.extend_from_slice(bundle);
        self.reply(
            sender,
            protocol::OP_ASSOCIATION_RESULT,
            request.request_id,
            &payload,
        );
    }

    fn association_handlers(&self, sender: u64, request: protocol::Message<'_>) {
        let Some((extension, content_type, roles)) = decode_association_key(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let applications = installed_applications();
        let mut handlers = matching_handlers(
            &self.associations,
            &applications,
            &extension,
            &content_type,
            roles,
        );
        handlers.truncate(protocol::MAX_ASSOCIATION_HANDLERS);
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&[0; 6]);
        let mut encoded_count = 0u16;
        for application in handlers {
            let bundle = application.bundle_id.as_bytes();
            let name = application.name.as_bytes();
            let record_len = 4usize
                .saturating_add(bundle.len())
                .saturating_add(name.len());
            if protocol::HEADER_LEN
                .saturating_add(payload.len())
                .saturating_add(record_len)
                > protocol::MAX_MESSAGE_LEN
            {
                break;
            }
            payload.extend_from_slice(&(bundle.len() as u16).to_le_bytes());
            payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
            payload.extend_from_slice(bundle);
            payload.extend_from_slice(name);
            encoded_count += 1;
        }
        payload[..2].copy_from_slice(&encoded_count.to_le_bytes());
        self.reply(
            sender,
            protocol::OP_ASSOCIATION_HANDLERS_RESULT,
            request.request_id,
            &payload,
        );
    }

    fn document_open(
        &mut self,
        sender: u64,
        request: protocol::Message<'_>,
        handles: &mut platform::ipc::IpcObjectHandles,
    ) {
        let Some((path, content_type, requested_bundle, roles)) =
            decode_document_open(request.payload)
        else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let required_rights = platform::handle::HANDLE_RIGHT_READ
            | platform::handle::HANDLE_RIGHT_SEEK
            | platform::handle::HANDLE_RIGHT_TRANSFER;
        if handles.count != 1
            || !handles.is_user_delivery()
            || handles.handles[0].handle == 0
            || handles.handles[0].reserved != 0
            || handles.handles[0].rights & required_rights != required_rights
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        }
        match self.posix.fstat(ObjectHandleAttachment {
            handle: handles.handles[0].handle,
            rights: handles.handles[0].rights,
        }) {
            Ok(status) if status.mode & 0o170000 == 0o100000 => {}
            Ok(status) if status.mode & 0o170000 == 0o040000 => {
                self.reply_status(
                    sender,
                    request.request_id,
                    mochios_posix_protocol::STATUS_EISDIR,
                    0,
                );
                return;
            }
            Err(error) => {
                let status = posix_client_errno(error);
                self.reply_status(sender, request.request_id, -(status as i32), 0);
                return;
            }
            Ok(_) => {
                self.reply_status(
                    sender,
                    request.request_id,
                    mochi_user_syscall::EINVAL as i32,
                    0,
                );
                return;
            }
        }
        // The path is display and association metadata only. The attached
        // handle is the sole authority and remains valid across rename/unlink.
        let extension = Path::new(&path)
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let applications = installed_applications();
        let handlers = matching_handlers(
            &self.associations,
            &applications,
            &extension,
            &content_type,
            roles,
        );
        let application = if requested_bundle.is_empty() {
            resolve_bundle(
                &self.associations,
                &applications,
                &extension,
                &content_type,
                roles,
            )
            .and_then(|bundle| handlers.iter().find(|app| app.bundle_id == bundle).copied())
        } else {
            handlers
                .iter()
                .find(|application| application.bundle_id == requested_bundle)
                .copied()
        };
        let Some(application) = application else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::ENOENT as i32,
                0,
            );
            return;
        };
        match launch_application(application) {
            Ok(process_id) => {
                let handle = handles.handles[0].handle;
                handles.handles[0].handle = 0;
                handles.count = 0;
                self.pending_documents.insert(
                    process_id,
                    PendingDocument {
                        handle: OwnedObjectHandle(handle),
                        path,
                        content_type,
                    },
                );
                self.deliver_pending_document(process_id);
                self.reply_status(sender, request.request_id, 0, process_id);
            }
            Err(status) => self.reply_status(sender, request.request_id, -(status as i32), 0),
        }
    }

    fn file_panel(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(options) = protocol::decode_file_panel_request(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let Ok(context) = platform::ipc::endpoint_execution_identity(sender) else {
            self.reply_status(
                sender,
                request.request_id,
                mochios_posix_protocol::STATUS_EPERM,
                0,
            );
            return;
        };
        let Ok(requester_image) = panel_requester_image(sender) else {
            self.reply_status(sender, request.request_id, mochi_user_syscall::EACCES as i32, 0);
            return;
        };
        if context.process_id == 0
            || !options.executable.starts_with('/')
            || options.executable.as_bytes().contains(&0)
            || (!options.initial_directory.is_empty()
                && !options.initial_directory.starts_with('/'))
            || options.title.chars().any(char::is_control)
            || options.suggested_name.contains(['/', '\0'])
            || !valid_file_panel_content_types(options.allowed_content_types)
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        if let Some(picker_process) = self
            .pending_file_panels
            .iter()
            .find(|pending| pending.requester_process == context.process_id)
            .map(|pending| pending.picker_process)
        {
            // A menu command can be delivered twice while its first synchronous
            // request is still settling. Keep the original transaction and
            // bring its trusted picker back instead of launching an orphan.
            let _ = self.signal_application_reopen(picker_process);
            self.reply_status(
                sender,
                request.request_id,
                protocol::STATUS_CAPACITY_EXCEEDED,
                0,
            );
            return;
        }
        if self.pending_file_panels.len() >= MAX_PENDING_FILE_PANELS {
            self.reply_status(
                sender,
                request.request_id,
                protocol::STATUS_CAPACITY_EXCEEDED,
                0,
            );
            return;
        }
        let token_counter = self.next_file_panel_token;
        self.next_file_panel_token = self.next_file_panel_token.wrapping_add(1).max(1);
        let mut token = [0u8; protocol::FILE_PANEL_TOKEN_LEN];
        token[..8].copy_from_slice(&token_counter.to_le_bytes());
        token[8..].copy_from_slice(&(sender ^ context.process_id).to_le_bytes());
        let mut launch_payload = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
        let launch_length = match protocol::encode_file_panel_request(options, &mut launch_payload)
        {
            Ok(length) => length,
            Err(_) => {
                self.reply_status(
                    sender,
                    request.request_id,
                    mochi_user_syscall::EINVAL as i32,
                    0,
                );
                return;
            }
        };
        let argument = format!(
            "--system-file-panel={}:{}:{}",
            self.endpoint,
            hex_encode(&token),
            hex_encode(&launch_payload[..launch_length])
        );
        let picker_process = match launch_executable(FILES_ENTRY_PATH, &[argument]) {
            Ok(process) => process,
            Err(status) => {
                self.reply_status(sender, request.request_id, -(status as i32), 0);
                return;
            }
        };
        // The file transaction remains valid even when the compositor cannot
        // establish process modality. The picker has already been launched;
        // failing the request here would strand that visible window and make
        // the application report that no panel was opened. The trusted picker
        // still authenticates the selection; actual file I/O remains subject
        // to the requester's existing authority until Handle delegation is used.
        let _ = set_process_modal(
            COMPOSITOR_BEGIN_PROCESS_MODAL,
            context.process_id,
            picker_process,
        );
        self.pending_file_panels.push(PendingFilePanel {
            requester_endpoint: Some(sender),
            grant_endpoint: sender,
            requester_process: context.process_id,
            request_id: request.request_id,
            selection_delivered: false,
            picker_process,
            token,
            mode: options.mode,
            allowed_content_types: options.allowed_content_types.to_owned(),
            object_reply: request.opcode == protocol::OP_FILE_PANEL_OBJECT,
            requester_image,
        });
        // The request intentionally remains unanswered until the trusted picker
        // reports a selection or cancellation.
    }

    fn selection_error(&self, sender: u64, request_id: u64, token: [u8; protocol::FILE_PANEL_TOKEN_LEN], stage: &str, status: u64) {
        let text = format!("{stage} (error {status})");
        let mut payload = [0; protocol::FILE_PANEL_FINISH_PREFIX_LEN + 192];
        let finish = protocol::FilePanelFinish { token, status: 1, error: &text };
        if let Ok(n) = protocol::encode_file_panel_finish(finish, &mut payload) {
            // Keep the original message for older pickers. New pickers use the
            // positive errno in the operation-error header to localize the failure.
            let mut reply = [0; protocol::HEADER_LEN + protocol::FILE_PANEL_FINISH_PREFIX_LEN + 192];
            if let Ok(length) = protocol::encode(
                protocol::OP_FILE_PANEL_OPERATION_ERROR, request_id,
                u32::try_from(status).unwrap_or_default(), &payload[..n], &mut reply,
            ) {
                let _ = platform::ipc::reply(sender, &reply[..length]);
            }
        } else {
            self.reply_status(sender, request_id, -(status as i32), 0);
        }
    }

    fn file_panel_complete(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(result) = protocol::decode_file_panel_result(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        let Some(index) = self.pending_file_panels.iter().position(|pending| {
            pending.token == result.token && sender_process == Some(pending.picker_process)
        }) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        };
        if result.status == 1 {
            let pending = self.pending_file_panels.remove(index);
            let _ = set_process_modal(
                COMPOSITOR_END_PROCESS_MODAL,
                pending.requester_process,
                pending.picker_process,
            );
            let _ = self.signal_application_reopen(pending.requester_process);
            if let Some(endpoint) = pending.requester_endpoint {
                self.reply_file_panel_result(endpoint, pending.request_id, 1, pending.token, "");
            }
            self.reply_status(sender, request.request_id, 0, 0);
            return;
        }
        if result.status != 0 {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }

        if self.pending_file_panels[index].requester_endpoint.is_none()
            || self.pending_file_panels[index].selection_delivered
        {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EAGAIN as i32,
                0,
            );
            return;
        }
        let outcome = {
            let pending = &self.pending_file_panels[index];
            if panel_requester_image(pending.grant_endpoint).ok() != Some(pending.requester_image) {
                self.reply_status(sender, request.request_id, mochi_user_syscall::EACCES as i32, 0);
                return;
            }
            validate_panel_selection(pending, result.path).and_then(|path| {
                if !pending.object_reply { require_file_panel_authority(pending)?; }
                Ok(path)
            })
        };
        let path = match outcome {
            Ok(path) => path,
            Err(status) => {
                // Keep both the requesting application and its picker alive so
                // the user can correct the selection and try again.
                self.selection_error(sender, request.request_id, result.token, "Cannot validate this location.", status);
                return;
            }
        };
        let file = if self.pending_file_panels[index].object_reply {
            match self.file_targets.select(&self.posix, &path, self.pending_file_panels[index].mode) {
                Ok(file) => Some(file),
                Err((stage, status)) => { self.selection_error(sender, request.request_id, result.token, stage, status); return; }
            }
        } else { None };
        let pending = &mut self.pending_file_panels[index];
        let requester_endpoint = pending
            .requester_endpoint
            .take()
            .expect("file panel requester checked above");
        let requester_request_id = pending.request_id;
        let token = pending.token;
        let requester_process = pending.requester_process;
        let picker_process = pending.picker_process;
        pending.selection_delivered = true;
        if let Some((file, target)) = file {
            let mut payload = vec![0; protocol::FILE_PANEL_RESULT_PREFIX_LEN + path.len()];
            let length = protocol::encode_file_panel_result(protocol::FilePanelResult { status: 0, token, path: &path }, &mut payload).expect("validated selection");
            let mut output = vec![0; protocol::HEADER_LEN + length];
            let length = protocol::encode(protocol::OP_FILE_PANEL_RESULT, requester_request_id, 0, &payload[..length], &mut output).expect("validated selection");
            let mut objects = platform::ipc::IpcObjectHandles::default();
            objects.count = 1;
            objects.handles[0] = platform::ipc::IpcObjectHandle { handle: file.handle, reserved: 0, rights: file.rights };
            if let Some(target) = target {
                objects.count = 2;
                objects.handles[1] = platform::ipc::IpcObjectHandle { handle: target.handle, reserved: 0, rights: target.rights };
            }
            let _ = platform::ipc::reply_object_handles(requester_endpoint, &output[..length], &objects);
            let _ = platform::handle::close(file.handle);
            if let Some(target) = target { let _ = platform::handle::close(target.handle); }
        } else {
            self.reply_file_panel_result(requester_endpoint, requester_request_id, 0, token, &path);
        }
        // Dismiss the picker as soon as the user confirms a destination. Its
        // event loop must not remain synchronously blocked while the requesting
        // application performs I/O; otherwise every control in the visible
        // picker appears dead. Operation failures are presented by AppCore in
        // the requesting application, just like a native document workflow.
        self.reply_status(sender, request.request_id, 0, 0);
        let _ = set_process_modal(
            COMPOSITOR_END_PROCESS_MODAL,
            requester_process,
            picker_process,
        );
        let _ = self.signal_application_reopen(requester_process);
    }

    fn file_panel_finish(&mut self, sender: u64, request: protocol::Message<'_>) {
        let Ok(finish) = protocol::decode_file_panel_finish(request.payload) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        };
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        let Some(index) = self.pending_file_panels.iter().position(|pending| {
            pending.token == finish.token
                && sender_process == Some(pending.requester_process)
                && pending.requester_endpoint.is_none()
                && pending.selection_delivered
        }) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        };

        self.pending_file_panels.remove(index);
        self.reply_status(sender, request.request_id, 0, 0);
    }

    fn file_panel_retry(&mut self, sender: u64, request: protocol::Message<'_>) {
        if request.payload.len() != protocol::FILE_PANEL_TOKEN_LEN {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EINVAL as i32,
                0,
            );
            return;
        }
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        let Some(_pending) = self.pending_file_panels.iter().find(|pending| {
            pending.token.as_slice() == request.payload
                && sender_process == Some(pending.requester_process)
        }) else {
            self.reply_status(
                sender,
                request.request_id,
                mochi_user_syscall::EACCES as i32,
                0,
            );
            return;
        };
        // The picker is dismissed once a selection is delivered, so there is
        // no live panel that could satisfy a retry request. Callers should
        // present a new panel instead.
        self.reply_status(
            sender,
            request.request_id,
            mochi_user_syscall::EAGAIN as i32,
            0,
        );
    }

    fn reply_file_panel_result(
        &self,
        sender: u64,
        request_id: u64,
        status: i32,
        token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
        path: &str,
    ) {
        let mut payload = vec![0u8; protocol::FILE_PANEL_RESULT_PREFIX_LEN + path.len()];
        let Ok(length) = protocol::encode_file_panel_result(
            protocol::FilePanelResult {
                status,
                token,
                path,
            },
            &mut payload,
        ) else {
            self.reply_status(sender, request_id, mochi_user_syscall::EINVAL as i32, 0);
            return;
        };
        self.reply(
            sender,
            protocol::OP_FILE_PANEL_RESULT,
            request_id,
            &payload[..length],
        );
    }

    fn reply_status(&self, sender: u64, request_id: u64, status: i32, value: u64) {
        let mut output = [0u8; protocol::HEADER_LEN + 24];
        if let Ok(length) = protocol::encode_status(
            request_id,
            status,
            self.clipboard_generation,
            value,
            &mut output,
        ) {
            let _ = platform::ipc::reply(sender, &output[..length]);
        }
    }

    fn reply(&self, sender: u64, opcode: u16, request_id: u64, payload: &[u8]) {
        let mut output = vec![0u8; protocol::HEADER_LEN + payload.len()];
        if let Ok(length) = protocol::encode(opcode, request_id, 0, payload, &mut output) {
            let _ = platform::ipc::reply(sender, &output[..length]);
        }
    }
}

fn valid_content_type(value: &str) -> bool {
    value.is_ascii()
        && value.contains('/')
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'+' | b'-' | b'.' | b';' | b'=')
        })
}

fn valid_file_panel_content_types(value: &str) -> bool {
    value.is_empty()
        || value.split('\x1f').all(|content_type| {
            content_type.len() <= protocol::MAX_CONTENT_TYPE_LEN && valid_content_type(content_type)
        })
}

fn validate_panel_selection(pending: &PendingFilePanel, selected: &str) -> Result<String, u64> {
    if selected.len() + protocol::FILE_PANEL_RESULT_PREFIX_LEN + protocol::HEADER_LEN > protocol::MAX_MESSAGE_LEN || selected.is_empty() || !selected.starts_with('/') || selected.as_bytes().contains(&0) {
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|path| fs::canonicalize(path).ok())
        .ok_or(error::status_errno(mochi_user_syscall::EACCES as i64))?;
    let path = Path::new(selected);
    let validated = if pending.mode != protocol::FILE_PANEL_MODE_SAVE {
        let canonical = fs::canonicalize(path).map_err(errno)?;
        if !canonical.is_file() {
            return Err(error::status_errno(i64::from(
                mochios_posix_protocol::STATUS_EISDIR,
            )));
        }
        canonical
    } else {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty() && *name != "." && *name != "..")
            .ok_or(error::status_errno(mochi_user_syscall::EINVAL as i64))?;
        let parent = path.parent().ok_or(error::status_errno(mochi_user_syscall::EINVAL as i64))?;
        let parent = fs::canonicalize(parent).map_err(errno)?;
        if !parent.is_dir() {
            return Err(error::status_errno(i64::from(
                mochios_posix_protocol::STATUS_ENOTDIR,
            )));
        }
        let destination = parent.join(name);
        if destination.is_dir() {
            return Err(error::status_errno(i64::from(
                mochios_posix_protocol::STATUS_EISDIR,
            )));
        }
        destination
    };
    if !validated.starts_with(&home) {
        return Err(error::status_errno(mochi_user_syscall::EACCES as i64));
    }
    if !selection_matches_content_types(&validated, &pending.allowed_content_types) {
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    validated
        .to_str()
        .map(str::to_owned)
        .ok_or(error::status_errno(mochi_user_syscall::EINVAL as i64))
}

fn selection_matches_content_types(path: &Path, allowed: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let actual = match path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "txt" | "text" | "log" => "text/plain;charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" | "cjs" => "text/javascript",
        "md" | "markdown" => "text/markdown",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    };
    allowed.split('\x1f').any(|candidate| {
        candidate == actual
            || candidate == "application/octet-stream"
            || (candidate == "text/plain" && actual.starts_with("text/plain;"))
    })
}

fn require_file_panel_authority(pending: &PendingFilePanel) -> Result<(), u64> {
    // This legacy panel returns a path, not an opened resource. It must not
    // claim that selection granted authority, nor depend on the retired
    // kernel pathname registry. Existing file capabilities keep working;
    // otherwise a broker returning a rights-restricted FileHandle is required.
    let capabilities = match pending.mode {
        protocol::FILE_PANEL_MODE_OPEN | protocol::FILE_PANEL_MODE_EDIT => ["fs.read.user", "fs.read.all"],
        protocol::FILE_PANEL_MODE_SAVE => ["fs.write.user", "fs.write.all"],
        _ => return Err(error::status_errno(mochi_user_syscall::EINVAL as i64)),
    };
    for capability in capabilities {
        match platform::capability::check_thread(pending.grant_endpoint, capability)
            .map_err(error::native_errno)?
        {
            1 => return Ok(()),
            0 => {}
            _ => return Err(error::status_errno(mochi_user_syscall::EIO as i64)),
        }
    }
    Err(error::status_errno(
        mochi_user_syscall::NativeError::Unsupported.into_raw() as i64,
    ))
}

fn panel_requester_image(endpoint: u64) -> Result<platform::syscall::ProcessImageInfo, platform::syscall::SysError> {
    platform::execution_peer::capture(endpoint).map(|peer| peer.image)
}


fn set_process_modal(opcode: u32, owner_process: u64, modal_process: u64) -> Result<(), u64> {
    if !matches!(
        opcode,
        COMPOSITOR_BEGIN_PROCESS_MODAL | COMPOSITOR_END_PROCESS_MODAL
    ) || owner_process == 0
        || modal_process == 0
        || owner_process == modal_process
    {
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    let compositor = platform::process::find_by_name(COMPOSITOR_SERVICE_NAME)
        .map_err(error::native_errno)?;
    if compositor == 0 {
        return Err(error::status_errno(mochi_user_syscall::ENOENT as i64));
    }
    let mut request = [0u8; 20];
    request[..4].copy_from_slice(&opcode.to_le_bytes());
    request[4..12].copy_from_slice(&owner_process.to_le_bytes());
    request[12..20].copy_from_slice(&modal_process.to_le_bytes());
    let mut reply = [0u8; 16];
    let message = platform::ipc::call(compositor, &request, &mut reply)
        .map_err(error::native_errno)?;
    let length = (message & 0xffff_ffff) as usize;
    let status = reply
        .get(..length)
        .and_then(|bytes| bytes.get(..4))
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .ok_or(error::status_errno(mochi_user_syscall::EIO as i64))?;
    if status == 0 {
        Ok(())
    } else {
        Err(error::status_errno(i64::from(status as i32)))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_clipboard_begin(payload: &[u8]) -> Option<(usize, String)> {
    let total = usize::try_from(protocol::read_u64(payload, 0).ok()?).ok()?;
    let content_type_len = protocol::read_u16(payload, 8).ok()? as usize;
    if total > protocol::MAX_CLIPBOARD_BYTES || payload.len() != 16 + content_type_len {
        return None;
    }
    let content_type = protocol::validate_utf8_field(
        payload,
        16,
        content_type_len,
        protocol::MAX_CONTENT_TYPE_LEN,
    )
    .ok()?;
    valid_content_type(content_type).then(|| (total, content_type.to_owned()))
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.is_ascii()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_control_center_card(card: protocol::ControlCenterCard<'_>) -> bool {
    let valid_item_id = !card.item_id.is_empty()
        && card.item_id.len() <= protocol::MAX_CONTROL_CENTER_ITEM_ID_LEN
        && card
            .item_id
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    let rows = card.body.lines().collect::<Vec<_>>();
    valid_identifier(card.bundle_id, protocol::MAX_BUNDLE_ID_LEN)
        && valid_item_id
        && !card.title.chars().any(char::is_control)
        && (1..=4).contains(&rows.len())
        && rows.iter().all(|row| {
            let mut fields = row.split('\x1f');
            let label = fields.next().unwrap_or_default();
            let value = fields.next().unwrap_or_default();
            !label.is_empty()
                && !value.is_empty()
                && fields.next().is_none()
                && !label.chars().any(char::is_control)
                && !value.chars().any(char::is_control)
        })
}

fn decode_association_request(payload: &[u8]) -> Option<Association> {
    let roles = protocol::read_u16(payload, 0).ok()?;
    let extension_len = protocol::read_u16(payload, 2).ok()? as usize;
    let content_type_len = protocol::read_u16(payload, 4).ok()? as usize;
    let bundle_len = protocol::read_u16(payload, 6).ok()? as usize;
    let expected = 8usize
        .checked_add(extension_len)?
        .checked_add(content_type_len)?
        .checked_add(bundle_len)?;
    if expected != payload.len() || roles == 0 || roles & !protocol::ASSOCIATION_ROLE_ALL != 0 {
        return None;
    }
    let extension = std::str::from_utf8(payload.get(8..8 + extension_len)?)
        .ok()?
        .to_ascii_lowercase();
    let content_start = 8 + extension_len;
    let content_type =
        std::str::from_utf8(payload.get(content_start..content_start + content_type_len)?)
            .ok()?
            .to_ascii_lowercase();
    let bundle_start = content_start + content_type_len;
    let bundle_id = std::str::from_utf8(payload.get(bundle_start..expected)?)
        .ok()?
        .to_owned();
    if (!extension.is_empty() && !valid_identifier(&extension, protocol::MAX_EXTENSION_LEN))
        || (!content_type.is_empty() && !valid_content_type(&content_type))
        || (extension.is_empty() && content_type.is_empty())
        || !valid_identifier(&bundle_id, protocol::MAX_BUNDLE_ID_LEN)
    {
        return None;
    }
    Some(Association {
        extension,
        content_type,
        bundle_id,
        roles,
    })
}

fn decode_association_key(payload: &[u8]) -> Option<(String, String, u16)> {
    let roles = protocol::read_u16(payload, 0).ok()?;
    let extension_len = protocol::read_u16(payload, 2).ok()? as usize;
    let content_type_len = protocol::read_u16(payload, 4).ok()? as usize;
    let expected = 8usize
        .checked_add(extension_len)?
        .checked_add(content_type_len)?;
    if expected != payload.len() || roles == 0 || roles & !protocol::ASSOCIATION_ROLE_ALL != 0 {
        return None;
    }
    let extension = std::str::from_utf8(payload.get(8..8 + extension_len)?)
        .ok()?
        .to_ascii_lowercase();
    let content_start = 8 + extension_len;
    let content_type = std::str::from_utf8(payload.get(content_start..expected)?)
        .ok()?
        .to_ascii_lowercase();
    if extension.len() > protocol::MAX_EXTENSION_LEN
        || content_type.len() > protocol::MAX_CONTENT_TYPE_LEN
        || (extension.is_empty() && content_type.is_empty())
        || (!extension.is_empty() && !valid_identifier(&extension, protocol::MAX_EXTENSION_LEN))
        || (!content_type.is_empty() && !valid_content_type(&content_type))
    {
        return None;
    }
    Some((extension, content_type, roles))
}

fn decode_document_open(payload: &[u8]) -> Option<(String, String, String, u16)> {
    let roles = protocol::read_u16(payload, 0).ok()?;
    let path_len = protocol::read_u16(payload, 2).ok()? as usize;
    let content_type_len = protocol::read_u16(payload, 4).ok()? as usize;
    let bundle_len = protocol::read_u16(payload, 6).ok()? as usize;
    let expected = 8usize
        .checked_add(path_len)?
        .checked_add(content_type_len)?
        .checked_add(bundle_len)?;
    if expected != payload.len()
        || path_len == 0
        || path_len > protocol::MAX_PATH_LEN
        || content_type_len == 0
        || content_type_len > protocol::MAX_CONTENT_TYPE_LEN
        || bundle_len > protocol::MAX_BUNDLE_ID_LEN
        || roles == 0
        || roles & !protocol::ASSOCIATION_ROLE_ALL != 0
    {
        return None;
    }
    let path = std::str::from_utf8(payload.get(8..8 + path_len)?).ok()?;
    let content_start = 8 + path_len;
    let content_type =
        std::str::from_utf8(payload.get(content_start..content_start + content_type_len)?)
            .ok()?
            .to_ascii_lowercase();
    let bundle_start = content_start + content_type_len;
    let bundle = std::str::from_utf8(payload.get(bundle_start..expected)?).ok()?;
    if !path.starts_with('/')
        || path.as_bytes().contains(&0)
        || !valid_content_type(&content_type)
        || (!bundle.is_empty() && !valid_identifier(bundle, protocol::MAX_BUNDLE_ID_LEN))
    {
        return None;
    }
    Some((path.to_owned(), content_type, bundle.to_owned(), roles))
}

fn association_matches(
    association: &Association,
    extension: &str,
    content_type: &str,
    roles: u16,
) -> bool {
    association.roles & roles != 0
        && ((!content_type.is_empty() && association.content_type == content_type)
            || (!extension.is_empty() && association.extension == extension))
}

fn application_by_bundle<'a>(
    applications: &'a [InstalledApplication],
    bundle_id: &str,
) -> Option<&'a InstalledApplication> {
    applications
        .iter()
        .find(|application| application.bundle_id == bundle_id)
}

fn resolve_bundle(
    user_associations: &[Association],
    applications: &[InstalledApplication],
    extension: &str,
    content_type: &str,
    roles: u16,
) -> Option<String> {
    for prefer_content_type in [true, false] {
        if let Some(application) = user_associations.iter().rev().find_map(|association| {
            let matches_kind = if prefer_content_type {
                !content_type.is_empty() && association.content_type == content_type
            } else {
                !extension.is_empty() && association.extension == extension
            };
            (association.roles & roles != 0 && matches_kind)
                .then(|| application_by_bundle(applications, &association.bundle_id))
                .flatten()
        }) {
            return Some(application.bundle_id.clone());
        }
    }
    for prefer_content_type in [true, false] {
        if let Some(application) = applications.iter().find(|application| {
            application.associations.iter().any(|association| {
                association.roles & roles != 0
                    && if prefer_content_type {
                        !content_type.is_empty() && association.content_type == content_type
                    } else {
                        !extension.is_empty() && association.extension == extension
                    }
            })
        }) {
            return Some(application.bundle_id.clone());
        }
    }
    None
}

fn matching_handlers<'a>(
    user_associations: &[Association],
    applications: &'a [InstalledApplication],
    extension: &str,
    content_type: &str,
    roles: u16,
) -> Vec<&'a InstalledApplication> {
    let mut bundles = Vec::new();
    if let Some(default) = resolve_bundle(
        user_associations,
        applications,
        extension,
        content_type,
        roles,
    ) {
        bundles.push(default);
    }
    for association in user_associations.iter().rev() {
        if association_matches(association, extension, content_type, roles)
            && !bundles.contains(&association.bundle_id)
        {
            bundles.push(association.bundle_id.clone());
        }
    }
    for application in applications {
        if application
            .associations
            .iter()
            .any(|association| association_matches(association, extension, content_type, roles))
            && !bundles.contains(&application.bundle_id)
        {
            bundles.push(application.bundle_id.clone());
        }
    }
    bundles
        .iter()
        .filter_map(|bundle| application_by_bundle(applications, bundle))
        .collect()
}

fn installed_applications() -> Vec<InstalledApplication> {
    installed_applications_from(
        Path::new(SYSTEM_APPLICATIONS_ROOT),
        Path::new(APPLICATIONS_ROOT),
    )
}

fn installed_applications_from(system_root: &Path, data_root: &Path) -> Vec<InstalledApplication> {
    let mut applications = applications_from(system_root);
    let mut bundle_ids = applications
        .iter()
        .map(|application| application.bundle_id.clone())
        .collect::<BTreeSet<_>>();
    applications.extend(
        applications_from(data_root)
            .into_iter()
            .filter(|application| bundle_ids.insert(application.bundle_id.clone())),
    );
    applications.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.bundle_id.cmp(&right.bundle_id))
    });
    applications
}

fn applications_from(root: &Path) -> Vec<InstalledApplication> {
    let mut applications = fs::read_dir(root)
        .ok()
        .into_iter()
        .flat_map(|entries| entries.filter_map(Result::ok))
        .filter_map(|entry| read_installed_application(&entry.path()))
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for application in &applications {
        if !seen.insert(application.bundle_id.clone()) {
            duplicates.insert(application.bundle_id.clone());
        }
    }
    applications.retain(|application| !duplicates.contains(&application.bundle_id));
    applications
}

fn read_installed_application(root: &Path) -> Option<InstalledApplication> {
    if !root.is_dir() {
        return None;
    }
    let manifest = fs::read_to_string(root.join("manifest.toml")).ok()?;
    let name = parse_string_field(&manifest, "name")?;
    let bundle_id = parse_string_field(&manifest, "id")?;
    let entry = parse_string_field(&manifest, "entry")?;
    if name.is_empty()
        || name.len() > protocol::MAX_HANDLER_NAME_LEN
        || name.chars().any(char::is_control)
        || !valid_identifier(&bundle_id, protocol::MAX_BUNDLE_ID_LEN)
        || !valid_relative_entry(&entry)
    {
        return None;
    }
    let entry_path = root.join(&entry).to_str()?.to_owned();
    if !Path::new(&entry_path).is_file() {
        return None;
    }
    let roles = parse_document_roles(&parse_string_array_field(&manifest, "document_roles"));
    let mut associations = Vec::new();
    let mut seen = BTreeSet::new();
    for extension in parse_string_array_field(&manifest, "document_extensions") {
        let extension = extension.trim_start_matches('.').to_ascii_lowercase();
        if valid_identifier(&extension, protocol::MAX_EXTENSION_LEN)
            && seen.insert((extension.clone(), String::new()))
        {
            associations.push(Association {
                extension,
                content_type: String::new(),
                bundle_id: bundle_id.clone(),
                roles,
            });
        }
    }
    for content_type in parse_string_array_field(&manifest, "document_content_types") {
        let content_type = content_type.to_ascii_lowercase();
        if valid_content_type(&content_type) && seen.insert((String::new(), content_type.clone())) {
            associations.push(Association {
                extension: String::new(),
                content_type,
                bundle_id: bundle_id.clone(),
                roles,
            });
        }
    }
    Some(InstalledApplication {
        name,
        bundle_id,
        entry_path,
        associations,
    })
}

fn valid_relative_entry(value: &str) -> bool {
    let path = Path::new(value);
    !value.is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn parse_document_roles(values: &[String]) -> u16 {
    values.iter().fold(0, |roles, value| {
        roles
            | match value.as_str() {
                "view" => protocol::ASSOCIATION_ROLE_VIEW,
                "edit" => protocol::ASSOCIATION_ROLE_EDIT,
                _ => 0,
            }
    })
}

fn parse_string_field(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let (field, value) = line.trim().split_once('=')?;
        (field.trim() == key)
            .then(|| parse_string_literals(value).into_iter().next())
            .flatten()
    })
}

fn parse_string_array_field(content: &str, key: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut in_array = false;
    for line in content.lines().map(str::trim) {
        if in_array {
            values.extend(parse_string_literals(line));
            in_array = !line.contains(']');
            continue;
        }
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        if field.trim() != key {
            continue;
        }
        values.extend(parse_string_literals(value));
        in_array = value.contains('[') && !value.contains(']');
    }
    values
}

fn parse_string_literals(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for character in text.chars() {
        if !in_string {
            if character == '"' {
                in_string = true;
                current.clear();
            }
            continue;
        }
        if escaped {
            current.push(match character {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            values.push(current.clone());
            current.clear();
            in_string = false;
        } else {
            current.push(character);
        }
    }
    values
}

fn declares_background_card(manifest: &str, id: &str) -> bool {
    manifest.split("[[application.control_center_items]]").skip(1).take(8).any(|section| {
        let fields = section.lines().take_while(|line| !line.trim_start().starts_with('['))
            .collect::<Vec<_>>().join("\n");
        parse_string_field(&fields, "id").as_deref() == Some(id)
            && parse_string_field(&fields, "action").as_deref() == Some("show-card")
            && parse_string_field(&fields, "refresh").as_deref() == Some("background")
    })
}

fn refresh_card(payload: &[u8]) -> Result<u64, u64> {
    let (bundle, item) = std::str::from_utf8(payload).ok()
        .and_then(|value| value.split_once('\0')).ok_or(platform::syscall::EINVAL)?;
    if !valid_identifier(bundle, protocol::MAX_BUNDLE_ID_LEN)
        || item.is_empty() || item.len() > protocol::MAX_CONTROL_CENTER_ITEM_ID_LEN
        || !item.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    { return Err(platform::syscall::EINVAL); }
    let apps = installed_applications();
    let app = application_by_bundle(&apps, bundle).ok_or(platform::syscall::ENOENT)?;
    let root = Path::new(&app.entry_path).parent().ok_or(platform::syscall::EINVAL)?;
    let manifest = fs::read_to_string(root.join("manifest.toml")).map_err(|_| platform::syscall::ENOENT)?;
    if parse_string_field(&manifest, "id").as_deref() != Some(bundle)
        || !declares_background_card(&manifest, item)
    { return Err(platform::syscall::EACCES); }
    launch_executable(&app.entry_path, &[format!("--control-center-card={item}")])
}

fn launch_application(application: &InstalledApplication) -> Result<u64, u64> {
    launch_executable(&application.entry_path, &[])
}

fn launch_executable(executable: &str, arguments: &[String]) -> Result<u64, u64> {
    let service =
        platform::process::find_by_name(CAPABILITY_SERVICE_NAME).map_err(error::native_errno)?;
    if service == 0 {
        return Err(error::status_errno(mochi_user_syscall::ENOENT as i64));
    }
    let mut items = Vec::with_capacity(1 + arguments.len() + SESSION_ENVIRONMENT_NAMES.len());
    items.push(executable.to_owned());
    items.extend(arguments.iter().cloned());
    let posix_endpoint = platform::handle::inherited(mochios_posix_protocol::CONTROL_HANDLE_KEY)
        .map_err(error::native_errno)?;
    let posix_rights = platform::handle::HANDLE_RIGHT_SEND
        | platform::handle::HANDLE_RIGHT_DUPLICATE
        | platform::handle::HANDLE_RIGHT_TRANSFER;
    for name in SESSION_ENVIRONMENT_NAMES {
        if let Ok(value) = std::env::var(name)
            && !value.as_bytes().contains(&0)
        {
            items.push(format!("{EXEC_MANIFEST_ENV_PREFIX}{name}={value}"));
        }
    }
    if items.iter().any(|item| item.as_bytes().contains(&0)) {
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    let payload_len = items.iter().map(|item| item.len() + 1).sum::<usize>();
    let mut request = vec![0u8; SPAWN_APP_HEADER_LEN + payload_len];
    request[0..4].copy_from_slice(&SPAWN_APP_OPCODE.to_le_bytes());
    let mut cursor = SPAWN_APP_HEADER_LEN;
    for item in items {
        request[cursor..cursor + item.len()].copy_from_slice(item.as_bytes());
        cursor += item.len() + 1;
    }
    let destination = u32::try_from(service).map_err(|_| {
        error::status_errno(mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64)
    })?;
    let client = mochios_posix_client::Client::new(
        mochios_posix_client::SyscallEndpointTransport::new(posix_endpoint),
    );
    let scope = client.create_read_scope().map_err(|error| match error {
        mochios_posix_client::ClientError::Transport(error) => error::native_errno(error),
        mochios_posix_client::ClientError::Remote(status) => error::status_errno(status as i64),
        _ => error::status_errno(mochi_user_syscall::EIO as i64),
    })?;
    let mut reply = [0u8; 16];
    let mut handles = platform::ipc::IpcObjectHandles::default();
    handles.count = 2;
    handles.handles[0].handle = posix_endpoint;
    handles.handles[0].rights = posix_rights;
    handles.handles[1].handle = scope.handle;
    handles.handles[1].rights = mochios_posix_protocol::read_scope::ATTACH_RIGHTS;
    let message =
        platform::ipc::call_object_handles(destination, &request, &mut reply, &mut handles);
    let _ = platform::handle::close(scope.handle);
    let message = message.map_err(error::native_errno)?;
    if handles.count != 0 || (message & 0xffff_ffff) as usize != reply.len() {
        for attachment in handles.handles.iter().take(handles.count as usize) {
            let _ = platform::handle::close(attachment.handle);
        }
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    let status = u64::from_le_bytes(reply[..8].try_into().unwrap_or_default());
    let process_id = u64::from_le_bytes(reply[8..].try_into().unwrap_or_default());
    if status != 0 {
        return Err(error::status_errno(status as i64));
    }
    if process_id == 0 {
        return Err(error::status_errno(mochi_user_syscall::EINVAL as i64));
    }
    Ok(process_id)
}

fn association_path() -> PathBuf {
    workspace_user_path("associations.db")
}

fn workspace_user_path(name: &str) -> PathBuf {
    let user = std::env::var("USER")
        .ok()
        .filter(|value| valid_identifier(value, 64))
        .unwrap_or_else(|| "unknown".to_owned());
    Path::new("/var/config/workspace").join(user).join(name)
}

fn encode_associations(associations: &[Association]) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(DATABASE_MAGIC);
    output.extend_from_slice(&(associations.len() as u32).to_le_bytes());
    output.extend_from_slice(&0u32.to_le_bytes());
    for association in associations {
        let extension = association.extension.as_bytes();
        let content_type = association.content_type.as_bytes();
        let bundle = association.bundle_id.as_bytes();
        if extension.len() > u16::MAX as usize
            || content_type.len() > u16::MAX as usize
            || bundle.len() > u16::MAX as usize
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "association field too long",
            ));
        }
        output.extend_from_slice(&association.roles.to_le_bytes());
        output.extend_from_slice(&(extension.len() as u16).to_le_bytes());
        output.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
        output.extend_from_slice(&(bundle.len() as u16).to_le_bytes());
        output.extend_from_slice(extension);
        output.extend_from_slice(content_type);
        output.extend_from_slice(bundle);
    }
    Ok(output)
}

fn decode_associations(bytes: &[u8]) -> io::Result<Vec<Association>> {
    if bytes.len() < 16 || bytes.get(..8) != Some(DATABASE_MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "association database header",
        ));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or_default()) as usize;
    let mut offset = 16usize;
    let mut associations = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let header = bytes
            .get(offset..offset + 8)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "association header"))?;
        let roles = u16::from_le_bytes([header[0], header[1]]);
        let extension_len = u16::from_le_bytes([header[2], header[3]]) as usize;
        let content_len = u16::from_le_bytes([header[4], header[5]]) as usize;
        let bundle_len = u16::from_le_bytes([header[6], header[7]]) as usize;
        let end = offset
            .checked_add(8)
            .and_then(|value| value.checked_add(extension_len))
            .and_then(|value| value.checked_add(content_len))
            .and_then(|value| value.checked_add(bundle_len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "association length"))?;
        let payload = bytes
            .get(offset..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "association record"))?;
        let mut request = Vec::with_capacity(payload.len());
        request.extend_from_slice(&roles.to_le_bytes());
        request.extend_from_slice(&(extension_len as u16).to_le_bytes());
        request.extend_from_slice(&(content_len as u16).to_le_bytes());
        request.extend_from_slice(&(bundle_len as u16).to_le_bytes());
        request.extend_from_slice(&payload[8..]);
        let association = decode_association_request(&request)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "association record"))?;
        associations.push(association);
        offset = end;
    }
    if offset != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "association trailing data",
        ));
    }
    Ok(associations)
}

fn persist_associations(path: &Path, associations: &[Association]) -> io::Result<()> {
    let bytes = encode_associations(associations)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "association parent"))?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let temporary = path.with_extension("db.new");
    let backup = path.with_extension("db.old");
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    let _ = fs::remove_file(&backup);
    let had_database = fs::rename(path, &backup).is_ok();
    if let Err(error) = fs::rename(&temporary, path) {
        if had_database {
            let _ = fs::rename(&backup, path);
        }
        return Err(error);
    }
    let _ = fs::remove_file(&backup);
    Ok(())
}

fn encode_notifications(notifications: &[NotificationRecord]) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(NOTIFICATIONS_MAGIC);
    output.extend_from_slice(&(notifications.len() as u32).to_le_bytes());
    output.extend_from_slice(&0u32.to_le_bytes());
    for notification in notifications {
        let mut encoded = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
        let length = protocol::encode_notification(
            protocol::Notification {
                id: notification.id,
                created_at: notification.created_at,
                read: notification.read,
                bundle_id: &notification.bundle_id,
                title: &notification.title,
                body: &notification.body,
            },
            &mut encoded,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "notification record"))?;
        output.extend_from_slice(&(length as u32).to_le_bytes());
        output.extend_from_slice(&encoded[..length]);
    }
    Ok(output)
}

fn decode_notifications(bytes: &[u8]) -> io::Result<Vec<NotificationRecord>> {
    if bytes.len() < 16 || bytes.get(..8) != Some(NOTIFICATIONS_MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "notification database header",
        ));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or_default()) as usize;
    if count > protocol::MAX_NOTIFICATIONS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "notification count",
        ));
    }
    let mut offset = 16usize;
    let mut notifications = Vec::with_capacity(count);
    for _ in 0..count {
        let length_bytes = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "notification length"))?;
        let length = u32::from_le_bytes(length_bytes.try_into().unwrap_or_default()) as usize;
        offset = offset.saturating_add(4);
        let end = offset
            .checked_add(length)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "notification length"))?;
        let wire = protocol::decode_notification(
            bytes
                .get(offset..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "notification"))?,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "notification record"))?;
        notifications.push(NotificationRecord {
            id: wire.id,
            created_at: wire.created_at,
            read: wire.read,
            bundle_id: wire.bundle_id.to_owned(),
            title: wire.title.to_owned(),
            body: wire.body.to_owned(),
        });
        offset = end;
    }
    if offset != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "notification trailing data",
        ));
    }
    Ok(notifications)
}

fn update_notifications(
    path: &Path,
    current: &mut Vec<NotificationRecord>,
    update: impl FnOnce(&mut Vec<NotificationRecord>),
) -> io::Result<()> {
    let mut next = current.clone();
    update(&mut next);
    if next != *current {
        save_notifications(path, &next)?;
        *current = next;
    }
    Ok(())
}

fn save_notifications(path: &Path, notifications: &[NotificationRecord]) -> io::Result<()> {
    let bytes = encode_notifications(notifications)?;
    persist_private_file(path, &bytes)
}

fn persist_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "private file parent"))?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let temporary = path.with_extension("db.new");
    let backup = path.with_extension("db.old");
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    let _ = fs::remove_file(&backup);
    let had_database = fs::rename(path, &backup).is_ok();
    if let Err(error) = fs::rename(&temporary, path) {
        if had_database {
            let _ = fs::rename(&backup, path);
        }
        return Err(error);
    }
    let _ = fs::remove_file(&backup);
    Ok(())
}

fn close_attached_handles(handles: &mut platform::ipc::IpcObjectHandles) {
    let count = (handles.count as usize).min(handles.handles.len());
    for handle in &mut handles.handles[..count] {
        if handle.handle != 0 {
            let _ = platform::handle::close(handle.handle);
            handle.handle = 0;
        }
    }
    handles.count = 0;
}

fn main() {
    let _ = platform::logger::init_from_env();
    platform::logln!("workspace.service: start");
    let Some(ready_target) = platform::service_ready::take_bootstrap_target() else {
        platform::logln!("workspace.service: missing ready target");
        platform::process::exit(1);
    };
    let endpoint = match platform::ipc::create() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            let status = -(i32::try_from(error.raw().unsigned_abs()).unwrap_or(i32::MAX));
            let _ = platform::service_ready::notify(ready_target, status);
            platform::process::exit(1)
        }
    };
    let posix = match PosixClient::from_syscall_launch_context() {
        Ok(client) => client,
        Err(error) => {
            let status = -(posix_client_errno(error) as i32);
            platform::logln!("workspace.service: POSIX session failed errno={}", -status);
            let _ = platform::service_ready::notify(ready_target, status);
            platform::process::exit(1)
        }
    };
    let session = match session::Session::capture(&posix, endpoint) {
        Ok(session) => session,
        Err(status) => {
            platform::logln!("workspace.service: session authority rejected errno={status}");
            let _ = platform::service_ready::notify(ready_target, -(status as i32));
            platform::process::exit(1);
        }
    };
    let mut service = WorkspaceService::load(endpoint, posix, session);
    let receiver = match platform::ipc::create_handle() {
        Ok(handle) => OwnedObjectHandle(handle),
        Err(error) => {
            let _ = platform::service_ready::notify(ready_target, -(error.raw().unsigned_abs() as i32));
            platform::process::exit(1);
        }
    };
    if platform::service_ready::notify(ready_target, 0).is_err() {
        platform::logln!("workspace.service: ready notification failed");
        platform::process::exit(1);
    }
    platform::logln!(
        "workspace.service: ready associations={}",
        service.associations.len()
    );
    if let Err(error) = crash_notifications::start() {
        platform::logln!("workspace.service: crash watcher unavailable: {error}");
    }
    let mut buffer = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let mut wait_items = [mochi_user_syscall::HandleWaitItem::default(); mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS];
    loop {
        service.expire_associations();
        let mut handles = platform::ipc::IpcObjectHandles::default();
        let message = match platform::ipc::try_wait_object_handles(&mut buffer, &mut handles)
        {
            Ok(message) => message,
            Err(error) if error.raw() == mochi_user_syscall::NativeError::NotReady.into_raw() as i64 => {
                let (count, deadline) = service.association_wait_items(receiver.raw(), &mut wait_items);
                if let Err(error) = platform::process::wait_many(&mut wait_items[..count], deadline) {
                    if error.raw() != mochi_user_syscall::NativeError::NotReady.into_raw() as i64 { platform::process::exit(1); }
                }
                continue;
            }
            Err(error) => {
                eprintln!(
                    "workspace.service: request receive failed errno={}",
                    error.raw().unsigned_abs()
                );
                platform::process::exit(1);
            }
        };
        let sender = message >> 32;
        let length = (message & 0xffff_ffff) as usize;
        if service.file_targets.release(&buffer[..length.min(buffer.len())], &handles, &service.posix) {
            close_attached_handles(&mut handles);
            continue;
        }
        let request = match protocol::decode(&buffer[..length.min(buffer.len())]) {
            Ok(request) => request,
            Err(_) => {
                let mut reply = [0u8; protocol::HEADER_LEN + 24];
                if let Ok(length) = protocol::encode_status(
                    0,
                    mochi_user_syscall::EINVAL as i32,
                    0,
                    0,
                    &mut reply,
                ) {
                    let _ = platform::ipc::reply(sender, &reply[..length]);
                }
                close_attached_handles(&mut handles);
                continue;
            }
        };
        service.handle(sender, request, &mut handles);
        close_attached_handles(&mut handles);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn associations_round_trip_without_delimiter_ambiguity() {
        let associations = vec![Association {
            extension: "txt".into(),
            content_type: "text/plain".into(),
            bundle_id: "org.mochios.edit".into(),
            roles: protocol::ASSOCIATION_ROLE_ALL,
        }];
        let encoded = encode_associations(&associations).unwrap();
        assert_eq!(decode_associations(&encoded).unwrap(), associations);
    }

    #[test]
    fn association_request_rejects_invalid_bundle_identifier() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&protocol::ASSOCIATION_ROLE_EDIT.to_le_bytes());
        payload.extend_from_slice(&3u16.to_le_bytes());
        payload.extend_from_slice(&10u16.to_le_bytes());
        payload.extend_from_slice(&10u16.to_le_bytes());
        payload.extend_from_slice(b"txttext/plainbad bundle");
        assert!(decode_association_request(&payload).is_none());
    }

    #[test]
    fn background_refresh_requires_opt_in_on_the_same_card() {
        let manifest = r#"[[application.control_center_items]]
id = "one"
action = "show-card"
[[application.control_center_items]]
id = "two"
action = "show-card"
refresh = "background"
"#;
        assert!(!declares_background_card(manifest, "one"));
        assert!(declares_background_card(manifest, "two"));
        assert!(!declares_background_card(manifest, "missing"));
        assert!(!declares_background_card(&manifest.replace("show-card","open-application"), "two"));
        assert!(refresh_card(b"org.example\0../file").is_err());
        assert!(refresh_card(b"org.example\0two\0extra").is_err());
    }

    #[test]
    fn control_center_card_rejects_malformed_rows() {
        let card = |body| protocol::ControlCenterCard {
            bundle_id: "org.example.app",
            item_id: "status",
            title: "Status",
            body,
        };
        assert!(valid_control_center_card(card("State\x1fReady")));
        assert!(!valid_control_center_card(card("missing separator")));
        assert!(!valid_control_center_card(card(
            "1\x1fa\n2\x1fb\n3\x1fc\n4\x1fd\n5\x1fe"
        )));
    }

    #[test]
    fn notification_history_round_trips() {
        let notifications = vec![NotificationRecord {
            id: 7,
            created_at: 99,
            read: false,
            bundle_id: "org.mochios.edit".into(),
            title: "Saved".into(),
            body: "The document was saved.".into(),
        }];
        let encoded = encode_notifications(&notifications).unwrap();
        assert_eq!(decode_notifications(&encoded).unwrap(), notifications);
    }

    #[test]
    fn failed_notification_write_preserves_the_snapshot_for_retry() {
        let record = NotificationRecord {
            id: 1,
            created_at: 99,
            read: false,
            bundle_id: "org.mochios.edit".into(),
            title: "Saved".into(),
            body: String::new(),
        };
        let mut items = vec![record.clone()];
        let invalid = Path::new("/");
        assert!(update_notifications(invalid, &mut items, Vec::clear).is_err());
        assert!(update_notifications(invalid, &mut items, |v| v[0].read = true).is_err());
        assert!(update_notifications(invalid, &mut items, |v| v.push(record.clone())).is_err());
        assert_eq!(items, [record]);
        update_notifications(invalid, &mut items, |v| v.retain(|item| item.id != 2)).unwrap();
    }

    fn application(
        name: &str,
        bundle_id: &str,
        extension: &str,
        content_type: &str,
    ) -> InstalledApplication {
        InstalledApplication {
            name: name.into(),
            bundle_id: bundle_id.into(),
            entry_path: format!("/applications/{name}.app/entry.elf"),
            associations: vec![Association {
                extension: extension.into(),
                content_type: content_type.into(),
                bundle_id: bundle_id.into(),
                roles: protocol::ASSOCIATION_ROLE_EDIT,
            }],
        }
    }

    #[test]
    fn system_applications_are_discovered_before_data_applications() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "workspace-application-discovery-{}-{unique}",
            std::process::id()
        ));
        let system_root = root.join("system");
        let data_root = root.join("data");
        let viewer = system_root.join("Viewer.app");
        let duplicate = data_root.join("OtherViewer.app");
        let editor = data_root.join("Editor.app");
        for application in [&viewer, &duplicate, &editor] {
            fs::create_dir_all(application).unwrap();
            fs::write(application.join("entry.elf"), []).unwrap();
        }
        let manifest = |name: &str, bundle_id: &str, extension: &str| {
            format!(
                "[package]\nname = \"{name}\"\nid = \"{bundle_id}\"\n\
                 [application]\nentry = \"entry.elf\"\ndocument_roles = [\"view\"]\n\
                 document_extensions = [\"{extension}\"]\n"
            )
        };
        fs::write(
            viewer.join("manifest.toml"),
            manifest("Viewer", "org.mochios.viewer", "png"),
        )
        .unwrap();
        fs::write(
            duplicate.join("manifest.toml"),
            manifest("Other Viewer", "org.mochios.viewer", "png"),
        )
        .unwrap();
        fs::write(
            editor.join("manifest.toml"),
            manifest("Editor", "org.example.editor", "txt"),
        )
        .unwrap();

        let applications = installed_applications_from(&system_root, &data_root);
        assert_eq!(applications.len(), 2);
        assert_eq!(
            application_by_bundle(&applications, "org.mochios.viewer")
                .map(|application| application.entry_path.as_str()),
            viewer.join("entry.elf").to_str()
        );
        assert!(application_by_bundle(&applications, "org.example.editor").is_some());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn user_default_overrides_installed_default() {
        let applications = vec![
            application("Edit", "org.mochios.edit", "txt", "text/plain"),
            application("Other", "org.example.other", "txt", "text/plain"),
        ];
        let user = vec![Association {
            extension: "txt".into(),
            content_type: String::new(),
            bundle_id: "org.example.other".into(),
            roles: protocol::ASSOCIATION_ROLE_EDIT,
        }];
        assert_eq!(
            resolve_bundle(
                &user,
                &applications,
                "txt",
                "text/plain",
                protocol::ASSOCIATION_ROLE_EDIT,
            ),
            Some("org.example.other".into())
        );
    }

    #[test]
    fn content_type_is_preferred_over_extension() {
        let applications = vec![
            application("Extension", "org.example.extension", "data", ""),
            application("Content", "org.example.content", "", "application/json"),
        ];
        assert_eq!(
            resolve_bundle(
                &[],
                &applications,
                "data",
                "application/json",
                protocol::ASSOCIATION_ROLE_EDIT,
            ),
            Some("org.example.content".into())
        );
    }

    #[test]
    fn handler_list_is_deduplicated_and_default_first() {
        let applications = vec![
            application("Edit", "org.mochios.edit", "txt", "text/plain"),
            application("Other", "org.example.other", "txt", "text/plain"),
        ];
        let user = vec![Association {
            extension: "txt".into(),
            content_type: String::new(),
            bundle_id: "org.example.other".into(),
            roles: protocol::ASSOCIATION_ROLE_EDIT,
        }];
        let handlers = matching_handlers(
            &user,
            &applications,
            "txt",
            "text/plain",
            protocol::ASSOCIATION_ROLE_EDIT,
        );
        assert_eq!(
            handlers
                .iter()
                .map(|application| application.bundle_id.as_str())
                .collect::<Vec<_>>(),
            vec!["org.example.other", "org.mochios.edit"]
        );
    }

    #[test]
    fn document_open_requires_absolute_path_and_valid_content_type() {
        let encode = |path: &str, content_type: &str| {
            let mut payload = Vec::new();
            payload.extend_from_slice(&protocol::ASSOCIATION_ROLE_EDIT.to_le_bytes());
            payload.extend_from_slice(&(path.len() as u16).to_le_bytes());
            payload.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(path.as_bytes());
            payload.extend_from_slice(content_type.as_bytes());
            payload
        };
        assert!(decode_document_open(&encode("/home/user/note.txt", "text/plain")).is_some());
        assert!(decode_document_open(&encode("note.txt", "text/plain")).is_none());
        assert!(decode_document_open(&encode("/home/user/note.txt", "not a type")).is_none());
    }

    #[test]
    fn file_panel_content_filters_match_appcore_inference() {
        assert!(selection_matches_content_types(
            Path::new("/home/user/note.txt"),
            "text/plain"
        ));
        assert!(selection_matches_content_types(
            Path::new("/home/user/data.json"),
            "text/plain\x1fapplication/json"
        ));
        assert!(!selection_matches_content_types(
            Path::new("/home/user/image.png"),
            "text/plain"
        ));
        assert!(selection_matches_content_types(
            Path::new("/home/user/photo.webp"),
            "image/webp"
        ));
        assert!(selection_matches_content_types(
            Path::new("/home/user/animation.GIF"),
            "image/gif"
        ));
        assert!(selection_matches_content_types(
            Path::new("/home/user/scan.bmp"),
            "image/bmp"
        ));
        assert!(selection_matches_content_types(
            Path::new("/home/user/unknown.bin"),
            "application/octet-stream"
        ));
    }

    #[test]
    fn about_document_declarations_are_parsed_without_section_leakage() {
        let about = r#"
            name = "Edit"
            document_roles = ["view", "edit"]
            document_extensions = [
                "txt",
                "toml",
            ]
        "#;
        assert_eq!(parse_string_field(about, "name"), Some("Edit".into()));
        assert_eq!(
            parse_string_array_field(about, "document_extensions"),
            vec!["txt", "toml"]
        );
        assert_eq!(
            parse_document_roles(&parse_string_array_field(about, "document_roles")),
            protocol::ASSOCIATION_ROLE_ALL
        );
    }
}
