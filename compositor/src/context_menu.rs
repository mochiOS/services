use alloc::vec::Vec;

use mochi_user_platform as platform;

use crate::client::ClientId;
use crate::decoration::sender_has_overlay_compat_capability;
use crate::input::{send_event, update_keyboard_focus};
use crate::protocol::{
    CONTEXT_MENU_EVENT_DISMISS, CONTEXT_MENU_EVENT_SHOW, EVENT_CONTEXT_MENU_RESULT,
    EVENT_FOCUS_GAINED, EVENT_FOCUS_LOST,
    OP_CONTEXT_MENU_COMPLETE, OP_CONTEXT_MENU_SHOW, OP_CONTEXT_MENU_SUBSCRIBE, errno_status,
    put_i32, put_u32, put_u64, read_u32, read_u64,
};
use crate::surface::{Surface, SurfaceRole};

const MAX_MENU_ITEMS: u32 = 32;
const MAX_MENU_LABEL_BYTES: usize = 128;
const ITEM_HEADER_SIZE: usize = 8;
const SHOW_HEADER_SIZE: usize = 32;
const FORWARDED_HEADER_SIZE: usize = 24;
const FLAG_SEPARATOR: u16 = 1 << 0;
const ALLOWED_FLAGS: u16 = FLAG_SEPARATOR | (1 << 1) | (1 << 2) | (1 << 3);
const ERRNO_BUSY: u64 = 16;
const ERRNO_NO_DEVICE: u64 = 19;

#[derive(Clone, Copy, Default)]
struct PendingMenu {
    owner: ClientId,
    event_endpoint: u64,
    request_id: u64,
    surface_token: u64,
    menu_panel: Option<(u64, u64)>,
}

impl PendingMenu {
    fn end_panel_navigation(self) {
        if let Some((endpoint, token)) = self.menu_panel {
            send_event(endpoint, token, EVENT_FOCUS_LOST, 0, 0, 0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MenuKeyRoute {
    Unclaimed,
    Manager,
    Consumed,
}

#[derive(Default)]
pub(crate) struct ContextMenuBroker {
    manager: ClientId,
    manager_endpoint: u64,
    pending: Option<PendingMenu>,
    dismiss_sent: bool,
    suppress_pointer_release: bool,
    menu_keys_down: u128,
}

impl ContextMenuBroker {
    pub(crate) fn intercepts_pointer(&self) -> bool {
        self.pending.is_some() || self.suppress_pointer_release
    }

    pub(crate) fn handle_request(
        &mut self,
        surfaces: &[Surface],
        keyboard_focus: &mut Option<usize>,
        client: ClientId,
        sender: u64,
        request: &[u8],
    ) -> [u8; 16] {
        let mut reply = [0u8; 16];
        let Some(opcode) = read_u32(request, 0) else {
            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
            return reply;
        };
        let status = match opcode {
            OP_CONTEXT_MENU_SUBSCRIBE => self.subscribe(client, sender, request),
            OP_CONTEXT_MENU_SHOW => self.show(surfaces, keyboard_focus, client, request),
            OP_CONTEXT_MENU_COMPLETE => self.complete(surfaces, keyboard_focus, client, request),
            _ => mochios_errno(mochi_user_syscall::EINVAL),
        };
        put_u32(&mut reply, 0, status);
        reply
    }

    fn subscribe(&mut self, client: ClientId, sender: u64, request: &[u8]) -> u32 {
        if request.len() != 12 || !sender_has_overlay_compat_capability(sender) {
            return mochios_errno(mochi_user_syscall::EACCES);
        }
        let endpoint = read_u64(request, 4).unwrap_or(0);
        if endpoint == 0 {
            return mochios_errno(mochi_user_syscall::EINVAL);
        }
        self.manager = client;
        self.manager_endpoint = endpoint;
        0
    }

    fn show(
        &mut self,
        surfaces: &[Surface],
        keyboard_focus: &mut Option<usize>,
        client: ClientId,
        request: &[u8],
    ) -> u32 {
        if self.manager == ClientId(0) || self.manager_endpoint == 0 {
            return mochios_errno(ERRNO_NO_DEVICE);
        }
        if self.pending.is_some() {
            return mochios_errno(ERRNO_BUSY);
        }
        if crate::keyboard_capture::shell_shortcuts_blocked(surfaces) {
            return mochios_errno(mochi_user_syscall::EACCES);
        }
        let Some(panel) = self.manager_panel_index(surfaces) else {
            return mochios_errno(ERRNO_NO_DEVICE);
        };
        let Some(surface_token) = read_u64(request, 4) else {
            return mochios_errno(mochi_user_syscall::EINVAL);
        };
        let Some(request_id) = read_u64(request, 12).filter(|id| *id != 0) else {
            return mochios_errno(mochi_user_syscall::EINVAL);
        };
        let Some(anchor_x) = read_u32(request, 20).map(|value| value as i32) else {
            return mochios_errno(mochi_user_syscall::EINVAL);
        };
        let Some(anchor_y) = read_u32(request, 24).map(|value| value as i32) else {
            return mochios_errno(mochi_user_syscall::EINVAL);
        };
        let Some(item_count) = read_u32(request, 28) else {
            return mochios_errno(mochi_user_syscall::EINVAL);
        };
        if !validate_items(request, item_count) {
            return mochios_errno(mochi_user_syscall::EINVAL);
        }
        let Some(surface) = surfaces.iter().find(|surface| {
            surface.live
                && !surface.is_decoration
                && surface.owner == client
                && surface.token == surface_token
        }) else {
            return mochios_errno(mochi_user_syscall::EACCES);
        };
        if surface.event_endpoint == 0
            || anchor_x < 0
            || anchor_y < 0
            || anchor_x >= surface.width as i32
            || anchor_y >= surface.height as i32
        {
            return mochios_errno(mochi_user_syscall::EINVAL);
        }

        let mut event = Vec::with_capacity(
            FORWARDED_HEADER_SIZE + request.len().saturating_sub(SHOW_HEADER_SIZE),
        );
        event.resize(FORWARDED_HEADER_SIZE, 0);
        put_u32(&mut event, 0, CONTEXT_MENU_EVENT_SHOW);
        put_i32(&mut event, 4, surface.x.saturating_add(anchor_x));
        put_i32(&mut event, 8, surface.y.saturating_add(anchor_y));
        put_u32(&mut event, 12, item_count);
        put_u64(&mut event, 16, request_id);
        event.extend_from_slice(&request[SHOW_HEADER_SIZE..]);
        if platform::ipc::send(self.manager_endpoint, &event).is_err() {
            return mochios_errno(mochi_user_syscall::EIO);
        }
        // route_key already reserves navigation for Binder. Activate the
        // panel's navigation scope without blurring the active editor: it
        // needs its selection and command state when the result arrives.
        let focused = keyboard_focus.and_then(|index| surfaces.get(index));
        let menu_panel = if focused.is_some_and(|current| retains_menu_focus(current, surface))
            && *keyboard_focus != Some(panel)
        {
            let target = &surfaces[panel];
            send_event(target.event_endpoint, target.token, EVENT_FOCUS_GAINED, 0, 0, 0);
            Some((target.event_endpoint, target.token))
        } else {
            update_keyboard_focus(surfaces, keyboard_focus, Some(panel));
            None
        };
        self.pending = Some(PendingMenu {
            owner: client,
            event_endpoint: surface.event_endpoint,
            request_id,
            surface_token,
            menu_panel,
        });
        self.dismiss_sent = false;
        0
    }

    fn complete(
        &mut self,
        surfaces: &[Surface],
        keyboard_focus: &mut Option<usize>,
        client: ClientId,
        request: &[u8],
    ) -> u32 {
        if request.len() != 24 || client != self.manager {
            return mochios_errno(mochi_user_syscall::EACCES);
        }
        let status = read_u32(request, 4).unwrap_or(u32::MAX);
        let request_id = read_u64(request, 8).unwrap_or(0);
        let command_id = read_u32(request, 16).unwrap_or(0);
        if status > 1 {
            return mochios_errno(mochi_user_syscall::EINVAL);
        }
        let Some(pending) = self.pending else {
            return mochios_errno(mochi_user_syscall::ENOENT);
        };
        if pending.request_id != request_id {
            return mochios_errno(mochi_user_syscall::EINVAL);
        }
        pending.end_panel_navigation();
        let mut event = [0u8; 32];
        put_u32(&mut event, 0, EVENT_CONTEXT_MENU_RESULT);
        put_u32(&mut event, 4, status);
        put_u64(&mut event, 8, request_id);
        put_u32(&mut event, 16, command_id);
        put_u64(&mut event, 24, pending.surface_token);
        let _ = platform::ipc::send(pending.event_endpoint, &event);
        let owner_surface = surfaces.iter().position(|surface| {
            surface.live
                && !surface.is_decoration
                && surface.owner == pending.owner
                && surface.event_endpoint == pending.event_endpoint
        });
        if let Some(panel) = self.manager_panel_index(surfaces)
            && *keyboard_focus == Some(panel)
            && !crate::keyboard_capture::shell_shortcuts_blocked(surfaces)
        {
            update_keyboard_focus(surfaces, keyboard_focus, owner_surface);
        }
        self.pending = None;
        self.dismiss_sent = false;
        0
    }

    pub(crate) fn capture_pointer_button(
        &mut self,
        target_owner: Option<ClientId>,
        pressed: bool,
    ) -> bool {
        let Some(pending) = self.pending else {
            if !pressed && self.suppress_pointer_release {
                self.suppress_pointer_release = false;
                return true;
            }
            return false;
        };
        if target_owner == Some(self.manager) {
            return false;
        }
        if pressed && !self.dismiss_sent {
            let mut event = [0u8; 16];
            put_u32(&mut event, 0, CONTEXT_MENU_EVENT_DISMISS);
            put_u64(&mut event, 8, pending.request_id);
            let _ = platform::ipc::send(self.manager_endpoint, &event);
            self.dismiss_sent = true;
            self.suppress_pointer_release = true;
        }
        true
    }

    pub(crate) fn is_open(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn manager_panel<'a>(&self, surfaces: &'a [Surface]) -> Option<&'a Surface> {
        if self.pending.is_none() || self.dismiss_sent {
            return None;
        }
        self.manager_panel_index(surfaces).map(|index| &surfaces[index])
    }

    fn manager_panel_index(&self, surfaces: &[Surface]) -> Option<usize> {
        surfaces.iter().enumerate().filter(|(_, surface)| {
            surface.live && surface.visible && !surface.is_decoration
                && surface.role == SurfaceRole::Panel
                && surface.owner == self.manager
                && surface.event_endpoint != 0
        }).max_by_key(|(_, surface)| surface.z).map(|(index, _)| index)
    }

    pub(crate) fn route_key(&mut self, event: &platform::input::InputEvent) -> MenuKeyRoute {
        use platform::input::*;

        let keycode = event.keycode;
        let pressed = event.flags & FLAG_PRESS != 0;
        let released = event.flags & FLAG_RELEASE != 0;
        let managed = matches!(keycode, KEY_ESC | KEY_UP | KEY_DOWN | KEY_HOME | KEY_END
            | KEY_PAGE_UP | KEY_PAGE_DOWN | KEY_ENTER | KEY_SPACE);
        let bit = if managed { 1u128 << keycode } else { 0 };
        let was_down = self.menu_keys_down & bit != 0;
        if released {
            self.menu_keys_down &= !bit;
        }
        let Some(pending) = self.pending else {
            return if released && was_down { MenuKeyRoute::Consumed } else { MenuKeyRoute::Unclaimed };
        };
        if pressed {
            self.menu_keys_down |= bit;
        }
        if pressed && keycode == KEY_ESC && !self.dismiss_sent {
            let mut event = [0u8; 16];
            put_u32(&mut event, 0, CONTEXT_MENU_EVENT_DISMISS);
            put_u64(&mut event, 8, pending.request_id);
            let _ = platform::ipc::send(self.manager_endpoint, &event);
            self.dismiss_sent = true;
        }
        let plain = event.modifiers & (MOD_SHIFT | MOD_CTRL | MOD_ALT) == 0;
        if managed && plain && keycode != KEY_ESC && !self.dismiss_sent {
            MenuKeyRoute::Manager
        } else {
            MenuKeyRoute::Consumed
        }
    }

    pub(crate) fn cleanup_client(&mut self, client: ClientId) {
        if self.manager == client {
            *self = Self::default();
        } else if let Some(pending) = self.pending.filter(|menu| menu.owner == client) {
            pending.end_panel_navigation();
            self.pending = None;
            self.dismiss_sent = false;
            self.suppress_pointer_release = false;
        }
    }
}

fn retains_menu_focus(current: &Surface, requester: &Surface) -> bool {
    core::ptr::eq(current, requester) && current.keyboard_capture.get().is_none()
}

fn validate_items(request: &[u8], item_count: u32) -> bool {
    if item_count == 0 || item_count > MAX_MENU_ITEMS || request.len() < SHOW_HEADER_SIZE {
        return false;
    }
    let mut offset = SHOW_HEADER_SIZE;
    for _ in 0..item_count {
        let Some(header) = request.get(offset..offset + ITEM_HEADER_SIZE) else {
            return false;
        };
        let command = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let flags = u16::from_le_bytes([header[4], header[5]]);
        let label_len = u16::from_le_bytes([header[6], header[7]]) as usize;
        if flags & !ALLOWED_FLAGS != 0
            || label_len > MAX_MENU_LABEL_BYTES
            || (flags & FLAG_SEPARATOR == 0 && (command == 0 || label_len == 0))
            || (flags & FLAG_SEPARATOR != 0 && (command != 0 || label_len != 0))
        {
            return false;
        }
        offset = offset.saturating_add(ITEM_HEADER_SIZE);
        let Some(label) = request.get(offset..offset.saturating_add(label_len)) else {
            return false;
        };
        if core::str::from_utf8(label).is_err() {
            return false;
        }
        offset = offset.saturating_add(label_len);
    }
    offset == request.len()
}

fn mochios_errno(errno: u64) -> u32 {
    errno_status(errno)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_requester_keeps_its_responder_but_other_windows_do_not() {
        let mut editor = Surface::empty();
        editor.owner = ClientId(1);
        let mut sibling = Surface::empty();
        sibling.owner = editor.owner;
        assert!(retains_menu_focus(&editor, &editor));
        assert!(!retains_menu_focus(&sibling, &editor));
    }

    #[test]
    fn menu_routes_only_navigation_and_keeps_activation_release_out_of_the_app() {
        use platform::input::*;

        let mut broker = ContextMenuBroker {
            pending: Some(PendingMenu::default()),
            ..ContextMenuBroker::default()
        };
        let key = |keycode, flags, modifiers| InputEvent {
            keycode, flags, modifiers, ..InputEvent::default()
        };
        assert_eq!(broker.route_key(&key(KEY_END, FLAG_PRESS, 0)), MenuKeyRoute::Manager);
        assert_eq!(broker.route_key(&key(KEY_A, FLAG_PRESS, 0)), MenuKeyRoute::Consumed);
        assert_eq!(broker.route_key(&key(KEY_SPACE, FLAG_PRESS, MOD_ALT)), MenuKeyRoute::Consumed);
        assert_eq!(broker.route_key(&key(KEY_ENTER, FLAG_PRESS, 0)), MenuKeyRoute::Manager);
        broker.pending = None;
        assert_eq!(broker.route_key(&key(KEY_ENTER, FLAG_RELEASE, 0)), MenuKeyRoute::Consumed);
        assert_eq!(broker.route_key(&key(KEY_ENTER, FLAG_RELEASE, 0)), MenuKeyRoute::Unclaimed);
        assert_eq!(broker.route_key(&key(KEY_ENTER, FLAG_PRESS, 0)), MenuKeyRoute::Unclaimed);
    }

    #[test]
    fn menu_input_uses_only_the_live_panel_of_the_subscribed_manager() {
        let mut broker = ContextMenuBroker {
            manager: ClientId(2),
            pending: Some(PendingMenu::default()),
            ..ContextMenuBroker::default()
        };
        let panel = |owner, token, z| {
            let mut surface = Surface::empty();
            surface.live = true;
            surface.owner = ClientId(owner);
            surface.token = token;
            surface.z = z;
            surface.role = SurfaceRole::Panel;
            surface.event_endpoint = token + 1;
            surface
        };
        let mut background = panel(2, 7, 90);
        background.role = SurfaceRole::Background;
        let mut hidden = panel(2, 6, 90);
        hidden.visible = false;
        let surfaces = [panel(3, 4, 100), panel(2, 5, 2), background, hidden];
        assert_eq!(broker.manager_panel(&surfaces).unwrap().token, 5);
        broker.pending = None;
        assert!(broker.manager_panel(&surfaces).is_none());
    }

    #[test]
    fn validates_one_enabled_item() {
        let mut request = vec![0u8; SHOW_HEADER_SIZE + ITEM_HEADER_SIZE + 4];
        put_u32(&mut request, 28, 1);
        put_u32(&mut request, SHOW_HEADER_SIZE, 7);
        request[SHOW_HEADER_SIZE + 4..SHOW_HEADER_SIZE + 6].copy_from_slice(&2u16.to_le_bytes());
        request[SHOW_HEADER_SIZE + 6..SHOW_HEADER_SIZE + 8].copy_from_slice(&4u16.to_le_bytes());
        request[SHOW_HEADER_SIZE + 8..].copy_from_slice(b"Open");
        assert!(validate_items(&request, 1));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut request = vec![0u8; SHOW_HEADER_SIZE + ITEM_HEADER_SIZE + 1];
        put_u32(&mut request, 28, 1);
        put_u32(&mut request, SHOW_HEADER_SIZE, 7);
        request[SHOW_HEADER_SIZE + 4..SHOW_HEADER_SIZE + 6].copy_from_slice(&2u16.to_le_bytes());
        assert!(!validate_items(&request, 1));
    }
}
