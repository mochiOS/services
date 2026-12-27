//! Capability-checked, reversible presentation of existing application windows.
//! The compositor knows geometry and focus, not shell modes or applications.
use mochi_user_platform as platform;
use mochios_viewkit_gpu_protocol::{
    accessibility_focus as accessibility, window_management as wire,
};

use crate::{
    client::{Client, ClientId},
    input::{
        PointerGrab, raise_window, restore_keyboard_focus, send_event, send_window_close,
        update_keyboard_focus,
    },
    protocol::*,
    state::ModalSession,
    surface::{Surface, SurfaceRole, surface_extent},
    window::{
        Insets, Window, content_surface_index_for_window, decoration_surface_index_for_window,
        notify_decorators, reposition_window_surfaces, send_window_configure,
        window_index_by_token,
    },
};

#[derive(Clone, Copy)]
pub(crate) struct Presentation {
    pub owner: ClientId,
    pub bounds: wire::Bounds,
    restore: wire::Bounds,
    state: u32,
    insets: Insets,
}

impl Presentation {
    pub(crate) fn decoration_changed(&mut self, integrated: bool, height: u32) {
        self.insets = if integrated {
            Insets::default()
        } else {
            Insets {
                top: height,
                ..self.insets
            }
        };
    }
}

fn authorized(clients: &[Client], client: ClientId, sender: u64) -> bool {
    let Some(record) = clients
        .iter()
        .find(|record| record.live && record.id == client && record.sender == sender)
    else {
        return false;
    };
    let process = platform::ipc::endpoint_owner_process(sender).unwrap_or(0);
    process != 0
        && record.decoration_endpoint != 0
        && platform::ipc::endpoint_alive(record.decoration_endpoint)
        && platform::ipc::endpoint_owner_process(record.decoration_endpoint) == Ok(process)
        && crate::decoration::sender_has_decorate_capability(sender)
}

pub(crate) fn protected(surface: &Surface) -> bool {
    surface.protected_presentation
        || matches!(
            surface.role,
            SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
        )
}

pub(crate) fn publish_accessibility_focus(
    surfaces: &mut [Surface],
    client: ClientId,
    request: &[u8],
) -> u32 {
    let Some(message) = accessibility::read_publish(request) else {
        return errno_status(mochi_user_syscall::EINVAL);
    };
    let Some(surface) = surfaces.iter_mut().find(|surface| {
        surface.live
            && surface.owner == client
            && surface.token == message.token
            && surface.role == SurfaceRole::Toplevel
            && !surface.is_decoration
            && !protected(surface)
    }) else {
        return errno_status(mochi_user_syscall::EACCES);
    };
    surface.accessibility_focus = message
        .focus
        .and_then(|focus| accessibility::Packet::publish(message.token, Some(focus)));
    0
}

fn focused_accessibility(
    surfaces: &[Surface],
    keyboard_focus: Option<usize>,
    modal: bool,
) -> Option<(u64, accessibility::Focus<'_>)> {
    if modal
        || surfaces.iter().any(|surface| {
            surface.live
                && surface.visible
                && matches!(
                    surface.role,
                    SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
                )
        })
    {
        return None;
    }
    let surface = surfaces.get(keyboard_focus?)?;
    if !surface.live
        || !surface.visible
        || surface.is_decoration
        || surface.role != SurfaceRole::Toplevel
        || protected(surface)
    {
        return None;
    }
    let packet = surface.accessibility_focus.as_ref()?;
    let message = accessibility::read_publish(packet.as_bytes())?;
    (message.token == surface.token).then_some((surface.token, message.focus?))
}

pub(crate) fn query_accessibility_focus(
    state: &crate::state::CompositorState,
    client: ClientId,
    sender: u64,
    request: &[u8],
) -> Option<accessibility::Packet> {
    let version = accessibility::read_query(request);
    if !authorized(&state.clients, client, sender) {
        return accessibility::Packet::reply(
            version.unwrap_or(accessibility::Version::V1),
            errno_status(mochi_user_syscall::EACCES), None,
        );
    }
    let Some(version) = version else {
        return accessibility::Packet::reply(
            accessibility::Version::V1, errno_status(mochi_user_syscall::EINVAL), None,
        );
    };
    let modal = !state.modal_sessions.is_empty()
        || state.app_switcher_active
        || state.context_menu.intercepts_pointer();
    let focus = focused_accessibility(&state.surfaces, state.keyboard_focus, modal);
    accessibility::Packet::reply(version, 0, focus)
}

pub(crate) fn set_deferred_input(
    clients: &[Client],
    surfaces: &mut [Surface],
    client: ClientId,
    sender: u64,
    request: &[u8],
    display_width: u32,
    display_height: u32,
) -> [u8; 16] {
    let result = (|| {
        if !authorized(clients, client, sender) {
            return Err(mochi_user_syscall::EACCES);
        }
        let command = wire::DeferredInput::decode(request).ok_or(mochi_user_syscall::EINVAL)?;
        let process = platform::ipc::endpoint_owner_process(sender)
            .map_err(|_| mochi_user_syscall::EACCES)?;
        if command.slop != 0 && !valid_bounds(command.bounds, display_width, display_height) {
            return Err(mochi_user_syscall::EINVAL);
        }
        let panel = surfaces
            .iter_mut()
            .find(|surface| {
                surface.live
                    && surface.role == SurfaceRole::Panel
                    && surface.owner_process == process
                    && surface.x == 0
                    && surface.y == 0
                    && surface_extent(surface) == (display_width, display_height)
            })
            .ok_or(mochi_user_syscall::ENOENT)?;
        panel.deferred_input = (command.slop != 0).then_some((client, command));
        Ok(())
    })();
    let mut reply = [0; 16];
    put_u32(&mut reply, 0, result.err().map(errno_status).unwrap_or(0));
    reply
}

#[derive(Clone, Default)]
pub(crate) struct Dispatch {
    enabled: bool,
    pending_since: Option<u64>,
}

impl Dispatch {
    pub(crate) fn ack(&mut self) {
        self.enabled = true;
        self.pending_since = None;
    }

    fn overdue(&mut self, now: u64, send: impl FnOnce() -> bool) -> bool {
        if !self.enabled { return false; }
        if let Some(start) = self.pending_since {
            return now.saturating_sub(start) >= 8000;
        }
        if send() { self.pending_since = Some(now); }
        false
    }
}

#[test]
fn dispatch_requires_opt_in_delivery_and_a_continuous_timeout() {
    let mut watch = Dispatch::default();
    assert!(!watch.overdue(1, || panic!()));
    watch.ack();
    assert!(!watch.overdue(2, || false));
    assert!(!watch.overdue(9000, || true));
    assert!(!watch.overdue(16999, || panic!()));
    assert!(watch.overdue(17000, || panic!()));
    watch.ack();
    assert!(!watch.overdue(18000, || true));
}

pub(crate) fn watch_focus(
    clients: &[Client], surfaces: &mut [Surface], windows: &[Window],
    focus: Option<usize>, sessions: &[ModalSession], client: ClientId, sender: u64,
) -> [u8; 16] {
    let mut reply = [0; 16];
    if !authorized(clients, client, sender) {
        put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
        return reply;
    }
    let focus = focus.filter(|_| !shell_activation_blocked(surfaces, sessions));
    for (index, surface) in surfaces.iter_mut().enumerate() {
        if Some(index) != focus { surface.dispatch.pending_since = None; }
    }
    let Some(index) = focus else { return reply };
    let Some(window) = windows.iter().find(|w| w.live &&
        content_surface_index_for_window(surfaces, w) == Some(index)) else { return reply };
    let s = &mut surfaces[index];
    if !s.live || !s.visible || s.role != SurfaceRole::Toplevel || protected(s) || s.event_endpoint == 0 {
        return reply;
    }
    let Ok(now) = platform::time::monotonic_milliseconds() else { return reply };
    let mut ping = [0; 32];
    put_u32(&mut ping, 0, wire::EVENT_DISPATCH);
    put_u64(&mut ping, 4, s.token);
    if s.dispatch.overdue(now, || platform::ipc::send(s.event_endpoint, &ping).is_ok())
        && let Ok(pid) = u32::try_from(s.owner_process)
    {
        put_u32(&mut reply, 4, pid);
        put_u64(&mut reply, 8, window.token);
    }
    reply
}

pub(crate) fn snapshot(
    clients: &[Client],
    surfaces: &[Surface],
    windows: &[Window],
    focus: Option<usize>,
    client: ClientId,
    sender: u64,
    request: &[u8],
    reply: &mut [u8; wire::MAX_REPLY],
) -> usize {
    if request.len() != 4 || !authorized(clients, client, sender) {
        put_u32(reply, 0, errno_status(mochi_user_syscall::EACCES));
        return 16;
    }
    encode_snapshot(surfaces, windows, focus, reply)
}

fn encode_snapshot(
    surfaces: &[Surface],
    windows: &[Window],
    focus: Option<usize>,
    reply: &mut [u8; wire::MAX_REPLY],
) -> usize {
    let mut order = [(0usize, 0usize); wire::MAX_WINDOWS];
    let mut len = 0;
    for (slot, window) in windows.iter().enumerate().filter(|(_, window)| window.live) {
        let Some(index) = content_surface_index_for_window(surfaces, window) else {
            continue;
        };
        let surface = &surfaces[index];
        if surface.role != SurfaceRole::Toplevel || surface.owner_process == 0 {
            continue;
        }
        order[len] = (slot, index);
        len += 1;
        if len == order.len() {
            break;
        }
    }
    // Window slots are reused. Equal z values follow surface order, as in rendering.
    order[..len].sort_unstable_by_key(|&(_, index)| (surfaces[index].z, index));
    let mut count = 0;
    for &(slot, index) in &order[..len] {
        let window = &windows[slot];
        let surface = &surfaces[index];
        let (width, height) = surface_extent(surface);
        let width = if window.configured_width > 0 {
            window.configured_width
        } else {
            width.max(1)
        };
        let height = if window.configured_height > 0 {
            window.configured_height
        } else {
            height.max(1)
        };
        let title =
            core::str::from_utf8(&window.title[..usize::from(window.title_len)]).unwrap_or("");
        let flags = u32::from(window.state == WINDOW_STATE_MINIMIZED) * wire::MINIMIZED
            | u32::from(focus == Some(index)) * wire::FOCUSED
            | u32::from(window.resizable) * wire::RESIZABLE
            | u32::from(protected(surface)) * wire::PROTECTED
            | u32::from(window.presentation.is_some()) * wire::MANAGED;
        let info = wire::WindowInfo {
            token: window.token,
            process: surface.owner_process,
            bounds: wire::Bounds {
                x: surface.x,
                y: surface.y,
                width,
                height,
            },
            flags,
            title,
        };
        let start = wire::HEADER_LEN + count * wire::RECORD_LEN;
        if info
            .encode(&mut reply[start..start + wire::RECORD_LEN])
            .is_some()
        {
            count += 1;
        }
    }
    let len = wire::HEADER_LEN + count * wire::RECORD_LEN;
    let _ = wire::snapshot_header(&mut reply[..len], count);
    len
}

pub(crate) fn text_input(
    state: &crate::state::CompositorState,
    client: ClientId,
    sender: u64,
    request: &[u8],
) -> [u8; 16] {
    let mut reply = [0; 16];
    let operation = read_u32(request, 0);
    let result = (|| {
        if request.len() != 16 || !authorized(&state.clients, client, sender) {
            return Err(mochi_user_syscall::EACCES);
        }
        let token = read_u64(request, 4).ok_or(mochi_user_syscall::EINVAL)?;
        let Some(surface) = text_target(state, client, token) else {
            return if operation == Some(wire::QUERY_TEXT_INPUT) {
                Ok(false)
            } else {
                Err(mochi_user_syscall::EACCES)
            };
        };
        if operation == Some(wire::SEND_SOFTWARE_KEY) {
            let key = read_u32(request, 12)
                .and_then(wire::software_key)
                .ok_or(mochi_user_syscall::EINVAL)?;
            send_event(
                surface.event_endpoint,
                surface.token,
                wire::EVENT_SOFTWARE_KEY,
                key as i32,
                0,
                0,
            );
        }
        Ok(true)
    })();
    match result {
        Ok(active) => put_u32(&mut reply, 4, u32::from(active)),
        Err(error) => put_u32(&mut reply, 0, errno_status(error)),
    }
    reply
}

fn text_target(
    state: &crate::state::CompositorState,
    client: ClientId,
    token: u64,
) -> Option<&Surface> {
    let window = &state.windows[window_index_by_token(&state.windows, token)?];
    let index = content_surface_index_for_window(&state.surfaces, window)?;
    let surface = &state.surfaces[index];
    (surface.text_input
        && state.keyboard_focus == Some(index)
        && surface.visible
        && !protected(surface)
        && state.modal_sessions.is_empty()
        && !state.context_menu.intercepts_pointer()
        && !state
            .surfaces
            .iter()
            .any(|surface| surface.live && surface.visible && protected(surface))
        && window
            .presentation
            .is_some_and(|lease| lease.owner == client))
    .then_some(surface)
}

pub(crate) fn text_input_changed(
    state: &crate::state::CompositorState,
    window: crate::window::WindowId,
) {
    let Some(presentation) = crate::window::window_index_by_id(&state.windows, window)
        .and_then(|index| state.windows[index].presentation)
    else {
        return;
    };
    let Some(process) = state
        .clients
        .iter()
        .find(|client| client.live && client.id == presentation.owner)
        .and_then(|client| platform::ipc::endpoint_owner_process(client.sender).ok())
    else {
        return;
    };
    for panel in state.surfaces.iter().filter(|surface| {
        surface.live
            && surface.visible
            && surface.role == SurfaceRole::Panel
            && surface.owner_process == process
    }) {
        send_event(
            panel.event_endpoint,
            panel.token,
            wire::EVENT_TEXT_INPUT_CHANGED,
            0,
            0,
            0,
        );
    }
}

pub(crate) fn reply_preview(
    clients: &[Client],
    surfaces: &[Surface],
    windows: &[Window],
    sessions: &[ModalSession],
    client: ClientId,
    sender: u64,
    request: &[u8],
) {
    use platform::memory_object::{MemoryObject, READONLY_BUFFER_RIGHTS, ReadOnlyOffer};

    let result = (|| {
        if request.len() != 12 {
            return Err(mochi_user_syscall::EINVAL);
        }
        if !authorized(clients, client, sender) {
            return Err(mochi_user_syscall::EACCES);
        }
        if !sessions.is_empty()
            || surfaces
                .iter()
                .any(|surface| surface.live && surface.visible && protected(surface))
        {
            return Err(mochi_user_syscall::EAGAIN);
        }
        let token = read_u64(request, 4).ok_or(mochi_user_syscall::EINVAL)?;
        let index = window_index_by_token(windows, token).ok_or(mochi_user_syscall::ENOENT)?;
        let window = &windows[index];
        let content =
            content_surface_index_for_window(surfaces, window).ok_or(mochi_user_syscall::ENOENT)?;
        let surface = &surfaces[content];
        if window
            .presentation
            .is_none_or(|lease| lease.owner != client)
            || surface.role != SurfaceRole::Toplevel
            || protected(surface)
        {
            return Err(mochi_user_syscall::EACCES);
        }
        let (width, height) = (surface.current_width, surface.current_height);
        if width == 0 || height == 0 {
            return Err(mochi_user_syscall::EAGAIN);
        }
        let longest = width.max(height).max(wire::PREVIEW_MAX_SIDE);
        let width = (width * wire::PREVIEW_MAX_SIDE / longest).max(1);
        let height = (height * wire::PREVIEW_MAX_SIDE / longest).max(1);
        let mut image = vec![0; wire::HEADER_LEN + width as usize * height as usize * 4];
        let (header, pixels) = image.split_at_mut(wire::HEADER_LEN);
        wire::preview_header(header, width, height).ok_or(mochi_user_syscall::EIO)?;
        crate::surface::render_window_preview(surface, width as usize, height as usize, pixels)
            .ok_or(mochi_user_syscall::EAGAIN)?;
        let length = image.len() as u64;
        let capacity = image.len().div_ceil(crate::state::PAGE_SIZE) * crate::state::PAGE_SIZE;
        let errno =
            |error: platform::syscall::SysError| error.errno().unwrap_or(mochi_user_syscall::EIO);
        let object = MemoryObject::create(capacity as u64).map_err(errno)?;
        let mut written = 0;
        while written < image.len() {
            let end = (written + crate::state::PAGE_SIZE).min(image.len());
            let count =
                platform::handle::write_at(object.handle(), &image[written..end], written as u64)
                    .map_err(errno)?;
            if count == 0 || count > end - written {
                return Err(mochi_user_syscall::EIO);
            }
            written += count;
        }
        let offer = ReadOnlyOffer { offset: 0, length }
            .encode()
            .map_err(errno)?;
        let mut handles = platform::ipc::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0].handle = object.handle();
        handles.handles[0].rights = READONLY_BUFFER_RIGHTS;
        platform::ipc::reply_object_handles(sender, &offer, &handles).map_err(errno)?;
        Ok(())
    })();
    if let Err(errno) = result {
        let mut reply = [0; wire::HEADER_LEN];
        put_u32(&mut reply, 0, errno_status(errno));
        let _ = platform::ipc::reply(sender, &reply);
    }
}

fn valid_bounds(bounds: wire::Bounds, width: u32, height: u32) -> bool {
    bounds.x >= 0
        && bounds.y >= 0
        && bounds.width > 0
        && bounds.height > 0
        && u64::from(bounds.x as u32) + u64::from(bounds.width) <= u64::from(width)
        && u64::from(bounds.y as u32) + u64::from(bounds.height) <= u64::from(height)
}

fn shell_activation_blocked(surfaces: &[Surface], sessions: &[ModalSession]) -> bool {
    !sessions.is_empty()
        || surfaces
            .iter()
            .any(|surface| surface.live && surface.visible && protected(surface))
}

fn activate_desktop_window(
    process: u64,
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    keyboard_focus: &mut Option<usize>,
    sessions: &[ModalSession],
) -> Result<(), u64> {
    if shell_activation_blocked(surfaces, sessions) {
        return Err(mochi_user_syscall::EAGAIN);
    }
    let (index, content) = windows
        .iter()
        .enumerate()
        .filter(|(_, window)| window.live)
        .filter_map(|(index, window)| {
            let content = content_surface_index_for_window(surfaces, window)?;
            let surface = &surfaces[content];
            (surface.owner_process == process
                && surface.role == SurfaceRole::Toplevel
                && surface.content_generation != 0
                && (surface.visible || window.state == WINDOW_STATE_MINIMIZED))
                .then_some((index, content))
        })
        .max_by_key(|(_, content)| surfaces[*content].z)
        .ok_or(mochi_user_syscall::ENOENT)?;
    let window = &mut windows[index];
    if protected(&surfaces[content]) || window.presentation.is_some() {
        return Err(mochi_user_syscall::EACCES);
    }
    window.restore_for_activation();
    surfaces[content].visible = true;
    if let Some(caption) = decoration_surface_index_for_window(surfaces, window) {
        surfaces[caption].visible = true;
    }
    let window_id = window.id;
    raise_window(surfaces, windows, next_z, window_id);
    update_keyboard_focus(surfaces, keyboard_focus, Some(content));
    Ok(())
}

pub(crate) fn handle_request(
    clients: &[Client],
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
    pointer_grab: &mut Option<PointerGrab>,
    sessions: &[ModalSession],
    client: ClientId,
    sender: u64,
    request: &[u8],
    needs_present: &mut bool,
    display_width: u32,
    display_height: u32,
) -> [u8; 16] {
    let result = (|| {
        if !authorized(clients, client, sender) {
            return Err(mochi_user_syscall::EACCES);
        }
        if read_u32(request, 0) == Some(wire::ACTIVATE_DESKTOP_PROCESS) {
            let process = wire::desktop_activation_process(request)
                .ok_or(mochi_user_syscall::EINVAL)?;
            activate_desktop_window(process, surfaces, windows, next_z, keyboard_focus, sessions)?;
            *needs_present = true;
            return Ok(());
        }
        let token = read_u64(request, 4).ok_or(mochi_user_syscall::EINVAL)?;
        let index = window_index_by_token(windows, token).ok_or(mochi_user_syscall::ENOENT)?;
        let content = content_surface_index_for_window(surfaces, &windows[index])
            .ok_or(mochi_user_syscall::ENOENT)?;
        if surfaces[content].role != SurfaceRole::Toplevel || protected(&surfaces[content]) {
            return Err(mochi_user_syscall::EACCES);
        }
        if windows[index]
            .presentation
            .is_some_and(|lease| lease.owner != client)
        {
            return Err(mochi_user_syscall::EACCES);
        }
        // A shell gesture must not hide, preempt or close a permission prompt,
        // or its blocked owner. Keep the existing modal focus rules authoritative.
        if shell_activation_blocked(surfaces, sessions) {
            return Err(mochi_user_syscall::EAGAIN);
        }
        if read_u32(request, 0) == Some(wire::CLOSE) {
            if request.len() != 12 || windows[index].presentation.is_none() {
                return Err(mochi_user_syscall::EINVAL);
            }
            return send_window_close(&surfaces[content]);
        }
        let command = wire::Present::decode(request).ok_or(mochi_user_syscall::EINVAL)?;
        if command.flags == wire::PLACE {
            let b = command.bounds;
            let w = &mut windows[index];
            if pointer_grab.is_some() || !valid_bounds(b, display_width, display_height)
                || b.y < (crate::window::NORMAL_WINDOW_TOP_INSET + w.insets.top) as i32
                || !w.place_desktop(&mut surfaces[content], crate::geometry::Rect {
                    x: b.x, y: b.y, width: b.width, height: b.height,
                }) { return Err(mochi_user_syscall::EINVAL); }
            crate::window::reposition_window_surfaces(surfaces, w);
            crate::window::send_window_metadata(w, surfaces, w.decorator_endpoint);
            *needs_present = true;
            return Ok(());
        }
        if pointer_grab
            .as_ref()
            .is_some_and(|grab| grab.window == windows[index].id)
        {
            *pointer_grab = None;
        }
        if command.flags == 0 {
            release(clients, surfaces, windows, index);
            restore_keyboard_focus(surfaces, keyboard_focus);
        } else {
            if !valid_bounds(command.bounds, display_width, display_height) {
                return Err(mochi_user_syscall::EINVAL);
            }
            present(surfaces, &mut windows[index], content, client, command);
            if command.flags & wire::VISIBLE == 0 {
                if *pointer_focus == Some(content) {
                    *pointer_focus = None;
                }
                if *keyboard_focus == Some(content) {
                    update_keyboard_focus(surfaces, keyboard_focus, None);
                }
                restore_keyboard_focus(surfaces, keyboard_focus);
            } else if command.flags & wire::ACTIVATE != 0 {
                raise_window(surfaces, windows, next_z, windows[index].id);
                update_keyboard_focus(surfaces, keyboard_focus, Some(content));
            }
            notify_decorators(clients, windows, surfaces, index);
        }
        *needs_present = true;
        Ok(())
    })();
    let mut reply = [0; 16];
    put_u32(&mut reply, 0, result.err().map(errno_status).unwrap_or(0));
    reply
}

fn present(
    surfaces: &mut [Surface],
    window: &mut Window,
    content: usize,
    client: ClientId,
    command: wire::Present,
) {
    let (width, height) = surface_extent(&surfaces[content]);
    let previous = window.presentation;
    let mut lease = previous.unwrap_or(Presentation {
        owner: client,
        bounds: command.bounds,
        restore: wire::Bounds {
            x: surfaces[content].x,
            y: surfaces[content].y,
            width: if window.configured_width > 0 {
                window.configured_width
            } else {
                width.max(1)
            },
            height: if window.configured_height > 0 {
                window.configured_height
            } else {
                height.max(1)
            },
        },
        state: window.state,
        insets: window.insets,
    });
    lease.bounds = command.bounds;
    window.presentation = Some(lease);
    window.pending_restore = false;
    if let Some(index) = decoration_surface_index_for_window(surfaces, window) {
        surfaces[index].staged_restore_caption = None;
    }
    window.insets = Insets::default();
    let visible = command.flags & wire::VISIBLE != 0;
    window.state = if visible {
        WINDOW_STATE_MAXIMIZED
    } else {
        WINDOW_STATE_MINIMIZED
    };
    translate_children(surfaces, content, command.bounds.x, command.bounds.y);
    surfaces[content].x = command.bounds.x;
    surfaces[content].y = command.bounds.y;
    surfaces[content].visible = visible;
    window.configured_width = command.bounds.width;
    window.configured_height = command.bounds.height;
    if previous.is_none_or(|previous| previous.bounds != command.bounds) {
        send_window_configure(
            &surfaces[content],
            command.bounds.width,
            command.bounds.height,
        );
    }
    if let Some(decoration) = decoration_surface_index_for_window(surfaces, window) {
        surfaces[decoration].visible = false;
    }
}

fn release(clients: &[Client], surfaces: &mut [Surface], windows: &mut [Window], index: usize) {
    // A renderer may become a protected presentation while leased. Keep its
    // pixels and geometry stable until that presentation has been withdrawn.
    if content_surface_index_for_window(surfaces, &windows[index])
        .is_some_and(|content| protected(&surfaces[content]))
    {
        return;
    }
    let Some(lease) = windows[index].presentation.take() else {
        return;
    };
    let window = &mut windows[index];
    window.insets = lease.insets;
    window.state = lease.state;
    window.configured_width = lease.restore.width;
    window.configured_height = lease.restore.height;
    if let Some(content) = content_surface_index_for_window(surfaces, window) {
        translate_children(surfaces, content, lease.restore.x, lease.restore.y);
        surfaces[content].x = lease.restore.x;
        surfaces[content].y = lease.restore.y;
        surfaces[content].visible = lease.state != WINDOW_STATE_MINIMIZED;
        send_window_configure(
            &surfaces[content],
            lease.restore.width,
            lease.restore.height,
        );
    }
    if let Some(decoration) = decoration_surface_index_for_window(surfaces, window) {
        surfaces[decoration].visible = lease.state != WINDOW_STATE_MINIMIZED;
    }
    reposition_window_surfaces(surfaces, window);
    notify_decorators(clients, windows, surfaces, index);
}

fn translate_children(surfaces: &mut [Surface], content: usize, x: i32, y: i32) {
    let root = surfaces[content].handle;
    let dx = x.saturating_sub(surfaces[content].x);
    let dy = y.saturating_sub(surfaces[content].y);
    for index in 0..surfaces.len() {
        if !surfaces[index].live {
            continue;
        }
        let mut parent = surfaces[index].parent;
        for _ in 0..surfaces.len() {
            match parent {
                Some(handle) if handle == root => {
                    surfaces[index].x = surfaces[index].x.saturating_add(dx);
                    surfaces[index].y = surfaces[index].y.saturating_add(dy);
                    break;
                }
                Some(handle) => {
                    parent = crate::surface::surface_index_by_handle(surfaces, handle)
                        .and_then(|i| surfaces[i].parent)
                }
                None => break,
            }
        }
    }
}

pub(crate) fn release_client(
    clients: &[Client],
    surfaces: &mut [Surface],
    windows: &mut [Window],
    client: ClientId,
) {
    for index in 0..windows.len() {
        if windows[index]
            .presentation
            .is_some_and(|lease| lease.owner == client)
        {
            release(clients, surfaces, windows, index);
        }
    }
}

pub(crate) fn release_orphaned(
    clients: &[Client],
    surfaces: &mut [Surface],
    windows: &mut [Window],
) -> bool {
    let mut changed = false;
    for index in 0..windows.len() {
        if windows[index].presentation.is_some_and(|lease| {
            !clients
                .iter()
                .any(|client| client.live && client.id == lease.owner)
        }) {
            release(clients, surfaces, windows, index);
            changed |= windows[index].presentation.is_none();
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_activation_restores_the_recent_committed_window_and_preserves_geometry() {
        use crate::{surface::SurfaceHandle, window::WindowId};

        let mut surfaces: [Surface; 4] = std::array::from_fn(|_| Surface::empty());
        let mut windows: [Window; 4] = std::array::from_fn(|_| Window::empty());
        for (index, (surface, window)) in surfaces.iter_mut().zip(&mut windows).enumerate() {
            let handle = (index + 1) as u64;
            surface.live = true;
            surface.owner_process = if index == 1 { 22 } else { 11 };
            surface.handle = SurfaceHandle(handle);
            surface.token = handle;
            surface.window = WindowId(handle);
            surface.content_generation = u64::from(index != 3);
            surface.z = index as u32 + 1;
            surface.width = 640;
            surface.height = 480;
            surface.x = 32;
            window.live = true;
            window.id = surface.window;
            window.content = surface.handle;
        }
        windows[2].state = WINDOW_STATE_MAXIMIZED;
        windows[2].minimize();
        surfaces[2].visible = false;
        let mut keyboard_focus = Some(1);
        let mut next_z = 4;
        assert_eq!(
            activate_desktop_window(11, &mut surfaces, &mut windows, &mut next_z, &mut keyboard_focus, &[]),
            Ok(()),
        );
        assert_eq!(keyboard_focus, Some(2));
        assert!(surfaces[2].visible && surfaces[2].z > surfaces[1].z);
        assert_eq!(windows[2].state, WINDOW_STATE_MAXIMIZED);
        assert_eq!((surfaces[2].x, surfaces[2].width, surfaces[2].height), (32, 640, 480));
        assert_eq!(
            activate_desktop_window(99, &mut surfaces, &mut windows, &mut next_z, &mut keyboard_focus, &[]),
            Err(mochi_user_syscall::ENOENT),
        );
        assert_eq!(keyboard_focus, Some(2));
    }

    #[test]
    fn desktop_activation_does_not_interrupt_a_protected_prompt() {
        let mut prompt = Surface::empty();
        prompt.live = true;
        prompt.role = SurfaceRole::SystemModal;
        let mut next_z = 4;
        let mut keyboard_focus = Some(0);
        let mut surfaces = [prompt];
        assert_eq!(
            activate_desktop_window(11, &mut surfaces, &mut [], &mut next_z, &mut keyboard_focus, &[]),
            Err(mochi_user_syscall::EAGAIN),
        );
        assert_eq!(keyboard_focus, Some(0));
        assert_eq!(next_z, 4);
    }

    #[test]
    fn an_unregistered_client_cannot_activate_a_desktop_process() {
        let mut next_z = 17;
        let mut keyboard_focus = None;
        let mut needs_present = false;
        let request = wire::activate_desktop_process_request(11);
        let reply = handle_request(
            &[], &mut [], &mut [], &mut next_z, &mut None, &mut keyboard_focus,
            &mut None, &[], ClientId(1), 1, &request, &mut needs_present, 640, 480,
        );
        assert_eq!(read_u32(&reply, 0), Some(errno_status(mochi_user_syscall::EACCES)));
        assert_eq!(next_z, 17);
        assert!(keyboard_focus.is_none() && !needs_present);
    }

    #[test]
    fn software_keys_are_scoped_to_a_focused_editable_managed_window() {
        use crate::{state::CompositorState, surface::SurfaceHandle, window::WindowId};

        let mut state = CompositorState::new(0, 640, 480, 640, 0, false, 0);
        let app = &mut state.surfaces[0];
        app.live = true;
        app.width = 640;
        app.height = 480;
        app.handle = SurfaceHandle(4);
        app.token = 4;
        app.window = WindowId(1);
        app.text_input = true;
        state.windows[0].live = true;
        state.windows[0].id = app.window;
        state.windows[0].token = 9;
        state.windows[0].content = app.handle;
        state.keyboard_focus = Some(0);
        let manager = ClientId(7);
        assert!(text_target(&state, manager, 9).is_none());
        present(
            &mut state.surfaces,
            &mut state.windows[0],
            0,
            manager,
            wire::Present {
                window: 9,
                flags: wire::LEASE | wire::VISIBLE,
                bounds: wire::Bounds {
                    x: 0,
                    y: 0,
                    width: 640,
                    height: 480,
                },
            },
        );
        assert!(text_target(&state, manager, 9).is_some());
        assert!(text_target(&state, ClientId(2), 9).is_none());
        state.keyboard_focus = None;
        assert!(text_target(&state, manager, 9).is_none());
        state.keyboard_focus = Some(0);
        state.surfaces[0].protected_presentation = true;
        assert!(text_target(&state, manager, 9).is_none());
    }

    #[test]
    fn deferred_press_selects_the_original_application_or_panel() {
        use crate::{
            geometry::Rect, input::DeferredPress, surface::SurfaceHandle, window::WindowId,
        };

        let mut app = Surface::empty();
        app.live = true;
        app.handle = SurfaceHandle(4);
        app.token = 4;
        app.window = WindowId(1);
        app.width = 640;
        app.height = 480;
        let mut window = Window::empty();
        window.live = true;
        window.id = app.window;
        window.content = app.handle;
        let mut surfaces = [app, Surface::empty()];
        let region = wire::Bounds {
            x: 0,
            y: 436,
            width: 640,
            height: 44,
        };
        present(
            &mut surfaces,
            &mut window,
            0,
            ClientId(7),
            wire::Present {
                window: 1,
                flags: wire::LEASE | wire::VISIBLE,
                bounds: wire::Bounds {
                    x: 0,
                    y: 0,
                    width: 640,
                    height: 480,
                },
            },
        );
        let panel = &mut surfaces[1];
        panel.live = true;
        panel.handle = SurfaceHandle(8);
        panel.token = 8;
        panel.role = SurfaceRole::Panel;
        panel.width = 640;
        panel.height = 480;
        panel.deferred_input = Some((
            ClientId(7),
            wire::DeferredInput {
                bounds: region,
                slop: 10,
            },
        ));
        panel.input_regions.push(Rect {
            x: 0,
            y: 436,
            width: 640,
            height: 44,
        });
        let windows = [window];
        assert!(DeferredPress::detect(&surfaces, &windows, (400, 435)).is_none());
        let press = DeferredPress::detect(&surfaces, &windows, (400, 460)).unwrap();
        assert!(!press.dragged(402, 461));
        assert!(press.dragged(400, 450));
        assert_eq!(press.target(&surfaces, &windows, false), Some(0));
        assert_eq!(press.target(&surfaces, &windows, true), Some(1));
        assert_eq!(press.cancel().target(&surfaces, &windows, false), None);
        surfaces[0].protected_presentation = true;
        assert_eq!(press.target(&surfaces, &windows, false), None);
    }
    #[test]
    fn snapshot_follows_surface_z_order_even_when_window_slots_are_reused() {
        use crate::surface::SurfaceHandle;

        let mut surfaces: [Surface; 4] = std::array::from_fn(|_| Surface::empty());
        let mut windows: [Window; 4] = std::array::from_fn(|_| Window::empty());
        for (index, (surface, window)) in surfaces.iter_mut().zip(&mut windows).enumerate() {
            let token = index as u64 + 1;
            surface.live = true;
            surface.owner_process = token + 10;
            surface.handle = SurfaceHandle(token);
            surface.token = token;
            surface.z = [40, 10, 10, 20][index];
            surface.width = 640;
            surface.height = 480;
            window.live = true;
            window.token = token;
            window.content = surface.handle;
        }
        windows[2].minimize();
        surfaces[3].role = SurfaceRole::Panel;
        windows.swap(1, 2);
        let mut reply = [0; wire::MAX_REPLY];
        let len = encode_snapshot(&surfaces, &windows, Some(0), &mut reply);
        let records = wire::snapshot_records(&reply[..len]).unwrap();
        let entries: Vec<_> = records
            .chunks_exact(wire::RECORD_LEN)
            .map(|record| wire::WindowInfo::decode(record).unwrap())
            .collect();
        assert_eq!(entries.iter().map(|w| w.token).collect::<Vec<_>>(), [2, 3, 1]);
        assert_ne!(entries[1].flags & wire::MINIMIZED, 0);
        assert_ne!(entries[2].flags & wire::FOCUSED, 0);
        assert_eq!(entries[2].process, 11);
    }

    #[test]
    fn unregistered_senders_cannot_enumerate_windows() {
        let mut reply = [0; wire::MAX_REPLY];
        let length = snapshot(
            &[],
            &[],
            &[],
            None,
            ClientId(7),
            123,
            &wire::SNAPSHOT.to_le_bytes(),
            &mut reply,
        );
        assert_eq!(length, 16);
        assert_eq!(
            read_u32(&reply, 0),
            Some(errno_status(mochi_user_syscall::EACCES))
        );
        assert!(wire::snapshot_records(&reply[..length]).is_none());
    }
    #[test]
    fn viewport_rejects_overflow_and_offscreen_rectangles() {
        let bounds = wire::Bounds {
            x: 0,
            y: 32,
            width: 1280,
            height: 768,
        };
        assert!(valid_bounds(bounds, 1280, 800));
        assert!(!valid_bounds(
            wire::Bounds {
                width: u32::MAX,
                ..bounds
            },
            1280,
            800
        ));
        assert!(!valid_bounds(wire::Bounds { x: -1, ..bounds }, 1280, 800));
    }
    #[test]
    fn lease_restores_original_geometry_and_requested_chrome() {
        let mut surfaces = [Surface::empty()];
        surfaces[0].live = true;
        surfaces[0].role = SurfaceRole::Toplevel;
        surfaces[0].handle = crate::surface::SurfaceHandle(5);
        surfaces[0].token = 5;
        surfaces[0].width = 640;
        surfaces[0].height = 480;
        surfaces[0].x = 100;
        surfaces[0].y = 80;
        let mut windows = [Window::empty()];
        windows[0].content = surfaces[0].handle;
        windows[0].live = true;
        windows[0].insets.top = 40;
        let command = wire::Present {
            window: 7,
            flags: wire::LEASE | wire::VISIBLE,
            bounds: wire::Bounds {
                x: 0,
                y: 32,
                width: 1280,
                height: 768,
            },
        };
        present(&mut surfaces, &mut windows[0], 0, ClientId(3), command);
        assert_eq!(windows[0].state, WINDOW_STATE_MAXIMIZED);
        assert_eq!(windows[0].insets.top, 0);
        present(
            &mut surfaces,
            &mut windows[0],
            0,
            ClientId(3),
            wire::Present {
                flags: wire::LEASE,
                ..command
            },
        );
        assert!(!surfaces[0].visible);
        surfaces[0].protected_presentation = true;
        assert!(!release_orphaned(&[], &mut surfaces, &mut windows));
        assert!(windows[0].presentation.is_some());
        surfaces[0].protected_presentation = false;
        assert!(release_orphaned(&[], &mut surfaces, &mut windows));
        assert_eq!((surfaces[0].x, surfaces[0].y), (100, 80));
        assert_eq!(
            (windows[0].configured_width, windows[0].configured_height),
            (640, 480)
        );
        assert_eq!(windows[0].insets.top, 40);
        assert!(surfaces[0].visible);
    }
}

#[cfg(test)]
mod accessibility_tests {
    use super::*;

    #[test]
    fn accessibility_opcodes_do_not_replace_existing_compositor_operations() {
        let occupied = [
            OP_CONTEXT_MENU_SUBSCRIBE,
            OP_CONTEXT_MENU_SHOW,
            OP_CONTEXT_MENU_COMPLETE,
            OP_APPEARANCE_CHANGED,
            OP_BEGIN_PROCESS_MODAL,
            OP_END_PROCESS_MODAL,
            wire::PRESENT,
            wire::SNAPSHOT,
            wire::QUERY_TEXT_INPUT,
            wire::ACTIVATE_DESKTOP_PROCESS,
        ];
        assert!(!occupied.contains(&accessibility::PUBLISH));
        assert!(!occupied.contains(&accessibility::QUERY));
        assert_ne!(accessibility::PUBLISH, accessibility::QUERY);
    }

    fn surface(owner: u32, token: u64) -> Surface {
        let mut surface = Surface::empty();
        surface.live = true;
        surface.owner = ClientId(owner.into());
        surface.token = token;
        surface
    }

    #[test]
    fn only_the_owner_can_publish_and_clear_focus_for_a_surface() {
        let mut surfaces = [surface(1, 11), surface(2, 12)];
        let control = accessibility::Focus {
            role: accessibility::Role::Separator,
            flags: accessibility::ENABLED,
            label: "Sidebar",
            range: accessibility::NumericRange::new(160.0, 380.0, 240.0),
        };
        let packet = accessibility::Packet::publish(11, Some(control)).unwrap();
        assert_ne!(
            publish_accessibility_focus(&mut surfaces, ClientId(2), packet.as_bytes()),
            0
        );
        assert!(focused_accessibility(&surfaces, Some(0), false).is_none());
        assert_eq!(
            publish_accessibility_focus(&mut surfaces, ClientId(1), packet.as_bytes()),
            0
        );
        assert_eq!(
            focused_accessibility(&surfaces, Some(0), false),
            Some((11, control))
        );
        assert!(focused_accessibility(&surfaces, Some(1), false).is_none());
        let clear = accessibility::Packet::publish(11, None).unwrap();
        assert_eq!(
            publish_accessibility_focus(&mut surfaces, ClientId(1), clear.as_bytes()),
            0
        );
        assert!(focused_accessibility(&surfaces, Some(0), false).is_none());
    }

    #[test]
    fn focus_is_hidden_while_a_secure_or_modal_surface_is_visible() {
        let mut surfaces = [surface(1, 11), surface(2, 12)];
        let control = accessibility::Focus {
            role: accessibility::Role::TextField,
            flags: accessibility::ENABLED,
            label: "Search",
            range: None,
        };
        let packet = accessibility::Packet::publish(11, Some(control)).unwrap();
        assert_eq!(
            publish_accessibility_focus(&mut surfaces, ClientId(1), packet.as_bytes()),
            0
        );
        surfaces[1].role = SurfaceRole::SecureOverlay;
        assert!(focused_accessibility(&surfaces, Some(0), false).is_none());
        surfaces[1].visible = false;
        assert!(focused_accessibility(&surfaces, Some(0), true).is_none());
        assert_eq!(
            focused_accessibility(&surfaces, Some(0), false),
            Some((11, control))
        );
        surfaces[0].protected_presentation = true;
        assert_ne!(
            publish_accessibility_focus(&mut surfaces, ClientId(1), packet.as_bytes()),
            0
        );
        assert!(focused_accessibility(&surfaces, Some(0), false).is_none());
    }
}
