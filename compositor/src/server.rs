use mochi_user_platform as platform;
use mochios_viewkit_gpu_protocol::{accessibility_focus as accessibility, window_management as wm};

use crate::client::{Client, ClientId, cleanup_client, client_id_for_sender};
use crate::context_menu::ContextMenuBroker;
use crate::cursor::CursorImage;
use crate::decoration::sender_can_control_cursor;
use crate::display::{
    display_claim_present_owner, display_renderer_caps, display_request_info,
    display_set_cursor_image, display_set_cursor_position, wait_for_service,
};
use crate::fps_overlay;
use crate::geometry::{Rect, merge_damage};
use crate::input::{
    DeferredPress, PointerGrab, PointerSerial, clear_focus_for_surface, finish_pointer_motion,
    frontmost_process_surface, handle_input_event, raise_window, send_event,
    subscribe_input_events, surface_process, update_keyboard_focus, update_pointer_position,
};
use crate::protocol::*;
use crate::received_buffer::{ReceivedBuffer, ReceivedHandles};
use crate::renderer::composite_and_present;
use crate::state::{CompositorState, MAX_MODAL_SESSIONS, ModalSession};
use crate::surface::{Surface, handle_shared_buffer, send_frame_done};
use crate::surface::{SurfaceRole, surface_extent};
use crate::window::Window;
use platform::memory_object::ReadOnlyOffer;

static mut IPC_BUF: [u8; 4128] = [0; 4128];

fn is_pointer_motion(event: &platform::input::InputEvent) -> bool {
    matches!(
        event.kind,
        platform::input::EVENT_KIND_POINTER_MOVE | platform::input::EVENT_KIND_POINTER_ABSOLUTE
    )
}

const PANEL_EDGE_TRACK_HEIGHT: i32 = 160;
const PANEL_REVEAL_EDGE_HEIGHT: i32 = 9;

fn mirror_panel_edge_motion(state: &mut CompositorState) {
    let edge_top = (state.display_height as i32).saturating_sub(PANEL_EDGE_TRACK_HEIGHT);
    let reveal_top = (state.display_height as i32).saturating_sub(PANEL_REVEAL_EDGE_HEIGHT);
    let was_tracking = state.panel_edge_tracking;
    state.panel_edge_tracking =
        state.pointer_y >= reveal_top || (was_tracking && state.pointer_y >= edge_top);
    if !was_tracking && !state.panel_edge_tracking {
        return;
    }
    for (index, surface) in state.surfaces.iter().enumerate() {
        if !surface.live
            || !surface.visible
            || surface.role != SurfaceRole::Panel
            || surface.x != 0
            || surface.y != 0
            || surface.event_endpoint == 0
            || state.pointer_focus == Some(index)
            || surface_extent(surface) != (state.display_width, state.display_height)
        {
            continue;
        }
        send_event(
            surface.event_endpoint,
            surface.token,
            EVENT_POINTER_MOTION,
            state.pointer_x,
            state.pointer_y,
            0,
        );
    }
}

fn dispatch_input(
    state: &mut CompositorState,
    event: &platform::input::InputEvent,
    target: Option<usize>,
) -> Option<Rect> {
    handle_input_event(
        &mut state.surfaces,
        &mut state.windows,
        &mut state.next_z,
        &mut state.next_pointer_serial,
        &mut state.pointer_serials,
        &mut state.pointer_x,
        &mut state.pointer_y,
        state.display_width,
        state.display_height,
        &mut state.pointer_focus,
        &mut state.keyboard_focus,
        &mut state.app_switcher_active,
        &mut state.spotlight_shortcut,
        &mut state.pointer_grab,
        &state.modal_sessions,
        &mut state.context_menu,
        event,
        target,
    )
}

fn deferred_target(state: &CompositorState, press: DeferredPress, dragged: bool) -> Option<usize> {
    if !state.modal_sessions.is_empty() || state.context_menu.intercepts_pointer() {
        return None;
    }
    press.target(&state.surfaces, &state.windows, dragged)
}

fn deliver_deferred_press(
    state: &mut CompositorState,
    press: DeferredPress,
    event: &platform::input::InputEvent,
    target: usize,
) -> Option<Rect> {
    let current = (state.pointer_x, state.pointer_y);
    (state.pointer_x, state.pointer_y) = press.origin;
    let damage = dispatch_input(state, event, Some(target));
    (state.pointer_x, state.pointer_y) = current;
    damage
}

fn process_input_event(
    state: &mut CompositorState,
    event: &platform::input::InputEvent,
    mut damage: Option<Rect>,
) -> Option<Rect> {
    if event.kind == platform::input::EVENT_KIND_TOUCH_CONTACT {
        return match crate::input::touch::dispatch(state, event) {
            Some(dirty) => merge_damage(damage, dirty),
            None => damage,
        };
    }
    if event.kind == platform::input::EVENT_KIND_POINTER_BUTTON && event.detail == 1 {
        if event.flags & platform::input::FLAG_RELEASE != 0
            && let Some((press, down)) = state.deferred_press.take()
        {
            if let Some(target) = deferred_target(state, press, false) {
                if let Some(dirty) = deliver_deferred_press(state, press, &down, target) {
                    damage = merge_damage(damage, dirty);
                }
                if let Some(dirty) = dispatch_input(state, event, Some(target)) {
                    damage = merge_damage(damage, dirty);
                }
            }
            return damage;
        }
        if event.flags & platform::input::FLAG_PRESS != 0
            && state.pointer_grab.is_none()
            && state.modal_sessions.is_empty()
            && !state.context_menu.intercepts_pointer()
            && let Some(press) = DeferredPress::detect(
                &state.surfaces,
                &state.windows,
                (state.pointer_x, state.pointer_y),
            )
        {
            state.deferred_press = Some((press, *event));
            return damage;
        }
    }
    if let Some(dirty) = dispatch_input(state, event, None) {
        damage = merge_damage(damage, dirty);
    }
    if is_pointer_motion(event) {
        mirror_panel_edge_motion(state);
    }
    if is_pointer_motion(event) && !state.cursor_image.is_empty() {
        let old = state
            .cursor_visible
            .then_some((state.cursor_x, state.cursor_y));
        state.cursor_x = state.pointer_x;
        state.cursor_y = state.pointer_y;
        state.cursor_visible = true;
        if !state.hardware_cursor
            || display_set_cursor_position(state.display_tid, state.cursor_x, state.cursor_y, true)
                != 0
        {
            state.hardware_cursor = false;
            damage = merge_damage(
                damage,
                state
                    .cursor_image
                    .movement_damage(old, state.cursor_x, state.cursor_y),
            );
        }
    }
    damage
}

fn finish_coalesced_pointer_motion(state: &mut CompositorState) -> Option<Rect> {
    let mut damage = None;
    if let Some((press, down)) = state.deferred_press
        && press.dragged(state.pointer_x, state.pointer_y)
    {
        if let Some(target) = deferred_target(state, press, true) {
            state.deferred_press = None;
            damage = deliver_deferred_press(state, press, &down, target);
        } else {
            state.deferred_press = Some((press.cancel(), down));
        }
    }
    if let Some(dirty) = finish_pointer_motion(
        &mut state.surfaces,
        &mut state.windows,
        &state.pointer_grab,
        &state.modal_sessions,
        state.pointer_x,
        state.pointer_y,
        &mut state.pointer_focus,
    ) {
        damage = merge_damage(damage, dirty);
    }
    mirror_panel_edge_motion(state);
    if !state.cursor_image.is_empty() {
        let old = state
            .cursor_visible
            .then_some((state.cursor_x, state.cursor_y));
        state.cursor_x = state.pointer_x;
        state.cursor_y = state.pointer_y;
        state.cursor_visible = true;
        if !state.hardware_cursor
            || display_set_cursor_position(state.display_tid, state.cursor_x, state.cursor_y, true)
                != 0
        {
            state.hardware_cursor = false;
            damage = merge_damage(
                damage,
                state
                    .cursor_image
                    .movement_damage(old, state.cursor_x, state.cursor_y),
            );
        }
    }
    damage
}

fn activate_process_window(
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    keyboard_focus: &mut Option<usize>,
    process: u64,
) -> bool {
    let Some(index) = frontmost_process_surface(surfaces, process) else {
        return false;
    };
    let window = surfaces[index].window;
    if let Some(window_index) = crate::window::window_index_by_id(windows, window) {
        windows[window_index].restore_for_activation();
        if let Some(content) =
            crate::window::content_surface_index_for_window(surfaces, &windows[window_index])
        {
            surfaces[content].visible = true;
        }
        if let Some(decoration) =
            crate::window::decoration_surface_index_for_window(surfaces, &windows[window_index])
        {
            surfaces[decoration].visible = windows[window_index].presentation.is_none();
        }
    }
    raise_window(surfaces, windows, next_z, window);
    update_keyboard_focus(surfaces, keyboard_focus, Some(index));
    true
}

fn handle_request(
    clients: &mut [Client],
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    next_window_index: &mut u32,
    next_window_id: &mut u64,
    _next_pointer_serial: &mut u64,
    pointer_serials: &mut [PointerSerial],
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
    pointer_grab: &mut Option<PointerGrab>,
    modal_sessions: &mut Vec<ModalSession>,
    pointer_x: i32,
    pointer_y: i32,
    client: ClientId,
    sender: u64,
    request: &[u8],
    needs_present: &mut bool,
    present_damage: &mut Option<Rect>,
    cursor_x: &mut i32,
    cursor_y: &mut i32,
    cursor_visible: &mut bool,
    cursor_image: &mut CursorImage,
    hardware_cursor: &mut bool,
    display_tid: u64,
    display_width: u32,
    display_height: u32,
    _display_stride: u32,
    _display_format: u32,
    renderer_caps: u32,
    context_menu: &mut ContextMenuBroker,
) -> [u8; 16] {
    let mut reply = [0u8; 16];
    let Some(opcode) = read_u32(request, 0) else {
        put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
        return reply;
    };
    match opcode {
        wm::DISPATCH_READY => {
            if request.len() == 12 && let Some(surface) = surfaces.iter_mut().find(|s|
                s.live && s.owner == client && Some(s.token) == read_u64(request, 4))
            {
                surface.dispatch.ack();
            } else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
            }
            return reply;
        }
        wm::WATCH_FOCUS => {
            return crate::window_management::watch_focus(clients, surfaces, windows,
                *keyboard_focus, modal_sessions, client, sender);
        }
        wm::PRESENT | wm::CLOSE | wm::ACTIVATE_DESKTOP_PROCESS => {
            return crate::window_management::handle_request(
                clients,
                surfaces,
                windows,
                next_z,
                pointer_focus,
                keyboard_focus,
                pointer_grab,
                modal_sessions,
                client,
                sender,
                request,
                needs_present,
                display_width,
                display_height,
            );
        }
        OP_GET_RENDERER_CAPS => {
            put_u32(&mut reply, 0, 0);
            put_u32(&mut reply, 4, renderer_caps);
        }
        OP_SET_KEYBOARD_CAPTURE => {
            let captured = read_u32(request, 12);
            if request.len() != 16 || !matches!(captured, Some(0 | 1)) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let result = crate::keyboard_capture::set(
                surfaces,
                keyboard_focus,
                modal_sessions,
                client,
                crate::surface::SurfaceHandle(read_u64(request, 4).unwrap_or(0)),
                captured == Some(1),
            );
            put_u32(&mut reply, 0, result.err().unwrap_or(0));
            *needs_present |= result.is_ok();
        }
        OP_ACTIVATE_SURFACE => {
            let process = platform::ipc::endpoint_owner_process(sender).unwrap_or(0);
            if let Some(modal_process) = modal_sessions
                .iter()
                .rev()
                .find(|session| session.owner_process == process)
                .map(|session| session.modal_process)
            {
                let _ = activate_process_window(
                    surfaces,
                    windows,
                    next_z,
                    keyboard_focus,
                    modal_process,
                );
                *needs_present = true;
                put_u32(&mut reply, 0, 0);
                return reply;
            }
            return crate::surface::handle_request(
                clients,
                surfaces,
                windows,
                next_z,
                next_window_index,
                next_window_id,
                pointer_focus,
                keyboard_focus,
                client,
                sender,
                request,
                needs_present,
                present_damage,
            );
        }
        OP_CREATE_SURFACE | OP_ATTACH_BUFFER | OP_DAMAGE | OP_COMMIT | OP_SET_POSITION
        | OP_DESTROY_SURFACE | OP_SET_TITLE | OP_SET_INPUT_REGIONS => {
            return crate::surface::handle_request(
                clients,
                surfaces,
                windows,
                next_z,
                next_window_index,
                next_window_id,
                pointer_focus,
                keyboard_focus,
                client,
                sender,
                request,
                needs_present,
                present_damage,
            );
        }
        OP_SET_DECORATION
        | OP_DECOR_SUBSCRIBE
        | OP_DECOR_CREATE_SURFACE
        | OP_DECOR_ATTACH
        | OP_DECOR_DETACH
        | OP_DECOR_UPDATE_INSETS
        | OP_DECOR_BEGIN_MOVE
        | OP_DECOR_BEGIN_RESIZE
        | OP_DECOR_MINIMIZE
        | OP_DECOR_TOGGLE_MAXIMIZE
        | OP_DECOR_CLOSE_REQUEST
        | OP_DECOR_QUERY_OVERLAP
        | OP_DECOR_SAMPLE_BACKGROUND => {
            return crate::decoration::handle_request(
                clients,
                surfaces,
                windows,
                next_z,
                pointer_serials,
                pointer_focus,
                keyboard_focus,
                pointer_grab,
                pointer_x,
                pointer_y,
                client,
                sender,
                request,
                needs_present,
                display_width,
                display_height,
            );
        }
        OP_CONTEXT_MENU_SUBSCRIBE | OP_CONTEXT_MENU_SHOW | OP_CONTEXT_MENU_COMPLETE => {
            return context_menu.handle_request(surfaces, keyboard_focus, client, sender, request);
        }
        OP_BEGIN_PROCESS_MODAL | OP_END_PROCESS_MODAL => {
            if request.len() != 20 {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            if !matches!(
                platform::capability::check_thread(sender, "window.modal.control"),
                Ok(1)
            ) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            }
            let owner_process = read_u64(request, 4).unwrap_or(0);
            let modal_process = read_u64(request, 12).unwrap_or(0);
            if owner_process == 0 || modal_process == 0 || owner_process == modal_process {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            if opcode == OP_BEGIN_PROCESS_MODAL {
                if let Some(session) = modal_sessions
                    .iter_mut()
                    .find(|session| session.owner_process == owner_process)
                {
                    session.modal_process = modal_process;
                } else if modal_sessions.len() < MAX_MODAL_SESSIONS {
                    modal_sessions.push(ModalSession {
                        owner_process,
                        modal_process,
                    });
                } else {
                    put_u32(&mut reply, 0, STATUS_CAPACITY_EXCEEDED);
                    return reply;
                }
                *pointer_grab = None;
                if let Some(index) = *pointer_focus
                    && surface_process(surfaces, windows, index) == Some(owner_process)
                {
                    clear_focus_for_surface(surfaces, index, pointer_focus, keyboard_focus);
                }
                if !activate_process_window(
                    surfaces,
                    windows,
                    next_z,
                    keyboard_focus,
                    modal_process,
                ) && keyboard_focus.is_some_and(|index| {
                    surface_process(surfaces, windows, index) == Some(owner_process)
                }) {
                    update_keyboard_focus(surfaces, keyboard_focus, None);
                }
                *needs_present = true;
                put_u32(&mut reply, 0, 0);
            } else {
                let Some(index) = modal_sessions.iter().position(|session| {
                    session.owner_process == owner_process && session.modal_process == modal_process
                }) else {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::ENOENT));
                    return reply;
                };
                modal_sessions.remove(index);
                *pointer_grab = None;
                let _ = activate_process_window(
                    surfaces,
                    windows,
                    next_z,
                    keyboard_focus,
                    owner_process,
                );
                *needs_present = true;
                put_u32(&mut reply, 0, 0);
            }
        }
        OP_APPEARANCE_CHANGED => {
            if request.len() != 4 {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            if !matches!(
                platform::capability::check_thread(sender, "settings.write"),
                Ok(1)
            ) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            }
            for (index, surface) in surfaces.iter().enumerate() {
                if !surface.live || surface.is_decoration || surface.event_endpoint == 0 {
                    continue;
                }
                let already_notified = surfaces[..index].iter().any(|previous| {
                    previous.live
                        && !previous.is_decoration
                        && previous.event_endpoint == surface.event_endpoint
                });
                if !already_notified {
                    send_event(
                        surface.event_endpoint,
                        surface.token,
                        EVENT_APPEARANCE_CHANGED,
                        0,
                        0,
                        0,
                    );
                }
            }
            put_u32(&mut reply, 0, 0);
        }
        OP_SET_CURSOR_POSITION => {
            if request.len() != 16 || !sender_can_control_cursor(sender) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            }
            let x = read_u32(request, 4).unwrap_or(0) as i32;
            let y = read_u32(request, 8).unwrap_or(0) as i32;
            let visible = read_u32(request, 12).unwrap_or(0) == 1;
            if (visible && cursor_image.is_empty()) || read_u32(request, 12).unwrap_or(2) > 1 {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let old = (*cursor_visible).then_some((*cursor_x, *cursor_y));
            *cursor_x = x;
            *cursor_y = y;
            *cursor_visible = visible;
            if !*hardware_cursor || display_set_cursor_position(display_tid, x, y, visible) != 0 {
                *hardware_cursor = false;
                *present_damage = Some(cursor_image.movement_damage(old, x, y));
                *needs_present = true;
            }
            put_u32(&mut reply, 0, 0);
        }
        OP_SET_CURSOR_IMAGE => {
            if request.len() < 20 || !sender_can_control_cursor(sender) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            }
            let width = read_u32(request, 4).unwrap_or(0);
            let height = read_u32(request, 8).unwrap_or(0);
            let hotspot_x = read_u32(request, 12).unwrap_or(u32::MAX) as i32;
            let hotspot_y = read_u32(request, 16).unwrap_or(u32::MAX) as i32;
            let old_bounds = (*cursor_visible).then(|| cursor_image.bounds(*cursor_x, *cursor_y));
            if !cursor_image.set_premultiplied_rgba(
                width,
                height,
                hotspot_x,
                hotspot_y,
                &request[20..],
            ) {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            *hardware_cursor = display_set_cursor_image(display_tid, request) == 0;
            if *hardware_cursor
                && display_set_cursor_position(display_tid, *cursor_x, *cursor_y, *cursor_visible)
                    != 0
            {
                *hardware_cursor = false;
            }
            if *cursor_visible {
                *present_damage =
                    merge_damage(old_bounds, cursor_image.bounds(*cursor_x, *cursor_y));
                *needs_present = true;
            }
            put_u32(&mut reply, 0, 0);
        }
        _ => put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL)),
    }
    reply
}

fn present(state: &mut CompositorState, damage: Option<Rect>) -> u32 {
    let mut damage = damage;
    if state.boot_scene.is_some() && crate::boot_scene::BootScene::has_client_frame(&state.surfaces)
    {
        state.boot_scene = None;
        damage = None;
    }
    let surfaces = match state.boot_scene.as_ref() {
        Some(scene) => core::slice::from_ref(scene.surface()),
        None => &state.surfaces,
    };
    let fps = state.fps_overlay.value();
    // None means a requested full redraw. Preserve it; only widen an actual
    // partial update when the number shown in the overlay has changed.
    let damage = match (damage, state.fps_overlay.needs_damage()) {
        (Some(rect), true) => merge_damage(Some(rect), fps_overlay::BOUNDS),
        (other, _) => other,
    };
    let status = composite_and_present(
        surfaces,
        &state.windows,
        state.keyboard_focus,
        &mut state.present_frame,
        state.display_tid,
        state.display_width,
        state.display_height,
        state.display_stride,
        state.display_format,
        state.renderer_caps,
        state.cursor_x,
        state.cursor_y,
        state.cursor_visible && !state.hardware_cursor,
        &state.cursor_image,
        fps,
        damage,
    );
    if status == 0 {
        if damage.is_none() {
            state.presentation.full_presented(
                &state.clients,
                &state.surfaces,
                state.keyboard_focus,
                state.display_width,
                state.display_height,
            );
        }
        state.fps_overlay.mark_drawn(fps);
        if let Ok(now) = platform::time::monotonic_milliseconds() {
            state.fps_overlay.presented(now);
        }
    }
    status
}

#[derive(Default)]
struct PendingPresent {
    // None: no update; Some(None): full redraw; Some(Some(rect)): damage.
    damage: Option<Option<Rect>>,
    notify: bool,
    messages: usize,
    queued_at: Option<u64>,
}

impl PendingPresent {
    fn queue(&mut self, damage: Option<Rect>, notify: bool) {
        if self.damage.is_none() {
            self.messages = 1;
            self.queued_at = platform::time::monotonic_milliseconds().ok();
        }
        self.damage = Some(match (self.damage, damage) {
            (None, damage) => damage,
            (Some(Some(old)), Some(new)) => merge_damage(Some(old), new),
            _ => None,
        });
        self.notify |= notify;
    }

    fn due(&self) -> bool {
        // Message handlers can block on cursor/display IPC. A count alone
        // can therefore postpone an already dirty frame for many refreshes.
        self.messages >= 32
            || match (
                self.queued_at,
                platform::time::monotonic_milliseconds().ok(),
            ) {
                (Some(start), Some(now)) => now.saturating_sub(start) >= 8,
                _ => true,
            }
    }

    fn flush(&mut self, state: &mut CompositorState) {
        if let Some(damage) = self.damage.take() {
            if present(state, damage) == 0 && self.notify {
                for surface in state.surfaces.iter().filter(|surface| surface.live) {
                    send_frame_done(surface);
                }
            }
        }
        self.notify = false;
        self.messages = 0;
        self.queued_at = None;
    }
}

fn cleanup_unreachable_client(
    state: &mut CompositorState,
    client: ClientId,
    replied: bool,
    endpoint_alive: impl FnOnce() -> bool,
) -> bool {
    // An expired or absent IPC call can fail even while its endpoint still exists.
    if replied || client == ClientId(0) || endpoint_alive() {
        return false;
    }
    cleanup_client(
        &mut state.clients,
        &mut state.surfaces,
        &mut state.windows,
        client,
        &mut state.pointer_focus,
        &mut state.keyboard_focus,
    );
    state.context_menu.cleanup_client(client);
    true
}

pub(crate) fn run() -> ! {
    let endpoint = crate::startup::required("endpoint", || {
        platform::ipc::create().map_err(|error| {
            crate::protocol::errno_status(error.errno().unwrap_or(mochi_user_syscall::EIO))
        })
    });
    let display_tid = crate::startup::required("display-discovery", || {
        wait_for_service(4096).ok_or(crate::protocol::errno_status(mochi_user_syscall::ENOENT))
    });
    let input_sender =
        crate::startup::check("input-subscribe", || subscribe_input_events(endpoint)).ok();
    crate::startup::required("display-owner", || {
        let status = display_claim_present_owner(display_tid);
        if status == 0 { Ok(()) } else { Err(status) }
    });
    let (display_width, display_height, display_stride, display_format) =
        crate::startup::required("display-info", || display_request_info(display_tid));
    let renderer_caps =
        crate::startup::required("display-caps", || display_renderer_caps(display_tid));

    let mut state = CompositorState::new(
        display_tid,
        display_width,
        display_height,
        display_stride,
        display_format,
        input_sender.is_some(),
        renderer_caps,
    );
    state.boot_scene = Some(crate::startup::required("loading-scene", || {
        let now = platform::time::monotonic_milliseconds()
            .map_err(|error| errno_status(error.errno().unwrap_or(mochi_user_syscall::EIO)))?;
        crate::boot_scene::BootScene::new(display_width, display_height, now)
    }));
    crate::startup::required("first-present", || {
        let status = present(&mut state, None);
        if status == 0 { Ok(()) } else { Err(status) }
    });
    let mut pending_msg: Option<u64> = None;
    let mut pending_handles = ReceivedHandles::default();
    let mut pending_buf = [0u8; 4128];
    let mut frame = PendingPresent::default();
    let mut next_client_cleanup = 0;
    let mut next_opening_frame = 0;
    loop {
        let mut opening_active = false;
        let now = platform::time::monotonic_milliseconds().ok();
        let tick = now.is_none_or(|now| now >= next_opening_frame);
        let synchronize_decoration = state
            .clients
            .iter()
            .any(|client| client.live && client.synchronize_opening);
        for window in state
            .windows
            .iter_mut()
            .filter(|window| window.live && window.opening.pending_frames())
        {
            let (changed, pending) =
                window.advance_opening(&state.surfaces, now, tick, synchronize_decoration);
            opening_active |= pending;
            if changed
                && let Some(index) =
                    crate::window::content_surface_index_for_window(&state.surfaces, window)
            {
                let damage = crate::window::window_frame_rect(&state.surfaces[index], window)
                    .expanded(window.shadow_margin() + window.reveal_travel());
                frame.queue(Some(damage), false);
            }
        }
        if let Some(now) = now
            && tick
        {
            next_opening_frame =
                now.saturating_add(mochios_viewkit_gpu_protocol::window_motion::FRAME_INTERVAL_MS);
        }
        // Reuse normal event-loop wakeups; do not poll an idle desktop.
        if let Ok(now) = platform::time::monotonic_milliseconds() {
            if now >= next_client_cleanup {
                next_client_cleanup = now.saturating_add(500);
                if crate::client::cleanup_dead_clients(
                    &mut state.clients,
                    &mut state.surfaces,
                    &mut state.windows,
                    &mut state.pointer_focus,
                    &mut state.keyboard_focus,
                ) {
                    frame.queue(None, false);
                }
            }
        }
        if let Some(scene) = state.boot_scene.as_mut() {
            let updated = platform::time::monotonic_milliseconds()
                .map_err(|error| errno_status(error.errno().unwrap_or(mochi_user_syscall::EIO)))
                .and_then(|now| scene.tick(now));
            match updated {
                Ok(Some(damage)) => frame.queue(Some(damage), false),
                Ok(None) => {}
                Err(status) => {
                    platform::logln!("compositor.service: loading tick failed status={}", status);
                    platform::process::exit(u64::from(status));
                }
            }
        }
        if state.presentation.observe(
            &state.clients,
            &mut state.surfaces,
            state.keyboard_focus,
            state.display_width,
            state.display_height,
        ) {
            frame.queue(None, false);
        }
        // Reply before scanout, but bound batching by both time and count.
        if frame.damage.is_some() {
            if frame.due() {
                frame.flush(&mut state);
            } else if pending_msg.is_none() {
                match platform::ipc::try_wait_object_handles(
                    &mut pending_buf,
                    &mut pending_handles.0,
                ) {
                    Ok(msg) => pending_msg = Some(msg),
                    Err(_) => frame.flush(&mut state),
                }
            }
        }
        let buf = unsafe {
            core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(IPC_BUF).cast::<u8>(), 4128)
        };
        let mut handles = ReceivedHandles::default();
        let msg = if let Some(msg) = pending_msg.take() {
            handles = core::mem::take(&mut pending_handles);
            let len = ((msg & 0xffff_ffff) as usize).min(buf.len());
            buf[..len].copy_from_slice(&pending_buf[..len]);
            msg
        } else {
            let received = if state.boot_scene.is_some() || opening_active {
                platform::ipc::try_wait_object_handles(buf, &mut handles.0)
            } else {
                platform::ipc::wait_object_handles(endpoint, buf, &mut handles.0)
            };
            match received {
                Ok(msg) => msg,
                Err(_) => {
                    if state.boot_scene.is_some() || opening_active {
                        let _ = platform::thread::sleep_milliseconds(4);
                    } else {
                        platform::thread::yield_now();
                    }
                    continue;
                }
            }
        };
        let sender = msg >> 32;
        frame.messages = frame.messages.saturating_add(1);
        let len = (msg & 0xffff_ffff) as usize;
        if len <= buf.len() && len >= 4 {
            let opcode = u32::from_le_bytes(buf[..4].try_into().unwrap());
            if opcode == platform::capability::presentation::SESSION_OPCODE {
                let result = state.presentation.session(
                    sender,
                    &buf[..len],
                    &handles,
                    &state.clients,
                    &mut state.surfaces,
                );
                if result == Ok(true) {
                    frame.queue(None, false);
                }
                let status = result.err().unwrap_or(0);
                let _ = platform::ipc::reply(sender, &u64::from(status).to_le_bytes());
                continue;
            }
            if opcode == platform::capability::presentation::CONTROL_OPCODE {
                let (reply, needs_present) = state.presentation.control(
                    sender,
                    &buf[..len],
                    &mut handles,
                    &state.clients,
                    &mut state.surfaces,
                    state.keyboard_focus,
                    state.display_width,
                    state.display_height,
                );
                if needs_present {
                    frame.queue(None, false);
                }
                let _ = platform::ipc::reply(sender, &reply);
                continue;
            }
        }
        if len <= buf.len() && buf[..len].starts_with(&ReadOnlyOffer::MAGIC) {
            let client =
                client_id_for_sender(&mut state.clients, sender, &mut state.next_client_id);
            let awaiting = client != ClientId(0)
                && state.surfaces.iter().any(|surface| {
                    surface.live && surface.owner == client && surface.awaiting_buffer
                });
            let result = if awaiting {
                ReceivedBuffer::receive(
                    &buf[..len],
                    &mut handles,
                    crate::state::MAX_SHARED_BYTES as u64,
                )
            } else {
                Err(platform::syscall::SysError::from_raw(
                    mochi_user_syscall::EACCES as i64,
                ))
            };
            match result {
                Ok(mapping) => {
                    let (address, length) = mapping.view();
                    handle_shared_buffer(
                        &mut state.surfaces,
                        client,
                        address,
                        length,
                        Some(mapping),
                    );
                }
                Err(error) => {
                    let mut reply = [0u8; 16];
                    put_u32(
                        &mut reply,
                        0,
                        errno_status(error.errno().unwrap_or(mochi_user_syscall::EIO)),
                    );
                    let _ = platform::ipc::reply(sender, &reply);
                }
            }
            continue;
        }
        if handles.0.count != 0 {
            let mut reply = [0u8; 16];
            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        if crate::input::is_input_message(msg, input_sender) {
            let event = unsafe {
                core::ptr::read_unaligned(buf.as_ptr().cast::<platform::input::InputEvent>())
            };
            if state.fps_overlay.handle_key(&event) {
                frame.queue(None, false);
            }
            let input_damage = if is_pointer_motion(&event) {
                update_pointer_position(
                    &mut state.pointer_x,
                    &mut state.pointer_y,
                    state.display_width,
                    state.display_height,
                    &event,
                );
                // A return to the starting point must not erase a drag.
                let coalescing_limit = if state.deferred_press.is_some() {
                    0
                } else {
                    32
                };
                for _ in 0..coalescing_limit {
                    let mut next_handles = ReceivedHandles::default();
                    let Ok(next_msg) =
                        platform::ipc::try_wait_object_handles(buf, &mut next_handles.0)
                    else {
                        break;
                    };
                    let next_len = (next_msg & 0xffff_ffff) as usize;
                    if next_handles.0.count == 0
                        && crate::input::is_input_message(next_msg, input_sender)
                    {
                        let next_event = unsafe {
                            core::ptr::read_unaligned(
                                buf.as_ptr().cast::<platform::input::InputEvent>(),
                            )
                        };
                        if is_pointer_motion(&next_event) {
                            update_pointer_position(
                                &mut state.pointer_x,
                                &mut state.pointer_y,
                                state.display_width,
                                state.display_height,
                                &next_event,
                            );
                            continue;
                        }
                    }
                    let copy_len = next_len.min(buf.len());
                    pending_buf[..copy_len].copy_from_slice(&buf[..copy_len]);
                    pending_msg = Some(next_msg);
                    pending_handles = next_handles;
                    break;
                }
                finish_coalesced_pointer_motion(&mut state)
            } else {
                process_input_event(&mut state, &event, None)
            };
            if input_damage.is_some() {
                frame.queue(input_damage, false);
            }
            continue;
        }
        if len == 0 || len > buf.len() {
            let mut reply = [0u8; 16];
            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        let client = client_id_for_sender(&mut state.clients, sender, &mut state.next_client_id);
        if client == ClientId(0) {
            let mut reply = [0u8; 16];
            put_u32(&mut reply, 0, STATUS_CAPACITY_EXCEEDED);
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        match read_u32(&buf[..len], 0) {
            Some(accessibility::PUBLISH) => {
                let status = crate::window_management::publish_accessibility_focus(
                    &mut state.surfaces,
                    client,
                    &buf[..len],
                );
                let mut reply = [0; 16];
                put_u32(&mut reply, 0, status);
                let _ = platform::ipc::reply(sender, &reply);
                continue;
            }
            Some(accessibility::QUERY) => {
                if let Some(reply) = crate::window_management::query_accessibility_focus(
                    &state,
                    client,
                    sender,
                    &buf[..len],
                ) {
                    let _ = platform::ipc::reply(sender, reply.as_bytes());
                } else {
                    let mut reply = [0; 16];
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                    let _ = platform::ipc::reply(sender, &reply);
                }
                continue;
            }
            _ => {}
        }
        if read_u32(&buf[..len], 0) == Some(wm::SET_TEXT_INPUT) {
            let mut reply = [0; 16];
            let request = &buf[..len];
            let mut changed = None;
            let status = if let (Some(token), Some(active @ 0..=1)) =
                (read_u64(request, 4), read_u32(request, 12))
                && request.len() == 16
                && let Some(surface) = state.surfaces.iter_mut().find(|surface| {
                    surface.live
                        && surface.owner == client
                        && surface.token == token
                        && surface.role == SurfaceRole::Toplevel
                        && !surface.is_decoration
                }) {
                if surface.text_input != (active != 0) {
                    surface.text_input = active != 0;
                    changed = Some(surface.window);
                }
                0
            } else {
                errno_status(mochi_user_syscall::EACCES)
            };
            put_u32(&mut reply, 0, status);
            let _ = platform::ipc::reply(sender, &reply);
            if let Some(window) = changed {
                crate::window_management::text_input_changed(&state, window);
            }
            continue;
        }
        if matches!(
            read_u32(&buf[..len], 0),
            Some(wm::SEND_SOFTWARE_KEY | wm::QUERY_TEXT_INPUT)
        ) {
            let reply = crate::window_management::text_input(&state, client, sender, &buf[..len]);
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        if read_u32(&buf[..len], 0) == Some(wm::SET_DEFERRED_INPUT) {
            let reply = crate::window_management::set_deferred_input(
                &state.clients,
                &mut state.surfaces,
                client,
                sender,
                &buf[..len],
                state.display_width,
                state.display_height,
            );
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        if read_u32(&buf[..len], 0) == Some(wm::PREVIEW) {
            crate::window_management::reply_preview(
                &state.clients,
                &state.surfaces,
                &state.windows,
                &state.modal_sessions,
                client,
                sender,
                &buf[..len],
            );
            continue;
        }
        if read_u32(&buf[..len], 0) == Some(wm::SNAPSHOT) {
            let mut reply = [0; wm::MAX_REPLY];
            let length = crate::window_management::snapshot(
                &state.clients,
                &state.surfaces,
                &state.windows,
                state.keyboard_focus,
                client,
                sender,
                &buf[..len],
                &mut reply,
            );
            let replied = platform::ipc::reply(sender, &reply[..length]).is_ok();
            if cleanup_unreachable_client(&mut state, client, replied, || {
                platform::ipc::endpoint_alive(sender)
            }) {
                frame.queue(None, false);
            }
            continue;
        }
        let mut needs_present = false;
        let mut present_damage = None;
        let reply = handle_request(
            &mut state.clients,
            &mut state.surfaces,
            &mut state.windows,
            &mut state.next_z,
            &mut state.next_window_index,
            &mut state.next_window_id,
            &mut state.next_pointer_serial,
            &mut state.pointer_serials,
            &mut state.pointer_focus,
            &mut state.keyboard_focus,
            &mut state.pointer_grab,
            &mut state.modal_sessions,
            state.pointer_x,
            state.pointer_y,
            client,
            sender,
            &buf[..len],
            &mut needs_present,
            &mut present_damage,
            &mut state.cursor_x,
            &mut state.cursor_y,
            &mut state.cursor_visible,
            &mut state.cursor_image,
            &mut state.hardware_cursor,
            state.display_tid,
            state.display_width,
            state.display_height,
            state.display_stride,
            state.display_format,
            state.renderer_caps,
            &mut state.context_menu,
        );
        let replied = platform::ipc::reply(sender, &reply).is_ok();
        if cleanup_unreachable_client(&mut state, client, replied, || {
            platform::ipc::endpoint_alive(sender)
        }) {
            frame.queue(None, false);
        } else if needs_present {
            frame.queue(present_damage, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::SurfaceHandle;
    use crate::window::WindowId;

    #[test]
    fn a_failed_reply_preserves_a_live_desktop_clients_surfaces_and_decoration() {
        let mut state = CompositorState::new(0, 640, 480, 640 * 4, 0, false, 0);
        let desktop = client_id_for_sender(&mut state.clients, 31, &mut state.next_client_id);
        let application = client_id_for_sender(&mut state.clients, 32, &mut state.next_client_id);
        let window = WindowId(1);
        for (index, owner) in [desktop, desktop, application].into_iter().enumerate() {
            let surface = &mut state.surfaces[index];
            surface.live = true;
            surface.owner = owner;
            surface.token = index as u64 + 1;
            surface.handle = SurfaceHandle(surface.token);
        }
        state.surfaces[0].role = SurfaceRole::Background;
        state.surfaces[1].is_decoration = true;
        state.surfaces[1].window = window;
        state.surfaces[2].window = window;
        state.windows[0].live = true;
        state.windows[0].id = window;
        state.windows[0].content = state.surfaces[2].handle;
        state.windows[0].decoration = Some(state.surfaces[1].handle);
        state.windows[0].decorator = desktop;
        state.windows[0].decorator_endpoint = 31;

        assert!(!cleanup_unreachable_client(&mut state, desktop, true, || {
            panic!("a successful reply must not check liveness")
        }));
        assert!(!cleanup_unreachable_client(&mut state, desktop, false, || true));
        assert!(state.clients[0].live);
        assert!(state.surfaces[..3].iter().all(|surface| surface.live));
        assert!(state.windows[0].decoration.is_some());
        assert!(state.windows[0].decorator == desktop);

        assert!(cleanup_unreachable_client(&mut state, desktop, false, || false));
        assert!(!state.clients[0].live);
        assert!(state.clients[1].live);
        assert!(state.surfaces[..2].iter().all(|surface| !surface.live));
        assert!(state.surfaces[2].live);
        assert!(state.windows[0].live);
        assert!(state.windows[0].decoration.is_none());
    }
}
