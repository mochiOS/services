use mochi_user_platform as platform;
use mochi_user_syscall::{NativeError, SysResult};
use mochios_viewkit_gpu_protocol::window_decoration as metrics;

use crate::context_menu::{ContextMenuBroker, MenuKeyRoute};
use crate::geometry::{Rect, merge_damage};
use crate::protocol::{
    DECOR_EVENT_POINTER_BUTTON, DECOR_EVENT_POINTER_LEAVE, DECOR_EVENT_POINTER_MOTION,
    EVENT_APPEARANCE_CHANGED, EVENT_CLOSE_REQUESTED, EVENT_FOCUS_GAINED, EVENT_FOCUS_LOST, EVENT_KEY,
    EVENT_POINTER_BUTTON, EVENT_POINTER_ENTER, EVENT_POINTER_LEAVE, EVENT_POINTER_MOTION,
    EVENT_POINTER_SCROLL, WINDOW_STATE_NORMAL, put_i32, put_u32, put_u64,
};
use crate::state::{MAX_DIMENSION, ModalSession};
use crate::surface::surface_extent;
use crate::surface::{Surface, SurfaceHandle, SurfaceRole, read_current_pixel};
use crate::window::{
    Window, WindowId, content_surface_index_for_window,
    point_inside_window_frame, window_frame_rect, window_index_by_id,
};

mod spotlight_shortcut;
pub(crate) mod touch;
pub(crate) use spotlight_shortcut::SpotlightShortcut;
use spotlight_shortcut::Route as SpotlightRoute;

const INPUT_SERVICE_NAME: &str = "input.service";
// A full client queue must not monopolize the compositor and block Binder.
// Yield for transient congestion but stop retrying after one scheduler tick.
const RELIABLE_SEND_RETRIES: usize = 8;
const DELIVERY_BUDGET_MS: u64 = 2;

static mut INPUT_SUBSCRIBE_REQ: [u8; 16] = [0; 16];
static mut INPUT_SUBSCRIBE_REP: [u8; 8] = [0; 8];

#[derive(Clone, Copy, Default)]
pub(crate) struct PointerSerial {
    pub(crate) serial: u64,
    pub(crate) window: WindowId,
    pub(crate) decoration: SurfaceHandle,
    pub(crate) used: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct PointerGrab {
    pub(crate) window: WindowId,
    pub(crate) pointer_x: i32,
    pub(crate) pointer_y: i32,
    pub(crate) content_x: i32,
    pub(crate) content_y: i32,
    pub(crate) resize_edges: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) compositor_owned: bool,
}

fn find_service(name: &str) -> Option<u64> {
    for _ in 0..64 {
        if let Ok(tid) = platform::process::find_by_name(name)
            && tid != 0
        {
            return Some(tid);
        }
        platform::thread::yield_now();
    }
    None
}

pub(crate) fn subscribe_input_events(endpoint: u64) -> Result<u64, u32> {
    let Some(input_tid) = find_service(INPUT_SERVICE_NAME) else {
        return Err(crate::protocol::errno_status(mochi_user_syscall::ENOENT));
    };
    let peer = trusted_input(input_tid)?;
    let subscribe = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(INPUT_SUBSCRIBE_REQ).cast::<u8>(),
            16,
        )
    };
    subscribe.fill(0);
    put_u32(subscribe, 0, platform::input::SUBSCRIBE_OPCODE);
    subscribe[8..16].copy_from_slice(&endpoint.to_le_bytes());
    let reply = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(INPUT_SUBSCRIBE_REP).cast::<u8>(),
            8,
        )
    };
    reply.fill(0);
    let message = platform::ipc::call(input_tid, subscribe, reply).map_err(|error| {
        crate::protocol::errno_status(error.errno().unwrap_or(mochi_user_syscall::EIO))
    })?;
    let current = trusted_input(input_tid)?;
    if message >> 32 != input_tid
        || current.context != peer.context
        || current.image != peer.image
        || platform::handle::same_object(current.process.0, peer.process.0) != Ok(true)
    {
        return Err(crate::protocol::errno_status(mochi_user_syscall::EACCES));
    }
    let length = message as u32 as usize;
    let bytes = reply
        .get(..length)
        .ok_or(crate::protocol::errno_status(mochi_user_syscall::EIO))?;
    let [status] = bytes else {
        return Err(crate::protocol::errno_status(mochi_user_syscall::EIO));
    };
    let status = u32::from(*status);
    if status == 0 {
        Ok(input_tid)
    } else {
        Err(status)
    }
}

fn trusted_input(endpoint: u64) -> Result<platform::execution_peer::MeasuredPeer, u32> {
    let denied = crate::protocol::errno_status(mochi_user_syscall::EACCES);
    let peer = platform::execution_peer::capture(endpoint).map_err(|_| denied)?;
    let context = &peer.context;
    if context.provenance != 1
        || context.subject_key_id != [0; 32]
        || context.package_id.get(..context.package_id_len as usize) != Some(b"org.mochios.input")
        || context
            .developer_id
            .get(..context.developer_id_len as usize)
            != Some(b"org.mochios.system")
    {
        return Err(denied);
    }
    Ok(peer)
}

pub(crate) fn is_input_message(message: u64, input_sender: Option<u64>) -> bool {
    input_sender.is_some_and(|sender| sender != 0 && message >> 32 == sender)
        && message as u32 as usize == core::mem::size_of::<platform::input::InputEvent>()
}

#[cfg(test)]
mod routing_tests {
    use super::is_input_message;

    #[test]
    fn equal_length_rpc_is_not_an_input_event() {
        let event = (42u64 << 32) | 32;
        assert!(is_input_message(event, Some(42)));
        assert!(!is_input_message(event, Some(43)));
        assert!(!is_input_message(event, None));
        assert!(!is_input_message((42u64 << 32) | 16, Some(42)));
    }
}

#[cfg(test)]
mod pointer_capture_tests {
    use super::*;
    #[test]
    fn panel_drag_stays_owned_until_hidden_or_preempted() {
        let mut surfaces = [Surface::empty(), Surface::empty()];
        surfaces[0].live = true;
        surfaces[0].role = SurfaceRole::Panel;
        surfaces[0].pointer_captured.set(true);
        assert_eq!(captured_pointer_target(&surfaces), Some(0));
        surfaces[1].live = true;
        surfaces[1].role = SurfaceRole::SystemModal;
        assert_eq!(captured_pointer_target(&surfaces), None);
        assert!(!surfaces[0].pointer_captured.get());
        surfaces[1].live = false;
        assert_eq!(captured_pointer_target(&surfaces), None);
        surfaces[0].pointer_captured.set(true);
        surfaces[0].visible = false;
        assert_eq!(captured_pointer_target(&surfaces), None);
    }
}

pub(crate) fn clear_focus_for_surface(
    surfaces: &[Surface],
    index: usize,
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
) {
    if pointer_focus.is_some_and(|focus| focus == index) {
        if let Some(surface) = surfaces.get(index)
            && surface.live
        {
            send_event(
                surface.event_endpoint,
                surface.token,
                EVENT_POINTER_LEAVE,
                0,
                0,
                0,
            );
        }
        *pointer_focus = None;
    }
    if keyboard_focus.is_some_and(|focus| focus == index) {
        update_keyboard_focus(surfaces, keyboard_focus, None);
    }
}

fn hit_test(surfaces: &[Surface], windows: &[Window], x: i32, y: i32) -> Option<usize> {
    hit_test_except(surfaces, windows, x, y, None)
}

fn frame_resize_grab(
    surfaces: &[Surface],
    windows: &[Window],
    target: Option<usize>,
    x: i32,
    y: i32,
) -> Option<PointerGrab> {
    let surface = surfaces.get(target?)?;
    let window = &windows[window_index_by_id(windows, surface.window)?];
    if !window.resizable || window.state != WINDOW_STATE_NORMAL || window.decoration.is_none() {
        return None;
    }
    let content = &surfaces[content_surface_index_for_window(surfaces, window)?];
    let frame = window_frame_rect(content, window);
    let last_x = frame.x.saturating_add(frame.width as i32);
    let last_y = frame.y.saturating_add(frame.height as i32);
    if x < frame.x || x >= last_x || y < frame.y || y >= last_y {
        return None;
    }
    let controls_width = window.controls_width.max(metrics::physical_pixels(
        metrics::CONTROLS_WIDTH,
        window.decoration_scale,
    ));
    let titlebar = window.titlebar_height.max(window.insets.top);
    if y < frame.y.saturating_add(titlebar as i32)
        && x >= last_x.saturating_sub(controls_width as i32)
    {
        return None;
    }
    let inset = metrics::physical_pixels(4, window.decoration_scale).max(1) as i32;
    let horizontal = if x < frame.x.saturating_add(inset) {
        1
    } else if x >= last_x.saturating_sub(inset) {
        2
    } else {
        0
    };
    let vertical = if y < frame.y.saturating_add(inset) {
        4
    } else if y >= last_y.saturating_sub(inset) {
        8
    } else {
        0
    };
    let edges = horizontal | vertical;
    let (width, height) = crate::window::configured_content_extent(content, window);
    (edges != 0).then_some(PointerGrab {
        window: window.id,
        pointer_x: x,
        pointer_y: y,
        content_x: content.x,
        content_y: content.y,
        resize_edges: edges,
        width,
        height,
        compositor_owned: true,
    })
}

fn hit_test_except(
    surfaces: &[Surface],
    windows: &[Window],
    x: i32,
    y: i32,
    excluded: Option<usize>,
) -> Option<usize> {
    let mut hit = None;
    let mut best_stack = (0u8, 0u32);
    for (index, surface) in surfaces.iter().enumerate() {
        if excluded == Some(index) || !crate::surface::surface_is_visible(surfaces, surface) {
            continue;
        }
        let (width, height) = surface_extent(surface);
        let right = surface.x.saturating_add(width as i32);
        let bottom = surface.y.saturating_add(height as i32);
        if x >= surface.x
            && x < right
            && y >= surface.y
            && y < bottom
            && (surface.stack_layer(), surface.z) >= best_stack
            && point_inside_window_frame(surfaces, windows, surface, x, y)
        {
            if surface.role == SurfaceRole::Panel {
                if crate::window::maximized_controls_overlap(
                    surfaces,
                    windows,
                    Rect {
                        x,
                        y,
                        width: 1,
                        height: 1,
                    },
                ) {
                    continue;
                }
                let sx = x.saturating_sub(surface.x) as usize;
                let sy = y.saturating_sub(surface.y) as usize;
                // Keep the hidden shell's top-edge reveal target reachable.
                // Match Binder StatusArea's 9px edge; active window grabs still
                // bypass hit testing and retain their drag/resize ownership.
                let reveal_edge = surface.y == 0 && sy < 9;
                let explicit_target = surface.input_regions.iter().any(|region| {
                    (sx as i64) >= i64::from(region.x)
                        && (sy as i64) >= i64::from(region.y)
                        && (sx as i64) < i64::from(region.x) + i64::from(region.width)
                        && (sy as i64) < i64::from(region.y) + i64::from(region.height)
                });
                if !reveal_edge
                    && !explicit_target
                    && read_current_pixel(surface, sx, sy).is_none_or(|pixel| pixel >> 24 == 0)
                {
                    continue;
                }
            }
            hit = Some(index);
            best_stack = (surface.stack_layer(), surface.z);
        }
    }
    hit
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeferredPress {
    panel: SurfaceHandle,
    application: SurfaceHandle,
    pub(crate) origin: (i32, i32),
    slop: u32,
    cancelled: bool,
}

impl DeferredPress {
    pub(crate) fn detect(
        surfaces: &[Surface],
        windows: &[Window],
        origin: (i32, i32),
    ) -> Option<Self> {
        if captured_pointer_target(surfaces).is_some()
            || surfaces.iter().any(|surface| {
                surface.live && surface.visible && crate::window_management::protected(surface)
            })
        {
            return None;
        }
        let (x, y) = origin;
        let panel_index = hit_test(surfaces, windows, x, y)?;
        let panel = &surfaces[panel_index];
        let (manager, region) = panel.deferred_input?;
        let bounds = region.bounds;
        if x < bounds.x
            || y < bounds.y
            || x.abs_diff(bounds.x) >= bounds.width
            || y.abs_diff(bounds.y) >= bounds.height
        {
            return None;
        }
        let index = hit_test_except(surfaces, windows, x, y, Some(panel_index))?;
        let app = &surfaces[index];
        let window = window_index_by_id(windows, app.window)?;
        if !matches!(app.role, SurfaceRole::Toplevel | SurfaceRole::Popup)
            || windows[window]
                .presentation
                .is_none_or(|lease| lease.owner != manager)
        {
            return None;
        }
        Some(Self {
            panel: panel.handle,
            application: app.handle,
            origin,
            slop: region.slop,
            cancelled: false,
        })
    }

    pub(crate) fn cancel(mut self) -> Self {
        self.cancelled = true;
        self
    }

    pub(crate) fn dragged(self, x: i32, y: i32) -> bool {
        let dx = i64::from(x.abs_diff(self.origin.0));
        let dy = i64::from(y.abs_diff(self.origin.1));
        let slop = i64::from(self.slop);
        !self.cancelled && (dx >= slop || dy >= slop || dx * dx + dy * dy >= slop * slop)
    }

    pub(crate) fn target(
        self,
        surfaces: &[Surface],
        windows: &[Window],
        dragged: bool,
    ) -> Option<usize> {
        if self.cancelled || Self::detect(surfaces, windows, self.origin)? != self {
            return None;
        }
        let handle = if dragged {
            self.panel
        } else {
            self.application
        };
        crate::surface::surface_index_by_handle(surfaces, handle)
    }
}

pub(crate) fn surface_process(
    surfaces: &[Surface],
    windows: &[Window],
    index: usize,
) -> Option<u64> {
    let surface = surfaces.get(index)?;
    if !surface.live {
        return None;
    }
    if !surface.is_decoration {
        return (surface.owner_process != 0).then_some(surface.owner_process);
    }
    let window_index = window_index_by_id(windows, surface.window)?;
    let content_index = content_surface_index_for_window(surfaces, &windows[window_index])?;
    let process = surfaces.get(content_index)?.owner_process;
    (process != 0).then_some(process)
}

fn blocking_modal_process(sessions: &[ModalSession], process: u64) -> Option<u64> {
    sessions
        .iter()
        .rev()
        .find(|session| session.owner_process == process)
        .map(|session| session.modal_process)
}

pub(crate) fn frontmost_process_surface(surfaces: &[Surface], process: u64) -> Option<usize> {
    surfaces
        .iter()
        .enumerate()
        .filter(|(_, surface)| {
            surface.live
                && surface.visible
                && !surface.is_decoration
                && surface.owner_process == process
                && matches!(
                    surface.role,
                    SurfaceRole::Toplevel | SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
                )
        })
        .max_by_key(|(_, surface)| (surface.stack_layer(), surface.z))
        .map(|(index, _)| index)
}

fn modal_filtered_target(
    surfaces: &[Surface],
    windows: &[Window],
    sessions: &[ModalSession],
    target: Option<usize>,
) -> Option<usize> {
    let index = target?;
    let Some(process) = surface_process(surfaces, windows, index) else {
        return Some(index);
    };
    blocking_modal_process(sessions, process)
        .is_none()
        .then_some(index)
}

pub(crate) fn send_event(endpoint: u64, surface_token: u64, kind: u32, a: i32, b: i32, c: u32) {
    if endpoint == 0 {
        return;
    }
    let event = encode_surface_event(surface_token, kind, a, b, c);
    if kind != EVENT_KEY
        && kind != mochios_viewkit_gpu_protocol::window_management::EVENT_SOFTWARE_KEY
        && kind != EVENT_POINTER_BUTTON
        && kind != EVENT_POINTER_SCROLL
        && kind != EVENT_APPEARANCE_CHANGED
        && kind != EVENT_FOCUS_GAINED
        && kind != EVENT_FOCUS_LOST
    {
        let _ = platform::ipc::send(endpoint, &event);
        return;
    }
    send_reliable_event(endpoint, &event);
}

pub(crate) fn send_window_close(surface: &Surface) -> Result<(), u64> {
    if surface.event_endpoint == 0 {
        return Err(mochi_user_syscall::ENOENT);
    }
    let event = encode_surface_event(surface.token, EVENT_CLOSE_REQUESTED, 0, 0, 0);
    deliver_event(surface.event_endpoint, &event).map_err(|error| {
        if error.native_error() == Some(NativeError::NotReady) {
            mochi_user_syscall::EAGAIN
        } else {
            error.errno().unwrap_or(mochi_user_syscall::EIO)
        }
    })
}

pub(crate) fn send_reliable_event(endpoint: u64, event: &[u8]) {
    if endpoint != 0 {
        let _ = deliver_event(endpoint, event);
    }
}

fn deliver_event(endpoint: u64, event: &[u8]) -> SysResult<()> {
    retry_backpressure(
        || platform::ipc::send(endpoint, event).map(|_| ()),
        platform::thread::yield_now,
        || platform::time::monotonic_milliseconds().ok(),
    )
}

fn retry_backpressure<T>(
    mut send: impl FnMut() -> SysResult<T>,
    mut give_way: impl FnMut(),
    mut clock: impl FnMut() -> Option<u64>,
) -> SysResult<T> {
    let mut started = None;
    for _ in 1..RELIABLE_SEND_RETRIES {
        let result = send();
        if !result.as_ref().is_err_and(|error| error.native_error() == Some(NativeError::NotReady)) {
            return result;
        }
        let Some(now) = clock() else { return result };
        let first = *started.get_or_insert(now);
        if now.saturating_sub(first) >= DELIVERY_BUDGET_MS {
            return result;
        }
        give_way();
    }
    send()
}

fn encode_surface_event(surface_token: u64, kind: u32, a: i32, b: i32, c: u32) -> [u8; 24] {
    let mut event = [0u8; 24];
    put_u32(&mut event, 0, kind);
    put_i32(&mut event, 4, a);
    put_i32(&mut event, 8, b);
    put_u32(&mut event, 12, c);
    put_u64(&mut event, 16, surface_token);
    event
}

fn encode_pointer_button_event(
    token: u64,
    kind: u32,
    x: i32,
    y: i32,
    detail: u32,
    serial: u64,
) -> [u8; 32] {
    let mut event = [0u8; 32];
    event[..24].copy_from_slice(&encode_surface_event(token, kind, x, y, detail));
    put_u64(&mut event, 24, serial);
    event
}

fn send_decoration_pointer_event(endpoint: u64, kind: u32, window_token: u64, x: i32, y: i32) {
    if endpoint == 0 {
        return;
    }
    let mut event = [0u8; 24];
    put_u32(&mut event, 0, kind);
    put_i32(&mut event, 4, x);
    put_i32(&mut event, 8, y);
    put_u64(&mut event, 16, window_token);
    let _ = platform::ipc::send(endpoint, &event);
}

fn dispatch_pointer_motion(
    surfaces: &[Surface],
    windows: &[Window],
    modal_sessions: &[ModalSession],
    pointer_x: i32,
    pointer_y: i32,
    pointer_focus: &mut Option<usize>,
) {
    let previous_focus = *pointer_focus;
    let next = modal_filtered_target(
        surfaces,
        windows,
        modal_sessions,
        captured_pointer_target(surfaces)
            .or_else(|| hit_test(surfaces, windows, pointer_x, pointer_y)),
    );
    if *pointer_focus != next {
        if let Some(index) = *pointer_focus {
            if let Some(surface) = surfaces.get(index)
                && surface.live
            {
                if surface.is_decoration {
                    let window_token = window_index_by_id(windows, surface.window)
                        .map(|index| windows[index].token)
                        .unwrap_or(0);
                    send_decoration_pointer_event(
                        surface.event_endpoint,
                        DECOR_EVENT_POINTER_LEAVE,
                        window_token,
                        0,
                        0,
                    );
                } else {
                    send_event(
                        surface.event_endpoint,
                        surface.token,
                        EVENT_POINTER_LEAVE,
                        0,
                        0,
                        0,
                    );
                }
            }
        }
        *pointer_focus = next;
        if let Some(index) = next {
            let surface = &surfaces[index];
            if !surface.is_decoration {
                send_event(
                    surface.event_endpoint,
                    surface.token,
                    EVENT_POINTER_ENTER,
                    pointer_x - surface.x,
                    pointer_y - surface.y,
                    0,
                );
            }
        }
    }
    if let Some(index) = *pointer_focus {
        if let Some(surface) = surfaces.get(index)
            && surface.live
        {
            if surface.is_decoration {
                let window_token = window_index_by_id(windows, surface.window)
                    .map(|index| windows[index].token)
                    .unwrap_or(0);
                send_decoration_pointer_event(
                    surface.event_endpoint,
                    DECOR_EVENT_POINTER_MOTION,
                    window_token,
                    pointer_x - surface.x,
                    pointer_y - surface.y,
                );
            } else {
                send_event(
                    surface.event_endpoint,
                    surface.token,
                    EVENT_POINTER_MOTION,
                    pointer_x - surface.x,
                    pointer_y - surface.y,
                    0,
                );
            }
        }
    }
    // Transparent shell chrome still needs hover motion before it can paint
    // its backdrop. Observation does not change pointer/keyboard focus, and
    // this function is bypassed while an application owns a pointer grab.
    for (index, surface) in surfaces.iter().enumerate().filter(|(_, surface)| {
        surface.live && surface.visible && surface.role == SurfaceRole::Panel
    }) {
        if let Some(kind) = panel_observer_event(
            surface,
            pointer_x,
            pointer_y,
            previous_focus == Some(index) || *pointer_focus == Some(index),
        ) {
            send_event(
                surface.event_endpoint,
                surface.token,
                kind,
                pointer_x - surface.x,
                pointer_y - surface.y,
                0,
            );
        }
    }
}

/// A press owns the drag until release, including transparent panel sensors.
/// A new protected presentation preempts an ordinary drag immediately.
fn captured_pointer_target(surfaces: &[Surface]) -> Option<usize> {
    surfaces.iter().enumerate().find_map(|(index, surface)| {
        if !surface.pointer_captured.get() {
            return None;
        }
        let preempted = surfaces.iter().any(|other| {
            other.live
                && other.visible
                && (other.protected_presentation
                    || matches!(
                        other.role,
                        SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
                    ))
                && other.stack_layer() > surface.stack_layer()
        });
        if !crate::surface::surface_is_visible(surfaces, surface) || preempted {
            surface.pointer_captured.set(false);
            None
        } else {
            Some(index)
        }
    })
}

fn panel_observer_event(surface: &Surface, x: i32, y: i32, already_notified: bool) -> Option<u32> {
    let (width, height) = surface_extent(surface);
    let inside = surface.y == 0
        && x >= surface.x
        && i64::from(x) < i64::from(surface.x) + i64::from(width)
        && y >= 0
        && y < height.min(54) as i32;
    let previous = surface.panel_pointer_observed.replace(inside);
    if already_notified {
        None
    } else if inside {
        Some(EVENT_POINTER_MOTION)
    } else if previous {
        Some(EVENT_POINTER_LEAVE)
    } else {
        None
    }
}

// A decorator only receives activation for the window it already decorates.
fn decoration_focus_targets<'a>(
    surfaces: &'a [Surface],
    content: &Surface,
) -> impl Iterator<Item = &'a Surface> {
    let window =
        (!content.is_decoration && content.window != WindowId(0)).then_some(content.window);
    surfaces.iter().filter(move |candidate| {
        candidate.live && candidate.is_decoration && window == Some(candidate.window)
    })
}

fn notify_decoration_focus(surfaces: &[Surface], content: &Surface, kind: u32) {
    for decoration in decoration_focus_targets(surfaces, content) {
        send_event(decoration.event_endpoint, decoration.token, kind, 0, 0, 0);
    }
}

// Secure UI owns the keyboard until its last visible overlay closes.
// Use the same z ordering as hit testing, including ties.
fn secure_keyboard_owner(surfaces: &[Surface]) -> Option<usize> {
    surfaces.iter().enumerate()
        .filter(|(_, surface)| {
            surface.role == SurfaceRole::SecureOverlay
                && crate::surface::surface_is_visible(surfaces, surface)
        })
        .max_by_key(|(_, surface)| surface.z)
        .map(|(index, _)| index)
}

pub(crate) fn update_keyboard_focus(
    surfaces: &[Surface],
    keyboard_focus: &mut Option<usize>,
    next: Option<usize>,
) {
    // Allow teardown to clear focus before removing a surface.
    let next = next.map(|index| secure_keyboard_owner(surfaces).unwrap_or(index));
    if *keyboard_focus == next {
        return;
    }
    crate::presentation_native::focus_changed();
    if let Some(index) = *keyboard_focus {
        if let Some(surface) = surfaces.get(index)
            && surface.live
        {
            // Preemption cancels the lease. A delayed release must never
            // pull input away from the new focus owner.
            surface.keyboard_capture.set(None);
            notify_decoration_focus(surfaces, surface, EVENT_FOCUS_LOST);
            send_event(
                surface.event_endpoint,
                surface.token,
                EVENT_FOCUS_LOST,
                0,
                0,
                0,
            );
        }
    }
    *keyboard_focus = next;
    if let Some(index) = *keyboard_focus {
        if let Some(surface) = surfaces.get(index)
            && surface.live
        {
            notify_decoration_focus(surfaces, surface, EVENT_FOCUS_GAINED);
            send_event(
                surface.event_endpoint,
                surface.token,
                EVENT_FOCUS_GAINED,
                0,
                0,
                0,
            );
        }
    }
}

/// Restores focus to the frontmost remaining application window after the
/// focused client closes a window. Shell chrome is deliberately excluded.
pub(crate) fn restore_keyboard_focus(surfaces: &[Surface], keyboard_focus: &mut Option<usize>) {
    if keyboard_focus.is_some_and(|index| {
        surfaces
            .get(index)
            .is_some_and(|surface| crate::surface::surface_is_visible(surfaces, surface))
    }) {
        return;
    }
    update_keyboard_focus(surfaces, keyboard_focus, None);
    let next = surfaces
        .iter()
        .enumerate()
        .filter(|(_, surface)| {
            surface.live
                && surface.visible
                && !surface.is_decoration
                && matches!(
                    surface.role,
                    SurfaceRole::Toplevel | SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
                )
        })
        .max_by_key(|(_, surface)| (surface.stack_layer(), surface.z))
        .map(|(index, _)| index);
    update_keyboard_focus(surfaces, keyboard_focus, next);
}

fn pointer_keyboard_focus_target(
    surfaces: &[Surface],
    windows: &[Window],
    target: Option<usize>,
    current: Option<usize>,
) -> Option<usize> {
    let index = target?;
    let surface = surfaces.get(index)?;
    if surface.is_decoration {
        let window_index = window_index_by_id(windows, surface.window)?;
        return content_surface_index_for_window(surfaces, &windows[window_index]);
    }
    match surface.role {
        SurfaceRole::Toplevel
        | SurfaceRole::Popup
        | SurfaceRole::SecureOverlay
        | SurfaceRole::SystemModal => Some(index),
        // The menu bar and Dock are shell chrome, so interacting with them
        // does not redirect keyboard input to Binder's panel surface. The
        // desktop background is different: clicking it deactivates the
        // application window and clears keyboard focus.
        SurfaceRole::Panel => current,
        SurfaceRole::Background => None,
    }
}

pub(crate) fn handle_input_event(
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    next_pointer_serial: &mut u64,
    pointer_serials: &mut [PointerSerial],
    pointer_x: &mut i32,
    pointer_y: &mut i32,
    display_width: u32,
    display_height: u32,
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
    app_switcher_active: &mut bool,
    spotlight_shortcut: &mut SpotlightShortcut,
    pointer_grab: &mut Option<PointerGrab>,
    modal_sessions: &[ModalSession],
    context_menu: &mut ContextMenuBroker,
    event: &platform::input::InputEvent,
    button_target: Option<usize>,
) -> Option<Rect> {
    match event.kind {
        platform::input::EVENT_KIND_POINTER_MOVE | platform::input::EVENT_KIND_POINTER_ABSOLUTE => {
            update_pointer_position(pointer_x, pointer_y, display_width, display_height, event);
            finish_pointer_motion(
                surfaces,
                windows,
                pointer_grab,
                modal_sessions,
                *pointer_x,
                *pointer_y,
                pointer_focus,
            )
        }
        platform::input::EVENT_KIND_POINTER_BUTTON => {
            let primary = event.detail == 1;
            let pressed = event.flags & platform::input::FLAG_PRESS != 0;
            let released = event.flags & platform::input::FLAG_RELEASE != 0;
            if primary && released && pointer_grab.is_some_and(|grab| grab.compositor_owned) {
                let snapped = snap_on_release(surfaces, windows, pointer_grab.take(), *pointer_x, display_width, display_height);
                dispatch_pointer_motion(
                    surfaces, windows, modal_sessions, *pointer_x, *pointer_y, pointer_focus,
                );
                return snapped.then_some(Rect::full(display_width, display_height));
            }
            let capture = captured_pointer_target(surfaces);
            let raw_target = button_target.or(capture)
                .or_else(|| hit_test(surfaces, windows, *pointer_x, *pointer_y));
            if primary && released {
                for surface in surfaces.iter() {
                    surface.pointer_captured.set(false);
                }
            }
            let blocked_modal = raw_target
                .and_then(|index| surface_process(surfaces, windows, index))
                .and_then(|process| blocking_modal_process(modal_sessions, process));
            if let Some(modal_process) = blocked_modal {
                if event.flags & platform::input::FLAG_PRESS != 0
                    && let Some(index) = frontmost_process_surface(surfaces, modal_process)
                {
                    let window = surfaces[index].window;
                    raise_window(surfaces, windows, next_z, window);
                    update_keyboard_focus(surfaces, keyboard_focus, Some(index));
                    return Some(Rect::full(display_width, display_height));
                }
                return None;
            }
            let target = raw_target;
            if context_menu.capture_pointer_button(
                target.map(|index| surfaces[index].owner),
                pressed,
            ) {
                return None;
            }
            let resize = if primary && pressed && pointer_grab.is_none()
                && button_target.is_none()
                && capture.is_none()
            {
                frame_resize_grab(surfaces, windows, target, *pointer_x, *pointer_y)
            } else {
                None
            };
            let mut needs_window_redraw = false;
            if primary {
                if pressed {
                    for surface in surfaces.iter() {
                        surface.pointer_captured.set(false);
                    }
                    if resize.is_none() && let Some(index) = target {
                        surfaces[index].pointer_captured.set(true);
                    }
                } else if released {
                    for surface in surfaces.iter() {
                        surface.pointer_captured.set(false);
                    }
                }
            }
            if pressed {
                let previous_focus = *keyboard_focus;
                let focus =
                    pointer_keyboard_focus_target(surfaces, windows, target, previous_focus);
                if focus == previous_focus {
                    // Focus notifications have no acknowledgement. Reaffirm
                    // focus on an explicit press so a client can recover when
                    // its initial focus event arrived before its event loop.
                    if let Some(index) = focus
                        && let Some(surface) = surfaces.get(index)
                        && surface.live
                    {
                        send_event(
                            surface.event_endpoint,
                            surface.token,
                            EVENT_FOCUS_GAINED,
                            0,
                            0,
                            0,
                        );
                    }
                } else {
                    update_keyboard_focus(surfaces, keyboard_focus, focus);
                }
                needs_window_redraw = previous_focus != *keyboard_focus;
                if let Some(index) = target {
                    let window = surfaces[index].window;
                    raise_window(surfaces, windows, next_z, window);
                    needs_window_redraw |= window != WindowId(0);
                }
            }
            if let Some(grab) = resize {
                for record in pointer_serials.iter_mut() {
                    record.used = true;
                }
                *pointer_grab = Some(grab);
                return needs_window_redraw.then_some(Rect::full(display_width, display_height));
            }
            if let Some(index) = target {
                let surface = &surfaces[index];
                let detail = (u32::from(event.flags) << 16) | u32::from(event.detail);
                let mut serial = 0;
                if event.flags & platform::input::FLAG_PRESS != 0
                    && event.detail == 1
                    && surface.window != WindowId(0)
                {
                    for previous in pointer_serials.iter_mut() {
                        previous.used = true;
                    }
                    *next_pointer_serial = next_pointer_serial.wrapping_add(1).max(1);
                    serial = *next_pointer_serial;
                    if let Some(slot) = pointer_serials
                        .iter_mut()
                        .find(|record| record.used || record.serial == 0)
                    {
                        *slot = PointerSerial {
                            serial: *next_pointer_serial,
                            window: surface.window,
                            decoration: surface.handle,
                            used: false,
                        };
                    }
                }
                let (kind, token) = if surface.is_decoration {
                    let window_token = window_index_by_id(windows, surface.window)
                        .map(|index| windows[index].token)
                        .unwrap_or(0);
                    (DECOR_EVENT_POINTER_BUTTON, window_token)
                } else {
                    (EVENT_POINTER_BUTTON, surface.token)
                };
                let wire = encode_pointer_button_event(
                    token, kind, *pointer_x - surface.x, *pointer_y - surface.y, detail, serial,
                );
                // Keep button edges and the press serial together when a client
                // temporarily has no receive slot. Motion can remain best effort.
                send_reliable_event(surface.event_endpoint, &wire);
            }
            if event.flags & platform::input::FLAG_RELEASE != 0 && event.detail == 1 {
                needs_window_redraw |= snap_on_release(surfaces, windows, pointer_grab.take(), *pointer_x, display_width, display_height);
                for record in pointer_serials.iter_mut() {
                    record.used = true;
                }
            }
            needs_window_redraw.then_some(Rect::full(display_width, display_height))
        }
        platform::input::EVENT_KIND_POINTER_WHEEL => {
            let target = if context_menu.is_open() {
                if crate::keyboard_capture::shell_shortcuts_blocked(surfaces) {
                    return None;
                }
                context_menu.manager_panel(surfaces)
            } else {
                pointer_focus.and_then(|index| surfaces.get(index))
            };
            if let Some(surface) = target
                && surface.live
                && !surface.is_decoration
            {
                send_event(
                    surface.event_endpoint,
                    surface.token,
                    EVENT_POINTER_SCROLL,
                    event.value_x,
                    event.value_y,
                    0,
                );
            }
            None
        }
        platform::input::EVENT_KIND_KEY => {
            let shell_blocked = crate::keyboard_capture::shell_shortcuts_blocked(surfaces);
            if shell_blocked {
                *app_switcher_active = false;
                if let Some(index) = *keyboard_focus
                    && surfaces[index].keyboard_capture.get().is_some()
                {
                    crate::keyboard_capture::release(surfaces, keyboard_focus, index);
                }
            }
            let pressed = event.flags & platform::input::FLAG_PRESS != 0;
            let released = event.flags & platform::input::FLAG_RELEASE != 0;
            let alt_tab = pressed
                && event.keycode == platform::input::KEY_TAB
                && event.modifiers & platform::input::MOD_ALT != 0;
            let alt_released = released
                && matches!(
                    event.keycode,
                    platform::input::KEY_LEFT_ALT | platform::input::KEY_RIGHT_ALT
                );
            let escape = pressed && event.keycode == platform::input::KEY_ESC;
            match spotlight_shortcut.route(event, shell_blocked, *app_switcher_active, || {
                top_shell_panel(surfaces).map(|surface| surface.handle)
            }) {
                SpotlightRoute::Panel(handle) => {
                    if let Some(surface) = surfaces.iter().find(|surface| {
                        is_shell_panel(surface) && surface.handle == handle
                    }) {
                        send_key_event(surface, event);
                    }
                    return None;
                }
                SpotlightRoute::Consume => return None,
                SpotlightRoute::Forward => {}
            }
            if !shell_blocked && (alt_tab || *app_switcher_active) {
                *app_switcher_active = !alt_released && !escape;
                if let Some(surface) = top_shell_panel(surfaces) {
                    send_key_event(surface, event);
                }
                return None;
            }
            // A menu or process-local modal left open behind Secure UI
            // must not intercept authentication input.
            if shell_blocked && let Some(owner) = secure_keyboard_owner(surfaces) {
                update_keyboard_focus(surfaces, keyboard_focus, Some(owner));
                send_key_event(&surfaces[owner], event);
                return None;
            }
            match context_menu.route_key(event) {
                MenuKeyRoute::Manager => {
                    if !shell_blocked && let Some(panel) = context_menu.manager_panel(surfaces) {
                        send_key_event(panel, event);
                    }
                    return None;
                }
                MenuKeyRoute::Consumed => return None,
                MenuKeyRoute::Unclaimed => {}
            }
            let target = keyboard_focus.map(|index| {
                let Some(process) = surface_process(surfaces, windows, index) else {
                    return index;
                };
                blocking_modal_process(modal_sessions, process)
                    .and_then(|modal| frontmost_process_surface(surfaces, modal))
                    .unwrap_or(index)
            });
            if target != *keyboard_focus {
                update_keyboard_focus(surfaces, keyboard_focus, target);
            }
            if let Some(index) = *keyboard_focus {
                if let Some(surface) = surfaces.get(index)
                    && surface.live
                {
                    send_key_event(surface, event);
                }
            }
            None
        }
        _ => None,
    }
}

fn is_shell_panel(surface: &Surface) -> bool {
    surface.live && surface.visible && surface.role == SurfaceRole::Panel
}

fn top_shell_panel(surfaces: &[Surface]) -> Option<&Surface> {
    surfaces.iter().filter(|surface| is_shell_panel(surface)).max_by_key(|surface| surface.z)
}

fn send_key_event(surface: &Surface, event: &platform::input::InputEvent) {
    send_event(
        surface.event_endpoint,
        surface.token,
        EVENT_KEY,
        i32::from(event.keycode),
        event.codepoint as i32,
        encode_key_event_detail(event.flags, event.modifiers),
    );
}

fn encode_key_event_detail(flags: u16, modifiers: u32) -> u32 {
    u32::from(flags) | ((modifiers & 0xffff) << 16)
}

#[cfg(test)]
mod tests {
    use super::hit_test;
    use super::panel_observer_event;
    use super::{
        encode_key_event_detail, encode_surface_event, modal_filtered_target,
        pointer_keyboard_focus_target, surface_process,
    };
    use crate::geometry::Rect;
    use crate::state::ModalSession;
    use crate::surface::{Surface, SurfaceHandle, SurfaceRole};
    use crate::window::{Window, WindowId};

    #[test]
    fn secure_keyboard_owner_survives_new_windows_and_yields_on_close() {
        let mut surfaces = [Surface::empty(), Surface::empty(), Surface::empty()];
        for surface in &mut surfaces {
            surface.live = true;
            surface.visible = true;
        }
        surfaces[0].role = SurfaceRole::SecureOverlay;
        surfaces[1].role = SurfaceRole::Toplevel;
        surfaces[1].z = 99;
        surfaces[2].role = SurfaceRole::SystemModal;
        let mut focus = Some(0);
        for requested in [1, 2] {
            super::update_keyboard_focus(&surfaces, &mut focus, Some(requested));
            assert_eq!(focus, Some(0));
        }
        surfaces[2].role = SurfaceRole::SecureOverlay;
        surfaces[2].z = 2;
        assert_eq!(super::secure_keyboard_owner(&surfaces), Some(2));
        super::update_keyboard_focus(&surfaces, &mut focus, Some(2));
        assert_eq!(focus, Some(2));
        surfaces[2].visible = false;
        super::restore_keyboard_focus(&surfaces, &mut focus);
        assert_eq!(focus, Some(0));
        surfaces[0].live = false;
        assert_eq!(super::secure_keyboard_owner(&surfaces), None);
        super::restore_keyboard_focus(&surfaces, &mut focus);
        assert_eq!(focus, Some(1));
    }

    #[test]
    fn button_delivery_retries_without_changing_its_surface_event_or_serial() {
        for kind in [super::EVENT_POINTER_BUTTON, super::DECOR_EVENT_POINTER_BUTTON] {
            let event = super::encode_pointer_button_event(91, kind, -5, 7, 0x0001_0001, 123);
            let prefix = encode_surface_event(91, kind, -5, 7, 0x0001_0001);
            assert_eq!(&event[..24], &prefix);
            assert_eq!(&event[24..], &123u64.to_le_bytes());
            let mut attempts = Vec::new();
            let mut yields = 0;
            super::retry_backpressure(
                || {
                    attempts.push(event);
                    if attempts.len() < 3 {
                        Err(super::NativeError::NotReady.into_raw().into())
                    } else {
                        Ok(())
                    }
                },
                || yields += 1,
                || Some(0),
            ).unwrap();
            assert_eq!(attempts, vec![event; 3]);
            assert_eq!(yields, 2);
        }
    }

    #[test]
    fn button_delivery_does_not_wait_indefinitely_for_a_full_endpoint() {
        let mut attempts = 0;
        let mut yields = 0;
        let full = super::NativeError::NotReady.into_raw().into();
        let result: super::SysResult<()> = super::retry_backpressure(
            || {
                attempts += 1;
                Err(full)
            },
            || yields += 1,
            || Some(0),
        );
        assert_eq!(result, Err(full));
        assert_eq!(attempts, super::RELIABLE_SEND_RETRIES);
        assert_eq!(yields + 1, attempts);
    }

    #[test]
    fn stalled_client_cannot_consume_the_next_clients_input_budget() {
        let full = super::NativeError::NotReady.into_raw().into();
        let mut attempts = 0;
        let mut times = [0, super::DELIVERY_BUDGET_MS].into_iter();
        let result: super::SysResult<()> = super::retry_backpressure(
            || { attempts += 1; Err(full) }, || {}, || times.next(),
        );
        assert_eq!(result, Err(full));
        assert_eq!(attempts, 2);
        assert_eq!(super::retry_backpressure(|| Ok(42), || panic!(), || panic!()), Ok(42));
        let result: super::SysResult<()> =
            super::retry_backpressure(|| Err(full), || panic!(), || None);
        assert_eq!(result, Err(full));
    }

    #[test]
    fn close_delivery_does_not_report_success_for_a_missing_receiver() {
        let surface = Surface::empty();
        assert_eq!(super::send_window_close(&surface), Err(mochi_user_syscall::ENOENT));
        let denied = super::NativeError::AccessDenied.into_raw().into();
        let result: super::SysResult<()> = super::retry_backpressure(
            || Err(denied),
            || panic!("a permanent error must not be retried"),
            || panic!(),
        );
        assert_eq!(result, Err(denied));
    }

    #[test]
    fn activation_only_reaches_live_decorations_for_the_same_window() {
        let mut content = Surface::empty();
        content.live = true;
        content.window = WindowId(7);
        let mut matching = Surface::empty();
        matching.live = true;
        matching.is_decoration = true;
        matching.window = WindowId(7);
        matching.token = 11;
        let mut other = Surface::empty();
        other.live = true;
        other.is_decoration = true;
        other.window = WindowId(8);
        let mut dead = Surface::empty();
        dead.is_decoration = true;
        dead.window = WindowId(7);
        let surfaces = [matching, other, dead];
        assert_eq!(
            super::decoration_focus_targets(&surfaces, &content)
                .map(|s| s.token)
                .collect::<Vec<_>>(),
            vec![11]
        );
        assert_eq!(
            super::decoration_focus_targets(&surfaces, &surfaces[0]).count(),
            0
        );
        content.window = WindowId(0);
        assert_eq!(
            super::decoration_focus_targets(&surfaces, &content).count(),
            0
        );
    }

    #[test]
    fn native_window_drag_reaches_status_area_and_screen_edges() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.handle = SurfaceHandle(1);
        content.token = content.handle.0;
        content.window = WindowId(7);
        content.x = 100;
        content.y = 140;
        content.width = 640;
        content.height = 400;

        let mut decoration = Surface::empty();
        decoration.live = true;
        decoration.visible = true;
        decoration.handle = SurfaceHandle(2);
        decoration.token = decoration.handle.0;
        decoration.window = WindowId(7);
        decoration.is_decoration = true;

        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.content = content.handle;
        window.decoration = Some(decoration.handle);
        window.insets.top = 40;
        let mut windows = [window];
        let mut surfaces = [content, decoration];
        let grab = Some(super::PointerGrab {
            window: WindowId(7),
            pointer_x: 120,
            pointer_y: 120,
            content_x: 100,
            content_y: 140,
            resize_edges: 0,
            width: 0,
            height: 0,
            compositor_owned: false,
        });

        for (x, y, frame_x, frame_y) in [(120, 20, 100, 0), (0, 0, -20, -20)] {
            let damage = super::apply_pointer_grab(&mut surfaces, &mut windows, &grab, x, y);
            assert!(damage.is_some());
            let frame = crate::window::window_frame_rect(&surfaces[0], &windows[0]);
            assert_eq!((frame.x, frame.y), (frame_x, frame_y));
            assert_eq!((surfaces[1].x, surfaces[1].y), (frame_x, frame_y));
        }
    }

    #[test]
    fn key_event_detail_preserves_flags_and_modifiers() {
        assert_eq!(encode_key_event_detail(0x0003, 0x000b), 0x000b_0003);
    }

    #[test]
    fn surface_event_appends_target_token_without_changing_legacy_prefix() {
        let event = encode_surface_event(0x0102_0304_0506_0708, 5, -2, 3, 4);
        assert_eq!(&event[..4], &5u32.to_le_bytes());
        assert_eq!(&event[4..8], &(-2i32).to_le_bytes());
        assert_eq!(&event[8..12], &3i32.to_le_bytes());
        assert_eq!(&event[12..16], &4u32.to_le_bytes());
        assert_eq!(&event[16..24], &0x0102_0304_0506_0708u64.to_le_bytes());
    }

    #[test]
    fn shell_observes_transparent_top_strip_once_without_taking_focus() {
        let mut panel = Surface::empty();
        panel.width = 1280;
        panel.height = 800;
        assert_eq!(
            panel_observer_event(&panel, 1100, 27, false),
            Some(crate::protocol::EVENT_POINTER_MOTION)
        );
        assert_eq!(panel_observer_event(&panel, 1100, 28, true), None);
        assert_eq!(
            panel_observer_event(&panel, 1100, 100, false),
            Some(crate::protocol::EVENT_POINTER_LEAVE)
        );
        assert_eq!(panel_observer_event(&panel, 1100, 120, false), None);
        assert_eq!(panel_observer_event(&panel, 1300, 27, false), None);
    }

    #[test]
    fn shell_surfaces_do_not_steal_application_keyboard_focus() {
        let mut application = Surface::empty();
        application.live = true;
        application.role = SurfaceRole::Toplevel;
        let mut panel = Surface::empty();
        panel.live = true;
        panel.role = SurfaceRole::Panel;

        assert_eq!(
            pointer_keyboard_focus_target(&[application, panel], &[], Some(1), Some(0)),
            Some(0)
        );
    }

    #[test]
    fn transparent_shell_keeps_top_edge_reachable_but_passes_the_rest_to_windows() {
        let mut app = Surface::empty();
        app.live = true;
        app.visible = true;
        app.width = 1280;
        app.height = 800;
        app.role = SurfaceRole::Toplevel;
        let mut panel = Surface::empty();
        panel.live = true;
        panel.visible = true;
        panel.width = 1280;
        panel.height = 800;
        panel.role = SurfaceRole::Panel;
        let surfaces = [app, panel];
        assert_eq!(hit_test(&surfaces, &[], 500, 3), Some(1));
        assert_eq!(hit_test(&surfaces, &[], 500, 20), Some(0));
        assert_eq!(hit_test(&surfaces, &[], 500, 400), Some(0));
        assert_eq!(
            pointer_keyboard_focus_target(&surfaces, &[], Some(1), Some(0)),
            Some(0)
        );
    }

    #[test]
    fn maximized_controls_take_priority_over_the_panels_top_edge_reveal() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.handle = SurfaceHandle(41);
        content.token = content.handle.0;
        content.window = WindowId(7);
        content.width = 1280;
        content.height = 760;
        content.y = 40;
        content.role = SurfaceRole::Toplevel;
        let mut decor = Surface::empty();
        decor.live = true;
        decor.visible = true;
        decor.is_decoration = true;
        decor.handle = SurfaceHandle(42);
        decor.token = decor.handle.0;
        decor.window = WindowId(7);
        decor.width = 1280;
        decor.height = 40;
        decor.role = SurfaceRole::Toplevel;
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.content = content.handle;
        window.decoration = Some(decor.handle);
        window.insets.top = 40;
        window.state = crate::protocol::WINDOW_STATE_MAXIMIZED;
        let mut panel = Surface::empty();
        panel.live = true;
        panel.visible = true;
        panel.width = 1280;
        panel.height = 800;
        panel.role = SurfaceRole::Panel;
        panel.input_regions.push(Rect {
            x: 1100,
            y: 0,
            width: 180,
            height: 44,
        });
        let surfaces = [content, decor, panel];
        let controls_left = 1280
            - window.controls_width as i32
            - mochios_viewkit_gpu_protocol::window_decoration::physical_pixels(
                mochios_viewkit_gpu_protocol::window_decoration::CONTROL_REVEAL_MARGIN,
                window.decoration_scale,
            ) as i32;
        for (x, y) in [(1279, 0), (1279, 20), (controls_left, 0)] {
            assert_eq!(hit_test(&surfaces, &[window], x, y), Some(1));
        }
        assert_eq!(
            hit_test(&surfaces, &[window], controls_left - 1, 0),
            Some(2)
        );
        window.state = crate::protocol::WINDOW_STATE_NORMAL;
        assert_eq!(hit_test(&surfaces, &[window], 1279, 0), Some(2));
    }

    #[test]
    fn explicit_panel_targets_accept_transparent_edges_only_inside_the_registered_area() {
        let mut app = Surface::empty();
        app.live = true;
        app.visible = true;
        app.width = 1280;
        app.height = 800;
        let mut panel = Surface::empty();
        panel.live = true;
        panel.visible = true;
        panel.width = 1280;
        panel.height = 800;
        panel.role = SurfaceRole::Panel;
        panel.input_regions.push(Rect {
            x: 1000,
            y: 0,
            width: 280,
            height: 44,
        });
        let mut surfaces = [app, panel];
        assert_eq!(hit_test(&surfaces, &[], 1279, 27), Some(1));
        assert_eq!(hit_test(&surfaces, &[], 1279, 43), Some(1));
        assert_eq!(hit_test(&surfaces, &[], 1279, 44), Some(0));
        assert_eq!(hit_test(&surfaces, &[], 999, 27), Some(0));
        surfaces[1].input_regions.clear();
        assert_eq!(hit_test(&surfaces, &[], 1279, 27), Some(0));
    }

    #[test]
    fn desktop_background_clears_application_keyboard_focus() {
        let mut application = Surface::empty();
        application.live = true;
        application.role = SurfaceRole::Toplevel;
        let mut background = Surface::empty();
        background.live = true;
        background.role = SurfaceRole::Background;

        assert_eq!(
            pointer_keyboard_focus_target(&[application, background], &[], Some(1), Some(0)),
            None
        );
    }

    #[test]
    fn decoration_press_focuses_its_window_content() {
        let content_handle = SurfaceHandle(41);
        let window_id = WindowId(7);
        let mut content = Surface::empty();
        content.live = true;
        content.handle = content_handle;
        content.token = content_handle.0;
        content.window = window_id;
        content.owner_process = 42;
        let mut decoration = Surface::empty();
        decoration.live = true;
        decoration.is_decoration = true;
        decoration.window = window_id;
        let mut window = Window::empty();
        window.live = true;
        window.id = window_id;
        window.content = content_handle;
        let surfaces = [content, decoration];
        let windows = [window];

        assert_eq!(
            pointer_keyboard_focus_target(&surfaces, &windows, Some(1), None),
            Some(0)
        );
        assert_eq!(surface_process(&surfaces, &windows, 1), Some(42));
    }

    #[test]
    fn process_modal_blocks_only_its_owner() {
        let mut owner = Surface::empty();
        owner.live = true;
        owner.owner_process = 10;
        let mut modal = Surface::empty();
        modal.live = true;
        modal.owner_process = 20;
        let surfaces = [owner, modal];
        let sessions = [ModalSession {
            owner_process: 10,
            modal_process: 20,
        }];

        assert_eq!(
            modal_filtered_target(&surfaces, &[], &sessions, Some(0)),
            None
        );
        assert_eq!(
            modal_filtered_target(&surfaces, &[], &sessions, Some(1)),
            Some(1)
        );

        let mut unattributed = Surface::empty();
        unattributed.live = true;
        assert_eq!(
            modal_filtered_target(&[unattributed], &[], &sessions, Some(0)),
            Some(0)
        );
    }
}

pub(crate) fn update_pointer_position(
    pointer_x: &mut i32,
    pointer_y: &mut i32,
    display_width: u32,
    display_height: u32,
    event: &platform::input::InputEvent,
) {
    let max_x = display_width.saturating_sub(1).min(MAX_DIMENSION);
    let max_y = display_height.saturating_sub(1).min(MAX_DIMENSION);
    if event.kind == platform::input::EVENT_KIND_POINTER_MOVE {
        *pointer_x = pointer_x
            .saturating_add(event.value_x)
            .clamp(0, max_x as i32);
        *pointer_y = pointer_y
            .saturating_add(event.value_y)
            .clamp(0, max_y as i32);
    } else if event.kind == platform::input::EVENT_KIND_POINTER_ABSOLUTE {
        let x = event.value_x.clamp(0, 32_767) as u32;
        let y = event.value_y.clamp(0, 32_767) as u32;
        *pointer_x = if max_x == 0 {
            0
        } else {
            ((u64::from(x) * u64::from(max_x)) / 32_767) as i32
        };
        *pointer_y = if max_y == 0 {
            0
        } else {
            ((u64::from(y) * u64::from(max_y)) / 32_767) as i32
        };
    }
}

pub(crate) fn finish_pointer_motion(
    surfaces: &mut [Surface],
    windows: &mut [Window],
    pointer_grab: &Option<PointerGrab>,
    modal_sessions: &[ModalSession],
    pointer_x: i32,
    pointer_y: i32,
    pointer_focus: &mut Option<usize>,
) -> Option<Rect> {
    let damage = apply_pointer_grab(surfaces, windows, pointer_grab, pointer_x, pointer_y);
    if pointer_grab.is_some_and(|grab| grab.compositor_owned) {
        return damage;
    }
    dispatch_pointer_motion(
        surfaces,
        windows,
        modal_sessions,
        pointer_x,
        pointer_y,
        pointer_focus,
    );
    damage
}

pub(crate) fn raise_window(
    surfaces: &mut [Surface],
    windows: &[Window],
    next_z: &mut u32,
    window_id: WindowId,
) {
    let Some(window_index) = window_index_by_id(windows, window_id) else {
        return;
    };
    *next_z = next_z.wrapping_add(2).max(2);
    if let Some(content_index) = content_surface_index_for_window(surfaces, &windows[window_index])
    {
        surfaces[content_index].z = next_z.saturating_sub(1);
    }
    if let Some(decoration) = windows[window_index].decoration
        && let Some(index) = surfaces
            .iter()
            .position(|surface| surface.live && surface.handle == decoration)
    {
        surfaces[index].z = *next_z;
    }
}

fn edge_half(x: i32, start: i32, width: u32) -> Option<(i32, u32)> {
    if x.abs_diff(start) < 8 || width < 320 { return None; }
    let half = width / 2;
    if x <= 3 { Some((0, half)) }
    else if x >= width as i32 - 4 { Some((half as i32, width - half)) }
    else { None }
}

#[test]
fn edge_split_requires_motion_and_covers_odd_widths() {
    assert_eq!(edge_half(1, 2, 1001), None);
    assert_eq!(edge_half(500, 20, 1001), None);
    assert_eq!(edge_half(0, 500, 1001), Some((0, 500)));
    assert_eq!(edge_half(1000, 500, 1001), Some((500, 501)));
}

fn snap_on_release(surfaces: &mut [Surface], windows: &mut [Window], grab: Option<PointerGrab>,
    x: i32, width: u32, height: u32) -> bool {
    let Some(grab) = grab.filter(|g| g.resize_edges == 0) else { return false };
    let Some((left, span)) = edge_half(x, grab.pointer_x, width) else { return false };
    let Some(index) = window_index_by_id(windows, grab.window) else { return false };
    let window = &mut windows[index];
    let Some(content) = content_surface_index_for_window(surfaces, window) else { return false };
    let i = window.insets;
    let top = window.status_inset.saturating_add(i.top);
    let area = Rect { x: left + i.left as i32, y: top as i32,
        width: span.saturating_sub(i.left + i.right),
        height: height.saturating_sub(top + i.bottom + window.dock_inset) };
    if !window.place_desktop(&mut surfaces[content], area) { return false; }
    crate::window::reposition_window_surfaces(surfaces, window);
    crate::window::send_window_metadata(window, surfaces, window.decorator_endpoint);
    true
}

fn apply_pointer_grab(
    surfaces: &mut [Surface],
    windows: &mut [Window],
    pointer_grab: &Option<PointerGrab>,
    pointer_x: i32,
    pointer_y: i32,
) -> Option<Rect> {
    let Some(grab) = *pointer_grab else {
        return None;
    };
    let Some(window_index) = window_index_by_id(windows, grab.window) else {
        return None;
    };
    let Some(content_index) = content_surface_index_for_window(surfaces, &windows[window_index])
    else {
        return None;
    };
    let window = &mut windows[window_index];
    if grab.compositor_owned && window.state != WINDOW_STATE_NORMAL {
        return None;
    }
    if grab.resize_edges != 0 {
        let dx = pointer_x.saturating_sub(grab.pointer_x);
        let dy = pointer_y.saturating_sub(grab.pointer_y);
        let left = grab.resize_edges & 1 != 0;
        let right = grab.resize_edges & 2 != 0;
        let top = grab.resize_edges & 4 != 0;
        let bottom = grab.resize_edges & 8 != 0;
        let width = (i64::from(grab.width)
            + if left {
                -i64::from(dx)
            } else if right {
                i64::from(dx)
            } else {
                0
            })
        .clamp(
            i64::from(window.controls_width.max(metrics::physical_pixels(
                metrics::CONTROLS_WIDTH,
                window.decoration_scale,
            ))),
            i64::from(crate::state::MAX_DIMENSION),
        ) as u32;
        let height = (i64::from(grab.height)
            + if top {
                -i64::from(dy)
            } else if bottom {
                i64::from(dy)
            } else {
                0
            })
        .clamp(
            i64::from(if window.integrated {
                window.titlebar_height.max(metrics::physical_pixels(
                    metrics::TITLE_BAR_HEIGHT,
                    window.decoration_scale,
                ))
            } else {
                40
            }),
            i64::from(crate::state::MAX_DIMENSION),
        ) as u32;
        if window.configured_width == width && window.configured_height == height {
            return None;
        }
        let old =
            window_frame_rect(&surfaces[content_index], window).expanded(window.shadow_margin());
        window.configured_width = width;
        window.configured_height = height;
        if left {
            surfaces[content_index].x = grab
                .content_x
                .saturating_add(grab.width as i32 - width as i32);
        }
        if top {
            surfaces[content_index].y = grab
                .content_y
                .saturating_add(grab.height as i32 - height as i32);
        }
        crate::window::reposition_window_surfaces(surfaces, window);
        crate::window::send_window_configure(&surfaces[content_index], width, height);
        crate::window::send_window_metadata(window, surfaces, window.decorator_endpoint);
        return merge_damage(
            Some(old),
            window_frame_rect(&surfaces[content_index], window).expanded(window.shadow_margin()),
        );
    }
    let next_x = grab
        .content_x
        .saturating_add(pointer_x.saturating_sub(grab.pointer_x));
    let next_y = grab
        .content_y
        .saturating_add(pointer_y.saturating_sub(grab.pointer_y));
    if surfaces[content_index].x == next_x && surfaces[content_index].y == next_y {
        return None;
    }
    let old_frame =
        window_frame_rect(&surfaces[content_index], window).expanded(window.shadow_margin());
    surfaces[content_index].x = next_x;
    surfaces[content_index].y = next_y;
    crate::window::reposition_window_surfaces(surfaces, window);
    let new_frame =
        window_frame_rect(&surfaces[content_index], window).expanded(window.shadow_margin());
    merge_damage(Some(old_frame), new_frame)
}

#[cfg(test)]
mod integrated_decoration_tests {
    use super::*;
    #[test]
    fn reserved_control_strip_receives_input_instead_of_client_content() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.role = SurfaceRole::Toplevel;
        content.handle = SurfaceHandle(1);
        content.token = 1;
        content.window = WindowId(7);
        content.width = 640;
        content.height = 480;
        content.z = 1;
        let mut control = Surface::empty();
        control.live = true;
        control.visible = true;
        control.is_decoration = true;
        control.handle = SurfaceHandle(2);
        control.token = 2;
        control.window = WindowId(7);
        control.x = 528;
        control.width = 112;
        control.height = 44;
        control.z = 2;
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.integrated = true;
        window.content = content.handle;
        window.decoration = Some(control.handle);
        window.titlebar_height = 44;
        window.controls_width = 112;
        let surfaces = [content, control];
        assert_eq!(hit_test(&surfaces, &[window], 600, 20), Some(1));
        assert_eq!(hit_test(&surfaces, &[window], 500, 20), Some(0));
        assert_eq!(hit_test(&surfaces, &[window], 600, 60), Some(0));
    }
}

#[cfg(test)]
mod integrated_resize_tests {
    use super::*;

    #[test]
    fn native_frame_resize_owns_the_border_and_leaves_window_actions_clickable() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.role = SurfaceRole::Toplevel;
        content.handle = SurfaceHandle(1);
        content.token = 1;
        content.window = WindowId(7);
        content.x = 80;
        content.y = 140;
        content.width = 640;
        content.height = 480;
        let mut decoration = Surface::empty();
        decoration.live = true;
        decoration.is_decoration = true;
        decoration.handle = SurfaceHandle(2);
        decoration.window = content.window;
        let surfaces = [content, decoration];
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.content = SurfaceHandle(1);
        window.decoration = Some(SurfaceHandle(2));
        window.resizable = true;
        window.insets.top = 40;
        let mut windows = [window];

        let right = frame_resize_grab(&surfaces, &windows, Some(0), 717, 400).unwrap();
        assert!(right.compositor_owned);
        assert_eq!(
            (right.resize_edges, right.width, right.height),
            (2, 640, 480)
        );
        let corner = frame_resize_grab(&surfaces, &windows, Some(0), 82, 618).unwrap();
        assert_eq!(corner.resize_edges, 1 | 8);
        assert!(frame_resize_grab(&surfaces, &windows, Some(0), 710, 400).is_none());
        assert!(frame_resize_grab(&surfaces, &windows, Some(0), 721, 400).is_none());
        assert!(frame_resize_grab(&surfaces, &windows, Some(1), 717, 102).is_none());

        windows[0].resizable = false;
        assert!(frame_resize_grab(&surfaces, &windows, Some(0), 717, 400).is_none());
        windows[0].resizable = true;
        windows[0].state = crate::protocol::WINDOW_STATE_MAXIMIZED;
        assert!(frame_resize_grab(&surfaces, &windows, Some(0), 717, 400).is_none());
    }

    #[test]
    fn interactive_resize_preserves_opposite_edges_and_system_minimum_dimensions() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.handle = SurfaceHandle(1);
        content.token = 1;
        content.window = WindowId(7);
        content.width = 640;
        content.height = 480;
        content.x = 100;
        content.y = 100;
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.content = content.handle;
        window.integrated = true;
        window.titlebar_height = 44;
        let mut surfaces = [content];
        let mut windows = [window];
        let grab = Some(PointerGrab {
            window: WindowId(7),
            pointer_x: 100,
            pointer_y: 100,
            content_x: 100,
            content_y: 100,
            resize_edges: 5,
            width: 640,
            height: 480,
            compositor_owned: false,
        });
        assert!(apply_pointer_grab(&mut surfaces, &mut windows, &grab, 200, 200).is_some());
        assert_eq!(
            (windows[0].configured_width, windows[0].configured_height),
            (540, 380)
        );
        assert_eq!((surfaces[0].x, surfaces[0].y), (200, 200));
        apply_pointer_grab(&mut surfaces, &mut windows, &grab, 5000, 5000);
        assert_eq!(
            (windows[0].configured_width, windows[0].configured_height),
            (94, 44)
        );
        assert_eq!((surfaces[0].x, surfaces[0].y), (646, 536));
    }
    #[test]
    fn maximized_integrated_controls_win_over_the_shell_reveal_surface() {
        let mut content = Surface::empty();
        content.live = true;
        content.visible = true;
        content.role = SurfaceRole::Toplevel;
        content.handle = SurfaceHandle(1);
        content.token = 1;
        content.window = WindowId(7);
        content.width = 640;
        content.height = 480;
        content.z = 1;
        let mut control = Surface::empty();
        control.live = true;
        control.visible = true;
        control.is_decoration = true;
        control.handle = SurfaceHandle(2);
        control.token = 2;
        control.window = WindowId(7);
        control.x = 528;
        control.width = 112;
        control.height = 44;
        control.z = 2;
        let mut panel = Surface::empty();
        panel.live = true;
        panel.visible = true;
        panel.role = SurfaceRole::Panel;
        panel.handle = SurfaceHandle(3);
        panel.token = 3;
        panel.width = 640;
        panel.height = 480;
        panel.z = 3;
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(7);
        window.content = content.handle;
        window.decoration = Some(control.handle);
        window.integrated = true;
        window.titlebar_height = 44;
        window.state = crate::protocol::WINDOW_STATE_MAXIMIZED;
        let surfaces = [content, control, panel];
        assert_eq!(hit_test(&surfaces, &[window], 600, 0), Some(1));
        assert_eq!(hit_test(&surfaces, &[window], 500, 0), Some(2));
    }
}
