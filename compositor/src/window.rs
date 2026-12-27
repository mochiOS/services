use mochi_user_platform as platform;
use mochios_viewkit_gpu_protocol::window_decoration as metrics;

use crate::client::{Client, ClientId};
use crate::geometry::{Rect, rounded_rect_contains};
use crate::protocol::{
    DECOR_EVENT_WINDOW, EVENT_CONFIGURE, WINDOW_STATE_NORMAL, errno_status, put_i32, put_u32,
    put_u64,
};
use crate::state::getrandom_u64;
use crate::surface::{Surface, SurfaceHandle, SurfaceRole};
use crate::surface::{surface_extent, surface_has_current_pixels, surface_index_by_handle};

pub(crate) const WINDOW_CORNER_RADIUS: f32 = crate::window_elevation::CORNER_RADIUS;
pub(crate) const WINDOW_SHADOW_MARGIN: u32 = 20;
pub(crate) const ACTIVE_WINDOW_BORDER_ALPHA: u8 = crate::window_elevation::BORDER_ALPHA;
pub(crate) const MAX_WINDOW_TITLE_BYTES: usize = 64;
const FIRST_DECORATION_FRAME_TIMEOUT_MS: u64 = 5_000;
pub(crate) const NORMAL_WINDOW_TOP_INSET: u32 = 40;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WindowId(pub(crate) u64);

#[derive(Clone, Copy, Default)]
pub(crate) struct Insets {
    pub(crate) left: u32,
    pub(crate) top: u32,
    pub(crate) right: u32,
    pub(crate) bottom: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Window {
    pub(crate) live: bool,
    pub(crate) id: WindowId,
    pub(crate) token: u64,
    pub(crate) content: SurfaceHandle,
    pub(crate) decoration: Option<SurfaceHandle>,
    pub(crate) decorator: ClientId,
    pub(crate) decorator_endpoint: u64,
    initial_placement_done: bool,
    pub(crate) dock_inset: u32,
    pub(crate) status_inset: u32,
    pub(crate) insets: Insets,
    pub(crate) state: u32,
    state_before_minimize: u32,
    pub(crate) resizable: bool,
    pub(crate) integrated: bool,
    pub(crate) titlebar_height: u32,
    pub(crate) controls_width: u32,
    pub(crate) decoration_scale: u32,
    pub(crate) decoration_generation: u32,
    pub(crate) titlebar_background: u32,
    pub(crate) titlebar_separator: bool,
    pub(crate) metadata_sent: bool,
    pub(crate) configured_width: u32,
    pub(crate) configured_height: u32,
    pub(crate) normal_x: i32,
    pub(crate) normal_y: i32,
    pub(crate) normal_width: u32,
    pub(crate) normal_height: u32,
    pub(crate) pending_restore: bool,
    pub(crate) title_len: u8,
    pub(crate) title: [u8; MAX_WINDOW_TITLE_BYTES],
    pub(crate) presentation: Option<crate::window_management::Presentation>,
    pub(crate) opening: mochios_viewkit_gpu_protocol::window_motion::Opening,
    decoration_wait_started_at: Option<u64>,
}

impl Default for Window {
    fn default() -> Self {
        Self::empty()
    }
}

impl Window {
    pub(crate) fn scale_factor(&self) -> f32 {
        self.decoration_scale.clamp(metrics::MIN_SCALE, metrics::MAX_SCALE) as f32 / metrics::SCALE_UNIT as f32
    }
    pub(crate) fn shadow_margin(&self) -> u32 {
        (WINDOW_SHADOW_MARGIN as f32 * self.scale_factor()).ceil() as u32
    }
    pub(crate) fn reveal_travel(&self) -> u32 {
        (metrics::TITLE_BAR_HEIGHT as f32 * self.scale_factor()).round() as u32
    }
    pub(crate) fn reveal_offset_y(&self) -> i32 {
        let remaining = u32::from(255 - self.opening.opacity());
        ((self.reveal_travel() * remaining + 127) / 255) as i32
    }
    pub(crate) fn minimize(&mut self) {
        if self.state != crate::protocol::WINDOW_STATE_MINIMIZED {
            self.state_before_minimize = self.state;
            self.state = crate::protocol::WINDOW_STATE_MINIMIZED;
        }
    }

    pub(crate) fn restore_for_activation(&mut self) {
        if self.state == crate::protocol::WINDOW_STATE_MINIMIZED {
            self.state = if self.presentation.is_some() {
                crate::protocol::WINDOW_STATE_MAXIMIZED
            } else {
                self.state_before_minimize
            };
        }
    }

    pub(crate) fn finish_restore_geometry(&mut self, content: &mut Surface) -> bool {
        use crate::protocol::{WINDOW_STATE_MAXIMIZED, WINDOW_STATE_MINIMIZED};

        if !self.pending_restore || self.presentation.is_some() {
            return false;
        }
        let minimized = self.state == WINDOW_STATE_MINIMIZED;
        let visible_state = if minimized { self.state_before_minimize } else { self.state };
        let (width, height) = (self.normal_width.max(1), self.normal_height.max(1));
        if visible_state != WINDOW_STATE_MAXIMIZED || surface_extent(content) != (width, height) {
            return false;
        }

        self.pending_restore = false;
        content.x = self.normal_x;
        content.y = self.normal_y;
        self.configured_width = width;
        self.configured_height = height;
        if minimized {
            self.state_before_minimize = WINDOW_STATE_NORMAL;
        } else {
            self.state = WINDOW_STATE_NORMAL;
        }
        self.decoration_generation = self.decoration_generation.saturating_add(1);
        true
    }
    pub(crate) fn corner_radius(&self) -> f32 {
        if self.state == crate::protocol::WINDOW_STATE_MAXIMIZED {
            0.0
        } else {
            WINDOW_CORNER_RADIUS * self.scale_factor()
        }
    }

    /// Returns (frame changed, compositor wakeup needed).
    pub(crate) fn advance_opening(
        &mut self,
        surfaces: &[Surface],
        now: Option<u64>,
        animation_tick: bool,
        synchronize_decoration: bool,
    ) -> (bool, bool) {
        let content_ready =
            |surface: &Surface| surface.visible && surface_has_current_pixels(surface);
        let Some(content) = content_surface_index_for_window(surfaces, self)
            .map(|index| &surfaces[index])
            .filter(|surface| content_ready(surface))
        else {
            return (false, false);
        };
        let immediate =
            self.presentation.is_some() || content.protected_presentation || now.is_none();
        if let Some(now) = now
            && synchronize_decoration
            && !immediate
            && self.opening.opacity() == 0
            && !decoration_surface_index_for_window(surfaces, self)
                .is_some_and(|index| content_ready(&surfaces[index]))
        {
            // A stalled decorator must not indefinitely hide an otherwise
            // usable application. Starting with no content has no fallback.
            let started = *self.decoration_wait_started_at.get_or_insert(now);
            if now.saturating_sub(started) < FIRST_DECORATION_FRAME_TIMEOUT_MS {
                return (false, true);
            }
        }
        let changed = animation_tick && self.opening.advance(now.unwrap_or(0), true, immediate);
        (changed, self.opening.pending_frames())
    }

    pub(crate) const fn empty() -> Self {
        Self {
            live: false,
            id: WindowId(0),
            token: 0,
            content: SurfaceHandle(0),
            decoration: None,
            decorator: ClientId(0),
            decorator_endpoint: 0,
            initial_placement_done: false,
            dock_inset: 0,
            status_inset: NORMAL_WINDOW_TOP_INSET,
            insets: Insets {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            state: WINDOW_STATE_NORMAL,
            state_before_minimize: WINDOW_STATE_NORMAL,
            resizable: true,
            integrated: false,
            titlebar_height: metrics::TITLE_BAR_HEIGHT,
            controls_width: metrics::CONTROLS_WIDTH,
            decoration_scale: metrics::SCALE_UNIT,
            decoration_generation: 0,
            titlebar_background: 0,
            titlebar_separator: true,
            metadata_sent: false,
            configured_width: 0,
            configured_height: 0,
            normal_x: 0,
            normal_y: 0,
            normal_width: 0,
            normal_height: 0,
            pending_restore: false,
            title_len: 0,
            title: [0; MAX_WINDOW_TITLE_BYTES],
            presentation: None,
            opening: mochios_viewkit_gpu_protocol::window_motion::Opening::visible(),
            decoration_wait_started_at: None,
        }
    }
}

pub(crate) fn generate_window_token(windows: &[Window]) -> Result<u64, u32> {
    for _ in 0..16 {
        let Some(token) = getrandom_u64() else {
            return Err(errno_status(mochi_user_syscall::EIO));
        };
        if token != 0
            && windows
                .iter()
                .all(|window| !window.live || window.token != token)
        {
            return Ok(token);
        }
    }
    Err(errno_status(mochi_user_syscall::EAGAIN))
}

pub(crate) fn window_index_by_token(windows: &[Window], token: u64) -> Option<usize> {
    windows
        .iter()
        .position(|window| window.live && window.token == token)
}

pub(crate) fn window_index_by_id(windows: &[Window], id: WindowId) -> Option<usize> {
    windows
        .iter()
        .position(|window| window.live && window.id == id)
}

pub(crate) fn content_surface_index_for_window(
    surfaces: &[Surface],
    window: &Window,
) -> Option<usize> {
    surface_index_by_handle(surfaces, window.content)
}

pub(crate) fn decoration_surface_index_for_window(
    surfaces: &[Surface],
    window: &Window,
) -> Option<usize> {
    surface_index_by_handle(surfaces, window.decoration?)
}

pub(crate) fn send_window_metadata(window: &Window, surfaces: &[Surface], endpoint: u64) {
    if endpoint == 0 || !window.live {
        return;
    }
    let Some(content_index) = content_surface_index_for_window(surfaces, window) else {
        return;
    };
    let content = &surfaces[content_index];
    let (content_width, content_height) = configured_content_extent(content, window);
    if content_width == 0 || content_height == 0 {
        return;
    }
    let mut event = [0u8; 140];
    put_u32(&mut event, 0, DECOR_EVENT_WINDOW);
    put_u64(&mut event, 4, window.token);
    put_u32(&mut event, 12, content_width);
    put_u32(&mut event, 16, content_height);
    put_u32(&mut event, 20, u32::from(window.resizable));
    put_u32(&mut event, 24, window.state);
    put_u32(&mut event, 28, window.insets.left);
    put_u32(&mut event, 32, window.insets.top);
    put_u32(&mut event, 36, window.insets.right);
    put_u32(&mut event, 40, window.insets.bottom);
    let configured_title = &window.title[..usize::from(window.title_len)];
    let title = if configured_title.is_empty() {
        b"mochiOS window".as_slice()
    } else {
        configured_title
    };
    put_u32(&mut event, 44, title.len() as u32);
    event[48..48 + title.len()].copy_from_slice(title);
    put_u32(&mut event, 112, u32::from(window.integrated));
    put_u32(&mut event, 116, window.titlebar_height);
    put_u32(&mut event, 120, window.controls_width);
    put_u32(&mut event, 124, window.titlebar_background);
    put_u32(&mut event, 128, u32::from(window.titlebar_separator));
    put_u32(&mut event, 132, window.decoration_scale);
    put_u32(&mut event, 136, window.decoration_generation);
    let _ = platform::ipc::send(endpoint, &event);
}

pub(crate) fn send_window_configure(surface: &Surface, width: u32, height: u32) -> bool {
    if surface.event_endpoint == 0 || width == 0 || height == 0 {
        return false;
    }
    let mut event = [0u8; 24];
    put_u32(&mut event, 0, EVENT_CONFIGURE);
    put_i32(&mut event, 4, width as i32);
    put_i32(&mut event, 8, height as i32);
    put_u64(&mut event, 16, surface.token);
    platform::ipc::send(surface.event_endpoint, &event).is_ok()
}

pub(crate) fn notify_decorators(
    clients: &[Client],
    windows: &[Window],
    surfaces: &[Surface],
    window_index: usize,
) {
    let Some(window) = windows.get(window_index) else {
        return;
    };
    let Some(content_index) = content_surface_index_for_window(surfaces, window) else {
        return;
    };
    if surfaces[content_index].role != SurfaceRole::Toplevel {
        return;
    }
    let mut event = [0u8; 24];
    put_u32(&mut event, 0, crate::protocol::EVENT_WINDOW_DECORATION);
    put_u32(
        &mut event,
        4,
        if window.integrated && window.presentation.is_none() {
            window.titlebar_height
        } else {
            0
        },
    );
    put_u32(
        &mut event,
        8,
        if window.integrated && window.presentation.is_none() {
            window.controls_width
        } else {
            0
        },
    );
    put_u32(&mut event, 12, window.state);
    put_u64(&mut event, 16, surfaces[content_index].token);
    if surfaces[content_index].event_endpoint != 0 {
        let _ = platform::ipc::send(surfaces[content_index].event_endpoint, &event);
    }
    for client in clients
        .iter()
        .filter(|client| client.live && client.decoration_endpoint != 0)
    {
        send_window_metadata(window, surfaces, client.decoration_endpoint);
    }
}

pub(crate) fn reposition_window_surfaces(surfaces: &mut [Surface], window: &Window) {
    let Some(content_index) = content_surface_index_for_window(surfaces, window) else {
        return;
    };
    let content_x = surfaces[content_index].x;
    let content_y = surfaces[content_index].y;
    if let Some(decor_index) = decoration_surface_index_for_window(surfaces, window) {
        surfaces[decor_index].x = content_x.saturating_sub(window.insets.left as i32);
        surfaces[decor_index].y = content_y.saturating_sub(window.insets.top as i32);
        if window.integrated {
            let width = if window.configured_width == 0 {
                surface_extent(&surfaces[content_index]).0
            } else {
                window.configured_width
            };
            surfaces[decor_index].x =
                content_x.saturating_add(width.saturating_sub(window.controls_width) as i32);
        }
    }
}

pub(crate) fn point_inside_window_frame(
    surfaces: &[Surface],
    windows: &[Window],
    surface: &Surface,
    x: i32,
    y: i32,
) -> bool {
    let Some(window_index) = window_index_by_id(windows, surface.window) else {
        return true;
    };
    let window = &windows[window_index];
    if window.opening.opacity() == 0 {
        return false;
    }
    if window.decoration.is_none() {
        return true;
    }
    let Some(content_index) = content_surface_index_for_window(surfaces, window) else {
        return true;
    };
    let frame = window_frame_rect(&surfaces[content_index], window);
    rounded_rect_contains(frame, window.corner_radius(), x, y)
}

pub(crate) fn window_reveal_source_clip(mut viewport: Rect) -> Rect {
    let travel = (metrics::TITLE_BAR_HEIGHT * metrics::MAX_SCALE).div_ceil(metrics::SCALE_UNIT);
    viewport.y = viewport.y.saturating_sub(travel as i32);
    viewport.height = viewport.height.saturating_add(travel);
    viewport
}

pub(crate) fn configured_content_extent(content: &Surface, window: &Window) -> (u32, u32) {
    let (width, height) = surface_extent(content);
    (
        if window.configured_width == 0 { width } else { window.configured_width },
        if window.configured_height == 0 { height } else { window.configured_height },
    )
}

impl Window {
    pub(crate) fn place_desktop(&mut self, surface: &mut Surface, area: Rect) -> bool {
        if !self.resizable || self.presentation.is_some() || surface.protected_presentation
            || self.state != WINDOW_STATE_NORMAL || area.width < self.controls_width.max(120)
            || area.height < self.titlebar_height.max(60) || area.width > crate::state::MAX_DIMENSION
            || area.height > crate::state::MAX_DIMENSION { return false; }
        if !send_window_configure(surface, area.width, area.height) { return false; }
        self.configured_width = area.width;
        self.configured_height = area.height;
        surface.x = area.x;
        surface.y = area.y;
        true
    }

    pub(crate) fn fit_initial_frame(
        &mut self,
        content: &mut Surface,
        display_width: u32,
        display_height: u32,
    ) -> bool {
        if self.initial_placement_done
            || self.state != WINDOW_STATE_NORMAL
            || self.presentation.is_some()
            || content.protected_presentation
        {
            return false;
        }

        let insets = self.insets;
        let horizontal_insets = insets.left.saturating_add(insets.right);
        let vertical_insets = insets.top.saturating_add(insets.bottom);
        if display_width <= horizontal_insets || display_height <= vertical_insets {
            return false;
        }
        let original = window_frame_rect(content, self);
        // The decorator supplies physical pixels, including the reveal margin.
        // Leave at least one content pixel on unusually small displays.
        let top = self.status_inset.min(display_height - vertical_insets - 1);
        let fit = fit_initial_window_frame(original, display_width, display_height, top);
        let (width, height) = (fit.width - horizontal_insets, fit.height - vertical_insets);
        let resized = (width, height) != configured_content_extent(content, self);
        if resized {
            if !send_window_configure(content, width, height) {
                return false;
            }
            self.configured_width = width;
            self.configured_height = height;
        }
        content.x = fit.x.saturating_add(insets.left as i32);
        content.y = fit.y.saturating_add(insets.top as i32);
        self.initial_placement_done = true;
        resized
    }
}

fn fit_initial_window_frame(frame: Rect, display_width: u32, display_height: u32, top: u32) -> Rect {
    let width = frame.width.min(display_width);
    let height = frame.height.min(display_height - top);
    Rect {
        x: frame.x.clamp(0, (display_width - width) as i32),
        y: frame.y.clamp(top as i32, (display_height - height) as i32),
        width,
        height,
    }
}

pub(crate) fn window_frame_rect(content: &Surface, window: &Window) -> Rect {
    // Clip the last committed buffer to the current window geometry while the
    // application is still handling a resize. This also keeps input and the
    // decoration aligned with the compositor's current bounds.
    let (mut width, mut height) = configured_content_extent(content, window);
    if window.integrated {
        width = width.max(window.controls_width);
        height = height.max(window.titlebar_height);
    }
    Rect {
        x: content.x.saturating_sub(window.insets.left as i32),
        y: content.y.saturating_sub(window.insets.top as i32),
        width: width
            .saturating_add(window.insets.left)
            .saturating_add(window.insets.right),
        height: height
            .saturating_add(window.insets.top)
            .saturating_add(window.insets.bottom),
    }
}

/// Control targets of visible maximized windows, including the screen's top
/// and right edges. Panel reveal must not intercept these decoration targets.
pub(crate) fn maximized_controls_overlap(
    surfaces: &[Surface],
    windows: &[Window],
    area: Rect,
) -> bool {
    windows.iter().any(|window| {
        if !window.live
            || window.presentation.is_some()
            || window.state != crate::protocol::WINDOW_STATE_MAXIMIZED
        {
            return false;
        }
        let Some(index) = content_surface_index_for_window(surfaces, window) else {
            return false;
        };
        let content = &surfaces[index];
        if !content.live
            || !content.visible
            || content.role != SurfaceRole::Toplevel
            || window.decoration.is_none()
        {
            return false;
        }
        let frame = window_frame_rect(content, window);
        let width = frame.width.min(window.controls_width.saturating_add(
            metrics::physical_pixels(metrics::CONTROL_REVEAL_MARGIN, window.decoration_scale),
        ));
        let controls = Rect {
            x: frame
                .x
                .saturating_add(frame.width.saturating_sub(width) as i32),
            y: frame.y,
            width,
            height: if window.integrated {
                window.titlebar_height
            } else {
                window.insets.top
            }
            .min(frame.height),
        };
        controls.height > 0
            && i64::from(area.x) < i64::from(controls.x) + i64::from(controls.width)
            && i64::from(controls.x) < i64::from(area.x) + i64::from(area.width)
            && i64::from(area.y) < i64::from(controls.y) + i64::from(controls.height)
            && i64::from(controls.y) < i64::from(area.y) + i64::from(area.height)
    })
}

#[cfg(test)]
mod integrated_frame_tests {
    use super::*;

    #[test]
    fn initial_window_fit_preserves_cascade_until_the_frame_hits_an_edge() {
        let ordinary = Rect { x: 56, y: 72, width: 960, height: 540 };
        assert!(fit_initial_window_frame(ordinary, 1280, 800, 40) == ordinary);

        let near_bottom = Rect { y: 96, height: 740, ..ordinary };
        let fit = fit_initial_window_frame(near_bottom, 1280, 800, 40);
        assert_eq!((fit.x, fit.y, fit.width, fit.height), (56, 60, 960, 740));
    }

    #[test]
    fn initial_window_fit_clamps_the_outer_frame_including_the_titlebar() {
        let oversized = Rect { x: 32, y: 16, width: 1500, height: 792 };
        let fit = fit_initial_window_frame(oversized, 1280, 800, 40);
        assert_eq!((fit.x, fit.y, fit.width, fit.height), (0, 40, 1280, 760));
    }

    #[test]
    fn first_frame_clears_the_shell_at_each_decoration_scale() {
        for (status, caption) in [(62, 32), (93, 48), (124, 64), (62, 0)] {
            let mut window = Window::empty();
            window.status_inset = status;
            window.insets.top = caption;
            window.integrated = caption == 0;
            let mut content = Surface::empty();
            content.width = 600;
            content.height = 400;
            content.y = 48;
            assert!(!window.fit_initial_frame(&mut content, 1280, 744));
            assert_eq!(window_frame_rect(&content, &window).y, status as i32);
            assert_eq!(content.y, (status + caption) as i32);
            content.y = 12;
            window.fit_initial_frame(&mut content, 1280, 744);
            assert_eq!(content.y, 12);
        }
    }

    #[test]
    fn initial_window_fit_preserves_a_later_user_position_after_redecoration() {
        let mut window = Window::empty();
        window.insets.top = 32;
        let mut surface = Surface::empty();
        surface.width = 1040;
        surface.height = 700;
        surface.x = 270;
        surface.y = 120;
        window.fit_initial_frame(&mut surface, 1280, 800);
        assert_eq!((surface.x, surface.y), (240, 100));

        surface.y = 140;
        window.fit_initial_frame(&mut surface, 1280, 800);
        assert_eq!(surface.y, 140);
    }

    #[test]
    fn initial_window_fit_leaves_protected_presentations_untouched() {
        let mut window = Window::empty();
        let mut surface = Surface::empty();
        surface.protected_presentation = true;
        surface.width = 500;
        surface.height = 500;
        surface.x = -30;
        surface.y = 5;

        assert!(!window.fit_initial_frame(&mut surface, 1280, 800));
        assert_eq!((surface.x, surface.y), (-30, 5));
    }
    #[test]
    fn client_buffers_cannot_shrink_away_protected_controls() {
        let mut content = Surface::empty();
        content.width = 10;
        content.height = 10;
        let mut window = Window::empty();
        window.integrated = true;
        window.controls_width = 224;
        window.titlebar_height = 88;
        let frame = window_frame_rect(&content, &window);
        assert_eq!((frame.width, frame.height), (224, 88));
        window.configured_width = 640;
        window.configured_height = 480;
        let frame = window_frame_rect(&content, &window);
        assert_eq!((frame.width, frame.height), (640, 480));
    }
}

#[cfg(test)]
mod dpi_geometry_tests {
    use super::*;
    #[test]
    fn window_geometry_uses_the_same_scale_as_decoration() {
        for percent in [75, 100, 125, 150, 200] {
            let mut window=Window::empty();
            window.decoration_scale=metrics::SCALE_UNIT*percent/100;
            let scale=window.scale_factor();
            assert!((window.corner_radius()-WINDOW_CORNER_RADIUS*scale).abs()<0.0001);
            assert!(window.shadow_margin() as f32 >= 20.0*scale);
            window.state=crate::protocol::WINDOW_STATE_MAXIMIZED;
            assert_eq!(window.corner_radius(),0.0);
        }
    }
}

#[cfg(test)]
mod opening_tests {
    use super::*;
    use mochios_viewkit_gpu_protocol::window_motion::{OPEN_DURATION_MS, Opening};

    fn new_window() -> (Window, [Surface; 2]) {
        let mut window = Window::empty();
        window.live = true;
        window.id = WindowId(5);
        window.content = SurfaceHandle(10);
        window.decoration = Some(SurfaceHandle(11));
        window.opening = Opening::pending();
        let surface = |handle| {
            let mut surface = Surface::empty();
            surface.live = true;
            surface.visible = true;
            surface.window = window.id;
            surface.handle = handle;
            surface.token = handle.0;
            surface.width = 4;
            surface.height = 4;
            surface
        };
        let mut decoration = surface(SurfaceHandle(11));
        decoration.is_decoration = true;
        (window, [surface(SurfaceHandle(10)), decoration])
    }

    fn commit_frame(surface: &mut Surface) {
        surface.current_width = 4;
        surface.current_height = 4;
        surface.current_stride = 4;
        surface.current.resize(16, 0xffcc_cccc);
    }

    #[test]
    fn integrated_restore_keeps_the_maximized_frame_until_the_new_content_commits() {
        use crate::protocol::{WINDOW_STATE_MAXIMIZED, WINDOW_STATE_MINIMIZED};

        for minimize_during_restore in [false, true] {
            let (mut window, mut surfaces) = new_window();
            window.integrated = true;
            window.state = WINDOW_STATE_MAXIMIZED;
            window.configured_width = 1280;
            window.configured_height = 800;
            window.normal_x = 32;
            window.normal_y = 40;
            window.normal_width = 1040;
            window.normal_height = 732;
            window.pending_restore = true;
            let content = &mut surfaces[0];
            content.current_width = 1280;
            content.current_height = 800;
            assert!(!window.finish_restore_geometry(content));
            assert!(window_frame_rect(content, &window) == Rect::full(1280, 800));
            assert_eq!(window.state, WINDOW_STATE_MAXIMIZED);
            assert_eq!(window.decoration_generation, 0);

            if minimize_during_restore {
                window.minimize();
            }
            content.current_width = 1040;
            content.current_height = 732;
            assert!(window.finish_restore_geometry(content));
            assert_eq!(window.state == WINDOW_STATE_MINIMIZED, minimize_during_restore);
            window.restore_for_activation();
            assert_eq!(window.state, WINDOW_STATE_NORMAL);
            let frame = window_frame_rect(content, &window);
            assert_eq!((frame.x, frame.y, frame.width, frame.height), (32, 40, 1040, 732));
            assert_eq!(window.decoration_generation, 1);
            assert!(!window.finish_restore_geometry(content));
        }
    }

    #[test]
    fn restore_clips_an_old_maximized_buffer_to_the_current_frame() {
        let (mut window, mut surfaces) = new_window();
        surfaces[0].x = 30;
        surfaces[0].y = 72;
        surfaces[0].current_width = 1280;
        surfaces[0].current_height = 768;
        window.configured_width = 1040;
        window.configured_height = 700;
        window.insets.top = 32;
        window.opening = Opening::visible();
        let frame = window_frame_rect(&surfaces[0], &window);
        assert_eq!((frame.x, frame.y, frame.width, frame.height), (30, 40, 1040, 732));
        assert!(point_inside_window_frame(&surfaces, &[window], &surfaces[0], 1060, 300));
        assert!(!point_inside_window_frame(&surfaces, &[window], &surfaces[0], 1100, 300));
    }

    #[test]
    fn reactivation_retains_geometry_and_does_not_restart_first_opening() {
        for state in [WINDOW_STATE_NORMAL, crate::protocol::WINDOW_STATE_MAXIMIZED] {
            let (mut window, _) = new_window();
            window.state = state;
            window.opening = Opening::visible();
            window.minimize();
            window.minimize();
            assert_eq!(window.state, crate::protocol::WINDOW_STATE_MINIMIZED);
            window.restore_for_activation();
            assert_eq!(window.state, state);
            assert_eq!(window.opening.opacity(), 255);
        }
    }

    #[test]
    fn first_opening_waits_for_both_frames_in_either_commit_order() {
        for first in [0, 1] {
            let (mut window, mut surfaces) = new_window();
            assert_eq!(window.advance_opening(&surfaces, Some(10), true, true), (false, false));
            commit_frame(&mut surfaces[first]);
            let (_, wakeup) = window.advance_opening(&surfaces, Some(20), true, true);
            assert_eq!(wakeup, first == 0);
            window.advance_opening(&surfaces, Some(20 + OPEN_DURATION_MS), true, true);
            assert_eq!(window.opening.opacity(), 0);
            assert!(!point_inside_window_frame(&surfaces, &[window], &surfaces[0], 1, 1));

            commit_frame(&mut surfaces[1 - first]);
            let paired = 20 + OPEN_DURATION_MS * 2;
            window.advance_opening(&surfaces, Some(paired), true, true);
            assert_eq!(window.opening.opacity(), 0);
            assert_eq!(
                window.advance_opening(&surfaces, Some(paired + OPEN_DURATION_MS), true, true),
                (true, false),
            );
            assert_eq!(window.opening.opacity(), 255);
        }
    }

    #[test]
    fn fallback_is_bounded_and_measured_from_the_first_content_frame() {
        let (mut window, mut surfaces) = new_window();
        let first_frame = FIRST_DECORATION_FRAME_TIMEOUT_MS * 2;
        assert_eq!(window.advance_opening(&surfaces, Some(0), true, true), (false, false));
        commit_frame(&mut surfaces[0]);
        window.advance_opening(&surfaces, Some(first_frame), true, true);
        let deadline = first_frame + FIRST_DECORATION_FRAME_TIMEOUT_MS;
        window.advance_opening(&surfaces, Some(deadline - 1), true, true);
        assert_eq!(window.opening.opacity(), 0);
        window.advance_opening(&surfaces, Some(deadline), true, true);
        window.advance_opening(&surfaces, Some(deadline + OPEN_DURATION_MS), true, true);
        assert_eq!(window.opening.opacity(), 255);
    }

    #[test]
    fn a_missing_decorator_or_clock_never_blocks_a_committed_frame() {
        let (mut window, mut surfaces) = new_window();
        assert_eq!(window.advance_opening(&surfaces, None, true, true), (false, false));
        commit_frame(&mut surfaces[0]);
        window.advance_opening(&surfaces, Some(0), true, true);
        window.advance_opening(&surfaces, Some(1), true, false);
        window.advance_opening(&surfaces, Some(1 + OPEN_DURATION_MS), true, false);
        assert_eq!(window.opening.opacity(), 255);
        window.opening = Opening::pending();
        assert_eq!(window.advance_opening(&surfaces, None, true, true), (true, false));
        window.opening = Opening::pending();
        surfaces[0].protected_presentation = true;
        assert_eq!(window.advance_opening(&surfaces, Some(1), true, true), (true, false));
    }
}
