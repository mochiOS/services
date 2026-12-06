use alloc::vec;
use alloc::vec::Vec;

use crate::client::Client;
use crate::context_menu::ContextMenuBroker;
use crate::cursor::CursorImage;
use crate::fps_overlay::FpsOverlay;
use crate::input::{DeferredPress, PointerGrab, PointerSerial, SpotlightShortcut};
use crate::renderer::PresentFrame;
use crate::surface::Surface;
use crate::window::Window;

pub(crate) const MAX_SURFACES: usize = 16;
pub(crate) const MAX_WINDOWS: usize = 8;
pub(crate) const MAX_CLIENTS: usize = 16;
pub(crate) const MAX_MODAL_SESSIONS: usize = 16;
pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const MAX_SHARED_PAGES: usize = 262_144;
pub(crate) const MAX_SHARED_BYTES: usize = MAX_SHARED_PAGES * PAGE_SIZE;
pub(crate) const MAX_SHARED_PIXELS: usize = MAX_SHARED_BYTES / 4;
pub(crate) const MAX_DIMENSION: u32 = 16_384;

static mut TOKEN_RANDOM_BUF: [u8; 8] = [0; 8];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ModalSession {
    pub(crate) owner_process: u64,
    pub(crate) modal_process: u64,
}

pub(crate) fn getrandom_u64() -> Option<u64> {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(TOKEN_RANDOM_BUF).cast::<u8>(), 8)
    };
    let len = match mochi_user_syscall::call2(
        mochi_user_syscall::SyscallNumber::RandomFill,
        bytes.as_mut_ptr() as u64,
        bytes.len() as u64,
    ) {
        Ok(len) => len,
        Err(_) => return None,
    };
    if len == bytes.len() as u64 {
        Some(u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    } else {
        None
    }
}

pub(crate) struct CompositorState {
    pub(crate) clients: [Client; MAX_CLIENTS],
    pub(crate) next_client_id: u64,
    pub(crate) surfaces: Vec<Surface>,
    pub(crate) windows: [Window; MAX_WINDOWS],
    pub(crate) next_z: u32,
    pub(crate) next_window_index: u32,
    pub(crate) next_window_id: u64,
    pub(crate) next_pointer_serial: u64,
    pub(crate) pointer_serials: [PointerSerial; 32],
    pub(crate) pointer_x: i32,
    pub(crate) pointer_y: i32,
    pub(crate) panel_edge_tracking: bool,
    pub(crate) deferred_press: Option<(DeferredPress, mochi_user_platform::input::InputEvent)>,
    pub(crate) cursor_x: i32,
    pub(crate) cursor_y: i32,
    pub(crate) cursor_visible: bool,
    pub(crate) cursor_image: CursorImage,
    pub(crate) hardware_cursor: bool,
    pub(crate) pointer_focus: Option<usize>,
    pub(crate) pointer_grab: Option<PointerGrab>,
    pub(crate) touch_routes: crate::input::touch::TouchRoutes,
    pub(crate) keyboard_focus: Option<usize>,
    pub(crate) app_switcher_active: bool,
    pub(crate) spotlight_shortcut: SpotlightShortcut,
    pub(crate) modal_sessions: Vec<ModalSession>,
    pub(crate) present_frame: PresentFrame,
    pub(crate) boot_scene: Option<crate::boot_scene::BootScene>,
    pub(crate) fps_overlay: FpsOverlay,
    pub(crate) display_tid: u64,
    pub(crate) display_width: u32,
    pub(crate) display_height: u32,
    pub(crate) display_stride: u32,
    pub(crate) display_format: u32,
    pub(crate) input_subscribed: bool,
    pub(crate) renderer_caps: u32,
    pub(crate) context_menu: ContextMenuBroker,
    pub(crate) presentation: crate::presentation_native::Authority,
}

impl CompositorState {
    pub(crate) fn new(
        display_tid: u64,
        display_width: u32,
        display_height: u32,
        display_stride: u32,
        display_format: u32,
        input_subscribed: bool,
        renderer_caps: u32,
    ) -> Self {
        Self {
            clients: [Client::default(); MAX_CLIENTS],
            next_client_id: 0,
            surfaces: vec![Surface::empty(); MAX_SURFACES],
            windows: [Window::empty(); MAX_WINDOWS],
            next_z: 0,
            next_window_index: 0,
            next_window_id: 0,
            next_pointer_serial: 0,
            pointer_serials: [PointerSerial::default(); 32],
            pointer_x: (display_width / 2).min(display_width.saturating_sub(1)) as i32,
            pointer_y: (display_height / 2).min(display_height.saturating_sub(1)) as i32,
            panel_edge_tracking: false,
            deferred_press: None,
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: false,
            cursor_image: CursorImage::default(),
            hardware_cursor: false,
            pointer_focus: None,
            pointer_grab: None,
            touch_routes: crate::input::touch::TouchRoutes::default(),
            keyboard_focus: None,
            app_switcher_active: false,
            spotlight_shortcut: SpotlightShortcut::default(),
            modal_sessions: Vec::new(),
            present_frame: PresentFrame::default(),
            boot_scene: None,
            fps_overlay: FpsOverlay::default(),
            display_tid,
            display_width,
            display_height,
            display_stride,
            display_format,
            input_subscribed,
            renderer_caps,
            context_menu: ContextMenuBroker::default(),
            presentation: Default::default(),
        }
    }
}
