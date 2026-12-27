use alloc::vec::Vec;

use mochi_user_platform as platform;

use crate::client::{Client, ClientId};
use crate::decoration::{
    sender_has_overlay_compat_capability, sender_has_secure_overlay_capability,
};
use crate::geometry::{Point, PopupPlacement, Rect, merge_damage, validate_damage_rect};
use crate::input::{
    clear_focus_for_surface, raise_window, restore_keyboard_focus, update_keyboard_focus,
};
use crate::protocol::*;
use crate::received_buffer::ReceivedBuffer;
use crate::state::{MAX_DIMENSION, MAX_SHARED_BYTES, PAGE_SIZE, getrandom_u64};
use crate::window::{
    MAX_WINDOW_TITLE_BYTES, Window, WindowId, content_surface_index_for_window,
    decoration_surface_index_for_window, generate_window_token, notify_decorators,
    reposition_window_surfaces, send_window_configure, window_frame_rect, window_index_by_id,
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct SurfaceHandle(pub(crate) u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SurfaceRole {
    Toplevel,
    Popup,
    Background,
    Panel,
    SecureOverlay,
    SystemModal,
}

impl SurfaceRole {
    pub(crate) fn from_wire(value: u32) -> Result<Self, u32> {
        match value {
            ROLE_TOPLEVEL => Ok(Self::Toplevel),
            ROLE_POPUP => Ok(Self::Popup),
            ROLE_BACKGROUND => Ok(Self::Background),
            ROLE_PANEL => Ok(Self::Panel),
            ROLE_SECURE_OVERLAY => Ok(Self::SecureOverlay),
            ROLE_SYSTEM_MODAL => Ok(Self::SystemModal),
            _ => Err(errno_status(mochi_user_syscall::EINVAL)),
        }
    }

    pub(crate) fn general_client_rights(self) -> Result<SurfaceRights, u32> {
        match self {
            Self::Toplevel | Self::Popup => Ok(SurfaceRights::GENERAL_CLIENT),
            Self::Background | Self::Panel | Self::SecureOverlay | Self::SystemModal => {
                Err(errno_status(mochi_user_syscall::EACCES))
            }
        }
    }

    pub(crate) fn privileged_overlay_rights(self) -> Result<SurfaceRights, u32> {
        match self {
            Self::Panel => Ok(SurfaceRights {
                bits: SurfaceRights::GENERAL_CLIENT.bits | SurfaceRights::FOCUS_CONTROL.bits,
            }),
            Self::Background | Self::Toplevel | Self::Popup | Self::SystemModal => {
                Ok(SurfaceRights::GENERAL_CLIENT)
            }
            Self::SecureOverlay => Err(errno_status(mochi_user_syscall::EACCES)),
        }
    }

    pub(crate) const fn stack_layer(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Toplevel | Self::Popup => 1,
            Self::Panel => 2,
            Self::SystemModal => 3,
            Self::SecureOverlay => 4,
        }
    }
}

const fn takes_keyboard_focus_on_create(role: SurfaceRole) -> bool {
    matches!(
        role,
        SurfaceRole::Toplevel | SurfaceRole::SecureOverlay | SurfaceRole::SystemModal
    )
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SurfaceRights {
    bits: u32,
}

impl SurfaceRights {
    pub(crate) const ATTACH_BUFFER: Self = Self { bits: 1 << 0 };
    pub(crate) const DAMAGE: Self = Self { bits: 1 << 1 };
    pub(crate) const COMMIT: Self = Self { bits: 1 << 2 };
    pub(crate) const DESTROY: Self = Self { bits: 1 << 3 };
    #[allow(dead_code)]
    pub(crate) const SET_POSITION: Self = Self { bits: 1 << 4 };
    #[allow(dead_code)]
    pub(crate) const SET_Z_ORDER: Self = Self { bits: 1 << 5 };
    pub(crate) const FOCUS_CONTROL: Self = Self { bits: 1 << 6 };
    pub(crate) const GENERAL_CLIENT: Self = Self {
        bits: Self::ATTACH_BUFFER.bits | Self::DAMAGE.bits | Self::COMMIT.bits | Self::DESTROY.bits,
    };

    pub(crate) const fn contains(self, required: Self) -> bool {
        (self.bits & required.bits) == required.bits
    }
}

#[derive(Clone)]
pub(crate) struct SurfaceBuffer {
    _mapping: Option<ReceivedBuffer>,
    pub(crate) mapped_addr: u64,
    pub(crate) byte_len: usize,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride: u32,
    pub(crate) pixels: usize,
    pub(crate) format: u32,
}

#[derive(Clone, Default)]
pub(crate) struct GpuSurfaceState {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) atlas_width: u32,
    pub(crate) atlas_height: u32,
    pub(crate) vertices: Vec<u8>,
    pub(crate) atlas: Vec<u8>,
    pub(crate) generation: u64,
    pub(crate) atlas_generation: u64,
    pub(crate) atlas_dirty_y: u32,
    pub(crate) atlas_dirty_height: u32,
}

#[derive(Clone)]
pub(crate) struct Surface {
    pub(crate) dispatch: crate::window_management::Dispatch,
    pub(crate) input_regions: Vec<Rect>,
    pub(crate) text_input: bool,
    pub(crate) accessibility_focus:
        Option<mochios_viewkit_gpu_protocol::accessibility_focus::Packet>,
    pub(crate) deferred_input: Option<(
        ClientId,
        mochios_viewkit_gpu_protocol::window_management::DeferredInput,
    )>,
    pub(crate) live: bool,
    pub(crate) owner: ClientId,
    pub(crate) owner_process: u64,
    pub(crate) event_endpoint: u64,
    pub(crate) handle: SurfaceHandle,
    pub(crate) token: u64,
    pub(crate) role: SurfaceRole,
    pub(crate) protected_presentation: bool,
    pub(crate) rights: SurfaceRights,
    pub(crate) parent: Option<SurfaceHandle>,
    pub(crate) window: WindowId,
    pub(crate) is_decoration: bool,
    pub(crate) visible: bool,
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) pending_width: u32,
    pub(crate) pending_height: u32,
    pub(crate) pending_stride: u32,
    pub(crate) pending_format: u32,
    pub(crate) pending_len: usize,
    pub(crate) pending_bytes_received: usize,
    pub(crate) awaiting_buffer: bool,
    pub(crate) pending_damage: Option<Rect>,
    pub(crate) pending_buffer: Option<SurfaceBuffer>,
    pub(crate) staged_restore_caption: Option<SurfaceBuffer>,
    pub(crate) pending: Vec<u32>,
    pub(crate) current_width: u32,
    pub(crate) current_height: u32,
    pub(crate) current_stride: u32,
    pub(crate) current_format: u32,
    pub(crate) current_buffer: Option<SurfaceBuffer>,
    pub(crate) current: Vec<u32>,
    pub(crate) gpu: Option<GpuSurfaceState>,
    pub(crate) content_generation: u64,
    pub(crate) z: u32,
    pub(crate) panel_pointer_observed: std::cell::Cell<bool>,
    pub(crate) pointer_captured: std::cell::Cell<bool>,
    pub(crate) keyboard_capture: std::cell::Cell<Option<crate::keyboard_capture::Capture>>,
}

impl Surface {
    pub(crate) fn stack_layer(&self) -> u8 {
        if self.protected_presentation {
            SurfaceRole::SystemModal.stack_layer()
        } else {
            self.role.stack_layer()
        }
    }
    pub(crate) fn empty() -> Self {
        Self {
            dispatch: Default::default(),
            input_regions: Vec::new(),
            text_input: false,
            accessibility_focus: None,
            deferred_input: None,
            live: false,
            owner: ClientId(0),
            owner_process: 0,
            event_endpoint: 0,
            handle: SurfaceHandle(0),
            token: 0,
            role: SurfaceRole::Toplevel,
            protected_presentation: false,
            rights: SurfaceRights::default(),
            parent: None,
            window: WindowId(0),
            is_decoration: false,
            visible: true,
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            pending_width: 0,
            pending_height: 0,
            pending_stride: 0,
            pending_format: PIXEL_FORMAT_XRGB8888,
            pending_len: 0,
            pending_bytes_received: 0,
            awaiting_buffer: false,
            pending_damage: None,
            pending_buffer: None,
            staged_restore_caption: None,
            pending: Vec::new(),
            current_width: 0,
            current_height: 0,
            current_stride: 0,
            current_format: PIXEL_FORMAT_XRGB8888,
            current_buffer: None,
            current: Vec::new(),
            gpu: None,
            content_generation: 0,
            z: 0,
            panel_pointer_observed: std::cell::Cell::new(false),
            pointer_captured: std::cell::Cell::new(false),
            keyboard_capture: std::cell::Cell::new(None),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.dispatch = Default::default();
        self.text_input = false;
        self.deferred_input = None;
        self.keyboard_capture.set(None);
        self.panel_pointer_observed.set(false);
        self.pointer_captured.set(false);
        self.live = false;
        self.owner = ClientId(0);
        self.owner_process = 0;
        self.event_endpoint = 0;
        self.handle = SurfaceHandle(0);
        self.token = 0;
        self.role = SurfaceRole::Toplevel;
        self.rights = SurfaceRights::default();
        self.parent = None;
        self.window = WindowId(0);
        self.is_decoration = false;
        self.visible = true;
        self.x = 0;
        self.y = 0;
        self.width = 0;
        self.height = 0;
        self.pending_width = 0;
        self.pending_height = 0;
        self.pending_stride = 0;
        self.pending_format = PIXEL_FORMAT_XRGB8888;
        self.pending_len = 0;
        self.pending_bytes_received = 0;
        self.awaiting_buffer = false;
        self.pending_damage = None;
        self.pending_buffer = None;
        self.staged_restore_caption = None;
        self.pending.clear();
        self.current_width = 0;
        self.current_height = 0;
        self.current_stride = 0;
        self.current_format = PIXEL_FORMAT_XRGB8888;
        self.current_buffer = None;
        self.current.clear();
        self.gpu = None;
        self.content_generation = 0;
        self.z = 0;
    }

    fn stage_restore_caption(&mut self) {
        self.staged_restore_caption = self.pending_buffer.take();
        self.pending_width = 0;
        self.pending_height = 0;
        self.pending_stride = 0;
        self.pending_format = PIXEL_FORMAT_XRGB8888;
        self.pending_len = 0;
        self.pending_bytes_received = 0;
        self.pending_damage = None;
    }

    fn present_restored_caption(&mut self, buffer: SurfaceBuffer) {
        self.current_width = buffer.width;
        self.current_height = buffer.height;
        self.current_stride = buffer.stride;
        self.current_format = buffer.format;
        self.current_buffer = Some(buffer);
        self.current.clear();
        self.gpu = None;
        self.content_generation = self.content_generation.wrapping_add(1).max(1);
    }
}

fn finish_window_restore(
    surfaces: &mut [Surface],
    index: usize,
    window: &mut Window,
) -> Option<Rect> {
    if window.content != surfaces[index].handle || !window.pending_restore {
        return None;
    }
    let caption = if window.integrated {
        None
    } else {
        let caption = decoration_surface_index_for_window(surfaces, window)?;
        surfaces[caption].staged_restore_caption.as_ref()?;
        Some(caption)
    };
    let old_frame = window_frame_rect(&surfaces[index], window);
    if !window.finish_restore_geometry(&mut surfaces[index]) {
        return None;
    }
    if let Some(caption) = caption
        && let Some(buffer) = surfaces[caption].staged_restore_caption.take()
    {
        surfaces[caption].present_restored_caption(buffer);
    }
    reposition_window_surfaces(surfaces, window);
    Some(old_frame)
}

pub(crate) fn surface_index_for(
    surfaces: &[Surface],
    client: ClientId,
    handle: SurfaceHandle,
    required: SurfaceRights,
) -> Option<usize> {
    surfaces.iter().position(|surface| {
        surface.live
            && surface.owner == client
            && surface.handle == handle
            && surface.token == handle.0
            && surface.rights.contains(required)
    })
}

fn surface_index_for_child(surfaces: &[Surface], parent: SurfaceHandle) -> Option<usize> {
    surfaces
        .iter()
        .position(|surface| surface.live && surface.parent == Some(parent))
}

pub(crate) fn destroy_surface_tree(
    surfaces: &mut [Surface],
    windows: &mut [Window],
    index: usize,
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
) {
    let Some(handle) = surfaces
        .get(index)
        .filter(|surface| surface.live)
        .map(|s| s.handle)
    else {
        return;
    };
    while let Some(child) = surface_index_for_child(surfaces, handle) {
        destroy_surface_tree(surfaces, windows, child, pointer_focus, keyboard_focus);
    }
    crate::keyboard_capture::release(surfaces, keyboard_focus, index);
    let window_id = surfaces[index].window;
    if surfaces[index].is_decoration {
        if let Some(window_index) = window_index_by_id(windows, window_id) {
            windows[window_index].decoration = None;
            windows[window_index].decorator = ClientId(0);
            windows[window_index].decorator_endpoint = 0;
        }
    } else if let Some(window_index) = window_index_by_id(windows, window_id) {
        if let Some(decoration) = windows[window_index].decoration
            && let Some(decoration_index) = surface_index_by_handle(surfaces, decoration)
        {
            clear_focus_for_surface(surfaces, decoration_index, pointer_focus, keyboard_focus);
            surfaces[decoration_index].reset();
        }
        windows[window_index] = Window::empty();
    }
    clear_focus_for_surface(surfaces, index, pointer_focus, keyboard_focus);
    surfaces[index].reset();
}

pub(crate) fn generate_surface_token(surfaces: &[Surface]) -> Result<u64, u32> {
    for _ in 0..16 {
        let Some(token) = getrandom_u64() else {
            return Err(errno_status(mochi_user_syscall::EIO));
        };
        if token != 0
            && surfaces
                .iter()
                .all(|surface| !surface.live || surface.token != token)
        {
            return Ok(token);
        }
    }
    Err(errno_status(mochi_user_syscall::EAGAIN))
}

pub(crate) fn surface_index_by_handle(
    surfaces: &[Surface],
    handle: SurfaceHandle,
) -> Option<usize> {
    surfaces
        .iter()
        .position(|surface| surface.live && surface.handle == handle && surface.token == handle.0)
}

pub(crate) fn surface_extent(surface: &Surface) -> (u32, u32) {
    let width = if surface.current_width == 0 {
        surface.width
    } else {
        surface.current_width
    };
    let height = if surface.current_height == 0 {
        surface.height
    } else {
        surface.current_height
    };
    (width, height)
}

/// A popup cannot remain visible or interactive after its parent is hidden.
/// Bound the walk even if a malformed internal relationship contains a cycle.
pub(crate) fn surface_is_visible(surfaces: &[Surface], surface: &Surface) -> bool {
    let mut current = surface;
    for _ in 0..=surfaces.len() {
        if !current.live || !current.visible {
            return false;
        }
        let Some(parent) = current.parent else {
            return true;
        };
        let Some(index) = surface_index_by_handle(surfaces, parent) else {
            return false;
        };
        current = &surfaces[index];
    }
    false
}

fn resize_buffer(buffer: &mut Vec<u32>, width: u32, height: u32) -> bool {
    let Some(len) = (width as usize).checked_mul(height as usize) else {
        return false;
    };
    buffer.clear();
    if buffer.capacity() < len && buffer.try_reserve_exact(len - buffer.capacity()).is_err() {
        return false;
    }
    buffer.resize(len, 0);
    true
}

pub(crate) fn surface_has_current_pixels(surface: &Surface) -> bool {
    if surface.current_width == 0 || surface.current_height == 0 {
        return false;
    }
    if surface.current_format == PIXEL_FORMAT_GPU_SCENE {
        return surface.gpu.as_ref().is_some_and(|gpu| {
            gpu.width == surface.current_width
                && gpu.height == surface.current_height
                && !gpu.vertices.is_empty()
                && !gpu.atlas.is_empty()
        });
    }
    if matches!(surface.role, SurfaceRole::Background | SurfaceRole::Panel) {
        let Some(surface_len) =
            (surface.current_width as usize).checked_mul(surface.current_height as usize)
        else {
            return false;
        };
        return surface.current.len() >= surface_len;
    }
    if let Some(buffer) = &surface.current_buffer {
        return buffer.width == surface.current_width
            && buffer.height == surface.current_height
            && buffer.stride >= buffer.width
            && buffer.byte_len >= buffer.pixels.saturating_mul(4);
    }
    let Some(surface_len) =
        (surface.current_width as usize).checked_mul(surface.current_height as usize)
    else {
        return false;
    };
    surface.current.len() >= surface_len
}

fn update_gpu_surface_state(
    current: Option<GpuSurfaceState>,
    buffer: &SurfaceBuffer,
    damage: Rect,
) -> Result<GpuSurfaceState, u32> {
    let source =
        unsafe { core::slice::from_raw_parts(buffer.mapped_addr as *const u8, buffer.byte_len) };
    let (scene, _) = mochios_viewkit_gpu_protocol::decode_prefix(source)
        .map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    if scene.width != buffer.width || scene.height != buffer.height {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    if scene.atlas_width != mochios_viewkit_gpu_protocol::ATLAS_WIDTH
        || scene.atlas_height != mochios_viewkit_gpu_protocol::ATLAS_HEIGHT
    {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    let atlas_len = usize::try_from(scene.atlas_width)
        .ok()
        .and_then(|width| {
            usize::try_from(scene.atlas_height)
                .ok()
                .and_then(|height| width.checked_mul(height))
        })
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let mut gpu = current.unwrap_or_default();
    let atlas_reallocated = gpu.atlas_width != scene.atlas_width
        || gpu.atlas_height != scene.atlas_height
        || gpu.atlas.len() != atlas_len;
    if atlas_reallocated {
        gpu.atlas.clear();
        gpu.atlas
            .try_reserve_exact(atlas_len)
            .map_err(|_| errno_status(mochi_user_syscall::ENOMEM))?;
        gpu.atlas.resize(atlas_len, 0);
    }
    let row_bytes = usize::try_from(scene.atlas_width)
        .ok()
        .and_then(|width| width.checked_mul(4))
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let atlas_offset = usize::try_from(scene.atlas_data_y)
        .ok()
        .and_then(|y| y.checked_mul(row_bytes))
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let atlas_end = atlas_offset
        .checked_add(scene.atlas.len())
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let Some(destination) = gpu.atlas.get_mut(atlas_offset..atlas_end) else {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    };
    destination.copy_from_slice(scene.atlas);
    let mut vertices = Vec::new();
    if gpu.width == scene.width && gpu.height == scene.height {
        crate::gpu_compositor::merge_surface_vertices(
            &gpu.vertices,
            scene.vertices,
            scene.width,
            scene.height,
            damage,
            &mut vertices,
        )
        .ok_or_else(|| errno_status(mochi_user_syscall::ENOMEM))?;
    } else {
        vertices
            .try_reserve_exact(scene.vertices.len())
            .map_err(|_| errno_status(mochi_user_syscall::ENOMEM))?;
        vertices.extend_from_slice(scene.vertices);
    }
    gpu.vertices = vertices;
    gpu.width = scene.width;
    gpu.height = scene.height;
    gpu.atlas_width = scene.atlas_width;
    gpu.atlas_height = scene.atlas_height;
    gpu.generation = gpu.generation.wrapping_add(1).max(1);
    if atlas_reallocated || !scene.atlas.is_empty() {
        gpu.atlas_generation = gpu.atlas_generation.wrapping_add(1).max(1);
        if atlas_reallocated {
            gpu.atlas_dirty_y = 0;
            gpu.atlas_dirty_height = scene.atlas_height;
        } else {
            gpu.atlas_dirty_y = scene.atlas_data_y;
            gpu.atlas_dirty_height = scene.atlas_data_height;
        }
    }
    Ok(gpu)
}

pub(crate) fn read_current_pixel(surface: &Surface, sx: usize, sy: usize) -> Option<u32> {
    if surface.current_format == PIXEL_FORMAT_GPU_SCENE {
        return read_gpu_scene_pixel(surface, sx, sy);
    }
    if matches!(surface.role, SurfaceRole::Background | SurfaceRole::Panel) {
        let width = usize::try_from(surface.current_width).ok()?;
        let index = sy.checked_mul(width)?.checked_add(sx)?;
        return surface.current.get(index).copied();
    }
    if let Some(buffer) = &surface.current_buffer {
        let stride = usize::try_from(buffer.stride).ok()?;
        let src = sy.checked_mul(stride)?.checked_add(sx)?;
        let byte_offset = src.checked_mul(4)?;
        if byte_offset.checked_add(4)? > buffer.byte_len {
            return None;
        }
        let ptr = (buffer.mapped_addr as *const u8).wrapping_add(byte_offset);
        let bytes = unsafe { core::slice::from_raw_parts(ptr, 4) };
        return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    let src = sy
        .checked_mul(surface.current_stride as usize)?
        .checked_add(sx)?;
    surface.current.get(src).copied()
}

// Color sampling is separate from alpha-only input testing and runs only on
// sparse shell queries. Stop once front-to-back accumulation becomes opaque.
pub(crate) fn read_background_pixel(surface: &Surface, sx: usize, sy: usize) -> Option<u32> {
    if surface.current_format != PIXEL_FORMAT_GPU_SCENE {
        return read_current_pixel(surface, sx, sy);
    }
    let gpu = surface.gpu.as_ref()?;
    if sx >= gpu.width as usize || sy >= gpu.height as usize {
        return None;
    }
    let x = sx as f32 / gpu.width as f32 * 2.0 - 1.0;
    let y = sy as f32 / gpu.height as f32 * 2.0 - 1.0;
    let stride = mochios_viewkit_gpu_protocol::VERTEX_STRIDE;
    let mut result = [0.0f32; 4];
    for triangle in gpu.vertices.rchunks_exact(stride * 3) {
        let bytes = [
            &triangle[..stride],
            &triangle[stride..stride * 2],
            &triangle[stride * 2..],
        ];
        let vertices = [
            decode_gpu_hit_vertex(bytes[0])?,
            decode_gpu_hit_vertex(bytes[1])?,
            decode_gpu_hit_vertex(bytes[2])?,
        ];
        let Some(weights) = barycentric_weights(x, y, vertices[0], vertices[1], vertices[2]) else {
            continue;
        };
        blend_gpu_sample(gpu, bytes, weights, &mut result)?;
        if result[3] >= 0.999 {
            break;
        }
    }
    let channel = |index: usize| (result[index] * 255.0).round().clamp(0.0, 255.0) as u32;
    Some((channel(3) << 24) | (channel(0) << 16) | (channel(1) << 8) | channel(2))
}

fn blend_gpu_sample(
    gpu: &GpuSurfaceState,
    bytes: [&[u8]; 3],
    weights: [f32; 3],
    pixel: &mut [f32; 4],
) -> Option<()> {
    let interpolate = |offset| -> Option<f32> {
        Some(
            read_f32(bytes[0], offset)? * weights[0]
                + read_f32(bytes[1], offset)? * weights[1]
                + read_f32(bytes[2], offset)? * weights[2],
        )
    };
    let tx = ((interpolate(12)?.clamp(0.0, 1.0) * gpu.atlas_width as f32) as usize)
        .min(gpu.atlas_width.saturating_sub(1) as usize);
    let ty = ((interpolate(16)?.clamp(0.0, 1.0) * gpu.atlas_height as f32) as usize)
        .min(gpu.atlas_height.saturating_sub(1) as usize);
    let offset = (ty.checked_mul(gpu.atlas_width as usize)?.checked_add(tx)?).checked_mul(4)?;
    let texel = gpu.atlas.get(offset..offset + 4)?;
    let remaining = 1.0 - pixel[3];
    for (index, texel_index) in [2, 1, 0, 3].into_iter().enumerate() {
        pixel[index] += f32::from(texel[texel_index]) / 255.0
            * interpolate(20 + index * 4)?.clamp(0.0, 1.0)
            * remaining;
    }
    Some(())
}

fn preview_rgba(pixel: [f32; 4]) -> [u8; 4] {
    let channel = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u8;
    let alpha = pixel[3];
    if alpha <= 0.0 {
        return [0; 4];
    }
    [
        channel(pixel[0] / alpha),
        channel(pixel[1] / alpha),
        channel(pixel[2] / alpha),
        channel(alpha),
    ]
}

/// Samples only the committed content, at the requested thumbnail size.
pub(crate) fn render_window_preview(
    surface: &Surface,
    width: usize,
    height: usize,
    output: &mut [u8],
) -> Option<()> {
    if width == 0 || height == 0 || width.checked_mul(height)?.checked_mul(4)? != output.len() {
        return None;
    }
    let (source_width, source_height) = (
        surface.current_width as usize,
        surface.current_height as usize,
    );
    if source_width == 0 || source_height == 0 {
        return None;
    }
    if surface.current_format != PIXEL_FORMAT_GPU_SCENE {
        let opaque = surface.current_format == PIXEL_FORMAT_XRGB8888;
        for (index, destination) in output.chunks_exact_mut(4).enumerate() {
            let x = (2 * (index % width) + 1) * source_width / (2 * width);
            let y = (2 * (index / width) + 1) * source_height / (2 * height);
            let [b, g, r, a] = read_current_pixel(surface, x, y)?.to_le_bytes();
            let alpha = if opaque { 1.0 } else { f32::from(a) / 255.0 };
            destination.copy_from_slice(&preview_rgba([
                f32::from(r) / 255.0,
                f32::from(g) / 255.0,
                f32::from(b) / 255.0,
                alpha,
            ]));
        }
        return Some(());
    }

    let gpu = surface.gpu.as_ref()?;
    let mut samples = alloc::vec![[0.0; 4]; width * height];
    let stride = mochios_viewkit_gpu_protocol::VERTEX_STRIDE;
    let pixel_range = |values: [f32; 3], side: usize| {
        let min = values.into_iter().fold(f32::INFINITY, f32::min);
        let max = values.into_iter().fold(f32::NEG_INFINITY, f32::max);
        let lower = (((min + 1.0) * side as f32 * 0.5).floor() as usize).min(side);
        let upper = (((max + 1.0) * side as f32 * 0.5).ceil() as usize).min(side);
        lower..upper
    };
    // Bound synchronous rendering work for complex or overlapping scenes.
    let mut budget: usize = 2_000_000;
    let mut uncovered = samples.len();
    for triangle in gpu.vertices.rchunks_exact(stride * 3) {
        let bytes = [
            &triangle[..stride],
            &triangle[stride..2 * stride],
            &triangle[2 * stride..],
        ];
        let a = decode_gpu_hit_vertex(bytes[0])?;
        let b = decode_gpu_hit_vertex(bytes[1])?;
        let c = decode_gpu_hit_vertex(bytes[2])?;
        let xs = pixel_range([a.x, b.x, c.x], width);
        let ys = pixel_range([a.y, b.y, c.y], height);
        budget = budget.checked_sub(xs.len() * ys.len())?;
        for y in ys {
            let point_y = (y as f32 + 0.5) / height as f32 * 2.0 - 1.0;
            for x in xs.clone() {
                let pixel = &mut samples[y * width + x];
                if pixel[3] >= 0.999 {
                    continue;
                }
                let point_x = (x as f32 + 0.5) / width as f32 * 2.0 - 1.0;
                if let Some(weights) = barycentric_weights(point_x, point_y, a, b, c) {
                    blend_gpu_sample(gpu, bytes, weights, pixel)?;
                    if pixel[3] >= 0.999 {
                        uncovered -= 1;
                    }
                }
            }
        }
        if uncovered == 0 {
            break;
        }
    }
    for (sample, destination) in samples.into_iter().zip(output.chunks_exact_mut(4)) {
        destination.copy_from_slice(&preview_rgba(sample));
    }
    Some(())
}

fn read_gpu_scene_pixel(surface: &Surface, sx: usize, sy: usize) -> Option<u32> {
    let gpu = surface.gpu.as_ref()?;
    if sx >= gpu.width as usize || sy >= gpu.height as usize {
        return None;
    }
    let point_x = sx as f32 / gpu.width as f32 * 2.0 - 1.0;
    let point_y = sy as f32 / gpu.height as f32 * 2.0 - 1.0;
    let mut alpha = 0.0f32;
    for triangle in gpu
        .vertices
        .chunks_exact(mochios_viewkit_gpu_protocol::VERTEX_STRIDE * 3)
    {
        let first =
            decode_gpu_hit_vertex(&triangle[0..mochios_viewkit_gpu_protocol::VERTEX_STRIDE])?;
        let second = decode_gpu_hit_vertex(
            &triangle[mochios_viewkit_gpu_protocol::VERTEX_STRIDE
                ..mochios_viewkit_gpu_protocol::VERTEX_STRIDE * 2],
        )?;
        let third = decode_gpu_hit_vertex(
            &triangle[mochios_viewkit_gpu_protocol::VERTEX_STRIDE * 2
                ..mochios_viewkit_gpu_protocol::VERTEX_STRIDE * 3],
        )?;
        let Some(weights) = barycentric_weights(point_x, point_y, first, second, third) else {
            continue;
        };
        let interpolate = |a: f32, b: f32, c: f32| a * weights[0] + b * weights[1] + c * weights[2];
        let u = interpolate(first.u, second.u, third.u).clamp(0.0, 1.0);
        let v = interpolate(first.v, second.v, third.v).clamp(0.0, 1.0);
        let vertex_alpha = interpolate(first.alpha, second.alpha, third.alpha).clamp(0.0, 1.0);
        let atlas_x = (u * gpu.atlas_width as f32)
            .floor()
            .min(gpu.atlas_width.saturating_sub(1) as f32) as usize;
        let atlas_y = (v * gpu.atlas_height as f32)
            .floor()
            .min(gpu.atlas_height.saturating_sub(1) as f32) as usize;
        let atlas_alpha = gpu
            .atlas
            .get(
                atlas_y
                    .checked_mul(gpu.atlas_width as usize)?
                    .checked_add(atlas_x)?
                    .checked_mul(4)?
                    .checked_add(3)?,
            )
            .copied()? as f32
            / 255.0;
        let source_alpha = vertex_alpha * atlas_alpha;
        alpha = source_alpha + alpha * (1.0 - source_alpha);
        // Source-over cannot make an opaque pixel transparent again.
        // Pointer hit testing needs only alpha, not the final RGB value.
        if alpha >= 1.0 {
            return Some(0xff00_0000);
        }
    }
    Some(((alpha * 255.0).round() as u32) << 24)
}

#[derive(Clone, Copy)]
struct GpuHitVertex {
    x: f32,
    y: f32,
    u: f32,
    v: f32,
    alpha: f32,
}

fn decode_gpu_hit_vertex(bytes: &[u8]) -> Option<GpuHitVertex> {
    Some(GpuHitVertex {
        x: read_f32(bytes, 0)?,
        y: read_f32(bytes, 4)?,
        u: read_f32(bytes, 12)?,
        v: read_f32(bytes, 16)?,
        alpha: read_f32(bytes, 32)?,
    })
}

fn read_f32(bytes: &[u8], offset: usize) -> Option<f32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    let value = f32::from_bits(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    value.is_finite().then_some(value)
}

fn barycentric_weights(
    x: f32,
    y: f32,
    first: GpuHitVertex,
    second: GpuHitVertex,
    third: GpuHitVertex,
) -> Option<[f32; 3]> {
    let denominator =
        (second.y - third.y) * (first.x - third.x) + (third.x - second.x) * (first.y - third.y);
    if denominator.abs() <= f32::EPSILON {
        return None;
    }
    let first_weight =
        ((second.y - third.y) * (x - third.x) + (third.x - second.x) * (y - third.y)) / denominator;
    let second_weight =
        ((third.y - first.y) * (x - third.x) + (first.x - third.x) * (y - third.y)) / denominator;
    let third_weight = 1.0 - first_weight - second_weight;
    const EDGE_TOLERANCE: f32 = -0.0001;
    (first_weight >= EDGE_TOLERANCE
        && second_weight >= EDGE_TOLERANCE
        && third_weight >= EDGE_TOLERANCE)
        .then_some([first_weight, second_weight, third_weight])
}

#[cfg(test)]
mod gpu_hit_tests {
    use super::*;

    #[test]
    fn window_preview_uses_committed_pixel_alpha_and_order() {
        let mut surface = Surface::empty();
        surface.current_width = 2;
        surface.current_height = 1;
        surface.current_stride = 2;
        surface.current = vec![0x00_25_50_75, 0x00_19_28_37];
        let mut output = [0; 8];
        assert_eq!(render_window_preview(&surface, 2, 1, &mut output), Some(()));
        assert_eq!(output, [0x25, 0x50, 0x75, 255, 0x19, 0x28, 0x37, 255]);
        surface.current_format = PIXEL_FORMAT_ARGB8888_PREMULTIPLIED;
        surface.current = vec![0x80_40_20_00, 0];
        assert_eq!(render_window_preview(&surface, 2, 1, &mut output), Some(()));
        assert_eq!(output, [128, 64, 0, 128, 0, 0, 0, 0]);
    }

    #[test]
    fn every_composited_role_accepts_gpu_scenes() {
        for role in [
            SurfaceRole::Toplevel,
            SurfaceRole::Popup,
            SurfaceRole::Background,
            SurfaceRole::Panel,
            SurfaceRole::SecureOverlay,
            SurfaceRole::SystemModal,
        ] {
            assert!(surface_role_accepts_format(role, PIXEL_FORMAT_GPU_SCENE));
        }
    }

    fn push_vertex(vertices: &mut Vec<u8>, x: f32, y: f32, u: f32, v: f32, alpha: f32) {
        for value in [x, y, 0.0, u, v, 1.0, 1.0, 1.0, alpha] {
            vertices.extend_from_slice(&value.to_bits().to_le_bytes());
        }
    }

    fn scene_surface(alpha: f32) -> Surface {
        let mut vertices = Vec::new();
        for (x, y) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0)] {
            push_vertex(&mut vertices, x, y, 0.25, 0.25, alpha);
        }
        let mut surface = Surface::empty();
        surface.current_format = PIXEL_FORMAT_GPU_SCENE;
        surface.current_width = 100;
        surface.current_height = 100;
        surface.gpu = Some(GpuSurfaceState {
            width: 100,
            height: 100,
            atlas_width: 1,
            atlas_height: 1,
            vertices,
            atlas: vec![255, 255, 255, 255],
            generation: 1,
            atlas_generation: 1,
            atlas_dirty_y: 0,
            atlas_dirty_height: 1,
        });
        surface
    }

    #[test]
    fn window_preview_samples_gpu_surface_at_reduced_size() {
        let surface = scene_surface(1.0);
        let mut output = [0; 16];
        assert_eq!(render_window_preview(&surface, 2, 2, &mut output), Some(()));
        assert_eq!(&output[..4], &[255; 4]);
        assert_eq!(&output[12..], &[0; 4]);
    }

    #[test]
    fn background_sampling_reads_gpu_rgb_and_front_to_back_premultiplied_alpha() {
        let mut surface = scene_surface(1.0);
        let gpu = surface.gpu.as_mut().unwrap();
        gpu.atlas = vec![20, 30, 200, 255];
        assert_eq!(read_background_pixel(&surface, 10, 10), Some(0xffc81e14));
        let gpu = surface.gpu.as_mut().unwrap();
        for vertex in gpu
            .vertices
            .chunks_exact_mut(mochios_viewkit_gpu_protocol::VERTEX_STRIDE)
        {
            for offset in [20, 24, 28, 32] {
                vertex[offset..offset + 4].copy_from_slice(&0.5f32.to_le_bytes());
            }
        }
        assert_eq!(read_background_pixel(&surface, 10, 10), Some(0x80640f0a));
        let gpu = surface.gpu.as_mut().unwrap();
        let mut front = gpu.vertices.clone();
        for vertex in front.chunks_exact_mut(mochios_viewkit_gpu_protocol::VERTEX_STRIDE) {
            for offset in [20, 24, 28] {
                vertex[offset..offset + 4].copy_from_slice(&0.0f32.to_le_bytes());
            }
            vertex[32..36].copy_from_slice(&1.0f32.to_le_bytes());
        }
        gpu.vertices.extend(front);
        assert_eq!(read_background_pixel(&surface, 10, 10), Some(0xff000000));
    }

    #[test]
    fn gpu_scene_hit_test_observes_vertex_alpha() {
        assert_eq!(
            read_current_pixel(&scene_surface(1.0), 10, 10),
            Some(0xff00_0000)
        );
        assert_eq!(read_current_pixel(&scene_surface(0.0), 10, 10), Some(0));
    }

    #[test]
    fn gpu_scene_hit_test_rejects_points_outside_geometry() {
        assert_eq!(read_current_pixel(&scene_surface(1.0), 90, 90), Some(0));
    }

    #[test]
    fn opaque_hit_stays_opaque_under_translucent_layers() {
        let mut surface = scene_surface(1.0);
        let overlay = scene_surface(0.25);
        let gpu = surface.gpu.as_mut().unwrap();
        for _ in 0..100 {
            gpu.vertices
                .extend_from_slice(&overlay.gpu.as_ref().unwrap().vertices);
        }
        assert_eq!(read_current_pixel(&surface, 10, 10), Some(0xff00_0000));
        assert_eq!(read_current_pixel(&surface, 90, 90), Some(0));
    }
}

fn copy_surface_buffer(buffer: &SurfaceBuffer) -> Result<Vec<u32>, u32> {
    let mut pixels = Vec::new();
    if !resize_buffer(&mut pixels, buffer.width, buffer.height) {
        return Err(errno_status(mochi_user_syscall::ENOMEM));
    }
    let stride =
        usize::try_from(buffer.stride).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let width =
        usize::try_from(buffer.width).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let height =
        usize::try_from(buffer.height).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let row_bytes = stride
        .checked_mul(4)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let needed = row_bytes
        .checked_mul(height)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    if buffer.byte_len < needed {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    let source =
        unsafe { core::slice::from_raw_parts(buffer.mapped_addr as *const u8, buffer.byte_len) };
    for y in 0..height {
        let src_row = y
            .checked_mul(stride)
            .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
        let dst_row = y
            .checked_mul(width)
            .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
        for x in 0..width {
            let src = src_row
                .checked_add(x)
                .and_then(|offset| offset.checked_mul(4))
                .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
            let Some(pixel) = read_pixel(source, src) else {
                return Err(errno_status(mochi_user_syscall::EINVAL));
            };
            let dst = dst_row
                .checked_add(x)
                .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
            let Some(slot) = pixels.get_mut(dst) else {
                return Err(errno_status(mochi_user_syscall::EINVAL));
            };
            *slot = pixel;
        }
    }
    Ok(pixels)
}

fn copy_surface_buffer_rect(
    buffer: &SurfaceBuffer,
    rect: Rect,
    destination: &mut [u32],
    destination_width: u32,
    destination_height: u32,
) -> Result<(), u32> {
    let rect = validate_damage_rect(rect, destination_width, destination_height)?;
    if buffer.width != destination_width || buffer.height != destination_height {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    let stride =
        usize::try_from(buffer.stride).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let width =
        usize::try_from(destination_width).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let height = usize::try_from(destination_height)
        .map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let row_bytes = stride
        .checked_mul(4)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let needed = row_bytes
        .checked_mul(height)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    if buffer.byte_len < needed || destination.len() < width.saturating_mul(height) {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    let source =
        unsafe { core::slice::from_raw_parts(buffer.mapped_addr as *const u8, buffer.byte_len) };
    let left = rect.x as usize;
    let top = rect.y as usize;
    let right = left.saturating_add(rect.width as usize);
    let bottom = top.saturating_add(rect.height as usize);
    for y in top..bottom {
        let src_row = y
            .checked_mul(stride)
            .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
        let dst_row = y
            .checked_mul(width)
            .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
        for x in left..right {
            let src = src_row
                .checked_add(x)
                .and_then(|offset| offset.checked_mul(4))
                .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
            let Some(pixel) = read_pixel(source, src) else {
                return Err(errno_status(mochi_user_syscall::EINVAL));
            };
            let dst = dst_row
                .checked_add(x)
                .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
            let Some(slot) = destination.get_mut(dst) else {
                return Err(errno_status(mochi_user_syscall::EINVAL));
            };
            *slot = pixel;
        }
    }
    Ok(())
}

pub(crate) fn shared_page_count(byte_len: usize) -> Option<usize> {
    byte_len
        .checked_add(PAGE_SIZE - 1)
        .map(|len| len / PAGE_SIZE)
}

fn validate_buffer_layout(
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
    expected_width: u32,
    expected_height: u32,
) -> Result<(usize, usize, usize), u32> {
    if !matches!(
        format,
        PIXEL_FORMAT_XRGB8888 | PIXEL_FORMAT_ARGB8888_PREMULTIPLIED | PIXEL_FORMAT_GPU_SCENE
    ) || width == 0
        || height == 0
        || stride < width
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || width != expected_width
        || height != expected_height
    {
        return Err(errno_status(mochi_user_syscall::EINVAL));
    }
    let row_pixels =
        usize::try_from(stride).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let row_bytes = row_pixels
        .checked_mul(4)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let height_usize =
        usize::try_from(height).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let needed_bytes = row_bytes
        .checked_mul(height_usize)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    let width_usize =
        usize::try_from(width).map_err(|_| errno_status(mochi_user_syscall::EINVAL))?;
    let pixels = width_usize
        .checked_mul(height_usize)
        .ok_or_else(|| errno_status(crate::protocol::SIZE_LIMIT))?;
    Ok((row_bytes, needed_bytes, pixels))
}

fn surface_role_accepts_format(role: SurfaceRole, format: u32) -> bool {
    match format {
        PIXEL_FORMAT_XRGB8888 => true,
        PIXEL_FORMAT_ARGB8888_PREMULTIPLIED => {
            matches!(role, SurfaceRole::Panel | SurfaceRole::SecureOverlay)
        }
        PIXEL_FORMAT_GPU_SCENE => matches!(
            role,
            SurfaceRole::Toplevel
                | SurfaceRole::Popup
                | SurfaceRole::Background
                | SurfaceRole::Panel
                | SurfaceRole::SecureOverlay
                | SurfaceRole::SystemModal
        ),
        _ => false,
    }
}

pub(crate) fn send_frame_done(surface: &Surface) {
    if surface.event_endpoint == 0 || surface.is_decoration {
        return;
    }
    let mut event = [0u8; 24];
    put_u32(&mut event, 0, EVENT_FRAME_DONE);
    put_u64(&mut event, 16, surface.token);
    let _ = platform::ipc::send(surface.event_endpoint, &event);
}

pub(crate) fn handle_shared_buffer(
    surfaces: &mut [Surface],
    client: ClientId,
    mapped_addr: u64,
    total: u64,
    mapping: Option<ReceivedBuffer>,
) -> bool {
    if mapping
        .as_ref()
        .is_none_or(|view| view.view() != (mapped_addr, total))
    {
        return false;
    }
    let Some(index) = surfaces
        .iter()
        .position(|surface| surface.live && surface.owner == client && surface.awaiting_buffer)
    else {
        return false;
    };
    let surface = &mut surfaces[index];
    let width = surface.pending_width;
    let height = surface.pending_height;
    let stride = surface.pending_stride;
    if width == 0 || height == 0 || stride < width {
        surface.awaiting_buffer = false;
        return true;
    }
    let Ok((_row_bytes, needed_bytes, pixels)) = validate_buffer_layout(
        width,
        height,
        stride,
        surface.pending_format,
        surface.width,
        surface.height,
    ) else {
        surface.awaiting_buffer = false;
        return true;
    };
    let Ok(total) = usize::try_from(total) else {
        surface.awaiting_buffer = false;
        return true;
    };
    if total == 0 || total > MAX_SHARED_BYTES || total < needed_bytes {
        surface.awaiting_buffer = false;
        return true;
    }
    if mapped_addr == 0 {
        surface.awaiting_buffer = false;
        return true;
    }
    surface.pending.clear();
    surface.pending_buffer = Some(SurfaceBuffer {
        _mapping: mapping,
        mapped_addr,
        byte_len: needed_bytes,
        width,
        height,
        stride,
        pixels,
        format: surface.pending_format,
    });
    surface.pending_bytes_received = needed_bytes;
    surface.pending_len = pixels;
    surface.pending_damage = Some(Rect::full(width, height));
    surface.awaiting_buffer = false;
    true
}

pub(crate) fn handle_request(
    clients: &mut [Client],
    surfaces: &mut [Surface],
    windows: &mut [Window],
    next_z: &mut u32,
    next_window_index: &mut u32,
    next_window_id: &mut u64,
    pointer_focus: &mut Option<usize>,
    keyboard_focus: &mut Option<usize>,
    client: ClientId,
    sender: u64,
    request: &[u8],
    needs_present: &mut bool,
    present_damage: &mut Option<Rect>,
) -> [u8; 16] {
    let mut reply = [0u8; 16];
    let Some(opcode) = read_u32(request, 0) else {
        put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
        return reply;
    };
    match opcode {
        OP_CREATE_SURFACE => {
            let role_raw = read_u32(request, 4).unwrap_or(0);
            let role = match SurfaceRole::from_wire(role_raw) {
                Ok(role) => role,
                Err(status) => {
                    put_u32(&mut reply, 0, status);
                    return reply;
                }
            };
            let rights = if role == SurfaceRole::SecureOverlay {
                if sender_has_secure_overlay_capability(sender) {
                    SurfaceRights::GENERAL_CLIENT
                } else {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                    return reply;
                }
            } else if sender_has_overlay_compat_capability(sender) {
                match role.privileged_overlay_rights() {
                    Ok(rights) => rights,
                    Err(status) => {
                        put_u32(&mut reply, 0, status);
                        return reply;
                    }
                }
            } else {
                match role.general_client_rights() {
                    Ok(rights) => rights,
                    Err(status) => {
                        put_u32(&mut reply, 0, status);
                        return reply;
                    }
                }
            };
            let width = read_u32(request, 8).unwrap_or(0);
            let height = read_u32(request, 12).unwrap_or(0);
            let event_endpoint = read_u64(request, 16).unwrap_or(0);
            if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let (parent, placement) = if role == SurfaceRole::Popup {
                let Some(parent_token) = read_u64(request, 24) else {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                    return reply;
                };
                let parent_handle = SurfaceHandle(parent_token);
                let Some(parent_index) =
                    surface_index_for(surfaces, client, parent_handle, SurfaceRights::COMMIT)
                else {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                    return reply;
                };
                let parent_role = surfaces[parent_index].role;
                if !matches!(parent_role, SurfaceRole::Toplevel | SurfaceRole::Popup) {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                    return reply;
                }
                let placement = PopupPlacement {
                    anchor_rect: Rect {
                        x: read_u32(request, 32).unwrap_or(0) as i32,
                        y: read_u32(request, 36).unwrap_or(0) as i32,
                        width: read_u32(request, 40).unwrap_or(1),
                        height: read_u32(request, 44).unwrap_or(1),
                    },
                    offset: Point {
                        x: read_u32(request, 48).unwrap_or(0) as i32,
                        y: read_u32(request, 52).unwrap_or(0) as i32,
                    },
                };
                if validate_damage_rect(
                    placement.anchor_rect,
                    surfaces[parent_index].width,
                    surfaces[parent_index].height,
                )
                .is_err()
                {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                    return reply;
                }
                (Some(parent_handle), placement)
            } else {
                (None, PopupPlacement::default())
            };
            let Some(index) = surfaces.iter().position(|s| !s.live) else {
                put_u32(&mut reply, 0, STATUS_CAPACITY_EXCEEDED);
                return reply;
            };
            let z = if role == SurfaceRole::Background {
                0
            } else {
                *next_z = next_z.wrapping_add(1);
                *next_z
            };
            let token = match generate_surface_token(surfaces) {
                Ok(token) => token,
                Err(status) => {
                    put_u32(&mut reply, 0, status);
                    return reply;
                }
            };
            let handle = SurfaceHandle(token);
            let (window_id, window_token, window_slot) = if role == SurfaceRole::Toplevel {
                let Some(slot) = windows.iter().position(|window| !window.live) else {
                    put_u32(&mut reply, 0, STATUS_CAPACITY_EXCEEDED);
                    return reply;
                };
                *next_window_id = next_window_id.wrapping_add(1).max(1);
                let window_token = match generate_window_token(windows) {
                    Ok(token) => token,
                    Err(status) => {
                        put_u32(&mut reply, 0, status);
                        return reply;
                    }
                };
                (WindowId(*next_window_id), window_token, Some(slot))
            } else {
                (WindowId(0), 0, None)
            };
            let (x, y) = if let Some(parent_handle) = parent {
                let Some(parent_index) = surfaces
                    .iter()
                    .position(|surface| surface.live && surface.handle == parent_handle)
                else {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                    return reply;
                };
                (
                    surfaces[parent_index]
                        .x
                        .saturating_add(placement.anchor_rect.x)
                        .saturating_add(placement.offset.x),
                    surfaces[parent_index]
                        .y
                        .saturating_add(placement.anchor_rect.y)
                        .saturating_add(placement.offset.y),
                )
            } else if matches!(role, SurfaceRole::SecureOverlay | SurfaceRole::SystemModal) {
                surfaces
                    .iter()
                    .find(|surface| surface.live && surface.role == SurfaceRole::Background)
                    .map(|background| {
                        (
                            background.width.saturating_sub(width).saturating_div(2) as i32,
                            background.height.saturating_sub(height).saturating_div(2) as i32,
                        )
                    })
                    .unwrap_or((0, 0))
            } else if matches!(role, SurfaceRole::Background | SurfaceRole::Panel) {
                (0, 0)
            } else {
                let cascade = *next_window_index % 8;
                *next_window_index = next_window_index.wrapping_add(1);
                (
                    32i32.saturating_add((cascade as i32).saturating_mul(24)),
                    48i32.saturating_add((cascade as i32).saturating_mul(24)),
                )
            };
            surfaces[index].reset();
            surfaces[index].live = true;
            surfaces[index].owner = client;
            surfaces[index].owner_process =
                platform::ipc::endpoint_owner_process(event_endpoint).unwrap_or(0);
            surfaces[index].event_endpoint = event_endpoint;
            surfaces[index].handle = handle;
            surfaces[index].token = token;
            surfaces[index].role = role;
            surfaces[index].rights = rights;
            surfaces[index].parent = parent;
            surfaces[index].window = window_id;
            surfaces[index].is_decoration = false;
            surfaces[index].visible = true;
            surfaces[index].x = x;
            surfaces[index].y = y;
            surfaces[index].width = width;
            surfaces[index].height = height;
            surfaces[index].z = z;
            if let Some(slot) = window_slot {
                windows[slot] = Window::empty();
                windows[slot].live = true;
                windows[slot].opening =
                    mochios_viewkit_gpu_protocol::window_motion::Opening::pending();
                windows[slot].id = window_id;
                windows[slot].token = window_token;
                windows[slot].content = handle;
                windows[slot].resizable = true;
            }
            if takes_keyboard_focus_on_create(role) {
                update_keyboard_focus(surfaces, keyboard_focus, Some(index));
            }
            put_u32(&mut reply, 0, 0);
            reply[4..12].copy_from_slice(&token.to_le_bytes());
        }
        OP_ATTACH_BUFFER => {
            let token = read_u64(request, 4).unwrap_or(0);
            let width = read_u32(request, 12).unwrap_or(0);
            let height = read_u32(request, 16).unwrap_or(0);
            let stride = read_u32(request, 20).unwrap_or(0);
            let format = read_u32(request, 24).unwrap_or(0);
            let handle = SurfaceHandle(token);
            let Some(index) =
                surface_index_for(surfaces, client, handle, SurfaceRights::ATTACH_BUFFER)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            let attach_reject_reason = if !surface_role_accepts_format(surfaces[index].role, format)
            {
                Some(1)
            } else if width == 0 {
                Some(2)
            } else if height == 0 {
                Some(3)
            } else if stride < width {
                Some(4)
            } else if width > MAX_DIMENSION || height > MAX_DIMENSION {
                Some(5)
            } else {
                None
            };
            if let Some(reason) = attach_reject_reason {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                put_u32(&mut reply, 4, reason);
                put_u32(&mut reply, 8, height);
                put_u32(&mut reply, 12, height);
                return reply;
            }
            let (row_bytes, needed, pixels) =
                match validate_buffer_layout(width, height, stride, format, width, height) {
                    Ok(layout) => layout,
                    Err(status) => {
                        put_u32(&mut reply, 0, status);
                        return reply;
                    }
                };
            if request.len() == 28 {
                let surface = &mut surfaces[index];
                surface.width = width;
                surface.height = height;
                surface.pending_width = width;
                surface.pending_height = height;
                surface.pending_stride = stride;
                surface.pending_format = format;
                surface.pending_len = pixels;
                surface.pending_bytes_received = 0;
                surface.pending.clear();
                surface.pending_buffer = None;
                surface.pending_damage = Some(Rect::full(width, height));
                // An explicit shared attach announces new backing even when
                // geometry is unchanged. Ordinary damage/commit already reuse
                // the current view without issuing another attach request.
                surface.awaiting_buffer = true;
            } else {
                if needed > MAX_SHARED_BYTES {
                    put_u32(&mut reply, 0, errno_status(crate::protocol::SIZE_LIMIT));
                    return reply;
                }
                if request.len() < 28 + needed {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                    return reply;
                }
                let mut pending = Vec::new();
                if !resize_buffer(&mut pending, width, height) {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::ENOMEM));
                    return reply;
                }
                for y in 0..height as usize {
                    let Some(src_row) = y.checked_mul(row_bytes) else {
                        put_u32(&mut reply, 0, errno_status(crate::protocol::SIZE_LIMIT));
                        return reply;
                    };
                    let Some(dst_row) = y.checked_mul(width as usize) else {
                        put_u32(&mut reply, 0, errno_status(crate::protocol::SIZE_LIMIT));
                        return reply;
                    };
                    for x in 0..width as usize {
                        let Some(src) = src_row
                            .checked_add(x.saturating_mul(4))
                            .and_then(|offset| offset.checked_add(28))
                        else {
                            put_u32(&mut reply, 0, errno_status(crate::protocol::SIZE_LIMIT));
                            return reply;
                        };
                        let Some(pixel) = read_pixel(request, src) else {
                            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                            return reply;
                        };
                        let Some(dst) = dst_row.checked_add(x) else {
                            put_u32(&mut reply, 0, errno_status(crate::protocol::SIZE_LIMIT));
                            return reply;
                        };
                        let Some(slot) = pending.get_mut(dst) else {
                            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                            return reply;
                        };
                        *slot = pixel;
                    }
                }
                let surface = &mut surfaces[index];
                surface.width = width;
                surface.height = height;
                surface.pending = pending;
                surface.pending_width = width;
                surface.pending_height = height;
                surface.pending_stride = stride;
                surface.pending_format = format;
                surface.pending_len = pixels;
                surface.pending_bytes_received = needed;
                surface.pending_buffer = None;
                surface.pending_damage = Some(Rect::full(width, height));
                surface.awaiting_buffer = false;
            }
            put_u32(&mut reply, 0, 0);
        }
        OP_DAMAGE => {
            let token = read_u64(request, 4).unwrap_or(0);
            let handle = SurfaceHandle(token);
            let Some(index) = surface_index_for(surfaces, client, handle, SurfaceRights::DAMAGE)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            let damage = if request.len() >= 28 {
                let rect = Rect {
                    x: read_u32(request, 12).unwrap_or(0) as i32,
                    y: read_u32(request, 16).unwrap_or(0) as i32,
                    width: read_u32(request, 20).unwrap_or(0),
                    height: read_u32(request, 24).unwrap_or(0),
                };
                match validate_damage_rect(rect, surfaces[index].width, surfaces[index].height) {
                    Ok(rect) => Some(rect),
                    Err(status) => {
                        put_u32(&mut reply, 0, status);
                        return reply;
                    }
                }
            } else {
                Some(Rect::full(surfaces[index].width, surfaces[index].height))
            };
            if surfaces[index].pending_width == 0 {
                if let Some(buffer) = surfaces[index].current_buffer.clone() {
                    let surface = &mut surfaces[index];
                    surface.pending_width = buffer.width;
                    surface.pending_height = buffer.height;
                    surface.pending_stride = buffer.stride;
                    surface.pending_format = buffer.format;
                    surface.pending_len = buffer.pixels;
                    surface.pending_bytes_received = buffer.byte_len;
                    surface.pending_buffer = Some(buffer);
                    surface.awaiting_buffer = false;
                }
            }
            surfaces[index].pending_damage = damage;
            put_u32(&mut reply, 0, 0);
        }
        OP_COMMIT => {
            let token = read_u64(request, 4).unwrap_or(0);
            let handle = SurfaceHandle(token);
            let Some(index) = surface_index_for(surfaces, client, handle, SurfaceRights::COMMIT)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            let (
                pending_width,
                pending_height,
                pending_len,
                pending_stride,
                pending_format,
                awaiting_buffer,
            ) = {
                let surface = &surfaces[index];
                (
                    surface.pending_width,
                    surface.pending_height,
                    surface.pending_len,
                    surface.pending_stride,
                    surface.pending_format,
                    surface.awaiting_buffer,
                )
            };
            let pending_damage = surfaces[index]
                .pending_damage
                .unwrap_or(Rect::full(pending_width, pending_height));
            let old_bounds = (surfaces[index].current_width != pending_width
                || surfaces[index].current_height != pending_height)
                .then(|| Rect {
                    x: surfaces[index].x,
                    y: surfaces[index].y,
                    width: surfaces[index].current_width,
                    height: surfaces[index].current_height,
                });
            if awaiting_buffer || pending_width == 0 || pending_len == 0 {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let Some(needed) = (pending_width as usize).checked_mul(pending_height as usize) else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            };
            if pending_stride < pending_width {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            if surfaces[index].pending_buffer.is_none() && surfaces[index].pending.len() < needed {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            if surfaces[index].is_decoration
                && let Some(window_index) = window_index_by_id(windows, surfaces[index].window)
            {
                let window = &windows[window_index];
                if window.pending_restore
                    && !window.integrated
                    && window.decoration == Some(handle)
                    && pending_width == window.normal_width
                    && pending_height == window.titlebar_height
                    && pending_format == PIXEL_FORMAT_XRGB8888
                    && surfaces[index].pending_buffer.is_some()
                {
                    if surfaces[index].staged_restore_caption.is_none() {
                        let configured = content_surface_index_for_window(surfaces, window)
                            .is_some_and(|content| {
                                send_window_configure(
                                    &surfaces[content],
                                    window.normal_width,
                                    window.normal_height,
                                )
                            });
                        if !configured {
                            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EAGAIN));
                            return reply;
                        }
                    }
                    surfaces[index].stage_restore_caption();
                    return reply;
                }
            }
            {
                let surface = &mut surfaces[index];
                if pending_format == PIXEL_FORMAT_GPU_SCENE {
                    let Some(buffer) = surface.pending_buffer.as_ref().cloned() else {
                        put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                        return reply;
                    };
                    let gpu =
                        match update_gpu_surface_state(surface.gpu.take(), &buffer, pending_damage)
                        {
                            Ok(gpu) => gpu,
                            Err(status) => {
                                put_u32(&mut reply, 0, status);
                                return reply;
                            }
                        };
                    surface.gpu = Some(gpu);
                    surface.current_buffer = surface.pending_buffer.take();
                    surface.current.clear();
                    surface.current_stride = pending_stride;
                } else if matches!(surface.role, SurfaceRole::Background | SurfaceRole::Panel) {
                    if let Some(buffer) = surface.pending_buffer.take() {
                        let can_patch_current = surface.current_width == pending_width
                            && surface.current_height == pending_height
                            && surface.current_stride == pending_width
                            && surface.current.len() >= needed;
                        if can_patch_current {
                            if let Err(status) = copy_surface_buffer_rect(
                                &buffer,
                                pending_damage,
                                &mut surface.current,
                                pending_width,
                                pending_height,
                            ) {
                                put_u32(&mut reply, 0, status);
                                return reply;
                            }
                            surface.current_buffer = Some(buffer);
                        } else {
                            match copy_surface_buffer(&buffer) {
                                Ok(pixels) => {
                                    surface.current = pixels;
                                    surface.current_buffer = Some(buffer);
                                }
                                Err(status) => {
                                    put_u32(&mut reply, 0, status);
                                    return reply;
                                }
                            }
                        }
                    } else {
                        surface.current_buffer = None;
                        core::mem::swap(&mut surface.current, &mut surface.pending);
                    }
                    surface.current_stride = pending_width;
                } else {
                    surface.current_buffer = surface.pending_buffer.take();
                    if surface.current_buffer.is_some() {
                        surface.current.clear();
                    } else {
                        core::mem::swap(&mut surface.current, &mut surface.pending);
                    }
                    surface.current_stride = pending_stride;
                }
                surface.current_width = pending_width;
                surface.current_height = pending_height;
                surface.current_format = pending_format;
                if pending_format != PIXEL_FORMAT_GPU_SCENE {
                    surface.gpu = None;
                }
                surface.content_generation = surface.content_generation.wrapping_add(1).max(1);
                surface.pending_width = 0;
                surface.pending_height = 0;
                surface.pending_stride = 0;
                surface.pending_format = PIXEL_FORMAT_XRGB8888;
                surface.pending_len = 0;
                surface.pending_bytes_received = 0;
                surface.pending_damage = None;
                surface.pending_buffer = None;
                surface.awaiting_buffer = false;
            }
            if !surfaces[index].is_decoration {
                let window_id = surfaces[index].window;
                if let Some(window_index) = window_index_by_id(windows, window_id) {
                    let window = &mut windows[window_index];
                    let restore_damage = finish_window_restore(surfaces, index, window);
                    if let Some(old_frame) = restore_damage {
                        *present_damage = merge_damage(*present_damage, old_frame);
                        *present_damage = merge_damage(
                            *present_damage,
                            window_frame_rect(&surfaces[index], window),
                        );
                    }
                    if restore_damage.is_some() || !window.metadata_sent || old_bounds.is_some() {
                        window.metadata_sent = true;
                        notify_decorators(clients, windows, surfaces, window_index);
                    }
                }
            }
            *needs_present = true;
            let screen_damage = Rect {
                x: surfaces[index].x.saturating_add(pending_damage.x),
                y: surfaces[index].y.saturating_add(pending_damage.y),
                width: pending_damage.width,
                height: pending_damage.height,
            };
            *present_damage = merge_damage(*present_damage, screen_damage);
            if let Some(old_bounds) = old_bounds {
                *present_damage = merge_damage(*present_damage, old_bounds);
            }
            put_u32(&mut reply, 0, 0);
        }
        OP_SET_POSITION => {
            put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
        }
        OP_SET_INPUT_REGIONS => {
            let token = read_u64(request, 4).unwrap_or(0);
            let count = read_u32(request, 12).unwrap_or(u32::MAX) as usize;
            if count > 32 || request.len() != 16 + count * 16 {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let Some(index) = surface_index_for(
                surfaces,
                client,
                SurfaceHandle(token),
                SurfaceRights::COMMIT,
            ) else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            let mut regions = Vec::with_capacity(count);
            for i in 0..count {
                let offset = 16 + i * 16;
                let region = Rect {
                    x: read_u32(request, offset).unwrap() as i32,
                    y: read_u32(request, offset + 4).unwrap() as i32,
                    width: read_u32(request, offset + 8).unwrap(),
                    height: read_u32(request, offset + 12).unwrap(),
                };
                if region.width == 0
                    || region.height == 0
                    || region.width > MAX_DIMENSION
                    || region.height > MAX_DIMENSION
                {
                    put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                    return reply;
                }
                regions.push(region);
            }
            surfaces[index].input_regions = regions;
            put_u32(&mut reply, 0, 0);
        }
        OP_SET_TITLE => {
            let token = read_u64(request, 4).unwrap_or(0);
            let title_len = read_u32(request, 12).unwrap_or(u32::MAX) as usize;
            if title_len > MAX_WINDOW_TITLE_BYTES || request.len() != 16 + title_len {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let handle = SurfaceHandle(token);
            let Some(surface_index) =
                surface_index_for(surfaces, client, handle, SurfaceRights::COMMIT)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            if surfaces[surface_index].role != SurfaceRole::Toplevel
                || core::str::from_utf8(&request[16..]).is_err()
            {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let Some(window_index) = window_index_by_id(windows, surfaces[surface_index].window)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            };
            windows[window_index].title.fill(0);
            windows[window_index].title[..title_len].copy_from_slice(&request[16..]);
            windows[window_index].title_len = title_len as u8;
            if windows[window_index].metadata_sent {
                notify_decorators(clients, windows, surfaces, window_index);
            }
            put_u32(&mut reply, 0, 0);
        }
        OP_ACTIVATE_SURFACE => {
            let token = read_u64(request, 4).unwrap_or(0);
            let handle = SurfaceHandle(token);
            let Some(index) = surface_index_for(surfaces, client, handle, SurfaceRights::COMMIT)
            else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
                return reply;
            };
            if surfaces[index].role != SurfaceRole::Toplevel {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
                return reply;
            }
            let window = surfaces[index].window;
            if let Some(window_index) = window_index_by_id(windows, window) {
                windows[window_index].restore_for_activation();
                if let Some(content) =
                    content_surface_index_for_window(surfaces, &windows[window_index])
                {
                    surfaces[content].visible = true;
                }
                if let Some(decoration) =
                    decoration_surface_index_for_window(surfaces, &windows[window_index])
                {
                    surfaces[decoration].visible = windows[window_index].presentation.is_none();
                }
                raise_window(surfaces, windows, next_z, window);
                update_keyboard_focus(surfaces, keyboard_focus, Some(index));
                *needs_present = true;
                put_u32(&mut reply, 0, 0);
            } else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL));
            }
        }
        OP_DESTROY_SURFACE => {
            let token = read_u64(request, 4).unwrap_or(0);
            let handle = SurfaceHandle(token);
            if let Some(index) = surface_index_for(surfaces, client, handle, SurfaceRights::DESTROY)
            {
                destroy_surface_tree(surfaces, windows, index, pointer_focus, keyboard_focus);
                restore_keyboard_focus(surfaces, keyboard_focus);
                *needs_present = true;
                put_u32(&mut reply, 0, 0);
            } else {
                put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EACCES));
            }
        }
        _ => put_u32(&mut reply, 0, errno_status(mochi_user_syscall::EINVAL)),
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_chrome_and_body_switch_to_restored_bounds_in_one_commit() {
        let mut surfaces = [Surface::empty(), Surface::empty()];
        let mut window = Window::empty();
        window.state = WINDOW_STATE_MAXIMIZED;
        window.content = SurfaceHandle(1);
        window.decoration = Some(SurfaceHandle(2));
        window.configured_width = 1280;
        window.configured_height = 768;
        window.insets.top = 32;
        window.normal_x = 32;
        window.normal_y = 72;
        window.normal_width = 1040;
        window.normal_height = 700;
        window.pending_restore = true;

        for (surface, handle) in surfaces.iter_mut().zip(1..=2) {
            surface.live = true;
            surface.handle = SurfaceHandle(handle);
            surface.token = handle;
            surface.current_width = 1280;
        }
        surfaces[0].y = 32;
        surfaces[0].current_height = 768;
        surfaces[1].is_decoration = true;
        surfaces[1].current_height = 32;
        surfaces[1].pending_buffer = Some(SurfaceBuffer {
            _mapping: None,
            mapped_addr: 0,
            byte_len: 1040 * 32 * 4,
            width: 1040,
            height: 32,
            stride: 1040,
            pixels: 1040 * 32,
            format: PIXEL_FORMAT_XRGB8888,
        });
        surfaces[1].stage_restore_caption();
        assert!(finish_window_restore(&mut surfaces, 0, &mut window).is_none());
        assert_eq!(surfaces[1].current_width, 1280);
        assert_eq!(window.state, WINDOW_STATE_MAXIMIZED);

        surfaces[0].current_width = 1040;
        surfaces[0].current_height = 700;
        assert!(
            finish_window_restore(&mut surfaces, 0, &mut window) == Some(Rect::full(1280, 800))
        );
        assert_eq!(window.state, WINDOW_STATE_NORMAL);
        assert_eq!(window.decoration_generation, 1);
        assert_eq!((surfaces[0].x, surfaces[0].y), (32, 72));
        assert_eq!(
            (surfaces[1].x, surfaces[1].y, surfaces[1].current_width),
            (32, 40, 1040)
        );
        assert!(surfaces[1].staged_restore_caption.is_none());
    }

    #[test]
    fn input_regions_require_surface_ownership_and_commit_rights_and_validate_atomically() {
        let mut surface = Surface::empty();
        surface.live = true;
        surface.owner = ClientId(1);
        surface.handle = SurfaceHandle(42);
        surface.token = 42;
        surface.rights = SurfaceRights::COMMIT;
        let mut request = Vec::new();
        request.extend_from_slice(&OP_SET_INPUT_REGIONS.to_le_bytes());
        request.extend_from_slice(&42u64.to_le_bytes());
        request.extend_from_slice(&1u32.to_le_bytes());
        for value in [1000u32, 0, 280, 44] {
            request.extend_from_slice(&value.to_le_bytes());
        }
        let call = |surface: &mut Surface, client, request: &[u8]| {
            handle_request(
                &mut [],
                core::slice::from_mut(surface),
                &mut [],
                &mut 0,
                &mut 0,
                &mut 0,
                &mut None,
                &mut None,
                client,
                0,
                request,
                &mut false,
                &mut None,
            )
        };
        assert_eq!(
            read_u32(&call(&mut surface, ClientId(2), &request), 0),
            Some(errno_status(mochi_user_syscall::EACCES))
        );
        assert!(surface.input_regions.is_empty());
        surface.rights = SurfaceRights::default();
        assert_eq!(
            read_u32(&call(&mut surface, ClientId(1), &request), 0),
            Some(errno_status(mochi_user_syscall::EACCES))
        );
        surface.rights = SurfaceRights::COMMIT;
        assert_eq!(
            read_u32(&call(&mut surface, ClientId(1), &request), 0),
            Some(0)
        );
        assert_eq!(surface.input_regions.len(), 1);
        put_u32(&mut request, 24, 0);
        assert_ne!(
            read_u32(&call(&mut surface, ClientId(1), &request), 0),
            Some(0)
        );
        assert_eq!(surface.input_regions[0].width, 280);
        request.truncate(16);
        put_u32(&mut request, 12, 33);
        assert_ne!(
            read_u32(&call(&mut surface, ClientId(1), &request), 0),
            Some(0)
        );
        put_u32(&mut request, 12, 0);
        assert_eq!(
            read_u32(&call(&mut surface, ClientId(1), &request), 0),
            Some(0)
        );
        assert!(surface.input_regions.is_empty());
    }

    #[test]
    fn new_toplevel_windows_take_keyboard_focus() {
        assert!(takes_keyboard_focus_on_create(SurfaceRole::Toplevel));
        assert!(takes_keyboard_focus_on_create(SurfaceRole::SecureOverlay));
        assert!(takes_keyboard_focus_on_create(SurfaceRole::SystemModal));
        assert!(!takes_keyboard_focus_on_create(SurfaceRole::Popup));
        assert!(!takes_keyboard_focus_on_create(SurfaceRole::Panel));
        assert!(!takes_keyboard_focus_on_create(SurfaceRole::Background));
    }

    #[test]
    fn protected_windows_use_a_temporary_layer_without_changing_their_role() {
        let mut surface = Surface::empty();
        assert_eq!(surface.stack_layer(), SurfaceRole::Toplevel.stack_layer());
        surface.protected_presentation = true;
        assert!(surface.stack_layer() > SurfaceRole::Panel.stack_layer());
        assert!(surface.stack_layer() < SurfaceRole::SecureOverlay.stack_layer());
        assert!(surface.role == SurfaceRole::Toplevel);
        surface.protected_presentation = false;
        assert_eq!(surface.stack_layer(), SurfaceRole::Toplevel.stack_layer());
    }

    #[test]
    fn system_modals_stack_above_shell_panels_but_below_secure_overlays() {
        assert!(SurfaceRole::SystemModal.stack_layer() > SurfaceRole::Panel.stack_layer());
        assert!(SurfaceRole::SystemModal.stack_layer() < SurfaceRole::SecureOverlay.stack_layer());
    }

    #[test]
    fn popup_visibility_follows_its_parent_without_losing_its_own_state() {
        let mut surfaces = [Surface::empty(), Surface::empty()];
        for (index, surface) in surfaces.iter_mut().enumerate() {
            surface.live = true;
            surface.handle = SurfaceHandle(index as u64 + 1);
            surface.token = surface.handle.0;
        }
        surfaces[1].parent = Some(surfaces[0].handle);
        assert!(surface_is_visible(&surfaces, &surfaces[1]));
        surfaces[0].visible = false;
        assert!(!surface_is_visible(&surfaces, &surfaces[1]));
        assert!(surfaces[1].visible);
        surfaces[0].visible = true;
        assert!(surface_is_visible(&surfaces, &surfaces[1]));
        surfaces[0].parent = Some(surfaces[1].handle);
        assert!(!surface_is_visible(&surfaces, &surfaces[1]));
    }
}
