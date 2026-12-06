use mochi_user_platform::input::{InputEvent, TouchPhase};
use mochios_viewkit_gpu_protocol::window_management::{ContactPhase, TouchContact};

use crate::geometry::Rect;
use crate::state::CompositorState;
use crate::surface::{SurfaceHandle, surface_is_visible};

use super::{
    hit_test, modal_filtered_target, pointer_keyboard_focus_target, raise_window,
    send_reliable_event, update_keyboard_focus,
};

const MAX_CONTACTS: usize = 32;

#[derive(Clone, Copy)]
struct ContactRoute {
    id: u32,
    surface: SurfaceHandle,
}

#[derive(Default)]
pub(crate) struct TouchRoutes {
    routes: [Option<ContactRoute>; MAX_CONTACTS],
}

impl TouchRoutes {
    fn target(
        &mut self,
        id: u32,
        phase: TouchPhase,
        initial: Option<SurfaceHandle>,
    ) -> Option<SurfaceHandle> {
        let current = self
            .routes
            .iter()
            .position(|route| route.is_some_and(|route| route.id == id));
        if phase == TouchPhase::Started {
            if current.is_some() {
                return None;
            }
            let surface = initial?;
            *self.routes.iter_mut().find(|route| route.is_none())? =
                Some(ContactRoute { id, surface });
            return Some(surface);
        }
        let slot = &mut self.routes[current?];
        if phase == TouchPhase::Moved {
            slot.map(|route| route.surface)
        } else {
            slot.take().map(|route| route.surface)
        }
    }
}

fn scale_axis(value: i32, extent: u32) -> Option<i32> {
    let value = u16::try_from(value).ok()?;
    let extent = extent.saturating_sub(1).min(crate::state::MAX_DIMENSION);
    Some((u32::from(value) * extent / u32::from(u16::MAX)) as i32)
}

pub(crate) fn dispatch(state: &mut CompositorState, event: &InputEvent) -> Option<Rect> {
    let phase = TouchPhase::decode(u8::try_from(event.detail).ok()?)?;
    let id = event.codepoint;
    if id == 0 {
        return None;
    }
    let x = scale_axis(event.value_x, state.display_width)?;
    let y = scale_axis(event.value_y, state.display_height)?;
    let protected = crate::keyboard_capture::shell_shortcuts_blocked(&state.surfaces);
    let hits = if phase == TouchPhase::Started && !protected {
        if state.context_menu.intercepts_pointer() {
            state
                .context_menu
                .manager_panel(&state.surfaces)
                .map(|surface| surface.handle)
        } else {
            let index = hit_test(&state.surfaces, &state.windows, x, y);
            modal_filtered_target(
                &state.surfaces,
                &state.windows,
                &state.modal_sessions,
                index,
            )
            .map(|index| &state.surfaces[index])
            .filter(|surface| !surface.is_decoration && surface.event_endpoint != 0)
            .map(|surface| surface.handle)
        }
    } else {
        None
    };
    let handle = state.touch_routes.target(id, phase, hits)?;
    let index = state
        .surfaces
        .iter()
        .position(|surface| surface.live && surface.handle == handle);
    let Some(index) = index else {
        state.touch_routes.target(id, TouchPhase::Cancelled, None);
        return None;
    };
    let surface = &state.surfaces[index];
    let eligible = !protected
        && surface_is_visible(&state.surfaces, surface)
        && modal_filtered_target(
            &state.surfaces,
            &state.windows,
            &state.modal_sessions,
            Some(index),
        )
        .is_some()
        && (!state.context_menu.intercepts_pointer()
            || state
                .context_menu
                .manager_panel(&state.surfaces)
                .is_some_and(|panel| panel.handle == handle));
    let surface_phase = if !eligible {
        state.touch_routes.target(id, TouchPhase::Cancelled, None);
        ContactPhase::Cancelled
    } else {
        match phase {
            TouchPhase::Started => ContactPhase::Started,
            TouchPhase::Moved => ContactPhase::Moved,
            TouchPhase::Ended => ContactPhase::Ended,
            TouchPhase::Cancelled => ContactPhase::Cancelled,
        }
    };
    let contact = TouchContact {
        surface: surface.token,
        id,
        phase: surface_phase,
        x: x.saturating_sub(surface.x),
        y: y.saturating_sub(surface.y),
    };
    let endpoint = surface.event_endpoint;
    let window = surface.window;
    let mut damage = None;
    if surface_phase == ContactPhase::Started {
        let focus = pointer_keyboard_focus_target(
            &state.surfaces,
            &state.windows,
            Some(index),
            state.keyboard_focus,
        );
        raise_window(
            &mut state.surfaces,
            &mut state.windows,
            &mut state.next_z,
            window,
        );
        update_keyboard_focus(&state.surfaces, &mut state.keyboard_focus, focus);
        damage = Some(Rect::full(state.display_width, state.display_height));
    }
    send_reliable_event(endpoint, &contact.encode());
    damage
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_keeps_its_original_surface_until_ended_or_cancelled() {
        let mut routes = TouchRoutes::default();
        let one = SurfaceHandle(5);
        let two = SurfaceHandle(6);
        assert_eq!(routes.target(10, TouchPhase::Moved, Some(two)), None);
        assert_eq!(routes.target(10, TouchPhase::Started, Some(one)), Some(one));
        assert_eq!(routes.target(10, TouchPhase::Started, Some(two)), None);
        assert_eq!(routes.target(11, TouchPhase::Started, Some(two)), Some(two));
        assert_eq!(routes.target(10, TouchPhase::Moved, Some(two)), Some(one));
        assert_eq!(routes.target(10, TouchPhase::Cancelled, None), Some(one));
        assert_eq!(routes.target(10, TouchPhase::Ended, Some(two)), None);
        assert_eq!(routes.target(11, TouchPhase::Ended, None), Some(two));
    }

    #[test]
    fn touch_coordinates_are_normalized_without_wrapping_or_reaching_past_display() {
        assert_eq!(scale_axis(0, 1920), Some(0));
        assert_eq!(scale_axis(32_768, 1920), Some(959));
        assert_eq!(scale_axis(65_535, 1920), Some(1919));
        assert_eq!(scale_axis(-1, 1920), None);
        assert_eq!(scale_axis(65_536, 1920), None);
    }
}
