//! Route the desktop launcher chord as one physical key operation.

use mochi_user_platform::input::{FLAG_PRESS, FLAG_RELEASE, InputEvent, KEY_SPACE, MOD_ALT};

use crate::surface::SurfaceHandle;

#[derive(Default)]
pub(crate) enum SpotlightShortcut {
    #[default]
    Released,
    OrdinarySpace,
    Captured(Option<SurfaceHandle>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Route {
    Forward,
    Consume,
    Panel(SurfaceHandle),
}

impl SpotlightShortcut {
    pub(super) fn route(
        &mut self,
        event: &InputEvent,
        shell_blocked: bool,
        app_switcher_active: bool,
        panel: impl FnOnce() -> Option<SurfaceHandle>,
    ) -> Route {
        if event.keycode != KEY_SPACE {
            return Route::Forward;
        }
        if event.flags & FLAG_RELEASE != 0 {
            return match core::mem::take(self) {
                Self::Captured(Some(owner)) if !shell_blocked => Route::Panel(owner),
                Self::Captured(_) => Route::Consume,
                _ => Route::Forward,
            };
        }
        if event.flags & FLAG_PRESS == 0 {
            return Route::Forward;
        }

        let wants_shortcut =
            !shell_blocked && !app_switcher_active && event.modifiers & MOD_ALT != 0;
        match self {
            // A hardware repeat, even after Alt was released, belongs to this
            // chord and must never toggle twice or type into the focused app.
            Self::Captured(_) => Route::Consume,
            Self::OrdinarySpace if wants_shortcut => Route::Consume,
            Self::OrdinarySpace => Route::Forward,
            Self::Released if wants_shortcut => {
                let owner = panel();
                *self = Self::Captured(owner);
                owner.map_or(Route::Consume, Route::Panel)
            }
            Self::Released => {
                *self = Self::OrdinarySpace;
                Route::Forward
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(flags: u16, modifiers: u32) -> InputEvent {
        InputEvent {
            keycode: KEY_SPACE,
            flags,
            modifiers,
            ..InputEvent::default()
        }
    }

    #[test]
    fn held_shortcut_toggles_once_and_releases_to_the_original_panel() {
        let mut shortcut = SpotlightShortcut::default();
        let alt_space = space(FLAG_PRESS, MOD_ALT);
        let first = SurfaceHandle(17);
        let other = SurfaceHandle(42);
        assert_eq!(
            shortcut.route(&alt_space, false, false, || Some(first)),
            Route::Panel(first)
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, || Some(other)),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&space(FLAG_PRESS, 0), false, false, || Some(other)),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&space(FLAG_RELEASE, 0), false, true, || Some(other)),
            Route::Panel(first)
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, || Some(other)),
            Route::Panel(other)
        );
    }

    #[test]
    fn ordinary_space_repeats_but_alt_does_not_promote_a_key_already_held() {
        let mut shortcut = SpotlightShortcut::default();
        for _ in 0..2 {
            assert_eq!(
                shortcut.route(&space(FLAG_PRESS, 0), false, false, || None),
                Route::Forward
            );
        }
        assert_eq!(
            shortcut.route(&space(FLAG_PRESS, MOD_ALT), false, false, || None),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&space(FLAG_RELEASE, MOD_ALT), false, false, || None),
            Route::Forward
        );
    }

    #[test]
    fn protected_content_never_delivers_the_chord_to_the_panel() {
        let mut shortcut = SpotlightShortcut::default();
        let alt_space = space(FLAG_PRESS, MOD_ALT);
        let panel = || Some(SurfaceHandle(17));
        assert_eq!(
            shortcut.route(&alt_space, true, false, panel),
            Route::Forward
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, panel),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&space(FLAG_RELEASE, 0), false, false, panel),
            Route::Forward
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, panel),
            Route::Panel(SurfaceHandle(17))
        );
        assert_eq!(
            shortcut.route(&space(FLAG_RELEASE, 0), true, false, panel),
            Route::Consume
        );
    }

    #[test]
    fn app_switcher_and_missing_panel_do_not_trigger_delayed_toggles() {
        let mut shortcut = SpotlightShortcut::default();
        let alt_space = space(FLAG_PRESS, MOD_ALT);
        let release = space(FLAG_RELEASE, 0);
        let panel = || Some(SurfaceHandle(17));
        assert_eq!(
            shortcut.route(&alt_space, false, true, panel),
            Route::Forward
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, panel),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&release, false, false, panel),
            Route::Forward
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, || None),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&alt_space, false, false, panel),
            Route::Consume
        );
        assert_eq!(
            shortcut.route(&release, false, false, panel),
            Route::Consume
        );
    }
}
