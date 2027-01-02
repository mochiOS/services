//! 入力 VM の通常操作。承認経路のキーボード状態や入力証拠には触れない。

use super::mdriver_input::{self, Event, Key, Keys};
use super::{
    InputPreferences, KeyboardState, MAX_SUBSCRIBERS, MouseState, PointerSource, ime, platform,
    process_relative_pointer, publish_key, send_pointer_button_changes,
};
use mochios_mdriver_protocol::control::{
    MDRIVER_CONTROL_READ_POINTER, MDRIVER_CONTROL_STATUS_BAD_STATE, MDRIVER_CONTROL_STATUS_END,
    MDRIVER_CONTROL_STATUS_OK, MDRIVER_CONTROL_STATUS_UNSUPPORTED_OPERATION,
};
use mochios_mdriver_protocol::input::READ_EVENTS;

#[derive(Default, PartialEq)]
enum Route {
    #[default]
    Detect,
    Shared,
    Legacy,
    Closed,
}

#[derive(Default)]
pub(super) struct Source {
    route: Route,
    keys: Keys,
    reception: mdriver_input::Reception,
    keyboard: KeyboardState,
}

impl Source {
    pub fn available(&self) -> bool {
        self.route != Route::Closed
    }

    fn read(&mut self) -> Result<Option<Event>, ()> {
        let operation = match self.route {
            Route::Detect | Route::Shared => READ_EVENTS,
            Route::Legacy => MDRIVER_CONTROL_READ_POINTER,
            Route::Closed => return Ok(None),
        };

        let reply = platform::device::control(
            "device.input",
            platform::device::DeviceControlRequest {
                operation,
                ..Default::default()
            },
        )
        .map_err(|_| ())?;
        if reply.device_id != 0 {
            return Err(());
        }

        // 初回の明示的な非対応応答だけが旧経路への切り替えを許可する。
        let empty = reply.values == [0; 4];
        if self.route == Route::Detect {
            if reply.status == MDRIVER_CONTROL_STATUS_UNSUPPORTED_OPERATION && empty {
                self.route = Route::Legacy;
                return Ok(None);
            }
            self.route = Route::Shared;
        }

        match reply.status {
            MDRIVER_CONTROL_STATUS_END if empty => Ok(None),
            MDRIVER_CONTROL_STATUS_BAD_STATE if empty && self.route == Route::Shared => {
                Ok(Some(Event::Lost))
            }
            MDRIVER_CONTROL_STATUS_OK if self.route == Route::Legacy => {
                mdriver_input::pointer(reply.device_id, reply.values)
                    .map(|report| Some(Event::Pointer(report)))
            }
            MDRIVER_CONTROL_STATUS_OK => self.keys.decode(reply.values).or(Ok(Some(Event::Lost))),
            _ => Err(()),
        }
    }

    fn key(&mut self, key: Key, subscribers: &[u64; MAX_SUBSCRIBERS], ime: &mut ime::InputMethod) {
        (self.keyboard.shift, self.keyboard.ctrl, self.keyboard.alt) = self.keys.modifiers();
        publish_key(key, true, &mut self.keyboard, subscribers, ime);
    }

    pub fn poll(
        &mut self,
        mouse: &mut MouseState,
        subscribers: &[u64; MAX_SUBSCRIBERS],
        preferences: InputPreferences,
        ime: &mut ime::InputMethod,
    ) -> bool {
        let event = self.read().unwrap_or_else(|_| {
            self.route = Route::Closed;
            platform::logln!("input.service: mDriver input unavailable");
            Some(Event::Lost)
        });

        if self.route == Route::Shared
            && let Some(record) = &event
            && self.reception.observe(record)
        {
            let _ = platform::logger::write_status_fmt(format_args!(
                "input.service: shared input received key pair, motion and click (ordinary only)\n"
            ));
        }

        match event {
            Some(Event::Pointer(report)) => {
                process_relative_pointer(
                    report,
                    PointerSource::MDriver,
                    mouse,
                    subscribers,
                    preferences,
                );
            }
            Some(Event::Key(key)) => self.key(key, subscribers, ime),
            Some(Event::Lost) => {
                while let Some(key) = self.keys.release_next() {
                    self.key(key, subscribers, ime);
                }
                let (previous, current) = mouse.buttons.update(PointerSource::MDriver, 0);
                send_pointer_button_changes(previous, current, subscribers);
                return false;
            }
            None => return false,
        }
        true
    }
}
