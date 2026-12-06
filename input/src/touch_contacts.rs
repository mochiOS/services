use mochi_user_platform::input::{RawTouchContact, TouchPhase};

const MAX_CONTACTS: usize = 32;

#[derive(Clone, Copy)]
struct ActiveContact {
    endpoint: u64,
    device_id: u32,
    last: RawTouchContact,
}

#[derive(Default)]
pub(crate) struct TouchContacts {
    slots: [Option<ActiveContact>; MAX_CONTACTS],
    next_id: u32,
}

impl TouchContacts {
    pub(crate) fn update(
        &mut self,
        endpoint: u64,
        contact: RawTouchContact,
    ) -> Option<RawTouchContact> {
        if endpoint == 0 {
            return None;
        }
        let index = self.slots.iter().position(|slot| {
            slot.is_some_and(|active| active.endpoint == endpoint && active.device_id == contact.id)
        });
        if contact.phase == TouchPhase::Started {
            if index.is_some() {
                return None;
            }
            let slot = self.slots.iter().position(Option::is_none)?;
            loop {
                self.next_id = self.next_id.wrapping_add(1).max(1);
                if self
                    .slots
                    .iter()
                    .flatten()
                    .all(|active| active.last.id != self.next_id)
                {
                    break;
                }
            }
            let last = RawTouchContact {
                id: self.next_id,
                ..contact
            };
            self.slots[slot] = Some(ActiveContact {
                endpoint,
                device_id: contact.id,
                last,
            });
            return Some(last);
        }
        let slot = &mut self.slots[index?];
        let active = slot.as_mut()?;
        let next = RawTouchContact {
            id: active.last.id,
            ..contact
        };
        if matches!(contact.phase, TouchPhase::Ended | TouchPhase::Cancelled) {
            *slot = None;
        } else {
            active.last = next;
        }
        Some(next)
    }

    pub(crate) fn cancel_dead_sources(
        &mut self,
        is_alive: impl Fn(u64) -> bool,
        mut publish: impl FnMut(RawTouchContact),
    ) {
        for slot in &mut self.slots {
            if let Some(active) = *slot
                && !is_alive(active.endpoint)
            {
                *slot = None;
                publish(RawTouchContact {
                    phase: TouchPhase::Cancelled,
                    ..active.last
                });
            }
        }
    }
}
