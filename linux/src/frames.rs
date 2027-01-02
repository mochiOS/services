//! One in-flight frame per window. Only a successful present advances the cache.
use crate::codec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Frame {
    pub width: u16,
    pub height: u16,
    pub generation: u64,
}

struct Transfer {
    frame: Frame,
    total: usize,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Frames {
    displayed: Option<Frame>,
    pending: Option<Transfer>,
}

impl Frames {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn begin(&mut self, frame: Frame, total: usize) -> bool {
        if self.displayed == Some(frame) || self.pending.is_some() {
            return false;
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(total).is_err() {
            return false;
        }
        self.pending = Some(Transfer {
            frame,
            total,
            bytes,
        });
        true
    }

    pub(crate) fn pending(&self) -> bool {
        self.pending.is_some()
    }

    // Read at most one chunk per turn so other windows and input get a turn.
    pub(crate) fn advance(
        &mut self,
        read: impl FnOnce(u64, usize) -> Option<(usize, Vec<u8>)>,
        present: impl FnOnce(Frame, &[u8]) -> bool,
    ) {
        let Some(mut transfer) = self.pending.take() else {
            return;
        };
        let offset = transfer.bytes.len();
        let Some((total, chunk)) = read(transfer.frame.generation, offset) else {
            return;
        };
        if total != transfer.total || chunk.is_empty() || chunk.len() > total - offset {
            return;
        }
        transfer.bytes.extend_from_slice(&chunk);
        if transfer.bytes.len() < total {
            self.pending = Some(transfer);
            return;
        }
        let frame = transfer.frame;
        let expected = usize::from(frame.width) * usize::from(frame.height) * 4;
        if let Ok(pixels) = codec::decode_rle32(&transfer.bytes, expected)
            && present(frame, &pixels)
        {
            self.displayed = Some(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: Frame = Frame {
        width: 2,
        height: 1,
        generation: 0,
    };
    const DATA: [u8; 6] = [2, 0, 1, 2, 3, 4];

    #[test]
    fn zero_generation_and_unchanged_frame() {
        let mut frames = Frames::default();
        assert!(frames.begin(FIRST, 6));
        frames.advance(
            |g, pos| {
                assert_eq!((g, pos), (0, 0));
                Some((6, DATA[..3].to_vec()))
            },
            |_, _| panic!(),
        );
        assert!(frames.pending());
        frames.advance(
            |g, pos| {
                assert_eq!((g, pos), (0, 3));
                Some((6, DATA[3..].to_vec()))
            },
            |_, pixels| pixels == [1, 2, 3, 4, 1, 2, 3, 4],
        );
        assert!(!frames.pending());
        assert!(!frames.begin(FIRST, 6));
        assert!(frames.begin(
            Frame {
                width: 1,
                height: 2,
                ..FIRST
            },
            6
        ));
    }

    #[test]
    fn reset_during_transfer_only_discards_that_window() {
        let mut windows = [Frames::default(), Frames::default()];
        for window in &mut windows {
            assert!(window.begin(FIRST, 6));
            window.advance(|_, _| Some((6, vec![2])), |_, _| panic!());
        }
        windows[0].reset();
        windows[0].advance(|_, _| panic!(), |_, _| panic!());
        assert!(windows[0].begin(FIRST, 6));
        assert!(windows[1].pending());
    }

    #[test]
    fn incomplete_corrupt_or_rejected_frames_can_be_retried() {
        let mut frames = Frames::default();
        for reply in [
            None,
            Some((6, vec![])),
            Some((7, vec![1])),
            Some((6, vec![0; 7])),
            Some((6, vec![0; 6])),
        ] {
            assert!(frames.begin(FIRST, 6));
            frames.advance(|_, _| reply, |_, _| panic!());
            assert!(!frames.pending());
        }
        assert!(frames.begin(FIRST, 6));
        frames.advance(|_, _| Some((6, DATA.to_vec())), |_, _| false);
        assert!(frames.begin(FIRST, 6));
    }
}
