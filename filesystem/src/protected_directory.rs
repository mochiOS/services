//! 専用領域の名前変更。通常の ext4 のパス解決やセクター操作には渡さない。

use mochi_user_platform::block::{
    Device, DIRECTORY_FRAME_LIMIT, DIRECTORY_REFERENCE_REPLY_LIMIT, DIRECTORY_REPLY_LIMIT,
};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

const HEADER: usize = 24;
const SYSTEM: u64 = 1;
const SCOPE: u64 = 11;
const RECIPIENT: u64 = 17;
const READ: u64 = 7;
const WRITE: u64 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Create,
    Unlink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Created(FileRef),
    Committed,
    /// 読み取りの成功記録だけを受信した。本文の受領は証明しない。
    ReceiptOnly,
    Rejected(u8),
    // 発行後の失敗では、媒体に変更が残っている可能性がある。
    Failed(u8),
    /// 通信番号の一致する NO_RESULT。元の操作の成否は不明のまま。
    NoResult,
    Unknown,
}

/// 作成時の起動世代を保持する。再接続しても新しい世代に読み替えない。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRef {
    id: u64,
    generation: u64,
}

impl FileRef {
    fn decode(bytes: &[u8], generation: u64) -> Option<Self> {
        // 署名したファイル番号は正の 32 ビット整数。世代も含めて正準表現で照合する。
        let id = match bytes {
            [0x82, n @ 1..=23, ..] => u64::from(*n),
            [0x82, 24, n, ..] => u64::from(*n),
            [0x82, 25, a, b, ..] => u64::from(u16::from_be_bytes([*a, *b])),
            [0x82, 26, a, b, c, d, ..] => u64::from(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => return None,
        };
        let mut encoded = Vec::with_capacity(15);
        reference(&mut encoded, id, generation);
        (encoded == bytes).then_some(Self { id, generation })
    }
}

// EA01 で使う非負整数と UTF-8 文字列長は、表現できる最短の幅で記録する。
fn number(out: &mut Vec<u8>, major: u8, value: u64) {
    let (tag, width) = match value {
        0..=23 => return out.push(major | value as u8),
        24..=255 => (24, 1),
        256..=65535 => (25, 2),
        65536..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    out.push(major | tag);
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn text(out: &mut Vec<u8>, value: &str) {
    number(out, 0x60, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn reference(out: &mut Vec<u8>, id: u64, generation: u64) {
    out.push(0x82);
    number(out, 0, id);
    number(out, 0, generation);
}

// 同じ申請でも通信ごとに別の番号を使う。使い切った番号は再利用しない。
fn next_sequence() -> Option<u64> {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let previous = LAST.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).ok()?;
    Some(previous + 1)
}

fn header(kind: u8, size: usize, sequence: u64) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(b"EA01");
    bytes[4] = 1;
    bytes[8] = kind;
    bytes[12..16].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[16..].copy_from_slice(&sequence.to_le_bytes());
    bytes
}

/// 親と接続を固定する。起動世代が変わっても古い申請を新しい世代へ移さない。
pub struct Directory<'a> {
    device: &'a Device,
    parent: NonZeroU64,
    epoch: u64,
}

impl<'a> Directory<'a> {
    pub fn open(device: &'a Device, parent: NonZeroU64) -> Option<Self> {
        let epoch = device.directory_epoch().ok()?;
        Some(Self { device, parent, epoch })
    }

    /// 署名済みの専用ページ全体を一度だけ割り当てる。
    pub fn bind_extent(&self, file: FileRef, serial: NonZeroU64) -> Option<Pending<'a>> {
        let request = Request::bind(self.epoch, serial.get(), file, 8)?;
        Some(Pending { device: self.device, request })
    }

    pub fn write_once(&self, file: FileRef, serial: NonZeroU64, data: &[u8; 256]) -> Outcome {
        let Some(request) = Request::content(self.epoch, serial.get(), file, true, WRITE) else {
            return Outcome::Unknown;
        };
        request.exchange_content(self.device, Some(data)).0
    }

    pub fn read_once(&self, file: FileRef, serial: NonZeroU64) -> Result<[u8; 256], Outcome> {
        let request = Request::content(self.epoch, serial.get(), file, false, READ).ok_or(Outcome::Unknown)?;
        let (outcome, bytes) = request.exchange_content(self.device, None);
        bytes.ok_or(outcome)
    }

    pub fn prepare(&self, change: Change, name: &str, serial: NonZeroU64) -> Option<Pending<'a>> {
        let request = Request::encode(self.epoch, change, self.parent.get(), name, serial.get())?;
        Some(Pending { device: self.device, request })
    }
}

pub struct Pending<'a> {
    device: &'a Device,
    request: Request,
}

impl Pending<'_> {
    pub fn submit(&self) -> Outcome {
        self.request.submit(self.device)
    }
}

/// 同じ申請の再送には元の起動世代、通番、本文を再利用する。
pub struct Request {
    epoch: u64,
    identity_end: usize,
    creates_file: bool,
    payload: Vec<u8>,
}

impl Request {
    pub fn prepare(
        device: &Device,
        change: Change,
        parent: NonZeroU64,
        name: &str,
        serial: NonZeroU64,
    ) -> Option<Self> {
        let epoch = device.directory_epoch().ok()?;
        Self::encode(epoch, change, parent.get(), name, serial.get())
    }

    fn encode(epoch: u64, change: Change, parent: u64, name: &str, serial: u64) -> Option<Self> {
        if epoch == 0 || parent == 0 || serial == 0 || name.len() > 255
            || matches!(name, "" | "." | "..") || name.contains(['/', char::from(0)])
        {
            return None;
        }

        let (operation, authority, arguments) = match change {
            Change::Create => ("::ea::core::file_create", 8, 0x83),
            Change::Unlink => ("::ea::core::file_unlink", 9, 0x82),
        };

        let (mut frame, identity_end) = Self::begin(SCOPE, epoch, serial, operation, authority, epoch);
        frame.push(arguments);
        reference(&mut frame, parent, epoch);
        text(&mut frame, name);
        if change == Change::Create {
            reference(&mut frame, SYSTEM, 1);
        }
        let mut request = Self::finish(frame, epoch, identity_end)?;
        request.creates_file = change == Change::Create;
        Some(request)
    }

    fn bind(epoch: u64, serial: u64, file: FileRef, blocks: u64) -> Option<Self> {
        let (mut frame, identity_end) = Self::begin(13, epoch, serial, "::ea::core::file_bind_extent", 10, 1);
        frame.push(0x84);
        reference(&mut frame, file.id, file.generation);
        reference(&mut frame, 10, 2);
        number(&mut frame, 0, 0);
        number(&mut frame, 0, blocks);
        Self::finish(frame, epoch, identity_end)
    }

    fn content(epoch: u64, serial: u64, file: FileRef, write: bool, authority: u64) -> Option<Self> {
        let operation = if write { "::ea::core::file_write" } else { "::ea::core::file_read" };
        let (mut frame, identity_end) = Self::begin(13, epoch, serial, operation, authority, 1);
        frame.push(0x84);
        reference(&mut frame, file.id, file.generation);
        number(&mut frame, 0, 0);
        number(&mut frame, 0, if write { 512 } else { 256 });
        reference(&mut frame, if write { 4 } else { RECIPIENT }, 1);
        Self::finish(frame, epoch, identity_end)
    }

    fn exchange_content(&self, device: &Device, input: Option<&[u8; 256]>) -> (Outcome, Option<[u8; 256]>) {
        let mut frame = [0; DIRECTORY_FRAME_LIMIT];
        let end = 8 + HEADER + self.payload.len();
        if end > 256 {
            return (Outcome::Unknown, None);
        }
        frame[..3].copy_from_slice(b"FIO");
        frame[3] = if input.is_some() { 1 } else { 2 };
        let Some(sequence) = next_sequence() else { return (Outcome::Unknown, None) };
        frame[4..8].copy_from_slice(&((end - 8) as u32).to_le_bytes());
        self.write_frame(&mut frame[8..end], sequence);
        if let Some(bytes) = input {
            frame[256..].copy_from_slice(bytes);
        }
        let Ok(size) = device.submit_file(self.epoch, &mut frame) else {
            return (Outcome::Unknown, None);
        };
        self.content_reply(sequence, &frame[..size], input.is_none())
    }

    fn content_reply(&self, sequence: u64, reply: &[u8], read: bool) -> (Outcome, Option<[u8; 256]>) {
        if reply.len() <= DIRECTORY_REPLY_LIMIT {
            let result = self.outcome(sequence, reply);
            if read && result == Outcome::Committed {
                return (Outcome::ReceiptOnly, None);
            }
            return (result, None);
        }

        // 成功結果の値だけを読む。長さ256の最短表現は 59 01 00。
        if !read || reply.len() > DIRECTORY_REPLY_LIMIT + 256 {
            return (Outcome::Unknown, None);
        }
        match self.result_fields(sequence, reply) {
            Some([2, 1, 0, 0x59, 1, 0, bytes @ ..]) if bytes.len() == 256 => {
                (Outcome::Committed, bytes.try_into().ok())
            }
            _ => (Outcome::Unknown, None),
        }
    }

    fn begin(scope: u64, epoch: u64, serial: u64, operation: &str, authority: u64, generation: u64) -> (Vec<u8>, usize) {
        let mut frame = Vec::with_capacity(DIRECTORY_FRAME_LIMIT);
        frame.push(0x8a);
        reference(&mut frame, scope, epoch);
        number(&mut frame, 0, serial);
        let identity_end = frame.len();
        frame.push(0);
        text(&mut frame, operation);
        frame.push(1);
        reference(&mut frame, SYSTEM, 1);
        reference(&mut frame, authority, generation);
        frame.push(0xf6);
        reference(&mut frame, RECIPIENT, 1);

        (frame, identity_end)
    }

    fn finish(payload: Vec<u8>, epoch: u64, identity_end: usize) -> Option<Self> {
        if !(DIRECTORY_REPLY_LIMIT..=DIRECTORY_FRAME_LIMIT).contains(&(HEADER + payload.len())) {
            return None;
        }
        Some(Self { epoch, identity_end, creates_file: false, payload })
    }

    fn write_frame(&self, frame: &mut [u8], sequence: u64) {
        frame[..HEADER].copy_from_slice(&header(1, self.payload.len(), sequence));
        frame[HEADER..].copy_from_slice(&self.payload);
    }

    pub fn submit(&self, device: &Device) -> Outcome {
        let Some(sequence) = next_sequence() else { return Outcome::Unknown };
        let mut buffer = [0; DIRECTORY_FRAME_LIMIT];
        let frame = &mut buffer[..HEADER + self.payload.len()];
        self.write_frame(frame, sequence);
        let Ok(size) = device.submit_directory(self.epoch, frame) else {
            return Outcome::Unknown;
        };
        self.outcome(sequence, &frame[..size])
    }

    fn result_fields<'a>(&self, sequence: u64, reply: &'a [u8]) -> Option<&'a [u8]> {
        let payload = reply.get(HEADER..)?;
        if reply[..HEADER] != header(5, payload.len(), sequence) {
            return None;
        }

        // 先頭の配列長を除き、要求に記録した受付と通番の正準表現をそのまま照合する。
        let result = payload.strip_prefix(&[0x83, 0, 1, 0x86])?;
        result.strip_prefix(&self.payload[1..self.identity_end])
    }

    fn outcome(&self, sequence: u64, reply: &[u8]) -> Outcome {
        let limit = if self.creates_file { DIRECTORY_REFERENCE_REPLY_LIMIT } else { DIRECTORY_REPLY_LIMIT };
        if reply.len() > limit {
            return Outcome::Unknown;
        }
        if reply.len() == HEADER + 4 && reply[..HEADER] == header(5, 4, sequence)
            && reply[HEADER..] == [0x83, 1, 0, 0xf6]
        {
            return Outcome::NoResult;
        }
        match self.result_fields(sequence, reply) {
            Some([2, 1, 0, 0xf6]) => Outcome::Committed,
            Some([2, 1, 0, value @ ..]) if self.creates_file => {
                FileRef::decode(value, self.epoch).map_or(Outcome::Unknown, Outcome::Created)
            }
            // キーの競合と回収済みの通番は、元の操作が失敗した証拠にはならない。
            Some([2, 2, reason @ 1..=10, 0xf6]) => Outcome::Failed(*reason),
            Some([0, 2, reason @ 1..=10, 0xf6]) => Outcome::Rejected(*reason),
            _ => Outcome::Unknown,
        }
    }
}

#[cfg(all(target_os = "mochios", feature = "directory-acceptance"))]
pub(crate) mod acceptance;

#[cfg(test)]
mod tests;
