//! 使い捨ての Data 媒体で、署名した親 3 の名前 a だけを作成・削除する。

use super::{Change, Device, NonZeroU64, Outcome, Request};

// EA01 の拒否理由を区別する。形式不正や期限切れを認可拒否として数えない。
const DENIED: u8 = 1;
const RESOURCE_LIMIT: u8 = 8;

pub(crate) fn check(device: &Device) -> bool {
    // 最初の通常読み取りで IPM が署名された ext4 の範囲を照合する。
    let mut sector = [0; mochi_user_platform::block::SECTOR];
    if device.read(2, &mut sector).is_err() || sector[56..58] != [0x53, 0xef] {
        return false;
    }

    let Some(parent) = NonZeroU64::new(3) else { return false };
    let prepare = |serial, action, name| {
        Request::prepare(device, action, parent, name, NonZeroU64::new(serial)?)
    };

    let Some(other) = prepare(1, Change::Create, "b") else { return false };
    if other.submit(device) != Outcome::Rejected(DENIED) {
        return false;
    }

    let Some(create) = prepare(2, Change::Create, "a") else { return false };
    if create.submit(device) != Outcome::Committed || create.submit(device) != Outcome::Committed {
        return false;
    }

    let Some(unlink) = prepare(3, Change::Unlink, "a") else { return false };
    if unlink.submit(device) != Outcome::Committed {
        return false;
    }

    let Some(reuse) = prepare(4, Change::Create, "a") else { return false };
    reuse.submit(device) == Outcome::Rejected(RESOURCE_LIMIT)
}
