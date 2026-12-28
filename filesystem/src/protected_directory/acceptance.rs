//! 使い捨ての Data 媒体で、署名した親 3 の名前 a だけを作成・削除する。

use super::{Change, Device, Directory, NonZeroU64, Outcome};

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
    let Some(directory) = Directory::open(device, parent) else { return false };
    let prepare = |serial, action, name| {
        directory.prepare(action, name, NonZeroU64::new(serial)?)
    };

    let Some(other) = prepare(1, Change::Create, "b") else { return false };
    if other.submit() != Outcome::Rejected(DENIED) {
        return false;
    }

    let Some(create) = prepare(2, Change::Create, "a") else { return false };
    if create.submit() != Outcome::Committed || create.submit() != Outcome::Committed {
        return false;
    }

    if cfg!(feature = "extent-acceptance") {
        let Some(wrong) = super::Request::bind(directory.epoch, 1, 20, 9) else { return false };
        if wrong.submit(device) != Outcome::Rejected(DENIED) {
            return false;
        }

        let Some(file) = NonZeroU64::new(20) else { return false };
        let Some(serial) = NonZeroU64::new(2) else { return false };
        let Some(bind) = directory.bind_extent(file, serial) else { return false };
        if bind.submit() != Outcome::Committed || bind.submit() != Outcome::Committed {
            return false;
        }
        return !cfg!(feature = "content-acceptance") || content(&directory, file);
    }

    let Some(unlink) = prepare(3, Change::Unlink, "a") else { return false };
    if unlink.submit() != Outcome::Committed {
        return false;
    }

    let Some(reuse) = prepare(4, Change::Create, "a") else { return false };
    reuse.submit() == Outcome::Rejected(RESOURCE_LIMIT)
}

// どちらの試験も受付の上限は8件。版1への申請だけを変え、後続の正規操作を同じ順で検査する。
fn denied_before_write(directory: &Directory<'_>, file: NonZeroU64, data: &[u8; 256]) -> bool {
    let denied = Outcome::Rejected(DENIED);
    if !cfg!(feature = "authority-acceptance") {
        return directory.read_once(file, NonZeroU64::new(3).unwrap()) == Err(denied);
    }

    let Some(request) = super::Request::content(directory.epoch, 3, file.get(), true, super::READ) else {
        return false;
    };
    request.exchange_content(directory.device, Some(data)) == (denied, None)
}

fn content(directory: &Directory<'_>, file: NonZeroU64) -> bool {
    let read = |serial| directory.read_once(file, NonZeroU64::new(serial).unwrap());
    let data = std::array::from_fn(|i| i as u8);
    let write = |serial| directory.write_once(file, NonZeroU64::new(serial).unwrap(), &data);
    let denied = Outcome::Rejected(DENIED);
    // 確定済みの同じ版を対象に、書き込み権限では開示されないことを確かめる。
    let Some(wrong) = super::Request::content(directory.epoch, 6, file.get(), false, super::WRITE) else {
        return false;
    };

    denied_before_write(directory, file, &data)
        && write(4) == Outcome::Committed
        && write(4) == Outcome::Committed
        && directory.write_once(file, NonZeroU64::new(4).unwrap(), &[0; 256]) == Outcome::Unknown
        && write(5) == denied
        && wrong.exchange_content(directory.device, None) == (denied, None)
        && read(7) == Ok(data)
        && read(7) == Err(Outcome::Unknown)
        && read(8) == Err(denied)
}
