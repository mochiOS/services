//! 使い捨ての Data 媒体で、署名した親 3 の名前 a だけを作成・削除する。

use super::{Change, Device, Directory, FileRef, NonZeroU64, Outcome};

// EA01 の拒否理由を区別する。形式不正や期限切れを認可拒否として数えない。
const DENIED: u8 = 1;
const DEVICE_FAILURE: u8 = 6;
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

    // 割り当て単独の試験では、通番と起動世代がともに最大幅になる応答も扱う。
    let wide = cfg!(all(feature = "extent-acceptance", not(feature = "content-acceptance")));
    let serial = if wide { u64::MAX } else { 2 };
    let Some(create) = prepare(serial, Change::Create, "a") else { return false };
    let first = create.submit();
    if create.submit() != Outcome::Committed {
        return false;
    }

    if cfg!(feature = "extent-acceptance") {
        let Outcome::Created(file) = first else { return false };
        if file.id != 20 || file.generation != directory.epoch {
            return false;
        }

        // 現在の受付世代のまま、ファイルの参照だけを別世代にする。
        let wrong = if cfg!(any(feature = "authority-acceptance", feature = "replay-acceptance")) {
            super::Request::bind(directory.epoch, 1, other_generation(file), 8)
        } else {
            super::Request::bind(directory.epoch, 1, file, 9)
        };
        let Some(wrong) = wrong else { return false };
        if wrong.submit(device) != Outcome::Rejected(DENIED) {
            return false;
        }

        let Some(serial) = NonZeroU64::new(2) else { return false };
        let Some(bind) = directory.bind_extent(file, serial) else { return false };
        if bind.submit() != Outcome::Committed || bind.submit() != Outcome::Committed {
            return false;
        }
        return !cfg!(feature = "content-acceptance") || content(&directory, file);
    }

    if first != Outcome::Committed {
        return false;
    }
    let Some(unlink) = prepare(3, Change::Unlink, "a") else { return false };
    if unlink.submit() != Outcome::Committed {
        return false;
    }

    let Some(reuse) = prepare(4, Change::Create, "a") else { return false };
    reuse.submit() == Outcome::Rejected(RESOURCE_LIMIT)
}

fn other_generation(file: FileRef) -> FileRef {
    // 前回の世代を取得できない場合は異なる値を作らず、試験を失敗させる。
    #[cfg(feature = "replay-acceptance")]
    let generation = option_env!("MOCHIOS_TEST_PRIOR_FILE_GENERATION")
        .and_then(|value| value.parse::<NonZeroU64>().ok())
        .filter(|value| value.get() != file.generation)
        .expect("distinct prior file generation required")
        .get();
    #[cfg(not(feature = "replay-acceptance"))]
    let generation = if file.generation == 1 { 2 } else { 1 };
    FileRef { generation, ..file }
}

// 受付の上限は8件。拒否される申請だけを変え、後続の正規操作を同じ順で検査する。
fn denied_before_write(directory: &Directory<'_>, file: FileRef, data: &[u8; 256]) -> bool {
    let denied = Outcome::Rejected(DENIED);
    if cfg!(feature = "generation-acceptance") {
        return directory.write_once(other_generation(file), NonZeroU64::new(3).unwrap(), data) == denied;
    }
    if !cfg!(feature = "authority-acceptance") {
        return directory.read_once(file, NonZeroU64::new(3).unwrap()) == Err(denied);
    }

    let Some(request) = super::Request::content(directory.epoch, 3, file, true, super::READ) else {
        return false;
    };
    request.exchange_content(directory.device, Some(data)) == (denied, None)
}

fn content(directory: &Directory<'_>, file: FileRef) -> bool {
    let read = |serial| directory.read_once(file, NonZeroU64::new(serial).unwrap());
    let data = std::array::from_fn(|i| i as u8);
    let write = |serial| directory.write_once(file, NonZeroU64::new(serial).unwrap(), &data);
    let denied = Outcome::Rejected(DENIED);

    // 確定後に世代と権限の一方だけが異なる読み取りを申請する。
    let (target, right) = if cfg!(feature = "generation-acceptance") {
        (other_generation(file), super::READ)
    } else {
        (file, super::WRITE)
    };
    let Some(wrong) = super::Request::content(directory.epoch, 6, target, false, right) else {
        return false;
    };

    denied_before_write(directory, file, &data)
        && write(4) == Outcome::Committed
        && directory.write_once(file, NonZeroU64::new(4).unwrap(), &[0; 256]) == Outcome::NoResult
        && write(4) == Outcome::Committed
        && write(5) == denied
        && wrong.exchange_content(directory.device, None) == (denied, None)
        && if cfg!(feature = "stop-acceptance") {
            // 内容の照合後に停止。初回も再送も本文なしの確定した失敗を要求する。
            let failed = Err(Outcome::Failed(DEVICE_FAILURE));
            read(7) == failed && read(7) == failed
        } else {
            // 初回の応答が失われても、再送からは同じ通番の成功記録だけを得る。
            let first = if cfg!(feature = "loss-acceptance") { Err(Outcome::Unknown) } else { Ok(data) };
            read(7) == first && read(7) == Err(Outcome::ReceiptOnly)
        }
        && read(8) == Err(denied)
        // 拒否済みの通番でも、内容や操作の変更によって元の記録を置換しない。
        && directory.write_once(file, NonZeroU64::new(5).unwrap(), &[0; 256]) == Outcome::NoResult
        && read(5) == Err(Outcome::NoResult)
        && write(5) == denied
}
