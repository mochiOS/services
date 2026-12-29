use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use mochios_user_database::UserDatabase;

#[derive(Debug)]
pub struct SaveError {
    operation: &'static str,
    source: io::Error,
}

impl SaveError {
    pub(crate) fn new(operation: &'static str, source: io::Error) -> Self {
        Self { operation, source }
    }

    pub fn operation(&self) -> &'static str {
        self.operation
    }

    pub fn status(&self) -> i32 {
        crate::status::io_status(&self.source)
    }
}

impl fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.operation, self.source)
    }
}

impl std::error::Error for SaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub fn load(path: &Path) -> io::Result<UserDatabase> {
    load_bytes(path)?
        .map(|bytes| parse(&bytes))
        .transpose()
        .map(|database| database.unwrap_or_else(UserDatabase::with_root))
}

pub fn load_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            for recovery in [temporary_path(path), backup_path(path)] {
                match fs::read(&recovery) {
                    Ok(bytes) => return Ok(Some(bytes)),
                    Err(candidate) if candidate.kind() == io::ErrorKind::NotFound => {}
                    Err(candidate) => return Err(candidate),
                }
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn save(path: &Path, database: &UserDatabase) -> Result<(), SaveError> {
    let bytes = database.encode().map_err(|error| {
        SaveError::new("encode", io::Error::new(io::ErrorKind::InvalidData, error))
    })?;
    save_bytes(path, &bytes)
}

pub fn save_bytes(path: &Path, bytes: &[u8]) -> Result<(), SaveError> {
    let parent = path.parent().ok_or_else(|| {
        SaveError::new(
            "validate-path",
            io::Error::new(io::ErrorKind::InvalidInput, "user database has no parent"),
        )
    })?;
    fs::create_dir_all(parent).map_err(|error| SaveError::new("create-parent", error))?;

    // Legacy .new and .backup may be the only committed data left after
    // interruption. Never reuse either path to stage the next transaction.
    let pending = path.with_extension("db.pending");
    remove_if_present(&pending).map_err(|error| SaveError::new("remove-pending", error))?;
    write_synced(&pending, bytes)?;
    fs::rename(&pending, path).map_err(|error| SaveError::new("install-database", error))?;
    let directory = fs::File::open(parent)
        .and_then(|file| file.sync_all().map(|_| file))
        .map_err(|error| SaveError::new("sync-installed-database", error))?;

    // The primary is durable. Cleanup errors cannot make the in-memory
    // account snapshot disagree with the newly committed database.
    let mut removed = false;
    for obsolete in [temporary_path(path), backup_path(path)] {
        match fs::remove_file(obsolete) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => report_cleanup_error(error),
        }
    }
    if removed && let Err(error) = directory.sync_all() {
        report_cleanup_error(error);
    }
    Ok(())
}

fn report_cleanup_error(error: io::Error) {
    let _ = writeln!(
        io::stderr(),
        "user.service: legacy database cleanup failed: {error}"
    );
}

fn parse(bytes: &[u8]) -> io::Result<UserDatabase> {
    UserDatabase::parse(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), SaveError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| SaveError::new("create-temporary", error))?;
    file.write_all(bytes)
        .map_err(|error| SaveError::new("write-temporary", error))?;
    file.sync_all()
        .map_err(|error| SaveError::new("sync-temporary", error))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    path.with_extension("db.new")
}

fn backup_path(path: &Path) -> PathBuf {
    path.with_extension("db.backup")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mochios-user-service-{name}-{nonce}.db"))
    }

    #[test]
    fn save_and_load_round_trip() {
        let path = test_path("round-trip");
        let database = UserDatabase::with_root();
        save(&path, &database).unwrap();
        assert_eq!(load(&path).unwrap(), database);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_primary_recovers_backup() {
        let path = test_path("backup");
        let database = UserDatabase::with_root();
        write_synced(&backup_path(&path), &database.encode().unwrap()).unwrap();
        assert_eq!(load(&path).unwrap(), database);
        fs::remove_file(backup_path(&path)).unwrap();
    }

    #[test]
    fn interrupted_resave_preserves_the_only_recoverable_copy() {
        for recovery in [temporary_path, backup_path] {
            let path = test_path("resave");
            let source = recovery(&path);
            let pending = path.with_extension("db.pending");
            write_synced(&source, b"previous").unwrap();
            assert_eq!(load_bytes(&path).unwrap().unwrap(), b"previous");
            // Failure to create the staging file must leave recovery intact.
            fs::create_dir(&pending).unwrap();
            assert!(save_bytes(&path, b"next").is_err());
            assert_eq!(load_bytes(&path).unwrap().unwrap(), b"previous");
            fs::remove_dir(pending).unwrap();
            save_bytes(&path, b"next").unwrap();
            assert_eq!(load_bytes(&path).unwrap().unwrap(), b"next");
            assert!(!source.exists());
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn uncommitted_data_never_becomes_a_recovery_source() {
        let path = test_path("interrupted");
        let pending = path.with_extension("db.pending");
        write_synced(&pending, b"partial").unwrap();
        assert!(load_bytes(&path).unwrap().is_none());
        write_synced(&backup_path(&path), b"old").unwrap();
        write_synced(&temporary_path(&path), b"legacy").unwrap();
        assert_eq!(load_bytes(&path).unwrap().unwrap(), b"legacy");
        save_bytes(&path, b"committed").unwrap();
        assert!(!pending.exists());
        assert!(!temporary_path(&path).exists());
        assert!(!backup_path(&path).exists());
        write_synced(&pending, b"next").unwrap();
        assert_eq!(load_bytes(&path).unwrap().unwrap(), b"committed");
        save_bytes(&path, b"replacement").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn obsolete_file_cleanup_cannot_reverse_a_committed_update() {
        let path = test_path("cleanup");
        let obsolete = backup_path(&path);
        write_synced(&path, b"old").unwrap();
        fs::create_dir(&obsolete).unwrap();
        save_bytes(&path, b"next").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"next");
        fs::remove_dir(obsolete).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_primary_never_reactivates_old_accounts() {
        let path = test_path("invalid");
        write_synced(
            &backup_path(&path),
            &UserDatabase::with_root().encode().unwrap(),
        )
        .unwrap();
        write_synced(&path, b"corrupt").unwrap();
        assert_eq!(load(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        fs::remove_file(backup_path(&path)).unwrap();
        fs::remove_file(path).unwrap();
    }
}
