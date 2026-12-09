#![forbid(unsafe_code)]

use crate::authority::{compute_event_hash, sha256_hex};
use crate::error::{CairnError, Result};
use crate::store::migrations::{MIGRATIONS, configure_pragmas, verify_sqlite_runtime};
use crate::worker::sys::ensure_private_dir;
use rusqlite::{Connection, OpenFlags, backup};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static BACKUP_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Consistent online backup using SQLite's Online Backup API (safe while WAL is active).
/// Rejects existing destinations and symlinks, creates a unique `0600` temp file before writing,
/// and links atomically without overwriting any racing destination (M-01).
pub fn online_backup(src: &Connection, dest_path: &Path) -> Result<()> {
    if fs::symlink_metadata(dest_path).is_ok() {
        return Err(CairnError::conflict(
            "backup destination already exists (or is a symlink)",
        ));
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let fname = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CairnError::invalid("invalid backup destination file name"))?;
    let seq = BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", fname, std::process::id(), seq));

    // Pre-create temp file exclusively with mode 0600 before SQLite writes any pages.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|_| CairnError::storage("failed to create private backup temp file"))?;

    let backup_res = (|| -> Result<()> {
        let mut dst = Connection::open(&tmp_path)
            .map_err(|_| CairnError::storage("failed to open backup destination database"))?;
        let bk = backup::Backup::new(src, &mut dst)
            .map_err(|_| CairnError::storage("failed to initialize SQLite online backup"))?;
        bk.run_to_completion(64, Duration::from_millis(5), None)
            .map_err(|_| CairnError::storage("SQLite online backup failed"))?;
        Ok(())
    })();
    if let Err(err) = backup_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Non-overwriting atomic publish via hard_link + unlink temp (fails on race with AlreadyExists).
    if let Err(err) = fs::hard_link(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(CairnError::conflict("backup destination already exists"));
        }
        return Err(CairnError::storage(
            "failed to atomically publish backup file",
        ));
    }
    let _ = fs::remove_file(&tmp_path);
    Ok(())
}

/// Strictly read-only offline backup (used only when `cairnrun.lock` is confirmed unheld, H-10).
pub fn offline_readonly_backup(db_path: &Path, dest_path: &Path) -> Result<()> {
    verify_sqlite_runtime()?;
    if !db_path.is_file() {
        return Err(CairnError::not_found("state.db does not exist"));
    }
    let src = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| CairnError::storage("failed to open state.db read-only for backup"))?;
    online_backup(&src, dest_path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreVerification {
    pub sqlite_version: String,
    pub schema_version: u32,
    pub objects_verified: usize,
    pub runs_verified: usize,
    pub calls_verified: usize,
}

/// Restore a backup file into a brand-new private `0700` state directory and verify:
/// 1. SQLite `integrity_check == ok` and `foreign_key_check` is empty
/// 2. `1 <= schema_version <= target_version` and all migration checksums match
/// 3. Every stored object's SHA-256 matches its stored bytes
/// 4. Every run's call journal hash chain verifies from genesis `0*64` and count == `runs.next_ordinal`
pub fn restore_and_verify(backup_file: &Path, target_dir: &Path) -> Result<RestoreVerification> {
    let sqlite_version = verify_sqlite_runtime()?;
    let bmeta = fs::symlink_metadata(backup_file)
        .map_err(|_| CairnError::not_found("backup file does not exist"))?;
    if bmeta.file_type().is_symlink() || !bmeta.is_file() {
        return Err(CairnError::invalid(
            "backup file must be a regular non-symlink file",
        ));
    }
    if fs::symlink_metadata(target_dir).is_ok() {
        return Err(CairnError::conflict(
            "restore target directory must not already exist",
        ));
    }
    fs::create_dir_all(target_dir)
        .map_err(|_| CairnError::storage("failed to create restore directory"))?;
    fs::set_permissions(target_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| CairnError::storage("failed to set restore directory permissions"))?;

    let db_path = target_dir.join("state.db");
    fs::copy(backup_file, &db_path)
        .map_err(|_| CairnError::storage("failed to copy backup into restore directory"))?;
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| CairnError::storage("failed to set restored DB permissions"))?;

    let conn = Connection::open(&db_path)
        .map_err(|_| CairnError::storage("failed to open restored database"))?;
    configure_pragmas(&conn)?;

    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| CairnError::storage("integrity_check failed on restored database"))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(CairnError::storage(
            "restored database failed integrity_check",
        ));
    }

    // Verify zero foreign-key violations (M-06).
    {
        let mut fk_stmt = conn
            .prepare("PRAGMA foreign_key_check")
            .map_err(|_| CairnError::storage("failed to run foreign_key_check"))?;
        let mut fk_rows = fk_stmt
            .query([])
            .map_err(|_| CairnError::storage("failed to query foreign_key_check"))?;
        if fk_rows
            .next()
            .map_err(|_| CairnError::storage("failed to read foreign_key_check"))?
            .is_some()
        {
            return Err(CairnError::storage(
                "restored database failed foreign_key_check",
            ));
        }
    }

    let schema_ver_str: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |r| r.get(0),
        )
        .map_err(|_| CairnError::storage("restored database missing schema_version"))?;
    let schema_version: u32 = schema_ver_str
        .parse()
        .map_err(|_| CairnError::storage("restored database has corrupt schema_version"))?;
    let target_version = MIGRATIONS.last().map(|m| m.version).unwrap_or(0);
    if schema_version == 0 || schema_version > target_version {
        return Err(CairnError::unsupported_version(
            "restored database schema_version is out of supported range",
        ));
    }

    for m in MIGRATIONS.iter().filter(|m| m.version <= schema_version) {
        let key = format!("migration_{}_sha256", m.version);
        let expected = sha256_hex(m.sql.as_bytes());
        let actual: String = conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .map_err(|_| CairnError::storage("restored database missing migration checksum"))?;
        if actual != expected {
            return Err(CairnError::storage(
                "restored database migration checksum mismatch",
            ));
        }
    }

    // Verify all object digests
    let mut objects_verified = 0usize;
    {
        let mut stmt = conn
            .prepare("SELECT id, data, digest FROM objects")
            .map_err(|_| CairnError::storage("failed to query restored objects"))?;
        let mut rows = stmt
            .query([])
            .map_err(|_| CairnError::storage("failed to iterate restored objects"))?;
        while let Some(row) = rows
            .next()
            .map_err(|_| CairnError::storage("failed to read restored object row"))?
        {
            let data: Vec<u8> = row
                .get(1)
                .map_err(|_| CairnError::storage("corrupt object data column"))?;
            let stored_digest: String = row
                .get(2)
                .map_err(|_| CairnError::storage("corrupt object digest column"))?;
            if sha256_hex(&data) != stored_digest {
                return Err(CairnError::storage(
                    "restored object digest verification failed",
                ));
            }
            objects_verified += 1;
        }
    }

    // Verify every run's call journal hash chain AND ordinal count == runs.next_ordinal (M-06).
    let mut runs_verified = 0usize;
    let mut calls_verified = 0usize;
    {
        let mut run_stmt = conn
            .prepare("SELECT id, next_ordinal FROM runs ORDER BY id")
            .map_err(|_| CairnError::storage("failed to query restored runs"))?;
        let run_rows: Vec<(String, i64)> = run_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| CairnError::storage("failed to map restored runs"))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| CairnError::storage("failed to collect restored runs"))?;

        let mut call_stmt = conn
            .prepare(
                "SELECT c.ordinal, d.operation, d.object_id, c.status, c.argument_digest, \
                 c.response, c.previous_hash, c.event_hash \
                 FROM calls c JOIN call_details d ON c.run_id=d.run_id AND c.ordinal=d.ordinal \
                 WHERE c.run_id=?1 ORDER BY c.ordinal ASC",
            )
            .map_err(|_| CairnError::storage("failed to query restored calls"))?;

        for (run_id, recorded_next_ord) in run_rows {
            let mut prev = "0".repeat(64);
            let mut expected_ord = 0i64;
            let mut rows = call_stmt
                .query([&run_id])
                .map_err(|_| CairnError::storage("failed to iterate restored calls"))?;
            while let Some(row) = rows
                .next()
                .map_err(|_| CairnError::storage("failed to read restored call row"))?
            {
                let ordinal: i64 = row
                    .get(0)
                    .map_err(|_| CairnError::storage("corrupt call ordinal"))?;
                let operation: String = row
                    .get(1)
                    .map_err(|_| CairnError::storage("corrupt call operation"))?;
                let object_id: String = row
                    .get(2)
                    .map_err(|_| CairnError::storage("corrupt call object_id"))?;
                let status: String = row
                    .get(3)
                    .map_err(|_| CairnError::storage("corrupt call status"))?;
                let arg_digest: String = row
                    .get(4)
                    .map_err(|_| CairnError::storage("corrupt call argument_digest"))?;
                let response: Vec<u8> = row
                    .get(5)
                    .map_err(|_| CairnError::storage("corrupt call response"))?;
                let previous_hash: String = row
                    .get(6)
                    .map_err(|_| CairnError::storage("corrupt call previous_hash"))?;
                let event_hash: String = row
                    .get(7)
                    .map_err(|_| CairnError::storage("corrupt call event_hash"))?;
                if ordinal != expected_ord || previous_hash != prev {
                    return Err(CairnError::storage(
                        "restored call journal sequence/link verification failed",
                    ));
                }
                let resp_sha = sha256_hex(&response);
                let recomputed = compute_event_hash(
                    &prev,
                    &run_id,
                    ordinal,
                    &operation,
                    &object_id,
                    &status,
                    &arg_digest,
                    &resp_sha,
                );
                if recomputed != event_hash {
                    return Err(CairnError::storage(
                        "restored call journal event_hash verification failed",
                    ));
                }
                prev = event_hash;
                expected_ord += 1;
                calls_verified += 1;
            }
            if expected_ord != recorded_next_ord {
                return Err(CairnError::storage(
                    "restored call count does not match runs.next_ordinal (tail truncation detected)",
                ));
            }
            runs_verified += 1;
        }
    }

    Ok(RestoreVerification {
        sqlite_version,
        schema_version,
        objects_verified,
        runs_verified,
        calls_verified,
    })
}
