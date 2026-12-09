#![forbid(unsafe_code)]

use crate::authority::sha256_hex;
use crate::error::{CairnError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

pub const MIN_SQLITE_VERSION_NUMBER: i32 = 3_051_003; // SQLite >= 3.51.3 (WAL-reset bug fixed)

pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "001_initial.sql",
        sql: include_str!("../../../../migrations/001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "002_runtime_metadata.sql",
        sql: include_str!("../../../../migrations/002_runtime_metadata.sql"),
    },
];

pub fn verify_sqlite_runtime() -> Result<String> {
    let ver_num = rusqlite::version_number();
    let ver_str = rusqlite::version().to_string();
    if ver_num < MIN_SQLITE_VERSION_NUMBER {
        return Err(CairnError::storage(format!(
            "bundled SQLite {} ({}) is below minimum 3.51.3",
            ver_str, ver_num
        )));
    }
    Ok(ver_str)
}

pub fn configure_pragmas(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 250;",
    )
    .map_err(|_| CairnError::storage("failed to configure SQLite pragmas"))?;

    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(|_| CairnError::storage("failed to enable SQLite WAL journal mode"))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(CairnError::storage(
            "SQLite WAL mode could not be established on filesystem",
        ));
    }
    Ok(())
}

pub fn apply_migrations(conn: &mut Connection, db_path: &Path, now_ms: i64) -> Result<u32> {
    let has_meta: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|_| CairnError::storage("failed to inspect database schema"))?
        .unwrap_or(false);

    let current_version: u32 = if !has_meta {
        0
    } else {
        // Check if meta.schema_version exists; if DB was initialized by 001_initial.sql without meta rows,
        // detect presence of `objects` table as version 1.
        let recorded: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| CairnError::storage("failed to read schema_version"))?;
        match recorded {
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| CairnError::storage("corrupt schema_version metadata"))?,
            None => {
                let has_objects: bool = conn
                    .query_row(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='objects'",
                        [],
                        |_| Ok(true),
                    )
                    .optional()
                    .map_err(|_| CairnError::storage("failed to inspect objects table"))?
                    .unwrap_or(false);
                if has_objects { 1 } else { 0 }
            }
        }
    };

    let target_version = MIGRATIONS.last().map(|m| m.version).unwrap_or(0);
    if current_version > target_version {
        return Err(CairnError::unsupported_version(
            "database schema version is newer than this binary; downgrade refused",
        ));
    }

    // Verify stored checksums for already-applied migrations (fail closed if deleted once schema >= 2)
    if has_meta && current_version >= 1 {
        for m in MIGRATIONS.iter().filter(|m| m.version <= current_version) {
            let key = format!("migration_{}_sha256", m.version);
            let expected = sha256_hex(m.sql.as_bytes());
            let stored: Option<String> = conn
                .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|_| CairnError::storage("failed to read migration checksum"))?;
            match stored {
                Some(actual) if actual != expected => {
                    return Err(CairnError::storage(
                        "migration checksum mismatch detected; refusing startup",
                    ));
                }
                None if current_version >= 2 => {
                    return Err(CairnError::storage(
                        "migration checksum row missing from schema >= 2; refusing startup",
                    ));
                }
                _ => {}
            }
        }
    }

    // If upgrading an existing non-empty DB, create a pre-migration online backup first.
    if current_version > 0
        && current_version < target_version
        && let Some(parent) = db_path.parent()
    {
        let backup_dir = parent.join("backups");
        crate::worker::sys::ensure_private_dir(&backup_dir)?;
        let backup_path = backup_dir.join(format!(
            "pre-migration-v{}-to-v{}-{}.db",
            current_version, target_version, now_ms
        ));
        crate::store::backup::online_backup(conn, &backup_path)?;
    }

    for m in MIGRATIONS.iter().filter(|m| m.version > current_version) {
        let checksum = sha256_hex(m.sql.as_bytes());
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| CairnError::storage("failed to start migration transaction"))?;
        tx.execute_batch(m.sql)
            .map_err(|_| CairnError::storage("database migration failed"))?;
        // Ensure prior v1 checksum is recorded when migrating from raw v1 DB.
        if current_version == 1 && m.version == 2 {
            let v1_sha = sha256_hex(MIGRATIONS[0].sql.as_bytes());
            tx.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('migration_1_sha256', ?1)",
                params![v1_sha],
            )
            .map_err(|_| CairnError::storage("failed to record v1 checksum"))?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            params![format!("migration_{}_sha256", m.version), checksum],
        )
        .map_err(|_| CairnError::storage("failed to record migration checksum"))?;
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?1)",
            params![m.version.to_string()],
        )
        .map_err(|_| CairnError::storage("failed to update schema_version"))?;
        tx.commit()
            .map_err(|_| CairnError::storage("failed to commit database migration"))?;
    }

    // Verify SQLite integrity on startup
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| CairnError::storage("failed to run SQLite integrity_check"))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(CairnError::storage("SQLite integrity_check failed"));
    }

    Ok(target_version)
}
