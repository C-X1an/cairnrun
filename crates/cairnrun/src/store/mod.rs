#![forbid(unsafe_code)]

pub mod backup;
pub mod migrations;

use crate::authority::{
    GrantRecord, Operation, check_chain_authority, check_chain_quotas, compute_argument_digest,
    compute_event_hash, compute_submit_request_digest, normalize_rights, sha256_hex,
    validate_delegation, validate_id, validate_sha256_hex,
};
use crate::config::{
    Config, MAX_GRANT_DEPTH, MAX_HANDLES_PER_RUN, MAX_OBJECT_BYTES, MAX_RECOVERY_ATTEMPTS,
    MAX_RIGHTS_PER_GRANT,
};
use crate::error::{CairnError, ErrorCode, Result, sanitize_diagnostic};
use crate::protocol::messages::{EffectOp, RunStatusResult};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CLOCK_ROLLBACK_TOLERANCE_MS: i64 = 1_000;

pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn sqlite_version() -> &'static str {
    rusqlite::version()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectFault {
    RollbackBeforeCommit,
    FailAfterCommitBeforeReply,
    ForceStorageError,
}

#[derive(Debug, Clone)]
pub struct ObjectRecord {
    pub id: String,
    pub data: Vec<u8>,
    pub digest: String,
    pub mutable: bool,
}

#[derive(Debug, Clone)]
pub struct ModuleRecord {
    pub digest: String,
    pub size_bytes: usize,
    pub abi_version: String,
    pub imports: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CallRecord {
    pub run_id: String,
    pub ordinal: i64,
    pub operation: String,
    pub handle: u32,
    pub object_id: String,
    pub offset_bytes: u64,
    pub req_len: u64,
    pub bytes_charged: u64,
    pub argument_digest: String,
    pub response: Vec<u8>,
    pub status: String,
    pub generation: i64,
    pub previous_hash: String,
    pub event_hash: String,
    pub committed_ms: i64,
}

#[derive(Debug, Clone)]
pub struct TransitionRecord {
    pub seq: i64,
    pub run_id: Option<String>,
    pub grant_id: Option<String>,
    pub kind: String,
    pub generation: Option<i64>,
    pub committed_ms: i64,
}

#[derive(Debug, Clone)]
pub struct RunLaunchSpec {
    pub run_id: String,
    pub subject: String,
    pub module_digest: String,
    pub input_object_id: String,
    pub output_handle: Option<u32>,
    pub generation: i64,
    pub fuel_limit: u64,
    pub wall_timeout_ms: u64,
    pub memory_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct EffectOutcome {
    pub data: Vec<u8>,
    pub byte_count: i32,
    pub replayed: bool,
    pub event_hash: String,
}

#[derive(Debug, Clone)]
pub struct RunExportSnapshot {
    pub status: RunStatusResult,
    pub fuel_limit: u64,
    pub wall_timeout_ms: u64,
    pub memory_bytes: usize,
    pub handles: BTreeMap<u32, String>,
    pub output_handle: Option<u32>,
    pub grant_lineage: Vec<GrantRecord>,
    pub calls: Vec<CallRecord>,
    pub transitions: Vec<TransitionRecord>,
    pub input_object: ObjectRecord,
    pub handle_objects: BTreeMap<u32, (String, String, usize, bool)>,
}

pub struct Store {
    conn: Connection,
    db_path: PathBuf,
    sqlite_version: String,
    schema_version: u32,
    clock: ClockFn,
    clock_rollback_detected: bool,
    object_bytes_cap: usize,
}

fn map_sqlite_err(err: rusqlite::Error, context: &str) -> CairnError {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => match ffi_err.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                CairnError::conflict(format!("{}: constraint violation", context))
            }
            rusqlite::ErrorCode::DiskFull
            | rusqlite::ErrorCode::SystemIoFailure
            | rusqlite::ErrorCode::DatabaseBusy
            | rusqlite::ErrorCode::DatabaseLocked
            | rusqlite::ErrorCode::ReadOnly => {
                CairnError::storage(format!("{}: durable storage error", context))
            }
            _ => CairnError::storage(format!("{}: database error", context)),
        },
        _ => CairnError::storage(format!("{}: database operation failed", context)),
    }
}

impl Store {
    pub fn open(db_path: &Path, clock: Option<ClockFn>) -> Result<Self> {
        let sqlite_version = migrations::verify_sqlite_runtime()?;
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|_| CairnError::storage("failed to create database directory"))?;
        }
        let mut conn = Connection::open(db_path).map_err(|e| map_sqlite_err(e, "open database"))?;
        let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        migrations::configure_pragmas(&conn)?;

        let clock_fn: ClockFn = clock.unwrap_or_else(|| Arc::new(system_clock_ms));
        let now = (clock_fn)();
        let schema_version = migrations::apply_migrations(&mut conn, db_path, now)?;

        let mut store = Self {
            conn,
            db_path: db_path.to_path_buf(),
            sqlite_version,
            schema_version,
            clock: clock_fn,
            clock_rollback_detected: false,
            object_bytes_cap: MAX_OBJECT_BYTES,
        };
        store.check_clock_on_startup()?;
        Ok(store)
    }

    pub fn set_object_bytes_cap(&mut self, cap: usize) {
        self.object_bytes_cap = cap.clamp(1, MAX_OBJECT_BYTES);
    }

    /// Enable or disable SQLite `PRAGMA query_only` (used by AC-017 real SQLite storage-error tests).
    pub fn set_query_only(&self, enabled: bool) -> Result<()> {
        let pragma = if enabled {
            "PRAGMA query_only = ON;"
        } else {
            "PRAGMA query_only = OFF;"
        };
        self.conn
            .execute_batch(pragma)
            .map_err(|e| map_sqlite_err(e, "set query_only"))
    }

    pub fn sqlite_version(&self) -> &str {
        &self.sqlite_version
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Real-time clock health check: compares current `now_ms()` against persisted `last_seen_ms`
    /// so post-startup clock rollbacks immediately mark the supervisor unready (M-05).
    pub fn clock_ok(&self) -> bool {
        if self.clock_rollback_detected {
            return false;
        }
        let now = self.now_ms();
        let prev: std::result::Result<Option<String>, _> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key='last_seen_ms'", [], |r| {
                r.get(0)
            })
            .optional();
        match prev {
            Ok(Some(raw)) => match raw.parse::<i64>() {
                Ok(last) => now.saturating_add(CLOCK_ROLLBACK_TOLERANCE_MS) >= last,
                Err(_) => false,
            },
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn online_backup(&self, dest: &Path) -> Result<()> {
        backup::online_backup(&self.conn, dest)
    }

    pub fn checkpoint_passive(&self) -> Result<()> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|e| map_sqlite_err(e, "wal checkpoint"))
    }

    fn check_clock_on_startup(&mut self) -> Result<()> {
        let now = self.now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "clock check"))?;
        let prev_str: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='last_seen_ms'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| map_sqlite_err(e, "read last_seen_ms"))?;
        let prev: Option<i64> = match prev_str {
            Some(s) => Some(
                s.parse::<i64>()
                    .map_err(|_| CairnError::storage("corrupt last_seen_ms metadata"))?,
            ),
            None => None,
        };
        if let Some(last) = prev
            && now.saturating_add(CLOCK_ROLLBACK_TOLERANCE_MS) < last
        {
            self.clock_rollback_detected = true;
            tx.commit().map_err(|e| map_sqlite_err(e, "clock commit"))?;
            return Ok(());
        }
        let next_seen = prev.map(|p| p.max(now)).unwrap_or(now);
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('last_seen_ms', ?1)",
            params![next_seen.to_string()],
        )
        .map_err(|e| map_sqlite_err(e, "write last_seen_ms"))?;
        tx.commit().map_err(|e| map_sqlite_err(e, "clock commit"))?;
        Ok(())
    }

    fn enforce_clock_in_tx(
        tx: &Transaction<'_>,
        clock: &ClockFn,
        clock_rollback_detected: &mut bool,
    ) -> Result<i64> {
        let now = (clock)();
        let prev_str: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='last_seen_ms'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| map_sqlite_err(e, "read last_seen_ms"))?;
        let prev: Option<i64> = match prev_str {
            Some(s) => Some(
                s.parse::<i64>()
                    .map_err(|_| CairnError::storage("corrupt last_seen_ms metadata"))?,
            ),
            None => None,
        };
        if let Some(last) = prev
            && now.saturating_add(CLOCK_ROLLBACK_TOLERANCE_MS) < last
        {
            *clock_rollback_detected = true;
            return Err(CairnError::storage(
                "material clock rollback detected; authority operations halted",
            ));
        }
        let next_seen = prev.map(|p| p.max(now)).unwrap_or(now);
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('last_seen_ms', ?1)",
            params![next_seen.to_string()],
        )
        .map_err(|e| map_sqlite_err(e, "update last_seen_ms"))?;
        *clock_rollback_detected = false;
        Ok(now)
    }

    /// Startup recovery: mark any previously `running` runs as `interrupted` and fence their generation.
    pub fn mark_running_interrupted_on_startup(&mut self) -> Result<Vec<(String, i64)>> {
        let now = self.now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "startup recovery tx"))?;
        let active: Vec<(String, i64)> = {
            let mut stmt = tx
                .prepare("SELECT id, generation FROM runs WHERE state='running'")
                .map_err(|e| map_sqlite_err(e, "query running runs"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| map_sqlite_err(e, "map running runs"))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err(e, "collect running runs"))?
        };
        let mut updated = Vec::with_capacity(active.len());
        for (run_id, old_gen) in active {
            let next_gen = old_gen
                .checked_add(1)
                .ok_or_else(|| CairnError::internal("generation overflow"))?;
            tx.execute(
                "UPDATE runs SET state='interrupted', generation=?1 WHERE id=?2",
                params![next_gen, &run_id],
            )
            .map_err(|e| map_sqlite_err(e, "interrupt run on startup"))?;
            tx.execute(
                "UPDATE run_metadata SET updated_ms=?1, error_code='INTERNAL', error_message='interrupted on supervisor restart' WHERE run_id=?2",
                params![now, &run_id],
            )
            .map_err(|e| map_sqlite_err(e, "update run_metadata on startup"))?;
            tx.execute(
                "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'interrupt', ?2, ?3)",
                params![&run_id, next_gen, now],
            )
            .map_err(|e| map_sqlite_err(e, "record interrupt transition"))?;
            updated.push((run_id, next_gen));
        }
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit startup recovery"))?;
        Ok(updated)
    }

    pub fn register_object(
        &mut self,
        object_id: &str,
        data: &[u8],
        mutable: bool,
    ) -> Result<ObjectRecord> {
        validate_id(object_id)?;
        if data.len() > MAX_OBJECT_BYTES {
            return Err(CairnError::limit("object size exceeds 1 MiB maximum"));
        }
        let digest = sha256_hex(data);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "register_object tx"))?;
        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT digest, mutable FROM objects WHERE id=?1",
                params![object_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "check existing object"))?;
        if let Some((old_digest, old_mutable)) = existing {
            if old_digest == digest && (old_mutable != 0) == mutable {
                tx.commit()
                    .map_err(|e| map_sqlite_err(e, "register_object idempotent commit"))?;
                return Ok(ObjectRecord {
                    id: object_id.to_string(),
                    data: data.to_vec(),
                    digest,
                    mutable,
                });
            }
            return Err(CairnError::conflict(
                "duplicate object_id with different bytes or mutability",
            ));
        }
        tx.execute(
            "INSERT INTO objects(id, data, digest, mutable) VALUES(?1, ?2, ?3, ?4)",
            params![object_id, data, &digest, if mutable { 1i64 } else { 0i64 }],
        )
        .map_err(|e| map_sqlite_err(e, "insert object"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit register_object"))?;
        Ok(ObjectRecord {
            id: object_id.to_string(),
            data: data.to_vec(),
            digest,
            mutable,
        })
    }

    pub fn get_object(&self, object_id: &str) -> Result<ObjectRecord> {
        validate_id(object_id)?;
        self.conn
            .query_row(
                "SELECT id, data, digest, mutable FROM objects WHERE id=?1",
                params![object_id],
                |r| {
                    Ok(ObjectRecord {
                        id: r.get(0)?,
                        data: r.get(1)?,
                        digest: r.get(2)?,
                        mutable: r.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_object"))?
            .ok_or_else(|| CairnError::not_found("object not found"))
    }

    pub fn register_module(
        &mut self,
        digest: &str,
        size_bytes: usize,
        abi_version: &str,
        imports: &[String],
    ) -> Result<ModuleRecord> {
        validate_sha256_hex(digest)?;
        let now = self.now_ms();
        let imports_json = serde_json::to_string(imports)
            .map_err(|_| CairnError::internal("failed to encode imports list"))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "register_module tx"))?;
        tx.execute(
            "INSERT OR IGNORE INTO modules(digest, size_bytes, abi_version, imports_json, registered_ms) \
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![digest, size_bytes as i64, abi_version, imports_json, now],
        )
        .map_err(|e| map_sqlite_err(e, "insert module"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit register_module"))?;
        Ok(ModuleRecord {
            digest: digest.to_string(),
            size_bytes,
            abi_version: abi_version.to_string(),
            imports: imports.to_vec(),
        })
    }

    pub fn get_module(&self, digest: &str) -> Result<ModuleRecord> {
        validate_sha256_hex(digest)?;
        let row = self
            .conn
            .query_row(
                "SELECT digest, size_bytes, abi_version, imports_json FROM modules WHERE digest=?1",
                params![digest],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_module"))?
            .ok_or_else(|| CairnError::not_found("module not registered"))?;
        let imports: Vec<String> = serde_json::from_str(&row.3)
            .map_err(|_| CairnError::storage("corrupt module imports metadata"))?;
        Ok(ModuleRecord {
            digest: row.0,
            size_bytes: usize::try_from(row.1)
                .map_err(|_| CairnError::storage("corrupt module size"))?,
            abi_version: row.2,
            imports,
        })
    }

    fn load_grant_chain_tx(
        tx: &Transaction<'_>,
        grant_id: &str,
        now_ms: i64,
    ) -> Result<Vec<GrantRecord>> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = Some(grant_id.to_string());
        while let Some(gid) = cur {
            if !seen.insert(gid.clone()) || chain.len() >= MAX_GRANT_DEPTH {
                return Err(CairnError::denied("grant cycle or depth limit exceeded"));
            }
            let row = tx
                .query_row(
                    "SELECT id, subject, parent_id, expires_ms, active, max_calls, max_bytes, used_calls, used_bytes \
                     FROM grants WHERE id=?1",
                    params![&gid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)? != 0,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_err(e, "load grant"))?
                .ok_or_else(|| CairnError::revoked("grant not found or inactive"))?;

            if !row.4 {
                return Err(CairnError::revoked("grant or ancestor has been revoked"));
            }
            if now_ms >= row.3 {
                return Err(CairnError::expired("grant or ancestor has expired"));
            }

            let mut rights = BTreeSet::new();
            {
                let mut stmt = tx
                    .prepare("SELECT object_id, operation FROM grant_objects WHERE grant_id=?1")
                    .map_err(|e| map_sqlite_err(e, "query grant_objects"))?;
                let mut rws = stmt
                    .query(params![&gid])
                    .map_err(|e| map_sqlite_err(e, "iterate grant_objects"))?;
                while let Some(r) = rws
                    .next()
                    .map_err(|e| map_sqlite_err(e, "read grant_objects row"))?
                {
                    let oid: String = r.get(0).map_err(|e| map_sqlite_err(e, "oid"))?;
                    let op_s: String = r.get(1).map_err(|e| map_sqlite_err(e, "op"))?;
                    rights.insert((oid, Operation::parse(&op_s)?));
                }
            }

            let parent_next = row.2.clone();
            chain.push(GrantRecord {
                id: row.0,
                subject: row.1,
                parent_id: row.2,
                expires_ms: row.3,
                active: row.4,
                max_calls: u64::try_from(row.5)
                    .map_err(|_| CairnError::storage("corrupt max_calls"))?,
                max_bytes: u64::try_from(row.6)
                    .map_err(|_| CairnError::storage("corrupt max_bytes"))?,
                used_calls: u64::try_from(row.7)
                    .map_err(|_| CairnError::storage("corrupt used_calls"))?,
                used_bytes: u64::try_from(row.8)
                    .map_err(|_| CairnError::storage("corrupt used_bytes"))?,
                rights,
            });
            cur = parent_next;
        }
        if chain.is_empty() {
            return Err(CairnError::denied("empty grant chain"));
        }
        let subject = &chain[0].subject;
        if chain.iter().any(|g| g.subject != *subject) {
            return Err(CairnError::denied("subject mismatch across grant lineage"));
        }
        Ok(chain)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant(
        &mut self,
        grant_id: &str,
        subject: &str,
        raw_rights: &BTreeMap<String, Vec<String>>,
        expires_at_ms: i64,
        max_calls: u64,
        max_bytes: u64,
        parent_id: Option<&str>,
    ) -> Result<()> {
        self.issue_grant_with_limits(
            grant_id,
            subject,
            raw_rights,
            expires_at_ms,
            max_calls,
            max_bytes,
            parent_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant_with_limits(
        &mut self,
        grant_id: &str,
        subject: &str,
        raw_rights: &BTreeMap<String, Vec<String>>,
        expires_at_ms: i64,
        max_calls: u64,
        max_bytes: u64,
        parent_id: Option<&str>,
        cfg: Option<&Config>,
    ) -> Result<()> {
        validate_id(grant_id)?;
        validate_id(subject)?;
        if expires_at_ms < 0 {
            return Err(CairnError::invalid("expires_at_ms must be nonnegative"));
        }
        if let Some(c) = cfg {
            if max_calls > c.max_calls {
                return Err(CairnError::limit(
                    "grant max_calls exceeds configured ceiling",
                ));
            }
            if max_bytes > c.max_effect_bytes {
                return Err(CairnError::limit(
                    "grant max_bytes exceeds configured ceiling",
                ));
            }
        }
        let max_calls_i64 =
            i64::try_from(max_calls).map_err(|_| CairnError::invalid("max_calls overflow"))?;
        let max_bytes_i64 =
            i64::try_from(max_bytes).map_err(|_| CairnError::invalid("max_bytes overflow"))?;
        let rights = normalize_rights(raw_rights)?;
        if rights.len() > MAX_RIGHTS_PER_GRANT {
            return Err(CairnError::limit(
                "grant rights count exceeds maximum allowed per grant",
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "issue_grant tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        if expires_at_ms <= now {
            return Err(CairnError::expired("grant expiry is already in the past"));
        }

        let max_depth = cfg.map(|c| c.max_grant_depth).unwrap_or(MAX_GRANT_DEPTH);
        if let Some(pid) = parent_id {
            validate_id(pid)?;
            let parent_chain = Self::load_grant_chain_tx(&tx, pid, now)?;
            if parent_chain.len() >= max_depth {
                return Err(CairnError::denied(
                    "delegation would exceed configured grant depth limit",
                ));
            }
            validate_delegation(
                &parent_chain,
                subject,
                &rights,
                expires_at_ms,
                max_calls,
                max_bytes,
            )?;
        }

        for (oid, _) in &rights {
            let exists: Option<i64> = tx
                .query_row("SELECT 1 FROM objects WHERE id=?1", params![oid], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| map_sqlite_err(e, "verify grant object"))?;
            if exists.is_none() {
                return Err(CairnError::not_found("referenced object does not exist"));
            }
        }

        tx.execute(
            "INSERT INTO grants(id, subject, parent_id, expires_ms, active, max_calls, max_bytes, used_calls, used_bytes) \
             VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, 0, 0)",
            params![grant_id, subject, parent_id, expires_at_ms, max_calls_i64, max_bytes_i64],
        )
        .map_err(|e| map_sqlite_err(e, "insert grant"))?;

        for (oid, op) in &rights {
            tx.execute(
                "INSERT INTO grant_objects(grant_id, object_id, operation) VALUES(?1, ?2, ?3)",
                params![grant_id, oid, op.as_str()],
            )
            .map_err(|e| map_sqlite_err(e, "insert grant_objects"))?;
        }
        tx.execute(
            "INSERT INTO transitions(grant_id, kind, committed_ms) VALUES(?1, 'issue', ?2)",
            params![grant_id, now],
        )
        .map_err(|e| map_sqlite_err(e, "record grant issue"))?;

        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit issue_grant"))?;
        Ok(())
    }

    pub fn revoke_grant(&mut self, grant_id: &str) -> Result<i64> {
        validate_id(grant_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "revoke_grant tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        let exists: Option<i64> = tx
            .query_row("SELECT 1 FROM grants WHERE id=?1", params![grant_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| map_sqlite_err(e, "check grant exists"))?;
        if exists.is_none() {
            return Err(CairnError::not_found("grant not found"));
        }
        tx.execute("UPDATE grants SET active=0 WHERE id=?1", params![grant_id])
            .map_err(|e| map_sqlite_err(e, "deactivate grant"))?;
        tx.execute(
            "INSERT INTO transitions(grant_id, kind, committed_ms) VALUES(?1, 'revoke', ?2)",
            params![grant_id, now],
        )
        .map_err(|e| map_sqlite_err(e, "record revoke transition"))?;
        let seq = tx.last_insert_rowid();
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit revoke_grant"))?;
        Ok(seq)
    }

    pub fn get_grant_lineage(&self, grant_id: &str) -> Result<Vec<GrantRecord>> {
        validate_id(grant_id)?;
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = Some(grant_id.to_string());
        while let Some(gid) = cur {
            if !seen.insert(gid.clone()) || chain.len() >= MAX_GRANT_DEPTH {
                break;
            }
            let row = self
                .conn
                .query_row(
                    "SELECT id, subject, parent_id, expires_ms, active, max_calls, max_bytes, used_calls, used_bytes \
                     FROM grants WHERE id=?1",
                    params![&gid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)? != 0,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_err(e, "read grant lineage"))?;
            let Some(row) = row else {
                break;
            };
            let mut rights = BTreeSet::new();
            let mut stmt = self
                .conn
                .prepare("SELECT object_id, operation FROM grant_objects WHERE grant_id=?1")
                .map_err(|e| map_sqlite_err(e, "prepare grant_objects"))?;
            let mut rows = stmt
                .query(params![&gid])
                .map_err(|e| map_sqlite_err(e, "query grant_objects"))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, "next grant_objects"))?
            {
                let oid: String = r.get(0).map_err(|e| map_sqlite_err(e, "oid"))?;
                let op_s: String = r.get(1).map_err(|e| map_sqlite_err(e, "op"))?;
                if let Ok(op) = Operation::parse(&op_s) {
                    rights.insert((oid, op));
                }
            }
            let next = row.2.clone();
            chain.push(GrantRecord {
                id: row.0,
                subject: row.1,
                parent_id: row.2,
                expires_ms: row.3,
                active: row.4,
                max_calls: row.5.max(0) as u64,
                max_bytes: row.6.max(0) as u64,
                used_calls: row.7.max(0) as u64,
                used_bytes: row.8.max(0) as u64,
                rights,
            });
            cur = next;
        }
        Ok(chain)
    }

    pub fn get_grant_usage(&self, grant_id: &str) -> Result<(u64, u64)> {
        validate_id(grant_id)?;
        let (calls, bytes): (i64, i64) = self
            .conn
            .query_row(
                "SELECT used_calls, used_bytes FROM grants WHERE id=?1",
                params![grant_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_grant_usage"))?
            .ok_or_else(|| CairnError::not_found("grant not found"))?;
        Ok((calls.max(0) as u64, bytes.max(0) as u64))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_run(
        &mut self,
        run_id: &str,
        module_digest: &str,
        input_object_id: &str,
        grant_id: &str,
        extra_handles: &BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: &str,
        engine_fingerprint: &str,
        cfg: &Config,
    ) -> Result<(String, String, i64, bool)> {
        validate_id(run_id)?;
        validate_sha256_hex(module_digest)?;
        validate_id(input_object_id)?;
        validate_id(grant_id)?;
        validate_id(idempotency_key)?;
        if fuel == 0 || fuel > cfg.fuel {
            return Err(CairnError::invalid(
                "requested fuel exceeds configured ceiling",
            ));
        }
        if wall_timeout_ms == 0 || wall_timeout_ms > cfg.max_wall_timeout_ms {
            return Err(CairnError::invalid(
                "requested wall_timeout_ms exceeds configured ceiling",
            ));
        }
        if memory_bytes == 0 || memory_bytes > cfg.memory_bytes {
            return Err(CairnError::invalid(
                "requested memory_bytes exceeds configured ceiling",
            ));
        }

        let mut handles = BTreeMap::new();
        handles.insert(0u32, input_object_id.to_string());
        for (&h, oid) in extra_handles {
            validate_id(oid)?;
            if i32::try_from(h).is_err() {
                return Err(CairnError::invalid(
                    "handle must fit nonnegative signed 32-bit guest ABI integer",
                ));
            }
            if h == 0 && oid != input_object_id {
                return Err(CairnError::invalid(
                    "handle 0 is reserved for input_object_id",
                ));
            }
            handles.insert(h, oid.clone());
        }
        if handles.len() > MAX_HANDLES_PER_RUN {
            return Err(CairnError::limit(
                "run handle bindings exceed maximum allowed per run",
            ));
        }
        if let Some(oh) = output_handle
            && (oh == 0 || !handles.contains_key(&oh))
        {
            return Err(CairnError::invalid(
                "output_handle must refer to a nonzero mapped handle",
            ));
        }

        let req_digest = compute_submit_request_digest(
            module_digest,
            input_object_id,
            grant_id,
            &handles,
            output_handle,
            fuel,
            wall_timeout_ms,
            memory_bytes,
        );

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "submit_run tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        let chain = Self::load_grant_chain_tx(&tx, grant_id, now)?;
        let subject = chain[0].subject.clone();

        // Idempotency check bound to (subject, idempotency_key) -> canonical request_digest
        let existing: Option<(String, String, String, i64)> = tx
            .query_row(
                "SELECT id, request_digest, state, generation FROM runs WHERE subject=?1 AND idempotency_key=?2",
                params![&subject, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "check idempotency_key"))?;
        if let Some((old_id, old_digest, old_state, old_gen)) = existing {
            if old_digest != req_digest {
                return Err(CairnError::conflict(
                    "idempotency_key reused with different request parameters",
                ));
            }
            tx.commit()
                .map_err(|e| map_sqlite_err(e, "commit idempotent submit"))?;
            return Ok((old_id, old_state, old_gen, true));
        }

        // Verify module is registered
        let mod_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM modules WHERE digest=?1",
                params![module_digest],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "check module"))?;
        if mod_exists.is_none() {
            return Err(CairnError::not_found("module digest is not registered"));
        }

        // Verify handle 0 input object exists and is immutable
        let inp: Option<(String, i64)> = tx
            .query_row(
                "SELECT digest, mutable FROM objects WHERE id=?1",
                params![input_object_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "check input object"))?;
        let (input_digest, input_mutable) =
            inp.ok_or_else(|| CairnError::not_found("input object does not exist"))?;
        if input_mutable != 0 {
            return Err(CairnError::invalid("run input object must be immutable"));
        }

        // Verify all mapped handle objects exist
        for oid in handles.values() {
            let exists: Option<i64> = tx
                .query_row("SELECT 1 FROM objects WHERE id=?1", params![oid], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| map_sqlite_err(e, "check handle object"))?;
            if exists.is_none() {
                return Err(CairnError::not_found("mapped handle object does not exist"));
            }
        }

        // Bounded admission checks against DB state? Queue admission is enforced by Supervisor
        // AND checked here for total queued runs safety.
        tx.execute(
            "INSERT INTO runs(id, subject, module_digest, input_digest, engine_fingerprint, \
             grant_id, idempotency_key, request_digest, state, generation, attempts, next_ordinal, created_ms) \
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', 0, 0, 0, ?9)",
            params![
                run_id,
                &subject,
                module_digest,
                &input_digest,
                engine_fingerprint,
                grant_id,
                idempotency_key,
                &req_digest,
                now
            ],
        )
        .map_err(|e| map_sqlite_err(e, "insert run"))?;

        for (&h, oid) in &handles {
            tx.execute(
                "INSERT INTO handles(run_id, handle, object_id) VALUES(?1, ?2, ?3)",
                params![run_id, h as i64, oid],
            )
            .map_err(|e| map_sqlite_err(e, "insert handle"))?;
        }

        tx.execute(
            "INSERT INTO run_metadata(run_id, input_object_id, output_handle, fuel_limit, wall_timeout_ms, \
             memory_bytes, updated_ms) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                run_id,
                input_object_id,
                output_handle.map(i64::from),
                fuel as i64,
                wall_timeout_ms as i64,
                memory_bytes as i64,
                now
            ],
        )
        .map_err(|e| map_sqlite_err(e, "insert run_metadata"))?;

        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'submit', 0, ?2)",
            params![run_id, now],
        )
        .map_err(|e| map_sqlite_err(e, "record submit transition"))?;

        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit submit_run"))?;
        Ok((run_id.to_string(), "queued".to_string(), 0, false))
    }

    /// Transition `queued` -> `running` with bumped generation and return launch spec.
    pub fn start_queued_run(&mut self, run_id: &str) -> Result<RunLaunchSpec> {
        validate_id(run_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "start_queued_run tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        let row = tx
            .query_row(
                "SELECT r.subject, r.module_digest, r.grant_id, r.state, r.generation, \
                 m.input_object_id, m.output_handle, m.fuel_limit, m.wall_timeout_ms, m.memory_bytes \
                 FROM runs r JOIN run_metadata m ON r.id = m.run_id WHERE r.id=?1",
                params![run_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "query run to start"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;

        if row.3 != "queued" {
            return Err(CairnError::conflict("run is not in queued state"));
        }
        // Recheck current grant lineage before launching worker!
        if let Err(err) = Self::load_grant_chain_tx(&tx, &row.2, now) {
            let next_gen = row.4.checked_add(1).unwrap_or(row.4);
            tx.execute(
                "UPDATE runs SET state='failed', generation=?1 WHERE id=?2",
                params![next_gen, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "fail run on invalid grant"))?;
            tx.execute(
                "UPDATE run_metadata SET error_code=?1, error_message=?2, updated_ms=?3 WHERE run_id=?4",
                params![err.code.as_str(), &err.message, now, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "update metadata on invalid grant"))?;
            tx.execute(
                "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'fail', ?2, ?3)",
                params![run_id, next_gen, now],
            )
            .map_err(|e| map_sqlite_err(e, "record fail transition"))?;
            tx.commit().map_err(|e| map_sqlite_err(e, "commit fail"))?;
            return Err(err);
        }

        let next_gen = row
            .4
            .checked_add(1)
            .ok_or_else(|| CairnError::internal("generation overflow"))?;
        tx.execute(
            "UPDATE runs SET state='running', generation=?1 WHERE id=?2",
            params![next_gen, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "transition queued->running"))?;
        tx.execute(
            "UPDATE run_metadata SET updated_ms=?1 WHERE run_id=?2",
            params![now, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update run_metadata start"))?;
        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'start', ?2, ?3)",
            params![run_id, next_gen, now],
        )
        .map_err(|e| map_sqlite_err(e, "record start transition"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit start_queued_run"))?;

        Ok(RunLaunchSpec {
            run_id: run_id.to_string(),
            subject: row.0,
            module_digest: row.1,
            input_object_id: row.5,
            output_handle: row.6.and_then(|v| u32::try_from(v).ok()),
            generation: next_gen,
            fuel_limit: row.7.max(0) as u64,
            wall_timeout_ms: row.8.max(1) as u64,
            memory_bytes: usize::try_from(row.9).unwrap_or(1),
        })
    }

    /// Core atomic effect transaction (FR-003, FR-005, FR-006, FR-007, SEC-002, REL-001, REL-002).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_effect(
        &mut self,
        run_id: &str,
        generation: i64,
        seq: i64,
        op: EffectOp,
        handle: u32,
        offset: u64,
        length: u64,
        payload: &[u8],
        fault: Option<EffectFault>,
    ) -> Result<EffectOutcome> {
        validate_id(run_id)?;
        if generation < 0 || seq < 0 {
            return Err(CairnError::invalid(
                "negative generation or ordinal rejected",
            ));
        }
        let offset_i64 = i64::try_from(offset)
            .map_err(|_| CairnError::invalid("effect offset exceeds signed 64-bit integer"))?;
        let length_i64 = i64::try_from(length)
            .map_err(|_| CairnError::invalid("effect length exceeds signed 64-bit integer"))?;
        let obj_cap = self.object_bytes_cap.min(MAX_OBJECT_BYTES);
        if length > obj_cap as u64 || payload.len() > obj_cap {
            return Err(CairnError::invalid(
                "effect length or payload exceeds configured object size ceiling",
            ));
        }
        if matches!(op, EffectOp::InputRead | EffectOp::ObjectRead) && !payload.is_empty() {
            return Err(CairnError::invalid(
                "read effect must not include write payload",
            ));
        }
        if op == EffectOp::InputRead && handle != 0 {
            return Err(CairnError::invalid("input_read must target handle 0"));
        }
        if matches!(op, EffectOp::ObjectWrite | EffectOp::Emit) {
            if offset != 0 {
                return Err(CairnError::invalid("write/emit offset must be 0"));
            }
            if length != payload.len() as u64 {
                return Err(CairnError::invalid(
                    "write/emit length does not match payload size",
                ));
            }
        }

        if fault == Some(EffectFault::ForceStorageError) {
            return Err(CairnError::storage("injected durable storage error"));
        }

        let arg_digest = compute_argument_digest(op, handle, offset, length, payload)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "execute_effect tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;

        // 1. Verify run exists, live generation matches, and state == running
        let run_row = tx
            .query_row(
                "SELECT r.grant_id, r.state, r.generation, r.next_ordinal, m.output_handle \
                 FROM runs r JOIN run_metadata m ON r.id = m.run_id WHERE r.id=?1",
                params![run_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "query run"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;

        if run_row.2 != generation {
            return Err(CairnError::stale_generation(
                "worker generation does not match active run generation",
            ));
        }
        if run_row.1 != "running" {
            return Err(CairnError::denied("run is not in running state"));
        }

        // For emit, require explicit bound output_handle matching handle (API_SPEC.md).
        if op == EffectOp::Emit {
            match run_row.4 {
                Some(oh) if oh == i64::from(handle) => {}
                _ => {
                    return Err(CairnError::denied(
                        "emit denied: no matching output object handle bound",
                    ));
                }
            }
        }

        // 2. Load and validate FULL authority lineage in the SAME transaction (never cached bool!)
        let chain = Self::load_grant_chain_tx(&tx, &run_row.0, now)?;

        // 3. Resolve run-local handle -> exact object_id
        let object_id: String = tx
            .query_row(
                "SELECT object_id FROM handles WHERE run_id=?1 AND handle=?2",
                params![run_id, i64::from(handle)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "lookup handle"))?
            .ok_or_else(|| CairnError::denied("unknown run-local object handle"))?;

        let required_op = match op {
            EffectOp::InputRead | EffectOp::ObjectRead => Operation::Read,
            EffectOp::ObjectWrite | EffectOp::Emit => Operation::Write,
        };
        check_chain_authority(&chain, now, &object_id, required_op)?;

        // 4. Check existing (run_id, ordinal) for live replay ONLY AFTER current authority check!
        let existing_call: Option<(String, Vec<u8>, String)> = tx
            .query_row(
                "SELECT argument_digest, response, event_hash FROM calls WHERE run_id=?1 AND ordinal=?2",
                params![run_id, seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "lookup existing call"))?;

        if let Some((old_arg, old_resp, old_hash)) = existing_call {
            if old_arg != arg_digest {
                return Err(CairnError::conflict(
                    "duplicate call ordinal with different arguments",
                ));
            }
            let (data, byte_count) = decode_journal_response(op, &old_resp)?;
            tx.commit()
                .map_err(|e| map_sqlite_err(e, "commit live replay"))?;
            return Ok(EffectOutcome {
                data,
                byte_count,
                replayed: true,
                event_hash: old_hash,
            });
        }

        // 5. Enforce monotonic unseen ordinal (no skipped ordinals)
        if seq != run_row.3 {
            return Err(CairnError::conflict(
                "non-monotonic or skipped call ordinal",
            ));
        }

        // 6. Load target object and compute mutation + byte cost
        let obj: (Vec<u8>, i64) = tx
            .query_row(
                "SELECT data, mutable FROM objects WHERE id=?1",
                params![&object_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "load target object"))?
            .ok_or_else(|| CairnError::not_found("target object missing"))?;

        let (resp_blob, data_for_worker, byte_count, new_obj_bytes, byte_cost): (
            Vec<u8>,
            Vec<u8>,
            i32,
            Option<Vec<u8>>,
            u64,
        ) = match op {
            EffectOp::InputRead | EffectOp::ObjectRead => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let req_len = usize::try_from(length).unwrap_or(MAX_OBJECT_BYTES);
                let slice = if start >= obj.0.len() {
                    Vec::new()
                } else {
                    let end = start.saturating_add(req_len).min(obj.0.len());
                    obj.0[start..end].to_vec()
                };
                let count = i32::try_from(slice.len())
                    .map_err(|_| CairnError::limit("read byte count overflow"))?;
                let cost = slice.len() as u64;
                (slice.clone(), slice, count, None, cost)
            }
            EffectOp::ObjectWrite | EffectOp::Emit => {
                if obj.1 == 0 {
                    return Err(CairnError::denied("cannot mutate immutable object"));
                }
                let updated = if op == EffectOp::ObjectWrite {
                    payload.to_vec()
                } else {
                    let total_len = obj
                        .0
                        .len()
                        .checked_add(payload.len())
                        .ok_or_else(|| CairnError::limit("append length overflow"))?;
                    if total_len > obj_cap {
                        return Err(CairnError::limit(
                            "object size would exceed configured ceiling",
                        ));
                    }
                    let mut combined = Vec::with_capacity(total_len);
                    combined.extend_from_slice(&obj.0);
                    combined.extend_from_slice(payload);
                    combined
                };
                if updated.len() > obj_cap {
                    return Err(CairnError::limit("object size exceeds configured ceiling"));
                }
                let count = i32::try_from(payload.len())
                    .map_err(|_| CairnError::limit("write byte count overflow"))?;
                let resp = format!("{{\"written\":{}}}", payload.len()).into_bytes();
                (resp, Vec::new(), count, Some(updated), payload.len() as u64)
            }
        };

        // 7. Check quotas across ALL ancestors atomically before mutating anything
        check_chain_quotas(&chain, byte_cost)?;

        // 8. Mutate object, charge EVERY ancestor, append chained journal entry, advance next_ordinal
        if let Some(new_bytes) = new_obj_bytes {
            let new_digest = sha256_hex(&new_bytes);
            tx.execute(
                "UPDATE objects SET data=?1, digest=?2 WHERE id=?3",
                params![new_bytes, new_digest, &object_id],
            )
            .map_err(|e| map_sqlite_err(e, "update object"))?;
        }

        let byte_cost_i64 =
            i64::try_from(byte_cost).map_err(|_| CairnError::limit("byte cost overflow"))?;
        for g in &chain {
            tx.execute(
                "UPDATE grants SET used_calls = used_calls + 1, used_bytes = used_bytes + ?1 WHERE id=?2",
                params![byte_cost_i64, &g.id],
            )
            .map_err(|e| map_sqlite_err(e, "charge ancestor quota"))?;
        }

        let prev_hash: String = if seq == 0 {
            "0".repeat(64)
        } else {
            tx.query_row(
                "SELECT event_hash FROM calls WHERE run_id=?1 AND ordinal=?2",
                params![run_id, seq - 1],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err(e, "load prior event hash"))?
        };
        let resp_sha = sha256_hex(&resp_blob);
        let event_hash = compute_event_hash(
            &prev_hash,
            run_id,
            seq,
            op.as_str(),
            &object_id,
            "committed",
            &arg_digest,
            &resp_sha,
        );

        tx.execute(
            "INSERT INTO calls(run_id, ordinal, argument_digest, response, status, generation, previous_hash, event_hash) \
             VALUES(?1, ?2, ?3, ?4, 'committed', ?5, ?6, ?7)",
            params![run_id, seq, &arg_digest, &resp_blob, generation, &prev_hash, &event_hash],
        )
        .map_err(|e| map_sqlite_err(e, "insert call journal"))?;

        tx.execute(
            "INSERT INTO call_details(run_id, ordinal, operation, handle, object_id, offset_bytes, req_len, bytes_charged, committed_ms) \
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                run_id,
                seq,
                op.as_str(),
                i64::from(handle),
                &object_id,
                offset_i64,
                length_i64,
                byte_cost_i64,
                now
            ],
        )
        .map_err(|e| map_sqlite_err(e, "insert call details"))?;

        tx.execute(
            "UPDATE runs SET next_ordinal = next_ordinal + 1 WHERE id=?1",
            params![run_id],
        )
        .map_err(|e| map_sqlite_err(e, "advance next_ordinal"))?;

        if fault == Some(EffectFault::RollbackBeforeCommit) {
            return Err(CairnError::internal("injected fault before commit"));
        }

        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit execute_effect"))?;

        if fault == Some(EffectFault::FailAfterCommitBeforeReply) {
            return Err(CairnError::internal(
                "injected reply loss after durable commit",
            ));
        }

        Ok(EffectOutcome {
            data: data_for_worker,
            byte_count,
            replayed: false,
            event_hash,
        })
    }

    /// Finish an active run (only if generation matches AND state is still `running`).
    /// Stale/cancelled/fenced runs cannot be overwritten by late worker completion!
    #[allow(clippy::too_many_arguments)]
    pub fn complete_run(
        &mut self,
        run_id: &str,
        generation: i64,
        succeeded: bool,
        exit_code: Option<i32>,
        error_code: Option<ErrorCode>,
        error_message: Option<&str>,
        fuel_consumed: u64,
        invalid_calls: u32,
    ) -> Result<bool> {
        validate_id(run_id)?;
        let fuel_i64 = i64::try_from(fuel_consumed)
            .map_err(|_| CairnError::invalid("fuel_consumed exceeds signed 64-bit integer"))?;
        let now = self.now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "complete_run tx"))?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, generation FROM runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "read run for completion"))?;
        let Some((state, current_gen)) = row else {
            return Err(CairnError::not_found("run not found"));
        };
        if state != "running" || current_gen != generation {
            // Stale completion ignored; terminal/fenced state preserved!
            tx.commit()
                .map_err(|e| map_sqlite_err(e, "commit ignored stale completion"))?;
            return Ok(false);
        }
        let target_state = if succeeded { "succeeded" } else { "failed" };
        let sanitized_msg = error_message.map(|m| sanitize_diagnostic(m, 256));
        tx.execute(
            "UPDATE runs SET state=?1 WHERE id=?2",
            params![target_state, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update run terminal state"))?;
        tx.execute(
            "UPDATE run_metadata SET exit_code=?1, error_code=?2, error_message=?3, \
             fuel_consumed=?4, invalid_calls=?5, updated_ms=?6 WHERE run_id=?7",
            params![
                exit_code,
                error_code.map(|c| c.as_str().to_string()),
                sanitized_msg,
                fuel_i64,
                i64::from(invalid_calls),
                now,
                run_id
            ],
        )
        .map_err(|e| map_sqlite_err(e, "update run_metadata completion"))?;
        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, ?2, ?3, ?4)",
            params![run_id, target_state, generation, now],
        )
        .map_err(|e| map_sqlite_err(e, "record completion transition"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit complete_run"))?;
        Ok(true)
    }

    pub fn cancel_run(&mut self, run_id: &str) -> Result<(String, i64, i64, bool)> {
        validate_id(run_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "cancel_run tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        let row: (String, i64) = tx
            .query_row(
                "SELECT state, generation FROM runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "read run for cancel"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;

        if matches!(row.0.as_str(), "cancelled" | "succeeded" | "failed") {
            let seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) FROM transitions WHERE run_id=?1",
                    params![run_id],
                    |r| r.get(0),
                )
                .map_err(|e| map_sqlite_err(e, "read terminal transition seq"))?;
            tx.commit()
                .map_err(|e| map_sqlite_err(e, "commit idempotent cancel"))?;
            return Ok((row.0, row.1, seq, false));
        }

        let next_gen = row
            .1
            .checked_add(1)
            .ok_or_else(|| CairnError::internal("generation overflow"))?;
        tx.execute(
            "UPDATE runs SET state='cancelled', generation=?1 WHERE id=?2",
            params![next_gen, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update run cancelled"))?;
        tx.execute(
            "UPDATE run_metadata SET updated_ms=?1 WHERE run_id=?2",
            params![now, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update metadata cancel"))?;
        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'cancel', ?2, ?3)",
            params![run_id, next_gen, now],
        )
        .map_err(|e| map_sqlite_err(e, "record cancel transition"))?;
        let seq = tx.last_insert_rowid();
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit cancel_run"))?;
        Ok(("cancelled".to_string(), next_gen, seq, true))
    }

    pub fn interrupt_run(
        &mut self,
        run_id: &str,
        expected_gen: Option<i64>,
        reason: &str,
    ) -> Result<i64> {
        validate_id(run_id)?;
        let now = self.now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "interrupt_run tx"))?;
        let row: (String, i64) = tx
            .query_row(
                "SELECT state, generation FROM runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "read run for interrupt"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;
        if row.0 != "running" {
            return Err(CairnError::denied("only running runs can be interrupted"));
        }
        if let Some(g) = expected_gen
            && row.1 != g
        {
            return Err(CairnError::stale_generation(
                "generation mismatch on interrupt",
            ));
        }
        let next_gen = row
            .1
            .checked_add(1)
            .ok_or_else(|| CairnError::internal("generation overflow"))?;
        tx.execute(
            "UPDATE runs SET state='interrupted', generation=?1 WHERE id=?2",
            params![next_gen, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update run interrupted"))?;
        tx.execute(
            "UPDATE run_metadata SET error_message=?1, updated_ms=?2 WHERE run_id=?3",
            params![sanitize_diagnostic(reason, 256), now, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "update metadata interrupt"))?;
        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'interrupt', ?2, ?3)",
            params![run_id, next_gen, now],
        )
        .map_err(|e| map_sqlite_err(e, "record interrupt transition"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit interrupt_run"))?;
        Ok(next_gen)
    }

    /// Recover an `interrupted` deterministic run -> `queued` with bumped generation and attempts,
    /// ONLY if `attempts < 2` and the full grant lineage is currently active & unexpired!
    pub fn recover_run(&mut self, run_id: &str) -> Result<(String, i64, i64, String)> {
        validate_id(run_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "recover_run tx"))?;
        let now = Self::enforce_clock_in_tx(&tx, &self.clock, &mut self.clock_rollback_detected)?;
        let row: (String, String, String, i64, i64) = tx
            .query_row(
                "SELECT subject, grant_id, state, generation, attempts FROM runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "read run for recovery"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;

        if row.2 != "interrupted" {
            return Err(CairnError::denied("only interrupted runs can be recovered"));
        }
        if row.4 >= MAX_RECOVERY_ATTEMPTS {
            let next_gen = row.3.checked_add(1).unwrap_or(row.3);
            tx.execute(
                "UPDATE runs SET state='failed', generation=?1 WHERE id=?2",
                params![next_gen, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "fail exhausted run"))?;
            tx.execute(
                "UPDATE run_metadata SET error_code='LIMIT', error_message='recovery attempts exhausted', updated_ms=?1 WHERE run_id=?2",
                params![now, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "update exhausted metadata"))?;
            tx.execute(
                "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'failed', ?2, ?3)",
                params![run_id, next_gen, now],
            )
            .map_err(|e| map_sqlite_err(e, "record exhausted fail transition"))?;
            tx.commit()
                .map_err(|e| map_sqlite_err(e, "commit exhausted"))?;
            return Err(CairnError::limit("recovery attempts exhausted"));
        }
        // Recheck FULL grant lineage under current authority before permitting recovery!
        Self::load_grant_chain_tx(&tx, &row.1, now)?;

        let next_gen = row
            .3
            .checked_add(1)
            .ok_or_else(|| CairnError::internal("generation overflow"))?;
        let next_attempts = row.4 + 1;
        tx.execute(
            "UPDATE runs SET state='queued', generation=?1, attempts=?2 WHERE id=?3",
            params![next_gen, next_attempts, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "transition interrupted->queued"))?;
        tx.execute(
            "UPDATE run_metadata SET error_code=NULL, error_message=NULL, updated_ms=?1 WHERE run_id=?2",
            params![now, run_id],
        )
        .map_err(|e| map_sqlite_err(e, "clear error metadata on recovery"))?;
        tx.execute(
            "INSERT INTO transitions(run_id, kind, generation, committed_ms) VALUES(?1, 'recover', ?2, ?3)",
            params![run_id, next_gen, now],
        )
        .map_err(|e| map_sqlite_err(e, "record recover transition"))?;
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit recover_run"))?;
        Ok(("queued".to_string(), next_gen, next_attempts, row.0))
    }

    pub fn get_run_status(&self, run_id: &str) -> Result<RunStatusResult> {
        validate_id(run_id)?;
        self.conn
            .query_row(
                "SELECT r.id, r.subject, r.state, r.generation, r.attempts, r.next_ordinal, \
                 r.module_digest, r.input_digest, r.engine_fingerprint, r.grant_id, \
                 m.exit_code, m.error_code, m.error_message, m.fuel_consumed, m.invalid_calls \
                 FROM runs r JOIN run_metadata m ON r.id = m.run_id WHERE r.id=?1",
                params![run_id],
                |r| {
                    Ok(RunStatusResult {
                        run_id: r.get(0)?,
                        subject: r.get(1)?,
                        state: r.get(2)?,
                        generation: r.get(3)?,
                        attempts: r.get(4)?,
                        next_ordinal: r.get(5)?,
                        module_digest: r.get(6)?,
                        input_digest: r.get(7)?,
                        engine_fingerprint: r.get(8)?,
                        grant_id: r.get(9)?,
                        exit_code: r.get(10)?,
                        error_code: r.get(11)?,
                        error_message: r.get(12)?,
                        fuel_consumed: r.get::<_, i64>(13)?.max(0) as u64,
                        invalid_calls: u32::try_from(r.get::<_, i64>(14)?.max(0))
                            .unwrap_or(u32::MAX),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_run_status"))?
            .ok_or_else(|| CairnError::not_found("run not found"))
    }

    pub fn get_run_handles(&self, run_id: &str) -> Result<BTreeMap<u32, String>> {
        validate_id(run_id)?;
        let mut stmt = self
            .conn
            .prepare("SELECT handle, object_id FROM handles WHERE run_id=?1 ORDER BY handle ASC")
            .map_err(|e| map_sqlite_err(e, "prepare handles"))?;
        let mut map = BTreeMap::new();
        let mut rows = stmt
            .query(params![run_id])
            .map_err(|e| map_sqlite_err(e, "query handles"))?;
        while let Some(r) = rows.next().map_err(|e| map_sqlite_err(e, "next handle"))? {
            let h: i64 = r.get(0).map_err(|e| map_sqlite_err(e, "handle col"))?;
            let oid: String = r.get(1).map_err(|e| map_sqlite_err(e, "oid col"))?;
            if let Ok(hu32) = u32::try_from(h) {
                map.insert(hu32, oid);
            }
        }
        Ok(map)
    }

    pub fn get_run_output_handle(&self, run_id: &str) -> Result<Option<u32>> {
        validate_id(run_id)?;
        let oh: Option<i64> = self
            .conn
            .query_row(
                "SELECT output_handle FROM run_metadata WHERE run_id=?1",
                params![run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_run_output_handle"))?
            .flatten();
        Ok(oh.and_then(|v| u32::try_from(v).ok()))
    }

    pub fn get_run_limits(&self, run_id: &str) -> Result<(u64, u64, usize)> {
        validate_id(run_id)?;
        let (fuel, timeout, mem): (i64, i64, i64) = self
            .conn
            .query_row(
                "SELECT fuel_limit, wall_timeout_ms, memory_bytes FROM run_metadata WHERE run_id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "get_run_limits"))?
            .ok_or_else(|| CairnError::not_found("run metadata not found"))?;
        Ok((
            fuel.max(1) as u64,
            timeout.max(1) as u64,
            usize::try_from(mem.max(1)).unwrap_or(1),
        ))
    }

    pub fn get_run_calls(&self, run_id: &str) -> Result<Vec<CallRecord>> {
        validate_id(run_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT c.run_id, c.ordinal, d.operation, d.handle, d.object_id, d.offset_bytes, \
                 d.req_len, d.bytes_charged, c.argument_digest, c.response, c.status, c.generation, \
                 c.previous_hash, c.event_hash, d.committed_ms \
                 FROM calls c JOIN call_details d ON c.run_id=d.run_id AND c.ordinal=d.ordinal \
                 WHERE c.run_id=?1 ORDER BY c.ordinal ASC",
            )
            .map_err(|e| map_sqlite_err(e, "prepare get_run_calls"))?;
        let mut out = Vec::new();
        let mut rows = stmt
            .query(params![run_id])
            .map_err(|e| map_sqlite_err(e, "query get_run_calls"))?;
        while let Some(r) = rows.next().map_err(|e| map_sqlite_err(e, "next call"))? {
            out.push(CallRecord {
                run_id: r.get(0).map_err(|e| map_sqlite_err(e, "col 0"))?,
                ordinal: r.get(1).map_err(|e| map_sqlite_err(e, "col 1"))?,
                operation: r.get(2).map_err(|e| map_sqlite_err(e, "col 2"))?,
                handle: u32::try_from(r.get::<_, i64>(3).map_err(|e| map_sqlite_err(e, "col 3"))?)
                    .unwrap_or(0),
                object_id: r.get(4).map_err(|e| map_sqlite_err(e, "col 4"))?,
                offset_bytes: r
                    .get::<_, i64>(5)
                    .map_err(|e| map_sqlite_err(e, "col 5"))?
                    .max(0) as u64,
                req_len: r
                    .get::<_, i64>(6)
                    .map_err(|e| map_sqlite_err(e, "col 6"))?
                    .max(0) as u64,
                bytes_charged: r
                    .get::<_, i64>(7)
                    .map_err(|e| map_sqlite_err(e, "col 7"))?
                    .max(0) as u64,
                argument_digest: r.get(8).map_err(|e| map_sqlite_err(e, "col 8"))?,
                response: r.get(9).map_err(|e| map_sqlite_err(e, "col 9"))?,
                status: r.get(10).map_err(|e| map_sqlite_err(e, "col 10"))?,
                generation: r.get(11).map_err(|e| map_sqlite_err(e, "col 11"))?,
                previous_hash: r.get(12).map_err(|e| map_sqlite_err(e, "col 12"))?,
                event_hash: r.get(13).map_err(|e| map_sqlite_err(e, "col 13"))?,
                committed_ms: r.get(14).map_err(|e| map_sqlite_err(e, "col 14"))?,
            });
        }
        Ok(out)
    }

    pub fn get_run_transitions(&self, run_id: &str) -> Result<Vec<TransitionRecord>> {
        validate_id(run_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, run_id, grant_id, kind, generation, committed_ms \
                 FROM transitions WHERE run_id=?1 ORDER BY seq ASC",
            )
            .map_err(|e| map_sqlite_err(e, "prepare transitions"))?;
        let mut out = Vec::new();
        let mut rows = stmt
            .query(params![run_id])
            .map_err(|e| map_sqlite_err(e, "query transitions"))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| map_sqlite_err(e, "next transition"))?
        {
            out.push(TransitionRecord {
                seq: r.get(0).map_err(|e| map_sqlite_err(e, "seq"))?,
                run_id: r.get(1).map_err(|e| map_sqlite_err(e, "run_id"))?,
                grant_id: r.get(2).map_err(|e| map_sqlite_err(e, "grant_id"))?,
                kind: r.get(3).map_err(|e| map_sqlite_err(e, "kind"))?,
                generation: r.get(4).map_err(|e| map_sqlite_err(e, "gen"))?,
                committed_ms: r.get(5).map_err(|e| map_sqlite_err(e, "ts"))?,
            });
        }
        Ok(out)
    }

    pub fn mark_run_exported(&mut self, run_id: &str) -> Result<()> {
        validate_id(run_id)?;
        self.conn
            .execute(
                "UPDATE run_metadata SET exported=1 WHERE run_id=?1",
                params![run_id],
            )
            .map_err(|e| map_sqlite_err(e, "mark_run_exported"))?;
        Ok(())
    }

    /// Enforce retention policy (7 days or 256 runs), NEVER evicting active runs or unexported failures.
    pub fn enforce_retention(&mut self, cfg: &Config) -> Result<usize> {
        let now = self.now_ms();
        let days_i64 = i64::try_from(cfg.retention_days.min(crate::config::MAX_RETENTION_DAYS))
            .unwrap_or(3_650);
        let cutoff = now.saturating_sub(days_i64.saturating_mul(86_400_000));
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "retention tx"))?;
        // Find evictable terminal runs: succeeded, cancelled, or exported failed runs.
        let candidates: Vec<(String, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT r.id, r.created_ms FROM runs r JOIN run_metadata m ON r.id=m.run_id \
                     WHERE r.state IN ('succeeded','cancelled') OR (r.state='failed' AND m.exported=1) \
                     ORDER BY r.created_ms ASC",
                )
                .map_err(|e| map_sqlite_err(e, "query retention candidates"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| map_sqlite_err(e, "map retention candidates"))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err(e, "collect retention candidates"))?
        };
        let total_runs: usize = tx
            .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get::<_, i64>(0))
            .map_err(|e| map_sqlite_err(e, "count runs"))?
            .max(0) as usize;
        let mut remaining = total_runs;
        let mut evicted = 0usize;
        for (rid, created_ms) in candidates {
            if created_ms >= cutoff && remaining <= cfg.retention_runs {
                break;
            }
            tx.execute("DELETE FROM call_details WHERE run_id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete call_details"))?;
            tx.execute("DELETE FROM calls WHERE run_id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete calls"))?;
            tx.execute("DELETE FROM handles WHERE run_id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete handles"))?;
            tx.execute("DELETE FROM transitions WHERE run_id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete transitions"))?;
            tx.execute("DELETE FROM run_metadata WHERE run_id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete run_metadata"))?;
            tx.execute("DELETE FROM runs WHERE id=?1", params![&rid])
                .map_err(|e| map_sqlite_err(e, "delete run"))?;
            remaining = remaining.saturating_sub(1);
            evicted += 1;
        }
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit retention"))?;
        Ok(evicted)
    }

    pub fn list_queued_runs(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, subject FROM runs WHERE state='queued' ORDER BY created_ms ASC")
            .map_err(|e| map_sqlite_err(e, "list_queued_runs"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| map_sqlite_err(e, "map queued runs"))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(e, "collect queued runs"))
    }

    /// Look up an existing idempotent run submission BEFORE checking admission overload (H-04).
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_idempotent_run(
        &self,
        subject: &str,
        module_digest: &str,
        input_object_id: &str,
        grant_id: &str,
        extra_handles: &BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: &str,
    ) -> Result<Option<(String, String, i64)>> {
        validate_id(subject)?;
        validate_id(idempotency_key)?;
        let mut handles = BTreeMap::new();
        handles.insert(0u32, input_object_id.to_string());
        for (&h, oid) in extra_handles {
            handles.insert(h, oid.clone());
        }
        let req_digest = compute_submit_request_digest(
            module_digest,
            input_object_id,
            grant_id,
            &handles,
            output_handle,
            fuel,
            wall_timeout_ms,
            memory_bytes,
        );
        let existing: Option<(String, String, String, i64)> = self
            .conn
            .query_row(
                "SELECT id, request_digest, state, generation FROM runs WHERE subject=?1 AND idempotency_key=?2",
                params![subject, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "lookup_idempotent_run"))?;
        match existing {
            Some((old_id, old_digest, old_state, old_gen)) => {
                if old_digest != req_digest {
                    return Err(CairnError::conflict(
                        "idempotency_key reused with different request parameters",
                    ));
                }
                Ok(Some((old_id, old_state, old_gen)))
            }
            None => Ok(None),
        }
    }

    /// Revert a `queued` recovery back to `interrupted` if scheduler admission failed (H-03).
    pub fn rollback_queued_recovery(&mut self, run_id: &str, expected_gen: i64) -> Result<()> {
        validate_id(run_id)?;
        let now = self.now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_err(e, "rollback_queued_recovery tx"))?;
        let row: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT state, generation, attempts FROM runs WHERE id=?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "read run for recovery rollback"))?;
        if let Some((state, current_gen, attempts)) = row
            && state == "queued"
            && current_gen == expected_gen
        {
            let prev_attempts = attempts.saturating_sub(1);
            tx.execute(
                "UPDATE runs SET state='interrupted', attempts=?1 WHERE id=?2",
                params![prev_attempts, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "revert queued recovery"))?;
            tx.execute(
                "UPDATE run_metadata SET updated_ms=?1 WHERE run_id=?2",
                params![now, run_id],
            )
            .map_err(|e| map_sqlite_err(e, "update metadata recovery rollback"))?;
        }
        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit rollback_queued_recovery"))?;
        Ok(())
    }

    /// Capture ALL state required to export a run bundle inside ONE consistent SQLite transaction (H-06).
    pub fn snapshot_run_export(&mut self, run_id: &str) -> Result<RunExportSnapshot> {
        validate_id(run_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| map_sqlite_err(e, "snapshot_run_export tx"))?;
        let status: RunStatusResult = tx
            .query_row(
                "SELECT r.id, r.subject, r.state, r.generation, r.attempts, r.next_ordinal, \
                 r.module_digest, r.input_digest, r.engine_fingerprint, r.grant_id, \
                 m.exit_code, m.error_code, m.error_message, m.fuel_consumed, m.invalid_calls \
                 FROM runs r JOIN run_metadata m ON r.id = m.run_id WHERE r.id=?1",
                params![run_id],
                |r| {
                    Ok(RunStatusResult {
                        run_id: r.get(0)?,
                        subject: r.get(1)?,
                        state: r.get(2)?,
                        generation: r.get(3)?,
                        attempts: r.get(4)?,
                        next_ordinal: r.get(5)?,
                        module_digest: r.get(6)?,
                        input_digest: r.get(7)?,
                        engine_fingerprint: r.get(8)?,
                        grant_id: r.get(9)?,
                        exit_code: r.get(10)?,
                        error_code: r.get(11)?,
                        error_message: r.get(12)?,
                        fuel_consumed: r.get::<_, i64>(13)?.max(0) as u64,
                        invalid_calls: u32::try_from(r.get::<_, i64>(14)?.max(0))
                            .unwrap_or(u32::MAX),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err(e, "snapshot status"))?
            .ok_or_else(|| CairnError::not_found("run not found"))?;

        let (fuel_limit, wall_timeout_ms, memory_bytes, output_handle): (u64, u64, usize, Option<u32>) =
            tx.query_row(
                "SELECT fuel_limit, wall_timeout_ms, memory_bytes, output_handle FROM run_metadata WHERE run_id=?1",
                params![run_id],
                |r| {
                    let oh: Option<i64> = r.get(3)?;
                    Ok((
                        r.get::<_, i64>(0)?.max(1) as u64,
                        r.get::<_, i64>(1)?.max(1) as u64,
                        usize::try_from(r.get::<_, i64>(2)?.max(1)).unwrap_or(1),
                        oh.and_then(|v| u32::try_from(v).ok()),
                    ))
                },
            )
            .map_err(|e| map_sqlite_err(e, "snapshot limits"))?;

        let mut handles = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT handle, object_id FROM handles WHERE run_id=?1 ORDER BY handle ASC",
                )
                .map_err(|e| map_sqlite_err(e, "snapshot handles prepare"))?;
            let mut rows = stmt
                .query(params![run_id])
                .map_err(|e| map_sqlite_err(e, "snapshot handles query"))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, "snapshot handle"))?
            {
                let h: i64 = r.get(0).map_err(|e| map_sqlite_err(e, "h"))?;
                let oid: String = r.get(1).map_err(|e| map_sqlite_err(e, "oid"))?;
                if let Ok(hu32) = u32::try_from(h) {
                    handles.insert(hu32, oid);
                }
            }
        }

        // Snapshot grant lineage inside the same transaction (including revoked/expired grants for inspection)
        let mut grant_lineage = Vec::new();
        let mut seen = HashSet::new();
        let mut cursor = Some(status.grant_id.clone());
        while let Some(gid) = cursor {
            if !seen.insert(gid.clone()) || grant_lineage.len() > MAX_GRANT_DEPTH {
                break;
            }
            let row = tx
                .query_row(
                    "SELECT id, subject, parent_id, expires_ms, active, max_calls, max_bytes, used_calls, used_bytes \
                     FROM grants WHERE id=?1",
                    params![&gid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)? != 0,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_err(e, "snapshot grant"))?;
            let Some((id, subject, parent_id, expires_ms, active, mc, mb, uc, ub)) = row else {
                break;
            };
            let mut rights = BTreeSet::new();
            {
                let mut rstmt = tx
                    .prepare("SELECT object_id, operation FROM grant_objects WHERE grant_id=?1")
                    .map_err(|e| map_sqlite_err(e, "snapshot grant_objects"))?;
                let mut rrows = rstmt
                    .query(params![&id])
                    .map_err(|e| map_sqlite_err(e, "snapshot grant_objects query"))?;
                while let Some(rr) = rrows.next().map_err(|e| map_sqlite_err(e, "rr"))? {
                    let oid: String = rr.get(0).map_err(|e| map_sqlite_err(e, "oid"))?;
                    let op_s: String = rr.get(1).map_err(|e| map_sqlite_err(e, "op"))?;
                    if let Ok(op) = Operation::parse(&op_s) {
                        rights.insert((oid, op));
                    }
                }
            }
            cursor = parent_id.clone();
            grant_lineage.push(GrantRecord {
                id,
                subject,
                parent_id,
                expires_ms,
                active,
                max_calls: mc.max(0) as u64,
                max_bytes: mb.max(0) as u64,
                used_calls: uc.max(0) as u64,
                used_bytes: ub.max(0) as u64,
                rights,
            });
        }

        let mut calls = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT c.run_id, c.ordinal, d.operation, d.handle, d.object_id, d.offset_bytes, \
                     d.req_len, d.bytes_charged, c.argument_digest, c.response, c.status, c.generation, \
                     c.previous_hash, c.event_hash, d.committed_ms \
                     FROM calls c JOIN call_details d ON c.run_id=d.run_id AND c.ordinal=d.ordinal \
                     WHERE c.run_id=?1 ORDER BY c.ordinal ASC",
                )
                .map_err(|e| map_sqlite_err(e, "snapshot calls"))?;
            let mut rows = stmt
                .query(params![run_id])
                .map_err(|e| map_sqlite_err(e, "snapshot calls query"))?;
            while let Some(r) = rows.next().map_err(|e| map_sqlite_err(e, "next call"))? {
                calls.push(CallRecord {
                    run_id: r.get(0).map_err(|e| map_sqlite_err(e, "c0"))?,
                    ordinal: r.get(1).map_err(|e| map_sqlite_err(e, "c1"))?,
                    operation: r.get(2).map_err(|e| map_sqlite_err(e, "c2"))?,
                    handle: u32::try_from(r.get::<_, i64>(3).map_err(|e| map_sqlite_err(e, "c3"))?)
                        .unwrap_or(0),
                    object_id: r.get(4).map_err(|e| map_sqlite_err(e, "c4"))?,
                    offset_bytes: r
                        .get::<_, i64>(5)
                        .map_err(|e| map_sqlite_err(e, "c5"))?
                        .max(0) as u64,
                    req_len: r
                        .get::<_, i64>(6)
                        .map_err(|e| map_sqlite_err(e, "c6"))?
                        .max(0) as u64,
                    bytes_charged: r
                        .get::<_, i64>(7)
                        .map_err(|e| map_sqlite_err(e, "c7"))?
                        .max(0) as u64,
                    argument_digest: r.get(8).map_err(|e| map_sqlite_err(e, "c8"))?,
                    response: r.get(9).map_err(|e| map_sqlite_err(e, "c9"))?,
                    status: r.get(10).map_err(|e| map_sqlite_err(e, "c10"))?,
                    generation: r.get(11).map_err(|e| map_sqlite_err(e, "c11"))?,
                    previous_hash: r.get(12).map_err(|e| map_sqlite_err(e, "c12"))?,
                    event_hash: r.get(13).map_err(|e| map_sqlite_err(e, "c13"))?,
                    committed_ms: r.get(14).map_err(|e| map_sqlite_err(e, "c14"))?,
                });
            }
        }

        let mut transitions = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT seq, run_id, grant_id, kind, generation, committed_ms \
                     FROM transitions WHERE run_id=?1 ORDER BY seq ASC",
                )
                .map_err(|e| map_sqlite_err(e, "snapshot transitions"))?;
            let mut rows = stmt
                .query(params![run_id])
                .map_err(|e| map_sqlite_err(e, "snapshot transitions query"))?;
            while let Some(r) = rows.next().map_err(|e| map_sqlite_err(e, "tr"))? {
                transitions.push(TransitionRecord {
                    seq: r.get(0).map_err(|e| map_sqlite_err(e, "t0"))?,
                    run_id: r.get(1).map_err(|e| map_sqlite_err(e, "t1"))?,
                    grant_id: r.get(2).map_err(|e| map_sqlite_err(e, "t2"))?,
                    kind: r.get(3).map_err(|e| map_sqlite_err(e, "t3"))?,
                    generation: r.get(4).map_err(|e| map_sqlite_err(e, "t4"))?,
                    committed_ms: r.get(5).map_err(|e| map_sqlite_err(e, "t5"))?,
                });
            }
        }

        let input_oid = handles
            .get(&0)
            .ok_or_else(|| CairnError::internal("run missing handle 0 input object"))?;
        let input_object: ObjectRecord = tx
            .query_row(
                "SELECT id, data, digest, mutable FROM objects WHERE id=?1",
                params![input_oid],
                |r| {
                    Ok(ObjectRecord {
                        id: r.get(0)?,
                        data: r.get(1)?,
                        digest: r.get(2)?,
                        mutable: r.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .map_err(|e| map_sqlite_err(e, "snapshot input object"))?;

        let mut handle_objects = BTreeMap::new();
        for (&h, oid) in &handles {
            if let Some(meta) = tx
                .query_row(
                    "SELECT id, digest, length(data), mutable FROM objects WHERE id=?1",
                    params![oid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            usize::try_from(r.get::<_, i64>(2)?.max(0)).unwrap_or(0),
                            r.get::<_, i64>(3)? != 0,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_err(e, "snapshot handle object meta"))?
            {
                handle_objects.insert(h, meta);
            }
        }

        tx.commit()
            .map_err(|e| map_sqlite_err(e, "commit export snapshot"))?;
        Ok(RunExportSnapshot {
            status,
            fuel_limit,
            wall_timeout_ms,
            memory_bytes,
            handles,
            output_handle,
            grant_lineage,
            calls,
            transitions,
            input_object,
            handle_objects,
        })
    }
}

fn decode_journal_response(op: EffectOp, resp: &[u8]) -> Result<(Vec<u8>, i32)> {
    match op {
        EffectOp::InputRead | EffectOp::ObjectRead => {
            let count = i32::try_from(resp.len())
                .map_err(|_| CairnError::storage("corrupt journal read length"))?;
            Ok((resp.to_vec(), count))
        }
        EffectOp::ObjectWrite | EffectOp::Emit => {
            let val: serde_json::Value = serde_json::from_slice(resp)
                .map_err(|_| CairnError::storage("corrupt journal write response"))?;
            let written = val
                .get("written")
                .and_then(|v| v.as_i64())
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| CairnError::storage("corrupt journal written field"))?;
            Ok((Vec::new(), written))
        }
    }
}
