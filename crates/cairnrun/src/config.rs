use crate::error::{CairnError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const PROTOCOL_VERSION: u32 = 1;
pub const ABI_VERSION: &str = "cairnrun_v1";
pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_OBJECT_BYTES: usize = 1_048_576;
/// Internal supervisor<->worker IPC ceiling accommodating hex-encoded 1 MiB objects + JSON envelope.
pub const WORKER_IPC_MAX_FRAME_BYTES: usize = 2 * MAX_OBJECT_BYTES + 16_384;
pub const MAX_MODULE_BYTES: usize = 16_777_216;
pub const MAX_MEMORY_BYTES: usize = 67_108_864;
pub const MAX_TABLE_ELEMENTS: usize = 10_000;
pub const MAX_GRANT_DEPTH: usize = 8;
pub const MAX_RECOVERY_ATTEMPTS: i64 = 2;
pub const MAX_HANDLES_PER_RUN: usize = 64;
pub const MAX_RIGHTS_PER_GRANT: usize = 128;
pub const MAX_RETENTION_DAYS: u64 = 3_650;
pub const MAX_RETENTION_RUNS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub active_workers: usize,
    pub queued_runs: usize,
    pub queued_per_subject: usize,
    pub wall_timeout_ms: u64,
    pub max_wall_timeout_ms: u64,
    pub fuel: u64,
    pub memory_bytes: usize,
    pub module_bytes: usize,
    pub frame_bytes: usize,
    pub object_bytes: usize,
    pub max_calls: u64,
    pub max_effect_bytes: u64,
    pub invalid_call_limit: u32,
    pub max_grant_depth: usize,
    pub retention_days: u64,
    pub retention_runs: usize,
    pub state_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            active_workers: 8,
            queued_runs: 32,
            queued_per_subject: 4,
            wall_timeout_ms: 2_000,
            max_wall_timeout_ms: 30_000,
            fuel: 10_000_000,
            memory_bytes: MAX_MEMORY_BYTES,
            module_bytes: MAX_MODULE_BYTES,
            frame_bytes: MAX_FRAME_BYTES,
            object_bytes: MAX_OBJECT_BYTES,
            max_calls: 128,
            max_effect_bytes: 4_194_304,
            invalid_call_limit: 32,
            max_grant_depth: MAX_GRANT_DEPTH,
            retention_days: 7,
            retention_runs: 256,
            state_bytes: 1_000_000_000,
        }
    }
}

impl Config {
    pub fn from_toml_str(src: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(src)
            .map_err(|_| CairnError::invalid("configuration parse failed or unknown field"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let src = fs::read_to_string(path)
            .map_err(|_| CairnError::storage("failed to read configuration file"))?;
        Self::from_toml_str(&src)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            return Err(CairnError::unsupported_version(
                "unsupported config schema_version",
            ));
        }
        if self.active_workers == 0 || self.active_workers > 8 {
            return Err(CairnError::invalid("active_workers must be in 1..=8"));
        }
        if self.queued_runs == 0 || self.queued_runs > 32 {
            return Err(CairnError::invalid("queued_runs must be in 1..=32"));
        }
        if self.queued_per_subject == 0 || self.queued_per_subject > self.queued_runs {
            return Err(CairnError::invalid(
                "queued_per_subject must be in 1..=queued_runs",
            ));
        }
        if self.wall_timeout_ms == 0
            || self.max_wall_timeout_ms == 0
            || self.wall_timeout_ms > self.max_wall_timeout_ms
            || self.max_wall_timeout_ms > 30_000
        {
            return Err(CairnError::invalid(
                "wall timeouts must be positive and <= 30000 ms",
            ));
        }
        if self.fuel == 0 || self.fuel > i64::MAX as u64 {
            return Err(CairnError::invalid(
                "fuel must be positive and fit signed 64-bit integer",
            ));
        }
        if self.memory_bytes == 0 || self.memory_bytes > MAX_MEMORY_BYTES {
            return Err(CairnError::invalid("memory_bytes must be in 1..=67108864"));
        }
        if self.module_bytes == 0 || self.module_bytes > MAX_MODULE_BYTES {
            return Err(CairnError::invalid("module_bytes must be in 1..=16777216"));
        }
        if self.frame_bytes == 0 || self.frame_bytes > MAX_FRAME_BYTES {
            return Err(CairnError::invalid("frame_bytes must be in 1..=1048576"));
        }
        if self.object_bytes == 0 || self.object_bytes > MAX_OBJECT_BYTES {
            return Err(CairnError::invalid("object_bytes must be in 1..=1048576"));
        }
        if self.max_calls == 0 || self.max_effect_bytes == 0 {
            return Err(CairnError::invalid(
                "max_calls and max_effect_bytes must be positive",
            ));
        }
        if self.invalid_call_limit == 0 {
            return Err(CairnError::invalid("invalid_call_limit must be positive"));
        }
        if self.max_grant_depth == 0 || self.max_grant_depth > MAX_GRANT_DEPTH {
            return Err(CairnError::invalid("max_grant_depth must be in 1..=8"));
        }
        if self.retention_days == 0
            || self.retention_days > MAX_RETENTION_DAYS
            || self.retention_runs == 0
            || self.retention_runs > MAX_RETENTION_RUNS
            || self.state_bytes == 0
        {
            return Err(CairnError::invalid("retention limits out of safe bounds"));
        }
        Ok(())
    }
}
