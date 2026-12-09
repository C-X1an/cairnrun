use crate::error::CairnError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Control protocol v1 request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub v: u32,
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Control protocol v1 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CairnError>,
}

impl ControlResponse {
    pub fn ok(id: String, result: serde_json::Value) -> Self {
        Self {
            v: crate::config::PROTOCOL_VERSION,
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: String, error: CairnError) -> Self {
        Self {
            v: crate::config::PROTOCOL_VERSION,
            id,
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRegisterParams {
    pub object_id: String,
    pub staged_digest: String,
    pub size: usize,
    pub mutable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRegisterResult {
    pub object_id: String,
    pub digest: String,
    pub size: usize,
    pub mutable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRegisterParams {
    pub staged_digest: String,
    pub size: usize,
    pub abi_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRegisterResult {
    pub digest: String,
    pub size: usize,
    pub abi_version: String,
    pub imports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantIssueParams {
    pub grant_id: String,
    pub subject: String,
    pub objects: BTreeMap<String, Vec<String>>,
    pub expires_at_ms: i64,
    pub max_calls: u64,
    pub max_bytes: u64,
    #[serde(default)]
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantIssueResult {
    pub grant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeParams {
    pub grant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeResult {
    pub grant_id: String,
    pub sequence: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunLimits {
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub wall_timeout_ms: Option<u64>,
    #[serde(default)]
    pub memory_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSubmitParams {
    pub run_id: String,
    pub module_digest: String,
    pub input_object_id: String,
    pub grant_id: String,
    #[serde(default)]
    pub handles: BTreeMap<u32, String>,
    #[serde(default)]
    pub output_handle: Option<u32>,
    #[serde(default)]
    pub limits: RunLimits,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSubmitResult {
    pub run_id: String,
    pub state: String,
    pub generation: i64,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunIdParams {
    pub run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunStatusResult {
    pub run_id: String,
    pub subject: String,
    pub state: String,
    pub generation: i64,
    pub attempts: i64,
    pub next_ordinal: i64,
    pub module_digest: String,
    pub input_digest: String,
    pub engine_fingerprint: String,
    pub grant_id: String,
    pub exit_code: Option<i32>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub fuel_consumed: u64,
    pub invalid_calls: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCancelResult {
    pub run_id: String,
    pub state: String,
    pub generation: i64,
    pub sequence: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecoverResult {
    pub run_id: String,
    pub state: String,
    pub generation: i64,
    pub attempts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunExportParams {
    pub run_id: String,
    #[serde(default = "default_redaction_profile")]
    pub redaction_profile: String,
    #[serde(default)]
    pub output_name: Option<String>,
}

fn default_redaction_profile() -> String {
    "replayable".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunExportResult {
    pub run_id: String,
    pub bundle_dir: String,
    pub head_hash: String,
    pub redaction_profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResult {
    pub ready: bool,
    pub active_workers: usize,
    pub queued_runs: usize,
    pub max_active_workers: usize,
    pub max_queued_runs: usize,
    pub sqlite_version: String,
    pub engine_fingerprint: String,
    pub clock_ok: bool,
    pub storage_bytes: u64,
    pub metrics: MetricsSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSnapshot {
    pub runs_admitted: u64,
    pub runs_rejected_overloaded: u64,
    pub runs_succeeded: u64,
    pub runs_failed: u64,
    pub runs_cancelled: u64,
    pub runs_interrupted: u64,
    pub runs_recovered: u64,
    pub effects_committed: u64,
    pub effects_replayed: u64,
    pub effects_denied: u64,
    pub grants_issued: u64,
    pub grants_revoked: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthParams {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCreateParams {
    pub dest_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCreateResult {
    pub backup_path: String,
    pub sha256: String,
}

// =========================================================================
// Worker IPC messages (over supervisor-bound socketpair; NO run_id/generation!)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInit {
    pub module_path: String,
    pub module_digest: String,
    pub fuel: u64,
    pub memory_bytes: usize,
    pub table_elements: usize,
    pub wall_timeout_ms: u64,
    pub invalid_call_limit: u32,
    pub output_handle: Option<u32>,
    pub ipc_max_frame_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectOp {
    InputRead,
    ObjectRead,
    ObjectWrite,
    Emit,
}

impl EffectOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputRead => "input_read",
            Self::ObjectRead => "object_read",
            Self::ObjectWrite => "object_write",
            Self::Emit => "emit",
        }
    }

    pub const fn required_right(self) -> &'static str {
        match self {
            Self::InputRead | Self::ObjectRead => "read",
            Self::ObjectWrite | Self::Emit => "write",
        }
    }
}

/// Request from worker to broker. Notice run_id and generation are intentionally absent:
/// the broker binds `(run_id, generation)` exclusively to the inherited socketpair endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerToBroker {
    EffectCall {
        seq: i64,
        op: EffectOp,
        handle: u32,
        offset: u64,
        length: u64,
        /// Hex-encoded bounded payload bytes (for write/emit).
        #[serde(default)]
        payload_hex: String,
    },
    Finished {
        exit_code: i32,
        fuel_consumed: u64,
        invalid_calls: u32,
    },
    Trapped {
        error_code: crate::error::ErrorCode,
        message: String,
        fuel_consumed: u64,
        invalid_calls: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerToWorker {
    EffectOk {
        /// Hex-encoded response bytes (for reads) or empty for writes/emits.
        data_hex: String,
        /// Nonnegative byte count to return to the guest.
        byte_count: i32,
        replayed: bool,
        event_hash: String,
    },
    EffectErr {
        error: CairnError,
    },
}
