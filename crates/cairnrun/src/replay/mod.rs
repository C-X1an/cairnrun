#![forbid(unsafe_code)]

use crate::abi::{
    build_engine, engine_fingerprint, validate_and_compile_module, validate_guest_handle,
    validate_guest_offset, validate_guest_range, validate_guest_seq,
};
use crate::authority::{
    compute_argument_digest, compute_event_hash, hex_decode, hex_encode, sha256_hex, validate_id,
};
use crate::cli::inspector::{InspectorInput, render_inspector_html};
use crate::config::{
    ABI_VERSION, MAX_MEMORY_BYTES, MAX_MODULE_BYTES, MAX_OBJECT_BYTES, MAX_TABLE_ELEMENTS,
};
use crate::error::{CairnError, Result};
use crate::lifecycle::BrokerHandle;
use crate::protocol::messages::EffectOp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;
use wasmtime::{Caller, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder};

static EXPORT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn read_regular_bundle_file(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| CairnError::not_found("required bundle file missing"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CairnError::invalid(
            "bundle contains symlink or non-regular file",
        ));
    }
    fs::read(path).map_err(|_| CairnError::storage("failed to read bundle file"))
}

fn write_private_bundle_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(|_| CairnError::storage("failed to write bundle file"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| CairnError::storage("failed to set 0600 permissions on bundle file"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedGrant {
    pub id: String,
    pub subject: String,
    pub parent_id: Option<String>,
    pub expires_ms: i64,
    pub active: bool,
    pub max_calls: u64,
    pub max_bytes: u64,
    pub used_calls: u64,
    pub used_bytes: u64,
    pub rights: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedCall {
    pub ordinal: i64,
    pub operation: String,
    pub handle: u32,
    pub object_id: String,
    pub offset_bytes: u64,
    pub req_len: u64,
    pub bytes_charged: u64,
    pub argument_digest: String,
    pub response_hex: Option<String>,
    pub response_sha256: String,
    pub response_len: usize,
    pub status: String,
    pub generation: i64,
    pub previous_hash: String,
    pub event_hash: String,
    pub committed_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedTransition {
    pub seq: i64,
    pub kind: String,
    pub generation: Option<i64>,
    pub committed_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedTranscript {
    pub schema_version: u32,
    pub scope: String,
    pub redaction_profile: String,
    pub run_id: String,
    pub subject: String,
    pub state: String,
    pub generation: i64,
    pub attempts: i64,
    pub exit_code: Option<i32>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub module_digest: String,
    pub input_digest: String,
    pub engine_fingerprint: String,
    pub fuel_limit: u64,
    pub wall_timeout_ms: u64,
    pub memory_bytes: usize,
    pub fuel_consumed: u64,
    pub invalid_calls: u32,
    pub output_handle: Option<u32>,
    pub handles: BTreeMap<u32, String>,
    pub grant_lineage: Vec<ExportedGrant>,
    pub entries: Vec<ExportedCall>,
    pub transitions: Vec<ExportedTransition>,
    pub head_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedManifest {
    pub schema_version: u32,
    pub run_id: String,
    pub redaction_profile: String,
    pub head_hash: String,
    pub engine_fingerprint: String,
    pub module_digest: String,
    pub input_digest: String,
    pub files_sha256: BTreeMap<String, String>,
    pub caveat: String,
}

#[derive(Debug, Clone)]
pub struct OfflineReplayReport {
    pub run_id: String,
    pub exit_code: i32,
    pub calls_replayed: usize,
    pub head_hash: String,
    pub engine_fingerprint: String,
    pub live_effects_executed: usize,
}

pub fn export_run_bundle(
    broker: &BrokerHandle,
    modules_dir: &Path,
    exports_root: &Path,
    run_id: &str,
    redaction_profile: &str,
    output_name: Option<&str>,
) -> Result<(std::path::PathBuf, String)> {
    validate_id(run_id)?;
    if !matches!(redaction_profile, "replayable" | "redacted") {
        return Err(CairnError::invalid(
            "redaction_profile must be 'replayable' or 'redacted'",
        ));
    }
    let dir_name = match output_name {
        Some(n) => {
            validate_id(n)?;
            n.to_string()
        }
        None => format!("{}-{}", run_id, redaction_profile),
    };
    let bundle_dir = exports_root.join(&dir_name);
    if fs::symlink_metadata(&bundle_dir).is_ok() {
        return Err(CairnError::conflict(
            "export bundle directory already exists",
        ));
    }

    // Capture all export state in ONE consistent SQLite read transaction (H-06).
    let snap = broker.snapshot_run_export(run_id.to_string())?;
    let status = snap.status;
    let handles = snap.handles;
    let output_handle = snap.output_handle;
    let fuel_limit = snap.fuel_limit;
    let wall_timeout_ms = snap.wall_timeout_ms;
    let memory_bytes = snap.memory_bytes;
    let lineage = snap.grant_lineage;
    let calls = snap.calls;
    let transitions = snap.transitions;

    let head_hash = calls
        .last()
        .map(|c| c.event_hash.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let redact = redaction_profile == "redacted";
    let exported_grants: Vec<ExportedGrant> = lineage
        .into_iter()
        .map(|g| ExportedGrant {
            id: g.id,
            subject: g.subject,
            parent_id: g.parent_id,
            expires_ms: g.expires_ms,
            active: g.active,
            max_calls: g.max_calls,
            max_bytes: g.max_bytes,
            used_calls: g.used_calls,
            used_bytes: g.used_bytes,
            rights: g
                .rights
                .into_iter()
                .map(|(oid, op)| format!("{}:{}", oid, op.as_str()))
                .collect(),
        })
        .collect();

    let exported_calls: Vec<ExportedCall> = calls
        .iter()
        .map(|c| ExportedCall {
            ordinal: c.ordinal,
            operation: c.operation.clone(),
            handle: c.handle,
            object_id: c.object_id.clone(),
            offset_bytes: c.offset_bytes,
            req_len: c.req_len,
            bytes_charged: c.bytes_charged,
            argument_digest: c.argument_digest.clone(),
            response_hex: if redact {
                None
            } else {
                Some(hex_encode(&c.response))
            },
            response_sha256: sha256_hex(&c.response),
            response_len: c.response.len(),
            status: c.status.clone(),
            generation: c.generation,
            previous_hash: c.previous_hash.clone(),
            event_hash: c.event_hash.clone(),
            committed_ms: c.committed_ms,
        })
        .collect();

    let exported_transitions: Vec<ExportedTransition> = transitions
        .into_iter()
        .map(|t| ExportedTransition {
            seq: t.seq,
            kind: t.kind,
            generation: t.generation,
            committed_ms: t.committed_ms,
        })
        .collect();

    let transcript = ExportedTranscript {
        schema_version: 1,
        scope: "cairnrun-wasmtime-product".to_string(),
        redaction_profile: redaction_profile.to_string(),
        run_id: status.run_id.clone(),
        subject: status.subject.clone(),
        state: status.state.clone(),
        generation: status.generation,
        attempts: status.attempts,
        exit_code: status.exit_code,
        error_code: status.error_code.clone(),
        error_message: status.error_message.clone(),
        module_digest: status.module_digest.clone(),
        input_digest: status.input_digest.clone(),
        engine_fingerprint: status.engine_fingerprint.clone(),
        fuel_limit,
        wall_timeout_ms,
        memory_bytes,
        fuel_consumed: status.fuel_consumed,
        invalid_calls: status.invalid_calls,
        output_handle,
        handles: handles.clone(),
        grant_lineage: exported_grants,
        entries: exported_calls,
        transitions: exported_transitions,
        head_hash: head_hash.clone(),
    };

    // Derive inspector previews strictly from bytes actually read in committed journal calls
    // (NEVER read live mutable DB objects for previews -> prevents write-only/cross-run leaks, H-06).
    let mut read_previews: HashMap<&str, &[u8]> = HashMap::new();
    let mut written_objects: HashSet<&str> = HashSet::new();
    for c in &calls {
        match c.operation.as_str() {
            "input_read" | "object_read" => {
                read_previews
                    .entry(c.object_id.as_str())
                    .or_insert(&c.response);
            }
            "object_write" | "emit" => {
                written_objects.insert(c.object_id.as_str());
            }
            _ => {}
        }
    }

    let mut object_summaries = Vec::new();
    for (&h, (oid, digest, size, mutable)) in &snap.handle_objects {
        let was_read = read_previews.contains_key(oid.as_str());
        let was_written = written_objects.contains(oid.as_str());
        let accessed = was_read || was_written;
        if redact && !accessed {
            // Do not disclose live digest or size of unaccessed/denied objects in redacted exports.
            object_summaries.push((
                h,
                oid.clone(),
                "[REDACTED]".to_string(),
                0usize,
                *mutable,
                "[REDACTED]".to_string(),
            ));
            continue;
        }
        let preview = if redact {
            "[REDACTED]".to_string()
        } else if let Some(bytes) = read_previews.get(oid.as_str()) {
            let slice_len = bytes.len().min(256);
            String::from_utf8_lossy(&bytes[..slice_len]).to_string()
        } else if was_written {
            "[WRITE-ONLY / PREVIEW WITHHELD]".to_string()
        } else {
            "[NOT ACCESSED / WITHHELD]".to_string()
        };
        object_summaries.push((h, oid.clone(), digest.clone(), *size, *mutable, preview));
    }

    let html = render_inspector_html(&InspectorInput {
        transcript: &transcript,
        object_summaries: &object_summaries,
    });

    // Write bundle atomically into a private 0700 sibling temp directory then rename into place (H-06).
    let tmp_seq = EXPORT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = exports_root.join(format!(
        ".{}.tmp.{}.{}",
        dir_name,
        std::process::id(),
        tmp_seq
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|_| CairnError::storage("failed to create temp export directory"))?;
    fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| CairnError::storage("failed to set 0700 permissions on temp export dir"))?;

    let write_res = (|| -> Result<()> {
        let mut files_sha = BTreeMap::new();

        let transcript_bytes = serde_json::to_vec_pretty(&transcript)
            .map_err(|_| CairnError::internal("failed to serialize transcript"))?;
        write_private_bundle_file(&tmp_dir.join("transcript.json"), &transcript_bytes)?;
        files_sha.insert("transcript.json".to_string(), sha256_hex(&transcript_bytes));

        let html_bytes = html.into_bytes();
        write_private_bundle_file(&tmp_dir.join("report.html"), &html_bytes)?;
        files_sha.insert("report.html".to_string(), sha256_hex(&html_bytes));

        if !redact {
            let mod_path = modules_dir.join(format!("{}.wasm", status.module_digest));
            let mod_bytes = fs::read(&mod_path)
                .map_err(|_| CairnError::storage("failed to read registered module for export"))?;
            write_private_bundle_file(&tmp_dir.join("module.wasm"), &mod_bytes)?;
            files_sha.insert("module.wasm".to_string(), sha256_hex(&mod_bytes));

            write_private_bundle_file(&tmp_dir.join("input.bin"), &snap.input_object.data)?;
            files_sha.insert("input.bin".to_string(), sha256_hex(&snap.input_object.data));
        }

        let manifest = ExportedManifest {
            schema_version: 1,
            run_id: status.run_id.clone(),
            redaction_profile: redaction_profile.to_string(),
            head_hash: head_hash.clone(),
            engine_fingerprint: status.engine_fingerprint.clone(),
            module_digest: status.module_digest.clone(),
            input_digest: status.input_digest.clone(),
            files_sha256: files_sha,
            caveat: "Tamper detection is relative to a separately retained trusted head_hash/manifest; an actor controlling both bundle and verifier can replace the root.".to_string(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|_| CairnError::internal("failed to serialize manifest"))?;
        write_private_bundle_file(&tmp_dir.join("manifest.json"), &manifest_bytes)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }

    if fs::rename(&tmp_dir, &bundle_dir).is_err() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(CairnError::conflict(
            "failed to atomically publish export bundle directory",
        ));
    }

    let _ = broker.mark_run_exported(run_id.to_string());
    Ok((bundle_dir, head_hash))
}

/// Verify exported bundle file hashes, mandatory manifest membership, non-symlink files,
/// and exact call journal hash-chain against a separately retained `trusted_head` (C-01).
pub fn verify_exported_bundle(
    bundle_dir: &Path,
    trusted_head: &str,
) -> Result<(ExportedManifest, ExportedTranscript)> {
    let dir_meta = fs::symlink_metadata(bundle_dir)
        .map_err(|_| CairnError::not_found("bundle directory missing"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CairnError::invalid(
            "bundle path must be a non-symlink directory",
        ));
    }

    let manifest_bytes = read_regular_bundle_file(&bundle_dir.join("manifest.json"))?;
    let manifest: ExportedManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| CairnError::invalid("malformed bundle manifest.json"))?;
    if manifest.schema_version != 1 {
        return Err(CairnError::unsupported_version(
            "unsupported bundle manifest schema_version",
        ));
    }
    if !matches!(
        manifest.redaction_profile.as_str(),
        "replayable" | "redacted"
    ) {
        return Err(CairnError::invalid("invalid bundle redaction_profile"));
    }

    // Require mandatory files to be listed in manifest.files_sha256 (C-01).
    let mut required_files = vec!["transcript.json", "report.html"];
    if manifest.redaction_profile == "replayable" {
        required_files.push("module.wasm");
        required_files.push("input.bin");
    }
    for req in required_files {
        if !manifest.files_sha256.contains_key(req) {
            return Err(CairnError::replay_mismatch(format!(
                "bundle manifest missing required file '{}'",
                req
            )));
        }
    }
    if manifest.redaction_profile == "replayable" {
        if manifest.files_sha256.get("module.wasm").map(String::as_str)
            != Some(manifest.module_digest.as_str())
        {
            return Err(CairnError::replay_mismatch(
                "manifest module.wasm digest does not match module_digest",
            ));
        }
        if manifest.files_sha256.get("input.bin").map(String::as_str)
            != Some(manifest.input_digest.as_str())
        {
            return Err(CairnError::replay_mismatch(
                "manifest input.bin digest does not match input_digest",
            ));
        }
    }

    for (fname, expected_sha) in &manifest.files_sha256 {
        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            return Err(CairnError::invalid("unsafe filename in bundle manifest"));
        }
        let path = bundle_dir.join(fname);
        let data = read_regular_bundle_file(&path).map_err(|_| {
            CairnError::replay_mismatch("manifest file missing or symlinked in bundle")
        })?;
        if sha256_hex(&data) != *expected_sha {
            return Err(CairnError::replay_mismatch(format!(
                "bundle file '{}' digest mismatch",
                fname
            )));
        }
    }

    let transcript_bytes = read_regular_bundle_file(&bundle_dir.join("transcript.json"))?;
    let transcript: ExportedTranscript = serde_json::from_slice(&transcript_bytes)
        .map_err(|_| CairnError::invalid("malformed bundle transcript.json"))?;
    if transcript.schema_version != 1 {
        return Err(CairnError::unsupported_version(
            "unsupported transcript schema_version",
        ));
    }

    if transcript.run_id != manifest.run_id
        || transcript.redaction_profile != manifest.redaction_profile
        || transcript.head_hash != manifest.head_hash
        || transcript.engine_fingerprint != manifest.engine_fingerprint
        || transcript.module_digest != manifest.module_digest
        || transcript.input_digest != manifest.input_digest
    {
        return Err(CairnError::replay_mismatch(
            "manifest and transcript metadata mismatch",
        ));
    }

    let is_replayable = transcript.redaction_profile == "replayable";
    let mut prev = "0".repeat(64);
    for (idx, entry) in transcript.entries.iter().enumerate() {
        let expected_ord = idx as i64;
        if entry.ordinal != expected_ord || entry.previous_hash != prev {
            return Err(CairnError::replay_mismatch(
                "transcript ordinal sequence or hash-chain linkage broken",
            ));
        }
        if is_replayable && entry.response_hex.is_none() {
            return Err(CairnError::replay_mismatch(
                "replayable transcript entry missing required response_hex",
            ));
        }
        if let Some(hex) = &entry.response_hex {
            let resp_bytes = hex_decode(hex)?;
            if sha256_hex(&resp_bytes) != entry.response_sha256
                || resp_bytes.len() != entry.response_len
            {
                return Err(CairnError::replay_mismatch(
                    "transcript entry response payload tampered",
                ));
            }
        }
        // Unconditionally recompute and verify event_hash for BOTH replayable and redacted bundles (C-01)!
        let recomputed = compute_event_hash(
            &prev,
            &transcript.run_id,
            entry.ordinal,
            &entry.operation,
            &entry.object_id,
            &entry.status,
            &entry.argument_digest,
            &entry.response_sha256,
        );
        if recomputed != entry.event_hash {
            return Err(CairnError::replay_mismatch(
                "transcript event_hash verification failed",
            ));
        }
        prev = entry.event_hash.clone();
    }

    if prev != transcript.head_hash || prev != trusted_head {
        return Err(CairnError::replay_mismatch(
            "transcript head_hash does not match trusted root hash (tampered or truncated)",
        ));
    }

    Ok((manifest, transcript))
}

struct OfflineReplayState {
    limits: StoreLimits,
    entries: Vec<ExportedCall>,
    next_idx: usize,
    output_handle: Option<u32>,
    mismatch: Option<CairnError>,
}

impl OfflineReplayState {
    fn replay_call(
        &mut self,
        seq: i64,
        op: EffectOp,
        handle: u32,
        offset: u64,
        length: u64,
        payload: &[u8],
    ) -> std::result::Result<(Vec<u8>, i32), wasmtime::Error> {
        let arg_digest = match compute_argument_digest(op, handle, offset, length, payload) {
            Ok(d) => d,
            Err(e) => {
                self.mismatch = Some(e.clone());
                return Err(wasmtime::Error::msg(e.to_string()));
            }
        };

        let Some(entry) = self.entries.get(self.next_idx) else {
            let err = CairnError::replay_mismatch("guest issued extra host call not in transcript");
            self.mismatch = Some(err.clone());
            return Err(wasmtime::Error::msg(err.to_string()));
        };

        if entry.ordinal != seq
            || entry.operation != op.as_str()
            || entry.handle != handle
            || entry.argument_digest != arg_digest
        {
            let err = CairnError::replay_mismatch(
                "offline replay host call diverged from recorded transcript",
            );
            self.mismatch = Some(err.clone());
            return Err(wasmtime::Error::msg(err.to_string()));
        }

        let Some(hex) = &entry.response_hex else {
            let err = CairnError::replay_mismatch(
                "redacted transcript lacks response bytes required for execution replay",
            );
            self.mismatch = Some(err.clone());
            return Err(wasmtime::Error::msg(err.to_string()));
        };
        let resp_bytes = match hex_decode(hex) {
            Ok(b) => b,
            Err(e) => {
                self.mismatch = Some(e.clone());
                return Err(wasmtime::Error::msg(e.to_string()));
            }
        };
        self.next_idx += 1;

        match op {
            EffectOp::InputRead | EffectOp::ObjectRead => {
                let count = i32::try_from(resp_bytes.len()).map_err(|_| {
                    let err = CairnError::replay_mismatch("corrupt recorded read byte length");
                    self.mismatch = Some(err.clone());
                    wasmtime::Error::msg(err.to_string())
                })?;
                Ok((resp_bytes, count))
            }
            EffectOp::ObjectWrite | EffectOp::Emit => {
                let val: serde_json::Value = serde_json::from_slice(&resp_bytes).map_err(|_| {
                    let err = CairnError::replay_mismatch("corrupt recorded write response");
                    self.mismatch = Some(err.clone());
                    wasmtime::Error::msg(err.to_string())
                })?;
                let written = val
                    .get("written")
                    .and_then(|v| v.as_i64())
                    .and_then(|v| i32::try_from(v).ok())
                    .ok_or_else(|| {
                        let err = CairnError::replay_mismatch(
                            "recorded write response missing valid written count",
                        );
                        self.mismatch = Some(err.clone());
                        wasmtime::Error::msg(err.to_string())
                    })?;
                Ok((Vec::new(), written))
            }
        }
    }
}

/// Execute offline effect-free Wasmtime replay strictly from an exported bundle (FR-008 / AC-008).
/// Opens NO live database and invokes NO live effect executor.
pub fn replay_bundle_offline(bundle_dir: &Path, trusted_head: &str) -> Result<OfflineReplayReport> {
    let (_manifest, transcript) = verify_exported_bundle(bundle_dir, trusted_head)?;
    if transcript.redaction_profile != "replayable" {
        return Err(CairnError::replay_mismatch(
            "redacted bundle is inspection-only and cannot be replayed offline",
        ));
    }
    let current_fp = engine_fingerprint();
    if transcript.engine_fingerprint != current_fp {
        return Err(CairnError::replay_mismatch(
            "engine fingerprint mismatch between transcript and current runtime",
        ));
    }

    let wasm_bytes = read_regular_bundle_file(&bundle_dir.join("module.wasm"))
        .map_err(|_| CairnError::replay_mismatch("bundle missing module.wasm"))?;
    if sha256_hex(&wasm_bytes) != transcript.module_digest {
        return Err(CairnError::replay_mismatch(
            "bundle module.wasm digest does not match transcript module_digest",
        ));
    }

    let input_bytes = read_regular_bundle_file(&bundle_dir.join("input.bin"))
        .map_err(|_| CairnError::replay_mismatch("bundle missing input.bin"))?;
    if sha256_hex(&input_bytes) != transcript.input_digest {
        return Err(CairnError::replay_mismatch(
            "bundle input.bin digest does not match transcript input_digest",
        ));
    }

    let engine = build_engine()?;
    let (module, _) = validate_and_compile_module(&engine, &wasm_bytes, MAX_MODULE_BYTES)?;
    // Clamp untrusted bundle limits and run an epoch watchdog so replay cannot OOM or hang (H-07).
    let clamped_memory = transcript.memory_bytes.clamp(65_536, MAX_MEMORY_BYTES);
    let clamped_fuel = transcript.fuel_limit.clamp(1, 50_000_000_000);
    let clamped_wall_ms = transcript.wall_timeout_ms.clamp(100, 30_000);
    let limits = StoreLimitsBuilder::new()
        .memory_size(clamped_memory)
        .table_elements(MAX_TABLE_ELEMENTS)
        .memories(1)
        .tables(1)
        .instances(1)
        .build();

    let state = OfflineReplayState {
        limits,
        entries: transcript.entries.clone(),
        next_idx: 0,
        output_handle: transcript.output_handle,
        mismatch: None,
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(clamped_fuel)
        .map_err(|_| CairnError::internal("failed to set offline replay fuel"))?;
    store.set_epoch_deadline(1);

    let done = Arc::new(AtomicBool::new(false));
    let wd_done = Arc::clone(&done);
    let wd_engine = engine.clone();
    let wd_thread = thread::spawn(move || {
        let start = std::time::Instant::now();
        while !wd_done.load(Ordering::Relaxed) {
            if start.elapsed() >= Duration::from_millis(clamped_wall_ms) {
                wd_engine.increment_epoch();
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut linker: Linker<OfflineReplayState> = Linker::new(&engine);
    register_offline_replay_host(&mut linker)
        .map_err(|_| CairnError::internal("failed to link offline replay host"))?;

    let instance =
        linker.instantiate(&mut store, &module).map_err(|_| {
            done.store(true, Ordering::Relaxed);
            store.data().mismatch.clone().unwrap_or_else(|| {
                CairnError::replay_mismatch("offline replay instantiation failed")
            })
        })?;
    let run_fn = instance
        .get_typed_func::<(), i32>(&mut store, "run")
        .map_err(|_| {
            done.store(true, Ordering::Relaxed);
            CairnError::invalid("missing run() export during offline replay")
        })?;

    let call_res = run_fn.call(&mut store, ());
    done.store(true, Ordering::Relaxed);
    let _ = wd_thread.join();

    let exit_code = match call_res {
        Ok(code) => code,
        Err(_) => {
            if let Some(err) = store.data().mismatch.clone() {
                return Err(err);
            }
            return Err(CairnError::replay_mismatch(
                "guest trapped unexpectedly during offline replay",
            ));
        }
    };

    if store.data().next_idx != transcript.entries.len() {
        return Err(CairnError::replay_mismatch(
            "offline replay consumed fewer calls than recorded in transcript",
        ));
    }
    if let Some(expected_exit) = transcript.exit_code
        && exit_code != expected_exit
    {
        return Err(CairnError::replay_mismatch(
            "offline replay guest exit code differed from recorded transcript",
        ));
    }

    Ok(OfflineReplayReport {
        run_id: transcript.run_id,
        exit_code,
        calls_replayed: store.data().next_idx,
        head_hash: transcript.head_hash,
        engine_fingerprint: current_fp,
        live_effects_executed: 0,
    })
}

fn get_replay_memory(caller: &mut Caller<'_, OfflineReplayState>) -> Result<Memory> {
    match caller.get_export("memory") {
        Some(wasmtime::Extern::Memory(m)) => Ok(m),
        _ => Err(CairnError::invalid("guest missing linear memory")),
    }
}

fn register_offline_replay_host(linker: &mut Linker<OfflineReplayState>) -> wasmtime::Result<()> {
    linker.func_wrap(
        ABI_VERSION,
        "input_read",
        |mut caller: Caller<'_, OfflineReplayState>,
         seq: i32,
         offset: i32,
         dst: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            offline_read(&mut caller, EffectOp::InputRead, seq, 0, offset, dst, len)
        },
    )?;
    linker.func_wrap(
        ABI_VERSION,
        "object_read",
        |mut caller: Caller<'_, OfflineReplayState>,
         seq: i32,
         handle: i32,
         offset: i32,
         dst: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            offline_read(
                &mut caller,
                EffectOp::ObjectRead,
                seq,
                handle,
                offset,
                dst,
                len,
            )
        },
    )?;
    linker.func_wrap(
        ABI_VERSION,
        "object_write",
        |mut caller: Caller<'_, OfflineReplayState>,
         seq: i32,
         handle: i32,
         src: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            offline_write(&mut caller, EffectOp::ObjectWrite, seq, handle, src, len)
        },
    )?;
    linker.func_wrap(
        ABI_VERSION,
        "emit",
        |mut caller: Caller<'_, OfflineReplayState>,
         seq: i32,
         src: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            let oh = match caller.data().output_handle {
                Some(h) => i32::try_from(h).unwrap_or(-1),
                None => return Ok(crate::error::ErrorCode::Denied.abi_return_code()),
            };
            offline_write(&mut caller, EffectOp::Emit, seq, oh, src, len)
        },
    )?;
    Ok(())
}

fn offline_read(
    caller: &mut Caller<'_, OfflineReplayState>,
    op: EffectOp,
    seq: i32,
    handle: i32,
    offset: i32,
    dst: i32,
    len: i32,
) -> wasmtime::Result<i32> {
    let seq_i64 = validate_guest_seq(seq).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let h_u32 = validate_guest_handle(handle).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let off_u64 = validate_guest_offset(offset).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let mem = get_replay_memory(caller).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let mem_len = mem.data_size(&*caller);
    let range = validate_guest_range(dst, len, mem_len, MAX_OBJECT_BYTES)
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let (bytes, count) = caller.data_mut().replay_call(
        seq_i64,
        op,
        h_u32,
        off_u64,
        (range.end - range.start) as u64,
        &[],
    )?;
    if bytes.len() > (range.end - range.start) {
        return Err(wasmtime::Error::msg("recorded read exceeds guest buffer"));
    }
    let write_end = range.start + bytes.len();
    mem.data_mut(caller)[range.start..write_end].copy_from_slice(&bytes);
    Ok(count)
}

fn offline_write(
    caller: &mut Caller<'_, OfflineReplayState>,
    op: EffectOp,
    seq: i32,
    handle: i32,
    src: i32,
    len: i32,
) -> wasmtime::Result<i32> {
    let seq_i64 = validate_guest_seq(seq).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let h_u32 = validate_guest_handle(handle).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let mem = get_replay_memory(caller).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let payload = {
        let data = mem.data(&*caller);
        let range = validate_guest_range(src, len, data.len(), MAX_OBJECT_BYTES)
            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        data[range].to_vec()
    };
    let (_bytes, count) =
        caller
            .data_mut()
            .replay_call(seq_i64, op, h_u32, 0, payload.len() as u64, &payload)?;
    Ok(count)
}
