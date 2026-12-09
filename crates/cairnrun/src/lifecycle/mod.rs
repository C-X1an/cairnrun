#![forbid(unsafe_code)]

use crate::authority::GrantRecord;
use crate::config::Config;
use crate::error::{CairnError, ErrorCode, Result};
use crate::protocol::messages::{EffectOp, MetricsSnapshot, RunStatusResult};
use crate::store::{
    CallRecord, ClockFn, EffectFault, EffectOutcome, ModuleRecord, ObjectRecord, RunExportSnapshot,
    RunLaunchSpec, Store, TransitionRecord,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const BROKER_QUEUE_CAPACITY: usize = 256;
const DEFAULT_BROKER_TIMEOUT: Duration = Duration::from_secs(10);

/// Optional deterministic synchronization hook used in concurrency tests (AC-006 / PERF-002)
/// to pause an effect call right before it enters the serialized broker writer.
pub type EffectPreHook = Arc<dyn Fn(&str, i64, EffectOp) + Send + Sync>;

#[derive(Default)]
struct AtomicMetrics {
    runs_admitted: AtomicU64,
    runs_rejected_overloaded: AtomicU64,
    runs_succeeded: AtomicU64,
    runs_failed: AtomicU64,
    runs_cancelled: AtomicU64,
    runs_interrupted: AtomicU64,
    runs_recovered: AtomicU64,
    effects_committed: AtomicU64,
    effects_replayed: AtomicU64,
    effects_denied: AtomicU64,
    grants_issued: AtomicU64,
    grants_revoked: AtomicU64,
}

impl AtomicMetrics {
    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            runs_admitted: self.runs_admitted.load(Ordering::Relaxed),
            runs_rejected_overloaded: self.runs_rejected_overloaded.load(Ordering::Relaxed),
            runs_succeeded: self.runs_succeeded.load(Ordering::Relaxed),
            runs_failed: self.runs_failed.load(Ordering::Relaxed),
            runs_cancelled: self.runs_cancelled.load(Ordering::Relaxed),
            runs_interrupted: self.runs_interrupted.load(Ordering::Relaxed),
            runs_recovered: self.runs_recovered.load(Ordering::Relaxed),
            effects_committed: self.effects_committed.load(Ordering::Relaxed),
            effects_replayed: self.effects_replayed.load(Ordering::Relaxed),
            effects_denied: self.effects_denied.load(Ordering::Relaxed),
            grants_issued: self.grants_issued.load(Ordering::Relaxed),
            grants_revoked: self.grants_revoked.load(Ordering::Relaxed),
        }
    }
}

enum BrokerCommand {
    RegisterObject {
        object_id: String,
        data: Vec<u8>,
        mutable: bool,
        reply: mpsc::SyncSender<Result<ObjectRecord>>,
    },
    GetObject {
        object_id: String,
        reply: mpsc::SyncSender<Result<ObjectRecord>>,
    },
    RegisterModule {
        digest: String,
        size_bytes: usize,
        abi_version: String,
        imports: Vec<String>,
        reply: mpsc::SyncSender<Result<ModuleRecord>>,
    },
    GetModule {
        digest: String,
        reply: mpsc::SyncSender<Result<ModuleRecord>>,
    },
    IssueGrant {
        grant_id: String,
        subject: String,
        rights: BTreeMap<String, Vec<String>>,
        expires_at_ms: i64,
        max_calls: u64,
        max_bytes: u64,
        parent_id: Option<String>,
        cfg: Option<Config>,
        reply: mpsc::SyncSender<Result<()>>,
    },
    RevokeGrant {
        grant_id: String,
        reply: mpsc::SyncSender<Result<i64>>,
    },
    GetGrantLineage {
        grant_id: String,
        reply: mpsc::SyncSender<Result<Vec<GrantRecord>>>,
    },
    GetGrantUsage {
        grant_id: String,
        reply: mpsc::SyncSender<Result<(u64, u64)>>,
    },
    SubmitRun {
        run_id: String,
        module_digest: String,
        input_object_id: String,
        grant_id: String,
        handles: BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: String,
        engine_fingerprint: String,
        cfg: Config,
        reply: mpsc::SyncSender<Result<(String, String, i64, bool)>>,
    },
    StartQueuedRun {
        run_id: String,
        reply: mpsc::SyncSender<Result<RunLaunchSpec>>,
    },
    ExecuteEffect {
        run_id: String,
        generation: i64,
        seq: i64,
        op: EffectOp,
        handle: u32,
        offset: u64,
        length: u64,
        payload: Vec<u8>,
        fault: Option<EffectFault>,
        reply: mpsc::SyncSender<Result<EffectOutcome>>,
    },
    CompleteRun {
        run_id: String,
        generation: i64,
        succeeded: bool,
        exit_code: Option<i32>,
        error_code: Option<ErrorCode>,
        error_message: Option<String>,
        fuel_consumed: u64,
        invalid_calls: u32,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    CancelRun {
        run_id: String,
        reply: mpsc::SyncSender<Result<(String, i64, i64)>>,
    },
    InterruptRun {
        run_id: String,
        expected_gen: Option<i64>,
        reason: String,
        reply: mpsc::SyncSender<Result<i64>>,
    },
    RecoverRun {
        run_id: String,
        reply: mpsc::SyncSender<Result<(String, i64, i64, String)>>,
    },
    GetRunStatus {
        run_id: String,
        reply: mpsc::SyncSender<Result<RunStatusResult>>,
    },
    GetRunHandles {
        run_id: String,
        reply: mpsc::SyncSender<Result<BTreeMap<u32, String>>>,
    },
    GetRunOutputHandle {
        run_id: String,
        reply: mpsc::SyncSender<Result<Option<u32>>>,
    },
    GetRunLimits {
        run_id: String,
        reply: mpsc::SyncSender<Result<(u64, u64, usize)>>,
    },
    GetRunCalls {
        run_id: String,
        reply: mpsc::SyncSender<Result<Vec<CallRecord>>>,
    },
    GetRunTransitions {
        run_id: String,
        reply: mpsc::SyncSender<Result<Vec<TransitionRecord>>>,
    },
    MarkRunExported {
        run_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    ListQueuedRuns {
        reply: mpsc::SyncSender<Result<Vec<(String, String)>>>,
    },
    EnforceRetention {
        cfg: Config,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    OnlineBackup {
        dest: PathBuf,
        reply: mpsc::SyncSender<Result<()>>,
    },
    LookupIdempotentRun {
        subject: String,
        module_digest: String,
        input_object_id: String,
        grant_id: String,
        handles: BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: String,
        reply: mpsc::SyncSender<Result<Option<(String, String, i64)>>>,
    },
    RollbackQueuedRecovery {
        run_id: String,
        expected_gen: i64,
        reply: mpsc::SyncSender<Result<()>>,
    },
    SnapshotRunExport {
        run_id: String,
        reply: mpsc::SyncSender<Result<RunExportSnapshot>>,
    },
    SetObjectBytesCap {
        cap: usize,
        reply: mpsc::SyncSender<Result<()>>,
    },
    ClockOk {
        reply: mpsc::SyncSender<bool>,
    },
    Shutdown {
        reply: mpsc::SyncSender<Result<()>>,
    },
}

/// Cloneable handle to the single serialized SQLite writer thread.
/// Every live authority check, effect commit, grant revocation, cancellation, and recovery
/// linearizes through this bounded writer queue.
#[derive(Clone)]
pub struct BrokerHandle {
    tx: mpsc::SyncSender<BrokerCommand>,
    sqlite_version: String,
    metrics: Arc<AtomicMetrics>,
    pre_hook: Arc<Mutex<Option<EffectPreHook>>>,
    next_effect_fault: Arc<Mutex<Option<EffectFault>>>,
}

pub struct BrokerRunner {
    handle: BrokerHandle,
    thread: Option<JoinHandle<()>>,
}

impl BrokerRunner {
    pub fn start(db_path: &Path, clock: Option<ClockFn>) -> Result<(Self, Vec<(String, i64)>)> {
        let mut store = Store::open(db_path, clock)?;
        let interrupted = store.mark_running_interrupted_on_startup()?;
        let sqlite_version = store.sqlite_version().to_string();
        let (tx, rx) = mpsc::sync_channel::<BrokerCommand>(BROKER_QUEUE_CAPACITY);
        let metrics = Arc::new(AtomicMetrics::default());
        let metrics_bg = Arc::clone(&metrics);
        metrics_bg
            .runs_interrupted
            .fetch_add(interrupted.len() as u64, Ordering::Relaxed);

        let thread = thread::Builder::new()
            .name("cairnrun-broker".to_string())
            .spawn(move || broker_loop(store, rx, metrics_bg))
            .map_err(|_| CairnError::internal("failed to spawn broker writer thread"))?;

        let handle = BrokerHandle {
            tx,
            sqlite_version,
            metrics,
            pre_hook: Arc::new(Mutex::new(None)),
            next_effect_fault: Arc::new(Mutex::new(None)),
        };
        Ok((
            Self {
                handle,
                thread: Some(thread),
            },
            interrupted,
        ))
    }

    pub fn handle(&self) -> BrokerHandle {
        self.handle.clone()
    }

    pub fn shutdown(mut self) -> Result<()> {
        let res = self.handle.shutdown_writer();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        res
    }
}

impl Drop for BrokerRunner {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ = self.handle.shutdown_writer();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

fn broker_loop(mut store: Store, rx: mpsc::Receiver<BrokerCommand>, metrics: Arc<AtomicMetrics>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            BrokerCommand::RegisterObject {
                object_id,
                data,
                mutable,
                reply,
            } => {
                let _ = reply.send(store.register_object(&object_id, &data, mutable));
            }
            BrokerCommand::GetObject { object_id, reply } => {
                let _ = reply.send(store.get_object(&object_id));
            }
            BrokerCommand::RegisterModule {
                digest,
                size_bytes,
                abi_version,
                imports,
                reply,
            } => {
                let _ =
                    reply.send(store.register_module(&digest, size_bytes, &abi_version, &imports));
            }
            BrokerCommand::GetModule { digest, reply } => {
                let _ = reply.send(store.get_module(&digest));
            }
            BrokerCommand::IssueGrant {
                grant_id,
                subject,
                rights,
                expires_at_ms,
                max_calls,
                max_bytes,
                parent_id,
                cfg,
                reply,
            } => {
                let res = store.issue_grant_with_limits(
                    &grant_id,
                    &subject,
                    &rights,
                    expires_at_ms,
                    max_calls,
                    max_bytes,
                    parent_id.as_deref(),
                    cfg.as_ref(),
                );
                if res.is_ok() {
                    metrics.grants_issued.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            BrokerCommand::RevokeGrant { grant_id, reply } => {
                let res = store.revoke_grant(&grant_id);
                if res.is_ok() {
                    metrics.grants_revoked.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            BrokerCommand::GetGrantLineage { grant_id, reply } => {
                let _ = reply.send(store.get_grant_lineage(&grant_id));
            }
            BrokerCommand::GetGrantUsage { grant_id, reply } => {
                let _ = reply.send(store.get_grant_usage(&grant_id));
            }
            BrokerCommand::SubmitRun {
                run_id,
                module_digest,
                input_object_id,
                grant_id,
                handles,
                output_handle,
                fuel,
                wall_timeout_ms,
                memory_bytes,
                idempotency_key,
                engine_fingerprint,
                cfg,
                reply,
            } => {
                let res = store.submit_run(
                    &run_id,
                    &module_digest,
                    &input_object_id,
                    &grant_id,
                    &handles,
                    output_handle,
                    fuel,
                    wall_timeout_ms,
                    memory_bytes,
                    &idempotency_key,
                    &engine_fingerprint,
                    &cfg,
                );
                if let Ok((_, _, _, dedup)) = &res
                    && !dedup
                {
                    metrics.runs_admitted.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            BrokerCommand::StartQueuedRun { run_id, reply } => {
                let res = store.start_queued_run(&run_id);
                if let Err(ref err) = res
                    && matches!(
                        err.code,
                        ErrorCode::Revoked | ErrorCode::Expired | ErrorCode::Denied
                    )
                {
                    metrics.runs_failed.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            BrokerCommand::ExecuteEffect {
                run_id,
                generation,
                seq,
                op,
                handle,
                offset,
                length,
                payload,
                fault,
                reply,
            } => {
                let res = store.execute_effect(
                    &run_id, generation, seq, op, handle, offset, length, &payload, fault,
                );
                match &res {
                    Ok(out) if out.replayed => {
                        metrics.effects_replayed.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(_) => {
                        metrics.effects_committed.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        metrics.effects_denied.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = reply.send(res);
            }
            BrokerCommand::CompleteRun {
                run_id,
                generation,
                succeeded,
                exit_code,
                error_code,
                error_message,
                fuel_consumed,
                invalid_calls,
                reply,
            } => {
                let res = store.complete_run(
                    &run_id,
                    generation,
                    succeeded,
                    exit_code,
                    error_code,
                    error_message.as_deref(),
                    fuel_consumed,
                    invalid_calls,
                );
                if matches!(res, Ok(true)) {
                    if succeeded {
                        metrics.runs_succeeded.fetch_add(1, Ordering::Relaxed);
                    } else {
                        metrics.runs_failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = reply.send(res);
            }
            BrokerCommand::CancelRun { run_id, reply } => {
                let res = store.cancel_run(&run_id);
                let out = match res {
                    Ok((st, g, seq, changed)) => {
                        if changed && st == "cancelled" {
                            metrics.runs_cancelled.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok((st, g, seq))
                    }
                    Err(e) => Err(e),
                };
                let _ = reply.send(out);
            }
            BrokerCommand::InterruptRun {
                run_id,
                expected_gen,
                reason,
                reply,
            } => {
                let res = store.interrupt_run(&run_id, expected_gen, &reason);
                if res.is_ok() {
                    metrics.runs_interrupted.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            BrokerCommand::RecoverRun { run_id, reply } => {
                let res = store.recover_run(&run_id);
                match &res {
                    Ok(_) => {
                        metrics.runs_recovered.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if e.code == ErrorCode::Limit => {
                        metrics.runs_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
                let _ = reply.send(res);
            }
            BrokerCommand::GetRunStatus { run_id, reply } => {
                let _ = reply.send(store.get_run_status(&run_id));
            }
            BrokerCommand::GetRunHandles { run_id, reply } => {
                let _ = reply.send(store.get_run_handles(&run_id));
            }
            BrokerCommand::GetRunOutputHandle { run_id, reply } => {
                let _ = reply.send(store.get_run_output_handle(&run_id));
            }
            BrokerCommand::GetRunLimits { run_id, reply } => {
                let _ = reply.send(store.get_run_limits(&run_id));
            }
            BrokerCommand::GetRunCalls { run_id, reply } => {
                let _ = reply.send(store.get_run_calls(&run_id));
            }
            BrokerCommand::GetRunTransitions { run_id, reply } => {
                let _ = reply.send(store.get_run_transitions(&run_id));
            }
            BrokerCommand::MarkRunExported { run_id, reply } => {
                let _ = reply.send(store.mark_run_exported(&run_id));
            }
            BrokerCommand::ListQueuedRuns { reply } => {
                let _ = reply.send(store.list_queued_runs());
            }
            BrokerCommand::EnforceRetention { cfg, reply } => {
                let _ = reply.send(store.enforce_retention(&cfg));
            }
            BrokerCommand::OnlineBackup { dest, reply } => {
                let _ = reply.send(store.online_backup(&dest));
            }
            BrokerCommand::LookupIdempotentRun {
                subject,
                module_digest,
                input_object_id,
                grant_id,
                handles,
                output_handle,
                fuel,
                wall_timeout_ms,
                memory_bytes,
                idempotency_key,
                reply,
            } => {
                let _ = reply.send(store.lookup_idempotent_run(
                    &subject,
                    &module_digest,
                    &input_object_id,
                    &grant_id,
                    &handles,
                    output_handle,
                    fuel,
                    wall_timeout_ms,
                    memory_bytes,
                    &idempotency_key,
                ));
            }
            BrokerCommand::RollbackQueuedRecovery {
                run_id,
                expected_gen,
                reply,
            } => {
                let _ = reply.send(store.rollback_queued_recovery(&run_id, expected_gen));
            }
            BrokerCommand::SnapshotRunExport { run_id, reply } => {
                let _ = reply.send(store.snapshot_run_export(&run_id));
            }
            BrokerCommand::SetObjectBytesCap { cap, reply } => {
                store.set_object_bytes_cap(cap);
                let _ = reply.send(Ok(()));
            }
            BrokerCommand::ClockOk { reply } => {
                let _ = reply.send(store.clock_ok());
            }
            BrokerCommand::Shutdown { reply } => {
                let res = store.checkpoint_passive();
                let _ = reply.send(res);
                break;
            }
        }
    }
}

impl BrokerHandle {
    pub fn sqlite_version(&self) -> &str {
        &self.sqlite_version
    }

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    pub fn record_overloaded(&self) {
        self.metrics
            .runs_rejected_overloaded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_effect_pre_hook(&self, hook: Option<EffectPreHook>) {
        if let Ok(mut guard) = self.pre_hook.lock() {
            *guard = hook;
        }
    }

    pub fn inject_next_effect_fault(&self, fault: Option<EffectFault>) {
        if let Ok(mut guard) = self.next_effect_fault.lock() {
            *guard = fault;
        }
    }

    fn send_and_wait<T>(
        &self,
        cmd: BrokerCommand,
        rx: mpsc::Receiver<Result<T>>,
        timeout: Duration,
    ) -> Result<T> {
        self.tx.try_send(cmd).map_err(|e| match e {
            mpsc::TrySendError::Full(_) => {
                CairnError::overloaded("broker writer queue is saturated")
            }
            mpsc::TrySendError::Disconnected(_) => CairnError::storage("broker writer has stopped"),
        })?;
        rx.recv_timeout(timeout)
            .map_err(|_| CairnError::deadline("broker writer timed out"))?
    }

    pub fn register_object(
        &self,
        object_id: String,
        data: Vec<u8>,
        mutable: bool,
    ) -> Result<ObjectRecord> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::RegisterObject {
                object_id,
                data,
                mutable,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_object(&self, object_id: String) -> Result<ObjectRecord> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetObject { object_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn register_module(
        &self,
        digest: String,
        size_bytes: usize,
        abi_version: String,
        imports: Vec<String>,
    ) -> Result<ModuleRecord> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::RegisterModule {
                digest,
                size_bytes,
                abi_version,
                imports,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_module(&self, digest: String) -> Result<ModuleRecord> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetModule { digest, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant(
        &self,
        grant_id: String,
        subject: String,
        rights: BTreeMap<String, Vec<String>>,
        expires_at_ms: i64,
        max_calls: u64,
        max_bytes: u64,
        parent_id: Option<String>,
        cfg: Option<Config>,
    ) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::IssueGrant {
                grant_id,
                subject,
                rights,
                expires_at_ms,
                max_calls,
                max_bytes,
                parent_id,
                cfg,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn revoke_grant(&self, grant_id: String) -> Result<i64> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::RevokeGrant { grant_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_grant_lineage(&self, grant_id: String) -> Result<Vec<GrantRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetGrantLineage { grant_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_grant_usage(&self, grant_id: String) -> Result<(u64, u64)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetGrantUsage { grant_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_run(
        &self,
        run_id: String,
        module_digest: String,
        input_object_id: String,
        grant_id: String,
        handles: BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: String,
        engine_fingerprint: String,
        cfg: Config,
    ) -> Result<(String, String, i64, bool)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::SubmitRun {
                run_id,
                module_digest,
                input_object_id,
                grant_id,
                handles,
                output_handle,
                fuel,
                wall_timeout_ms,
                memory_bytes,
                idempotency_key,
                engine_fingerprint,
                cfg,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn start_queued_run(&self, run_id: String) -> Result<RunLaunchSpec> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::StartQueuedRun { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_effect(
        &self,
        run_id: String,
        generation: i64,
        seq: i64,
        op: EffectOp,
        handle: u32,
        offset: u64,
        length: u64,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<EffectOutcome> {
        // Optional deterministic barrier hook for concurrency testing
        let hook = self.pre_hook.lock().ok().and_then(|g| g.clone());
        if let Some(h) = hook {
            h(&run_id, seq, op);
        }
        let fault = self
            .next_effect_fault
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::ExecuteEffect {
                run_id,
                generation,
                seq,
                op,
                handle,
                offset,
                length,
                payload,
                fault,
                reply,
            },
            rx,
            timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_run(
        &self,
        run_id: String,
        generation: i64,
        succeeded: bool,
        exit_code: Option<i32>,
        error_code: Option<ErrorCode>,
        error_message: Option<String>,
        fuel_consumed: u64,
        invalid_calls: u32,
    ) -> Result<bool> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::CompleteRun {
                run_id,
                generation,
                succeeded,
                exit_code,
                error_code,
                error_message,
                fuel_consumed,
                invalid_calls,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn cancel_run(&self, run_id: String) -> Result<(String, i64, i64)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::CancelRun { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn interrupt_run(
        &self,
        run_id: String,
        expected_gen: Option<i64>,
        reason: String,
    ) -> Result<i64> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::InterruptRun {
                run_id,
                expected_gen,
                reason,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn recover_run(&self, run_id: String) -> Result<(String, i64, i64, String)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::RecoverRun { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_status(&self, run_id: String) -> Result<RunStatusResult> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunStatus { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_handles(&self, run_id: String) -> Result<BTreeMap<u32, String>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunHandles { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_output_handle(&self, run_id: String) -> Result<Option<u32>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunOutputHandle { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_limits(&self, run_id: String) -> Result<(u64, u64, usize)> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunLimits { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_calls(&self, run_id: String) -> Result<Vec<CallRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunCalls { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn get_run_transitions(&self, run_id: String) -> Result<Vec<TransitionRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::GetRunTransitions { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn mark_run_exported(&self, run_id: String) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::MarkRunExported { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn list_queued_runs(&self) -> Result<Vec<(String, String)>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::ListQueuedRuns { reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn enforce_retention(&self, cfg: Config) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::EnforceRetention { cfg, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn online_backup(&self, dest: PathBuf) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::OnlineBackup { dest, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn lookup_idempotent_run(
        &self,
        subject: String,
        module_digest: String,
        input_object_id: String,
        grant_id: String,
        handles: BTreeMap<u32, String>,
        output_handle: Option<u32>,
        fuel: u64,
        wall_timeout_ms: u64,
        memory_bytes: usize,
        idempotency_key: String,
    ) -> Result<Option<(String, String, i64)>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::LookupIdempotentRun {
                subject,
                module_digest,
                input_object_id,
                grant_id,
                handles,
                output_handle,
                fuel,
                wall_timeout_ms,
                memory_bytes,
                idempotency_key,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn rollback_queued_recovery(&self, run_id: String, expected_gen: i64) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::RollbackQueuedRecovery {
                run_id,
                expected_gen,
                reply,
            },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn snapshot_run_export(&self, run_id: String) -> Result<RunExportSnapshot> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::SnapshotRunExport { run_id, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn set_object_bytes_cap(&self, cap: usize) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_and_wait(
            BrokerCommand::SetObjectBytesCap { cap, reply },
            rx,
            DEFAULT_BROKER_TIMEOUT,
        )
    }

    pub fn clock_ok(&self) -> bool {
        let (reply, rx) = mpsc::sync_channel(1);
        if self.tx.try_send(BrokerCommand::ClockOk { reply }).is_err() {
            return false;
        }
        rx.recv_timeout(DEFAULT_BROKER_TIMEOUT).unwrap_or(false)
    }

    pub fn shutdown_writer(&self) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        let _ = self.tx.send(BrokerCommand::Shutdown { reply });
        rx.recv_timeout(DEFAULT_BROKER_TIMEOUT)
            .map_err(|_| CairnError::deadline("broker shutdown timed out"))?
    }
}
