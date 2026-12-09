use crate::abi::engine_fingerprint;
use crate::authority::{hex_decode, hex_encode, sha256_hex};
use crate::config::{
    ABI_VERSION, Config, MAX_FRAME_BYTES, MAX_MODULE_BYTES, MAX_OBJECT_BYTES, MAX_TABLE_ELEMENTS,
    PROTOCOL_VERSION, WORKER_IPC_MAX_FRAME_BYTES,
};
use crate::error::{CairnError, ErrorCode, Result};
use crate::lifecycle::{BrokerHandle, BrokerRunner};
use crate::protocol::framing::{read_frame, read_frame_bounded, write_frame, write_frame_bounded};
use crate::protocol::messages::{
    BackupCreateParams, BackupCreateResult, BrokerToWorker, ControlRequest, ControlResponse,
    GrantIssueParams, GrantIssueResult, GrantRevokeParams, GrantRevokeResult, HealthParams,
    HealthResult, ModuleRegisterParams, ModuleRegisterResult, ObjectRegisterParams,
    ObjectRegisterResult, RunCancelResult, RunExportParams, RunExportResult, RunIdParams,
    RunRecoverResult, RunSubmitParams, RunSubmitResult, WorkerInit, WorkerToBroker,
};
use crate::protocol::strict_json::from_strict_json_slice;
use crate::replay::export_run_bundle;
use crate::store::{ClockFn, RunLaunchSpec};
use crate::worker::sys::{
    acquire_owner_lock, create_ipc_socketpair, ensure_private_dir, kill_worker_process_group,
    poll_fd_readable, prepare_control_socket_path, read_verified_staged_file, spawn_worker_process,
    validate_module_in_subprocess, verify_peer_uid, write_file_atomic,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONTROL_CONNECTIONS: usize = 64;

struct ActiveWorkerEntry {
    /// Guarded PID cleared BEFORE `child.wait()` so `kill` can NEVER hit a recycled PID (H-05).
    pid_guard: Arc<Mutex<Option<u32>>>,
    _generation: i64,
    cancelled_or_timed_out: Arc<AtomicBool>,
}

fn kill_guarded_pid(pid_guard: &Mutex<Option<u32>>) {
    if let Ok(guard) = pid_guard.lock()
        && let Some(pid) = *guard
    {
        kill_worker_process_group(pid);
    }
}

struct SchedulerState {
    /// Subject round-robin order (only subjects with non-empty queues appear).
    subject_order: VecDeque<String>,
    /// FIFO queue per subject (max `queued_per_subject`).
    per_subject: HashMap<String, VecDeque<String>>,
    /// Run ID -> subject for O(1) lookup and cancellation removal.
    queued_index: HashMap<String, String>,
    /// Atomic queue reservations held across DB commit to eliminate admission TOCTOU (H-03, H-04).
    reserved_total: usize,
    reserved_per_subject: HashMap<String, usize>,
    /// Currently running workers keyed by run_id (max `active_workers`).
    active: HashMap<String, ActiveWorkerEntry>,
    /// Runs popped by dispatcher whose worker process is mid-spawn (closes cancel-vs-spawn race).
    inflight_spawns: HashSet<String>,
    /// Runs cancelled while mid-spawn so `execute_run_worker` aborts/kills immediately.
    cancelled_inflight: HashSet<String>,
    /// Count of reserved worker slots currently in flight (active spawns + running).
    active_count: usize,
    shutting_down: bool,
}

impl SchedulerState {
    fn new() -> Self {
        Self {
            subject_order: VecDeque::new(),
            per_subject: HashMap::new(),
            queued_index: HashMap::new(),
            reserved_total: 0,
            reserved_per_subject: HashMap::new(),
            active: HashMap::new(),
            inflight_spawns: HashSet::new(),
            cancelled_inflight: HashSet::new(),
            active_count: 0,
            shutting_down: false,
        }
    }

    fn total_queued(&self) -> usize {
        self.queued_index.len()
    }

    fn try_reserve(&mut self, subject: &str, cfg: &Config) -> Result<()> {
        if self.shutting_down {
            return Err(CairnError::overloaded("supervisor is shutting down"));
        }
        if self.total_queued() + self.reserved_total >= cfg.queued_runs {
            return Err(CairnError::overloaded(
                "global queued run limit reached; retry with bounded backoff",
            ));
        }
        let sub_q = self
            .per_subject
            .get(subject)
            .map(VecDeque::len)
            .unwrap_or(0);
        let sub_r = self.reserved_per_subject.get(subject).copied().unwrap_or(0);
        if sub_q + sub_r >= cfg.queued_per_subject {
            return Err(CairnError::overloaded(
                "per-subject queued run limit reached; retry with bounded backoff",
            ));
        }
        self.reserved_total += 1;
        *self
            .reserved_per_subject
            .entry(subject.to_string())
            .or_insert(0) += 1;
        Ok(())
    }

    fn release_reservation(&mut self, subject: &str) {
        self.reserved_total = self.reserved_total.saturating_sub(1);
        if let Some(cnt) = self.reserved_per_subject.get_mut(subject) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.reserved_per_subject.remove(subject);
            }
        }
    }

    fn commit_reserved_enqueue(&mut self, run_id: String, subject: String) {
        self.release_reservation(&subject);
        if self.shutting_down
            || self.queued_index.contains_key(&run_id)
            || self.active.contains_key(&run_id)
        {
            return;
        }
        let q = self.per_subject.entry(subject.clone()).or_default();
        let was_empty = q.is_empty();
        q.push_back(run_id.clone());
        if was_empty {
            self.subject_order.push_back(subject.clone());
        }
        self.queued_index.insert(run_id, subject);
    }

    fn try_enqueue(&mut self, run_id: String, subject: String, cfg: &Config) -> Result<()> {
        if self.shutting_down {
            return Err(CairnError::overloaded("supervisor is shutting down"));
        }
        if self.queued_index.contains_key(&run_id) || self.active.contains_key(&run_id) {
            return Ok(());
        }
        if self.total_queued() + self.reserved_total >= cfg.queued_runs {
            return Err(CairnError::overloaded("global queued run limit reached"));
        }
        let sub_len = self
            .per_subject
            .get(&subject)
            .map(VecDeque::len)
            .unwrap_or(0);
        let sub_r = self
            .reserved_per_subject
            .get(&subject)
            .copied()
            .unwrap_or(0);
        if sub_len + sub_r >= cfg.queued_per_subject {
            return Err(CairnError::overloaded(
                "per-subject queued run limit reached",
            ));
        }
        let q = self.per_subject.entry(subject.clone()).or_default();
        let was_empty = q.is_empty();
        q.push_back(run_id.clone());
        if was_empty {
            self.subject_order.push_back(subject.clone());
        }
        self.queued_index.insert(run_id, subject);
        Ok(())
    }

    fn pop_next_run(&mut self, cfg: &Config) -> Option<String> {
        if self.shutting_down || self.active_count >= cfg.active_workers {
            return None;
        }
        while let Some(subject) = self.subject_order.pop_front() {
            if let Some(q) = self.per_subject.get_mut(&subject)
                && let Some(run_id) = q.pop_front()
            {
                self.queued_index.remove(&run_id);
                if !q.is_empty() {
                    self.subject_order.push_back(subject);
                } else {
                    self.per_subject.remove(&subject);
                }
                self.active_count += 1;
                self.inflight_spawns.insert(run_id.clone());
                return Some(run_id);
            }
            self.per_subject.remove(&subject);
        }
        None
    }

    fn remove_queued(&mut self, run_id: &str) -> bool {
        let Some(subject) = self.queued_index.remove(run_id) else {
            return false;
        };
        if let Some(q) = self.per_subject.get_mut(&subject) {
            q.retain(|r| r != run_id);
            if q.is_empty() {
                self.per_subject.remove(&subject);
                self.subject_order.retain(|s| s != &subject);
            }
        }
        true
    }
}

struct QueueReservation<'a> {
    inner: &'a SupervisorInner,
    subject: String,
    active: bool,
}

impl<'a> QueueReservation<'a> {
    fn acquire(inner: &'a SupervisorInner, subject: &str) -> Result<Self> {
        let mut st = inner
            .sched
            .lock()
            .map_err(|_| CairnError::internal("scheduler lock poisoned"))?;
        if let Err(err) = st.try_reserve(subject, &inner.cfg) {
            drop(st);
            inner.broker.record_overloaded();
            return Err(err);
        }
        Ok(Self {
            inner,
            subject: subject.to_string(),
            active: true,
        })
    }

    fn commit(mut self, run_id: String) -> Result<()> {
        let mut st = self
            .inner
            .sched
            .lock()
            .map_err(|_| CairnError::internal("scheduler lock poisoned"))?;
        st.commit_reserved_enqueue(run_id, self.subject.clone());
        self.active = false;
        self.inner.sched_cv.notify_all();
        Ok(())
    }
}

impl Drop for QueueReservation<'_> {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut st) = self.inner.sched.lock()
        {
            st.release_reservation(&self.subject);
        }
    }
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct SupervisorInner {
    pub cfg: Config,
    pub data_root: PathBuf,
    pub socket_path: PathBuf,
    pub modules_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub exports_dir: PathBuf,
    pub work_dir: PathBuf,
    pub worker_exe: PathBuf,
    pub broker: BrokerHandle,
    sched: Mutex<SchedulerState>,
    sched_cv: Condvar,
    stop_flag: AtomicBool,
    active_conns: Arc<AtomicUsize>,
    completed_runs_counter: AtomicU64,
}

pub struct Supervisor {
    inner: Arc<SupervisorInner>,
    broker_runner: Option<BrokerRunner>,
    _owner_lock: File,
    dispatcher_thread: Option<JoinHandle<()>>,
    server_thread: Option<JoinHandle<()>>,
}

impl Supervisor {
    pub fn start(
        data_root: PathBuf,
        socket_path: Option<PathBuf>,
        cfg: Config,
        worker_exe: Option<PathBuf>,
        clock: Option<ClockFn>,
    ) -> Result<Self> {
        cfg.validate()?;
        ensure_private_dir(&data_root)?;
        let data_root = fs::canonicalize(&data_root)
            .map_err(|_| CairnError::storage("failed to canonicalize data_root path"))?;
        let lock_file = acquire_owner_lock(&data_root.join("cairnrun.lock"))?;

        let modules_dir = data_root.join("modules");
        let staging_dir = data_root.join("staging");
        let exports_dir = data_root.join("exports");
        let work_dir = data_root.join("work");
        for dir in [&modules_dir, &staging_dir, &exports_dir, &work_dir] {
            ensure_private_dir(dir)?;
        }

        let sock_path = socket_path.unwrap_or_else(|| data_root.join("control.sock"));
        if sock_path.as_os_str().len() >= 104 {
            return Err(CairnError::invalid(
                "control socket path exceeds Linux 104-byte sun_path limit; pass shorter --socket or CAIRNRUN_SOCKET",
            ));
        }
        prepare_control_socket_path(&sock_path)?;

        let resolved_exe = match worker_exe {
            Some(p) => fs::canonicalize(&p).unwrap_or(p),
            None => std::env::current_exe()
                .and_then(fs::canonicalize)
                .map_err(|_| CairnError::internal("failed to locate cairnrun worker executable"))?,
        };

        let db_path = data_root.join("state.db");
        let (broker_runner, _interrupted) = BrokerRunner::start(&db_path, clock)?;
        let broker = broker_runner.handle();
        broker.set_object_bytes_cap(cfg.object_bytes)?;

        // Reload any runs that were left `queued` prior to restart.
        let mut init_sched = SchedulerState::new();
        if let Ok(queued) = broker.list_queued_runs() {
            for (rid, subj) in queued {
                let _ = init_sched.try_enqueue(rid, subj, &cfg);
            }
        }

        let listener = UnixListener::bind(&sock_path)
            .map_err(|_| CairnError::storage("failed to bind owner Unix control socket"))?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|_| CairnError::storage("failed to set 0600 permissions on control socket"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| CairnError::storage("failed to set control socket nonblocking"))?;

        let inner = Arc::new(SupervisorInner {
            cfg,
            data_root,
            socket_path: sock_path,
            modules_dir,
            staging_dir,
            exports_dir,
            work_dir,
            worker_exe: resolved_exe,
            broker,
            sched: Mutex::new(init_sched),
            sched_cv: Condvar::new(),
            stop_flag: AtomicBool::new(false),
            active_conns: Arc::new(AtomicUsize::new(0)),
            completed_runs_counter: AtomicU64::new(0),
        });

        let disp_inner = Arc::clone(&inner);
        let dispatcher_thread = thread::Builder::new()
            .name("cairnrun-dispatch".to_string())
            .spawn(move || dispatcher_loop(disp_inner))
            .map_err(|_| CairnError::internal("failed to spawn dispatcher thread"))?;

        let srv_inner = Arc::clone(&inner);
        let server_thread = thread::Builder::new()
            .name("cairnrun-rpc".to_string())
            .spawn(move || accept_loop(listener, srv_inner))
            .map_err(|_| CairnError::internal("failed to spawn Unix socket accept loop"))?;

        Ok(Self {
            inner,
            broker_runner: Some(broker_runner),
            _owner_lock: lock_file,
            dispatcher_thread: Some(dispatcher_thread),
            server_thread: Some(server_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.inner.socket_path
    }

    pub fn data_root(&self) -> &Path {
        &self.inner.data_root
    }

    pub fn broker(&self) -> BrokerHandle {
        self.inner.broker.clone()
    }

    pub fn active_worker_pids(&self) -> Vec<(String, u32)> {
        self.inner
            .sched
            .lock()
            .map(|g| {
                g.active
                    .iter()
                    .filter_map(|(k, v)| {
                        v.pid_guard
                            .lock()
                            .ok()
                            .and_then(|p| *p)
                            .map(|pid| (k.clone(), pid))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn counts(&self) -> (usize, usize) {
        self.inner
            .sched
            .lock()
            .map(|g| (g.active_count, g.total_queued()))
            .unwrap_or((0, 0))
    }

    /// Graceful shutdown (DEPLOYMENT_AND_OPERATIONS.md):
    /// stop admission, cancel queued work, give active work <= 2s grace, kill/reap remaining workers,
    /// checkpoint DB, and remove ONLY the owned socket.
    pub fn shutdown(mut self) -> Result<()> {
        self.stop_internal()
    }

    fn stop_internal(&mut self) -> Result<()> {
        if self.inner.stop_flag.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let queued_to_cancel: Vec<String> = {
            let mut st = self
                .inner
                .sched
                .lock()
                .map_err(|_| CairnError::internal("scheduler lock poisoned"))?;
            st.shutting_down = true;
            let ids: Vec<String> = st.queued_index.keys().cloned().collect();
            st.queued_index.clear();
            st.per_subject.clear();
            st.subject_order.clear();
            self.inner.sched_cv.notify_all();
            ids
        };
        for rid in queued_to_cancel {
            let _ = self.inner.broker.cancel_run(rid);
        }

        // Wait up to 2s for active workers to finish cleanly, then fence and SIGKILL remaining.
        let grace_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let active_now = self.inner.sched.lock().map(|g| g.active_count).unwrap_or(0);
            if active_now == 0 || Instant::now() >= grace_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let lingering = self
            .inner
            .sched
            .lock()
            .map(|g| {
                g.active
                    .iter()
                    .map(|(r, e)| {
                        (
                            r.clone(),
                            Arc::clone(&e.pid_guard),
                            Arc::clone(&e.cancelled_or_timed_out),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for (rid, pid_guard, flag) in lingering {
            flag.store(true, Ordering::SeqCst);
            let _ = self
                .inner
                .broker
                .interrupt_run(rid, None, "supervisor shutdown".to_string());
            kill_guarded_pid(&pid_guard);
        }
        let reap_deadline = Instant::now() + Duration::from_secs(2);
        while self.inner.sched.lock().map(|g| g.active_count).unwrap_or(0) > 0
            && Instant::now() < reap_deadline
        {
            thread::sleep(Duration::from_millis(15));
        }

        let _ = UnixStream::connect(&self.inner.socket_path);
        if let Some(t) = self.server_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.dispatcher_thread.take() {
            let _ = t.join();
        }
        if let Some(runner) = self.broker_runner.take() {
            let _ = runner.shutdown();
        }
        let _ = fs::remove_file(&self.inner.socket_path);
        Ok(())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.stop_internal();
    }
}

fn accept_loop(listener: UnixListener, inner: Arc<SupervisorInner>) {
    let fd = listener.as_raw_fd();
    while !inner.stop_flag.load(Ordering::SeqCst) {
        if !poll_fd_readable(fd, 50) {
            continue;
        }
        if inner.stop_flag.load(Ordering::SeqCst) {
            break;
        }
        loop {
            match listener.accept() {
                Ok((mut stream, _addr)) => {
                    if inner.stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    // Enforce bounded concurrent control connections (M-02).
                    let prev = inner.active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONTROL_CONNECTIONS {
                        inner.active_conns.fetch_sub(1, Ordering::AcqRel);
                        let resp = ControlResponse::err(
                            "overload".to_string(),
                            CairnError::overloaded("control socket connection cap reached"),
                        );
                        if let Ok(bytes) = serde_json::to_vec(&resp) {
                            let _ = write_frame(&mut stream, &bytes, inner.cfg.frame_bytes);
                        }
                        continue;
                    }
                    let guard = ConnGuard {
                        counter: Arc::clone(&inner.active_conns),
                    };
                    let conn_inner = Arc::clone(&inner);
                    if thread::Builder::new()
                        .name("cairnrun-conn".to_string())
                        .spawn(move || handle_client_connection(stream, conn_inner, guard))
                        .is_err()
                    {
                        // Guard drops automatically and decrements active_conns.
                        continue;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    if inner.stop_flag.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(5));
                    break;
                }
            }
        }
    }
}

fn handle_client_connection(
    mut stream: UnixStream,
    inner: Arc<SupervisorInner>,
    _guard: ConnGuard,
) {
    // Enforce SO_PEERCRED owner UID check on every control socket connection (H-02).
    if let Err(err) = verify_peer_uid(&stream) {
        let resp = ControlResponse::err("auth".to_string(), err);
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            let _ = write_frame(&mut stream, &bytes, inner.cfg.frame_bytes);
        }
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let frame_cap = inner.cfg.frame_bytes.min(MAX_FRAME_BYTES);
    loop {
        let frame = match read_frame_bounded(&mut stream, frame_cap, Some(Duration::from_secs(10)))
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return,
            Err(err) => {
                let resp = ControlResponse::err("framing".to_string(), err);
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut stream, &bytes, frame_cap);
                }
                return;
            }
        };

        let req: ControlRequest = match from_strict_json_slice(&frame) {
            Ok(r) => r,
            Err(err) => {
                let resp = ControlResponse::err("decode".to_string(), err);
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut stream, &bytes, frame_cap);
                }
                continue;
            }
        };

        let resp = dispatch_rpc(&inner, req);
        if let Ok(bytes) = serde_json::to_vec(&resp) {
            if write_frame(&mut stream, &bytes, frame_cap).is_err() {
                return;
            }
        } else {
            return;
        }
    }
}

fn dispatch_rpc(inner: &Arc<SupervisorInner>, req: ControlRequest) -> ControlResponse {
    if req.id.is_empty() || req.id.len() > 128 {
        return ControlResponse::err(
            "invalid".to_string(),
            CairnError::invalid("invalid request id length"),
        );
    }
    let req_id = req.id.clone();
    if req.v != PROTOCOL_VERSION {
        return ControlResponse::err(
            req_id,
            CairnError::unsupported_version("unsupported control protocol version"),
        );
    }

    let res: Result<serde_json::Value> = match req.method.as_str() {
        "health" => handle_health(inner, req.params),
        "object.register" => handle_object_register(inner, req.params),
        "module.register" => handle_module_register(inner, req.params),
        "grant.issue" => handle_grant_issue(inner, req.params),
        "grant.revoke" => handle_grant_revoke(inner, req.params),
        "run.submit" => handle_run_submit(inner, req.params),
        "run.status" => handle_run_status(inner, req.params),
        "run.cancel" => handle_run_cancel(inner, req.params),
        "run.recover" => handle_run_recover(inner, req.params),
        "run.export" => handle_run_export(inner, req.params),
        "backup.create" => handle_backup_create(inner, req.params),
        _ => Err(CairnError::invalid("unknown control protocol method")),
    };

    match res {
        Ok(val) => ControlResponse::ok(req_id, val),
        Err(err) => ControlResponse::err(req_id, err),
    }
}

fn check_state_bytes_budget(inner: &SupervisorInner) -> Result<()> {
    let used = dir_bytes(&inner.data_root);
    if used > inner.cfg.state_bytes {
        return Err(CairnError::storage(
            "data directory exceeds configured state_bytes cap",
        ));
    }
    Ok(())
}

fn handle_health(inner: &SupervisorInner, params: serde_json::Value) -> Result<serde_json::Value> {
    // Reject unknown fields or non-object params strictly (L-01).
    let normalized = if params.is_null() {
        serde_json::json!({})
    } else {
        params
    };
    let _p: HealthParams = serde_json::from_value(normalized)
        .map_err(|_| CairnError::invalid("health accepts no parameters"))?;

    let (active_workers, queued_runs) = inner
        .sched
        .lock()
        .map(|g| (g.active_count, g.total_queued()))
        .unwrap_or((0, 0));
    let clock_ok = inner.broker.clock_ok();
    let storage_bytes = dir_bytes(&inner.data_root);
    let ready = clock_ok
        && !inner.stop_flag.load(Ordering::Relaxed)
        && storage_bytes <= inner.cfg.state_bytes;
    let health = HealthResult {
        ready,
        active_workers,
        queued_runs,
        max_active_workers: inner.cfg.active_workers,
        max_queued_runs: inner.cfg.queued_runs,
        sqlite_version: inner.broker.sqlite_version().to_string(),
        engine_fingerprint: engine_fingerprint(),
        clock_ok,
        storage_bytes,
        metrics: inner.broker.metrics_snapshot(),
    };
    serde_json::to_value(health).map_err(|_| CairnError::internal("failed to encode health"))
}

fn handle_object_register(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    check_state_bytes_budget(inner)?;
    let p: ObjectRegisterParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid object.register parameters"))?;
    let (data, staged_path) = read_verified_staged_file(
        &inner.staging_dir,
        &p.staged_digest,
        p.size,
        inner.cfg.object_bytes.min(MAX_OBJECT_BYTES),
    )?;
    let rec = inner.broker.register_object(p.object_id, data, p.mutable)?;
    let _ = fs::remove_file(staged_path);
    serde_json::to_value(ObjectRegisterResult {
        object_id: rec.id,
        digest: rec.digest,
        size: rec.data.len(),
        mutable: rec.mutable,
    })
    .map_err(|_| CairnError::internal("failed to encode object.register result"))
}

fn handle_module_register(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    check_state_bytes_budget(inner)?;
    let p: ModuleRegisterParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid module.register parameters"))?;
    if p.abi_version != ABI_VERSION {
        return Err(CairnError::unsupported_version(
            "unsupported guest ABI version; expected cairnrun_v1",
        ));
    }
    let (wasm_bytes, staged_path) = read_verified_staged_file(
        &inner.staging_dir,
        &p.staged_digest,
        p.size,
        inner.cfg.module_bytes.min(MAX_MODULE_BYTES),
    )?;
    let digest = sha256_hex(&wasm_bytes);
    if digest != p.staged_digest {
        return Err(CairnError::invalid("module digest mismatch"));
    }
    // Validate & compile untrusted Wasm inside a time- and memory-bounded subprocess (H-07).
    let imports = validate_module_in_subprocess(
        &inner.worker_exe,
        &staged_path,
        inner.cfg.module_bytes,
        Duration::from_secs(5),
    )?;

    let dest = inner.modules_dir.join(format!("{}.wasm", digest));
    if !dest.exists() {
        write_file_atomic(&dest, &wasm_bytes)?;
    }
    let rec = inner
        .broker
        .register_module(digest, wasm_bytes.len(), p.abi_version, imports)?;
    let _ = fs::remove_file(staged_path);
    serde_json::to_value(ModuleRegisterResult {
        digest: rec.digest,
        size: rec.size_bytes,
        abi_version: rec.abi_version,
        imports: rec.imports,
    })
    .map_err(|_| CairnError::internal("failed to encode module.register result"))
}

fn handle_grant_issue(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: GrantIssueParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid grant.issue parameters"))?;
    inner.broker.issue_grant(
        p.grant_id.clone(),
        p.subject,
        p.objects,
        p.expires_at_ms,
        p.max_calls,
        p.max_bytes,
        p.parent_id,
        Some(inner.cfg.clone()),
    )?;
    serde_json::to_value(GrantIssueResult {
        grant_id: p.grant_id,
    })
    .map_err(|_| CairnError::internal("failed to encode grant.issue result"))
}

fn handle_grant_revoke(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: GrantRevokeParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid grant.revoke parameters"))?;
    let seq = inner.broker.revoke_grant(p.grant_id.clone())?;
    serde_json::to_value(GrantRevokeResult {
        grant_id: p.grant_id,
        sequence: seq,
    })
    .map_err(|_| CairnError::internal("failed to encode grant.revoke result"))
}

fn handle_run_submit(
    inner: &Arc<SupervisorInner>,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    check_state_bytes_budget(inner)?;
    let p: RunSubmitParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid run.submit parameters"))?;
    if !inner.broker.clock_ok() {
        return Err(CairnError::storage(
            "supervisor unready due to detected clock rollback",
        ));
    }
    let fuel = p.limits.fuel.unwrap_or(inner.cfg.fuel);
    let wall_timeout_ms = p
        .limits
        .wall_timeout_ms
        .unwrap_or(inner.cfg.wall_timeout_ms);
    let memory_bytes = p.limits.memory_bytes.unwrap_or(inner.cfg.memory_bytes);

    let lineage = inner.broker.get_grant_lineage(p.grant_id.clone())?;
    let subject = lineage
        .first()
        .map(|g| g.subject.clone())
        .ok_or_else(|| CairnError::revoked("grant not found"))?;

    // Reserve a queue slot atomically BEFORE committing to SQLite (eliminates commit-then-cancel poisoning, H-04).
    // If the queue is full, check whether this is an idempotent retry before returning OVERLOADED (H-04).
    let reservation = match QueueReservation::acquire(inner, &subject) {
        Ok(res) => res,
        Err(err) if err.code == ErrorCode::Overloaded => {
            if let Some((old_id, old_state, old_gen)) = inner.broker.lookup_idempotent_run(
                subject,
                p.module_digest,
                p.input_object_id,
                p.grant_id,
                p.handles,
                p.output_handle,
                fuel,
                wall_timeout_ms,
                memory_bytes,
                p.idempotency_key,
            )? {
                return serde_json::to_value(RunSubmitResult {
                    run_id: old_id,
                    state: old_state,
                    generation: old_gen,
                    deduplicated: true,
                })
                .map_err(|_| CairnError::internal("failed to encode run.submit result"));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    let (run_id, state, generation, deduplicated) = inner.broker.submit_run(
        p.run_id,
        p.module_digest,
        p.input_object_id,
        p.grant_id,
        p.handles,
        p.output_handle,
        fuel,
        wall_timeout_ms,
        memory_bytes,
        p.idempotency_key,
        engine_fingerprint(),
        inner.cfg.clone(),
    )?;

    if !deduplicated {
        reservation.commit(run_id.clone())?;
    }

    serde_json::to_value(RunSubmitResult {
        run_id,
        state,
        generation,
        deduplicated,
    })
    .map_err(|_| CairnError::internal("failed to encode run.submit result"))
}

fn handle_run_status(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: RunIdParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid run.status parameters"))?;
    let status = inner.broker.get_run_status(p.run_id)?;
    serde_json::to_value(status)
        .map_err(|_| CairnError::internal("failed to encode run.status result"))
}

fn handle_run_cancel(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: RunIdParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid run.cancel parameters"))?;
    let (state, generation, seq) = inner.broker.cancel_run(p.run_id.clone())?;

    let active_kill = {
        let mut st = inner
            .sched
            .lock()
            .map_err(|_| CairnError::internal("scheduler lock poisoned"))?;
        let removed = st.remove_queued(&p.run_id);
        if removed {
            inner.sched_cv.notify_all();
        }
        if st.inflight_spawns.contains(&p.run_id) {
            st.cancelled_inflight.insert(p.run_id.clone());
        }
        st.active.get(&p.run_id).map(|e| {
            (
                Arc::clone(&e.pid_guard),
                Arc::clone(&e.cancelled_or_timed_out),
            )
        })
    };
    if let Some((pid_guard, flag)) = active_kill {
        flag.store(true, Ordering::SeqCst);
        kill_guarded_pid(&pid_guard);
    }

    serde_json::to_value(RunCancelResult {
        run_id: p.run_id,
        state,
        generation,
        sequence: seq,
    })
    .map_err(|_| CairnError::internal("failed to encode run.cancel result"))
}

fn handle_run_recover(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: RunIdParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid run.recover parameters"))?;
    let status = inner.broker.get_run_status(p.run_id.clone())?;
    // Reserve queue capacity BEFORE mutating DB so overload never orphans a queued run (H-03).
    let reservation = QueueReservation::acquire(inner, &status.subject)?;
    let (state, generation, attempts, _subject) = inner.broker.recover_run(p.run_id.clone())?;
    if let Err(err) = reservation.commit(p.run_id.clone()) {
        let _ = inner
            .broker
            .rollback_queued_recovery(p.run_id.clone(), generation);
        return Err(err);
    }
    serde_json::to_value(RunRecoverResult {
        run_id: p.run_id,
        state,
        generation,
        attempts,
    })
    .map_err(|_| CairnError::internal("failed to encode run.recover result"))
}

fn handle_run_export(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    check_state_bytes_budget(inner)?;
    let p: RunExportParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid run.export parameters"))?;
    let (bundle_dir, head_hash) = export_run_bundle(
        &inner.broker,
        &inner.modules_dir,
        &inner.exports_dir,
        &p.run_id,
        &p.redaction_profile,
        p.output_name.as_deref(),
    )?;
    serde_json::to_value(RunExportResult {
        run_id: p.run_id,
        bundle_dir: bundle_dir.to_string_lossy().into_owned(),
        head_hash,
        redaction_profile: p.redaction_profile,
    })
    .map_err(|_| CairnError::internal("failed to encode run.export result"))
}

fn handle_backup_create(
    inner: &SupervisorInner,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let p: BackupCreateParams = serde_json::from_value(params)
        .map_err(|_| CairnError::invalid("invalid backup.create parameters"))?;
    let dest = PathBuf::from(&p.dest_path);
    inner.broker.online_backup(dest.clone())?;
    let bytes =
        fs::read(&dest).map_err(|_| CairnError::storage("failed to hash created backup file"))?;
    serde_json::to_value(BackupCreateResult {
        backup_path: dest.to_string_lossy().into_owned(),
        sha256: sha256_hex(&bytes),
    })
    .map_err(|_| CairnError::internal("failed to encode backup.create result"))
}

fn dispatcher_loop(inner: Arc<SupervisorInner>) {
    loop {
        let next_run = {
            let mut st = match inner.sched.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            loop {
                if st.shutting_down {
                    return;
                }
                if let Some(rid) = st.pop_next_run(&inner.cfg) {
                    break Some(rid);
                }
                let (guard, _) = match inner.sched_cv.wait_timeout(st, Duration::from_millis(50)) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                st = guard;
            }
        };

        if let Some(run_id) = next_run {
            let worker_inner = Arc::clone(&inner);
            let run_id_bg = run_id.clone();
            if thread::Builder::new()
                .name("cairnrun-worker-mgr".to_string())
                .spawn(move || execute_run_worker(worker_inner, run_id_bg))
                .is_err()
            {
                let _ = inner.broker.cancel_run(run_id.clone());
                release_worker_slot(&inner, &run_id);
            }
        }
    }
}

fn execute_run_worker(inner: Arc<SupervisorInner>, run_id: String) {
    let spec: RunLaunchSpec = match inner.broker.start_queued_run(run_id.clone()) {
        Ok(s) => s,
        Err(_) => {
            release_worker_slot(&inner, &run_id);
            return;
        }
    };

    let work_subdir = inner
        .work_dir
        .join(format!("{}-g{}", spec.run_id, spec.generation));
    if ensure_private_dir(&work_subdir).is_err() {
        let _ = inner.broker.complete_run(
            spec.run_id.clone(),
            spec.generation,
            false,
            None,
            Some(ErrorCode::Storage),
            Some("failed to prepare disposable worker directory".to_string()),
            0,
            0,
        );
        release_worker_slot(&inner, &run_id);
        return;
    }

    let (mut parent_ipc, child_ipc_fd) = match create_ipc_socketpair() {
        Ok(pair) => pair,
        Err(err) => {
            let _ = inner.broker.complete_run(
                spec.run_id.clone(),
                spec.generation,
                false,
                None,
                Some(err.code),
                Some(err.message),
                0,
                0,
            );
            let _ = fs::remove_dir_all(&work_subdir);
            release_worker_slot(&inner, &run_id);
            return;
        }
    };

    let mut child = match spawn_worker_process(&inner.worker_exe, child_ipc_fd, &work_subdir) {
        Ok(c) => c,
        Err(err) => {
            let _ = inner.broker.complete_run(
                spec.run_id.clone(),
                spec.generation,
                false,
                None,
                Some(err.code),
                Some(err.message),
                0,
                0,
            );
            let _ = fs::remove_dir_all(&work_subdir);
            release_worker_slot(&inner, &run_id);
            return;
        }
    };

    let pid = child.id();
    let pid_guard = Arc::new(Mutex::new(Some(pid)));
    let cancelled_or_timed_out = Arc::new(AtomicBool::new(false));
    let (was_user_cancelled, was_shutting_down) = {
        if let Ok(mut st) = inner.sched.lock() {
            st.inflight_spawns.remove(&spec.run_id);
            let user_cancel = st.cancelled_inflight.remove(&spec.run_id);
            let shutting_down = st.shutting_down;
            if !user_cancel && !shutting_down {
                st.active.insert(
                    spec.run_id.clone(),
                    ActiveWorkerEntry {
                        pid_guard: Arc::clone(&pid_guard),
                        _generation: spec.generation,
                        cancelled_or_timed_out: Arc::clone(&cancelled_or_timed_out),
                    },
                );
            }
            (user_cancel, shutting_down)
        } else {
            (false, false)
        }
    };
    if was_user_cancelled || was_shutting_down {
        cancelled_or_timed_out.store(true, Ordering::SeqCst);
        drop(parent_ipc);
        kill_guarded_pid(&pid_guard);
        if let Ok(mut g) = pid_guard.lock() {
            *g = None;
        }
        let _ = child.wait();
        if was_shutting_down && !was_user_cancelled {
            // Mark in-flight spawn interrupted on clean shutdown instead of stranding `running` (M-04).
            let _ = inner.broker.interrupt_run(
                spec.run_id.clone(),
                Some(spec.generation),
                "supervisor shutdown during worker startup".to_string(),
            );
        }
        let _ = fs::remove_dir_all(&work_subdir);
        release_worker_slot(&inner, &run_id);
        return;
    }

    // Independent supervisor wall-deadline watchdog: Condvar-signaled (zero polling lag)
    // and fences run in broker BEFORE killing worker (M-04).
    let wd_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let timed_out_flag = Arc::new(AtomicBool::new(false));
    let wd_sig_bg = Arc::clone(&wd_signal);
    let wd_timed_out = Arc::clone(&timed_out_flag);
    let wd_cancel = Arc::clone(&cancelled_or_timed_out);
    let wd_pid = Arc::clone(&pid_guard);
    let wd_broker = inner.broker.clone();
    let wd_run_id = spec.run_id.clone();
    let wd_gen = spec.generation;
    let wall_limit = Duration::from_millis(spec.wall_timeout_ms);
    let watchdog = thread::spawn(move || {
        let deadline = Instant::now() + wall_limit;
        let (lock, cv) = &*wd_sig_bg;
        let mut done = match lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        while !*done {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                wd_timed_out.store(true, Ordering::SeqCst);
                wd_cancel.store(true, Ordering::SeqCst);
                let _ = wd_broker.complete_run(
                    wd_run_id,
                    wd_gen,
                    false,
                    None,
                    Some(ErrorCode::Deadline),
                    Some("worker exceeded supervisor wall deadline".to_string()),
                    0,
                    0,
                );
                kill_guarded_pid(&wd_pid);
                break;
            };
            match cv.wait_timeout(done, rem) {
                Ok((g, _)) => done = g,
                Err(_) => return,
            }
        }
    });

    let module_path = inner
        .modules_dir
        .join(format!("{}.wasm", spec.module_digest));
    let init = WorkerInit {
        module_path: module_path.to_string_lossy().into_owned(),
        module_digest: spec.module_digest.clone(),
        fuel: spec.fuel_limit,
        memory_bytes: spec.memory_bytes,
        table_elements: MAX_TABLE_ELEMENTS,
        wall_timeout_ms: spec.wall_timeout_ms,
        invalid_call_limit: inner.cfg.invalid_call_limit,
        output_handle: spec.output_handle,
        ipc_max_frame_bytes: WORKER_IPC_MAX_FRAME_BYTES,
    };

    let _ = parent_ipc.set_read_timeout(Some(wall_limit + Duration::from_millis(250)));
    let _ = parent_ipc.set_write_timeout(Some(Duration::from_secs(2)));

    let mut terminal_recorded = false;
    let mut ipc_protocol_err: Option<CairnError> = None;
    if let Ok(init_bytes) = serde_json::to_vec(&init)
        && write_frame_bounded(&mut parent_ipc, &init_bytes, WORKER_IPC_MAX_FRAME_BYTES).is_ok()
    {
        loop {
            let frame = match read_frame_bounded(
                &mut parent_ipc,
                WORKER_IPC_MAX_FRAME_BYTES,
                Some(wall_limit + Duration::from_millis(250)),
            ) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(err) => {
                    ipc_protocol_err = Some(err);
                    break;
                }
            };
            let msg: WorkerToBroker = match from_strict_json_slice(&frame) {
                Ok(m) => m,
                Err(err) => {
                    if inner
                        .broker
                        .complete_run(
                            spec.run_id.clone(),
                            spec.generation,
                            false,
                            None,
                            Some(err.code),
                            Some(err.message),
                            0,
                            0,
                        )
                        .is_ok()
                    {
                        terminal_recorded = true;
                    }
                    kill_guarded_pid(&pid_guard);
                    break;
                }
            };

            match msg {
                WorkerToBroker::EffectCall {
                    seq,
                    op,
                    handle,
                    offset,
                    length,
                    payload_hex,
                } => {
                    let reply = match hex_decode(&payload_hex) {
                        Ok(payload) => match inner.broker.execute_effect(
                            spec.run_id.clone(),
                            spec.generation,
                            seq,
                            op,
                            handle,
                            offset,
                            length,
                            payload,
                            wall_limit,
                        ) {
                            Ok(out) => BrokerToWorker::EffectOk {
                                data_hex: hex_encode(&out.data),
                                byte_count: out.byte_count,
                                replayed: out.replayed,
                                event_hash: out.event_hash,
                            },
                            Err(err) => BrokerToWorker::EffectErr { error: err },
                        },
                        Err(err) => BrokerToWorker::EffectErr { error: err },
                    };
                    if let Ok(encoded) = serde_json::to_vec(&reply) {
                        if write_frame_bounded(
                            &mut parent_ipc,
                            &encoded,
                            WORKER_IPC_MAX_FRAME_BYTES,
                        )
                        .is_err()
                        {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                WorkerToBroker::Finished {
                    exit_code,
                    fuel_consumed,
                    invalid_calls,
                } => {
                    let ok = exit_code == 0;
                    let err_code = if ok { None } else { Some(ErrorCode::Denied) };
                    let err_msg = if ok {
                        None
                    } else {
                        Some(format!("guest run() returned nonzero code {}", exit_code))
                    };
                    if inner
                        .broker
                        .complete_run(
                            spec.run_id.clone(),
                            spec.generation,
                            ok,
                            Some(exit_code),
                            err_code,
                            err_msg,
                            fuel_consumed,
                            invalid_calls,
                        )
                        .is_ok()
                    {
                        terminal_recorded = true;
                    }
                    break;
                }
                WorkerToBroker::Trapped {
                    error_code,
                    message,
                    fuel_consumed,
                    invalid_calls,
                } => {
                    if inner
                        .broker
                        .complete_run(
                            spec.run_id.clone(),
                            spec.generation,
                            false,
                            None,
                            Some(error_code),
                            Some(message),
                            fuel_consumed,
                            invalid_calls,
                        )
                        .is_ok()
                    {
                        terminal_recorded = true;
                    }
                    break;
                }
            }
        }
    }

    drop(parent_ipc);
    {
        let (lock, cv) = &*wd_signal;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cv.notify_all();
        }
    }
    let _ = watchdog.join();

    // Ensure worker is killed, then clear guarded PID BEFORE child.wait() so kill can NEVER race PID reuse (H-05).
    if child.try_wait().ok().flatten().is_none() {
        kill_guarded_pid(&pid_guard);
    }
    if let Ok(mut g) = pid_guard.lock() {
        *g = None;
    }
    let _ = child.wait();

    if !terminal_recorded {
        if timed_out_flag.load(Ordering::SeqCst) {
            let _ = inner.broker.complete_run(
                spec.run_id.clone(),
                spec.generation,
                false,
                None,
                Some(ErrorCode::Deadline),
                Some("worker exceeded supervisor wall deadline".to_string()),
                0,
                0,
            );
        } else if let Some(err) = ipc_protocol_err
            && matches!(
                err.code,
                ErrorCode::Limit | ErrorCode::Invalid | ErrorCode::Deadline
            )
            && !cancelled_or_timed_out.load(Ordering::SeqCst)
        {
            // Classify framing/protocol/timeout faults as terminal failed rather than recoverable interrupted (M-04).
            let _ = inner.broker.complete_run(
                spec.run_id.clone(),
                spec.generation,
                false,
                None,
                Some(err.code),
                Some(err.message),
                0,
                0,
            );
        } else if !cancelled_or_timed_out.load(Ordering::SeqCst) {
            let _ = inner.broker.interrupt_run(
                spec.run_id.clone(),
                Some(spec.generation),
                "worker process terminated before completion".to_string(),
            );
        }
    }

    let _ = fs::remove_dir_all(&work_subdir);
    release_worker_slot(&inner, &run_id);

    // Periodically enforce configured retention policy in background without evicting active/unexported failures (H-11).
    let done_count = inner.completed_runs_counter.fetch_add(1, Ordering::Relaxed) + 1;
    if done_count.is_multiple_of(32) {
        let _ = inner.broker.enforce_retention(inner.cfg.clone());
    }
}

fn release_worker_slot(inner: &SupervisorInner, run_id: &str) {
    if let Ok(mut st) = inner.sched.lock() {
        st.active.remove(run_id);
        st.inflight_spawns.remove(run_id);
        st.cancelled_inflight.remove(run_id);
        st.active_count = st.active_count.saturating_sub(1);
        inner.sched_cv.notify_all();
    }
}

fn dir_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                // Use symlink_metadata and skip symlinks to avoid cycle DoS (M-05).
                if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if meta.is_dir() {
                        stack.push(entry.path());
                    } else if meta.is_file() {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
        }
    }
    total
}

// =========================================================================
// Owner CLI / Test Client over the private Unix domain control socket
// =========================================================================

pub struct ControlClient {
    socket_path: PathBuf,
    staging_dir: PathBuf,
    max_frame_bytes: usize,
    seq: u64,
}

impl ControlClient {
    pub fn new(data_root: &Path, socket_path: Option<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.unwrap_or_else(|| data_root.join("control.sock")),
            staging_dir: data_root.join("staging"),
            max_frame_bytes: MAX_FRAME_BYTES,
            seq: 0,
        }
    }

    pub fn stage_bytes(&self, data: &[u8], max_size: usize) -> Result<(String, usize)> {
        if data.len() > max_size {
            return Err(CairnError::limit("staged input exceeds maximum size"));
        }
        ensure_private_dir(&self.staging_dir)?;
        let digest = sha256_hex(data);
        let dest = self.staging_dir.join(&digest);
        write_file_atomic(&dest, data)?;
        Ok((digest, data.len()))
    }

    pub fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        self.seq += 1;
        let req = ControlRequest {
            v: PROTOCOL_VERSION,
            id: format!("req-{}", self.seq),
            method: method.to_string(),
            params,
        };
        let payload = serde_json::to_vec(&req)
            .map_err(|_| CairnError::internal("failed to serialize control request"))?;
        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|_| CairnError::storage("failed to connect to CairnRun control socket"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        write_frame(&mut stream, &payload, self.max_frame_bytes)?;
        let Some(resp_bytes) = read_frame(&mut stream, self.max_frame_bytes)? else {
            return Err(CairnError::storage("control server closed connection"));
        };
        let resp: ControlResponse = from_strict_json_slice(&resp_bytes)?;
        if resp.ok {
            resp.result
                .ok_or_else(|| CairnError::internal("control response missing result"))
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| CairnError::internal("control response missing error")))
        }
    }

    pub fn import_object(
        &mut self,
        object_id: &str,
        data: &[u8],
        mutable: bool,
    ) -> Result<ObjectRegisterResult> {
        let (digest, size) = self.stage_bytes(data, MAX_OBJECT_BYTES)?;
        let val = self.call(
            "object.register",
            serde_json::json!({
                "object_id": object_id,
                "staged_digest": digest,
                "size": size,
                "mutable": mutable
            }),
        )?;
        serde_json::from_value(val)
            .map_err(|_| CairnError::internal("bad object.register response"))
    }

    pub fn import_module(&mut self, wasm_bytes: &[u8]) -> Result<ModuleRegisterResult> {
        let (digest, size) = self.stage_bytes(wasm_bytes, MAX_MODULE_BYTES)?;
        let val = self.call(
            "module.register",
            serde_json::json!({
                "staged_digest": digest,
                "size": size,
                "abi_version": ABI_VERSION
            }),
        )?;
        serde_json::from_value(val)
            .map_err(|_| CairnError::internal("bad module.register response"))
    }

    pub fn wait_for_run(
        &mut self,
        run_id: &str,
        timeout: Duration,
    ) -> Result<crate::protocol::messages::RunStatusResult> {
        let start = Instant::now();
        loop {
            let val = self.call("run.status", serde_json::json!({ "run_id": run_id }))?;
            let status: crate::protocol::messages::RunStatusResult = serde_json::from_value(val)
                .map_err(|_| CairnError::internal("bad run.status response"))?;
            if matches!(
                status.state.as_str(),
                "succeeded" | "failed" | "cancelled" | "interrupted"
            ) {
                return Ok(status);
            }
            if start.elapsed() >= timeout {
                return Err(CairnError::deadline("timed out waiting for run completion"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}
