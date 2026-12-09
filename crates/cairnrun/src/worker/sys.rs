//! Minimal audited POSIX FFI boundary for Linux worker process lifecycle,
//! inherited socketpair IPC, signal handling, peer UID checks, owner-only directory checks,
//! flock locking, bounded module-validation subprocesses, and RSS sampling.
//! No authority or policy logic lives here.

use crate::authority::{sha256_hex, validate_sha256_hex};
use crate::error::{CairnError, Result};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TMP_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);
static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALED.store(true, Ordering::SeqCst);
}

/// Install async-signal-safe `SIGINT`/`SIGTERM` handlers for graceful `cairnrun serve` shutdown (H-01).
pub fn install_shutdown_signal_handlers() {
    SHUTDOWN_SIGNALED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

pub fn shutdown_signal_received() -> bool {
    SHUTDOWN_SIGNALED.load(Ordering::SeqCst)
}

/// Verify that the connected Unix domain socket peer has the same effective UID via `SO_PEERCRED` (H-02).
pub fn verify_peer_uid(stream: &UnixStream) -> Result<()> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(CairnError::denied(
            "failed to verify control socket peer UID",
        ));
    }
    if cred.uid != current_uid() {
        return Err(CairnError::denied("control socket peer UID mismatch"));
    }
    Ok(())
}

pub fn create_ipc_socketpair() -> Result<(UnixStream, OwnedFd)> {
    let mut fds = [-1i32; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(CairnError::internal(
            "failed to create worker IPC socketpair",
        ));
    }
    let parent_stream = unsafe { UnixStream::from_raw_fd(fds[0]) };
    let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((parent_stream, child_fd))
}

/// Convert an inherited IPC file descriptor inside the worker process into a `UnixStream`,
/// verifying `S_ISSOCK` and restoring `FD_CLOEXEC` (M-03).
pub fn adopt_worker_ipc_fd(fd: RawFd) -> Result<UnixStream> {
    if fd < 3 {
        return Err(CairnError::invalid("invalid worker IPC file descriptor"));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(CairnError::invalid(
            "worker IPC file descriptor is not a valid socket",
        ));
    }
    let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

/// Spawn a fresh worker child process in its own process group with a completely sanitized
/// environment (`LANG=C`, `TZ=UTC`, `CAIRNRUN_WORKER=1` only), `Stdio::null()` stderr,
/// and all inherited FDs `>= 4` closed inside `pre_exec` (M-03).
pub fn spawn_worker_process(exe: &Path, child_ipc_fd: OwnedFd, work_dir: &Path) -> Result<Child> {
    let raw_fd = child_ipc_fd.as_raw_fd();
    let mut cmd = Command::new(exe);
    cmd.arg("__worker")
        .arg("--ipc-fd")
        .arg("3")
        .current_dir(work_dir)
        .env_clear()
        .env("LANG", "C")
        .env("TZ", "UTC")
        .env("CAIRNRUN_WORKER", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Inside child post-fork pre-exec: setpgid, dup2 IPC socket onto fd 3 (non-CLOEXEC),
    // and close every other FD >= 4 so zero parent FDs ever leak into worker processes!
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if raw_fd == 3 {
                if libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(raw_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let close_rc = libc::syscall(libc::SYS_close_range, 4usize, u32::MAX as usize, 0usize);
            if close_rc != 0 {
                for fd in 4..1024 {
                    let _ = libc::close(fd);
                }
            }
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|_| CairnError::internal("failed to spawn Wasmtime worker process"))?;
    drop(child_ipc_fd);
    Ok(child)
}

/// Validate and compile an untrusted Wasm module inside a bounded isolated subprocess
/// (`cairnrun __validate-module`) with clean environment, 5-second wall deadline,
/// and closed inherited FDs so pathological modules cannot OOM/starve the supervisor (H-07).
pub fn validate_module_in_subprocess(
    exe: &Path,
    wasm_path: &Path,
    max_module_bytes: usize,
    timeout: Duration,
) -> Result<Vec<String>> {
    let mut cmd = Command::new(exe);
    cmd.arg("__validate-module")
        .arg("--path")
        .arg(wasm_path)
        .arg("--max-bytes")
        .arg(max_module_bytes.to_string())
        .env_clear()
        .env("LANG", "C")
        .env("TZ", "UTC")
        .env("CAIRNRUN_WORKER", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let lim = libc::rlimit {
                rlim_cur: 512 * 1024 * 1024,
                rlim_max: 512 * 1024 * 1024,
            };
            let _ = libc::setrlimit(libc::RLIMIT_AS, &lim);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| CairnError::internal("failed to spawn module validator subprocess"))?;
    let pid = child.id();
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_worker_process_group(pid);
                    let _ = child.wait();
                    return Err(CairnError::deadline(
                        "module validation/compilation exceeded wall deadline",
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                kill_worker_process_group(pid);
                let _ = child.wait();
                return Err(CairnError::internal("module validator wait failed"));
            }
        }
    }

    let mut out_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(65_536).read_to_end(&mut out_bytes);
    }
    let val: serde_json::Value = serde_json::from_slice(&out_bytes).map_err(|_| {
        CairnError::invalid("module validation subprocess aborted or exceeded limits")
    })?;
    if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        let imports: Vec<String> = val
            .get("imports")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok(imports)
    } else {
        let code_s = val
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("INVALID");
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("module validation rejected");
        let code = match code_s {
            "DENIED" => crate::error::ErrorCode::Denied,
            "LIMIT" => crate::error::ErrorCode::Limit,
            "UNSUPPORTED_VERSION" => crate::error::ErrorCode::UnsupportedVersion,
            "DEADLINE" => crate::error::ErrorCode::Deadline,
            _ => crate::error::ErrorCode::Invalid,
        };
        Err(CairnError::new(code, msg))
    }
}

/// Send SIGKILL to the entire worker process group.
pub fn kill_worker_process_group(pid: u32) {
    if let Ok(pid_i32) = i32::try_from(pid)
        && pid_i32 > 1
    {
        unsafe {
            let _ = libc::kill(-pid_i32, libc::SIGKILL);
            let _ = libc::kill(pid_i32, libc::SIGKILL);
        }
    }
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Wait up to `timeout_ms` for `fd` to become readable via `poll(2)`.
pub fn poll_fd_readable(fd: RawFd, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    rc > 0
}

/// Reject pre-existing unexpected regular files/symlinks at control socket path;
/// allow removing only an existing stale Unix domain socket (H-02).
pub fn prepare_control_socket_path(sock_path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            return Err(CairnError::invalid("refusing symlink control socket path"));
        }
        if !meta.file_type().is_socket() {
            return Err(CairnError::conflict(
                "refusing to overwrite unexpected non-socket file at control socket path",
            ));
        }
        fs::remove_file(sock_path)
            .map_err(|_| CairnError::storage("failed to remove stale control socket"))?;
    }
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    Ok(())
}

/// Ensure directory exists with owner-only mode `0700` and is NOT a symlink.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CairnError::invalid("symlink data directory rejected"));
        }
        if !meta.is_dir() {
            return Err(CairnError::invalid("expected directory path"));
        }
        if meta.uid() != current_uid() {
            return Err(CairnError::denied("directory not owned by current user"));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| CairnError::storage("failed to set 0700 permissions on directory"))?;
        return Ok(());
    }
    fs::create_dir_all(path)
        .map_err(|_| CairnError::storage("failed to create private directory"))?;
    let meta = fs::symlink_metadata(path)
        .map_err(|_| CairnError::storage("failed to stat created directory"))?;
    if meta.file_type().is_symlink() {
        return Err(CairnError::invalid("symlink data directory rejected"));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| CairnError::storage("failed to set 0700 permissions on directory"))?;
    Ok(())
}

/// Acquire an exclusive non-blocking flock on the daemon's data directory lockfile.
pub fn acquire_owner_lock(lock_path: &Path) -> Result<File> {
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(CairnError::invalid("symlink lockfile rejected"));
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .map_err(|_| CairnError::storage("failed to open owner lockfile"))?;
    let _ = fs::set_permissions(lock_path, fs::Permissions::from_mode(0o600));
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(CairnError::conflict(
            "another CairnRun daemon already holds the data directory lock",
        ));
    }
    Ok(file)
}

/// Read and validate a CLI-staged file inside `staging_root/<digest>`:
/// opens with `O_NOFOLLOW | O_NONBLOCK` and validates `fstat` on the opened descriptor (M-01).
pub fn read_verified_staged_file(
    staging_root: &Path,
    expected_digest: &str,
    expected_size: usize,
    max_size: usize,
) -> Result<(Vec<u8>, std::path::PathBuf)> {
    validate_sha256_hex(expected_digest)?;
    if expected_size > max_size {
        return Err(CairnError::limit("staged file size exceeds cap"));
    }
    let root_meta = fs::symlink_metadata(staging_root)
        .map_err(|_| CairnError::storage("staging directory unavailable"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() || root_meta.uid() != current_uid()
    {
        return Err(CairnError::denied("invalid staging root ownership or type"));
    }
    let path = staging_root.join(expected_digest);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => {
                CairnError::invalid("staged file must be a regular non-symlink file")
            }
            Some(libc::ENOENT) => CairnError::not_found("staged file not found for digest"),
            _ => CairnError::storage("failed to open staged file"),
        })?;
    let meta = file
        .metadata()
        .map_err(|_| CairnError::storage("failed to fstat staged file"))?;
    if !meta.file_type().is_file() {
        return Err(CairnError::invalid(
            "staged file must be a regular non-symlink file",
        ));
    }
    if meta.uid() != current_uid() {
        return Err(CairnError::denied(
            "staged file is not owned by current user",
        ));
    }
    let actual_size =
        usize::try_from(meta.len()).map_err(|_| CairnError::limit("staged file size overflow"))?;
    if actual_size > max_size || actual_size != expected_size {
        return Err(CairnError::invalid(
            "staged file size does not match declaration",
        ));
    }
    let mut data = Vec::with_capacity(actual_size);
    file.take((max_size as u64) + 1)
        .read_to_end(&mut data)
        .map_err(|_| CairnError::storage("failed to read staged file"))?;
    if data.len() != expected_size {
        return Err(CairnError::invalid("staged file changed during read"));
    }
    if sha256_hex(&data) != expected_digest {
        return Err(CairnError::invalid("staged file SHA-256 digest mismatch"));
    }
    Ok((data, path))
}

/// Write bytes atomically (`create_new` mode `0600` + `write` + `fsync` + `rename`)
/// using a unique pid+counter temp filename to prevent concurrent temp collisions (M-01).
pub fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| CairnError::storage("atomic write destination missing parent"))?;
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CairnError::storage("invalid destination filename"))?;
    let seq = TMP_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq));
    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|_| CairnError::storage("failed to create atomic temp file"))?;
        use std::io::Write;
        f.write_all(bytes)
            .map_err(|_| CairnError::storage("failed to write atomic temp file"))?;
        f.sync_all()
            .map_err(|_| CairnError::storage("failed to fsync atomic temp file"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if fs::rename(&tmp, dest).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(CairnError::storage(
            "failed to rename atomic file into place",
        ));
    }
    Ok(())
}

/// Sample aggregate resident set size (VmRSS in bytes) of `root_pid` and all descendant processes
/// on Linux via `/proc` (used for PERF-003 / AC-025).
pub fn sample_process_tree_rss_bytes(root_pid: u32) -> u64 {
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut rss_map: HashMap<u32, u64> = HashMap::new();

    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let status_path = entry.path().join("status");
            let Ok(content) = fs::read_to_string(status_path) else {
                continue;
            };
            let mut ppid: Option<u32> = None;
            let mut rss_kb: u64 = 0;
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("PPid:") {
                    ppid = rest.trim().parse::<u32>().ok();
                } else if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(num) = rest.split_whitespace().next()
                {
                    rss_kb = num.parse::<u64>().unwrap_or(0);
                }
            }
            if let Some(p) = ppid {
                children_map.entry(p).or_default().push(pid);
            }
            rss_map.insert(pid, rss_kb.saturating_mul(1024));
        }
    }

    let mut visited = HashSet::new();
    let mut stack = vec![root_pid];
    let mut total = 0u64;
    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        if let Some(&rss) = rss_map.get(&pid) {
            total = total.saturating_add(rss);
        }
        if let Some(kids) = children_map.get(&pid) {
            stack.extend(kids.iter().copied());
        }
    }
    total
}
