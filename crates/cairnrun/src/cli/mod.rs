pub mod demo;
pub mod inspector;

use crate::config::{Config, MAX_MODULE_BYTES, MAX_OBJECT_BYTES};
use crate::error::{CairnError, Result};
use crate::replay::{replay_bundle_offline, verify_exported_bundle};
use crate::store::backup::{offline_readonly_backup, restore_and_verify};
use crate::supervisor::{ControlClient, Supervisor};
use crate::worker::sys::{
    acquire_owner_lock, install_shutdown_signal_handlers, shutdown_signal_received,
};
use crate::worker::{run_module_validator_process, run_worker_process};
use serde_json::json;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn read_bounded_file(path: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let f = File::open(path).map_err(|_| CairnError::not_found("failed to open input file"))?;
    let mut data = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|_| CairnError::storage("failed to read input file"))?;
    if data.len() > max_bytes {
        return Err(CairnError::limit("input file exceeds maximum allowed size"));
    }
    Ok(data)
}

fn parse_optional_flag<T: std::str::FromStr>(args: &[String], name: &str) -> Result<Option<T>> {
    match flag_value(args, name) {
        Some(raw) => raw
            .parse::<T>()
            .map(Some)
            .map_err(|_| CairnError::invalid(format!("invalid numeric value for {}", name))),
        None => Ok(None),
    }
}

fn default_data_dir() -> PathBuf {
    env::var("CAIRNRUN_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(".local/cairnrun-data"))
}

fn default_socket() -> Option<PathBuf> {
    env::var("CAIRNRUN_SOCKET").ok().map(PathBuf::from)
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn run_cli(args: Vec<String>) -> i32 {
    if args.get(1).map(String::as_str) == Some("__worker") {
        let fd = flag_value(&args[2..], "--ipc-fd")
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(-1);
        return run_worker_process(fd);
    }
    if args.get(1).map(String::as_str) == Some("__validate-module") {
        let path = flag_value(&args[2..], "--path").unwrap_or_default();
        let max_bytes = flag_value(&args[2..], "--max-bytes")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(MAX_MODULE_BYTES);
        return run_module_validator_process(&path, max_bytes);
    }

    match dispatch_cli(&args[1..]) {
        Ok(val) => {
            if let Ok(pretty) = serde_json::to_string_pretty(&val) {
                println!("{}", pretty);
            }
            0
        }
        Err(err) => {
            let out = json!({
                "ok": false,
                "error": {
                    "code": err.code.as_str(),
                    "message": err.message,
                    "retryable": err.retryable
                }
            });
            eprintln!("{}", out);
            err.code.cli_exit_code()
        }
    }
}

fn dispatch_cli(args: &[String]) -> Result<serde_json::Value> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(CairnError::invalid(
            "usage: cairnrun <serve|health|object|module|grant|run|replay|verify-bundle|backup|restore|demo>",
        ));
    };
    let rest = &args[1..];
    let data_dir = flag_value(rest, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    let socket = flag_value(rest, "--socket")
        .map(PathBuf::from)
        .or_else(default_socket);

    match cmd {
        "--help" | "-h" | "help" => Ok(json!({
            "usage": "cairnrun <serve|health|object|module|grant|run|replay|verify-bundle|backup|restore|demo>",
            "protocol_version": crate::config::PROTOCOL_VERSION,
            "abi_version": crate::config::ABI_VERSION,
            "env": ["CAIRNRUN_DATA_DIR", "CAIRNRUN_SOCKET", "CAIRNRUN_LOG_LEVEL"]
        })),
        "serve" => {
            let cfg = match flag_value(rest, "--config") {
                Some(p) => Config::from_file(Path::new(&p))?,
                None => Config::default(),
            };
            let max_secs: Option<u64> = parse_optional_flag(rest, "--duration-secs")?;
            install_shutdown_signal_handlers();
            let sup = Supervisor::start(data_dir.clone(), socket, cfg, None, None)?;
            let pid_file = sup.data_root().join("cairnrun.pid");
            let _ = fs::write(&pid_file, format!("{}\n", std::process::id()));
            eprintln!(
                "cairnrun serve ready socket={} pid={}",
                sup.socket_path().display(),
                std::process::id()
            );
            let started = Instant::now();
            loop {
                if shutdown_signal_received() {
                    break;
                }
                if let Some(secs) = max_secs
                    && started.elapsed() >= Duration::from_secs(secs)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = fs::remove_file(&pid_file);
            sup.shutdown()?;
            Ok(json!({
                "status": "stopped",
                "signaled": shutdown_signal_received(),
                "duration_secs": max_secs
            }))
        }
        "health" => {
            let mut client = ControlClient::new(&data_dir, socket);
            client.call("health", json!({}))
        }
        "object" => {
            if rest.first().map(String::as_str) != Some("import") {
                return Err(CairnError::invalid(
                    "usage: cairnrun object import --id ID --path FILE [--mutable]",
                ));
            }
            let id = flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
            let path =
                flag_value(rest, "--path").ok_or_else(|| CairnError::invalid("missing --path"))?;
            let mutable = has_flag(rest, "--mutable");
            let data = read_bounded_file(&path, MAX_OBJECT_BYTES)?;
            let mut client = ControlClient::new(&data_dir, socket);
            let res = client.import_object(&id, &data, mutable)?;
            serde_json::to_value(res).map_err(|_| CairnError::internal("encode error"))
        }
        "module" => {
            if rest.first().map(String::as_str) != Some("import") {
                return Err(CairnError::invalid(
                    "usage: cairnrun module import --path FILE",
                ));
            }
            let path =
                flag_value(rest, "--path").ok_or_else(|| CairnError::invalid("missing --path"))?;
            let raw = read_bounded_file(&path, MAX_MODULE_BYTES)?;
            let wasm = if path.ends_with(".wat") {
                wat::parse_bytes(&raw)
                    .map_err(|_| CairnError::invalid("failed to assemble WAT module"))?
                    .into_owned()
            } else {
                raw
            };
            let mut client = ControlClient::new(&data_dir, socket);
            let res = client.import_module(&wasm)?;
            serde_json::to_value(res).map_err(|_| CairnError::internal("encode error"))
        }
        "grant" => match rest.first().map(String::as_str) {
            Some("issue") => {
                let grant_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let subject = flag_value(rest, "--subject")
                    .ok_or_else(|| CairnError::invalid("missing --subject"))?;
                let rights_json = flag_value(rest, "--rights-json")
                    .ok_or_else(|| CairnError::invalid("missing --rights-json"))?;
                let objects: BTreeMap<String, Vec<String>> = serde_json::from_str(&rights_json)
                    .map_err(|_| CairnError::invalid("invalid --rights-json"))?;
                let expires_at_ms = parse_optional_flag::<i64>(rest, "--expires-ms")?
                    .unwrap_or_else(|| crate::store::system_clock_ms() + 3_600_000);
                let max_calls = parse_optional_flag::<u64>(rest, "--max-calls")?.unwrap_or(128);
                let max_bytes =
                    parse_optional_flag::<u64>(rest, "--max-bytes")?.unwrap_or(4_194_304);
                let parent_id = flag_value(rest, "--parent");
                let mut client = ControlClient::new(&data_dir, socket);
                client.call(
                    "grant.issue",
                    json!({
                        "grant_id": grant_id,
                        "subject": subject,
                        "objects": objects,
                        "expires_at_ms": expires_at_ms,
                        "max_calls": max_calls,
                        "max_bytes": max_bytes,
                        "parent_id": parent_id
                    }),
                )
            }
            Some("revoke") => {
                let grant_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let mut client = ControlClient::new(&data_dir, socket);
                client.call("grant.revoke", json!({ "grant_id": grant_id }))
            }
            _ => Err(CairnError::invalid("usage: cairnrun grant <issue|revoke>")),
        },
        "run" => match rest.first().map(String::as_str) {
            Some("submit") => {
                let run_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let module_digest = flag_value(rest, "--module")
                    .ok_or_else(|| CairnError::invalid("missing --module"))?;
                let input_object_id = flag_value(rest, "--input")
                    .ok_or_else(|| CairnError::invalid("missing --input"))?;
                let grant_id = flag_value(rest, "--grant")
                    .ok_or_else(|| CairnError::invalid("missing --grant"))?;
                let idempotency_key = flag_value(rest, "--key").unwrap_or_else(|| run_id.clone());
                let handles: BTreeMap<u32, String> = match flag_value(rest, "--handles-json") {
                    Some(s) => serde_json::from_str(&s)
                        .map_err(|_| CairnError::invalid("invalid --handles-json"))?,
                    None => BTreeMap::new(),
                };
                let output_handle = parse_optional_flag::<u32>(rest, "--output-handle")?;
                let mut client = ControlClient::new(&data_dir, socket);
                client.call(
                    "run.submit",
                    json!({
                        "run_id": run_id,
                        "module_digest": module_digest,
                        "input_object_id": input_object_id,
                        "grant_id": grant_id,
                        "handles": handles,
                        "output_handle": output_handle,
                        "idempotency_key": idempotency_key
                    }),
                )
            }
            Some("status") => {
                let run_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let mut client = ControlClient::new(&data_dir, socket);
                client.call("run.status", json!({ "run_id": run_id }))
            }
            Some("cancel") => {
                let run_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let mut client = ControlClient::new(&data_dir, socket);
                client.call("run.cancel", json!({ "run_id": run_id }))
            }
            Some("recover") => {
                let run_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let mut client = ControlClient::new(&data_dir, socket);
                client.call("run.recover", json!({ "run_id": run_id }))
            }
            Some("export") => {
                let run_id =
                    flag_value(rest, "--id").ok_or_else(|| CairnError::invalid("missing --id"))?;
                let profile =
                    flag_value(rest, "--profile").unwrap_or_else(|| "replayable".to_string());
                let name = flag_value(rest, "--name");
                let mut client = ControlClient::new(&data_dir, socket);
                client.call(
                    "run.export",
                    json!({
                        "run_id": run_id,
                        "redaction_profile": profile,
                        "output_name": name
                    }),
                )
            }
            _ => Err(CairnError::invalid(
                "usage: cairnrun run <submit|status|cancel|recover|export>",
            )),
        },
        "replay" => {
            let bundle = flag_value(rest, "--bundle")
                .ok_or_else(|| CairnError::invalid("missing --bundle"))?;
            let trusted_head =
                flag_value(rest, "--head").ok_or_else(|| CairnError::invalid("missing --head"))?;
            let report = replay_bundle_offline(Path::new(&bundle), &trusted_head)?;
            Ok(json!({
                "run_id": report.run_id,
                "exit_code": report.exit_code,
                "calls_replayed": report.calls_replayed,
                "head_hash": report.head_hash,
                "engine_fingerprint": report.engine_fingerprint,
                "live_effects_executed": report.live_effects_executed
            }))
        }
        "verify-bundle" => {
            let bundle = flag_value(rest, "--bundle")
                .ok_or_else(|| CairnError::invalid("missing --bundle"))?;
            let trusted_head =
                flag_value(rest, "--head").ok_or_else(|| CairnError::invalid("missing --head"))?;
            let (manifest, transcript) = verify_exported_bundle(Path::new(&bundle), &trusted_head)?;
            Ok(json!({
                "status": "PASS",
                "run_id": manifest.run_id,
                "head_hash": manifest.head_hash,
                "entries": transcript.entries.len(),
                "redaction_profile": manifest.redaction_profile
            }))
        }
        "backup" => {
            let dest =
                flag_value(rest, "--out").ok_or_else(|| CairnError::invalid("missing --out"))?;
            let sock_path = socket
                .clone()
                .unwrap_or_else(|| data_dir.join("control.sock"));
            // Route through live broker RPC when daemon is running; otherwise take owner lock
            // and perform a strictly read-only offline backup (H-10).
            if sock_path.exists() {
                let mut client = ControlClient::new(&data_dir, socket);
                client.call("backup.create", json!({ "dest_path": dest }))
            } else {
                let _lock = acquire_owner_lock(&data_dir.join("cairnrun.lock"))?;
                offline_readonly_backup(&data_dir.join("state.db"), Path::new(&dest))?;
                Ok(json!({
                    "status": "PASS",
                    "mode": "offline-readonly",
                    "backup": dest,
                    "sqlite_version": crate::store::sqlite_version()
                }))
            }
        }
        "restore" => {
            let src =
                flag_value(rest, "--from").ok_or_else(|| CairnError::invalid("missing --from"))?;
            let dest =
                flag_value(rest, "--to").ok_or_else(|| CairnError::invalid("missing --to"))?;
            let ver = restore_and_verify(Path::new(&src), Path::new(&dest))?;
            Ok(json!({
                "status": "PASS",
                "sqlite_version": ver.sqlite_version,
                "schema_version": ver.schema_version,
                "objects_verified": ver.objects_verified,
                "runs_verified": ver.runs_verified,
                "calls_verified": ver.calls_verified
            }))
        }
        "demo" => {
            let out = flag_value(rest, "--output")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".local/demo"));
            demo::run_real_demo(&out)
        }
        _ => Err(CairnError::invalid("unknown subcommand")),
    }
}
