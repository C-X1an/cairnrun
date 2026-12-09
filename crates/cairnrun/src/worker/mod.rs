pub mod sys;

use crate::abi::{
    build_engine, validate_and_compile_module, validate_guest_handle, validate_guest_offset,
    validate_guest_range, validate_guest_seq,
};
use crate::authority::{hex_decode, hex_encode, sha256_hex};
use crate::config::{
    ABI_VERSION, MAX_FRAME_BYTES, MAX_MODULE_BYTES, MAX_OBJECT_BYTES, WORKER_IPC_MAX_FRAME_BYTES,
};
use crate::error::{CairnError, ErrorCode};
use crate::protocol::framing::{read_frame, read_frame_bounded, write_frame, write_frame_bounded};
use crate::protocol::messages::{BrokerToWorker, EffectOp, WorkerInit, WorkerToBroker};
use crate::protocol::strict_json::from_strict_json_slice;
use std::fs;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use wasmtime::{Caller, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder, Trap};

struct GuestState {
    limits: StoreLimits,
    ipc: UnixStream,
    ipc_max_frame_bytes: usize,
    output_handle: Option<u32>,
    invalid_calls: u32,
    invalid_call_limit: u32,
    fatal_error: Option<CairnError>,
}

impl GuestState {
    fn record_invalid_or_err(
        &mut self,
        err: CairnError,
    ) -> std::result::Result<i32, wasmtime::Error> {
        // Fatal run-state/fencing/storage errors trap immediately instead of letting guest spin.
        if matches!(
            err.code,
            ErrorCode::StaleGeneration
                | ErrorCode::Deadline
                | ErrorCode::Storage
                | ErrorCode::Internal
        ) {
            self.fatal_error = Some(err.clone());
            return Err(wasmtime::Error::msg(err.to_string()));
        }
        self.invalid_calls = self.invalid_calls.saturating_add(1);
        if self.invalid_calls >= self.invalid_call_limit {
            let limit_err = CairnError::limit("invalid/denied host call limit exceeded");
            self.fatal_error = Some(limit_err.clone());
            return Err(wasmtime::Error::msg(limit_err.to_string()));
        }
        Ok(err.code.abi_return_code())
    }

    fn call_broker(&mut self, msg: &WorkerToBroker) -> crate::error::Result<BrokerToWorker> {
        let encoded = serde_json::to_vec(msg)
            .map_err(|_| CairnError::internal("failed to serialize worker IPC request"))?;
        write_frame_bounded(&mut self.ipc, &encoded, self.ipc_max_frame_bytes)?;
        let Some(resp_bytes) = read_frame_bounded(&mut self.ipc, self.ipc_max_frame_bytes, None)?
        else {
            return Err(CairnError::stale_generation(
                "broker closed worker IPC channel",
            ));
        };
        from_strict_json_slice::<BrokerToWorker>(&resp_bytes)
    }
}

fn get_guest_memory(
    caller: &mut Caller<'_, GuestState>,
) -> std::result::Result<Memory, CairnError> {
    match caller.get_export("memory") {
        Some(wasmtime::Extern::Memory(mem)) => Ok(mem),
        _ => Err(CairnError::invalid("guest does not export linear memory")),
    }
}

/// Entrypoint executed inside the spawned per-run child worker process (`cairnrun __worker --ipc-fd N`).
pub fn run_worker_process(ipc_fd: i32) -> i32 {
    let mut ipc = match sys::adopt_worker_ipc_fd(ipc_fd) {
        Ok(s) => s,
        Err(_) => return 2,
    };

    let init_frame = match read_frame(&mut ipc, MAX_FRAME_BYTES) {
        Ok(Some(bytes)) => bytes,
        _ => return 2,
    };
    let init: WorkerInit = match from_strict_json_slice(&init_frame) {
        Ok(v) => v,
        Err(err) => {
            send_terminal(
                &mut ipc,
                WorkerToBroker::Trapped {
                    error_code: err.code,
                    message: err.message,
                    fuel_consumed: 0,
                    invalid_calls: 0,
                },
            );
            return 1;
        }
    };

    let _ = ipc.set_read_timeout(Some(Duration::from_millis(
        init.wall_timeout_ms.saturating_add(1_000),
    )));
    let _ = ipc.set_write_timeout(Some(Duration::from_millis(
        init.wall_timeout_ms.saturating_add(1_000),
    )));

    let wasm_bytes = match fs::read(&init.module_path) {
        Ok(b) => b,
        Err(_) => {
            send_terminal(
                &mut ipc,
                WorkerToBroker::Trapped {
                    error_code: ErrorCode::NotFound,
                    message: "worker failed to load module bytes".to_string(),
                    fuel_consumed: 0,
                    invalid_calls: 0,
                },
            );
            return 1;
        }
    };
    if sha256_hex(&wasm_bytes) != init.module_digest {
        send_terminal(
            &mut ipc,
            WorkerToBroker::Trapped {
                error_code: ErrorCode::Conflict,
                message: "module digest changed prior to compilation".to_string(),
                fuel_consumed: 0,
                invalid_calls: 0,
            },
        );
        return 1;
    }

    let engine = match build_engine() {
        Ok(e) => e,
        Err(err) => {
            send_terminal(
                &mut ipc,
                WorkerToBroker::Trapped {
                    error_code: err.code,
                    message: err.message,
                    fuel_consumed: 0,
                    invalid_calls: 0,
                },
            );
            return 1;
        }
    };

    let (module, _imports) =
        match validate_and_compile_module(&engine, &wasm_bytes, MAX_MODULE_BYTES) {
            Ok(v) => v,
            Err(err) => {
                send_terminal(
                    &mut ipc,
                    WorkerToBroker::Trapped {
                        error_code: err.code,
                        message: err.message,
                        fuel_consumed: 0,
                        invalid_calls: 0,
                    },
                );
                return 1;
            }
        };

    let limits = StoreLimitsBuilder::new()
        .memory_size(init.memory_bytes)
        .table_elements(init.table_elements)
        .memories(1)
        .tables(1)
        .instances(1)
        .build();

    let ipc_max_frame = init
        .ipc_max_frame_bytes
        .clamp(MAX_FRAME_BYTES, WORKER_IPC_MAX_FRAME_BYTES);
    let state = GuestState {
        limits,
        ipc,
        ipc_max_frame_bytes: ipc_max_frame,
        output_handle: init.output_handle,
        invalid_calls: 0,
        invalid_call_limit: init.invalid_call_limit,
        fatal_error: None,
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|s| &mut s.limits);
    if store.set_fuel(init.fuel).is_err() {
        let st = store.data_mut();
        send_terminal(
            &mut st.ipc,
            WorkerToBroker::Trapped {
                error_code: ErrorCode::Internal,
                message: "failed to install fuel budget".to_string(),
                fuel_consumed: 0,
                invalid_calls: 0,
            },
        );
        return 1;
    }
    store.set_epoch_deadline(1);

    // Internal cooperative epoch watchdog (complements supervisor external SIGKILL deadline).
    let done = Arc::new(AtomicBool::new(false));
    let done_watchdog = Arc::clone(&done);
    let engine_watchdog = engine.clone();
    let deadline_ms = init.wall_timeout_ms;
    thread::spawn(move || {
        let start = std::time::Instant::now();
        while !done_watchdog.load(Ordering::Relaxed) {
            if start.elapsed() >= Duration::from_millis(deadline_ms) {
                engine_watchdog.increment_epoch();
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut linker: Linker<GuestState> = Linker::new(&engine);
    if register_host_functions(&mut linker).is_err() {
        done.store(true, Ordering::Relaxed);
        let st = store.data_mut();
        send_terminal(
            &mut st.ipc,
            WorkerToBroker::Trapped {
                error_code: ErrorCode::Internal,
                message: "failed to link cairnrun_v1 host functions".to_string(),
                fuel_consumed: 0,
                invalid_calls: 0,
            },
        );
        return 1;
    }

    // Instantiate AFTER fuel, memory/table limits, and epoch watchdog are active (API_SPEC.md).
    let instance = match linker.instantiate(&mut store, &module) {
        Ok(inst) => inst,
        Err(err) => {
            done.store(true, Ordering::Relaxed);
            let fuel_consumed = init.fuel.saturating_sub(store.get_fuel().unwrap_or(0));
            let (code, msg) = classify_wasm_error(&err, store.data().fatal_error.as_ref());
            let invalid_calls = store.data().invalid_calls;
            let st = store.data_mut();
            send_terminal(
                &mut st.ipc,
                WorkerToBroker::Trapped {
                    error_code: code,
                    message: msg,
                    fuel_consumed,
                    invalid_calls,
                },
            );
            return 1;
        }
    };

    let run_fn = match instance.get_typed_func::<(), i32>(&mut store, "run") {
        Ok(f) => f,
        Err(_) => {
            done.store(true, Ordering::Relaxed);
            let fuel_consumed = init.fuel.saturating_sub(store.get_fuel().unwrap_or(0));
            let invalid_calls = store.data().invalid_calls;
            let st = store.data_mut();
            send_terminal(
                &mut st.ipc,
                WorkerToBroker::Trapped {
                    error_code: ErrorCode::Invalid,
                    message: "missing or mistyped run() export".to_string(),
                    fuel_consumed,
                    invalid_calls,
                },
            );
            return 1;
        }
    };

    let call_result = run_fn.call(&mut store, ());
    done.store(true, Ordering::Relaxed);
    let fuel_consumed = init.fuel.saturating_sub(store.get_fuel().unwrap_or(0));
    let invalid_calls = store.data().invalid_calls;

    match call_result {
        Ok(exit_code) => {
            let st = store.data_mut();
            send_terminal(
                &mut st.ipc,
                WorkerToBroker::Finished {
                    exit_code,
                    fuel_consumed,
                    invalid_calls,
                },
            );
            0
        }
        Err(err) => {
            let (code, msg) = classify_wasm_error(&err, store.data().fatal_error.as_ref());
            let st = store.data_mut();
            send_terminal(
                &mut st.ipc,
                WorkerToBroker::Trapped {
                    error_code: code,
                    message: msg,
                    fuel_consumed,
                    invalid_calls,
                },
            );
            1
        }
    }
}

fn classify_wasm_error(err: &wasmtime::Error, fatal: Option<&CairnError>) -> (ErrorCode, String) {
    if let Some(f) = fatal {
        return (f.code, f.message.clone());
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => (
                ErrorCode::Limit,
                "guest exhausted Wasmtime fuel budget".to_string(),
            ),
            Trap::Interrupt => (
                ErrorCode::Deadline,
                "guest interrupted by wall deadline".to_string(),
            ),
            Trap::MemoryOutOfBounds => (
                ErrorCode::Invalid,
                "guest linear memory out-of-bounds trap".to_string(),
            ),
            Trap::StackOverflow => (ErrorCode::Limit, "guest call stack overflow".to_string()),
            _ => (ErrorCode::Internal, format!("guest trapped: {:?}", trap)),
        };
    }
    let text = err.to_string();
    if text.contains("memory") || text.contains("table") || text.contains("limit") {
        return (
            ErrorCode::Limit,
            "guest exceeded memory or table resource limit".to_string(),
        );
    }
    (ErrorCode::Internal, "guest execution aborted".to_string())
}

fn send_terminal(ipc: &mut UnixStream, msg: WorkerToBroker) {
    if let Ok(encoded) = serde_json::to_vec(&msg) {
        let _ = write_frame(ipc, &encoded, MAX_FRAME_BYTES);
    }
}

/// Entrypoint for isolated module validation/compilation subprocess (`cairnrun __validate-module`, H-07).
pub fn run_module_validator_process(path: &str, max_module_bytes: usize) -> i32 {
    let cap = max_module_bytes.min(MAX_MODULE_BYTES);
    let res = (|| -> crate::error::Result<Vec<String>> {
        let bytes = fs::read(path)
            .map_err(|_| CairnError::storage("validator failed to read staged module"))?;
        let engine = build_engine()?;
        let (_module, imports) = validate_and_compile_module(&engine, &bytes, cap)?;
        Ok(imports)
    })();
    match res {
        Ok(imports) => {
            println!("{}", serde_json::json!({ "ok": true, "imports": imports }));
            0
        }
        Err(err) => {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "code": err.code.as_str(),
                    "message": err.message
                })
            );
            1
        }
    }
}

fn register_host_functions(linker: &mut Linker<GuestState>) -> wasmtime::Result<()> {
    // cairnrun_v1.input_read(seq:i32, offset:i32, dst:i32, len:i32) -> i32
    linker.func_wrap(
        ABI_VERSION,
        "input_read",
        |mut caller: Caller<'_, GuestState>,
         seq: i32,
         offset: i32,
         dst: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            handle_read(&mut caller, EffectOp::InputRead, seq, 0, offset, dst, len)
        },
    )?;

    // cairnrun_v1.object_read(seq:i32, handle:i32, offset:i32, dst:i32, len:i32) -> i32
    linker.func_wrap(
        ABI_VERSION,
        "object_read",
        |mut caller: Caller<'_, GuestState>,
         seq: i32,
         handle: i32,
         offset: i32,
         dst: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            handle_read(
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

    // cairnrun_v1.object_write(seq:i32, handle:i32, src:i32, len:i32) -> i32
    linker.func_wrap(
        ABI_VERSION,
        "object_write",
        |mut caller: Caller<'_, GuestState>,
         seq: i32,
         handle: i32,
         src: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            handle_write(&mut caller, EffectOp::ObjectWrite, seq, handle, src, len)
        },
    )?;

    // cairnrun_v1.emit(seq:i32, src:i32, len:i32) -> i32
    linker.func_wrap(
        ABI_VERSION,
        "emit",
        |mut caller: Caller<'_, GuestState>,
         seq: i32,
         src: i32,
         len: i32|
         -> wasmtime::Result<i32> {
            let output_handle = match caller.data().output_handle {
                Some(h) => i32::try_from(h).unwrap_or(-1),
                None => {
                    return caller.data_mut().record_invalid_or_err(CairnError::denied(
                        "emit denied: no output object handle bound",
                    ));
                }
            };
            handle_write(&mut caller, EffectOp::Emit, seq, output_handle, src, len)
        },
    )?;

    Ok(())
}

fn handle_read(
    caller: &mut Caller<'_, GuestState>,
    op: EffectOp,
    seq: i32,
    handle: i32,
    offset: i32,
    dst: i32,
    len: i32,
) -> wasmtime::Result<i32> {
    let seq_i64 = match validate_guest_seq(seq) {
        Ok(v) => v,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let handle_u32 = match validate_guest_handle(handle) {
        Ok(v) => v,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let offset_u64 = match validate_guest_offset(offset) {
        Ok(v) => v,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let mem = match get_guest_memory(caller) {
        Ok(m) => m,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let mem_len = mem.data_size(&*caller);
    let range = match validate_guest_range(dst, len, mem_len, MAX_OBJECT_BYTES) {
        Ok(r) => r,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };

    let req = WorkerToBroker::EffectCall {
        seq: seq_i64,
        op,
        handle: handle_u32,
        offset: offset_u64,
        length: (range.end - range.start) as u64,
        payload_hex: String::new(),
    };
    let resp = match caller.data_mut().call_broker(&req) {
        Ok(r) => r,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    match resp {
        BrokerToWorker::EffectOk {
            data_hex,
            byte_count,
            ..
        } => {
            let bytes = match hex_decode(&data_hex) {
                Ok(b) => b,
                Err(e) => return caller.data_mut().record_invalid_or_err(e),
            };
            if bytes.len() > (range.end - range.start) {
                return caller
                    .data_mut()
                    .record_invalid_or_err(CairnError::internal("broker returned oversized read"));
            }
            let write_end = range.start + bytes.len();
            let data = mem.data_mut(caller);
            if write_end > data.len() {
                return Err(wasmtime::Error::msg("guest memory shrank unexpectedly"));
            }
            data[range.start..write_end].copy_from_slice(&bytes);
            Ok(byte_count)
        }
        BrokerToWorker::EffectErr { error } => caller.data_mut().record_invalid_or_err(error),
    }
}

fn handle_write(
    caller: &mut Caller<'_, GuestState>,
    op: EffectOp,
    seq: i32,
    handle: i32,
    src: i32,
    len: i32,
) -> wasmtime::Result<i32> {
    let seq_i64 = match validate_guest_seq(seq) {
        Ok(v) => v,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let handle_u32 = match validate_guest_handle(handle) {
        Ok(v) => v,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    let mem = match get_guest_memory(caller) {
        Ok(m) => m,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    // Validate bounds BEFORE copying guest bytes ONCE (API_SPEC.md, SEC-003).
    let payload = {
        let mem_bytes = mem.data(&*caller);
        let range = match validate_guest_range(src, len, mem_bytes.len(), MAX_OBJECT_BYTES) {
            Ok(r) => r,
            Err(e) => return caller.data_mut().record_invalid_or_err(e),
        };
        mem_bytes[range].to_vec()
    };

    let req = WorkerToBroker::EffectCall {
        seq: seq_i64,
        op,
        handle: handle_u32,
        offset: 0,
        length: payload.len() as u64,
        payload_hex: hex_encode(&payload),
    };
    let resp = match caller.data_mut().call_broker(&req) {
        Ok(r) => r,
        Err(e) => return caller.data_mut().record_invalid_or_err(e),
    };
    match resp {
        BrokerToWorker::EffectOk { byte_count, .. } => Ok(byte_count),
        BrokerToWorker::EffectErr { error } => caller.data_mut().record_invalid_or_err(error),
    }
}
