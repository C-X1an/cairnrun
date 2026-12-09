#![forbid(unsafe_code)]

use crate::config::{
    ABI_VERSION, MAX_MEMORY_BYTES, MAX_MODULE_BYTES, MAX_OBJECT_BYTES, MAX_TABLE_ELEMENTS,
};
use crate::error::{CairnError, Result};
use std::ops::Range;
use wasmtime::{Config as WasmConfig, Engine, ExternType, Module, ValType};

const WASM_MAGIC_V1: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

/// Deterministic engine fingerprint binding runtime version, ABI, and pinned config options.
pub fn engine_fingerprint() -> String {
    format!(
        "wasmtime-48.0.11|abi={}|fuel=1|epoch=1|nan_canon=1|threads=0|mem64=0|multi_mem=0|comp=0|rsimd=0",
        ABI_VERSION
    )
}

/// Build the pinned deterministic Wasmtime Engine (no WASI, no threads, no relaxed SIMD, NaN canonicalization ON).
/// Note: `threads` and `component-model` features are compiled out via `Cargo.toml` (`default-features = false`).
pub fn build_engine() -> Result<Engine> {
    let mut cfg = WasmConfig::new();
    cfg.consume_fuel(true);
    cfg.epoch_interruption(true);
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(false);
    cfg.wasm_memory64(false);
    cfg.wasm_multi_memory(false);
    Engine::new(&cfg).map_err(|_| CairnError::internal("failed to initialize Wasmtime engine"))
}

fn val_types_all_i32(types: &[ValType], expected_len: usize) -> bool {
    types.len() == expected_len && types.iter().all(|t| matches!(t, ValType::I32))
}

/// Reject empty, oversized, or non-core-Wasm inputs (including precompiled native ELF/.cwasm artifacts).
pub fn validate_wasm_header(bytes: &[u8], max_bytes: usize) -> Result<()> {
    let cap = max_bytes.min(MAX_MODULE_BYTES);
    if bytes.is_empty() {
        return Err(CairnError::invalid("empty Wasm module rejected"));
    }
    if bytes.len() > cap {
        return Err(CairnError::limit(
            "Wasm module exceeds maximum allowed size",
        ));
    }
    if bytes.len() < WASM_MAGIC_V1.len() || bytes[..8] != WASM_MAGIC_V1 {
        return Err(CairnError::invalid(
            "invalid core Wasm v1 binary header; precompiled native artifacts are rejected",
        ));
    }
    Ok(())
}

/// Compile and strictly validate a core Wasm module against the `cairnrun_v1` ABI contract:
/// - ONLY imports from module `"cairnrun_v1"` with exact signatures for the 4 host functions
/// - ZERO WASI, filesystem, socket, process, environment, clock, or random imports
/// - Exported `"memory"` (at most 1 memory, initial <= 64 MiB)
/// - Exported `"run"`: `() -> i32`
/// - Table limits <= 10,000 entries
pub fn validate_and_compile_module(
    engine: &Engine,
    wasm_bytes: &[u8],
    max_module_bytes: usize,
) -> Result<(Module, Vec<String>)> {
    validate_wasm_header(wasm_bytes, max_module_bytes)?;
    let module = Module::new(engine, wasm_bytes)
        .map_err(|_| CairnError::invalid("Wasm module validation or compilation failed"))?;

    let mut allowed_imports = Vec::new();
    for import in module.imports() {
        if import.module() != ABI_VERSION {
            return Err(CairnError::denied(format!(
                "forbidden import module '{}': only '{}' is permitted",
                import.module(),
                ABI_VERSION
            )));
        }
        let ExternType::Func(ft) = import.ty() else {
            return Err(CairnError::denied(
                "non-function import denied under cairnrun_v1",
            ));
        };
        let params: Vec<ValType> = ft.params().collect();
        let results: Vec<ValType> = ft.results().collect();
        let expected_param_count: usize = match import.name() {
            "input_read" => 4,
            "object_read" => 5,
            "object_write" => 4,
            "emit" => 3,
            other => {
                return Err(CairnError::denied(format!(
                    "unknown import '{}.{}' rejected",
                    ABI_VERSION, other
                )));
            }
        };
        if !val_types_all_i32(&params, expected_param_count) || !val_types_all_i32(&results, 1) {
            return Err(CairnError::invalid(format!(
                "import '{}.{}' has invalid ABI signature",
                ABI_VERSION,
                import.name()
            )));
        }
        allowed_imports.push(format!("{}.{}", import.module(), import.name()));
    }

    let mut has_memory = false;
    let mut has_run = false;
    let mut memory_exports = 0usize;
    for export in module.exports() {
        match export.ty() {
            ExternType::Memory(mt) => {
                memory_exports += 1;
                if mt.is_64() {
                    return Err(CairnError::invalid("64-bit linear memory not supported"));
                }
                let min_bytes = mt.minimum().saturating_mul(65_536);
                if min_bytes > MAX_MEMORY_BYTES as u64 {
                    return Err(CairnError::limit(
                        "module initial memory exceeds 64 MiB cap",
                    ));
                }
                if export.name() == "memory" {
                    has_memory = true;
                }
            }
            ExternType::Table(tt) => {
                if tt.minimum() > MAX_TABLE_ELEMENTS as u64 {
                    return Err(CairnError::limit("module table exceeds 10000 element cap"));
                }
            }
            ExternType::Func(ft) if export.name() == "run" => {
                let params: Vec<ValType> = ft.params().collect();
                let results: Vec<ValType> = ft.results().collect();
                if params.is_empty() && val_types_all_i32(&results, 1) {
                    has_run = true;
                } else {
                    return Err(CairnError::invalid(
                        "exported 'run' must have signature () -> i32",
                    ));
                }
            }
            _ => {}
        }
    }

    if memory_exports > 1 {
        return Err(CairnError::invalid("multiple exported memories rejected"));
    }
    if !has_memory {
        return Err(CairnError::invalid(
            "module must export linear memory named 'memory'",
        ));
    }
    if !has_run {
        return Err(CairnError::invalid(
            "module must export function 'run' () -> i32",
        ));
    }

    allowed_imports.sort();
    Ok((module, allowed_imports))
}

/// Validate signed guest pointer/length pair against actual linear memory byte length
/// using checked arithmetic BEFORE any slice indexing or allocation (SEC-003 / AC-013).
pub fn validate_guest_range(
    ptr: i32,
    len: i32,
    mem_len: usize,
    max_len: usize,
) -> Result<Range<usize>> {
    if ptr < 0 || len < 0 {
        return Err(CairnError::invalid(
            "negative guest pointer or length rejected",
        ));
    }
    let ptr_u = ptr as u64;
    let len_u = len as u64;
    let cap = max_len.min(MAX_OBJECT_BYTES) as u64;
    if len_u > cap {
        return Err(CairnError::limit("guest length exceeds 1 MiB transfer cap"));
    }
    let end_u = ptr_u
        .checked_add(len_u)
        .ok_or_else(|| CairnError::invalid("guest pointer+length overflow rejected"))?;
    if end_u > mem_len as u64 {
        return Err(CairnError::invalid(
            "guest pointer+length exceeds linear memory bounds",
        ));
    }
    let start = usize::try_from(ptr_u)
        .map_err(|_| CairnError::invalid("guest pointer conversion error"))?;
    let end = usize::try_from(end_u)
        .map_err(|_| CairnError::invalid("guest range end conversion error"))?;
    Ok(start..end)
}

pub fn validate_guest_seq(seq: i32) -> Result<i64> {
    if seq < 0 {
        return Err(CairnError::invalid("negative call ordinal rejected"));
    }
    Ok(i64::from(seq))
}

pub fn validate_guest_offset(offset: i32) -> Result<u64> {
    if offset < 0 {
        return Err(CairnError::invalid("negative object offset rejected"));
    }
    Ok(offset as u64)
}

pub fn validate_guest_handle(handle: i32) -> Result<u32> {
    if handle < 0 {
        return Err(CairnError::invalid("negative object handle rejected"));
    }
    Ok(handle as u32)
}
