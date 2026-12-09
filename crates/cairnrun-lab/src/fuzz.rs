use cairnrun::abi::{build_engine, validate_and_compile_module, validate_guest_range};
use cairnrun::authority::{
    GrantRecord, Operation, check_chain_quotas, validate_delegation, validate_id,
};
use cairnrun::config::{MAX_FRAME_BYTES, MAX_MODULE_BYTES, MAX_OBJECT_BYTES};
use cairnrun::protocol::framing::read_frame;
use cairnrun::protocol::messages::ControlRequest;
use cairnrun::protocol::strict_json::from_strict_json_slice;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::Cursor;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e3779b97f4a7c15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_i32(&mut self) -> i32 {
        self.next_u64() as i32
    }

    fn next_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

pub fn run_fuzz(seed: u64, cases: usize) -> Result<serde_json::Value, String> {
    let mut rng = Rng::new(seed);
    let engine = build_engine().map_err(|e| e.to_string())?;

    let mut framing_cases = 0usize;
    let mut json_cases = 0usize;
    let mut abi_cases = 0usize;
    let mut wasm_cases = 0usize;
    let mut authority_cases = 0usize;
    let mut failures: Vec<serde_json::Value> = Vec::new();

    for idx in 0..cases {
        // 1. Frame reader fuzzing: oversized headers, empty frames, truncated <1 MiB bodies, arbitrary bytes
        framing_cases += 1;
        let frame_input = match idx % 5 {
            0 => {
                // Huge declared frame length with zero body — must reject BEFORE allocating!
                let big = (MAX_FRAME_BYTES as u32)
                    .saturating_add(1)
                    .saturating_add((rng.next_u64() as u32) & 0x0fff_ffff);
                big.to_be_bytes().to_vec()
            }
            1 => [0u8; 4].to_vec(),
            2 => rng.next_bytes(3),
            3 => {
                // Valid length <= MAX_FRAME_BYTES but truncated body (EOF mid-frame)
                let declared = 32u32 + ((rng.next_u64() as u32) % 4096);
                let mut v = declared.to_be_bytes().to_vec();
                v.extend_from_slice(&rng.next_bytes(16));
                v
            }
            _ => rng.next_bytes(128),
        };
        let mut cur = Cursor::new(frame_input.as_slice());
        if let Ok(Some(decoded)) = read_frame(&mut cur, MAX_FRAME_BYTES)
            && (idx % 5 <= 3 || decoded.len() > MAX_FRAME_BYTES || decoded.is_empty())
        {
            failures.push(
                json!({"target": "framing", "case": idx, "reason": "invalid decoded frame bounds"}),
            );
        }

        // 2. Strict JSON fuzzing: duplicate keys (top-level/escaped/nested), unknown fields, invalid UTF-8, deep nesting, random bytes
        json_cases += 1;
        let json_input: Vec<u8> = match idx % 7 {
            0 => {
                let k = format!("k{}", idx % 7);
                format!("{{\"{k}\":1,\"{k}\":2}}").into_bytes()
            }
            1 => br#"{"v":1,"id":"a","method":"health","params":{"a":1,"\u0061":2}}"#.to_vec(),
            2 => {
                let depth = 35 + (idx % 10);
                format!("{}{}", "[".repeat(depth), "]".repeat(depth)).into_bytes()
            }
            3 => vec![0xff, 0xfe, b'{', b'}'],
            4 => br#"{"v":1,"id":"a","method":"health","params":{},"unexpected":1}"#.to_vec(),
            5 => format!(
                "{{\"v\":1,\"id\":\"a\",\"method\":\"run.status\",\"params\":{{\"run_id\":\"r{}\",\"run_id\":\"r{}\"}}}}",
                idx,
                idx + 1
            )
            .into_bytes(),
            _ => rng.next_bytes(96),
        };
        let parsed = from_strict_json_slice::<ControlRequest>(&json_input);
        if idx % 7 <= 5 && parsed.is_ok() {
            failures.push(json!({"target": "strict_json", "case": idx, "reason": "malformed or duplicate-key JSON unexpectedly accepted"}));
        }

        // 3. ABI guest pointer/length fuzzing (SEC-003 / AC-013)
        abi_cases += 1;
        let mem_len = ((rng.next_u64() as usize) % 16 + 1) * 65_536;
        let (ptr, len) = match idx % 6 {
            0 => (i32::MIN, 16),
            1 => (i32::MAX, 16),
            2 => (mem_len as i32 - 4, 16),
            3 => (0, -1),
            4 => (0, (MAX_OBJECT_BYTES as i32) + 1),
            _ => (rng.next_i32(), rng.next_i32()),
        };
        match validate_guest_range(ptr, len, mem_len, MAX_OBJECT_BYTES) {
            Ok(r) => {
                if ptr < 0
                    || len < 0
                    || r.end > mem_len
                    || (r.end - r.start) > MAX_OBJECT_BYTES
                    || r.start != ptr as usize
                    || r.end - r.start != len as usize
                {
                    failures.push(json!({
                        "target": "abi_range",
                        "case": idx,
                        "ptr": ptr,
                        "len": len,
                        "mem_len": mem_len
                    }));
                }
            }
            Err(_) => {
                if ptr >= 0
                    && len >= 0
                    && (len as usize) <= MAX_OBJECT_BYTES
                    && (ptr as u64) + (len as u64) <= mem_len as u64
                {
                    failures.push(json!({
                        "target": "abi_range_false_reject",
                        "case": idx,
                        "ptr": ptr,
                        "len": len,
                        "mem_len": mem_len
                    }));
                }
            }
        }

        // 4. Wasm module header, import & export validator fuzzing (every 4th case to keep runtime crisp)
        if idx % 4 == 0 {
            wasm_cases += 1;
            let variant = (idx / 4) % 6;
            let raw = match variant {
                0 => b"\x7fELF\x02\x01\x01\x00fake-precompiled-native".to_vec(),
                1 => {
                    let mut v = b"\0asm\x01\x00\x00\x00".to_vec();
                    v.extend_from_slice(&rng.next_bytes(64));
                    v
                }
                2 => wat::parse_str(
                    r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
                )
                .unwrap(),
                3 => wat::parse_str(
                    r#"(module (func (export "run") (result i32) i32.const 0))"#,
                )
                .unwrap(),
                4 => wat::parse_str(
                    r#"(module (memory (export "memory") 1 1) (func (export "run") (param i32) (result i32) local.get 0))"#,
                )
                .unwrap(),
                _ => rng.next_bytes(48),
            };
            let res = validate_and_compile_module(&engine, &raw, MAX_MODULE_BYTES);
            if matches!(variant, 0 | 2 | 3 | 4) && res.is_ok() {
                failures.push(json!({"target": "wasm_validator", "case": idx, "reason": "hostile artifact accepted"}));
            }
        }

        // 5. Authority ID & checked arithmetic fuzzing (including used_b >= max_b and u64::MAX edges)
        authority_cases += 1;
        let id_bytes = rng.next_bytes(80);
        if let Ok(s) = std::str::from_utf8(&id_bytes) {
            let valid = validate_id(s).is_ok();
            let oracle = !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if valid != oracle {
                failures.push(json!({"target": "validate_id", "case": idx}));
            }
        }
        let (max_b, used_b, cost) = match idx % 4 {
            0 => (u64::MAX, u64::MAX - 10, 20),
            1 => {
                let m = rng.next_u64() % 1024;
                (m, m.saturating_add(1), 0)
            }
            2 => {
                let m = rng.next_u64() % 1024;
                (m, m, 1)
            }
            _ => {
                let m = rng.next_u64();
                (m, rng.next_u64() % m.max(1), rng.next_u64())
            }
        };
        let g = GrantRecord {
            id: "g".to_string(),
            subject: "s".to_string(),
            parent_id: None,
            expires_ms: 1000,
            active: true,
            max_calls: 10,
            max_bytes: max_b,
            used_calls: 0,
            used_bytes: used_b,
            rights: BTreeSet::from([("a".to_string(), Operation::Read)]),
        };
        let quota_ok = check_chain_quotas(std::slice::from_ref(&g), cost).is_ok();
        let oracle_ok = used_b.checked_add(cost).is_some_and(|sum| sum <= max_b);
        if quota_ok != oracle_ok {
            failures.push(json!({"target": "quota_overflow", "case": idx, "max_b": max_b, "used_b": used_b, "cost": cost}));
        }
        // Attempt random widening from read -> write
        let widen = validate_delegation(
            &[g],
            "s",
            &BTreeSet::from([("a".to_string(), Operation::Write)]),
            500,
            5,
            10,
        );
        if widen.is_ok() {
            failures.push(json!({"target": "delegation_widen", "case": idx}));
        }
    }

    Ok(json!({
        "status": if failures.is_empty() { "PASS" } else { "FAIL" },
        "seed": seed,
        "cases_requested": cases,
        "executed": {
            "framing": framing_cases,
            "strict_json": json_cases,
            "abi_range": abi_cases,
            "wasm_validator": wasm_cases,
            "authority": authority_cases,
        },
        "failure_count": failures.len(),
        "failures": failures,
    }))
}
