#![forbid(unsafe_code)]

use crate::config::{MAX_GRANT_DEPTH, MAX_OBJECT_BYTES};
use crate::error::{CairnError, Result};
use crate::protocol::messages::EffectOp;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    Read,
    Write,
}

impl Operation {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            _ => Err(CairnError::invalid("unsupported grant operation")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Validate opaque identifiers: ASCII `[A-Za-z0-9_-]{1,64}` (API_SPEC.md).
pub fn validate_id(value: &str) -> Result<&str> {
    if value.is_empty() || value.len() > 64 {
        return Err(CairnError::invalid(
            "identifier must be 1..=64 ASCII characters",
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CairnError::invalid(
            "identifier contains invalid characters",
        ));
    }
    Ok(value)
}

/// Validate lowercase 64-character hex SHA-256 digest.
pub fn validate_sha256_hex(value: &str) -> Result<&str> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CairnError::invalid("invalid lowercase SHA-256 hex digest"));
    }
    Ok(value)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return Err(CairnError::invalid("hex payload must have even length"));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CairnError::invalid("invalid hex digit")),
    }
}

/// Deterministic length-prefixed encoding for argument digest (API_SPEC.md):
/// avoids any dependence on JSON key ordering.
pub fn compute_argument_digest(
    op: EffectOp,
    handle: u32,
    offset: u64,
    length: u64,
    payload: &[u8],
) -> Result<String> {
    if payload.len() > MAX_OBJECT_BYTES {
        return Err(CairnError::invalid("payload exceeds maximum object size"));
    }
    let op_bytes = op.as_str().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update((op_bytes.len() as u32).to_be_bytes());
    hasher.update(op_bytes);
    hasher.update((handle as u64).to_be_bytes());
    hasher.update(offset.to_be_bytes());
    hasher.update(length.to_be_bytes());
    hasher.update((payload.len() as u32).to_be_bytes());
    hasher.update(payload);
    Ok(hex_encode(&hasher.finalize()))
}

/// Deterministic hash-chain link for the call journal & exported transcript (SEC-005).
/// Binds `response_sha256` (rather than raw bytes) plus operation/object/status so BOTH
/// `replayable` AND `redacted` bundles verify every chain link cryptographically against `trusted_head`.
#[allow(clippy::too_many_arguments)]
pub fn compute_event_hash(
    previous_hash: &str,
    run_id: &str,
    ordinal: i64,
    operation: &str,
    object_id: &str,
    status: &str,
    argument_digest: &str,
    response_sha256: &str,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        previous_hash.as_bytes(),
        run_id.as_bytes(),
        operation.as_bytes(),
        object_id.as_bytes(),
        status.as_bytes(),
        argument_digest.as_bytes(),
        response_sha256.as_bytes(),
    ] {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field);
    }
    hasher.update(ordinal.to_be_bytes());
    hex_encode(&hasher.finalize())
}

/// Deterministic canonical request digest for `run.submit` idempotency binding.
#[allow(clippy::too_many_arguments)]
pub fn compute_submit_request_digest(
    module_digest: &str,
    input_object_id: &str,
    grant_id: &str,
    handles: &BTreeMap<u32, String>,
    output_handle: Option<u32>,
    fuel: u64,
    wall_timeout_ms: u64,
    memory_bytes: usize,
) -> String {
    let mut hasher = Sha256::new();
    for s in [module_digest, input_object_id, grant_id] {
        hasher.update((s.len() as u32).to_be_bytes());
        hasher.update(s.as_bytes());
    }
    hasher.update((handles.len() as u32).to_be_bytes());
    for (h, oid) in handles {
        hasher.update(h.to_be_bytes());
        hasher.update((oid.len() as u32).to_be_bytes());
        hasher.update(oid.as_bytes());
    }
    match output_handle {
        Some(h) => {
            hasher.update([1u8]);
            hasher.update(h.to_be_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.update(fuel.to_be_bytes());
    hasher.update(wall_timeout_ms.to_be_bytes());
    hasher.update((memory_bytes as u64).to_be_bytes());
    hex_encode(&hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    pub id: String,
    pub subject: String,
    pub parent_id: Option<String>,
    pub expires_ms: i64,
    pub active: bool,
    pub max_calls: u64,
    pub max_bytes: u64,
    pub used_calls: u64,
    pub used_bytes: u64,
    pub rights: BTreeSet<(String, Operation)>,
}

/// Parse and validate requested object->operations map into a normalized set.
pub fn normalize_rights(
    raw: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeSet<(String, Operation)>> {
    if raw.is_empty() {
        return Err(CairnError::invalid(
            "grant must specify at least one object right",
        ));
    }
    let mut normalized = BTreeSet::new();
    for (oid, ops) in raw {
        validate_id(oid)?;
        if ops.is_empty() {
            return Err(CairnError::invalid(
                "object operation list must not be empty",
            ));
        }
        for op_str in ops {
            let op = Operation::parse(op_str)?;
            normalized.insert((oid.clone(), op));
        }
    }
    Ok(normalized)
}

/// Validate issuing a child grant relative to its already-validated active ancestor chain.
/// `parent_chain[0]` is the immediate parent; `parent_chain.len()` is parent depth (1..=8).
pub fn validate_delegation(
    parent_chain: &[GrantRecord],
    child_subject: &str,
    child_rights: &BTreeSet<(String, Operation)>,
    child_expires_ms: i64,
    child_max_calls: u64,
    child_max_bytes: u64,
) -> Result<()> {
    if parent_chain.is_empty() || parent_chain.len() >= MAX_GRANT_DEPTH {
        return Err(CairnError::denied("grant delegation depth limit exceeded"));
    }
    let parent = &parent_chain[0];
    if parent.subject != child_subject {
        return Err(CairnError::denied(
            "child grant subject must match parent subject",
        ));
    }
    if child_expires_ms > parent.expires_ms {
        return Err(CairnError::denied(
            "child grant cannot extend parent expiry",
        ));
    }
    if child_max_calls > parent.max_calls || child_max_bytes > parent.max_bytes {
        return Err(CairnError::denied(
            "child grant cannot exceed parent quotas",
        ));
    }
    // Every requested right must be authorized by EVERY ancestor in the chain (intersection).
    for ancestor in parent_chain {
        if !child_rights.is_subset(&ancestor.rights) {
            return Err(CairnError::denied(
                "child grant cannot widen ancestor rights",
            ));
        }
    }
    Ok(())
}

/// Verify an entire loaded ancestor chain is active, unexpired, single-subject, depth<=8,
/// and grants `(object_id, op)` at every ancestor.
pub fn check_chain_authority(
    chain: &[GrantRecord],
    now_ms: i64,
    object_id: &str,
    op: Operation,
) -> Result<()> {
    if chain.is_empty() || chain.len() > MAX_GRANT_DEPTH {
        return Err(CairnError::denied("invalid grant lineage depth"));
    }
    let subject = &chain[0].subject;
    let key = (object_id.to_string(), op);
    for grant in chain {
        if grant.subject != *subject {
            return Err(CairnError::denied("subject mismatch in grant lineage"));
        }
        if !grant.active {
            return Err(CairnError::revoked("grant or ancestor has been revoked"));
        }
        if now_ms >= grant.expires_ms {
            return Err(CairnError::expired("grant or ancestor has expired"));
        }
        if !grant.rights.contains(&key) {
            return Err(CairnError::denied(
                "object operation not permitted by grant lineage",
            ));
        }
    }
    Ok(())
}

/// Checked nonnegative arithmetic verifying every ancestor in the chain can absorb
/// `+1` call and `+byte_cost` bytes without exceeding `max_calls` or `max_bytes`.
pub fn check_chain_quotas(chain: &[GrantRecord], byte_cost: u64) -> Result<()> {
    for grant in chain {
        let next_calls = grant
            .used_calls
            .checked_add(1)
            .ok_or_else(|| CairnError::limit("call quota counter overflow"))?;
        let next_bytes = grant
            .used_bytes
            .checked_add(byte_cost)
            .ok_or_else(|| CairnError::limit("byte quota counter overflow"))?;
        if next_calls > grant.max_calls || next_bytes > grant.max_bytes {
            return Err(CairnError::limit("lineage call or byte quota exceeded"));
        }
    }
    Ok(())
}
