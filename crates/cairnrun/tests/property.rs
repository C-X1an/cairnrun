//! Independent mathematical set/integer oracle property suite (EVAL-001).
//! Zero production authority logic is copied here; this oracle checks lineage intersection,
//! aggregate ancestor budgets, revocation, and expiry using elementary sets and integers.

mod common;

use cairnrun::config::Config;
use cairnrun::error::ErrorCode;
use cairnrun::protocol::messages::EffectOp;
use cairnrun::store::Store;
use common::TempDir;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

struct XorShift(u64);
impl XorShift {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        (self.next() as usize) % max
    }
}

#[derive(Clone)]
struct OracleGrant {
    subject: String,
    parent: Option<String>,
    rights: BTreeSet<(String, &'static str)>,
    expires: i64,
    active: bool,
    max_calls: u64,
    max_bytes: u64,
    used_calls: u64,
    used_bytes: u64,
}

struct MathOracle {
    grants: HashMap<String, OracleGrant>,
    objects: HashMap<String, (Vec<u8>, bool)>,
    runs: HashMap<String, (String, i64, BTreeMap<u32, String>, i64)>, // grant_id, gen, handles, next_ord
}

impl MathOracle {
    fn new() -> Self {
        Self {
            grants: HashMap::new(),
            objects: HashMap::new(),
            runs: HashMap::new(),
        }
    }

    fn ancestors(&self, gid: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = Some(gid.to_string());
        while let Some(id) = cur {
            out.push(id.clone());
            cur = self.grants.get(&id).and_then(|g| g.parent.clone());
        }
        out
    }

    fn check_chain(&self, gid: &str, now: i64) -> Result<Vec<String>, ErrorCode> {
        let chain = self.ancestors(gid);
        if chain.len() > 8 {
            return Err(ErrorCode::Denied);
        }
        for id in &chain {
            let g = self.grants.get(id).ok_or(ErrorCode::Revoked)?;
            if !g.active {
                return Err(ErrorCode::Revoked);
            }
            if now >= g.expires {
                return Err(ErrorCode::Expired);
            }
        }
        Ok(chain)
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        &mut self,
        gid: &str,
        subj: &str,
        rights: BTreeSet<(String, &'static str)>,
        expires: i64,
        max_calls: u64,
        max_bytes: u64,
        parent: Option<&str>,
        now: i64,
    ) -> Result<(), ErrorCode> {
        if expires <= now {
            return Err(ErrorCode::Expired);
        }
        if let Some(pid) = parent {
            let chain = self.check_chain(pid, now)?;
            if chain.len() >= 8 {
                return Err(ErrorCode::Denied);
            }
            let p = &self.grants[pid];
            if p.subject != subj
                || expires > p.expires
                || max_calls > p.max_calls
                || max_bytes > p.max_bytes
            {
                return Err(ErrorCode::Denied);
            }
            for aid in &chain {
                if !rights.is_subset(&self.grants[aid].rights) {
                    return Err(ErrorCode::Denied);
                }
            }
        }
        self.grants.insert(
            gid.to_string(),
            OracleGrant {
                subject: subj.to_string(),
                parent: parent.map(str::to_string),
                rights,
                expires,
                active: true,
                max_calls,
                max_bytes,
                used_calls: 0,
                used_bytes: 0,
            },
        );
        Ok(())
    }

    fn call(
        &mut self,
        run: &str,
        op: EffectOp,
        handle: u32,
        payload: &[u8],
        now: i64,
    ) -> Result<usize, ErrorCode> {
        let (gid, _gen, handles, next_ord) = self.runs[run].clone();
        let chain = self.check_chain(&gid, now)?;
        let oid = handles.get(&handle).ok_or(ErrorCode::Denied)?.clone();
        let req_op = if matches!(op, EffectOp::InputRead | EffectOp::ObjectRead) {
            "read"
        } else {
            "write"
        };
        for aid in &chain {
            if !self.grants[aid].rights.contains(&(oid.clone(), req_op)) {
                return Err(ErrorCode::Denied);
            }
        }
        let (data, mutable) = self.objects[&oid].clone();
        let cost = if req_op == "read" {
            data.len() as u64
        } else {
            if !mutable {
                return Err(ErrorCode::Denied);
            }
            payload.len() as u64
        };
        for aid in &chain {
            let g = &self.grants[aid];
            if g.used_calls + 1 > g.max_calls || g.used_bytes + cost > g.max_bytes {
                return Err(ErrorCode::Limit);
            }
        }
        if req_op == "write" {
            self.objects.get_mut(&oid).unwrap().0 = payload.to_vec();
        }
        for aid in &chain {
            let g = self.grants.get_mut(aid).unwrap();
            g.used_calls += 1;
            g.used_bytes += cost;
        }
        self.runs.get_mut(run).unwrap().3 = next_ord + 1;
        Ok(cost as usize)
    }
}

#[test]
fn seeded_authority_lineage_and_quota_matches_independent_math_oracle() {
    let tmp = TempDir::new("prop-oracle");
    let clock_val = Arc::new(AtomicI64::new(10_000));
    let clock_fn = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(Ordering::SeqCst))
    };
    let mut store = Store::open(&tmp.path().join("state.db"), Some(clock_fn)).unwrap();
    let mut oracle = MathOracle::new();

    // Seed 4 objects: 2 immutable, 2 mutable
    let objs = [
        ("o0", b"hello".as_slice(), false),
        ("o1", b"world123".as_slice(), false),
        ("o2", b"".as_slice(), true),
        ("o3", b"".as_slice(), true),
    ];
    for &(id, data, mutable) in &objs {
        store.register_object(id, data, mutable).unwrap();
        oracle
            .objects
            .insert(id.to_string(), (data.to_vec(), mutable));
    }
    store
        .register_module(&"e".repeat(64), 8, "cairnrun_v1", &[])
        .unwrap();

    let mut rng = XorShift::new(20261208);
    let mut grant_ids: Vec<String> = Vec::new();
    let mut run_ids: Vec<String> = Vec::new();

    // Root grant with broad rights over o0, o2, o3 (NOT o1)
    let root_rights_map = BTreeMap::from([
        ("o0".to_string(), vec!["read".to_string()]),
        (
            "o2".to_string(),
            vec!["read".to_string(), "write".to_string()],
        ),
        (
            "o3".to_string(),
            vec!["read".to_string(), "write".to_string()],
        ),
    ]);
    let root_rights_set = BTreeSet::from([
        ("o0".to_string(), "read"),
        ("o2".to_string(), "read"),
        ("o2".to_string(), "write"),
        ("o3".to_string(), "read"),
        ("o3".to_string(), "write"),
    ]);
    let now = clock_val.load(Ordering::SeqCst);
    store
        .issue_grant("g0", "owner", &root_rights_map, 20_000, 60, 1500, None)
        .unwrap();
    oracle
        .issue("g0", "owner", root_rights_set, 20_000, 60, 1500, None, now)
        .unwrap();
    grant_ids.push("g0".to_string());

    let all_possible = [
        ("o0", "read"),
        ("o0", "write"),
        ("o1", "read"),
        ("o2", "read"),
        ("o2", "write"),
        ("o3", "read"),
        ("o3", "write"),
    ];

    for step in 0..400 {
        let now = clock_val.load(Ordering::SeqCst);
        let action = rng.range(10);

        if action < 4 {
            // Attempt delegated grant issuance (mix of valid narrowings & invalid widenings/depth>8)
            let parent = grant_ids[rng.range(grant_ids.len())].clone();
            let gid = format!("g_{}", step + 1);
            let mut set = BTreeSet::new();
            let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let count = 1 + rng.range(4);
            for _ in 0..count {
                let (o, op) = all_possible[rng.range(all_possible.len())];
                if set.insert((o.to_string(), op)) {
                    map.entry(o.to_string()).or_default().push(op.to_string());
                }
            }
            let subj = if rng.range(8) == 0 { "other" } else { "owner" };
            let exp = 11_000 + (rng.range(12_000) as i64);
            let mc = 1 + (rng.range(70) as u64);
            let mb = 10 + (rng.range(1800) as u64);

            let o_res = oracle.issue(&gid, subj, set, exp, mc, mb, Some(&parent), now);
            let s_res = store.issue_grant(&gid, subj, &map, exp, mc, mb, Some(&parent));
            assert_eq!(
                s_res.as_ref().map(|_| ()).map_err(|e| e.code),
                o_res,
                "step {}: issue_grant mismatch vs oracle",
                step
            );
            if s_res.is_ok() {
                grant_ids.push(gid);
            }
        } else if action < 6 {
            // Start a run on a random grant if not already started
            let gid = grant_ids[rng.range(grant_ids.len())].clone();
            let rid = format!("r_{}", step);
            let handles = BTreeMap::from([
                (0u32, "o0".to_string()),
                (1u32, "o2".to_string()),
                (2u32, "o3".to_string()),
                (3u32, "o1".to_string()),
            ]);
            let o_ok = oracle.check_chain(&gid, now).is_ok();
            let s_res = store.submit_run(
                &rid,
                &"e".repeat(64),
                "o0",
                &gid,
                &handles,
                None,
                10000,
                2000,
                65536,
                &rid,
                "fp",
                &Config::default(),
            );
            assert_eq!(s_res.is_ok(), o_ok, "step {}: submit_run mismatch", step);
            if s_res.is_ok() {
                let spec = store.start_queued_run(&rid).unwrap();
                oracle
                    .runs
                    .insert(rid.clone(), (gid, spec.generation, handles, 0));
                run_ids.push(rid);
            }
        } else if action < 9 && !run_ids.is_empty() {
            // Execute random read/write effect on an existing run
            let rid = run_ids[rng.range(run_ids.len())].clone();
            let (_gid, generation, _handles, next_ord) = oracle.runs[&rid].clone();
            let op = match rng.range(3) {
                0 => EffectOp::InputRead,
                1 => EffectOp::ObjectRead,
                _ => EffectOp::ObjectWrite,
            };
            let handle = if op == EffectOp::InputRead {
                0
            } else {
                rng.range(4) as u32
            };
            let payload_len = if op == EffectOp::ObjectWrite {
                1 + rng.range(48)
            } else {
                0
            };
            let payload = vec![b'z'; payload_len];
            let req_len = if op == EffectOp::ObjectWrite {
                payload_len as u64
            } else {
                1024
            };
            let o_res = oracle.call(&rid, op, handle, &payload, now);
            let s_res = store.execute_effect(
                &rid, generation, next_ord, op, handle, 0, req_len, &payload, None,
            );
            assert_eq!(
                s_res
                    .as_ref()
                    .map(|r| r.byte_count as usize)
                    .map_err(|e| e.code),
                o_res,
                "step {}: execute_effect mismatch vs oracle (run={} op={:?} handle={})",
                step,
                rid,
                op,
                handle
            );
        } else {
            // Advance clock or revoke a non-root grant (and near end revoke random grant)
            if rng.range(3) == 0 && grant_ids.len() > 2 {
                let idx = 1 + rng.range(grant_ids.len() - 1);
                let gid = grant_ids[idx].clone();
                store.revoke_grant(&gid).unwrap();
                oracle.grants.get_mut(&gid).unwrap().active = false;
            } else {
                clock_val.fetch_add(25, Ordering::SeqCst);
            }
        }

        // Verify exact usage invariant on EVERY grant at EVERY step!
        for gid in &grant_ids {
            let (sc, sb) = store.get_grant_usage(gid).unwrap();
            let og = &oracle.grants[gid];
            assert_eq!(
                (sc, sb),
                (og.used_calls, og.used_bytes),
                "step {}: quota drift on {}",
                step,
                gid
            );
            assert!(sc <= og.max_calls && sb <= og.max_bytes);
        }
    }
}
