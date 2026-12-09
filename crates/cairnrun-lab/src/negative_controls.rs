use cairnrun::authority::sha256_hex;
use serde_json::json;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

struct MutantSpec {
    id: &'static str,
    requirement: &'static str,
    file: &'static str,
    replace_from: &'static str,
    replace_to: &'static str,
    test_filter: &'static str,
    expected_failure_hint: &'static str,
}

const MUTANTS: &[MutantSpec] = &[
    MutantSpec {
        id: "NC-01-ANCESTOR-REVOKE",
        requirement: "SEC-002/AC-012",
        file: "crates/cairnrun/src/store/mod.rs",
        replace_from: "if !row.4 {\n                return Err(CairnError::revoked(\"grant or ancestor has been revoked\"));",
        replace_to: "if false {\n                return Err(CairnError::revoked(\"grant or ancestor has been revoked\"));",
        test_filter: "ac012_lineage_revoke_quota",
        expected_failure_hint: "ac012_lineage_revoke_quota",
    },
    MutantSpec {
        id: "NC-02-GENERATION-FENCE",
        requirement: "FR-007/AC-007",
        file: "crates/cairnrun/src/store/mod.rs",
        replace_from: "if run_row.2 != generation {",
        replace_to: "if false { // negative control: bypass generation fence",
        test_filter: "ac007_recover_generation_authority",
        expected_failure_hint: "ac007_recover_generation_authority",
    },
    MutantSpec {
        id: "NC-03-SHARED-QUOTA",
        requirement: "FR-003/AC-003",
        file: "crates/cairnrun/src/authority/mod.rs",
        replace_from: "if next_calls > grant.max_calls || next_bytes > grant.max_bytes {",
        replace_to: "if false { // negative control: ignore aggregate quota",
        test_filter: "ac003_sibling_shared_budget_barrier",
        expected_failure_hint: "ac003_sibling_shared_budget_barrier",
    },
    MutantSpec {
        id: "NC-04-UNKNOWN-IMPORT",
        requirement: "FR-001/AC-001",
        file: "crates/cairnrun/src/abi/mod.rs",
        replace_from: "if import.module() != ABI_VERSION {",
        replace_to: "if false { // negative control: allow arbitrary import module",
        test_filter: "ac001_unknown_import_and_valid_module",
        expected_failure_hint: "ac001_unknown_import_and_valid_module",
    },
    MutantSpec {
        id: "NC-05-POINTER-BOUNDS",
        requirement: "SEC-003/AC-013",
        file: "crates/cairnrun/src/abi/mod.rs",
        replace_from: "if end_u > mem_len as u64 {",
        replace_to: "if false { // negative control: omit pointer bounds check",
        test_filter: "ac013_abi_pointer_bounds_fuzz",
        expected_failure_hint: "ac013_abi_pointer_bounds_fuzz",
    },
    MutantSpec {
        id: "NC-06-EFFECT-ATOMICITY",
        requirement: "REL-001/AC-016",
        file: "crates/cairnrun/src/store/mod.rs",
        replace_from: "if state != \"running\" || current_gen != generation {",
        replace_to: "if false { // negative control: allow stale generation completion",
        test_filter: "ac016_crash_point_matrix",
        expected_failure_hint: "ac016_crash_point_matrix",
    },
    MutantSpec {
        id: "NC-07-REPLAY-MISMATCH",
        requirement: "FR-008/AC-008",
        file: "crates/cairnrun/src/replay/mod.rs",
        replace_from: "|| entry.argument_digest != arg_digest",
        replace_to: "&& false // negative control: ignore replay argument mismatch",
        test_filter: "ac008_offline_replay_no_effects",
        expected_failure_hint: "ac008_offline_replay_no_effects",
    },
];

fn copy_dir_filtered(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {}", src.display(), e))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | ".local" | "target" | "verification" | "__pycache__"
        ) {
            continue;
        }
        let src_p = entry.path();
        let dst_p = dst.join(&name);
        let meta = fs::symlink_metadata(&src_p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_filtered(&src_p, &dst_p)?;
        } else if meta.is_file() {
            fs::copy(&src_p, &dst_p).map_err(|e| format!("copy {}: {}", src_p.display(), e))?;
        }
    }
    Ok(())
}

fn run_selected_acceptance_test(
    workspace: &Path,
    target_dir: &Path,
    test_filter: &str,
) -> Result<(bool, i32, String), String> {
    let out = Command::new("cargo")
        .args([
            "test",
            "--locked",
            "-p",
            "cairnrun",
            "--test",
            "acceptance_locked",
            test_filter,
            "--",
            "--exact",
            "--nocapture",
        ])
        .current_dir(workspace)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_BUILD_JOBS", "2")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_PROFILE_TEST_DEBUG", "0")
        .output()
        .map_err(|e| format!("failed to run cargo test in isolated copy: {}", e))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let code = out.status.code().unwrap_or(-1);
    Ok((out.status.success(), code, combined))
}

/// Executes all 7 critical negative controls in an isolated disposable copy of the workspace:
/// establishes baseline PASS -> introduces targeted defect -> verifies intended FAIL -> restores exact source -> verifies restored PASS.
/// Never mutates the delivered source tree!
pub fn run_negative_controls() -> Result<serde_json::Value, String> {
    let repo_root = env::current_dir().map_err(|e| e.to_string())?;
    let mut original_hashes = Vec::new();
    for m in MUTANTS {
        let p = repo_root.join(m.file);
        let bytes = fs::read(&p).map_err(|e| format!("read {}: {}", p.display(), e))?;
        original_hashes.push((m.file.to_string(), sha256_hex(&bytes)));
    }

    let tmp_base = repo_root.join(".local/tmp");
    fs::create_dir_all(&tmp_base).map_err(|e| e.to_string())?;
    let iso_root = tmp_base.join("nc-isolated");
    if iso_root.exists() {
        let _ = fs::remove_dir_all(&iso_root);
    }
    let iso_ws = iso_root.join("ws");
    let iso_target = repo_root.join(".local/nc-target");
    fs::create_dir_all(&iso_target).map_err(|e| e.to_string())?;

    copy_dir_filtered(&repo_root, &iso_ws)?;

    let mut records = Vec::new();
    let mut all_detected = true;

    for m in MUTANTS {
        let target_file = iso_ws.join(m.file);
        let original_text = fs::read_to_string(&target_file)
            .map_err(|e| format!("read isolated {}: {}", target_file.display(), e))?;
        let orig_sha = sha256_hex(original_text.as_bytes());
        if !original_text.contains(m.replace_from) {
            let _ = fs::remove_dir_all(&iso_root);
            let _ = fs::remove_dir_all(&iso_target);
            return Err(format!(
                "negative control {} target pattern missing in {}",
                m.id, m.file
            ));
        }

        // 1. Baseline PASS
        let (base_ok, base_rc, base_out) =
            run_selected_acceptance_test(&iso_ws, &iso_target, m.test_filter)?;
        // Verify at least 1 test actually ran (zero collected tests cannot pass!)
        let base_ran = base_out.contains("1 passed; 0 failed");

        // 2. Introduce targeted defect -> expect FAIL for the intended test
        let mutated_text = original_text.replacen(m.replace_from, m.replace_to, 1);
        let mut_sha = sha256_hex(mutated_text.as_bytes());
        fs::write(&target_file, &mutated_text).map_err(|e| e.to_string())?;
        let (mut_ok, mut_rc, mut_out) =
            run_selected_acceptance_test(&iso_ws, &iso_target, m.test_filter)?;
        let expected_fail_observed = !mut_ok && mut_out.contains(m.expected_failure_hint);

        // 3. Restore exact original source -> expect restored PASS
        fs::write(&target_file, &original_text).map_err(|e| e.to_string())?;
        let (rest_ok, rest_rc, rest_out) =
            run_selected_acceptance_test(&iso_ws, &iso_target, m.test_filter)?;
        let rest_ran = rest_out.contains("1 passed; 0 failed");

        let detected = base_ok && base_ran && expected_fail_observed && rest_ok && rest_ran;
        if !detected {
            all_detected = false;
        }
        records.push(json!({
            "id": m.id,
            "requirement": m.requirement,
            "file": m.file,
            "test_filter": m.test_filter,
            "detected": detected,
            "baseline_exit": base_rc,
            "baseline_ran_1": base_ran,
            "mutated_exit": mut_rc,
            "mutated_failed_as_intended": expected_fail_observed,
            "restored_exit": rest_rc,
            "restored_ran_1": rest_ran,
            "original_sha256": orig_sha,
            "mutant_sha256": mut_sha,
            "baseline_output_sha256": sha256_hex(base_out.as_bytes()),
            "mutated_output_sha256": sha256_hex(mut_out.as_bytes()),
            "restored_output_sha256": sha256_hex(rest_out.as_bytes()),
        }));
    }

    let _ = fs::remove_dir_all(&iso_root);
    let _ = fs::remove_dir_all(&iso_target);

    // Confirm delivered source tree files remained 100% untouched.
    let mut source_unchanged = true;
    for (file, orig_hash) in &original_hashes {
        let p = repo_root.join(file);
        let cur_bytes = fs::read(&p).map_err(|e| e.to_string())?;
        if sha256_hex(&cur_bytes) != *orig_hash {
            source_unchanged = false;
        }
    }

    let report = json!({
        "status": if all_detected && source_unchanged { "PASS" } else { "FAIL" },
        "scope": "Rust/Wasmtime product negative controls (7 targeted mutants in isolated copy)",
        "source_unchanged": source_unchanged,
        "mutants_total": records.len(),
        "mutants_killed": records.iter().filter(|r| r["detected"] == true).count(),
        "controls": records,
    });

    let ver_dir = repo_root.join("verification");
    let _ = fs::create_dir_all(&ver_dir);
    let _ = fs::write(
        ver_dir.join("product_negative_controls.json"),
        serde_json::to_vec_pretty(&report).unwrap_or_default(),
    );

    Ok(report)
}
