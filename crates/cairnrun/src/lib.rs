pub mod abi;
pub mod authority;
pub mod cli;
pub mod config;
pub mod error;
pub mod lifecycle;
pub mod protocol;
pub mod replay;
pub mod store;
pub mod supervisor;
pub mod worker;

#[cfg(test)]
mod unit_tests {
    use crate::abi::{validate_guest_range, validate_wasm_header};
    use crate::authority::{
        GrantRecord, Operation, check_chain_authority, check_chain_quotas, compute_argument_digest,
        compute_event_hash, validate_delegation, validate_id,
    };
    use crate::config::Config;
    use crate::error::ErrorCode;
    use crate::protocol::framing::{read_frame, write_frame};
    use crate::protocol::messages::{ControlRequest, EffectOp};
    use crate::protocol::strict_json::from_strict_json_slice;
    use std::collections::BTreeSet;
    use std::io::Cursor;

    #[test]
    fn error_code_abi_mapping_roundtrips() {
        let all = [
            ErrorCode::Invalid,
            ErrorCode::UnsupportedVersion,
            ErrorCode::NotFound,
            ErrorCode::Denied,
            ErrorCode::Expired,
            ErrorCode::Revoked,
            ErrorCode::Limit,
            ErrorCode::Overloaded,
            ErrorCode::Conflict,
            ErrorCode::ReplayMismatch,
            ErrorCode::StaleGeneration,
            ErrorCode::Deadline,
            ErrorCode::Storage,
            ErrorCode::Internal,
        ];
        for (idx, code) in all.iter().enumerate() {
            assert_eq!(code.abi_number(), (idx + 1) as i32);
            assert_eq!(
                ErrorCode::from_abi_return_code(code.abi_return_code()),
                Some(*code)
            );
        }
    }

    #[test]
    fn config_default_toml_parses_and_rejects_unknown_keys() {
        let toml_src = include_str!("../../../config/default.toml");
        let cfg = Config::from_toml_str(toml_src).expect("default.toml must parse");
        assert_eq!(cfg.active_workers, 8);
        assert_eq!(cfg.queued_runs, 32);
        let bad = format!("{}\nextra_key = 1\n", toml_src);
        assert_eq!(
            Config::from_toml_str(&bad).unwrap_err().code,
            ErrorCode::Invalid
        );
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_including_escaped_duplicates() {
        let dup = br#"{"v":1,"v":2,"id":"a","method":"health","params":{}}"#;
        assert_eq!(
            from_strict_json_slice::<ControlRequest>(dup)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        let escaped_dup = br#"{"v":1,"\u0076":1,"id":"a","method":"health","params":{}}"#;
        assert_eq!(
            from_strict_json_slice::<ControlRequest>(escaped_dup)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        let nested_dup = br#"{"v":1,"id":"a","method":"health","params":{"k":1,"k":2}}"#;
        assert_eq!(
            from_strict_json_slice::<ControlRequest>(nested_dup)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        let unknown_field = br#"{"v":1,"id":"a","method":"health","params":{},"evil":true}"#;
        assert_eq!(
            from_strict_json_slice::<ControlRequest>(unknown_field)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        let ok = br#"{"v":1,"id":"a","method":"health","params":{}}"#;
        assert!(from_strict_json_slice::<ControlRequest>(ok).is_ok());
    }

    #[test]
    fn framing_rejects_oversized_before_allocation_and_empty() {
        let oversized = [0x01u8, 0x00, 0x00, 0x01]; // 16 MiB + 1, no body bytes needed!
        let mut cursor = Cursor::new(&oversized[..]);
        assert_eq!(
            read_frame(&mut cursor, 1_048_576).unwrap_err().code,
            ErrorCode::Limit
        );

        let empty = [0u8; 4];
        let mut cursor = Cursor::new(&empty[..]);
        assert_eq!(
            read_frame(&mut cursor, 1_048_576).unwrap_err().code,
            ErrorCode::Invalid
        );

        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello", 1024).unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_frame(&mut cursor, 1024).unwrap().unwrap(), b"hello");
    }

    #[test]
    fn guest_range_checks_negative_and_overflow_bounds() {
        assert_eq!(
            validate_guest_range(-1, 4, 65536, 1024).unwrap_err().code,
            ErrorCode::Invalid
        );
        assert_eq!(
            validate_guest_range(0, -1, 65536, 1024).unwrap_err().code,
            ErrorCode::Invalid
        );
        assert_eq!(
            validate_guest_range(i32::MAX, 10, 65536, 1024)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        assert_eq!(
            validate_guest_range(65530, 16, 65536, 1024)
                .unwrap_err()
                .code,
            ErrorCode::Invalid
        );
        assert_eq!(validate_guest_range(0, 64, 65536, 1024).unwrap(), 0..64);
    }

    #[test]
    fn wasm_header_rejects_precompiled_elf_artifacts() {
        let elf = b"\x7fELF\x02\x01\x01\x00precompiled-cwasm";
        assert_eq!(
            validate_wasm_header(elf, 1_000_000).unwrap_err().code,
            ErrorCode::Invalid
        );
        assert!(validate_wasm_header(b"\0asm\x01\x00\x00\x00", 1_000_000).is_ok());
    }

    #[test]
    fn authority_attenuation_and_quotas_checked() {
        assert!(validate_id("valid_ID-01").is_ok());
        assert!(validate_id("../escape").is_err());
        assert!(validate_id("").is_err());

        let mut parent_rights = BTreeSet::new();
        parent_rights.insert(("obj_a".to_string(), Operation::Read));
        let parent = GrantRecord {
            id: "root".to_string(),
            subject: "alice".to_string(),
            parent_id: None,
            expires_ms: 1_000,
            active: true,
            max_calls: 10,
            max_bytes: 100,
            used_calls: 9,
            used_bytes: 95,
            rights: parent_rights.clone(),
        };
        // Reject write escalation
        let mut bad_rights = BTreeSet::new();
        bad_rights.insert(("obj_a".to_string(), Operation::Write));
        assert_eq!(
            validate_delegation(
                std::slice::from_ref(&parent),
                "alice",
                &bad_rights,
                900,
                5,
                50
            )
            .unwrap_err()
            .code,
            ErrorCode::Denied
        );
        // Accept narrower child
        assert!(
            validate_delegation(
                std::slice::from_ref(&parent),
                "alice",
                &parent_rights,
                900,
                5,
                50
            )
            .is_ok()
        );
        // Check quota overflow/exhaustion
        assert!(check_chain_quotas(std::slice::from_ref(&parent), 5).is_ok());
        assert_eq!(
            check_chain_quotas(std::slice::from_ref(&parent), 6)
                .unwrap_err()
                .code,
            ErrorCode::Limit
        );
        assert_eq!(
            check_chain_authority(
                std::slice::from_ref(&parent),
                1_000,
                "obj_a",
                Operation::Read
            )
            .unwrap_err()
            .code,
            ErrorCode::Expired
        );
        assert!(check_chain_authority(&[parent], 999, "obj_a", Operation::Read).is_ok());

        let d1 = compute_argument_digest(EffectOp::InputRead, 0, 0, 5, b"").unwrap();
        let d2 = compute_argument_digest(EffectOp::InputRead, 0, 0, 6, b"").unwrap();
        assert_ne!(d1, d2);
        let rsha = crate::authority::sha256_hex(b"hello");
        let h = compute_event_hash(
            &"0".repeat(64),
            "r1",
            0,
            "input_read",
            "inp",
            "committed",
            &d1,
            &rsha,
        );
        let h_alt_op = compute_event_hash(
            &"0".repeat(64),
            "r1",
            0,
            "object_read",
            "inp",
            "committed",
            &d1,
            &rsha,
        );
        let h_alt_obj = compute_event_hash(
            &"0".repeat(64),
            "r1",
            0,
            "input_read",
            "other",
            "committed",
            &d1,
            &rsha,
        );
        assert_eq!(h.len(), 64);
        assert_ne!(h, h_alt_op);
        assert_ne!(h, h_alt_obj);
    }
}
