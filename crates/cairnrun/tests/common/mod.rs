#![allow(dead_code)]

use cairnrun::config::Config;
use cairnrun::store::ClockFn;
use cairnrun::supervisor::{ControlClient, Supervisor};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(_prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cr{}-{}", std::process::id(), id));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn cairnrun_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cairnrun"))
}

pub struct TestHarness {
    // Declare `sup` BEFORE `tmp` so Rust drops Supervisor cleanly before TempDir deletes data_root.
    pub sup: Supervisor,
    pub tmp: TempDir,
}

impl TestHarness {
    pub fn start(prefix: &str) -> Self {
        Self::start_with(prefix, Config::default(), None)
    }

    pub fn start_with(prefix: &str, cfg: Config, clock: Option<ClockFn>) -> Self {
        let tmp = TempDir::new(prefix);
        let data_root = tmp.path().join("s");
        let sup = Supervisor::start(data_root, None, cfg, Some(cairnrun_bin()), clock)
            .expect("start test supervisor");
        Self { sup, tmp }
    }

    pub fn client(&self) -> ControlClient {
        ControlClient::new(self.sup.data_root(), None)
    }

    pub fn data_root(&self) -> PathBuf {
        self.sup.data_root().to_path_buf()
    }
}

pub fn assemble_wat(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid WAT fixture")
}
