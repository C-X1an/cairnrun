mod benchmark;
mod fuzz;
mod negative_controls;

use std::env;
use std::path::PathBuf;

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        eprintln!("usage: cairnrun-lab <fuzz|negative-controls|benchmark>");
        std::process::exit(2);
    };
    let rest = &args[2..];
    let result = match cmd {
        "fuzz" => {
            let seed = flag_value(rest, "--seed")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(20261208);
            let cases = flag_value(rest, "--cases")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(2000);
            fuzz::run_fuzz(seed, cases)
        }
        "negative-controls" => negative_controls::run_negative_controls(),
        "benchmark" => {
            let cfg_path = flag_value(rest, "--config")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("benchmarks/smoke.json"));
            let out_dir = flag_value(rest, "--out")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".local/benchmark-smoke"));
            benchmark::run_benchmarks(&cfg_path, &out_dir)
        }
        other => Err(format!("unknown cairnrun-lab subcommand: {}", other)),
    };

    match result {
        Ok(summary) => {
            if let Ok(pretty) = serde_json::to_string_pretty(&summary) {
                println!("{}", pretty);
            }
            if summary.get("status").and_then(|v| v.as_str()) == Some("FAIL") {
                std::process::exit(1);
            }
        }
        Err(msg) => {
            eprintln!("cairnrun-lab error: {}", msg);
            std::process::exit(1);
        }
    }
}
