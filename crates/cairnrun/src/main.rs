fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = cairnrun::cli::run_cli(args);
    std::process::exit(code);
}
