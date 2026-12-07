use vectocheck_validator::{verify_air_source, MAX_SOURCE_BYTES};
use std::env;
use std::fs;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: vectocheck-check <file.air>");
        process::exit(2);
    }
    let path = &args[1];

    // Guard against symlink escapes, FIFOs (/dev/zero), and oversized DoS files prior to reading
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("IO Error inspecting '{}': {}", path, e);
            process::exit(2);
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        eprintln!("Security Error: '{}' must be a regular non-symlink file", path);
        process::exit(2);
    }
    if meta.len() > MAX_SOURCE_BYTES as u64 {
        eprintln!("REJECTED [E_SOURCE_TOO_LARGE]: '{}' exceeds {} bytes", path, MAX_SOURCE_BYTES);
        process::exit(1);
    }

    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("IO Error reading '{}': {}", path, e);
            process::exit(2);
        }
    };

    match verify_air_source(&src) {
        Ok(report) => {
            println!(
                "VERIFIED: module '{}' v{} | {} caps | {} DAG functions {:?}",
                report.module_name,
                report.version,
                report.capabilities.len(),
                report.functions.len(),
                report.topological_order
            );
        }
        Err(err) => {
            // The first token after REJECTED is the stable error code; the differential
            // fuzzer compares it with the Python verifier's code.
            eprintln!("REJECTED {}", err);
            process::exit(1);
        }
    }
}
