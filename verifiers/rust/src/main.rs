use vectocheck_validator::{
    verify_air_source, verify_policy, PolicyEligibility, PolicyVerdict, MAX_SOURCE_BYTES,
};
use std::env;
use std::fs;
use std::process;

const DEFAULT_POLICY_BUDGET: usize = 100_000;

fn read_regular_source(path: &str, prove_mode: bool) -> String {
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
        if prove_mode {
            println!("verdict=Inconclusive");
            println!("eligibility=unknown");
            println!("activation_eligible=false");
            println!("reason_code=BUDGET_EXHAUSTED");
            process::exit(2);
        }
        eprintln!("REJECTED [E_SOURCE_TOO_LARGE]: '{}' exceeds {} bytes", path, MAX_SOURCE_BYTES);
        process::exit(1);
    }

    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("IO Error reading '{}': {}", path, e);
            process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 4 && args[1] == "--prove" {
        let path = &args[2];
        let entry = &args[3];
        let src = read_regular_source(path, true);
        let report = verify_policy(&src, entry, DEFAULT_POLICY_BUDGET);
        let verdict = match report.verdict {
            PolicyVerdict::Verified => "Verified",
            PolicyVerdict::Refuted => "Refuted",
            PolicyVerdict::Inconclusive => "Inconclusive",
        };
        let eligibility = match report.eligibility {
            PolicyEligibility::Witnessed => "witnessed",
            PolicyEligibility::ProvedEmpty => "proved_empty",
            PolicyEligibility::Unknown => "unknown",
        };
        println!("verdict={verdict}");
        println!("eligibility={eligibility}");
        println!("activation_eligible={}", report.activation_eligible);
        println!("reason_code={}", report.reason_code);
        if let Some(clause) = report.failed_clause {
            println!("failed_clause={clause}");
        }
        if let Some(witness) = report.witness_json {
            println!("witness={witness}");
        }
        let code = match report.verdict {
            PolicyVerdict::Verified => 0,
            PolicyVerdict::Refuted => 1,
            PolicyVerdict::Inconclusive => 2,
        };
        process::exit(code);
    }

    if args.len() != 2 {
        eprintln!("Usage: vectocheck-check <file.air>");
        eprintln!("       vectocheck-check --prove <file.air> <entry>");
        process::exit(2);
    }
    let src = read_regular_source(&args[1], false);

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
