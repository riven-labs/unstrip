//! `cargo run -p stdlib-sigs -- <ghidra-install-dir>` rewrites
//! `unstrip-stdlib/signatures.txt` from the Ghidra installation's Go API
//! snapshots. Without an argument it reads `GHIDRA_INSTALL_DIR`.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let install = match std::env::args_os().nth(1) {
        Some(dir) => PathBuf::from(dir),
        None => match std::env::var_os("GHIDRA_INSTALL_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => {
                eprintln!("usage: stdlib-sigs <ghidra-install-dir> (or set GHIDRA_INSTALL_DIR)");
                return ExitCode::from(2);
            }
        },
    };
    let table =
        match stdlib_sigs::inputs(&install).and_then(|inputs| stdlib_sigs::generate(&inputs)) {
            Ok(table) => table,
            Err(e) => {
                eprintln!("stdlib-sigs: {}: {e}", install.display());
                return ExitCode::FAILURE;
            }
        };
    let output = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(stdlib_sigs::OUTPUT);
    if let Err(e) = std::fs::write(&output, table.as_bytes()) {
        eprintln!("stdlib-sigs: {}: {e}", output.display());
        return ExitCode::FAILURE;
    }
    println!("wrote {} ({} bytes)", stdlib_sigs::OUTPUT, table.len());
    ExitCode::SUCCESS
}
