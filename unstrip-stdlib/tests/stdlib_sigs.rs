//! The standard library signature table in `signatures.txt` is
//! what `tools/stdlib-sigs` generates. The full check needs a Ghidra
//! installation (`GHIDRA_INSTALL_DIR`); without one, the table's body is
//! checked against the digest the generator recorded in its header.

use std::path::Path;

const SHIPPED: &str = include_str!("../signatures.txt");

#[test]
fn the_table_body_matches_its_recorded_digest() {
    assert!(
        stdlib_sigs::body_digest_matches(SHIPPED),
        "signatures.txt was edited by hand; rerun tools/stdlib-sigs"
    );
}

#[test]
fn the_shipped_table_is_the_generator_output() {
    let Some(install) = std::env::var_os("GHIDRA_INSTALL_DIR") else {
        eprintln!("GHIDRA_INSTALL_DIR is not set; the table was checked against its digest only");
        return;
    };
    let inputs = stdlib_sigs::inputs(Path::new(&install)).expect("the Ghidra inputs are found");
    let generated = stdlib_sigs::generate(&inputs).expect("the generator reads the inputs");
    // A Windows checkout may carry the file with CRLF line ends.
    let shipped = SHIPPED.replace("\r\n", "\n");
    assert!(
        generated == shipped,
        "signatures.txt differs from the generator output for {}; rerun \
         `cargo run -p stdlib-sigs -- <ghidra-install-dir>`",
        Path::new(&install).display()
    );
}
