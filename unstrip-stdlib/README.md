# unstrip-stdlib

Go standard library function signatures, per Go release, for [unstrip](https://github.com/riven-labs/unstrip).
unstrip uses this crate to give a stripped Go binary's standard library functions, free functions included, the signature their Go release declares, with parameter names.
It has no dependencies and is of little use on its own.

```rust
use unstrip_stdlib::{lookup, release_for, Platform};

let release = release_for("go1.22.5").unwrap();
let platform = Platform { goos: Some("linux".into()), goarch: Some("amd64".into()), cgo: None };
let signature = lookup("os.Open", release, &platform).unwrap();
assert_eq!(signature.go_syntax(), "(name string) (*os.File, error)");
```

The table covers Go 1.15.0 to 1.26.0, one declaration set per minor release plus the patch releases up to go1.24.6, 135 releases in all.
A lookup reads the nearest release at or before the one asked for and answers only when the name is listed exactly, every platform the build could be for agrees, and every type parses.

## Credit

The table is derived from the Go API snapshots in [Ghidra](https://github.com/NationalSecurityAgency/ghidra), developed at the National Security Agency.
Thanks to the Ghidra team for collecting and publishing that data.

## Regenerating

`signatures.txt` is generated; do not edit it.
From an unstrip checkout, with a Ghidra installation:

```
cargo run -p stdlib-sigs -- /path/to/ghidra_12.2_PUBLIC
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC cargo test -p unstrip-stdlib
```

## License

Apache License, Version 2.0 only ([LICENSE-APACHE](./LICENSE-APACHE)); see [NOTICE](./NOTICE) for where the data comes from and Ghidra's notice.
unstrip itself is MIT or Apache-2.0.
