# Contributing to unstrip

Thanks for the interest.

## Before you start

For anything beyond a typo or a one-line fix, open an issue first. It saves time on both sides if we agree on the approach before code is written.

## Reporting bugs

Open a GitHub issue with:

1. `unstrip --version`.
2. Host platform.
3. `unstrip <bin> --info` output for the target binary (or as much of it as you can share).
4. The exact command you ran and the output you got.
5. What you expected instead.

A minimal Go reproducer (`main.go` plus the build command) is the best attachment when the original binary cannot be shared.

## Reporting vulnerabilities

Do not open a public issue. See [SECURITY.md](./SECURITY.md).

## Development setup

```
git clone https://github.com/riven-labs/unstrip
cd unstrip
cargo build
cargo test
```

Integration tests need fixtures built from a local Go toolchain:

```
cd testdata && ./build-fixtures.sh && cd ..
cargo test
```

Requirements: Rust 1.85 or newer, Go 1.18 or newer on `$PATH` for the integration fixtures.

## Refreshing the standard library signatures

`unstrip-stdlib/signatures.txt` is generated; do not edit it by hand. It lives in its own crate, `unstrip-stdlib`, under the Apache License 2.0 only, because it is derived from Ghidra's data; unstrip uses it through the default `stdlib-signatures` feature. To rebuild it from a newer Ghidra (its Go API snapshots in `Ghidra/Features/Base/data/typeinfo/golang/`):

```
cargo run -p stdlib-sigs -- /path/to/ghidra_12.2_PUBLIC
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC cargo test -p unstrip-stdlib
```

The generator lives in `tools/stdlib-sigs` and is not published. The test checks that the table is the generator's output for the Ghidra installation in `GHIDRA_INSTALL_DIR`; without it, it checks the table against the digest in its header. Update the release range in the READMEs and `unstrip-stdlib/NOTICE` when the Ghidra version changes. unstrip and unstrip-stdlib share a version; the release workflow publishes unstrip-stdlib first. Run `cargo test -p unstrip --no-default-features` too: unstrip must build without the table.

## Before you open a PR

Run the same checks CI runs:

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build --all-targets
cargo test --all
```

If any fails locally, it will fail in CI.

## Pull request conventions

- One logical change per PR.
- Title in imperative mood with a `fix:` / `feat:` / `docs:` / `chore:` / `refactor:` / `test:` / `perf:` prefix.
- PR body explains why the change is needed and why this approach.
- New behavior has tests. Bug fixes have a regression test.
- Update [CHANGELOG.md](./CHANGELOG.md) under `## Unreleased`.
- Match the existing voice in any text changes: short, concrete, builder-to-builder.

## License

By contributing, you agree your contribution is licensed under the [MIT License](./LICENSE).
