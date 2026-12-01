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

## Capability rules

The rules `--caps` runs are data files under `rules/`. [rules/CONTRIBUTING.md](./rules/CONTRIBUTING.md) says how to write one, build its fixture and record its facts; `cargo test --test rules` checks them.

## Refreshing the standard library signatures

`unstrip-stdlib/signatures.txt` is generated; do not edit it by hand. It lives in its own crate, `unstrip-stdlib`, under the Apache License 2.0 only, because it is derived from Ghidra's data; unstrip uses it through the default `stdlib-signatures` feature. To rebuild it from a newer Ghidra (its Go API snapshots in `Ghidra/Features/Base/data/typeinfo/golang/`):

```
cargo run -p stdlib-sigs -- /path/to/ghidra_12.2_PUBLIC
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC cargo test -p unstrip-stdlib
```

The generator lives in `tools/stdlib-sigs` and is not published. The test checks that the table is the generator's output for the Ghidra installation in `GHIDRA_INSTALL_DIR`; without it, it checks the table against the digest in its header. Update the release range in the READMEs and `unstrip-stdlib/NOTICE` when the Ghidra version changes. unstrip and unstrip-stdlib share a version; the release workflow publishes unstrip-stdlib first. Run `cargo test -p unstrip --no-default-features` too: unstrip must build without the table.

## Python bindings

`python/` holds the Python package: a pyo3 crate (`unstrip-python`, a workspace member that is not published to crates.io), the package directory `python/unstrip/` with its type stub, the tests, and the README that is the PyPI page. `pyproject.toml` at the repository root builds it with maturin. To work on it, in a virtual environment with Python 3.9 or newer:

```
pip install maturin pytest
maturin develop
pytest
```

`pytest` reads the fixtures in `testdata/` and skips the tests whose fixture is not built. `pip install .` builds and installs the wheel the way an install from the source distribution does. A new method or class goes in `python/src/`, in the stub `python/unstrip/__init__.pyi`, and in `python/unstrip/__init__.py`; `python -m mypy.stubtest unstrip` checks that the stub and the module agree. The package version is `python/Cargo.toml`'s; it moves with unstrip's, along with the `=` pin on unstrip there.

### Publishing to PyPI

The release workflow builds abi3 wheels for Linux x86_64 and aarch64 (manylinux), macOS arm64 and Windows x86_64, and the source distribution, on every run. It publishes them with PyPI trusted publishing, so no token is stored; until the setup below is done, the `publish to PyPI` job is skipped and the rest of the release runs as before. Once, on pypi.org and GitHub:

1. On pypi.org, signed in as the account that will own the project: Account settings, Publishing, "Add a new pending publisher", GitHub tab. PyPI project name `unstrip`, owner `riven-labs`, repository name `unstrip`, workflow name `release.yml`, environment name `pypi`. The first publish creates the project; the pending publisher then becomes its trusted publisher.
2. In the repository's settings on GitHub, Environments: create `pypi`. Required reviewers or a tag rule on it hold the upload until approved; the workflow creates the environment without them if it does not exist.
3. In the repository's settings, Secrets and variables, Actions, Variables: add `PYPI_TRUSTED_PUBLISHING` with the value `true`.

PyPI refuses a version it already has, so a release whose version is on PyPI fails that job; bump the version first.

## Before you open a PR

Run the same checks CI runs:

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build --all-targets
cargo test --all
cargo test -p unstrip --no-default-features
pytest
```

`pytest` runs against the module `maturin develop` built; rebuild it after a change to the Rust code.

If any fails locally, it will fail in CI.

## Pull request conventions

- One logical change per PR.
- Title in imperative mood with a `fix:` / `feat:` / `docs:` / `chore:` / `refactor:` / `test:` / `perf:` prefix.
- PR body explains why the change is needed and why this approach.
- New behavior has tests. Bug fixes have a regression test.
- Update [CHANGELOG.md](./CHANGELOG.md) under `## Unreleased`.
- Match the existing voice in any text changes: short, concrete, builder-to-builder.

## License

By contributing, you agree your contribution is licensed under the same terms as unstrip, MIT or Apache-2.0 ([LICENSE-MIT](./LICENSE-MIT), [LICENSE-APACHE](./LICENSE-APACHE)). Changes to `unstrip-stdlib` are Apache-2.0 only.
