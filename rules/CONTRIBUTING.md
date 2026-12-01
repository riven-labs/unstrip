# Writing a rule

A rule is worth adding when it names something a program does, from evidence that only programs doing it carry. A library a stealer links and a hello world never does is good evidence. A function every program that imports `net` links is not.

One rule per pull request, with its fixture. If you only want a rule to exist, open a rule request issue with the library or behaviour and a public reference; a hash of a sample that shows it helps, a sample does not belong in the issue.

## The rule

Start from a rule close to yours in this directory and read [FORMAT.md](FORMAT.md) for every key. Some points that review checks:

- The id is new and says what the rule finds: `<category or area>.<thing>`. Ids are never renamed.
- The evidence is checked against the library's source. A `package` condition names a package that holds code the program calls, not only types: the linker drops what nothing uses, and a package of constants leaves nothing behind.
- Prefer packages and modules to function names, which change between library versions, and function names to type names.
- A string condition is anchored (`^...$`) or bounded by path separators, so it matches the literal you mean and not a longer one that contains it.
- ATT&CK and MBC ids only where the evidence shows the behaviour. Linking an HTTP client is not a technique. Do not guess an id: look it up.
- `garble = "survives"` only with a garbled fixture that the rule fires on.
- A block that needs relift's facts (`winapi`, `decoded`, `calls`, `data`, `scope`) is fine next to blocks unstrip can read. Put a comment above it saying what it looks for.

## The fixture

Every rule fires on at least one fixture: a small Go program in `tests/fixtures/<name>/` that uses the library or shows the behaviour, built from open-source code only. Never put malware, or code taken from it, in a fixture. A fixture is built and its facts recorded; it is never run, and it should do nothing harmful if it were.

1. Write `tests/fixtures/<name>/main.go` with a comment saying what it uses, and a `go.mod` for `example.com/rules/<name>`. Run `go mod tidy` so `go.sum` pins every dependency.
2. Add a line for each build to the `BUILDS` list in `tests/build.sh`: the build name, the directory, the target, and `go` or `garble`. A fixture for a Windows library builds for windows.
3. Build unstrip (`cargo build --release`) and record the facts: `rules/tests/build.sh <build name>`. It needs Go and, for a garbled build, garble on `PATH`; it fetches the Go release the facts are recorded with.
4. Run `UNSTRIP_BLESS=1 cargo test --test rules` to record the hits, read the diff of `tests/expected/`, then `cargo test --test rules`.

Commit the fixture, its facts and the expected hits with the rule.

## The checks

`cargo test --test rules` runs the rules over every recorded build and checks:

- each build gives exactly the hits in `tests/expected/<build>.txt`;
- each rule fires as a direct hit on some fixture, and on a garbled one when it claims to survive garble;
- no rule fires on hello world, built for linux, windows and darwin;
- no `collection`, `credentials`, `c2`, `evasion` or `persistence` rule, and not `offensive.revshell`, fires on a benign program (`tests/benign/`: an HTTP client and server, a cobra CLI, a YAML tool, the Go release's gofmt, a garbled build of the server).

A rule that fires where it should not is fixed in the rule, not by changing the benign set. Every rule is also parsed when unstrip is built and tested: a malformed rule fails with its file and line.
