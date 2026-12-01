# Rule format

This file is the reference for capability rule files. When it and the code in unstrip's `src/capabilities/` disagree, one of them has a bug; open an issue.

A rule is one TOML file, `<namespace>/<id>.toml`, where the namespace is the first part of the id. It holds data only: metadata and match blocks of conditions over facts read from a Go binary. There are no expressions and no code, so a rule file from anywhere cannot run anything.

```toml
schema = 1
id = "collection.screen.capture"
revision = 1
name = "screen capture"
category = "collection"
description = """
Captures the screen through a screenshot library.
"""
attack = ["T1113"]
mbc = ["E1113"]
references = [
  "https://github.com/kbinani/screenshot",
]
garble = "no"

[[match]]
any = [
  { package = "github.com/kbinani/screenshot" },
  { package = "github.com/kirides/screencapture*" },
]

# relift: GDI capture through APIs the program resolves itself.
[[match]]
all = [{ winapi = "BitBlt" }, { winapi = "CreateCompatibleBitmap" }]
any = [{ winapi = "GetDC" }, { winapi = "GetWindowDC" }]
```

## Top-level keys

| Key | Required | Value |
|---|---|---|
| `schema` | yes | `1`. A file with another schema is refused. |
| `id` | yes | Lowercase parts of letters, digits and hyphens, joined by dots, at least two parts. It must equal the file stem. An id is a public contract: it is never renamed or reused. A rule that changes meaning gets a new id. |
| `revision` | yes | Integer, at least 1. Bump it on every change that can change what the rule matches. |
| `name` | yes | What the program does, in a few words. |
| `category` | yes | One of `c2`, `cloud`, `collection`, `containers`, `credentials`, `crypto`, `database`, `discovery`, `evasion`, `execution`, `filesystem`, `interaction`, `network`, `persistence`, `process`, `serialization`. |
| `description` | yes | What a hit means and what it does not, in a few sentences. |
| `attack` | no | MITRE ATT&CK technique ids: `T1113`, `T1555.003`. Only where the rule's evidence shows the technique; plain library use has none. |
| `mbc` | no | Malware Behavior Catalog ids: `C0002`, `E1113`. |
| `references` | no | URLs: the library a rule names, a write-up of the behaviour. |
| `authors` | no | Names. |
| `garble` | yes | `survives` when the rule still fires on a garbled build of a program it fires on, as a garbled fixture shows; otherwise `no`. |
| `match` | yes | One or more `[[match]]` blocks. |

Unknown keys are errors, at the top level, in a block and in a condition, so a misspelt key cannot switch a condition off.

## Match blocks

A block has up to three arrays of conditions:

- `all`: every condition must hold.
- `any`: at least one must hold, when the array is not empty.
- `none`: no condition may hold.

At least one condition in `all` or `any` is required, so a block cannot match every binary. A rule fires when one of its blocks holds. The hit names the block (counted from 1) and the evidence of its conditions.

A block may also set `scope = "own"` (the evidence must be in the program's own code) or `scope = "reached"` (in code reached from `main`). unstrip does not scope evidence that way and skips such a block.

## Conditions

A condition is an inline table with one key that says what it tests. Names are matched with globs and values with regexes. In a glob, `*` matches any run of characters, `/` and `.` included; every other character matches itself, so `net/http.(*Client).Do` needs no escaping. Regexes use the syntax of the Rust [`regex`](https://docs.rs/regex) crate and are not anchored: write `^` and `$` when you mean the whole value. Write them as TOML literal strings (`'^\{'`) so backslashes reach the regex unchanged. The keys and their semantics are the same as in the match rules of relift-extractors, so one rule language covers both.

| Condition | Holds when |
|---|---|
| `{ module = "<glob>" }` | A dependency module in the build info matches. Takes an optional `version`, a range of comparisons joined by commas: `version = ">=1.2.0, <2"`. A prerelease or pseudo-version sorts before the release it precedes. |
| `{ main_module = "<glob>" }` | The main module's path matches. |
| `{ package = "<glob>" }` | A package some function or named type belongs to matches: `github.com/kbinani/screenshot`. |
| `{ function = "<glob>" }` | A function name matches: `net/http.(*Client).Do`. A closure (`F.func1`) or a defer wrapper counts only when the function it is in is not in the binary. |
| `{ type = "<glob>" }` | A named type matches, by package path and name: `net/http.Server`. |
| `{ itab = { interface = "<glob>", concrete = "<glob>", methods = [...] } }` | An interface table matches every key given. `interface` and `concrete` match the type by package path and name, with any `*` in front dropped. `methods` is the exact method set: the itab has these methods, all exported, and no others. |
| `{ method_set = [...] }` | A named type's exported methods include every listed name. |
| `{ string = "<regex>" }` | A string literal the code is proven to use matches. |
| `{ build_setting = "<glob>" }` | A build setting with a matching key is present. Takes an optional `value = "<regex>"`. |
| `{ garbled = true }` | The garble verdict is that value. |

These conditions read facts only relift has. unstrip parses and checks them, skips a block that holds one, and lists the rule as unevaluated when nothing else made it fire:

| Condition | Holds when |
|---|---|
| `{ decoded = "<regex>" }` | A literal relift decodes from code that builds it at run time matches. |
| `{ winapi = "<glob>" }` | A Windows API the program resolves by name matches: `BitBlt`. |
| `{ calls = { function = "<glob>", arg = "<regex>" } }` | The program's own code calls a matching function directly, with a constant argument matching `arg` when it is given. |
| `{ data = { address, symbol, referenced_by, section, min_size, max_size, min_entropy } }` | A data region matches, with the keys of relift's data facts. |

A `func@` function glob is refused: that is relift's name for a function without one, and it changes with every build.

## What survives garble

A garbled build hashes the program's function, type and package names, empties the module list, and with `-literals` replaces most string literals with code that builds them. What is left: the standard library's names (garble v0.18 keeps them), exported method names, so `method_set` and `itab.methods`, and, without `-literals`, string literals. A rule with `garble = "survives"` needs a block on those, and a garbled fixture it fires on.

## Hits and scope

unstrip marks a hit linked when all its evidence is standard library code that only the standard library calls: a program that dials TLS links `crypto/rsa` through `crypto/tls` without calling it. A hit with evidence outside the standard library, or in a standard library function or package that code outside it calls directly, is direct. Module, main module, build setting and garble evidence is always direct. `--caps` lists direct hits by category and linked ones on one line; `--format json` gives each hit's `scope`.

## Facts

`unstrip --facts BINARY` prints the facts the rules read, as JSON (`schema` is `unstrip/facts/1`): `functions`, named `types` with their package and exported methods, `itabs` with their method names, `modules`, `main_module`, `build_settings`, `strings` with the functions that use them, `garbled`, and `calls`, the standard library functions and packages that code outside it calls directly (null when the code was not read). The rule tests evaluate recorded facts, so they need neither the binaries nor Go.
