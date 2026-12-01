# Capability rules for Go binaries

Rules that say what a Go program can do, from what a stripped binary still carries: the modules in its build info, its package and function names, named types, interface tables, method sets and the string literals its code uses. `unstrip --caps` evaluates them; relift evaluates the same files with more evidence (decoded literals, resolved Windows APIs, calls with constant arguments, own-code and reachability scopes).

```
$ unstrip beacon --caps
note: 3 rule blocks read facts only relift has and went unevaluated: collection.clipboard (match 2), collection.screen.capture (match 2), offensive.revshell (match 2)
[crypto]
  AES [crypto.aes] C0027
      crypto/aes.NewCipher
      crypto/cipher.NewGCM
      crypto/cipher.NewCBCDecrypter
  AEAD cipher (interface) [iface.crypto.aead]
      cipher.AEAD, *cipher.gcmFallback
      cipher.AEAD, *chacha20poly1305.chacha20poly1305
      cipher.AEAD, *gcm.GCM
[network]
  network connection (net.Conn) [iface.net.conn]
      net.Conn, *net.IPConn
      net.Conn, *net.TCPConn
      net.Conn, *net.UDPConn
  DNS [net.dns] C0011
      net.(*Resolver).LookupHost
      net.(*Resolver).LookupPort
  HTTP client [net.http.client] C0002
      net/http.NewRequestWithContext
[serialization]
  JSON encoding [serde.json]
      encoding/json.Marshal
linked through the standard library only: crypto.ecdsa, crypto.rsa, crypto.tls, crypto.x509, iface.crypto.block, fs.dir.walk, fs.file.rw, net.tcp, net.udp
```

Each rule is one TOML file in a directory named for the first part of its id: `net/net.http.client.toml`, `credentials/credentials.browser.chromium.toml`. [FORMAT.md](FORMAT.md) describes the format, [CONTRIBUTING.md](CONTRIBUTING.md) how to write and test a rule.

## Using them

The rules here are built into unstrip. `--rules DIR` reads more from a directory, recursively, and a rule there replaces a built-in rule with the same id, so a rule from this directory's latest version works with an older release:

```
unstrip sample.bin --caps --rules ./my-rules
unstrip sample.bin --caps --format json
```

In JSON every hit carries its `rule_id`, `revision`, `source` (`builtin` or the file's path), `scope` (`direct` or `linked`), `attack` and `mbc` ids, the `match` block that held and up to five pieces of `evidence`. Rules whose only blocks need relift's facts are listed under `unevaluated`, and stderr says so in one line.

From Rust, `unstrip::capabilities` has `RuleSet::builtin`, `RuleSet::load_dir`, `RuleSet::evaluate` and `Facts::from_binary`. `unstrip --facts BINARY` prints the facts the rules read, which is what a rule test records.

## What a hit means

A hit says the binary links something and, for a direct hit, that the program's code outside the standard library uses it. It does not say the code runs. A linked hit is standard library code that only the standard library calls, such as `crypto/rsa` in any program that speaks TLS.

Garbled builds hide most of what the rules read: function, type and package names are hashed and the module list is gone. Rules marked `garble = "survives"` match on what is left, method names and string literals.

## Layout

```
rules/
  <namespace>/<id>.toml     the rules
  tests/fixtures/<name>/    Go programs, one per library or behaviour, with go.mod and go.sum
  tests/benign/<name>/      plain programs no sensitive rule may fire on
  tests/build.sh            builds both and records their facts
  tests/facts/              the recorded facts, gzipped JSON
  tests/expected/           the hits each recorded build gives
```

Nothing in this directory refers to files outside it. The rules are under the same licence as unstrip, MIT OR Apache-2.0.
