# nyuchi-age-hybrid

[![CI](https://github.com/bundu-labs/age-hybrid/actions/workflows/ci.yml/badge.svg)](https://github.com/bundu-labs/age-hybrid/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/nyuchi-age-hybrid.svg)](https://crates.io/crates/nyuchi-age-hybrid)
[![docs.rs](https://img.shields.io/docsrs/nyuchi-age-hybrid)](https://docs.rs/nyuchi-age-hybrid)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A small Rust implementation of the [age](https://c2sp.org/age) file format with the hybrid
post-quantum recipient: ML-KEM-768 + X25519, the `mlkem768x25519` type of the
[C2SP age specification](https://c2sp.org/age#the-mlkem768-x25519-ie-x-wing-hybrid-post-quantum-recipient-type).
Files are wire compatible with Go `age` 1.3 and later (`age1pq1...` recipients,
`AGE-SECRET-KEY-PQ-1...` identities).

It is published on crates.io as **`nyuchi-age-hybrid`**; the library is imported as
`age_hybrid`, and the repository is `bundu-labs/age-hybrid`.

> **Read this before relying on it.** This crate has had **one independent AI-assisted review
> and no human cryptographic review**. None of the cryptographic dependencies it builds on
> (`hpke`, `x-wing`, `ml-kem`) has been independently audited either. It is pre-1.0 and offered
> **at your own risk**, with no warranty (see [LICENSE](LICENSE)). Treat it as defence in
> depth, not as the only thing protecting data. Details: [Audit status](#audit-status).

## What it is

- The age v1 file format: header, header MAC and the STREAM payload (ChaCha20-Poly1305).
- The hybrid `mlkem768x25519` recipient and identity (X-Wing KEM through HPKE).
- The classical X25519 recipient, so existing files can be **read and migrated**.
- The passphrase (`scrypt`) recipient and identity, for password-protected files.
- Downgrade protection: `encryptor` and `decrypt` are hybrid-only; `decrypt_exclusive` is
  stricter still.

Not included: armor, plugins, SSH or tagged (`p256tag`) recipients, and encrypted identity
files. There are no signatures and no ML-DSA.

It does not depend on the `age` crate. `age` 0.11 pulls in unmaintained build-time crates
(`basic-toml`, `proc-macro-error2`) and `age` 0.12 pulls in `crypto-bigint` 0.5.5
(RUSTSEC-2026-0387); this crate's tree has neither.

## Install

```sh
cargo add nyuchi-age-hybrid
```

or in `Cargo.toml`:

```toml
nyuchi-age-hybrid = "0.2.3"
```

Minimum supported Rust version: **1.88** (set by the dependency lock; checked in CI).

## Use

```rust
use std::io::{Read, Write};
use age_hybrid::Identity;

let identity = Identity::generate();
let recipient = identity.to_public(); // prints as age1pq1...

let mut file = Vec::new();
let mut w = age_hybrid::encryptor([&recipient])?.wrap_output(&mut file)?;
w.write_all(b"secret")?;
w.finish()?;

let mut plain = Vec::new();
age_hybrid::decrypt(&file[..], &identity)?.read_to_end(&mut plain)?;
assert_eq!(plain, b"secret");
# Ok::<(), Box<dyn std::error::Error>>(())
```

A runnable version is `examples/roundtrip.rs` (`cargo run --example roundtrip`); the example
above is also compiled as a doc test (`cargo test --doc`).

## API overview

- `Identity`, `Recipient`: The hybrid identity (`AGE-SECRET-KEY-PQ-1...`) and recipient (`age1pq1...`).
- `encryptor`, `decrypt`, `decrypt_exclusive`: The strict entry points. Use these.
- `Encryptor`, `Decryptor`: The general entry points, over any `RecipientTrait` and `IdentityTrait`.
- `parse_identity_file`: Reads what `age-keygen -pq` writes.
- `x25519`, `scrypt`: The classical X25519 and the passphrase recipients and identities.
- `StreamWriter`, `StreamReader`, `NONCE_LEN`: The STREAM payload layer, for custom containers.

Full documentation: <https://docs.rs/nyuchi-age-hybrid>.

## Security properties

- **Harvest now, decrypt later.** A recorded file stays safe if either X25519 or ML-KEM-768
  holds; both must break. There is no pure post-quantum mode.
- **Downgrade.** `encryptor` accepts only hybrid recipients and the recipient carries the
  `postquantum` label, so age refuses to mix it with a classical one. `decrypt` opens with the
  hybrid identity only and rejects a header that also carries a stanza of a known classical
  type. It is a deny-list, so an unknown stanza type (a future type, or Go age's random
  "grease" stanza) is ignored, as the specification requires. `decrypt_exclusive` is the
  allow-list: any stanza that is not `mlkem768x25519` refuses the file. Use it for files you
  wrote yourself, such as a vault.
- **Resource limits, the same as Go age:** a header is at most 2 MiB, 1024 stanzas and 128
  arguments per stanza, on reading and on writing. A passphrase stanza asking for a work factor
  above 20 is refused unread (Go age allows 22; raise it with `max_work_factor`).
- **Malformed input** returns an error and never panics; four `cargo-fuzz` targets cover the
  parsers. Secrets are zeroized on drop, never printed, and errors are constant strings.
- **Non-goals.** No authentication of the sender (age recipients are unauthenticated), no
  protection from someone who holds the identity, no side-channel guarantees beyond those of
  the underlying crates, and no metadata hiding. See [docs/threat-model.md](docs/threat-model.md).

## Interoperability and verification

- **C2SP CCTV `age` vectors.** 109 runnable vectors pass, 18 of them hybrid (`tests/cctv.rs`); armor vectors are skipped.
- **Go `age` 1.3.2 (pinned, checksummed).** A file encrypted by Go `age` to an `age1pq1...` recipient decrypts here, and the reverse. Same for classical X25519 files (`tests/interop.rs`, CI job `interop`).
- **Specification example keys.** The identity and recipient in the specification derive each other (`tests/api.rs`).
- **Property tests, round trips, tampering.** `tests/props.rs`, `tests/api.rs`.
- **Fuzzing.** Four targets in `fuzz/`; CI runs each for a short time.

The vendored vectors are byte-identical to `age/testdata` in
[C2SP/CCTV](https://github.com/C2SP/CCTV) at commit `b88c4b206254ac543df240097e0f1fcc6a664821`.
Check that yourself with `scripts/verify-vectors.sh`; see
[tests/testdata/cctv-age/README.md](tests/testdata/cctv-age/README.md).

## Audit status

**This crate.** One independent, AI-assisted review has been done. It examined the file format
code, the limits, the downgrade guards, error handling, the stream layer and fuzzing, and it
produced fixes that are in 0.2.x. A summary, with what was fixed and what remains open, is in
[docs/audit-summary.md](docs/audit-summary.md). **No human cryptographer has reviewed this
code.**

**Dependencies.** The table records what each project says about itself. None of the
cryptographic crates below is claimed here to be independently audited.

| Crate                                      | Version  | Role                      | Audit status                                     |
| ------------------------------------------ | -------- | ------------------------- | ------------------------------------------------ |
| `hpke`                                     | 0.15.1   | HPKE, X-Wing KEM wrapper  | README: nobody has performed a paid audit        |
| `x-wing`                                   | 0.1.1    | X-Wing combiner           | README: never independently audited              |
| `ml-kem` (via `x-wing`)                    | 0.3.4    | ML-KEM-768                | README: never independently audited              |
| `x25519-dalek`                             | 3.0.0    | X25519                    | none claimed here; check the dalek project       |
| `scrypt`                                   | 0.12.0   | passphrase key derivation | none claimed here; check the RustCrypto project  |
| `chacha20poly1305`, `hkdf`, `hmac`, `sha2` | see lock | symmetric layer           | none claimed here; check the RustCrypto projects |

`hpke` and `x-wing` are pinned exactly in `Cargo.toml`. `cargo deny` and the RustSec audit run
in CI; the result is current as of each run, not a statement about unknown flaws.

## Versioning and releases

The crate follows [Semantic Versioning](https://semver.org/) and is pre-1.0: a minor release may
change the API. Releases are Git tags `vX.Y.Z` on `main`; the version in `Cargo.toml` must equal
the tag. A tag is published to crates.io by a manual workflow (dry run by default) in a protected
environment, dispatched with `--ref v<version>` (see [CONTRIBUTING.md](CONTRIBUTING.md)); it
refuses to publish a commit whose CI is not green. Only the latest release and `main` receive fixes. The [CHANGELOG](CHANGELOG.md)
lists every release, including the pre-release history of the private repository this one grew
out of.

## Reporting a vulnerability

Please report privately; see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Never write a primitive, KEM or combiner in this crate.

## License

[Apache-2.0](LICENSE).
