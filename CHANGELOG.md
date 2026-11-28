# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The publish workflow uses crates.io trusted publishing (OIDC) instead of a stored `CARGO_REGISTRY_TOKEN`.

## [0.2.4] - 2026-11-28

The first release on crates.io, as **`bundu-age-hybrid`** (the library is still imported as `age_hybrid`). `v0.2.2` and `v0.2.3` were tagged but **never published**: `v0.2.2`'s publish dry run failed because the test step needed the Go `age` binary, and `v0.2.3` was built for an earlier crate name that was dropped before anything was uploaded. 0.2.4 has the same library code as both.

### Changed

- The crates.io package is named `bundu-age-hybrid`, after the project that owns it (crate names carry their project's prefix). `[lib] name = "age_hybrid"` keeps the import path.

## [0.2.3] - 2026-11-28

Tagged, **not published to crates.io**: it was prepared for an earlier crate name that was dropped. It contained the changes below.

### Changed

- The publish workflow requires the CI checks (formatting and tests, the pinned Go `age` interop job and the MSRV job) to be green for the tagged commit before it uploads anything, and its own test step no longer depends on the Go binary.

### Added

- A CI job that builds with the crate's minimum supported Rust version, 1.88.
- Release documentation: publishing is dispatched with `--ref v<version>`.

## [0.2.2] - 2026-11-28

Prepared as the first public release, but **never published to crates.io** (see 0.2.4). It contains everything that was developed and independently reviewed in the private repository, which is why the sections below describe the whole crate rather than only the last step.

### Pre-release history

This repository starts from a single squashed commit of the reviewed tree. The git history, tags and GitHub releases of the private repository it grew out of (`v0.0.1`, `v0.1.0`, `v0.1.0-rc.1` to `-rc.4`, `v0.1.1`, `v0.2.0` and `v0.2.1`) are **not published and are not releases of this crate**: they were created automatically or as candidate snapshots before the crate was reviewed. `v0.2.0` pointed at code from before the review fixes, and `v0.2.1` is the reviewed code this release is built from. The first tag here is `v0.2.2`, and its `Cargo.toml` version matches it.

### Packaging

- The package was renamed for crates.io (see 0.2.4); `[lib] name = "age_hybrid"` keeps the import path.
- The minimum supported Rust version is 1.88 (it was stated as 1.87, which the dependency lock does not build on).
- `#![deny(missing_docs)]`; the `exclude` list keeps `fuzz/`, `tests/` and CI files out of the package.

### Changed

- Header limits match Go age: 2 MiB, 1024 stanzas, 128 arguments per stanza, on reading and writing. The encryptor validates the stanzas third-party recipients return (no empty, spaced or control-character words) and refuses a header a reader would reject (`EncryptError::InvalidStanza`).
- Bech32 prefixes are case-sensitive as in Go age: recipients lower case, identities upper case.
- The default scrypt work-factor ceiling is 20 (was 22).
- `Decryptor` buffers its reads; `decrypt` returns `StreamReader<BufReader<R>>`. A real I/O error while reading the header or nonce is `DecryptError::Io`; only a file that ends early is `InvalidHeader`.
- `StreamWriter` is linear in the size of a write (it was quadratic for one large write). A `StreamReader` error is sticky: later reads fail too, never resume.
- The file key and identity seed are parsed straight into zeroized storage; `chacha20poly1305`'s `zeroize` feature is declared directly.
- The CCTV test asserts the exact vector counts and fails on a vector it cannot parse; the interop tests fail, not skip, when `CI` is set and the Go binary is missing.

### Added

- `examples/roundtrip.rs`, and `scripts/verify-vectors.sh`, which checks the vendored CCTV vectors byte for byte against upstream.
- `docs/audit-summary.md`.
- The passphrase (scrypt) recipient and identity, for password-protected files such as a backed-up identity; the `scrypt` crate does the key derivation. All 109 runnable CCTV vectors pass.
- Repository setup: org standards, CI and supply-chain policy.
- A minimal age implementation (header, header MAC, STREAM payload) with the `mlkem768x25519` recipient and identity (ML-KEM-768 + X25519 via X-Wing and HPKE), interoperable with Go age 1.3, and the classical X25519 recipient for migration. No dependency on the `age` crate.
- `encryptor` and `decrypt`, the hybrid-only downgrade protection, and `parse_identity_file`.
- CCTV vector tests, Go age interop tests, property tests and four fuzz targets.
- The header parser bounds the whole header (stanza bodies included); a regression test and the `header_bounded` fuzz target cover it.
- `decrypt_exclusive`, which accepts only files whose every stanza is hybrid; `decrypt` is documented as a deny-list of known classical types.
- `StreamWriter::new`, `StreamReader::new` and `NONCE_LEN` are public, for building custom containers and for the `stream_reader` fuzz target.
- A `stream_reader` fuzz target that reaches the STREAM code behind the AEAD with a known key, seed corpora under `fuzz/seeds/`, and a pinned nightly for the fuzz job.
- Threat model in `docs/threat-model.md`.
