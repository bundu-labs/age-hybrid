# AGENTS.md

Rules for AI agents working on age-hybrid. Org-wide rules for `bundu-labs`
repositories also apply.

- Rust only. No JS, no async runtime, no network access in tests.
- Never write a primitive, KEM or combiner. This crate implements the age
  file format and the C2SP age `mlkem768x25519` recipient type on top of the
  `hpke` crate's X-Wing KEM and RustCrypto. Do not add a dependency on the
  `age` crate (see the README for why). If a change needs new cryptography, stop
  and ask.
- Never log, print or put in an error message an identity, seed or file key.
  `Debug` for secret types is redacted. Errors are constant strings. Add a test
  when you touch a secret path.
- Malformed input returns an error; it never panics. Fuzz targets live in
  `fuzz/`.
- Test with generated dummy keys only. The CCTV vectors in
  `tests/testdata/cctv-age/` are vendored; update them with the command in
  that directory's `README.md`, never by hand.
- Pin crypto dependencies exactly (`=x.y.z`) and keep the README's audit table
  in step with `Cargo.toml`.
- Before pushing: `cargo fmt --check`, `cargo clippy --all-targets --locked
-- -D warnings`, `cargo test --locked`.
- Conventional Commits titles, signed commits, DCO sign-off (`git commit -s`).
  Do not push to `main`; open a PR that links an issue.
