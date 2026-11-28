# Audit summary

This is a summary of the one independent review this crate has had. **It was AI-assisted. No
human cryptographer has reviewed this code**, and none of the cryptographic dependencies
(`hpke`, `x-wing`, `ml-kem`) has been independently audited. Read it as a record of what was
looked at, not as an assurance.

## What was reviewed

An independent reviewer, working from the C2SP age specification and Go `age` 1.3.2 as the
reference, reviewed the code of release candidate 0.2.0: the header parser and writer, the
header MAC, the STREAM payload, the hybrid and X25519 and passphrase recipients, the downgrade
guards, error handling and secret handling, the test suite and the fuzz targets. It also ran
the C2SP CCTV vectors and interoperability tests against Go `age`, and cross-checked the
dependency tree against the RustSec advisory database and `cargo deny`.

## What was found and fixed

Everything below is fixed in 0.2.2 and covered by a test or a fuzz target:

- Header limits did not match Go `age`: they now are 2 MiB, 1024 stanzas and 128 arguments per
  stanza, on reading and on writing, and the encryptor validates the stanzas that third-party
  recipients return.
- Bech32 prefixes were not case sensitive as in Go `age`; they are now.
- The default passphrase (scrypt) work-factor ceiling was 22; it is now 20.
- A real I/O error while reading the header was reported as an invalid header; it is now
  `DecryptError::Io`. A stream read error is now sticky.
- The stream writer was quadratic in the size of one large write; it is linear now.
- The file key and identity seed are parsed straight into zeroized storage.
- `decrypt` was only a deny-list of known classical stanza types; `decrypt_exclusive` (an
  allow-list) was added and the documentation says which to use.
- The header parser did not bound the whole header (stanza bodies included); it does now, with
  a regression test and a fuzz target.
- Tests and CI were tightened: exact CCTV vector counts, failure instead of a silent skip when
  the Go binary is missing, a fuzz target that reaches the STREAM code behind the AEAD, seed
  corpora, a pinned nightly for fuzzing.

## What is open

- The dependency audit status above. This is the main open item and it is not something this
  crate can fix.
- No human cryptographic review.
- Constant-time behaviour and side channels are the underlying crates' responsibility and
  have not been tested here.
- The plain `Identity` decryptor still opens a file that mixes a hybrid and a classical
  recipient, as the specification's `hybrid_and_x25519` vector requires; `decrypt` does not and
  `decrypt_exclusive` does not.
- The full text of the original review report is not published. This summary is derived from
  the changes it led to, which are listed in the [CHANGELOG](../CHANGELOG.md).
