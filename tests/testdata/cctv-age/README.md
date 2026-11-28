# Vendored CCTV age test vectors

Copied unchanged from `age/testdata` in <https://github.com/C2SP/CCTV>, at this commit: `b88c4b206254ac543df240097e0f1fcc6a664821`.
The vectors are public domain. `tests/cctv.rs` runs every runnable vector (109) and checks the
hybrid ones (18) against the hybrid identity.

Check them against upstream, byte for byte, with `scripts/verify-vectors.sh` (needs git and
network access). To update, clone CCTV, check out the new commit, replace the files here with
`age/testdata/*`, change the commit above and run the script.

`fuzz/seeds/` holds small decompressed copies of some of these vectors as fuzzer seeds; they are
inputs to the fuzzers, not test oracles.
