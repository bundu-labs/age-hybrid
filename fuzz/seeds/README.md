# Fuzz seeds

Small, hand-curated inputs that start each fuzz target near interesting code: the C2SP CCTV
age vectors (decompressed, non-armored, under 32 KiB) for the header and file targets, the
specification's example keys for `parse_keys`, and a few fixed byte strings for the rest.
Generated corpora and crashes are not committed; CI passes this directory to libFuzzer as an
extra corpus and the fuzzer's own working corpus stays in `fuzz/corpus/` (ignored).
