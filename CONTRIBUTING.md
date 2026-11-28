# Contributing

Thanks for helping. age-hybrid is deliberately small; the best changes remove code
or tighten a guarantee.

1. Branch from `main` as `<type>/<short-kebab-description>`.
2. Make the change with tests. Use dummy keys only; never commit a real identity.
3. Run `cargo fmt`, `cargo clippy --all-targets --locked -- -D warnings` and
   `cargo test --locked`.
4. Commit with [Conventional Commits](https://www.conventionalcommits.org/)
   titles, signed, with a DCO sign-off (`git commit -s`).
5. Open a pull request that links an issue (`Closes #N`). Do not push to
   `main`.

Security issues: see [SECURITY.md](SECURITY.md). Conduct:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
