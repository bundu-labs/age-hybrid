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

## Releasing (maintainers)

1. A release pull request sets the version in `Cargo.toml` and `Cargo.lock`, adds a `## [X.Y.Z]`
   section to `CHANGELOG.md`, and merges with green CI.
2. A maintainer tags the merge commit `vX.Y.Z`. The tag's `Cargo.toml` version must equal it.
3. Publish by dispatching the workflow **with the tag as the ref** (the `release` environment
   accepts tags only, and a run uses the workflow file at that ref):

   ```sh
   gh workflow run publish.yml -R bundu-labs/age-hybrid --ref vX.Y.Z -f version=X.Y.Z -f dry_run=true
   gh workflow run publish.yml -R bundu-labs/age-hybrid --ref vX.Y.Z -f version=X.Y.Z -f dry_run=false
   ```

   The workflow refuses to upload unless CI (formatting and tests, the pinned Go `age` interop
   job and the MSRV job) is green for the tagged commit. Run the dry run first. A published
   version can be yanked, never replaced; tags are protected, so a mistake means a new version.
4. Check it: `cargo info nyuchi-age-hybrid@X.Y.Z` from a clean directory.

Security issues: see [SECURITY.md](SECURITY.md). Conduct:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
