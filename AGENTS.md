# Releasing rextap

Pushing a `v<version>` tag triggers [Release](.github/workflows/release.yml).
Pushing to `main` alone runs CI without publishing.

1. Set `package.version` in `Cargo.toml` and run `cargo check` to update `Cargo.lock`.
2. Commit both files and push the release commit to `main`.
3. From the release commit, push a tag matching the version prefixed by `v`.
   For example, to release `0.1.1`, run `git tag v0.1.1` followed by
   `git push origin v0.1.1`.
4. Check the [Release run](https://github.com/klethron-app/rextap/actions/workflows/release.yml).
   After CI passes, the workflow checks that the commit is on `main` and the tag
   matches `Cargo.toml`, then publishes to crates.io using Trusted Publishing.
   A rerun verifies the archive checksum if that version is already published.

The crates.io trusted publisher is tied to `klethron-app/rextap`, workflow
`release.yml`, and GitHub environment `release`. Keep those settings in sync
if any of them change.
