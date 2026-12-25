# Releasing

Every published crate has the one version of the workspace, and a release is all of
them. Only the owner publishes. Nothing here is done by an agent beyond step 3.

## Versions

A crate asks for its siblings by a caret requirement, such
as `0.0.1`, beside the path.

- As long as the version is 0.0.x, Cargo counts every version as breaking: `0.0.1` takes
  0.0.1 and nothing else. So crates of two versions never share their types, and a
  dependent has to raise its requirements on all of the family together. Any version may
  change the public API.
- From 0.1.0 on a dependent can hold an older crate of the family with a newer one of the
  same minor version, and that has to work. A change that breaks any public API, whether
  or not a sibling uses it, is then a new minor version for all of them.
- With every version, all requirements on siblings under `[workspace.dependencies]` go up
  together with `[workspace.package] version`.

A requirement on a crate from the registry is the version in `Cargo.lock`. The oldest
one that a dependent can get is then the one that was tested. After `cargo update`, or
`ccu`, bring the two together again. The release check compares them.

## What a package holds

Sources (including unit tests), examples, README and other Markdown files and the
licence texts, along with Cargo's manifests, lockfile and Git information. A crate with
borrowed work also has its `NOTICE` and `LICENSES/`. Integration tests, test data and
tools stay in the repository.
See [Lints and conventions](../docs/lints.md). Crates.io takes 10 MiB for a
crate, compressed. Cargo drops local dev-dependencies without a
version when it rewrites the manifest. That is how `straumr-test-support` stays
out of the packages. A normal or build dependency cannot use this exception.

## Procedure

1. Set the version and the requirements on siblings. The dependency lines in the
   READMEs and in `docs/` carry the version too: the `workspace` script compares them
   with it and names each that is left. Bring the dependencies up to date
   if they should be, and commit `Cargo.lock` with them.

   Before the release commit, review the commits since the previous release and
   update [the changelog](../CHANGELOG.md) for every user-visible change across the
   family. Mark public API breaks and give the replacement where there is one.
   Give the unreleased section the release version and date and include it in the
   commit in step 2.
2. Run `brokkr check` and commit on `main`. `git status` has to be empty. No
   other work goes into the tree until the last crate is up: Cargo refuses only changes to
   what it packs, and a commit in between would split the family.
3. Run `brokkr check --script release`. It runs Cargo offline with the lockfile
   frozen, so have the dependencies cached first. It selects the publishable
   workspace members and runs `cargo package` twice. Cargo verifies each crate on
   this host, once with defaults and once with all features, against the other
   archives from this run. Both passes must produce identical archives. The
   check compares them with the tree and the locked versions and checksums, and
   builds the workspace documentation for these crates with all features and
   warnings denied. It checks the files of the examples and other platforms
   without compiling those targets.

   The check prints the directory of verified archives under
   `target/release-check/package-*`. Read `warnings.txt` beside the archives when the
   check reports Cargo warnings. It allows local edits for a rehearsal.
   A dirty-tree notice means to repeat the check after step 2. A pass says
   nothing about name availability or registry acceptance.
4. Push, start the three workflows on that commit, and wait until all have passed:

       gh workflow run rust-1.95.yml --ref main
       gh workflow run windows.yml --ref main
       gh workflow run macos.yml --ref main
       gh run list --commit SHA

   A run on a later commit does not count.
5. When adding a new crate: log in with `cargo login`, by an account with a
   verified email address, and see that each new name is free. `cargo search NAME` finds
   exact names first. Crates.io takes `-` and `_` for the same.
6. Publish:

       CARGO_BUILD_BUILD_DIR="$PWD/target/publish-1" cargo publish --workspace \
           --locked --registry crates-io --target-dir target/publish-1

   Use a fresh directory for both settings on every attempt, even with
   `--dry-run`. Cargo unpacks siblings in its home and can reuse those copies
   for the same version and build directory. A configured `build.build-dir`
   can be independent of `--target-dir`.
   Cargo skips the crates marked `publish = false`, takes the others in the order of
   their dependencies, and waits for the index in between. `--dry-run`
   still contacts the registry but uploads nothing. It only warns of a version
   that is already there. Both commands build. The compiler is refused while
   a `brokkr` command holds its lock, so let nothing else run.
7. Tag the commit that was published and make a GitHub release of it:

       git tag -a vVERSION -m "straumr VERSION" SHA
       git push origin vVERSION
       gh release create vVERSION --title "straumr VERSION" --notes "..."

   The commit is in the `.cargo_vcs_info.json` of every package.
8. See that docs.rs has built every crate. It builds with every feature, by
   `[package.metadata.docs.rs]` in the manifests.

## When it stops halfway

The default crates.io rate limit per account is five new crates at once, then
one more every ten minutes. Publishing several new crates may take multiple runs.
Updates to existing crates have a separate limit.

A version that is up cannot be replaced, and `cargo publish` starts nothing if one of its
crates is up already. So go on with those that are missing, from the same commit:

    CARGO_BUILD_BUILD_DIR="$PWD/target/publish-2" cargo publish --locked \
        --registry crates-io --target-dir target/publish-2 \
        -p straumr-proxy -p straumr-ws -p straumr-server

Take what is missing from crates.io and not from Cargo's message. Its list of what
"has not been published yet" leaves out the crate that was just refused, and a crate that
timed out while waiting for the index is up.

`brokkr check --script release` prints one valid dependency order. Cargo can
choose a different order among independent crates. Versioned dev-dependencies
count even when tests stay behind. `straumr-ws` asks for `straumr-proxy`, and
`straumr-server` for `straumr-ws`.

If something has to be corrected in between, the family gets a new version, and all of
it is published again under that.
