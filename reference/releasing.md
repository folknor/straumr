# Releasing

Every published crate has the one version of the workspace, and a release is all of
them. Only the owner publishes. Nothing here is done by an agent beyond step 3.

## Versions

The first version is 0.0.1. A crate asks for its siblings by a caret requirement, such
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

Sources, examples, README and other Markdown files, `NOTICE` and the licence texts. Tests,
test data and their tools stay in the repository, see [Lints and conventions](../docs/lints.md). Crates.io takes
10 MiB for a crate, compressed. `straumr-test-support` is not published and has no
version under `[workspace.dependencies]`, so that Cargo leaves it out of the packages.
With a version there, Cargo looks for it in the registry and refuses to make them.

## Procedure

1. Set the version and the requirements on siblings. Bring the dependencies up to date
   if they should be, and commit `Cargo.lock` with them.
2. Run `brokkr check` and commit on `main`. `git status` has to be empty. No
   other work goes into the tree until the last crate is up: Cargo refuses only changes to
   what it packs, and a commit in between would split the family.
3. Run `brokkr check --script release`. It makes every package, compares it with the
   tree, builds it from its own contents, and builds the documentation. The packages are
   in `target/release-check/package`.
4. Push, start the three workflows on that commit, and wait until all have passed:

       gh workflow run rust-1.95.yml --ref main
       gh workflow run windows.yml --ref main
       gh workflow run macos.yml --ref main
       gh run list --commit SHA

   A run on a later commit does not count.
5. Before the first release only: log in with `cargo login`, by an account with a
   verified email address, and see that every name is free. `cargo search NAME` finds
   exact names first. Crates.io takes `-` and `_` for the same.
6. Publish:

       cargo publish --workspace --locked --registry crates-io --target-dir target/publish-1

   The directory has to be a new one each time that this is run, with `--dry-run` too.
   Cargo builds each crate against the packages of the others, unpacks those once for
   each version and build directory, and does not see that they have changed since. The
   build directory is in the target directory unless `build.build-dir` says otherwise.
   Cargo skips the crates marked `publish = false`, takes the others in the order of
   their dependencies, and waits for the index in between. `--dry-run`
   builds and checks the same and uploads nothing. It only warns of a version that is
   already there, and does not show that the upload will be accepted. Both build, and the
   compiler is refused while a `brokkr` command holds its lock, so let nothing else run.
7. Tag the commit that was published and make a GitHub release of it:

       git tag -a vVERSION -m "straumr VERSION" SHA
       git push origin vVERSION
       gh release create vVERSION --title "straumr VERSION" --notes "..."

   The commit is in the `.cargo_vcs_info.json` of every package.
8. See that docs.rs has built every crate. It builds with every feature, by
   `[package.metadata.docs.rs]` in the manifests.

## When it stops halfway

Crates.io lets one account publish five new crates at once, and then one more every ten
minutes. The first release has more than that, so `cargo publish --workspace` will be refused
partway. Later versions of crates that exist have a limit that the family does not
reach.

A version that is up cannot be replaced, and `cargo publish` starts nothing if one of its
crates is up already. So go on with those that are missing, from the same commit:

    cargo publish --locked --registry crates-io --target-dir target/publish-2 -p straumr-proxy -p straumr-ws -p straumr-server

Take what is missing from crates.io and not from Cargo's message. Its list of what
"has not been published yet" leaves out the crate that was just refused, and a crate that
timed out while waiting for the index is up.

`brokkr check --script release` prints the order. The tests and examples count for it:
`straumr-ws` asks for `straumr-proxy`, and `straumr-server` for `straumr-ws`.

If something has to be corrected in between, the family gets a new version, and all of
it is published again under that.
