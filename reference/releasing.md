# Releasing

All selected crates take the workspace version. The owner can omit
`straumr-sftp` from a release. Record that choice with the version and changelog,
use `--without-sftp` on both package and release scripts, and add
`--exclude straumr-sftp` to the workspace publish command. Leave it out of
retries too. The scripts reject the omission if another published crate
requires SFTP. Keep SSH, the full workspace gate, library sweeps and live
comparisons in either case. Only the owner publishes. Nothing here is done by an agent beyond step 3.

## Versions

A crate asks for its siblings by an exact requirement, such as `=0.0.1`, beside the path.
The release check refuses any other in the workspace, in what Cargo makes of it, and in the
packaged manifests. So no crate of the family is ever built against a sibling of another
version, and none has to work with one.

- As long as the version is 0.0.x, Cargo counts every version as breaking: `0.0.1` takes
  0.0.1 and nothing else. So crates of two versions never share their types, and a
  dependent has to raise its requirements on all of the family together. Any version may
  change the public API.
- From 0.1.0 on a change that breaks what is public and visible in the documentation is a new
  minor version for all of them. That goes for whatever a user reaches by a visible name or macro,
  also where hidden code does the work or a visible name stands for a hidden item. No tool
  compares the public API with that of the release before: see step 1 below.
- What is `#[doc(hidden)]` is for the siblings, or for the expansion of a macro. Used
  directly it promises nothing from one release to the next, a patch release included.
- Releases that Cargo counts as incompatible can still be in one program side by side. Each
  has its own types, its own observer in `straumr-diagnostics`, connection numbers in `straumr-base`, and its own timer keeper
  and child reaper in `straumr-host`.
- The price is that the family is updated as a whole. Within one minor version, a requirement of
  somebody else's on exactly one version of any of the crates holds the others there too. A crate
  is out of reach for new lockfiles as soon as a sibling that it needs is yanked. And while a
  release is only partly published, a crate can be taken as soon as all that it needs is there.
- With every version, all requirements on siblings under `[workspace.dependencies]` go up
  together with `[workspace.package] version`.

A requirement on a crate from the registry is the version in `Cargo.lock`. The oldest
one that a dependent can get is then the one that was tested. After `cargo update`, or
`ccu`, bring the two together again. The workspace gate and release check both compare them.

## What a package holds

Sources (including unit tests), examples, README and other Markdown files and the
licence texts, along with Cargo's manifests, lockfile and Git information. A crate with
borrowed work also has its `NOTICE` and `LICENSES/`. Integration tests, test data and
tools stay in the repository.
See [Lints and conventions](../docs/lints.md). Crates.io takes 10 MiB for a
crate, compressed. Cargo drops local dev-dependencies without a
version when it rewrites the manifest. That is how `straumr-test-support` stays
out of the packages. A normal or build dependency cannot use this exception.

## Checks before publishing

| Check | Command | Evidence |
|---|---|---|
| Full host gate | `brokkr fmt` then `python3 -IB scripts/test_scratch.py check` | Unscoped `brokkr check`, including seed and regression replay, tests and doctests |
| Package files | `python3 -IB scripts/check_package_files.py` | Cargo file lists and licences without builds |
| Release rehearsal | `python3 -IB scripts/check_release.py` | Library feature isolation, verified archives, locked dependencies and documentation |
| Every release | Cross-target Clippy and live comparisons below, then the three native workflows on the release commit, or on an earlier one as step 4 allows | Save target results, peer versions, case results and workflow links |

Use a short absolute `STRAUMR_TEST_SCRATCH` outside the checkout and build
trees. The [test environment](../docs/test-environment.md) describes cleanup.
Integration fixtures and versionless test kits stay in the checkout. Archive
verification builds the libraries. It cannot run the repository test suite
from an unpacked crate.

## Procedure

1. Set the version and the requirements on siblings. The dependency lines in the
   READMEs and in `docs/` carry the version too: the `workspace` script compares them
   with it and names each that is left. Bring the dependencies up to date
   if they should be, and commit `Cargo.lock` with them.

   Review both TLS data sources for every release. Compare the revision and the
   date of the list in `crates/straumr-pki/src/ident/public_suffix_list.json`
   with upstream HEAD. Record both commit dates and revisions in the release
   review. For an update, follow `public_suffix_list.py` beside the table.
   Review the exact, wildcard and exception counts. Supply those counts, a
   local publicsuffix/list repository, the revision, its UTC commit date and
   the raw list. The updater compares the source bytes to the commit, writes
   the table, origin record and NOTICE and runs the Rust suffix tests. Then run the suffix
   check below.
   Compare the locked
   `webpki-root-certs` version and publication date with the latest non-yanked
   release on crates.io. Record the versions, dates and reasons for retaining
   older data. Downstream users resolve their own lockfiles.

   Before the release commit, review the commits since the previous release and
   update [the changelog](../CHANGELOG.md) for every user-visible change across the
   family. Mark public API breaks and give the replacement where there is one.
   Give the unreleased section the release version and date and include it in the
   commit in step 2.
2. Check what each package would hold. This builds nothing, is no part of
   `brokkr check`, and ends with `package files ok`:

       python3 -IB scripts/check_package_files.py

   Run the full host gate above, cross-target Clippy and live comparisons.
   Check the generated tables with `brokkr run --debug guide_tables -- --check`.
   Commit on `main`. `git status` has to be empty. No
   other work goes into the tree until the last crate is up: Cargo refuses only changes to
   what it packs, and a commit in between would split the family.
3. Run the release check from the root and wait for `release ok`.

       python3 -IB scripts/check_release.py

   The first phase always uses Cargo metadata to find every publishable member
   and its features. It verifies the release-only sweeps in
   `brokkr.d/libraries.toml` and runs each with `brokkr clippy --lib --sweep`.
   With `resolve = "alone"`, brokkr builds each owner separately. This checks
   defaults, no defaults, and each non-default feature alone with defaults off.
   Only the selected library and its production dependencies participate. A
   warning fails the check. Each invocation takes the lock itself. To repeat
   just this phase, run `python3 -IB scripts/check_library_features.py`.
   Refresh the sweeps after a feature change with
   `brokkr lock run -- python3 -IB scripts/check_workspace.py --write-lanes`.

   If a feature deliberately requires a choice of drivers, give users a
   `compile_error!` in the crate and record its exact message under
   `[package.metadata.straumr.refused-alone]` in that crate's manifest,
   keyed by the feature name. The check requires that error alone in the
   crate's source. Success, an extra diagnostic or a stale entry fails the check.
   Defaults and the build without features must always work.

   After `library features ok`, the script passes the original commit to
   `brokkr run release-archives`. This project command holds the lock and can
   compile under the rustc guard. The archive phase checks that the commit
   is still the same. It runs Cargo offline with the lockfile
   frozen, so have the dependencies cached first. It selects the release
   members and runs `cargo package` twice. Cargo verifies each crate on
   this host, once with defaults and once with all features, against the other
   archives from this run. Both passes must produce identical archives. The
   check compares them with the tree and the locked versions and checksums, and
   builds the workspace documentation for these crates with all features and
   warnings denied. It checks the files of the examples and other platforms
   without compiling those targets.

   The check prints the directory of verified archives under
   `release/package-*`. Git ignores `release/`, and `cargo clean` leaves it alone. Read `warnings.txt` beside the archives when the
   check reports Cargo warnings. Each directory name records the short commit,
   UTC completion time, a dirty marker if either status check saw edits, and
   a unique suffix. The full commit and check summary are in `report.txt`.
   A missing report can mean that archiving was interrupted. Local edits are fine for a rehearsal.
   A dirty-tree notice means to repeat the check after step 2. A pass says
   nothing about name availability or registry acceptance.
4. Push, start the three workflows on that commit, and wait until all have passed:

       gh workflow run rust-1.95.yml --ref main
       gh workflow run windows.yml --ref main
       gh workflow run macos.yml --ref main
       gh run list --commit SHA

   A run on a later commit does not count. A run on an earlier one does if every commit after it
   changes only Markdown in `reference/` or `notes/`, `AGENTS.md`, `CLAUDE.md` or `CHANGELOG.md`.
   The workflows neither build nor test those, so do not repeat them for a commit of the fuzz log,
   the release date or a procedure. Compare with `git diff --name-only TESTED RELEASED` and record
   both commits. READMEs and `docs/` are not on this list: their examples are compiled as doctests.
5. When adding a new crate: log in with `cargo login`, by an account with a
   verified email address, and see that each new name is free. `cargo search NAME` finds
   exact names first. Crates.io takes `-` and `_` for the same.
6. Publish:

       CARGO_BUILD_BUILD_DIR="$PWD/release/publish-1" cargo publish --workspace \
           --locked --registry crates-io --target-dir release/publish-1

   Use a fresh directory for both settings on every attempt, even with
   `--dry-run`. Cargo unpacks siblings in its home and can reuse those copies
   for the same version and build directory. A configured `build.build-dir`
   can be independent of `--target-dir`.
   Cargo skips the crates marked `publish = false`, takes the others in the order of
   their dependencies, and waits for the index in between. `--dry-run`
   still contacts the registry but uploads nothing. It only warns of a version
   that is already there. Both commands build. The compiler is refused while
   a `brokkr` command of any project holds the lock. If the machine is not free, put
   `BROKKR_CARGO=1` before the command: it builds beside the others then.
7. Tag the commit that was published and make a GitHub release of it:

       git tag -a vVERSION -m "straumr VERSION" SHA
       git push origin vVERSION
       gh release create vVERSION --title "straumr VERSION" --notes "..."

   The commit is in the `.cargo_vcs_info.json` of every package.
8. See that docs.rs has built every crate. It builds with every feature, by
   `[package.metadata.docs.rs]` in the manifests.

9. After verification and any retries, remove each `release/publish-N` used
   for this release, including failed attempts. Check the exact paths first.
   Keep the verified archives until comparison is complete, then remove the
   corresponding `release/package-*` directories by exact name.
   A rehearsal can be removed as soon as its report and warnings are reviewed.

## Cross-target Clippy

Run all seven before every release. Each command takes the build lock.
See [platform prerequisites](../docs/lints.md#other-platforms).

```sh
brokkr clippy --sweep windows
brokkr clippy --sweep windows-all
brokkr clippy --sweep macos
brokkr clippy --sweep macos-all
brokkr clippy --sweep aarch64
brokkr clippy --sweep riscv64
brokkr clippy --lib --sweep wasm
```

## Live comparisons

Use a Linux host with loopback, executable private scratch and a trusted
PATH. Cache the pinned Go module before building the independent peer.
Run from the workspace root. With `STRAUMR_OPENSSH_PREFIX` unset, the live
runner uses `/usr/sbin/sshd`, `/usr/bin/ssh-keygen` and
`/usr/lib/openssh/sftp-server`. For a private build, first run
`export STRAUMR_OPENSSH_PREFIX="$PWD/target/openssh-10.7/install"`.
The prefix must be absolute. The audit checks `sbin/sshd`, `bin/ssh-keygen`
and `libexec/sftp-server` under it. No OpenSSH program is sought on PATH.

Record the commit and actual versions
with the complete output. This matrix gives explicit versions for repeating
the run. Check HTTP/2 in curl's feature list.

| Peers | Required observations |
|---|---|
| OpenSSL 4.0.3 (minimum 3.6) | Fresh RSA and ML-DSA keys, signatures and ML-KEM in both directions, PKI path decisions, TLS client and server groups, nine suite cases, retries, refusals, chain staples, server identities and CA paths |
| Node.js 26.15.1 (minimum 22.15), curl 8.23.0 with HTTP/2 | HTTP/1 and HTTP/2, HTTPS, payloads, streaming, compression, connection reuse, proxy routes, both server drivers and both WebSocket drivers |
| gzip 1.14, zstd 1.6.0 | Independent readers for complete responses, streaming progress and the blocking writer |
| OpenSSH 10.7 client and server, Go 1.27.4 with golang.org/x/crypto v0.38.0 | Both GCM sizes against both implementations, login, host trust and refusal, renewals, reconnect and all 34 SFTP cases. Require bare-host revocation on another port and procfs with `-O allow-procfs` on Linux. OpenSSH 10.6p2 can exercise a subset only. |

```sh
openssl version
node --version
curl --version
gzip --version
zstd --version
"${STRAUMR_OPENSSH_PREFIX-/usr}/bin/ssh" -V
"${STRAUMR_OPENSSH_PREFIX-/usr}/sbin/sshd" -V
go version
mkdir -p target/ssh8/work target/ssh8/cache
brokkr lock run -- env CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off \
    GOTMPDIR="$PWD/target/ssh8/work" GOCACHE="$PWD/target/ssh8/cache" \
    go build -C devtools/live/go-ssh -mod=readonly -o ../../../target/ssh8/peer .
brokkr run straumr-live -- audit
brokkr run straumr-live -- all
```

Require a successful audit and every case passing. A missing peer, a
missing case or an early stop leaves the run incomplete. To repeat a case
use `brokkr run straumr-live -- list` and `brokkr run straumr-live -- run ID`.
For all transfer cases use `brokkr run straumr-live -- run sftp`.
A recording shows one exchange. Replay alone cannot confirm that a peer
still accepts a newly generated key or that an external decoder makes
progress before the stream ends.

### Refresh a recording

Use the public fixture credentials and deterministic inputs described in
[the recorder guide](../devtools/live/README.md). For example, from the root
with a destination that does not exist, run

```sh
brokkr run straumr-live -- record tls.openssl_staples_for_the_whole_chain staples.new
```

Inspect the peer version, arguments, clock, entropy, signer and bytes in
both directions. Check for private data and explain changed client output
before replacing `crates/straumr-tls/testdata/staples.wire` by hand.
Run `brokkr test -p straumr-tls openssl_staples_for_the_whole_chain` and the
full host gate. For the other captures use the same command with the ID
below and a fresh path. Replace the reviewed file under `devtools/live/testdata/`
and run `brokkr test -p straumr-live` and the full gate.

| ID | File |
|---|---|
| `wire.node` | `node.wire` |
| `ssh.openssh.aes128-gcm` | `ssh128.wire` |
| `ssh.openssh.aes256-gcm` | `ssh256.wire` |
| `ssh.openssh.p384` | `sshp384.wire` |
| `ssh.authentication` | `ssh-auth.wire` |
| `ssh.openssh.session256` | `ssh-rsa.wire` |
| `ssh.openssh.refusal` | `ssh-refusal.wire` |
| `ssh.go.aes128-gcm` | `ssh-go128.wire` |
| `ssh.go.aes256-gcm` | `ssh-go256.wire` |

## Checks selected by hand

Before each release run the release check and workflows above. Use the table
when the affected code changes, before tagging if the change is in the release.
Run each named filter separately. See [test environment](../docs/test-environment.md)
for peer versions, corpus inputs and host settings. Live comparisons run separately.

| Change | Command and prerequisites |
|---|---|
| Parsers and protocol engines | From the root run `devtools/fuzz-runner/fuzz_runner.py general run --all` and `devtools/fuzz-runner/fuzz_runner.py ws run --all` for the affected packages (10 seconds per target). It skips the targets that have passed since their code last changed, and adds a line for each run to [the log](fuzzes.md): commit those. Save failing seeds and corpora. |
| WebSocket framing or drivers | `brokkr build autobahn`, then `brokkr run autobahn-suite CASES BINARY` with upstream cases and the printed binary. Run `brokkr test -p straumr-ws test_soak_memory_bounded_no_growth` for allocation changes. |
| Certificate validation or suffix data | `STRAUMR_LIMBO_JSON=/path/to/limbo.json brokkr test -p straumr-pki compare_limbo` for validation. For suffix updates use `python3 crates/straumr-pki/src/ident/public_suffix_list.py --check public_suffix_list.dat` with the recorded input. |
| ML-DSA arithmetic, decoding or signing | `brokkr test -p straumr-crypto FILTER` with `all_coefficients` and `decoder_mutations`. |
| Arithmetic, ciphers, digests or comparisons in `straumr-crypto`, how they pick a kernel, or the compiler | With Valgrind installed on Linux x86-64 run `brokkr test --release --sweep crypto-baseline-cpu -p straumr-crypto memcheck`. That sweep builds for the baseline CPU, so the test harness can run under Valgrind. `RUSTFLAGS` cannot do that for a native sweep, whose own flags come last. Memcheck looks for branches and addresses that depend on a secret, with each choice of kernels that the CPU allows, up to `haswell`. Leave `STRAUMR_TEST_CPU` unset: a lower level would check fewer, and a higher one is refused. |
| X25519 arithmetic | `brokkr test -p straumr-crypto rfc7748_iterated_million`. |
| Server concurrency or streaming | `brokkr test -p straumr-server FILTER` with `scale_idle_tokio`, `scale_idle_blocking` and `scale_stream` on a host with spare descriptors and loopback capacity. |
| Desktop proxy discovery | `brokkr test -p straumr-proxy this_machine_can_be_read` in a desktop session. |
| Public interoperability investigation only | Choose a public test by function name from HTTP `interop.rs`, proxy `http.rs` or TLS `drivers/main.rs`, `survey/main.rs` or `system.rs`. Run `brokkr test -p CRATE FILTER` with network access and the roots or `STRAUMR_SURVEY_HOSTS` it requests. External availability varies. |

## When it stops halfway

The default crates.io rate limit per account is five new crates at once, then
one more every ten minutes. Publishing several new crates may take multiple runs.
Updates to existing crates have a separate limit.

A version that is up cannot be replaced, and `cargo publish` starts nothing if one of its
crates is up already. So go on with those that are missing, from the same commit:

    CARGO_BUILD_BUILD_DIR="$PWD/release/publish-2" cargo publish --locked \
        --registry crates-io --target-dir release/publish-2 \
        -p straumr-proxy -p straumr-ws -p straumr-server

Take what is missing from crates.io and not from Cargo's message. Its list of what
"has not been published yet" leaves out the crate that was just refused, and a crate that
timed out while waiting for the index is up.

One valid order, with the common `straumr-` prefix omitted, is
`base`, `diagnostics`, `http-core`, `crypto`, `host`, `pki`, `ssh`, `tls`,
`sftp` (if selected), `dial`, `http`, `ws`, `proxy`, `server`.
The release check prints the order for the actual selection. Cargo can
choose a different order among independent crates. Versioned dev-dependencies
count even when tests stay behind. For example, `straumr-server` asks for
`straumr-ws`.

If something has to be corrected in between, the family gets a new version, and all of
it is published again under that.
