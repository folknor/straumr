# Lints and conventions

What `brokkr check` holds the tree to beyond compiling and passing its tests,
why each rule is there, and how to write an exception.

## The clippy and rustc lints

`[workspace.lints]` in the root `Cargo.toml` is the whole policy, and a
crate inherits it with `[lints] workspace = true`. The
`[manifest]` check `lints_workspace_required = true` in `brokkr.toml`
enforces workspace lint inheritance for every member. Run
`brokkr clippy -p <crate> --all-features` to inspect a crate's diagnostics.

The clippy list has groups for style, error handling, async safety, type
safety and placeholders. The cast lints
(`cast_possible_truncation`, `cast_sign_loss`, `cast_possible_wrap`) matter
most here: a length that silently wraps in a parser is a protocol bug.
`unfulfilled_lint_expectations` is denied for the workspace, so a stale `#[expect]` fails.

Left out, on purpose:

- `match_same_arms`, `redundant_else`, `unnested_or_patterns` and
  `map_unwrap_or` are matters of taste.
- `unwrap_used`, `expect_used`, `panic`, `too_many_lines` and
  `cognitive_complexity` suit a binary. A library's tests and its
  proven-infallible internals are written with what they forbid.
- The rustdoc link lints do nothing without a rustdoc phase in the check, which
  costs check time (`check-time.md`). They are not adopted until that is measured.
  `brokkr check --script release` builds the documentation with warnings denied.
- `print_stdout` and `print_stderr`: event logging goes through the optional
  adapter in `straumr-diagnostics`, which `diagnostic-facade-owner` guards.

## Options of connected sockets

macOS answers `EINVAL` to every `setsockopt` on a socket that is shut in both
directions. The peer can do that at any moment: by closing its end of a Unix
socket, or with a reset over TCP. Linux takes the option all the same, so code that
sets one and expects no failure works here and fails there now and then.

`disallowed_methods` is therefore denied, and `clippy.toml` lists the setters of
the standard library, socket2, rustix, Tokio and async-net. What to do instead:

- In a test, `straumr_test_support::Peer` is the other end of a connection. It keeps
  its timeouts beside the socket, so they can be set at any time, and its
  constructors set a small receive buffer or an end with a reset before they connect.
  A test never ignores the error, which would hide real faults.
- Outside tests, a timeout belongs to `straumr_time::TimedSocket`, or to a driver with a
  clock of its own that waits with `straumr_time::sockets`. An option is set
  before the connect if there is one. On an accepted socket the refusal is no failure:
  the code goes on, reads what has come before that, and hears then how the connection
  ended.
- Whatever is left has an `#[expect(clippy::disallowed_methods, reason = "...")]` that
  says why a peer that has gone does no harm there, in a test for instance that it holds
  the other end itself.

Clippy reads only the nearest `clippy.toml`. Those of `straumr-proxy` and `straumr-sftp`
repeat the list beside bans of their own, and the `workspace` script compares them with
the root's. `straumr-proxy` bans the system's clocks, and `straumr-sftp` every open of a
local file but the one in `local::open_regular`, since opening a named pipe can wait for
ever.

## unsafe

`unsafe_code` is set crate by crate in each `lib.rs`, not in the workspace
table. Crates without unsafe code use `forbid`. Crates with scoped
exceptions use `deny`. The exceptions
are `#[allow(unsafe_code)]` on the one module or item that needs it, each with
its `SAFETY` comments: CPU instructions, assembly, wiping memory, and calls into
the operating system that have no safe wrapper. [Security](security.md) says which
crate has which. A new exception is as narrow as those, never crate-wide.

## Writing an exception

A lint that does not fit code that is right as it is gets
`#[expect(clippy::lint, reason = "...")]` on the narrowest item that needs
it: the statement or the function. `expect` rather than `allow`, so the
exception fails once it stops matching anything. The one wider scope is a
module whose whole job is what the lint objects to: the cast lints in the
`straumr-tls` arithmetic modules (bignum, ec, mlkem, cipher, hash, ct, rng,
rsa, kdf), where taking the low bits of a `u128` product or reinterpreting a
mask is the algorithm. Those take a module-level `#![allow(..., reason = ...)]`
naming only the cast lints that file fires; `allow`, because a module's casts
can sit under `cfg(test)` or one architecture, where an `expect` would fire as
unfulfilled on the other build. Never on a crate. Protocol and parsing code
(TLS records, X.509, SFTP) gets no module scope: a length that wraps there is
a bug, so each cast is a `try_from` or a sited `expect` with its proof.

## Dependencies: deny.toml

The `deps` check runs `scripts/check_deps.py` offline against every repository
lockfile. It reads the repository policy in `deny.toml` and rejects unknown keys.
It checks the following rules:

- registries listed in `[sources] allow-registry` and repository path packages;
- wildcard policy for repository dependency declarations and duplicate-version
  policy per lockfile. Brokkr shows duplicate warnings in the check notes.
- no crate in `[bans] deny`: the C toolchain crates (`cc`, `cmake`,
  `pkg-config`), the C TLS and crypto stacks, the C compression libraries;
- no `-sys` crate and no `links` key, except the ones `[bans] pure-rust-sys` lists as pure
  Rust (`linux-raw-sys`, `windows-sys`: OS interfaces bound in Rust, with no
  C build). Each entry must occur in a lockfile.
- every licence expression satisfied by `[licenses] allow`, which lists only
  licences whose removal would reject a locked package, plus one per-crate exception each for `MPL-2.0` (the
  Public Suffix List data in `straumr-tls`) and `CDLA-Permissive-2.0` (the
  Mozilla roots in `webpki-root-certs`). An exception for a crate that has
  left the lockfile fails, so a stale one is removed.

The gate requires cached registry manifests for all locked packages, including
other targets, so it can verify every licence and `links` field offline. A new dependency with a new licence
is added to `allow` only after reading its licence, with the crate named in a
comment if only one crate needs it.

The `workspace` script compares dependency examples with the family version and
the README and CI toolchains with the minimum Rust version. It checks that the
workflows agree on nextest, that each job outlasts its combined step budgets
and that each nextest run has time to report after its global timeout.

It also checks dependency inheritance, production
features that mention dev-only dependencies, that Tokio is optional in every published
crate and no default feature turns it on even through sibling features, that a crate's own `clippy.toml` has the
root's list, that the two fuzz packages build and run alike, and that the sweeps with every
feature (`all`, `doctests`, `windows-all`, `macos-all`, and any other that names all
packages) list every package and feature.

## Other platforms

`brokkr check` lints for the host only. Code for another platform is
type-checked by hand when it changes, with `brokkr clippy --sweep NAME`:

- `windows` and `windows-all`, `aarch64`, `riscv64`: their targets have to be
  installed.
- `macos` and `macos-all`: cargo builds the standard library from source, so
  they need no installed target, but a nightly toolchain with `rust-src`. This
  is the real target, tests included, so every `cfg` for macOS is compiled.

The `-all` sweeps are the ones that reach code behind a feature, such as system
trust. A clean sweep says that the code compiles and passes the lints. It does
not link or run anything, so it does not show that a declaration of a system
function is right.

## Text conventions

In `brokkr.toml`, all text-only and fast:

- `gremlins` (brokkr's default scan, no table): no curly quotes, typographic
  dashes, ellipses or invisible characters in source or docs.
- `docs-cite-no-line-numbers`: docs cite a file and a symbol, never a file
  with a line number after a colon, since line numbers drift.
- `durable-text-never-cites-notes`: code, docs, manifests, workflows and bench scripts never point into
  the transient findings folder; they carry the context inline instead.
- `build-scripts-set-no-rustc-env`: a changing build-script env recompiles
  the package graph on every check.
- `no-kernel-timeouts`: the timeouts of the system's sockets, where clippy does not
  see them: in doctests, and in code for other platforms. It goes by the result
  that those setters return and ours do not, so it can miss one. A line that has an
  `expect` for clippy ends in `// held-peer`.
- `no-allow-dead-code`: code in a crate's `src/` that is unused on some targets
  or without some feature carries a per-item, cfg-scoped
  `expect(dead_code, reason = ...)`, never an `allow`, so the exception fails
  once the code is used or gone. Helpers shared by integration tests may have
  the `allow`, since each test binary uses others of them.
- `tls-record-size-owner`: the 2^14 bytes of a TLS record are
  `MAX_PLAINTEXT_FRAGMENT` of the codec and what is derived from it, in tests as
  well.
- `tls-cpu-probe-owner`, `tls-attributed-kernels-are-safe` and
  `tls-token-kernels-import-no-intrinsics`: they keep `straumr-tls`'s
  accelerated kernels inside the scheme `src/cpu.rs` describes, where the
  compiler compares a kernel's instructions with what was probed. They are
  tripwires for the ways around it, not the check itself.
- `ct-barrier-owner`: a mask from a secret bit is made in `ct/barrier.rs` of `straumr-tls`,
  by the `asm!` barrier or, in a `const fn`, by `const_mask_from_bit`.
- `tls-wipe-owner`: no `black_box` in the symmetric code of `straumr-tls`, where it once
  stood in for a wipe. Secrets are wiped with volatile stores. The one exception carries
  the marker `// measured: per-block wipe` and its reason.
- `tls-codepoint-owner`: the TLS engines take an extension, suite, group or signature
  scheme by its name in the codec's tables, never by its number.
- `tls-oid-owner`: an object identifier is declared and encoded by its name in
  `x509::oid`. The rule knows the ways in which `straumr-tls` writes one down and no other
  array of numbers. Tests write the arcs out, since they check the table too.
- `http2-preface-owner` and `http-continue-owner`: the HTTP/2 preface and the
  `100-continue` expectation are spelled in `straumr-http-core` alone.
- `http1-line-owner`: in `straumr-http-core` a request line and a field line are put
  together from their parts by the functions in `wire.rs`. A whole line that is
  constant, such as `connection: close`, is written out where it is sent.
- `http2-initial-values-owner`: 65,535 and 4096 in the HTTP/2 code are the named initial
  values of a connection. A line where the number is something else ends in
  `// no HTTP/2 initial value`.
- `sftp-extension-name-owner` and `sftp-message-kind-names`: `straumr-sftp` and its tests
  use the crate's names for extensions and message kinds. `tests/wire.rs` spells them out,
  since it checks them. All of these rules leave other tests free to write wire bytes, but
  for the two of SFTP.
- `sftp-limits-owner`: the resource limits of `straumr-sftp` are in `src/limits.rs`, beside
  the assertions that relate them. It goes by the names: `MAX_`, `MIN_` and `MOST_` in
  front, `_BUFFER` and `_TAIL` at the end. `MAX_CLOSE_FRAME` follows from the wire format
  and stays in the codec.
- `ws-tuning-owner`: a constant of `straumr-ws` that is not public and is a bare number or
  time is in `src/tuning.rs`. Public defaults stay with the setting they belong to, and
  what is derived from the protocol stays with the protocol.
- `proxy-login-status-name`: `straumr-proxy` compares with the named status and
  not with a bare 407. Comments and tests may write the number.
- `features` (`scripts/check_features.py`) checks Cargo feature names in Rust
  and Markdown under crates and devtools, docs, reference, the root README and
  changelog. Shared text can use any workspace feature. A qualified name such
  as `straumr-ws/tokio` selects its crate. Bare names within a member belong to it.
- `ci-required-tests` (`scripts/ci_required_tests.py --check-sources`) looks for
  each platform's required test by its final name in the library sources or
  integration test file. CI checks the complete path and result in JUnit.
- `no-audit-labels`: a comment does not carry the number that some old review gave
  its subject, since nobody can look it up. The rule knows the forms that were found
  here. The numbers in `straumr-ws`'s `tests/attacks.rs` are its own.
- `no-module-wide-casts`: the scope that [Writing an exception](#writing-an-exception)
  refuses to the parsers of `straumr-tls` and `straumr-sftp`.
- `doc-examples-compile`: no Rust example in a crate is marked `ignore`. One that cannot
  run here is `no_run`, and what is no Rust says so, such as `text`.
- `test-trust-owner`: a test that needs some `SystemTrust` takes it from
  `tests/support/trust.rs` of `straumr-tls`, which needs no installed roots where trust
  comes from files. One that is about the machine's trust, or about what the constructor
  refuses, ends the line in `// machine trust`.
- `tls-evidence` (a script check, `scripts/check_tls_evidence.py`): each path and test that
  the conformance table in `straumr-tls`'s `HANDSHAKE.md` names is in the crate.

Not adopted:

- A rule against emphasis in capitals. straumr quotes RFC 2119 requirement keywords (MUST,
  SHOULD, MUST NOT) throughout, and in a protocol stack those capitals are the
  specification's.
- A rule that `<{} bytes>`, which stands for hidden text, is formatted only by
  `Hidden` in `straumr-http-core` and its counterpart in `straumr-sftp`. It would find
  only a copy that prints the same. What does harm, a type that prints the text itself or
  its length in some other form, it cannot see. The redaction tests look at the output.
- A rule that versions of OpenSSH are written only in `ssh.rs` of `straumr-sftp` and in the
  READMEs. What `SshConfig` requires is stated there. The versions in `login.rs` are
  history: they say since when a line of the log has the form that is parsed next to them.
  A rule could not tell the two apart, or `10.0` from the start of an address.
- A rule against `elapsed() <` in `tests/hostile.rs` of `straumr-sftp`, whose time limits run
  on a clock moved by hand. The tests beside it use the same bound rightly, to show that
  something did not wait in real time, and a rule for a single file would miss the same
  bound written in another way.

## Formatting

`rustfmt` defaults; there is no `rustfmt.toml`.
Run `brokkr fmt` before committing.
rustfmt finds the file of a `mod` in plain code and in `cfg_select!`, and not of one that is
an argument of a macro of ours: it skips that file and says nothing. So modules are declared
outside of such macros.

## Package file inventory

`brokkr check --script package-files` compares Cargo's release file lists
with the README, the other Markdown files, notices and licences of each crate, and its
copies of `LICENSE-MIT` and `LICENSE-APACHE` with those at the root. Every published crate
has to have a README and the two licences. `NOTICE` and `LICENSES/` are for a crate with
borrowed work, and one without has neither. Nothing that belongs to the repository alone
may be in a package. The workspace
check also requires dated copyright notices from copied licence texts to appear
in each crate's `NOTICE`.

A package holds what builds and documents the crate. Integration tests, test data
and their tools stay in the repository, by `exclude` in the manifest: they need
`straumr-test-support`, which is not published, and programs of the host. Unit tests
are in `src/` and so in the package, where most crates' do not compile. The fuzzers live
outside every published crate, under `devtools/`.

`brokkr check --script release` makes the packages and builds each from its own
contents. It takes minutes and is no part of the gate: see
[Releasing](../reference/releasing.md).
