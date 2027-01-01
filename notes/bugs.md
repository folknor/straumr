# Defects from the design hunt

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

Defects that the hunters met while they read for structure, and decisions that are made
in several places and already give a wrong answer.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## BUG-403 - A probe test fails on a target without accelerated kernels

*Read, not run.*

`probe::at_level` (`crates/straumr-crypto/src/cpu/observed/probe.rs`) panics with "nothing was chosen by the CPU" if its
closure never asks the CPU detector. `a_level_ends_with_what_ran_under_it` in `crates/straumr-tls/tests/probe.rs` is
compiled for every target under `--cfg straumr_probe`, and passes it `suites_offered`. That asks `aes_gcm_accelerated`,
which on a target that is neither x86-64 nor aarch64 answers without a question to the detector, since there is no token
to ask for. Unless something else on the way asks, the test fails there although the order of the suites is right. The
probe lanes run on the host, so it takes a run of them on, say, riscv64. A fix is to compile the test only where there are
kernels.

## BUG-405 - The entropy source of a multipart form can panic as it is dropped

*Paths relative to `crates/straumr-http/src/`. Read, not run.*

`Multipart` in `body.rs` holds the application's `Arc<dyn EntropySource>`, set with `Multipart::with_entropy`, as it is.
The other things of the application's in that file are in a `Contained`, which stops a panic of their destructor. If
the form has the last reference to a source whose destructor panics, the panic goes on in the caller of `with_entropy`,
of `Request::multipart`, or of the drop of an unfinished form. If `try_fill` of the same source panics first, the
destructor runs while the thread unwinds, and the second panic ends the process. It never reaches the task of a
connection, since the form is finished before there is a request to send.

The class: an `Arc<dyn EntropySource>` is held bare in other places too, in the proxy's logins and handshakes, the
configuration of straumr-tls, the WebSocket openings and dialer and the options of straumr-sftp. Which of those can
drop the last reference where a panic matters is not examined. A type for a held source that contains it would decide
it once.

## BUG-409 - A TLS handshake that got no worker thread is told as a failure of the peer

*Read, not run.*

`TlsFailure::new` (`crates/straumr-dial/src/error.rs`) chooses the kind by the peer and by whether a certificate was
refused, and by nothing else. So `tls::Error::Worker` (the system refused a thread for a verifier or a signer, or one
ended without a result) and a `VerifierUnavailable` over `straumr_tls::VerifierLimit` become `ErrorKind::OriginTls` or
`ProxyTls`, whose party is the peer or the proxy, and `ProxyTlsFault::Handshake` in `fault`
(`crates/straumr-proxy/src/connector/proxy_tls.rs`). `reference/error-model.md` calls `Error::Worker` a failure of this
side. It takes a connection whose policy has a verifier or a signer that needs a thread, on a host that gives none. The
fetch of a PAC script looks at the TLS error itself (`of_request` in `crates/straumr-proxy/src/error.rs`); the
connections of the application do not.

## BUG-412 - The error model names two places that repeat an interrupted call without a count, and there is a third

*Read, not run.*

`reference/error-model.md` says that a transport that blocks counts the attempts that were cut short, and that blocking
TLS and the proxy handshake repeat without a count, for a stated reason. The blocking server does so too:
`retry_in_steps` (`crates/straumr-server/src/time.rs`), under its writes, its plain blocking transport and its TLS
stream, goes round on `Attempt::Interrupted` until its `left` fails, which a timeout that is off never does. Either the
document names it with its reason, or it gets the count.

## BUG-415 - A settings program that could not be started for the limit of processes is not told as a failure of this host

*Read, not reproduced.*

On Unix a `fork` that fails for the limit of processes gives `EAGAIN`, which `straumr_host::failure::exhausted` does not
know, since for a socket that code is no failure at all. So `SettingsProgramFailure::Spawn` with it
(`crates/straumr-proxy/src/error/settings.rs`, `says`) counts as a failure of the source of the settings and not of this
host, which a caller sees as another kind of error and which is remembered for longer. Spawning needs a question of its
own, beside `exhausted`.
