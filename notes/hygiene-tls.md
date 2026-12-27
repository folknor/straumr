# Hygiene findings: certificates, trust and protocol of straumr-tls

Everything whose fix lands in `straumr-tls`, or in the DER of `straumr-crypto`: X.509,
trust, the protocol engines, the configuration, the drivers and the ureq
connector.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

Since then the cryptography has become `straumr-crypto`. Where an entry gives paths relative to
`crates/straumr-tls/src/`, those of `algorithm_oid`, `bignum`, `cipher`, `cpu`, `ct`, `der`, `ec`, `hash`,
`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.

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

---

## TLS-053 - Some codes of macOS are still only typed by hand

*From `tls-trust`; paths relative to `crates/straumr-tls/src/system/`.*

A test on macOS compares eight codes for trust and certificates in `macos_decide.rs` with the headers of the SDK. The
operational codes there have no such check. Neither have the keys that `SecTrustCopyExceptions` uses ("SHA1Digest",
"SSLHostname" and so on), which Apple does not document. If a release of macOS renames one, the exemption of the name
starts to refuse and an unknown issuer loses its reason. Both fail closed, and only the workflow for macOS would show it.

Bench: N/A

## TLS-065 - No limit can be changed, by an operator or by a test

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The receive budgets in `limits.rs` are fixed at compile time. Two consequences:

- A deployment with something larger, a long ML-DSA chain with staples or a proxy that sends
  thousands of tickets, meets `MAX_HANDSHAKE_REASSEMBLY` or the quiet budgets and has no setting.
  `Identity::new` accepts a chain of up to 16 MiB (`MAX_OWN_CHAIN`), and its rustdoc warns that our own
  engines read 128 KiB.
- Tests exercise the full output cap, peek buffer and quiet message count. The rejected early-data budget is one exception.
  `skip_rejected_early_data(budget)` takes it as an argument, and its tests use 64 and 1024 bytes.

Move: a `ReceiveLimits` value held by `RecordBuffers` and the selectors, `Default` from the constants,
handed in through `EngineCommon`. Which fields become public settings is a separate decision. The
compile-time relations become a `validate` at `build`, plus the assertions on the default.

Bench: N/A

## TLS-075 - The state of a handshake is spread over options that the state enum implies

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Session12` was made so that "a handler that needs both takes them from one place instead of trusting
the call order". The TLS 1.3 engines and the rest of the 1.2 ones still trust it. `ClientConnection`
has `suite`, `hs`, `client_hs_secret`, `exporter_secret`, `cert_chain`, `negotiated_group`,
`pending_flight` and `certificate_answer` as separate fields
beside a `State` that determines which are set. The servers also keep optional fields such as `client_leaf_key`,
`negotiated_sig_scheme`, `ske_scheme`, `group`, `ephemeral`. The result:

- handlers use `ok_or(Error::InappropriateState)` to guard assumptions about call order;
- both TLS 1.3 engines take the pending flight in `provide_signature` after checking the state;
- cleanup by hand: `send_close_notify` lists what to drop, differently in all four engines. The 1.3
  client goes to `State::Cancelled`, and the 1.3 server has no such state and stays in `WaitClientFinished`;
- `on_client_finished` in `server12.rs` re-checks that a required certificate was seen, and says that
  the invariant otherwise depends on the order of the states.

`ClientExchange` inside `State::WaitServerHello` shows the other way: advancing drops the keys.

Move: each state carries what it needs, and what outlives the handshake goes into one
`Negotiated` value, built once at the end. This is a rewrite of the four engines' state and would
put the guarantee in the type. A server that requires a certificate could enter `Connected`
only with evidence that it verified one.

Bench: COVERED - `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.held_bytes_per_connection and kv.inline_bytes_per_connection, for what is left of the handshake; `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake, for a handshake with the new states. The hand cleanup in `send_close_notify` is not measured.

## TLS-077 - Four engines repeat what is the same for all

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

All four engines implement `is_handshaking`, `is_handshake_complete`, `close`, `abort`,
`write_tls_into`, `wants_write`, `pending_output` and `take_received_into`. Both TLS 1.3
engines also expose key update counters. The implementations repeat the forwarding to
the record layer. In `connection/engine.rs` each engine forwards calls again through
`Observed` and `SessionEngine` and builds its own `EngineReport`. The loops already have shared owners
in `conn/common.rs` and `conn/record12.rs` for `Engine13` and `Engine12`.

The TLS 1.3 client checks completion in `take_received_into` because the server can send
data while the client is still waiting for a signature.

Move: a shell `Engine<V: Version, R: Role>` that owns the record core, `Closed` and the accessors,
with the role's handlers as the only thing that differs. `Observed` is then implemented once.

Bench: COVERED - `brokkr bench tls-bulk --suite tls13-aes128-gcm,tls12-ecdhe-ecdsa-aes128-gcm --record-bytes 256`, wall, for the record paths of both versions (`feed` and `compact`); `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake; `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.inline_bytes_per_connection.

## TLS-104 - The blocking and the asynchronous driver each have the rules of the stream

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`push` and `drain_wire`, `receive` and `receive_async`, `tell_peer` and `send_last_alert`, `read_plain` and `read_plain_async`,
`shake_hands` and `handshake` are pairs with the same rules: what latches which direction, that
`Interrupted` is retried, that zero bytes written is an error, that an alert is told only while the output is usable, and in which
order failure, data and end are reported. The shared state (`WireQueue`, `Latch`, `hear`, `heard`, `fill`, `say_goodbye`) is already
common. What is left twice are the loops. Checks such as `usable && tells_peer(..)` are written out in both, and
both drivers repeat the checks for `Interrupted`.

I found no divergence that is not deliberate (a timeout of a read, and the wait at the end). Each later rule
has to be put in twice all the same. Move: write the loops once against `Wire`, whose `Poll` a blocking transport gives by
mapping `WouldBlock` to `Pending` with the error kept beside it, and have the blocking driver decide what a `Pending` means. That is a
real rewrite of the most delicate file here, and `stream/tests.rs` is a good net for it. Enforced by: there being one loop.

Bench: COVERED - `brokkr bench tls-stream --driver blocking,tokio,futures-io --transport memory,choppy`, wall, and kv.writes_per_record, flushes_per_record and reads_per_record; per call `--read-bytes 1` or `--write-bytes 1` with kv.ns_per_read and kv.ns_per_write. Constructors: `brokkr bench tls-connect --driver blocking,tokio,futures-io`. The alerts and the order of failures are for the tests.

## TLS-119 - Client authentication and a single staple cannot be changed on a built server configuration

*Paths relative to `crates/straumr-tls/src/tls/`.*

`ServerConfig::to_builder` keeps the settings, but `ServerConfigBuilder::client_auth` takes a whole `ClientAuth` and
nothing takes it away again. `ClientAuth.required` (`trust.rs`) cannot be read back, and `client_policy` gives the roots
only, so a caller cannot change the roots and keep the rest without remembering it. `ServerIdentity` has no way to drop
one staple and keep the other, and the getters of the staples are `pub(crate)`.

Move: decide which of these an application that reloads needs, and give it those.

Bench: N/A

## TLS-120 - A key in a device cannot request a certificate

*Paths relative to `crates/straumr-tls/src/x509/`.*

Certificates, CRLs and OCSP responses can be prepared, signed elsewhere and finished (`prepare`, `tbs`, `finish`).
`CertificationRequest` in `csr.rs` has only functions that take a `CertSigner`, which needs the key in the process. A
random source of the caller's can be given to them, a signature made elsewhere cannot.

Move: a `CertificationRequest::prepare(sig_alg, subject, subject_key, extensions)` that makes the checks of
`create_with_extensions`, and a `PreparedRequest`, exported from `mod.rs`. A request holds the key that has to verify it,
so its `finish` can check the signature, which `PreparedCertificate::finish` cannot.

Bench: N/A

## TLS-125 - `CrlStore` cannot add every list of a PEM text

*Paths relative to `crates/straumr-tls/src/tls/pki/`.*

`RootCertStore::add_all_pem` adds every certificate of a text and reports what it left out. `CrlStore` in `crls.rs` has
`add_pem`, which reads one CRL, so a caller with a bundle of lists has to split it.

Move: `CrlStore::add_all_pem`, with a report like that of the roots.

Bench: N/A
