# Design reading: `tls-protocol`

Scope: `codec/`, `conn/` and `crypto/` in `crates/straumr-tls/src/tls`, with their tests. I followed questions into `connection/`, `opts.rs`, `plan.rs`, `policy.rs`, `groups.rs`, `version.rs`, `limits.rs`, `fault.rs`, `error.rs`, `identity.rs`, `signer.rs` and `signature_registry/`.

This is from reading only. Nothing was built or run, so every behaviour below is derived from the code. All production code in the scope was read in full. Of the tests I read the harnesses, the test names and the parts that a finding needed.

Paths are relative to `crates/straumr-tls/src/tls` unless they start with `crates/`.

## The short version

The state machines are in good shape. States own their data, `PeerFinished`/`Established`/`VerifiedServer` cannot be forged from outside their modules, and errors are typed. What is left falls into five groups:

1. **Two places leave secrets unwiped in freed heap**, against the rule that the comments beside them state (B1, B2).
2. **What our hello offered is not kept as one fact.** TLS 1.2 asks the advertisement that was sent. TLS 1.3 asks the configuration for the same things (D1), and "did we offer TLS 1.2" has five answers (D2).
3. **The way into a connection exists in several versions.** A server reads its first ClientHello in one of three ways, and they already differ (D3). A client goes in by running the 1.3 engine and replaying bytes. One opening stage for each role would remove a lot of code (S1).
4. **Local facts are turned back into wire numbers**, and then need fallible conversions and internal errors to come back (T1).
5. **The engine tests run on a signing and policy path that production does not have**, and production types change shape under `cfg(test)` (S5).

Suggested order: B1 and B2 with a freed-memory test; T1, T2 and D1 (mostly mechanical); S1; S2 with D4 and D5; S5.

---

## Bugs and surprises

### B1. The TLS 1.3 handshake secret stays in freed heap

`ServerKeys` (`conn/client.rs`) and `FlightKeys` (`conn/server.rs`) are boxed. Their comments say why: "Kept in a box and used where it is, since a secret that is moved away stays behind as well."

`KeySchedule::application(mut self, …)` in `crypto/schedule.rs` takes the schedule by value. The callers are:

- `on_finished` in `conn/client.rs`: `keys.schedule.application(&transcript.current_hash())`, with `keys: Box<ServerKeys>`
- `Signing::finish` in `conn/server.rs`: `keys.schedule.application(…)`, with `keys: Box<FlightKeys>`

That is a partial move out of a `Box`. The callee's copy is wiped. The heap slot counts as moved from, so the `Zeroizing` in it never runs, and the box is freed with the bytes in place. An optimiser might pass the slot itself, but nothing guarantees that.

What stays is the Handshake Secret. With the transcript hash it gives the master secret, and so generation 0 of both application traffic secrets and the exporter secret. The comment on `ServerKeys` names exactly that as what must not happen, because it undoes key updates.

Fix: let `application` take `&self`, derive the master stage into a new `Chain`, and let the box drop with its contents in place.

### B2. ML-KEM key seeds stay in freed heap

`Reserved::share` in `crypto/kex/tls13.rs` calls `MlKem768DecapsKey::from_seeds(*seed)` and `MlKem1024DecapsKey::from_seeds(*seed)`, with `seed: Box<KeySeeds>`. `KeySeeds` (`crates/straumr-crypto/src/mlkem/mod.rs`) holds its 64 bytes inline in a `Zeroizing`. Moving it out of the box leaves `d` and `z` in the freed block, and those regenerate the whole decapsulation key. It happens for every hybrid share that a client sends, which is the default offer. The comment above `Material` ("Move only handles between vectors") shows that the authors meant to prevent this.

Fix: `from_seeds(&KeySeeds)`, or have it take the `Box`.

**A test that would find both.** `straumr-test-support` has `freed::{Freed, search}`. The proxy, WebSocket and family tests use it. I found no use in `straumr-tls`. A binary that runs a handshake for each version and role, with the traffic secrets and scripted seeds as markers, belongs there. A key log supplies most of the markers. The handshake secret and the seeds need a scripted entropy source or a recomputation.

### B3. `reply_required` can never be true for TLS 1.3

`ConnectionCore::reply_required` in `conn/record13.rs` is `received_close_notify && alerts == Unversioned`. `received_close_notify` is only set for `AlertAction::Close`, and `InboundAlertPolicy::Unversioned.classify` returns only `Continue` or `Fatal` (`codec/alert.rs`). `settle_version` never goes back to `Unversioned`. So the method is constantly `false`, and so is its use in `send_application_data`.

The doc comments have slipped too. "True once the peer's `close_notify` has been processed" stands on `reply_required` and not on `received_close_notify`. In the `RecordLayer` trait (`conn/engine.rs`) the first line above `reply_required` belongs to another rule. Say "closing is mutual" as a fact of TLS 1.2 instead.

### B4. Broken invariants are reported as the caller's or the peer's fault

`Error::InappropriateState` means API misuse, and `Error::diagnostic` maps it to `TlsFailure::Misuse`. It is also what the engines return when their own invariants fail. For example:

- `on_finished` in `conn/client.rs`, for a missing `PreparedSigner`
- `Ephemerals::choose` and three places in `on_server_hello_done` (`conn/client12.rs`)
- `Advertisement::retry` (`conn/hello.rs`), for a hello without `key_share`
- `Shares::new` and `ClientExchange::new` (`crypto/kex/tls13.rs`)
- `Engine::step`, for a complete handshake without a suite
- many transitions in `conn/record13.rs` and `conn/record12.rs`

An operator then reads "misuse" for an engine bug.

`InternalFault` exists for this, but `Error::alert` in `error.rs` gives its cases alerts that blame the peer: `KeyExchangeCurve`, `SchemeWithoutVerifier` and `MissingTrafficSecrets` say `illegal_parameter`, `RecordSeal` and `RecordLength` say `record_overflow`, and `MissingRecordSizeLimit` says `unsupported_extension`. All of them are `internal_error`.

T1, S2 and D1 make most of these states impossible. The rest should be `InternalFault`, and `InappropriateState` should be left to calls that a user makes.

### B5. The same mistake in the choice of suite has two alerts

A server that selects a suite of the other version gets:

- TLS 1.3 chosen with a 1.2 suite: `ProtocolFault::SuiteOfTls12`, `handshake_failure`
- TLS 1.2 chosen with a 1.3 suite: `ProtocolFault::UnofferedSuite12`, `illegal_parameter`

A spanning client offered both suites in one list, so the two cases mirror each other. I see no reason in the code for the difference. `illegal_parameter` fits both.

### B6. Smaller ones

- `parse_certificate_request_13` parses `signature_algorithms_cert` and drops it. The TLS 1.2 client holds its chain to the server's list (`EngineIdentity::chain_is_listed`), and the 1.3 client sends whatever chain it has. A test comment in `tests/refusals.rs` says that this is on purpose ("leaves it to the server"). My recollection of RFC 8446 §4.4.2.3 is that a client's certificates must be signed with an acceptable algorithm. Check the text, then either enforce it or say in the parser why not.
- `on_server_hello` in `conn/client12.rs` refuses any extension outside its list as `NotOfTls12`, `supported_groups` included. From memory, some deployed servers echo that one in TLS 1.2 and other stacks tolerate it. I have no evidence from this repository. Worth an interop probe.
- The module docs of `crypto/prf.rs` and `crypto/schedule.rs` end with the same paragraph about the DRBG personalisation of the client signer. It belongs to `crypto/sign.rs` alone.
- The comment above `suites_for_tls12` (`conn/client12.rs`) speaks of "a fresh offer and a handoff". A handoff does not use the function.

### An optimisation: hash the transcript once

`Transcript` (`crypto/hash.rs`) buffers every message and hashes the whole buffer for each `current_hash` or `hash_with`. A TLS 1.3 server does that five times in a plain handshake: after its ServerHello, through Certificate, through CertificateVerify, through Finished, and for the client's Finished. With client authentication there are more. A post-quantum chain makes the buffer tens of KiB, and the target CPU has no SHA-NI.

Once the suite is known, a live digest that is cloned for each reading makes this linear. The raw bytes are needed only before the suite is known and for the `CertificateVerify` of TLS 1.2. `Transcript<()>` already marks the first of these. `hash_with` becomes a clone and one update.

---

## 1. Axes that should be types

### T1. Local groups and suites are carried as wire numbers

There are two types called `NamedGroup`: `codec::NamedGroup`, any `u16`, and `tls::NamedGroup`, the groups implemented here. The plan holds local ones. The engines turn them into wire ones with `groups::wire` and `wire12`, and everything behind that converts back:

- `ServerConfig.groups` and `ServerConfig12.groups` are wire lists made from `plan.groups`.
- `KeyExchange::select` (`codec/offer.rs`) finds one of ours, then needs `from_wire(..).ok_or(Internal(UnsupportedGroup))`. So does `after_retry`.
- `kex::tls13::exchange`, `Reserved::new` and `answer` take a wire group and can fail for it.
- `kex::tls13::server` receives a `ClientShare` with a local group, converts it to wire, and `answer` converts it back.
- `Curve::of` is `Option`, because its argument may be anything.
- `Observations.group` is a wire group. Every write to it is a group that was agreed on, so it is known here. `Engine::step` and `Connection::negotiated_group` convert it again.

`InternalFault::UnsupportedGroup` exists only for this.

`Material` in `crypto/kex/tls13.rs` goes further. It does not store its group. `Material::group()` searches `NamedGroup::ALL` for one with the same `Exchange`, and returns `Option`. Two groups with the same exchange would silently be taken for each other.

Suites have the same loop: `plan.cipher_suites` (local) → `wire_suites()` → `suites_for_tls12` (lookup, `id`, `params().suite`) → wire.

Proposal:

- Engines, configurations and key exchange take `tls::NamedGroup` and `Suite12`/`Suite13`.
- Give the wire type another name, such as `GroupCode`, and `SuiteCode` for the suite. They appear only in decoded peer messages.
- Selection compares a local value with a list of codes and returns the local value.
- `Material` stores its group.
- For TLS 1.2 a `Group12` that holds its `Curve` replaces `in_tls12` beside `Curve::of` (see D8).

Hostile tests that offer unknown numbers should write the wire message, and not go through the client's constructor.

### T2. Three types for a version, and the widest one is used for decisions

`Version` (1.2 or 1.3), `Versions` (a set) and `ProtocolVersion` (any `u16`). Code that can only mean 1.2 or 1.3 takes `ProtocolVersion`:

- `select_alpn` in `conn/common.rs`: anything that is not 1.3 gets the 1.2 rule
- `SigningKey::supports_signing_version`: `_ => false`
- `SigningKey::preferences`, `SigningKey::sign`, `PreparedSigner::sign`
- `verify_signature`, `default_suites`, `Versions::each`, `Wanted::wants`
- `AlgorithmId::tls_scheme`: four arms for versions that never come

One flow uses both: `EngineIdentity::negotiate` takes `Version`, and the `sign` right after it takes `ProtocolVersion`. Use `Version` for all of it, and keep `ProtocolVersion` for the wire and the public API.

Related: `ClientHello.legacy_version` and `ParsedRecord.version` are `u16`, compared with `as_u16()` and literals. A `RecordVersion` with the rules as methods would hold the three that exist now (`opening_version`, `is_legal_record_version`, exactly 1.2).

### T3. A transcript hash has the type of a secret

`Secret` in `crypto/schedule.rs` is, by its own comment, "a secret of the key schedule, or a transcript hash". So nothing stops a secret where a hash is meant, or the other way round:

- `certificate_verify_content(sender, digest: &Secret)` would sign over a secret.
- `TrafficSecret::finished_verify_data(transcript: &Secret)`
- `KeySchedule::handshake` and `KeySchedule::application`
- `tls_exporter(exporter_master_secret: &Secret, …)` would export from a public hash.
- The exporter secret is a bare `Box<Secret>` in `Tail`, `Flown` and `Exporter::Tls13`.

In TLS 1.2 the arguments are slices: `extended_master_secret(hash, premaster: &[u8], session_hash: &[u8])` has two neighbours that can be swapped. The PRF functions take the master secret as `&[u8; 48]`, although `MasterSecret` exists.

Proposal: `TranscriptHash` (no wiping needed), `ExporterSecret`, `Premaster`, and `&MasterSecret` in `prf.rs`. `Transcript::current_hash` returns the first and nothing else makes one. A second step could mark what the hash covers (`Hash(CH..SH)`, `Hash(CH..server Finished)`), as each derivation is right for one point only.

### T4. The record crypter decodes an alert to find out what it is sealing

`Records12::emit_alert` encodes an `Alert` to two bytes. `RecordCrypter12::check_write` (`crypto/aead12.rs`) then calls `Alert::decode(payload)` to see whether it is fatal or a `close_notify`, because only that may take the last slot under a GCM key. A policy of the record layer is thus recovered from bytes in the cipher layer.

Pass a typed permission, such as `Slot::Ordinary` or `Slot::Closing`, from `Records12`. The cipher then knows sequence numbers and nothing about alerts.

### T5. Bare pairs and bools whose meaning is by position

- `ConnectionCore::record_size_limits() -> (Option<RecordSizeLimit>, Option<RecordSizeLimit>)` is (peer, ours). `conn/server.rs` reads `.0`, and `record_size_limit_negotiated` reads `.1`. The two mean opposite directions. `client12` has the same pair as a local tuple. Make it `RecordLimits { send, receive }` and use it in both record layers. `Records12` has the two as open `pub(super)` fields that engines assign.
- `ClientState12::Certificate(Box<Running12>, bool)`: whether a status was promised.
- `Inbound { handshake: bool, complete: bool }`, and `complete: bool` through `process_record`, `dispatch_inner`, `receive_alert`, `alerts` and `ReceiveBudget::alert`.
- `KeyUpdate.request_update` and `emit_key_update(request_peer_update: bool)`. An enum with the two names from the RFC reads itself.
- `choose_suite(…, client_order: bool)`.
- `start_flight(…, retried: bool, …)`, see D9.
- `certificate_list(body, format, role)`: `CertificateFormat::Tls13Client` already implies the role, so the arguments can contradict each other.

### T6. Other primitives

- **Message kinds.** `Received::kind()` is a `u8` compared with `hs_type::*`, beside `Received::name()`, which is a `HandshakeMessage`. Both are used for dispatch.
- **Client certificate types.** `Request12.certificate_types`, `CertificateRequest12.cert_types` and `SigKind::certificate_type()` are `u8`.
- **Protocol names.** `AlpnName` exists and only the server's answer uses it. `check_alpn` returns `Vec<u8>`, offers are `Vec<Vec<u8>>`, and `Observations.alpn` is `Vec<u8>`.
- **Randoms.** `Random` is an alias for `[u8; 32]`, for both sides. `prf::Randoms` guards the pair in one place. `log_handshake_secrets(random, …)` and `Hello12` do not have that. `ClientRandom` and `ServerRandom` would.
- **Certificate chains.** `CertificateList::encode` takes `&[Vec<u8>]` though `CertChain` is there.

### T7. Five names for a role

`crypto::Sender`, `record13::Role`, `record12::FirstFlight`, `Side::IS_CLIENT` and `straumr_diagnostics::TlsRole`, with `CertificateFormat` and `config::PeerRole` as mixtures. One `Role` with `peer()` would carry most of them. `PeerEvidence::FINISHED12` and the `TlsRole` arguments in `conn/peer/` then follow from it.

---

## 2. Decisions made in more than one place

### D1. What did our hello offer?

`Advertisement` (`conn/hello.rs`) holds exactly what was sent. TLS 1.2 asks it. TLS 1.3 drops it after the ServerHello, keeps only the list of extension types (`Keyed.extensions`), and asks the configuration for the rest:

| Fact | TLS 1.2 client | TLS 1.3 client |
|---|---|---|
| signature schemes | `offer.schemes` | `config.plan.signature_schemes` |
| application protocols | `offer.alpn` | `common.alpn_protocols` |
| record size limit | `offer.limit` | `common.record_size_limit`, else `InternalFault::MissingRecordSizeLimit` |
| suites | `offer.suites()` | `offer.suites()` |
| groups | `offer.groups` | the keys in `Shares` |

They agree today because both come from one configuration. They already differ under test: `test_wire_record_limit` and `new_with_offer` change what is sent and not what is checked.

Owner: `Advertisement`, kept in `Keyed` until the handshake is over. `InternalFault::MissingRecordSizeLimit` then disappears. `ClientConfig12.plan` is also not needed by an engine that adopts a hello, which its comment admits.

### D2. Did we offer TLS 1.2, and is that still open?

- `ClientConfig::offers_tls12`: `plan.versions != Tls13`
- `Mode::Modern { spanning }`, and `old` in `Proposal::encode`
- `on_server_hello` in `conn/client.rs`: **whether `extended_master_secret` was offered**. If that extension were ever dropped from the spanning hello, or added to the pure 1.3 one, version negotiation would change.
- `ConnectionCore.alerts == Unversioned`. `committed_to_tls13()` reads the alert policy as the version state, and `ClientSelector::feed` decides by it whether to keep bytes for replay.
- `Connection::client`, by matching `plan.versions` again

Owner: the client opening stage of S1. Until then, a `versions` field in `Advertisement`, and an explicit version state in the record layer from which the alert policy follows.

### D3. What may come before and with the first ClientHello?

A server reads it in one of three ways:

- `Opening::read` (`conn/opening.rs`), for a spanning server and for peeking
- `ConnectionCore` in `ReadEpoch::AwaitingHello`, for a server that speaks 1.3 alone
- `Records12` in `FirstFlight::Client`, for a server that speaks 1.2 alone

Each decides which content types may come, the bounds, empty fragments, interleaving, the form of an alert and the record version. They disagree:

- **An alert inside a fragmented ClientHello.** `Opening` and `ConnectionCore` refuse it as `HandshakeInterrupted`. `Records12` never checks for it, so a server for 1.2 alone reads the alert and may go on. The comment on `HandshakeReassembly::is_empty` says that no other content type may interleave, in either version. In `Records12` only a `ChangeCipherSpec` is held to that, also later in the connection. `what_is_no_hello_gets_one_alert` runs the case for 1.3 and for both, not for 1.2 alone.
- **An alert split over records, or two in one.** `Records12` accepts both. `Opening` wants exactly two bytes. An empty alert record is `EmptyAlert` in one and `AlertLength` in the other.
- **Too long a plaintext record.** `Opening` and `Records12` refuse it at its header. `ConnectionCore` uses `read_record` with the ciphertext bound and checks the plaintext bound only once the whole record is there.

The more lenient alert levels of a server for a single version are documented in `peek.rs`. The points above are not mentioned there.

Owner: `ServerOpening` for every server, see S1.

### D4. Which message may come now?

`Input::accept` (`conn/engine.rs`) is meant to be the one answer. The handlers answer again:

- `client12`, state `CertificateStatus`: `match message.kind()` with a fallback that builds the same `OutOfTurn(.., StatusOrKeyExchange)`. It cannot be reached.
- `on_certificate` in `client.rs` and `on_server_hello_done` in `client12.rs` test for `CERTIFICATE_REQUEST` again.
- `Due` lists almost the same variants as `Input`, matched by hand.

"Nothing may begin while a server waits for its own signature" is said in four places: `Input::ServerSignature` in `accept`, the `ServerState::Signature` arm of `on_message`, `Engine::inbound` together with `refuse_begun`, and the `debug_assert!` in `on_signature`.

After the handshake the rule is split over layers. `KeyUpdate` is taken out by its first byte in `ConnectionCore::next_message`, and the rest is in each `on_post_handshake`.

Owner: acceptance should return a typed message. A state that takes a Certificate or a request gets `enum { Certificate(..), Request(..) }`, decoded, and has nothing left to test. `Due` can be derived from that.

### D5. May this extension be in this message, given what we asked for?

- `check_response` with the `places` table (`codec/primitives.rs`), for TLS 1.3
- the `readers!` enums `Encrypted` and `Staple`, which refuse what the first one let through if there is no reader for it
- a hand-written match in `on_server_hello` of `client12`, for TLS 1.2
- `check_request`, for requests and tickets
- `CertificateList::decode`, for the certificates of a client

Within the TLS 1.2 match, "was it offered" is asked in four ways: `offer.offered(..)` for SNI and status, `offer.alpn.names().is_empty()` for ALPN, `offer.limit` some lines later for the record limit, and not at all for `ec_point_formats` and `renegotiation_info`.

Owner: one row for each extension with its places in both versions, and typed extension blocks for each message, as `OfferedHello` is for the ClientHello. `EncryptedExtensions::read(body, &Advertisement)` would return `{ alpn, limit }` and settle place, offer, repetition and form together. A new extension then cannot be read somewhere without being checked.

### D6. What must hold for every hello of a TLS 1.3 server?

`on_server_hello` and `on_hello_retry_request` in `conn/client.rs` each check the extensions, the echo of the session ID, that the suite was offered, that it is one of 1.3, and the selected version. The order differs: a ServerHello is asked for its version first, a retry last. So the same broken hello gets different errors and alerts. A test pins that ("is checked in another order"), which keeps the difference but gives no reason for it.

Owner: one `ServerHello13::check(&Advertisement, kind)` that returns the `Suite13`.

### D7. Is the signature made here, or waited for?

- `Source13::of` (`policy.rs`), used by `PreparedSigner::reserve`, with a fallback if there is no capability for 1.3
- `SigningMode` in `PreparedSigner`, which mirrors `Source13`
- `on_client_hello` in `server.rs`: `matches!(config.identity.key(), SigningKey::External { .. })`
- the `External` arm of `SigningKey::sign`
- `supports_signing_version`, for TLS 1.2
- `on_server_hello_done` in `client12.rs`: `Ok(None)` becomes `InappropriateState`

Clients and servers also sign by different routes. A client reserves a seed and later builds a DRBG from it. A server has its RNG in the engine.

Owner: `EngineIdentity`. One operation for both roles, `sign(..) -> Signed | Waiting(Unsigned)`. For TLS 1.2 a capability that has no waiting case, held by `ServerConfig12` as a value and not as an `Option` that `signature_scheme` has to test.

The reserved seed is there so that a client needs no randomness after its first hello. That principle does not hold for a spanning client, as `Downgrade` keeps a `ConfigRng` and draws again when TLS 1.2 is chosen. Decide whether it is wanted. If not, client engines can own the RNG as servers do, and `PreparedSigner`, `SigningMode` and the DRBG go.

### D8. Does TLS 1.2 have this group?

`NamedGroup::in_tls12` and `Curve::of(..).is_some()` are two matches on the same `Exchange`. `prove12` and `plan.rs` use the first. `Ephemerals::try_generate` and `ServerConfig12::key_exchange` use the second. If they drifted, `Ephemerals::choose` would fail with `InappropriateState`. `Group12` from T1 is the owner.

### D9. Is the compatibility ChangeCipherSpec still due?

`ask_again` sends it if the session ID is not empty. `start_flight` sends it if there was no retry or the session ID is empty. The two conditions are complements that have to be kept in step. Let `ConnectionCore` remember that it was sent.

### D10. May this side still send?

"Nothing follows our `close_notify`" and the outcome of an alert are written three times:

- `ConnectionCore`: `send_alert`, `send_close_notify`, `send_application_data`, `request_key_update`, `receive_key_update`, `delivers`
- `Records12`: `emit_alert`, `send_alert`, `send_close_notify`, `send_application_data`
- `ServerSelector` (`connection/select.rs`): `abort`, `close_notify`, its own `sent_close_notify` and `alert_outcome`, and its own framing of a plaintext record with `encode_header`

`send_application_data` also decides twice whether a write fits. TLS 1.2 asks the queue before the key, TLS 1.3 the key before the queue. A caller gets the recoverable `OutputBufferFull` in one and `Limit(WriteKeyRecords)` in the other. Tests pin both orders.

Owner: a write side in `conn/records.rs` that holds the queue, the goodbye and the alert, and that both record layers and the opening use.

### D11. How is a record sealed under a sequence number?

`RecordCrypter` (`crypto/aead.rs`) and `RecordCrypter12` (`crypto/aead12.rs`) each have the XOR nonce, the bound on writes and reads, the length check, the removal of plaintext after a failed seal, and the rule for the counter. The last one differs: a failed seal uses up its number in TLS 1.3 and not in TLS 1.2. Neither is unsafe as written, since nothing was emitted. But it is the most delicate rule in the layer, and it should have one answer.

Owner: one `Sealer { aead, nonce scheme, seq, bound }`, with `NonceScheme` as it is in `aead12.rs`. The versions keep their framing and additional data.

### D12. Which facts did the handshake settle?

`Observations` says that no step reads it, "here to be told and for nothing else". But `Engine::step` builds the public `HandshakeInfo` from it on completion, with an error for each fact that might be missing. The scheme of the peer is copied into it at four sites, although `VerifiedServer` and `ClientIdentity` hold it as evidence.

Owner: `Established`. Its constructors get suite, group and evidence, all present. `Observations` stays for what is reported on the way.

---

## 3. Structure

### S1. One opening stage for each role (the largest gain)

**Server.** Use `ServerOpening` for every server, whatever versions it speaks. It ends with a decoded hello, a version and the buffers, or an error. Then these go:

- `ReadEpoch::AwaitingHello` and `FirstFlight::Client`
- the two constructors `awaiting` and `opened`, and the `Option<Box<DecodedHello>>` in both `ClientHello` states
- most of D3

It has to be told which versions are served, so that the milder alert rule of a single version stays if that is wanted.

**Client.** A client for both versions starts a TLS 1.3 engine, keeps every byte, and replays them into a TLS 1.2 engine if that is what the server picks. That needs `Side::Handoff`, `Phase::HandedOff`, `Progress::HandOff`, `take_handoff`, `SentHello`, `Unversioned` inside of `ConnectionCore`, `committed_to_tls13`, `MAX_HS_PEEK`, and the special case for a goodbye.

The first message of the server is plaintext in both versions. A `ClientOpening` can send the hello, read as far as the end of that message, and make the one engine that goes on, with its `RecordBuffers`, as the server does. `Side::Handoff` is `Infallible` for three of four engines today, which shows that it is not a fact about engines.

The opening should also own its alerts and its goodbye. `connection/select.rs` then has no protocol in it, and `ServerSelector` no longer frames records.

### S2. The state of the record layer is split from the epoch it belongs to

`ConnectionCore.traffic: Option<UpdateState>` is `Some` exactly when `read` is `ReadEpoch::Application`. Both are set in `install_application`. Because the type does not say so, `InternalFault::MissingTrafficSecrets` and `MissingApplicationEpoch` exist, and `ok_or(InappropriateState)` stands in every method around updates.

Put the receiving half (`consecutive`, `received`) into `ReadEpoch::Application` and the sending half (`sent`, `asked`, `reply_pending`, `replies_wait`) into the write side. The server enters its application write epoch before the read epoch and may send no update until then, so the write epoch needs a state for that.

The transitions are also uneven. `finish_write` and `install_handshake_read` check where they come from. `set_write` replaces any epoch. `hello_received` and `skip_rejected_early_data` do nothing in the wrong epoch and do not say so.

### S3. The layers point both ways

- `codec` depends on configuration and policy: `extension.rs` uses `plan::Advice`, `config::AlpnName` and `ConfigError`. `alpn_names`, `alpn_offer`, `check_staples` and `check_status` are validation of a configuration, and only happen to know lengths of the wire.
- `codec` depends on `crypto`: `Finished::decode_tls12` uses `prf::VerifyData`, and `handshake12::signed_message` uses `prf::Randoms`.
- `crypto` depends on `codec`: `kex/tls13.rs` builds and stores the `key_share` extension.
- `crypto` depends on `opts`, `policy` and `x509`: `PreparedSigner` holds an `EngineIdentity`, and its choice of mode comes from `policy::Source13`.
- `limits` uses `crypto::AEAD_TAG_LEN`, and `crypto` uses `limits`.
- `signature_registry` takes `SignatureScheme` from `tls::codec`, and a test in `codec/primitives.rs` looks into `signature_registry`.

A direction that holds:

1. **Identifiers**: `SignatureScheme`, `ExtensionType`, group and suite codes, versions, alerts, `Role`. Depends on nothing.
2. **`codec`**: bytes to typed messages and back. No `ConfigError`, no policy.
3. **`crypto`**: key schedule, PRF, sealing, key exchange over raw shares. No extensions, no identities.
4. **`conn`**: the engines, and the signing of a handshake with an identity.

`crypto/sign.rs` splits along this line: the content of a `CertificateVerify` and its verification stay near the registry, `PreparedSigner` goes to `conn` or `identity`, and the methods on `SigningKey` go beside `SigningKey`.

### S4. Files with several jobs

- `codec/extension.rs`: builders and parsers for a dozen extensions, the rule for placement, validation of the configuration, two parsers for a record limit by role, and PSK checks. Split by message or by extension once D5 is done.
- `conn/engine.rs`: the record layer trait, the acceptance of messages, observations and the engine. `Input`/`Received` are a module of their own.
- `RecordLayer` has some twenty methods, and `Observed`/`SessionEngine` in `connection/engine.rs` repeat most of them one level up. A close state returned as one value (`sent`, `received`, `mutual`) replaces three methods in each. `reply_required` now passes through five layers to say one thing about TLS 1.2.
- `conn/common.rs` holds SNI, ALPN and `ServerSetup`, which have nothing in common.
- `tests/pair.rs` is the loopback, and ends with a builder for a HelloRetryRequest.

### S5. The tests follow the entry point, and the engines under test are not those that ship

**Layout.** `conn/tests/` and `tests/` both have `alerts`, `authentication`, `client_auth`, `exporters`, `key_update`, `negotiation`, `options`, `records`, `retry`, `signing` and `versions`. The difference is whether a test begins with an `Engine` or a `Connection`. More of the same behaviour is in the four `conn/*/tests.rs`, `connection/opening_tests.rs` (whose fixtures `codec/hello_tests.rs` borrows) and `codec/hello_tests.rs`, which mostly tests servers. `tests/` hangs under `connection` by a `#[path]`. Whoever changes a rule has to look in all of them.

**A second decision about signing.** `EngineIdentity::from_key` (test only) decides what an identity can sign with through `LeafRsaForm`, `leaf_rsa_form`, `leaf_permits` and `SigningKey::schemes`. Production goes through `Identity::schemes`, `find_by_tls_scheme` and `SignaturePolicy::permits`. Every engine test that uses `ServerConfig::with_rsa` and its like runs on the copy. `crypto/sign/tests.rs` tests the copy at length, and that says nothing about what ships.

**Types that change under `cfg(test)`:**

- `EngineIdentity.leaf` is an `Option`, and `check_own_signature` returns `Ok(())` when it is `None`. `from_key` always sets `None`. So the engine tests under `conn/` skip the check of a wrong external signature. Tests over `Connection` do cover it (`connection/signer_tests.rs`, `tests/profiles/mldsa.rs`).
- `EngineIdentity::negotiate` can ignore the offer (`insists`).
- `ServerCertificates::for_reporting` keeps the CRL that production drops.
- `ClientConfig`, `ClientConfig12`, `Server12`, `Server13`, `Client13`, `ServerConfig` and both crypters have extra fields. Three of these change what is negotiated: `force_no_ems`, `test_wire_record_limit`, `test_signature_algorithms`.

**Proposal.**

- One suite by behaviour, over `Connection` and real configurations, with the version as a parameter.
- Hostile and odd peers are written as wire bytes, or by a scripted peer that owns its keys. `tests/profiles.rs` does this for TLS 1.2, where it rewrites flights, and `kex::forged` does it for shares at a single point. The same idea replaces the switches inside of the engines.
- Unit tests stay for the codec, the key schedule, the record layers and the reassembly, which have interfaces of their own.
- `LeafRsaForm` and all that hangs on it is deleted.

---

## Looked at and found sound

So that nobody repeats it:

- Completion cannot be reached without a verified Finished and evidence of the peer. `PeerFinished`, `Established`, `VerifiedServer` and `ClientIdentity` have private fields, and their constructors are few.
- `ProtocolFault::alert` and `RecordRule::alert` are the one mapping from rule to alert, without a wildcard.
- The bounds in `limits.rs` join a number to its error and are related by assertions at compile time.
- The repeated calls of `require_handshake_boundary` at a change of keys, and the second look at `offers_tls13` in the engine, are one answer confirmed at several gates. They are not duplicates.
- `CertificateAnswer` and `CertificateAnswer12` look alike and differ by reason. The 1.2 rule about the listed chain is a real difference.
- The downgrade sentinels and the random of a HelloRetryRequest have one definition each in production code.
- The comparison of the two ClientHellos (`first_change`, `verify_ch2_matches`) destructures the hello, so a new field cannot be forgotten.
