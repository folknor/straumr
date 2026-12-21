# Structural hunt: tls-handshake (`crates/straumr-tls/src/tls/conn/`)

I read the code only. No builds or tests were run. Line numbers are as of
this reading.

Scope size: `mod.rs` 10477 lines (about 10370 of them tests), `server.rs`
5718, `client.rs` 4889, `server12.rs` 3479, `client12.rs` 3391, `common.rs`
1482, `record12.rs` 551, `ticket12.rs` 447, `stream.rs` 387.

The headline: the TLS 1.2 side has already been pulled into one shape
(`Records12` + `Engine12` + `drive`). The TLS 1.3 side has not. The TLS 1.3
client and server each carry their own copy of the processing loop, the
alert policy, the KeyUpdate machinery and the ticket and session policy.
Across versions, the resumption-security decisions (ticket key binding,
session scoping, whether a resumed client leaf is still valid) exist twice,
and their own comments say "Mirrors ...". Some of those copies already
disagree.

---

## 1. Decisions made in more than one place

### 1.1 Ticket sealing-key binding (security-critical, copied verbatim)
- Question: which trust configuration a resumption ticket is bound to.
- Sites: `server.rs:3569 ServerConnection::ticket_seal_key` and
  `server12.rs:1276 ServerConnection12::ticket_seal_key`. The two bodies
  are identical apart from the domain-separator string: HMAC over
  client-auth presence, `required`, anchor identities, distrust identities
  and CRL digests.
- Disagreement today: none. But an input added to one copy (a new revocation
  source, for example) and left out of the other is a cross-listener
  authentication bypass on that version only, and no test would notice.
- Owner: one `fn ticket_binding_key(ticket_key, client_auth, crls, label)
  -> TicketKey` next to `ClientAuthPolicy`. Better, a `TicketSealer` value
  built once per `ServerConfig` (it depends only on config, yet it is
  recomputed for every connection). Both engines take it from there.

### 1.2 May a ticket's recorded client leaf still stand in for client auth?
- Sites: `server.rs:3622 resumable_client_leaf` ("Mirrors the TLS 1.2
  engine's try_resume") and `server12.rs:1364-1397`, inline in
  `try_resume`. They share the validity-or-raw-key discrimination and the
  `verification_time.unwrap_or(now)` choice. The "required and no leaf, so
  refuse" check is inline in 1.2 (`server12.rs:1354`); in 1.3 it sits
  elsewhere in `try_accept_psk`.
- Disagreement: none found in the leaf check itself. The surrounding
  conditions are composed separately in each engine.
- Owner: a `ResumedClientIdentity::still_acceptable(&ClientAuthPolicy,
  &allowlist, now)` in one shared server-resumption module.

### 1.3 Ticket clock and when tickets are available
- Sites: `server.rs:3532-3554` (`ticket_now`, `ticket_clock`,
  `tickets_available`, `early_data_available`) and `server12.rs:1254-1262`.
- Disagreement: yes, small. The 1.3 path has a `test_ticket_time` override
  and also tells whether the clock is "live" (a pinned `verification_time`
  turns 0-RTT off). The 1.2 path does neither. Both treat `0` as "no clock"
  through a bare `filter(|t| *t != 0)`, so the "zero means absent" rule is
  written twice.
- Owner: a `TicketClock` type (`Option<UnixSeconds>` plus `pinned: bool`)
  derived once from `Clock` and the config.

### 1.4 Client-side session scoping (may this stored session be offered?)
- Sites: `client.rs:1277-1299`, inline in `new_with_offer_inner`, and
  `client12.rs:424 StoredSession12::usable_for`, whose doc says "Mirrors the
  TLS 1.3 scoping".
- Disagreement: yes, on three points.
  - `lifetime_seconds == 0`: the 1.2 copy reads it as "no hint, no
    client-side expiry", capped at `SESSION_LIFETIME_MAX_12`. The 1.3 copy
    computes `age >= min(0, MAX)`, so the session is always expired. Both
    are defensible per RFC, but nothing forces the choice to be made
    consciously.
  - An empty ticket is refused by the 1.2 copy only.
  - The 1.2 copy also requires `ems_used`.

  Name matching, the verification mode and the ticket length cap are
  spelled the same way in both.
- Owner: a `SessionScope { server_name: ServerName, verified: Verified }`
  stored inside both session types, with one `fn offerable(&self, target,
  now, lifetime_rule)`. The version-specific parts (lifetime meaning, EMS)
  become explicit parameters instead of silent forks.

### 1.5 Error to alert mapping: four copies
- Sites: `client.rs:3651`, `server.rs:4237`, `client12.rs:2404`,
  `server12.rs:2150`.
- Disagreement: yes.
  - `InappropriateFallback` maps to `inappropriate_fallback` only in the
    server copies. The client copies send `handshake_failure`, which is
    probably unreachable.
  - `UnsupportedExtension` is missing from `server12` (falls through to
    `handshake_failure`).
  - `MissingExtension` is missing from both 1.2 copies.

  Any new `Error` variant has to be added four times, and the `_` arm
  hides an omission.
- Owner: a single exhaustive `impl Error { fn alert(&self) ->
  AlertDescription }` with no wildcard, next to `Error` in the session
  scope. `Engine12::alert_for` then goes away.

### 1.6 Alert body parsing and alert-level semantics
- Sites: `common.rs:1024 parse_alert` (1.3) and `record12.rs:369
  parse_alert` (1.2). Inbound policy lives in `client.rs:2018-2044`,
  `server.rs:1606-1632` and `record12.rs:drain` (521-549).
- Disagreement: yes.
  - The 1.3 parser accepts any level byte (`0`, `7`, ...) as warning. The
    1.2 parser rejects levels other than 1 or 2 with `decode_error`.
  - Benign alerts: 1.2 lets `user_canceled` and `no_renegotiation`
    continue only at warning level. 1.3 lets `user_canceled` continue at
    any level. That matches RFC 8446 §6, where the level is ignored, but it
    is a separately written rule.
  - Outbound alerts are built as raw `[2, desc]` or `[1, desc]` byte pairs
    in `common.rs:567,575`, `record12.rs:197,214,466`.
- Owner: an `AlertLevel` enum and one `Alert::decode` in codec. One
  `InboundAlertPolicy { version }` answers continue, graceful close or
  fatal, and both drivers call it.

### 1.7 TLS 1.3 processing loop, close and failure policy, KeyUpdate: two copies
- Sites:
  - `client.rs:1982 process_new_packets` and `server.rs:1548`.
  - `client.rs:2166/2206 handle_key_update/send_key_update` and
    `server.rs:1721/1755`, the same apart from which secret is read and
    which is written.
  - `maybe_auto_key_update` at `client.rs:1916` and `server.rs:1464`.
  - `request_key_update` in both files.
- Disagreement: yes, one small one. On the `Ok(None)` KeyUpdate-reply
  failure, the server sets `self.state = State::Closed` directly
  (`server.rs:1643`). Every other path goes through `close()`, which also
  drops `pending_flight`. That is harmless while Connected implies no
  pending flight, but it is exactly the kind of drift the 1.2 `drive`
  removed.
- Owner: the 1.3 equivalent of `record12::drive`, a `drive13<E: Engine13>`
  in `common.rs`. Its trait has `handle_handshake`, `on_app_data(len)`,
  `handshake_completed` and `close`. A `TrafficSecrets { read, write, suite,
  consecutive_updates, sent, received }` owns KeyUpdate step, flood guard
  and auto-rekey for both roles. This is the `ed029df` move applied to 1.3.

### 1.8 Certificate message parsing: three parsers, two answers for an empty cert
- Sites:
  - `client.rs:3757 parse_certificate_list` returns `(der, exts)`.
  - `server.rs:3408 parse_certificate_list` refuses any extension with
    `UnsupportedExtension`.
  - `client12.rs:2376 parse_certificate_list_12`.

  The entry cap is reached three ways: `client.rs` re-exports
  `pki::MAX_CERTIFICATE_ENTRIES`, `server.rs` reaches it through
  `super::client::`, and `client12.rs` reads `pki::` directly.
- Disagreement: yes. A zero-length cert is `Error::Decode`
  (`decode_error`) in 1.3 and `Error::BadCertificate` (`bad_certificate`)
  in 1.2.
- Owner: one codec-level `CertificateList::decode(version, role_policy)`
  that returns typed entries. The per-entry extension policy is a
  parameter.

### 1.9 Outbound fragment cap under `record_size_limit`
- Sites: `common.rs:553 outbound_fragment_cap` (limit − 1, clamp) and
  `record12.rs:363 record_fragment_cap` (min). The inbound checks are at
  `common.rs:759` (ciphertext − tag) and `record12.rs:240` (plaintext).
- Disagreement: none. The versions really do differ (RFC 8449 §4). The
  domain question "what does this limit mean for version V" still has two
  owners, and the raw `Option<u16>` carries no version, so swapping the
  helpers type-checks.
- Owner: a `RecordSizeLimit(u16)` newtype, validated to `64..=2^14+1` at
  construction, with `fn send_cap(self, v)` and `fn accepts_inbound(self,
  v, len)`.

### 1.10 Which groups are supported
- Sites: `client.rs:588 DEFAULT_GROUPS` and `client.rs:606
  SUPPORTED_GROUPS`, two identical four-element arrays. The doc ties
  DEFAULT_GROUPS to the order of `NamedGroup::ALL` as well. There is also
  `server.rs:2672 implements_group` and the 1.2 `GROUPS_12`.
- Disagreement: none yet. Three independent lists answer "does the 1.3
  engine implement group G".
- Owner: a `const fn NamedGroup::tls13_implemented(self)`, or one table of
  group capabilities that every list derives from.

### 1.11 Is this ApplicationData record early data? (TLS 1.3 server)
- Sites: `ConnectionCore::early_data_routing` (`common.rs:189`) decides
  where the bytes land. `ServerConnection::early_data_remaining`
  (`server.rs:996`) together with `state` decides whether the record is
  allowed and debits the budget (`server.rs:1574-1604`).
  `early_data_accepted` and `deferred_chts.is_some()` decide whether
  EndOfEarlyData is due (`server.rs:1666`). `skip_early_data` in the core
  decides the reject path.
- Disagreement: none found. But it takes four flags in two structs, set at
  different sites, to describe one phase.
- Owner: one `EarlyDataPhase` enum owned by the core: `None`,
  `Accepted { remaining, chts }`, `Skipping { budget }`, `Ended`. Routing,
  budget and the EndOfEarlyData expectation all follow from it.

### 1.12 Cert-type preference defaulting
- `with_server_cert_type_preference` and
  `with_client_cert_type_preference` each turn "empty" into `[X509]`, in
  `client.rs:383/400`, `client12.rs:230+` and `server.rs:531/543`. They
  agree today. See 2.2.

---

## 2. Axes that should be types

1. Certificate type travels as `u8`. Examples are
   `negotiated_server_cert_type: u8` and `negotiated_client_cert_type: u8`
   (client and server), the preference lists `Vec<u8>`, the public getters
   returning `u8`, and the literals `0u8` in `client.rs:362`. Use
   `enum CertType { X509, RawPublicKey }` plus a non-empty
   `CertTypePreference`. That makes "unknown type" and "empty preference"
   impossible to build.
2. Cipher suite as `u16` with `0 = unknown`: `StoredSession::cipher_suite`
   (`client.rs:521`), `StoredSession12::cipher_suite`,
   `ClientConfig::cipher_suites: Option<Vec<u16>>`,
   `negotiated_cipher_suite() -> Option<u16>`. `CipherSuite` already
   exists, and the 0 sentinel should be an `Option`.
3. `StoredSession::cipher_suite` and `cipher_suite_hash` are two fields for
   one fact. Store a `SuiteParams` id and derive the hash.
4. Server identity in a session as `String`: compared with
   `eq_ignore_ascii_case` in two places, with IP-literal logic in
   `sni_host_name`. Use a `ServerName` newtype (DNS name or IP), normalised
   once, which also answers "send SNI?".
5. `verify_certificates: bool` stored on sessions and compared with `==`
   (`client.rs:1291`, `client12.rs:441`). Use an `Authenticated` /
   `Unverified` enum. A session minted unverified then carries that fact in
   its type.
6. Several facts travel as flags and counters.
   - The client's 0-RTT fields (`early_data_offered`,
     `early_data_was_offered`, `early_data_accepted`, `cets`,
     `early_data_suite`) describe one state machine. So do the server's
     (see 1.11). Use an `EarlyData` enum.
   - `psk_accepted`, `psk_mode` and `external_psk_identity` (and the
     server's `psk_used`) form one outcome: `enum PskOutcome { None,
     Resumed { mode }, External { identity, mode } }`.
   - `hrr_processed`, `hrr_selected_group` and `hrr_selected_suite` form
     `Option<HrrSelection>`.
   - `received_close_notify`, `handshake_completed` and `State::Closed`:
     `Closed` should carry `CloseReason { Graceful, Failed, PeerAlert(d) }`
     and keep `was_connected: bool`. The 1.2 side already notes "state alone
     cannot tell a graceful shutdown from a failure" (`record12.rs:80`), and
     both 1.3 engines say the same thing.
7. Alert bytes as `[u8; 2]` with level magic numbers (see 1.6). Use an
   `AlertLevel` enum.
8. `RecordSizeLimit` as a bare `u16`, validated only by the doc comment
   "Must be in 64..=2^14+1" on `with_record_size_limit` (`client.rs:453`).
   Is it enforced anywhere at construction? It needs a type (1.9).
9. The TLS 1.2 master secret as `[u8; 48]`, copied out by value.
   `Session12::keyed()` and `master()` return copies "for the caller to
   wipe" (`record12.rs:413-427`), and `StoredSession12.master_secret` is a
   `pub [u8; 48]`. Use a `MasterSecret` newtype that zeroizes on drop and
   is lent by reference. Manual wiping at every copy site is fragile.
10. The PSK binder label as `&'static [u8]` and the external flag as a
    `bool` (`OfferedPsk`, `client.rs:847`). Use `enum PskKind { Resumption,
    External(ExternalLabel) }`, which also fixes `obfuscated_ticket_age = 0`.
11. Raw-key allowlist as `&[Vec<u8>]` and the verify flag as a `bool` in
    `check_raw_public_key(verify, allowlist, spki)`. Two bools-and-slices
    sit next to each other, and the server passes `true` literally. Use a
    `RawKeyTrust` enum: `Pinned(set)`, `RefuseAll` or `AcceptUnverified`.
12. `run_certificate_verifier` takes `verified: bool, peer_is_server: bool`
    side by side, so they can be swapped silently. Use a `PeerRole` enum
    and a `ChainStatus` enum.
13. `select_offered_groups` fails with `Error::HandshakeFailure`, while the
    analogous `select_offered_suites` fails with
    `ConfigError::NoUsableCipherSuites`. A machine caller can branch on the
    second but not on the first. Make it a `ConfigError::NoUsableGroups`.
14. `Ch1Immutable` uses `ExtensionType(21)` (padding) as a magic number
    (`server.rs:803`). Use a named constant.

---

## 3. Structure

1. Write the TLS 1.3 analogue of `record12.rs`. `ConnectionCore` already
   owns the record layer, but the drive loop, the alert policy, close
   handling and KeyUpdate live in each engine (1.7). Move them into a
   `drive13`/`Engine13` pair, so that `client.rs` and `server.rs` are left
   with only handshake message handlers. I expect each file to lose several
   hundred lines, and the class of bug in 1.7 disappears.
2. Make one resumption module per role, not per version. Ticket key
   binding, the ticket clock, resumed-client-leaf acceptance (server) and
   session scoping (client) are version-independent policy spread over four
   engine files (1.1–1.4). A `conn/resume/{server,client}.rs`, with the
   ticket formats (`ticket12.rs` and the `TICKET13_*` code in
   `server.rs:3892-4236`) moved next to it, gives one owner. The 1.3 ticket
   format being embedded in `server.rs` while 1.2 has its own file is an
   accident.
3. Config types are owned by the engine files. `ClientConfig` (about 240
   lines with a public builder), `ServerConfig`, `ClientCertConfig`,
   `ReplayWindow`, `StoredSession` and `StoredSession12` all live in the
   handshake files. Their builders (cert-type preference, ALPN, record size
   limit, CRLs, verification time, ticket key) are re-spelled for 1.2 and
   1.3. The neighbouring scope owns `tls::Config`, so these per-version
   configs look like a second config layer. They should be projections of
   one config, built in the session scope, holding typed values from §2.
4. Suite tables are in the wrong files. `SUITES_12`, `lookup_suite_12`,
   `SigKind`, `GROUPS_12` and `peer_uncompressed_point` live in
   `client12.rs`, and `record12.rs` and `server12.rs` reach into
   `client12`. `server.rs` takes `MAX_CERTIFICATE_ENTRIES` through
   `super::client`. Both edges point the wrong way: the server depends on
   the client. Move them to a `conn/suites.rs` or to `crypto`.
5. `mod.rs` is about 10k lines of tests in five modules (`loopback_tests`
   ~4400 lines, `tls12_loopback_tests` ~3260, `audit_regression_tests`
   ~2270, `keylog`, `conformance`), plus three small free functions. The
   split by origin ("audit regression") is an accident of history, not of
   design. Organise tests by protocol property (record layer, early data,
   resumption, KeyUpdate, mTLS, alerts) in `conn/tests/*.rs`. A file per
   property is also where the pairwise 1.2-vs-1.3 agreement tests for §1
   would go until the duplicates are merged.
6. `stream.rs` is `#[cfg(test)]` only, yet it declares `pub trait
   ConnectionIo` and `pub struct Stream`, with test-only impls scattered at
   the bottom of each engine file (`client12.rs:2432`, `server12.rs:2215`,
   ...). Either it is the real blocking driver and should be compiled, or
   it is a test harness and belongs in the test tree. Right now it is
   neither.
7. `common.rs` mixes the record core with handshake policy:
   `parse_certificate_request_13`, `check_raw_public_key` and
   `run_certificate_verifier` are peer-authentication policy and belong with
   the pki glue. The record-layer half (`RecordBuffers`,
   `HandshakeReassembly`, `ReceiveBudget`) is the true shared core for both
   versions and could be a `conn/records.rs`, with `record12.rs` and a
   `record13.rs` (the current `ConnectionCore` record parts) as siblings.
8. `ConnectionCore` exposes setter pairs instead of transitions.
   `set_app_data_allowed`, `close_ccs_window`, `set_ccs_window_open`,
   `set_early_data_routing`, `set_inbound_record_size_limit` and
   `begin_skip_early_data` are each called from the engines in the right
   order. One `enum Epoch { Initial, EarlyData, Handshake, Application }`
   transitioned by `install_read(epoch, crypter)` would derive the CCS
   window, app-data permission, early routing and when the inbound limit is
   armed. That is the typestate move `ed029df` made for 1.2.
   `is_quiescent` checks eleven fields; with a typed epoch it shrinks to
   about three.

---

## 4. Other things noticed

- `client.rs:3643 config_wants_real_ech` always returns `false`, wrapped in
  a redundant block. Every ECH branch it guards (`client.rs:1307`, and the
  TLS 1.2-offer logic after it) is dead code. Either ECH is wired or the
  branches should go, because they read as though they were live.
- `record12.rs:183 emit_plain` drops `write_record` errors (`drop(...)`),
  while the 1.3 core latches them in `write_error`. This is a failure
  policy that differs by version. It is unreachable today because the
  fragmentation keeps payloads small, but the asymmetry is unexplained.
- `record12.rs:215 send_close_notify` drops the `emit_alert` result, so a
  close_notify that failed to encrypt (sequence cap) vanishes silently. In
  1.3 the same failure is latched and surfaced.
- `ReceivedSessionTicket::nonce` is `pub` with
  `expect(dead_code, ...)` outside tests.
- The `on_post_handshake` doc on the server (`server.rs:1701`) says
  "future commits may handle..." That is a stale forward reference.
- `client.rs:1901-1906`: the doc of the `transcript_len_for_test` hook is
  attached to `handle_handshake_for_test` (two doc paragraphs stacked).
- Per-connection recomputation: `ticket_seal_key` runs an HMAC over the
  whole trust store and CRL digests on every connection. It is a pure
  function of `ServerConfig`, so it can be cached there.
