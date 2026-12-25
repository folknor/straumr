# Hygiene hunt: `tls-engines`

The sans-IO TLS 1.2 and 1.3 engines. Paths are relative to
`crates/straumr-tls/src/tls/` unless they say otherwise.

**How this was read.** In full: the production code of `codec/`, `conn/`, `connection/`,
`crypto/`, and `limits.rs`, `peek.rs`, `groups.rs`, `version.rs`, `secret.rs`, `opts.rs`,
`error.rs`, `HANDSHAKE.md`, `brokkr.toml`, `docs/lints.md`, the error model. In part: `plan.rs`,
`config.rs`, `keylog.rs`, `identity.rs`. The inline tests of `record13.rs`, `client.rs`,
`suite.rs`, `hash.rs`, `kex.rs`, the codec and `peek.rs`, and of the test directories only
`conn/tests/key_update.rs` and `tests/records.rs`. The other tests were only searched. Nothing
was built or run: every claim is from reading, and "unverified" marks what reading did not settle.

Findings are numbered for reference, not ranked. The first three are faults rather than hygiene.

---

## Faults found on the way

### 1. A `KeyUpdate` split over two records is never counted as a flood

`ConnectionCore::receive_key_update` (`conn/record13.rs`) infers "there was other traffic" from the
read sequence number: `if under_retired_key > 1 { consecutive = 0 }`. The number counts records and
not messages. A peer that sends each five-byte `KeyUpdate` as two handshake records has a sequence
number of 2 every time, so the run is reset to 0 every time and never passes
`MAX_CONSECUTIVE_KEY_UPDATES`. With `update_not_requested` nothing else stops it:

- `budget.control()` is charged only `if ku.request_update`;
- `budget.handshake_fragment()` resets the count of empty records and charges nothing.

Each such update costs two HKDF expansions and an AEAD key schedule, the cost the limit exists for.
The drivers still end it at `MAX_QUIET_BYTES` (1 MiB, roughly twenty thousand updates at some 50
wire bytes each). A caller of the sans-IO `Connection` has no such backstop, so there it has no end.
No test in `conn/tests/key_update.rs` splits an update.

Move: do not infer. Count a run of `KeyUpdate`s and clear it where a nonempty application record is
accounted, in the same place where `ReceiveBudget::account` clears `quiet`. Then one type owns
"has the peer sent anything useful", instead of `ReceiveBudget` and `TrafficSecrets::consecutive`
each having its own idea of it. If tickets are to keep resetting the run, they are at least bounded
by `quiet`.

Enforceable: by a test that sends `MAX_CONSECUTIVE_KEY_UPDATES + 1` split updates of each kind.

### 2. TLS 1.2 connections keep the whole handshake transcript for life

`Transcript::seal` drops the buffered handshake once no hash is needed. Its only callers are
`conn/client.rs` and `conn/server.rs`, both TLS 1.3. Neither `on_server_finished`
(`conn/client12.rs`) nor `on_client_finished` (`conn/server12.rs`) seals, so each established
TLS 1.2 connection holds every handshake byte: both hellos, both certificate chains, a stapled OCSP
response. That is some kilobytes at best and can be far over 100 KiB, for as long as an idle
pooled connection lives. It does not grow, since post-handshake messages do not reach it, but
nothing structural says so: a TLS 1.2 handler that updated the transcript after `Connected` would
grow it without a bound, which is just what `seal` prevents in 1.3.

Move: seal in both. Better, make it impossible to forget: hold the transcript in the state that
needs it, so that reaching `Connected` consumes it (finding 27).

Enforceable: `transcript_len_for_test` exists for 1.3 only. The same test over all four engines, or
the type.

### 3. The same bad key share gets different answers, because the check is written twice

Two functions parse a peer's uncompressed NIST point, with the same comment about compressed forms:

| | wrong form or length | off the curve | failed ECDH |
| --- | --- | --- | --- |
| `crypto/kex.rs::peer_point` (TLS 1.3) | `IllegalParameter` | `IllegalParameter` | `IllegalParameter` |
| `conn/client12.rs::peer_uncompressed_point` (TLS 1.2, both roles) | `IllegalParameter` | **`Decode`** | **`PeerMisbehaved`** |

So an off-curve point is `illegal_parameter` in 1.3 and `decode_error` in 1.2. The comment there
says "as before", so the difference was kept and not chosen.

X25519 has the same trouble inside of TLS 1.3. A wrong length of a plain X25519 share is `Decode`
(`agree` and `server` in `crypto/kex/tls13.rs`), while a wrong length of the X25519 part of a hybrid
is `IllegalParameter` (`split`), as is the wrong length of a NIST share. TLS 1.2 uses `Decode` for
X25519 as well, in `client12.rs::ecdhe` and `server12.rs::on_client_key_exchange`.

Move: one module for plain ECDHE, keyed by group: generate, share, agree. `kex/tls13.rs` has it
nearly complete (`x25519`, `nist`, `ec_secret`, `x_secret`). Both TLS 1.2 engines carry a third and a
fourth copy of it (`Ephemerals` + `ecdhe`, and `Ephemeral` + the match in
`on_client_key_exchange`).

Enforceable: with the module in place, a text rule that `BoxedEcPublicKey::from_sec1` and
`X25519PublicKey::from_bytes` occur in the engines only under `crypto/kex`. One table test of bad
shares over all versions, roles and groups pins the answers.

---

## One value, one owner

### 4. The downgrade sentinel is spelled twice

`DOWNGRADE_SENTINEL_TLS12` in `conn/client12.rs`, and `SENTINEL` inside `apply_downgrade_sentinel` in
`conn/server12.rs`, with the bytes once more in two comments. They agree today. The client side
checks one and the server writes the other. `client.rs` (1.3) and `server12.rs` reach into the TLS
1.2 *client* for shared protocol facts: the sentinels, `TLS_FALLBACK_SCSV`,
`peer_uncompressed_point`, `admits_signing_curve`.

Move: the sentinels beside `HRR_RANDOM` in `codec/handshake.rs`, which is the same kind of value (a
magic `random`) and says of itself that both sides use that exact constant.

Enforceable: a text rule for `0x44, 0x4F, 0x57` outside the codec.

### 5. `2^14` has five more production sites that the owner rule cannot see

`tls-record-size-owner` holds `MAX_PLAINTEXT_FRAGMENT` to one definition, but excludes
`tls/crypto/**`, and its pattern `\b1 << 14\b` does not match `1usize << 14`, the way it is written
there. Production: `RecordCrypter::encrypt_into` (`crypto/aead.rs`), and `open_in_place` and
`encrypt_into` (`crypto/aead12.rs`). Two more are in test-only twins (finding 24).
`RECORD_SIZE_LIMIT_MAX` in `codec/extension.rs` writes `(1 << 14) + 1` and then asserts that it
equals the constant, instead of being made from it.

Move: name the constant at each, define `RECORD_SIZE_LIMIT_MAX` from it, drop both exclusions, and
widen the pattern to `\b1(?:_?[ui]\w+)? << 14\b`.

### 6. The record header is `5` by hand nearly everywhere

`RECORD_HEADER_LEN` is private to `conn/record13.rs`, and that file writes `5` itself three times in
`next_message` (`in_off + 5`, `[0; 5]`, `frag_start - 5`). Also: `read_record_with_max`
(`codec/record.rs`), `record12.rs::next_message`, `record_prot.rs::overhead`, `encrypt_into` in both
AEAD files, `&[u8; 5]` in every decrypt signature, and the `(5 + 1 + 16)` in the last assertion of
`limits.rs`.

The header is also *written* in three places: `write_record`, and `encrypt_into` in each AEAD file.
The TLS 1.3 one spells the version as `0x03, 0x03`.

Move: a `RecordHeader` in the codec with `LEN`, `encode` and `parse`, passed instead of `[u8; 5]`.
A type makes most of the literals disappear by itself.

### 7. The handshake header and its 24-bit length are decoded in four places

`ReadCursor::u24`, and by hand with shifts in `HandshakeReassembly::pop` (`conn/records.rs`),
`ClientHelloPeeker::decode` (`peek.rs`) and `adopt_sent_client_hello` (`conn/client12.rs`). The
literal `4` goes with it: `raw.get(4..)` in `on_encrypted_extensions`, `[4..n]` in the peeker.

The encoders are as scattered. A `Finished` message is built by `build_finished` in `client.rs`,
`client12.rs` and `server12.rs`, and inline by `send_finished` in `server.rs`. Three of the four
write the 24-bit length by hand beside `with_len_u24`. A `Certificate` message is built four times
and a `CertificateVerify` three times, and `CertificateVerify` is also decoded three times
(`c.u16()`, `c.vec_u16()`, `c.expect_empty()`), while every other message of the handshake has a
struct with `encode` and `decode` in the codec.

Move: `Finished`, `CertificateVerify`, `CertificateList::encode` and `EncryptedExtensions` in the
codec, over `RawExtension` lists. `server.rs` also has five hand-written copies of "type, then
length-prefixed body" where `encode_extensions` exists and is private.

Enforceable: a text rule that `hs_type::` constants are pushed or put into a `vec!` only in `codec/`,
and `<< 16` nowhere else in the engines.

### 8. Codepoints that live outside the codepoint table

`tls-codepoint-owner` says that wire codepoints are named once in `u16_id!`. What gets past it:

- `ExtensionType(44)` in `process_client_hello` (`conn/server.rs`). This is `COOKIE`, which has a
  name. The rule looks for hexadecimal only.
- `TLS_FALLBACK_SCSV: u16` in `conn/client12.rs`, wrapped as `CipherSuite(TLS_FALLBACK_SCSV)` in two
  engines. Its sibling `EMPTY_RENEGOTIATION_INFO_SCSV` is in the table.
- `SupportedCipherSuite::offer_name` (`crypto/suite.rs`) lists ten CBC suites by number and name.
  The table has the same ten as constants, each with `#[expect(dead_code)]`. One value, two spellings,
  and the one that is used is the one the table does not own. See finding 22.
- `ClientCertificateType`: `RSA_SIGN`/`ECDSA_SIGN` are constants local to
  `CertificateRequestPlan::certificate_types` (`plan.rs`), and `1u8`/`64u8` in
  `suitable_client_cert_scheme` (`conn/client12.rs`). The server's request and the client's reading
  of one, from two sources.
- `status_type = 1` (OCSP) four times and `curve_type = 0x03` three times, in the codec.
- `0x0303` as the legacy version, as a literal or as `[3, 3]`, in `client.rs`, `client12.rs`,
  `server.rs`, `server12.rs`, `record12.rs`, `aead.rs`, `aead12.rs`, `handshake.rs` and
  `is_legal_record_version`, beside `ProtocolVersion::TLSv1_2.as_u16()`.

Enforceable: extend the pattern to decimal arguments and to `CipherSuite\([A-Z_:]+\)`, and the paths
to `tls/crypto` and `plan.rs`. Better: make the tuple field private to the codec, with
`from_wire(u16)` for decoding. Then no engine can build an unnamed one at all. For `0x0303`, type the
`legacy_version` of the hellos and the version of a `ParsedRecord` as `ProtocolVersion`.

### 9. The key log labels are strings at every call

`CLIENT_HANDSHAKE_TRAFFIC_SECRET` and the four others of TLS 1.3 are literals in both `client.rs`
and `server.rs`, and `CLIENT_RANDOM` in both TLS 1.2 engines, and all again in the table of
`keylog.rs`. A misspelt one is a line that Wireshark ignores without a word, and it only shows in
one role. The tests list them too, so they would catch a change, though not say which copy is right.

Move: the engines call `log_handshake_secrets(client, server)` and `log_application_secrets(...)` on
one helper in `keylog.rs`, which owns the strings and their order. That also removes the `if let
Some(kl)` block repeated six times.

Enforceable: a text rule for `"(CLIENT|SERVER|EXPORTER)_` outside `keylog.rs` and tests.

### 10. The key-derivation strings of TLS 1.2 are repeated where they are reserved

`check_exporter` (`crypto/prf.rs`) refuses five labels because the handshake uses them. The
functions that use them spell them again, two of them (`client finished`, `server finished`) in the
engines and not in `prf.rs`. A new or corrected label does not reach the refusal by itself. The 12
of `verify_data` is likewise in `prf.rs` as an array length and in both engines as
`body.len() != 12`, and in both `build_finished`.

Move: a `Label` enum in `prf.rs` that `prf` takes. `RESERVED` is then all its variants, and a label
that is used and not reserved cannot be written. The length check belongs into
`prf::verify_finished`, where its 1.3 twin leaves it to the comparison.

### 11. `64` is the least `record_size_limit` in two parsers and a constructor

`parse_record_size_limit_raw` (`codec/extension.rs`) compares with 64 and then both callers put the
value through `RecordSizeLimit::new` (`config.rs`), which compares with 64 again. The text of
`ConfigError::RecordSizeLimit` has "64 to 16385" by hand. The first check can go: `new` refuses the
same values with the same result.

### 12. Defaults that a forgotten assignment would silently bring back

`conn::ServerConfig::from_common` and `ServerConfig12::from_common` fill `groups` and
`cipher_suites` with the public defaults, `supports_tls13` with `false`, `stapled_crl` with `None`.
`ServerEngines::new` (`connection/translate.rs`) then overwrites them one by one from the plan. If an
assignment is left out, a server with a narrowed or private policy accepts the public groups. That is
a wrong accept, and nothing at the site would look odd. `EngineCommon::of` already guards the other
half with an exhaustive destructuring "so that no setting is forgotten", and so do the client's
configs, which take the plan.

Move: the constructors take the `ServerPlan`, as `ClientConfig::new` takes the `ClientPlan`. The
defaults move to a `#[cfg(test)]` constructor beside `ClientPlan::of_defaults`.

Enforceable: by the signature.

### 13. Numbers of `limits.rs` repeated in prose

`HANDSHAKE.md` (512 KiB, 32 KiB, 4 MiB, 64 KiB, 128 KiB, 64 certificates, 32, 1,024, 64), the crate
README (1 MiB), `docs/tls-trust.md` (128 KiB), and rustdoc in `connection/mod.rs` ("4 MiB", "65
updates"), `error.rs` (two times "4 MiB"), `identity.rs` ("64 certificates and 128 KiB"), `peek.rs`
("64 KiB ceiling"). The private constants cannot be linked from public docs, so a copy is needed
somewhere. All agree with the code today, except as in finding 14.

Move: `pub` constants for those that a caller meets (`MAX_PENDING_OUTPUT`, `MAX_PENDING_PLAINTEXT`,
`MAX_HANDSHAKE_REASSEMBLY`, the certificate count), linked from rustdoc instead of quoted. For
`HANDSHAKE.md` a unit test with `include_str!` that looks for each number formatted from its
constant.

---

## Limits: finding, changing and trusting them

### 14. What `limits.rs` says the message count does holds for TLS 1.2 alone

The module says the shared record core "counts messages and empty records", and `MAX_QUIET_MESSAGES`
is "Handshake and other non-application messages the record core accepts in a row ... a fragmented
certificate counts once". In TLS 1.2 both engines charge every handshake message, at the top of
`handle_handshake`. In TLS 1.3 nothing of the sort happens. Charged are change_cipher_spec, tickets,
alerts that go on, empty records, and only those key updates that ask for an answer. A certificate
is not counted, and neither is an update that asks for nothing, which is half of finding 1.

The charge is made by hand at seven places in five files, and which events pay is decided at each.
Also stale in the same file: the run "also covers several `KeyUpdate`s coalesced into one record".
A coalesced second one is refused as `UnexpectedMessage` by the `hs_pending` check of
`receive_key_update`.

Move: charge in one place, where `next_message` hands a message out, for both versions. Then the doc
is true, and finding 1 would have been bounded at 1024.

Enforceable: `ReceiveBudget::control` private to `records.rs`, so that no engine can choose not to
call it.

### 15. `limits.rs` promises every bound and does not have every bound

"Every bound the TLS engines and drivers place on what a peer may send or make them hold." Missing:

- `KEY_UPDATE_SOFT_LIMIT` (`crypto/aead.rs`) and the AES-GCM cap `23_726_566` (`crypto/suite.rs`).
  The relation that `updates_for_write` relies on, soft limit below the cap, is asserted in a test
  module, against a second copy of the number.
- `MAX_CERTIFICATE_ENTRIES`, from `pki`, enforced in `codec/certificate.rs`.
- `PSK_BINDER_MIN` and the local `MOST`, with its unnamed `8 * 1024` for "the rest" of a hello, in
  `codec/extension.rs`. `MOST` is checked against nothing: the claim that the rest of a hello stays
  under 8 KiB is prose, and a further hybrid group moves it.

`tls-limits-owner` cannot notice. It wants `MAX_` or `MIN_` at the start of the name and the
declaration at the start of a line, so a suffix, another word, or a constant inside a function or
module passes. `codec/certificate.rs`, `codec/record.rs`, `codec/mod.rs` and `crypto/` are not in its
paths.

Move: bring the first in, with the assertion, or say in the module doc which are elsewhere and why
(the certificate count is `pki`'s, for one). For `MOST`, a test that builds the largest hello the
configuration can produce and compares.

### 16. No limit can be changed, by an operator or by a test

All limits are `pub(crate) const`. Two consequences:

- A deployment with something larger, a long ML-DSA chain with staples or a proxy that sends
  thousands of tickets, meets `MAX_HANDSHAKE_REASSEMBLY` or the quiet budgets and has no setting.
  `Identity::new` accepts a chain of up to 16 MiB (`MAX_CHAIN`), and its rustdoc warns that our own
  engines read 128 KiB.
- Tests have to send the real thing: 4 MiB to reach the output cap, 64 KiB for the selector, a
  thousand messages for the quiet count. The early-data budget is the exception.
  `skip_rejected_early_data(budget)` takes it as an argument, and its tests use 64 and 1024 bytes.

Move: a `ReceiveLimits` value held by `RecordBuffers` and the selectors, `Default` from the constants,
handed in through `EngineCommon`. Which fields become public settings is a separate decision. The
compile-time relations become a `validate` at `build`, plus the assertions on the default.

### 17. One client hello, two verdicts, by configuration

A server for both versions refuses a ClientHello of which it holds more than 64 KiB
(`MAX_HS_PEEK`, `connection/select.rs`). The same server pinned to one version takes up to 128 KiB
(`MAX_HANDSHAKE_REASSEMBLY`). The bound is looked at only while the hello is incomplete, so a larger
one still passes if it completes within one `FEED_CHUNK` of crossing the line: the verdict also
depends on how the bytes were cut. The assertion in `limits.rs` allows `<=`. Nothing says why it is
not `==`.

Move: apply the bound to the message length the peeker has read (`needed`), at once and for all
configurations, with one constant for "a hello". That refuses early instead of after 64 KiB.

### 18. The public peeker has no bound, and does not say so

`peek_client_hello` and `ClientHelloPeeker` are for callers that choose a certificate per connection.
The loop their docs describe is "read more bytes and call again" on `Ok(None)`. A peer that claims a
16 MiB hello, or drips one-byte records, gets `Ok(None)` for as long as it likes, and the caller's
buffer grows by up to 6 bytes for each byte of hello. Our own `ServerSelector` knows this and keeps
its own bound beside the peeker. An outside caller learns of it from nothing in the rustdoc.

Move: the limit goes into `ClientHelloPeeker::decode`, as in finding 17, with a public error. The
selector then needs none of its own.

Enforceable: a test that feeds an endless hello to the public type.

### 19. Local limits are reported as faults of the message, each in another way

| Limit | What the operator is told |
| --- | --- |
| hello over `MAX_HS_PEEK` | `Decode`, "TLS decode error" |
| more than `MAX_EXTENSIONS` | `Decode` |
| handshake message over 128 KiB | `RecordOverflow`, "TLS record-size limit exceeded", though every record was fine |
| retry cookie over 8 KiB | `IllegalParameter` |
| too many certificates | `Certificate(Limit(CertificateCount))` |
| floods | `PeerFlood` or `QuietLimit` |
| unread plaintext | `PlaintextBufferFull` |

The error model asks that a kind name one event and whose it was, and that a limit be named. The
variant `RecordOverflow` documents only the two record bounds. A chain that is too large for us is the
likely case in practice, and its message sends the reader after the record layer or a TLS proxy.

Move: `Error::Limit(TlsLimit)` with a variant for each constant, and one function from it to the alert
that each has today.

Enforceable: if the limits come through one type (finding 16), its check functions return that error
and no site chooses.

---

## Errors

### 20. Whoever reads the error learns the kind of fault and nothing else

`Decode`, `IllegalParameter`, `UnexpectedMessage` and `HandshakeFailure` carry nothing, and cover
nearly all refusals of the engines. "TLS illegal parameter" can be any of dozens of checks: the
sentinel, a session id, an unoffered suite, a second share, a cookie, an ALPN list, a CCS, a PSK
binder. The code knows exactly which, usually with an RFC section in the comment above the `return`,
and drops it. There is no diagnostic event either: from the engines come only
`TlsEntropyUnavailable`, `TlsServerSelected12` and `TlsPlatformNameMissing`. A handshake that fails
between two parties leaves its operator with a debugger or a capture.

`NothingInCommon`, `OfferRefused` and `Certificate` show that the crate can do better, and they are
where it matters most. This is the rest.

Move: `struct ProtocolFault { alert, message: HandshakeKind, rule: Rule }` with a fieldless enum of
rules. It is small, `Copy`, says which field broke which rule as error-model rule 6 wants, and quotes
nothing of the peer. The four variants become one. Tests that pin `Err(IllegalParameter)` today, and
would pass if another check fired first, would pin the rule.

Enforceable: by the type, since an error without a rule could not be made.

### 21. `HandshakeFailure` and `IllegalParameter` are also used for our own faults

The error model has "a wrong setting is not the peer's fault". Against it:

- **Our own signing failed**: `sign_rsa_pss`, `sign_rsa_tls12` and the ECDSA arm of `SigningKey::sign`
  (`crypto/sign.rs`) give `HandshakeFailure`, sent as `handshake_failure`. `OwnSignatureInvalid`
  sits in the next arm.
- **Our own hello does not encode**: `try_encode`, `try_server_name`, `try_alpn_protocols`. All three
  guard what `build` has already checked (`alpn_names`, `alpn_fits`) or what a parsed `DnsName`
  cannot be.
- **A state that cannot be**: `emit_hello_retry_request` and `process_client_hello` in `server.rs`
  (four sites), and an unknown group in `Reserved::new`, `kex::tls13::server`, `client12.rs::ecdhe`
  and `send_server_key_exchange`. Everywhere else the engines use `InappropriateState` for it.
  `receive_key_update` uses `IllegalParameter` for missing traffic secrets, blaming the peer.
- **Misuse of the exporter**: a reserved label or too much output is `IllegalParameter`, documented
  as "the peer supplied ...".

`Error::client_fault` has a comment that apologises for exactly these two double meanings, and
classifies both as the peer's. So an internal fault reaches a user of the ureq connector as the
server's.

Move: `InappropriateState` or a new `Internal` for the first three, and a variant for the exporter's
caller. Then drop the comment.

Enforceable: after finding 20, `HandshakeFailure` need not exist as a bare variant.

### Other error findings

- **An unoffered cipher suite** is `IllegalParameter` in `client.rs` and `HandshakeFailure` in
  `client12.rs`, for the same fault.
- **A nonzero compression method** in a ServerHello is `Decode` (`ServerHello::decode`), and in a
  ClientHello `IllegalParameter`. The byte decodes well in both.
- **An empty ALPN name** is `IllegalParameter` in `parse_alpn`. Every other empty element of a
  vector with a minimum length of one is `Decode` (key share, PSK identity, CA name, certificate).
- **`status_type` other than OCSP** is `Decode` in `parse_status_request` and `IllegalParameter` in
  `parse_certificate_status`. The first is a client that offers a kind of status we do not know, and
  both servers fail its handshake, with an error that says it was malformed, instead of not stapling.
  RFC 6066 has the type so that more can be added. It is worth settling on purpose.
- **A record with another version** in its header after negotiation is `UnsupportedVersion`
  ("unsupported TLS version"), from `next_message` in `record12.rs` and again from `check_read` in
  `aead12.rs`, where it can no longer happen. That text sends the reader to the version settings.
- **`Error::CertificateRequired`** displays "server required a client certificate" on the server
  itself.
- **`Entropy`** is well carried, but its event is reported at level `Debug`, and the same condition
  has two events, `EntropyUnavailable` and `TlsEntropyUnavailable`.

---

## Code that is no longer load-bearing

### 22. Leftovers of versions and features that were cut

- `MAX_FRAGMENT_BLOCK` (`codec/record.rs`), the bound for CBC records, explained with GnuTLS's
  padding. There is no CBC. Its one use is as the backstop of `write_record`, where it lets a record
  through that no engine of ours would accept. `MAX_FRAGMENT` is the right one.
- `RecordProtection` (`crypto/record_prot.rs`): an enum with one variant, `Aead`, and five methods
  that match on it. `max_fragment_len` returns a constant. `Records12` can hold a
  `Box<RecordCrypter12>`.
- `Records12::version`: always `TLSv1_2`, set once, passed through three layers as a parameter, while
  `aead12.rs::aad` writes `3, 3` itself. If it ever were something else, nothing would open.
- Ten legacy CBC constants in `codec/primitives.rs` and `hs_type::COMPRESSED_CERTIFICATE`, each with
  `#[expect(dead_code)]` and no reason. The compiler says that they are dead. `offer_name`, the
  public function whose table repeats the suites, has no caller but tests. It is public, so it is
  not dead for that alone, but it is where these belong.
- `VersionRule::ClientFirstFlight` and `is_legal_record_version` are alive. The comment in the latter's
  test about an "opt-in legacy build" that takes SSL 3.0 is not.

Dead because: grep over the crate for each name. For the enum, that it has one constructor.

### 23. Switches that have one value in production

`conn/client12.rs`:

- `send_fallback_scsv` is `false`, `accept_downgrade_sentinel` is `true`. Only the two builder methods
  change them, and those are `expect(dead_code)` outside of tests. The long docs tell a caller when
  to set them, and no caller can.
- `ems_offered` is `true` in both constructors. Two branches of `on_server_hello` ask for it, one
  saying of itself that it is defensive.
- `ems_session_hash`, here and in `conn/server12.rs`, is written and never read, in a test or
  otherwise. It is a heap copy kept for the connection's life.
- In `ClientHello` building, `offers_ems` is a local `true` with one use.

Move: delete them. The two tests of the 1.2 client's SCSV and sentinel test behaviour that nobody can
have. The server's side of the SCSV stays, and its test can prepend the suite itself.

Enforceable: `dead_code` does not see a field that is written, or read behind a constant. A lint
cannot hold this. That `pub(crate)` config fields are set only by `translate.rs` could be a text rule.

### 24. The unit tests of TLS 1.2 record protection run a copy of it

`crypto/aead12.rs` has test-only `encrypt`, `seal`, `decrypt` and `open`. `encrypt` and `open` are not
wrappers: each repeats the size check, the nonce, the AAD, the tag split and the sequence step of
`encrypt_into` and `open_in_place`. Nearly all the unit tests, known answers, tampering, short
fragments, limits, go through the copies. One test near the end uses the production pair. Take the
check out of `open_in_place` and these tests stay green. What is left is the loopback and OpenSSL
runs, which send few malformed records. `crypto/aead.rs` does it right: its test `encrypt` and
`decrypt` call the production functions.

Move: the same shape as `aead.rs`, five lines each. `record_iv_len`, a test-only copy of
`explicit_len`, goes too.

Enforceable: not by a lint. The mutation is worth doing once by hand after the change.

### 25. Blanket lint exceptions that hide the next dead item

- `conn/client.rs` puts one `#[expect(dead_code)]` on an entire `impl` of some fifteen accessors. It
  is satisfied as long as any one is dead, so it says nothing about the others.
  `protocol_version`, `client_random` and `exporter_master_secret` have no caller at all there, and
  `client_handshake_traffic_secret` / `server_handshake_traffic_secret` only tests. The doc comments
  still offer them "for keylogfile output", which goes through `KeyLog`.
- These return handshake secrets as a plain `Vec<u8>`, which is not wiped, in a crate that otherwise
  never lets a `Secret` out. So does `exporter_master_secret` in `server.rs`. Test hooks should be
  `cfg(test)`.
- `#[allow(unused_imports)]` stands on nine re-exports in `codec/mod.rs` and `crypto/mod.rs`. Some
  names in them have no user in the engines, going by a search: `extract`, `expand_label_dyn` and
  `Aead`. `AeadKey` and `lookup_any_suite` have only tests. `docs/lints.md` asks for `expect` with a reason on the narrowest
  item.
- `#![allow(unreachable_pub)]` with seven lines of explanation heads `server.rs` and `server12.rs`.
  That lint is not enabled anywhere in the workspace (`docs/lints.md` says it was left out), and
  `client.rs` and `client12.rs`, in the same position, have no such line. The items could simply be
  `pub(crate)`.

Move: split the impl, delete what has no caller, and drop the `allow`s.

Enforceable: extend `tls-no-allow-dead-code` to `unused_imports` and `unreachable_pub`, and require a
`reason` with `clippy::allow_attributes_without_reason`.

### 26. Comments about something that is not there

- `codec/extension.rs`, twice: "Used by the TLS 1.2 client/server in a follow-up commit."
- `conn/client.rs`: `ClientConfig::offer_tls12`, which does not exist. It is `plan.versions`, and
  `offer_tls12` is a field of the connection that copies it.
- `conn/client.rs`: the doc of `hello_retry_request_seen` stands on `retry_request`.
- `conn/peer.rs` and `crypto/sign.rs`: "(D)TLS 1.3".
- `conn/tests/records.rs`: "the companion of `tls12_cbc_records_may_exceed_the_aead_bound`", no such
  test.
- `crypto/kex.rs`: "as described in the module docs". The module docs are one line.
- Names of findings of an earlier review, which nobody can look up: `TLS-CORE-2` to `-7`, `TLS-2`,
  `TLS-3 audit finding`, `MEDIUM 2(a)`, `MEDIUM 4`, "Finding:", in about twenty five places, two of
  them in production code (`aead.rs`, `client12.rs`). The sentences around them carry the content, so
  the tags can go.

Enforceable: a text rule for `\bTLS-(CORE-)?\d\b|\bMEDIUM \d|\baudit finding` in the crates. It is the
same rule as `durable-text-never-cites-notes`, which only sees paths.

`HANDSHAKE.md` was checked: every test named in its conformance table exists, and so does every path
except `../signature_registry/`, which is written once without the `../`. Nothing keeps it so. The
check took ten lines of Python and would do as a script check.

---

## Structure

### 27. The state of a handshake is spread over options that the state enum implies

`Session12` was made so that "a handler that needs both takes them from one place instead of trusting
the call order". The TLS 1.3 engines and the rest of the 1.2 ones still trust it. `ClientConnection`
has `suite`, `hs`, `client_hs_secret`, `exporter_secret`, `cert_chain`, `negotiated_group`,
`pending_flight` and the pair `cert_request_received` / `cr_signature_algorithms` as separate fields
beside a `State` that determines which are set. The servers have the same: `client_leaf_key`,
`negotiated_sig_scheme`, `ske_scheme`, `peer_share`, `group`, `ephemeral`. The result:

- dozens of `ok_or(InappropriateState)` that can only fire for a bug, and are never tested;
- two `take()`s of a flight beside a state that says there is one;
- cleanup by hand: `send_close_notify` lists what to drop, differently in all four engines. The 1.3
  client goes to `State::Cancelled`, and the 1.3 server has no such state and stays in `WaitClient...`;
- `on_client_finished` in `server12.rs` re-checks that a required certificate was seen, and says that
  the invariant "otherwise rests solely on state-ordering".

`ClientExchange` inside `State::WaitServerHello` shows the other way: advancing drops the keys.

Move: each state carries what it needs, and what outlives the handshake goes into one
`Negotiated` value, built once at the end. This is a rewrite of the four engines' state and would
remove findings 2 and 23 with it. It is worth it: the property "a server that requires a certificate
reaches `Connected` only with a verified one" would be in a type.

### 28. A panic on call order gets past the rule against it

`tls-engine-no-expect-set` forbids `.expect("... set ...")` in `conn/`. Still there:

- `process_client_hello` in `server.rs`: `.expect("signature scheme negotiated during ClientHello")`,
  on a field that the same function sets 150 lines earlier. The local `scheme` is still in scope at
  the assignment.
- `Transcript::hash_with` and `replace_with_message_hash` (`crypto/hash.rs`): `.expect("transcript
  hash used before suite negotiated")`, reachable from every engine by call order. A transcript that
  is `Buffering` or `Hashing(alg)` as two types cannot be asked too early.
- `ClientSelector::live` and `live_mut` (`connection/select.rs`): two `unreachable!`, because the
  selector is two `Option`s, `tls13` and `decided`. It is one enum of `Provisional { tls13,
  downgrade, sent, received }` and `Decided(engine)`.

A panic inside the engine is contained by `Session::advance`, which is good, but it still unwinds
through the application.

Enforceable: forbid `expect` and `unreachable!` in `conn/`, `connection/` and `crypto/hash.rs`
outside tests altogether, with a marker for proven ones. The word in the message is no criterion.

### 29. Four engines repeat what is the same for all

`is_handshaking`, `is_handshake_complete`, `close`, `abort`, `write_tls_into`, `wants_write`,
`pending_output`, `take_received_into`, `record_size_limit_negotiated` and the key update counters are
written per engine with the same body and mostly the same doc, and then once more per engine as
forwarders in `connection/engine.rs`, which is 400 lines of little else. `conn/common.rs` and
`record12.rs` already share the loops behind `Engine13` and `Engine12`.

It has cost something already. `RecordBuffers::feed` is preceded by `compact` in 1.3 and not in 1.2.
`take_received_into` holds data back before completion in the 1.3 client only, by a check in the
engine, and elsewhere by other means. `record_size_limit_negotiated` was forgotten for 1.2
(finding 30).

Move: a shell `Engine<V: Version, R: Role>` that owns the record core, `Closed` and the accessors,
with the role's handlers as the only thing that differs. `Observed` is then implemented once.

### 30. `record_size_limit_negotiated` is false for a TLS 1.2 connection that negotiated it

Both TLS 1.2 engines negotiate and enforce RFC 8449, but their `negotiated()` leaves
`record_size_limit` to `..Negotiated::default()`. The rustdoc of `Connection` says first "true when
both sides sent `record_size_limit`" and then "TLS 1.3 only", so it is known, but the method answers
"no" where the truth is "yes". `..default()` is what let it happen: `Remains::of` lists every field.

Move: report it for both. Spell out all fields in the 1.2 implementations.

Enforceable: `Negotiated` without `Default`, apart from the empty one of the server's selector.

### 31. Two verifier fields, one of which a client must not use

`EngineCommon` has `certificate_verifier` and `client_verifier`, of the same type. A client engine
has to use the second, which includes the platform check. The first is set on a client too, by
`EngineCommon::of`, and holds the caller's verifier without it, or `None`. `judge_server` takes the right one today. One
that takes the other leaves a client with platform trust unverified, and it compiles.

Move: one field `peer_verifier`, filled by the role in `translate.rs`. The name is not enough: `of`
should not fill it.

### 32. A downgraded client reads its own hello back from bytes

`adopt_sent_client_hello` parses the ClientHello that this process built a moment ago to find the
suites, groups, schemes, random and OCSP request that the 1.3 engine still has as values. It can fail
with `Decode`, which would blame a message that nobody else wrote. The bytes themselves are kept three
times: in the transcript, in `sent_client_hello` (cloned for every client, also one that offers TLS
1.3 alone, and held for its life) and in `ClientSelector::sent_ch`.

Move: the 1.3 engine hands over a `SentHello { bytes, random, suites, groups, schemes, extensions }`
by value. The transcript bytes move with it. `ClientHello::find` of extensions is then not needed, nor
the hand-written header parse of finding 7.

### 33. What a server supports is parsed several times from one hello

`process_client_hello` calls `parse_client_key_shares` and `parse_supported_groups` twice each,
`check_client_pre_shared_key` up to three times (with `Ch1Immutable::from_ch`), and
`ext::find(KEY_SHARE)` six times. `ServerConnection12::on_client_hello` asks `client_offers_tls13` only
for its error, then walks `body[1..]` itself to look for `[3, 3]`. The function is 330 lines long
and mixes form, policy and choice, so whether a check has run before a value is used depends on
reading all of it.

Move: `OfferedHello::parse(&ClientHello)` in the codec: every known extension once, typed, with the
rules of form that do not depend on us (order of `pre_shared_key`, pairs of extensions, duplicates).
Both servers and the peeker take that. `supported_versions` becomes a list with `contains`.

---

## Diagnostics

### 34. `TlsServerSelected12` cannot be acted on

It is reported once per downgrade, with no field: not which connection or suite, and nothing to tell
two apart. Its counterpart, a server that serves TLS 1.2 to a client, has no event. A client pinned to
1.2 has none either. If the question is "who still speaks 1.2", neither side answers it. The events
of straumr-server have an `id`. The TLS engines have none to give.

Move: a completed-handshake event with version, suite, group and whether there was a retry, all
numeric or fieldless and so within the rules of the diagnostics crate, for both roles, emitted where
`Connection` first sees completion. `TlsServerSelected12` is then a special case and can go.

### 35. Events that nobody reports

`Event::TlsKeyLogUnavailable` is defined, has the level `Warn`, and is reported nowhere in the
workspace. That a key log is active at all, which breaks the secrecy of all connections of the
configuration, is no event.

Enforceable: a test in straumr-family-tests or a script that every variant of `Event` occurs in a
`report!`.

### Secrets

None found on their way to a log. `Zeroizing` has a `Debug` of its own, `Secret` has none,
`MasterSecret` derives over `Zeroizing`. One inconsistency: `Debug` of `Stapled` (`conn/peer.rs`)
prints the length of the CRL but all the bytes of every OCSP response. Not secret, but up to 64 KiB of
numbers in a log line. Print lengths for both.

---

## Smaller things

36. **Results that cannot fail.** `Connection::pop`, `pop_into`, `recv`, `recv_into` and
    `abort_with_alert` return `Result` and always `Ok`. Callers handle an error that does not exist:
    the example of `drive` maps it into an `io::Error`, and `if let Ok(bytes) = conn.pop()` in the
    same example hides that it cannot be otherwise. Pre-1.0 is the time to return the value.
    Enforceable: `clippy::unnecessary_wraps` skips exported items unless
    `avoid-breaking-exported-api = false`.

37. **`said_goodbye` is a second copy of `sent_close_notify`.** `Connection` sets it from the result of
    `close`, the engine from having queued the alert. They agree as long as `close` is the only way.
    `Observed` could be asked instead, and `Remains` keep it.

38. **`hello_retry_request: bool` and `retry_request: Option<..>`** in `engine::Negotiated` say one
    thing twice, and the server fills only the first. Also `engine::Negotiated` and
    `error::Negotiated` are different types with one name in the same module tree.

39. **A client makes three TLS 1.2 key pairs whatever it offers.** `Ephemerals::try_generate` draws
    X25519, P-256 and P-384 for a configuration with one group, and does so in full for a pinned 1.2
    client before the first byte. The 1.3 side reserves per offered group (`Reserved`). Besides the
    time, an entropy failure for a group that is not offered ends the connection.

40. **A test that measures time.** `auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise`
    (`tests/records.rs`) fails after five seconds of wall clock on a machine that is shared, and runs in
    parallel with everything else. `records_parsed` counts the work and is what the unit test in
    `peek.rs` uses.

41. **`BTreeSet` for a duplicate check** of key shares in `server.rs`, where `parse_extensions` scans,
    and where `supported.any(..)` consumes the iterator, so a repeated share only passes if the client
    also repeats the group in `supported_groups`. Refusing repeated groups in the parser would remove
    the set.

42. **`MAX_EXTENSIONS` is imported in the middle of `codec/handshake.rs`**, and `limits.rs` imports
    from the codec, which imports from `limits.rs`. Harmless in Rust, but it is why
    `MAX_PLAINTEXT_FRAGMENT` cannot be seen in the one file for limits.

43. **`SHA-256` for the client's DRBG context** in `sign_client_certificate_verify` and its label
    `"TLS client CertificateVerify"` are the only derivation labels outside `schedule.rs` and `prf.rs`.
    Fine as it is. It wants a mention where the labels are listed.

---

## The enforcement rules themselves

Every rule in `brokkr.toml` that covers this scope has something in it today that it was meant to
stop. Together, since the fix is one edit:

| Rule | Passes today | Why |
| --- | --- | --- |
| `tls-limits-owner` | `PSK_BINDER_MIN`, `MOST`, `KEY_UPDATE_SOFT_LIMIT` | name prefix, `^` anchor, paths |
| `tls-record-size-owner` | `1usize << 14`, three in production | pattern, and `crypto/**` excluded |
| `tls-codepoint-owner` | `ExtensionType(44)`, `CipherSuite(TLS_FALLBACK_SCSV)`, the table of `offer_name` | hexadecimal literals only, paths |
| `tls-engine-no-expect-set` | the `expect` in `server.rs`, two in `hash.rs`, two `unreachable!` | goes by the word "set", `conn/` only |
| `tls-no-allow-dead-code` | nine `allow(unused_imports)`, one `expect` over a whole `impl` | one lint name |

Where a type can do it (findings 6, 8, 10, 12, 20, 28), it is the better tool, since none of these
patterns could be written so that the next variation is caught.

## Looked at and found in order

- **Ambient dependencies.** Randomness is handed in everywhere (`ConfigRng`, `R: CryptoRng`), the
  clock is read once per judgement in `peer.rs` through `EngineCommon::clock`, and no engine reads the
  environment, the file system or a clock of its own. The one ambient input is the CPU, through
  `aes_gcm_accelerated` in `default_suites`: it is split from `ranked` for tests, and documented.
- **Shared state.** The engines have none. The caller's code (verifier, key log, entropy, signer) runs
  with the engine taken out of the session, so a panic leaves nothing half done
  (`Session::advance`). There are no locks in this scope.
- **Growth.** Input is fed in chunks and drained at each step, reassembly, pending plaintext, output
  and both selectors are bounded, and answers to key updates and to renegotiation are limited to one.
  The exceptions are findings 1, 2 and 18.
- **Judgement of peers.** `judge_server` and `judge_client` are the only ways to a leaf key, for both
  versions. This is what the rest of the scope should look like.
- **Defaults of the groups** are in `groups.rs` alone, and the matches there are exhaustive.
