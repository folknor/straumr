# Scout: TLS-069, TLS-006, TLS-068, TLS-070 (notes/hygiene-tls.md)

HEAD at reading: 0d7bb2b. Paths are under `crates/straumr-tls/src/` unless they start elsewhere. Sweeps and lists
of sites are best effort.

## Read first: the tree is moving

- Uncommitted now (BUG-008+TLS-047+TLS-041, in flight): `system/*`, `tls/connection/translate.rs`,
  `tls/pki/{mod,revocation,search,verify}.rs`, new `tls/pki/platform_staples.rs`, `tls/trust.rs`,
  `tls/tests/{configs,judgements}.rs`, `x509/{cert,cert/parse,time}.rs`, and
  `crates/straumr-diagnostics/src/lib.rs` (new `Event::TlsStapleSkipped`, closed `StapleRejection` enum).
  Also `devtools/fuzz*` (TLS-009; `devtools/fuzz/src/x509.rs` names `straumr_tls::x509::Error`) and `docs/security.md`.
- `git status` showed `tls/conn/`, `tls/error.rs` and `x509/mod.rs` unmodified.
- `notes/` has uncommitted edits (TLS-114 filed, TLS-035 moved to todo), so entry line numbers move. At reading:
  TLS-006 line 52, TLS-068 446, TLS-069 472, TLS-070 495.

## bz

Searched project straumr, `--closed`, titles, bodies and comments: Malformed, IllegalParameter, HandshakeFailure,
UnexpectedMessage, Decode, RecordOverflow, InappropriateState, client_fault, TlsLimit, limit, "error kind", Fault,
"TLS-0", "Error::", alert, diagnostic, exporter, "handshake fail", signer, PeerMisbehaved, "certificate is
malformed", ClientHello, "which rule", "too many", ureq. No other tracker is listed. No ticket asks for any of the four.

- **straumr#48** (closed; filed from folknor/whistle). `check_well_formed` and Malformed. Its comment asked that a
  limit of this parser and a non-string attribute not be called Malformed. Close: "Another attribute with a value
  that is no string is still refused, since names are compared for constraints and CRLs and nobody can say when two
  such values are equal, but as x509::Error::UnsupportedName. More than 64 extensions is
  x509::Error::LimitExceeded." Both all five points and the comment were done (2d62662).
- **straumr#51** (closed; from folknor/whistle). ureq consumers need one answer for whose fault a failure was. Done in
  0270712 as `UreqFailure` (Timeout, ServerName, Lookup, Connection, Peer, Local, Io), which `client_fault` feeds.
  whistle "decides by the kind of failure whether to try a call again".
- straumr#175 (open) ClientHello kept three times (TLS-080's subject). straumr#178 (closed) memory for a hello;
  straumr#185 (closed) CRL allocations; straumr#177 (closed) certificate-check threads. Only adjacent.

## Provenance

All four were filed by b8f9701 (2026-12-25, "notes: file the hygiene hunt by where the fixes land"). The raw reports
are in its parent: `git show b8f9701^:notes/hunt-tls-engines.md` and `...:notes/hunt-tls-x509.md`.

- TLS-006 = tls-x509 finding 8. TLS-068 = tls-engines 19. TLS-069 = tls-engines 20. TLS-070 = tls-engines 21.
  Text carried over essentially whole.
- tls-engines 19 ends "Move ... Enforceable: if the limits come through one type (finding 16)"; 16 is TLS-065 (open).
- tls-engines "Other error findings" (under 20/21, not part of these entries) was filed as TLS-071 and closed by
  34d4370: unoffered suite, compression method, status type and wrong record version got one error in every version.
  The hunt's last bullet, that `Entropy` has two events, is not part of the four.
- tls-x509 finding 10 ("Causes that are dropped on the way") proposed carrying `der::Error` in `ec::Error::Malformed`;
  that residue is TLS-008.
- No user ruling or session is cited by any of the four.

## Item drift (b8f9701 to HEAD and working tree)

- TLS-006: text unchanged; a `Bench: N/A` line was added.
- TLS-068: first table row rewritten in fd26bee: "hello over `MAX_HS_PEEK`" became "hello over
  `MAX_CLIENT_HELLO`, or an unfinished ServerHello over `MAX_HS_PEEK`" (accountant 1, after straumr#178).
- TLS-069: in 0d7bb2b the sentence that named `TlsEntropyUnavailable`, `TlsServerSelected12` and
  `TlsPlatformNameMissing` became "No diagnostic event tells it either. A handshake that fails over one of these..."
  (accountant 2).
- TLS-070: unchanged.

Claims recounted or seen at HEAD (facts only):

- TLS-006 "239 lines ... over the nine files": at b8f9701 `git grep -c "Error::Malformed"` over `x509/cert/{build,parse,
  parse/checked}.rs, crl.rs, csr.rs, name.rs, name_constraints.rs, ocsp.rs, sct.rs` sums to exactly 239. The same
  nine sum to 224 at HEAD; `x509/{extension,identity,mldsa_tests,mod,sigalg,signed,structure_tests,time}.rs` hold 39
  more (263 under x509/).
- TLS-068's table names limits; `tls/limits.rs` also has `REJECTED_EARLY_DATA_BUDGET`, `MAX_SENT_KEY_UPDATES`
  (`TooManyRecords`), `MAX_PENDING_OUTPUT` (`OutputBufferFull`), `MAX_ALPN_BYTES`, `SIGNER_LISTEN_BYTES`, none in the
  table. `MAX_HRR_COOKIE_LEN` is still `IllegalParameter` (`conn/client.rs` about 945-950).
- TLS-069 names four bare variants. `PeerMisbehaved` is also a unit variant (`tls/crypto/sign.rs` 377, 383; alert
  illegal_parameter), as are `RecordOverflow`, `MissingExtension`, `UnsupportedExtension`.
- TLS-070's sites are all still there (below).

## The code at HEAD

### Types

- `tls/error.rs`: `Error` (`Clone, PartialEq, Eq, Debug`, `#[non_exhaustive]`) 192-334; `Display` 336-415;
  `source` 417-430; `const _: () = assert!(size_of::<Error>() <= size_of::<[usize; 8]>())` 432-434 ("Every fallible
  call of the engines returns one, so what a refusal carries is behind a pointer"); `ClientFault` (cfg `ureq`)
  448-457; `alert` 500-540 (exhaustive); `client_fault` 542-590 (exhaustive; the apology comment of TLS-070 is
  542-545); `alert_tls12` 592-599.
- `x509/mod.rs`: `Error` (`Clone, Copy, PartialEq, Eq`, non_exhaustive) 80-115, `Malformed` 104-105; `ParseLimit`
  117-130; `From<PublicKeyError>` 146-157 (`PublicKeyError::Malformed` becomes `Malformed`); `Display` 159-186;
  `source` 188-199. The `byte_enum!` macro (lines 9-30) also returns `Malformed`.
- Wrappers of `x509::Error`: `CertificateReason::Malformed(Option<x509::Error>)` (`tls/pki/error.rs` 74; `of_key`
  313, `of_fields` 327, `diagnostic` 334 to `CertificateRejection::Malformed`), `Error::PeerSignatureInvalid`,
  `CrlError::Invalid`, `OcspError::Invalid`, `OcspCheckError::{X509,InvalidNonce}`, `StoreError::Crl`,
  `ConfigError` (`tls/config.rs` 869, 895).
- Existing shapes of "which one": `Error::NothingInCommon(Negotiated)`, `OfferRefused`,
  `x509::Error::LimitExceeded(ParseLimit)`, `tls::PathLimit` in `CertificateReason::Limit`,
  `straumr_http_core::h2::conn::Malformed`.
- `known.rs` lists `tls::Error`, `x509::Error` and the rest as `plain!` for `Shown`; a new public error type is added
  there, and to `crates/straumr-family-tests/tests/errors.rs` (type list around lines 83-122, `Send`/`Sync`).

### Where the four TLS variants are made

`Error::{Decode,IllegalParameter,HandshakeFailure,UnexpectedMessage,RecordOverflow}` by file at HEAD (tests
included): codec/{alert 4, certificate 7, extension 40, handshake 20, handshake12 14, mod 4, record 6},
conn/{client 54, client12 32, common 2, opening 1, peer 2, record12 9, record13 33, records 3, server 43,
server12 19}, connection/select 2, crypto/{aead 10, aead12 14, kex/ecdhe 6, kex/tls13 8, prf 1, schedule 6,
sign 3}, peek 8, error 5, plus test files. Aliases (`ILLEGAL` in `tls/tests/profiles.rs` 620, `illegal()` closure in
client.rs) are not counted by that pattern.

Uses that are not the engines' handshake refusals, so a change to these variants reaches them:

- `x509/sct.rs` `parse_listed_sct` (257-283) returns `crate::tls::Error` (`ReadCursor`), and `parse_sct_list`
  (224-243) maps it to `x509::Error::Malformed` ("Its reader says no more than that it cannot be decoded.").
- `tls/codec/mod.rs` `ReadCursor` yields `Decode` on underflow (doc line 41).
- Record protection gives `Decode`, `RecordOverflow`, `IllegalParameter`, `UnexpectedMessage` (aead, aead12,
  record12/13, records.rs).
- `conn/record13.rs` 1154-1155 passes `Error::UnexpectedMessage` to `skip_record` (early-data budget).
- Rustdoc that promises a variant: `peek.rs` 48 (`Decode`), `conn/peer.rs` 293, `crypto/schedule.rs` 323,
  `crypto/prf.rs` 168-172, `connection/mod.rs` 560-571 (`tls_exporter`), `error.rs` itself.

### TLS-070 sites

- Own signing: `tls/crypto/sign.rs` 85 (`sign_rsa_pss`), 125 (`sign_rsa_tls12`), 314 (ECDSA arm) give
  `HandshakeFailure`; `OwnSignatureInvalid` at 84, 124, 308. `signature_registry` is not involved.
- Own hello: `tls/codec/handshake.rs` 184-189 (`try_encode`), `tls/codec/extension.rs` 204-212
  (`try_alpn_protocols`), 479-481 (`try_server_name`). Callers: `conn/client.rs` 472, 482, 518 and `conn/client12.rs`
  499, 509, 531. The `build` checks are `tls/config.rs` 83 (`alpn_names`) and 107 (`alpn_fits`).
- State that cannot be: `conn/server.rs` 457 (`emit_hello_retry_request`), 874, 878, 915 (`process_client_hello`);
  `crypto/kex/tls13.rs` 59, 220; `conn/client12.rs` about 1087-1094 (`ecdhe`); `conn/server12.rs` 975
  (`send_server_key_exchange`); `conn/record13.rs` 802, 822 (`receive_key_update`, `IllegalParameter` for missing
  traffic secrets). `HandshakeFailure` also at `conn/server12.rs` 656, and for an unoffered or unknown suite at
  `conn/client.rs` 843, 925 and `conn/client12.rs` 926-934. `InappropriateState` is the usual answer elsewhere
  (e.g. `kex/tls13.rs` 127, many in server.rs and server12.rs); its doc is "Misuse of the API".
- Exporter: `crypto/schedule.rs` 333, 337; `crypto/prf.rs` 172-175 (`check_exporter`); public entry
  `Connection::tls_exporter` (`connection/mod.rs` 560-573).
- `client_fault` consumer: `connector/failure.rs` 60-66 (`UreqFailure::{Connection,Peer,Local}`). It is
  `cfg(feature = "ureq")` and `pub(crate)`.

## Standing procedure

- `brokkr.toml` textlints over this footprint: `tls-limits-owner` (about line 334; no `MAX_`/`MIN_` outside
  limits.rs in conn/, connection/, peek, codec/{handshake,handshake12,extension}, stream), `tls-record-size-owner`,
  `tls-codepoint-owner`, `tls-peer-share-owner` (ECDHE shares read only in `crypto/kex/ecdhe.rs`),
  `tls-engine-no-expect-set`, `extension-list-owner`.
- `brokkr.toml` 416-423, a decision on this very subject: "Not adopted: a rule against `map_err(|_|` in the readers of
  keys and certificates ... The rest mostly turns a DER error into the `Malformed` or `BadEncoding` of an error type
  that has no place for it ... Give the types a cause first. A module that is done can then turn on
  `clippy::map_err_ignore`, which knows a dropped error from text."
- `scripts/check_tls_evidence.py` (a gate script check): every test named in the table under "Conformance evidence"
  of `crates/straumr-tls/HANDSHAKE.md` must exist and every file it names must be there; `docs/tls-trust.md` must word
  the limits as the code has them, read from `x509/limits.rs` and `tls/limits.rs` by a regex.
- `tls/limits.rs` `published_limits_match_the_engines` (198-256) holds README.md, HANDSHAKE.md, `error.rs` text
  ("plaintext past 4 MiB", "queue past 4 MiB"), peek.rs, identity.rs, config.rs and codec/extension.rs to the numbers.
- `CHANGELOG.md` "## Unreleased": `reference/releasing.md` about line 55 asks for every user-visible change. AGENTS.md:
  no compatibility shims.

## Standing decisions

`reference/error-model.md` (read whole):

- Rule 1: "A kind or variant names one event and whose it was. Where two events ask for different action, the error
  tells them apart, by its kind or by a typed cause".
- Rule 4: "\"Could not check\" is not \"refused\", and a wrong setting is not the peer's fault."
- Rule 5: `Display` is a sentence about this layer; the cause is in `source()` only.
- Rule 6: "Our errors neither print nor hold a rejected text, URL, credential or parser's message. They say which field
  broke which rule. Numbers are an exception, as is the head of a refusal..."
- Rule 7: a cause survives until the caller has it. Rule 9: growable error types are `#[non_exhaustive]`, `Send`,
  `Sync`.
- "Who decides": a fact is decided at one place by whoever knows it first hand.
- "TLS" (153-211): `Error::of`; `ConfigError` for configuration faults ("A connection cannot fail over its
  configuration"); "An alert is all that a peer says, and nobody guesses the reason behind it."; the `SaidByPeer`
  source of alert variants; "A verifier that could not check gives `VerifierUnavailable`".
- "Limits and time" (213-217): "`Limit` and `PoolFull` name the limit that was reached, after its setting where it has
  one."
- "`Debug`" (436-458): a new error type goes into its crate's `known`. "What holds it": `tests/errors.rs`.

Other documents (searched all of `docs/`, `reference/`, the crate's HANDSHAKE.md and README.md, CHANGELOG.md):

- HANDSHAKE.md 130-135: policy refusal of a scheme; a signature under a scheme not offered "is
  `Error::IllegalParameter`". 181-183: client "only hears `handshake_failure`", `OfferRefused`, `peer_alert`.
  254-255: "share is `illegal_parameter`, for every group, in both versions and from either role. Only a share that
  cannot be read, or is empty, is `decode_error`." Conformance table rows 356-385 name tests on alerts.
- `docs/timeouts-and-errors.md` 632 (`ServerFailed` cause such as `Malformed`: that is the server's own
  `ServerCause`), 637-649 ("What a call returns to the code that made it is not an event as well"; `TlsPeerRefused`
  has the kind of `cause`).
- `docs/tls-trust.md`, `docs/security.md`, `lints.md`, `check-time.md`, `test-environment.md`, `releasing.md`: no hit
  for the variant names. `docs/proxy-discovery.md` 25 ("Malformed proxy settings"): irrelevant.
- Other `timeouts-and-errors.md` hits for "limit"/"refused" (lines 46-128, 195-348, 452-528, 670-797): timeouts and
  HTTP/proxy/server limits, irrelevant; the TLS verifier-thread limit at 694-697 is an event, not one of TLS-068's.
- CHANGELOG hits, all under Unreleased (0.0.1 starts at 1066): 220, 226, 231, 252 (x509 error changes), 286, 659, 805,
  807, 845, 906, 991, 993 (historic variant changes).

## History

The shape of all four (unit `x509::Error::Malformed`, unit `Decode`/`IllegalParameter`/`HandshakeFailure`/
`UnexpectedMessage`) dates from the vendoring ca9263a (2026-12-20; `git grep` there shows them in `x509/mod.rs` and
`tls/error.rs`). Changes of policy since, from `git log` on error.rs, x509 and the entries' key strings:

- Before b8f9701: e6e83a6 (refused certificate says why: `CertificateReason`, `VerifierUnavailable`); c3cd386 (one
  alert mapping); e7bb352 (`check_exporter`; RFC-named alerts for TLS 1.2 version/extensions/Finished); 13dc571
  ("`SigningKey::sign` checks what an RSA key made"; `SignerFailed`, `AlertReceived` for a hello); 0270712
  (`client_fault` and `UreqFailure`, with the comment); b4c1d6a, bb6f791, 3f9adbe, 370dea4 (variants removed/added).
- After: 065c604 (wave 1); 34d4370 (wave 3, same fault same error in every version); f8db1f4 (wave 6: "a ClientHello
  over 64 KiB is refused in every configuration as soon as its length is known"); 182c337 (wave 7); 83fd261;
  a8a9da2 (`ConfigError`/trust; touched `an_alert_of_the_peer_is_marked_and_nothing_else_is`); 0d2e90f
  (`PeerSignatureInvalid` with cause, `FinishedInvalid`, SCT 33rd is `LimitExceeded`, readers' rules applied before
  signing); 60abfb9 (one reader each for envelopes, extension lists, algorithm identifiers); 1cd0764 (opening/records);
  f3c284f (handshake buffer); 8dfdb1c (`TlsPeerRefused`); ee88718 (`known`, `SaidByPeer`); af7eb10 (`OcspError`
  variants in place of `UnsupportedAlgorithm`, `DisallowedAlgorithm`/`DisallowedKey`, `Verification` gone).
- Limit constants: `MAX_CLIENT_HELLO` changes in ca9263a, 4a2e9c5, f8db1f4, 83fd261, 1cd0764.
- Sweep for new code of the same shape since b8f9701: new or grown sites in `codec/handshake12.rs` (11 to 14),
  `conn/opening.rs` (new), `conn/records.rs` (1 to 3), `crypto/kex/ecdhe.rs` (new home of the share reading, from
  d43d148), `connection/opening_tests.rs` (18 to 27); `x509/{extension,identity,signed}.rs` now have `Malformed`
  (wave 1 and 60abfb9 moves). No earlier attempt or revert of a reasoned `Malformed` or `ProtocolFault` was found in
  the commit subjects read or the `-S` searches above.

## Churn

Commits touching the file / of them with `fix|defect|wrong|fault|bug` anywhere in the message (a label by message
only). Repository: 613 commits.

| File | all | fix |
|---|---|---|
| tls/conn/client.rs (busiest .rs file in the repo) | 65 | 37 |
| tls/conn/server.rs / client12.rs / server12.rs | 56 / 56 / 52 | 35 / 31 / 34 |
| x509/ocsp.rs / crl.rs | 43 / 34 | 18 / 16 |
| tls/error.rs / x509/mod.rs | 37 / 37 | 25 / 16 |
| x509/cert/parse.rs, parse/checked.rs, cert/build.rs | 32, 15, 19 | 17, 9, 10 |
| x509/csr, name, name_constraints, sct, time, extension | 22, 17, 11, 19, 9, 19 | 9, 9, 7, 11, 4, 9 |
| tls/crypto/sign.rs / limits.rs | 32 / 17 | 21 / 12 |
| codec/extension, handshake, handshake12 | 22, 15, 8 | 12, 11, 4 |
| conn/record12, record13, records | 21, 13, 10 | 15, 8, 7 |
| connector/failure.rs | 4 | 3 |
| straumr-diagnostics/src/lib.rs | 40 | 25 |

Next busiest .rs files for comparison: tls/config.rs 59, server web/drive.rs 57, http session.rs 56, proxy
connector.rs 55.

## Implementations and callers

- `Error::alert` picks the wire alert (all roles and versions; `alert_tls12` differs only for `CertificateRequired`).
  `connection/select.rs` 353 calls `Error::Decode.alert()` directly.
- `client_fault`: only `connector/failure.rs`. `stream.rs` 367 matches `Truncated | QuietLimit`.
- Outside straumr-tls, `tls::Error` is used by straumr-http (`error.rs`, `tls.rs`, `session.rs`), straumr-proxy
  (`connector.rs` 1335-1449, `error.rs`), straumr-server (`failure.rs` 445-1145, `tls.rs` 626
  `InappropriateState`), straumr-ws (`error.rs`, `dial.rs`), devtools/bench (`tls_stream*.rs`). The only uses of the
  four variants found outside are tests in `straumr-http/src/error.rs` 1255 and 1270 (`HandshakeFailure`).
- `x509::Error` outside: `straumr-server/src/tls.rs` 288 (matches `Entropy` only), `devtools/fuzz/src/x509.rs`.
- `ec::Error::Malformed`, `PrivateKeyError::Malformed`, `PublicKeyError::Malformed`, `der::Error::Malformed` in
  straumr-crypto and `BodyError::Malformed`/`FailureCause::Malformed` in straumr-server are other types.
- SHR-006 (open) wants a closed `TlsFailure` made by one exhaustive match in `tls/error.rs`, "as `Error::alert` and
  `client_fault` are".

## Tests (names, file, introducing commit by `git blame -C -w`; best effort)

What pins the present shapes, so a change of variant breaks or extends it:

- Every `Err(Error::...)` assertion listed by file under "Where made"; the heaviest:
  `tls/conn/tests/{negotiation,retry,records,signing,handshake,client_auth,key_update,exporters,versions,key_shares,
  authentication}.rs`, `tls/connection/opening_tests.rs` (pairs of error and alert), `tls/tests/{profiles,versions,
  records,alerts}.rs`, inline tests of client.rs, client12.rs, server.rs, server12.rs, record13.rs, codec/*,
  aead*.rs, ecdhe.rs, schedule.rs, peek.rs; `crates/straumr-tls/tests/openssl.rs` 445.
- `crates/straumr-tls/tests/limbo.rs` pins `Debug` strings `Certificate(Malformed)`, `Crl(Invalid(Malformed))` in
  `REFUSED` (19-92) and builds `CertificateReason::Malformed(None)` (110).
- `x509::Error::Malformed` assertions: `x509/{structure_tests,crl,csr,sct,name,ocsp,sigalg,mldsa_tests}.rs`,
  `x509/cert/{build,parse}.rs`, `tls/pki/policy.rs` 749, `tls/shown.rs` 418, `tls/refusal.rs`, `tls/tests/options.rs`
  1815, `tls/tests/stapling.rs`.
- TLS-068: `client_caps_ee_extension_count` (client.rs, ca9263a), `client_rejects_oversized_hrr_cookie` (ca9263a),
  `client12_caps_handshake_reassembly`, `server12_caps_handshake_reassembly`,
  `handshake_reassembly_bound_{enforces_ceiling,rejects_oversize_fragment}`,
  `oversized_plaintext_record_is_record_overflow` (all ca9263a), `skip_early_data_budget_is_bounded` (ca9263a),
  `split_key_updates_end_at_the_quiet_budget` (34d4370), `rejects_duplicate_extension`/extension-count test in
  codec/handshake.rs (ca9263a), `repetitive_hello`/`alerts_ahead_of_the_hello_count_for_the_engine` (1cd0764),
  `send_without_pop_is_bounded` (a590e60), `key_update_flood_is_rate_limited` (ca9263a) and `..._on_the_client_too`
  (c69d3c0), peek.rs tests, `published_limits_match_the_engines`.
- TLS-070: `tls_exporter_rejects_out_of_range_output_and_label` (schedule.rs, ca9263a),
  `tls_exporter_refused_before_handshake_complete` and exporter tests (exporters.rs),
  `a_wrong_rsa_signature_is_not_handed_out` (sign.rs, 13dc571), `every_failure_of_a_stream_has_its_layer`,
  `what_a_transport_says_is_as_good_as_its_evidence`, `what_is_not_ours_is_not_judged` (connector/failure.rs,
  0270712).
- error.rs: `an_alert_of_the_peer_is_marked_and_nothing_else_is` (a8a9da2), `shared_failure_alerts`,
  `built_in_refusals_have_these_alerts` (e6e83a6), `descriptions_preserve_wire_codes` (f8db1f4).
- Alert-on-the-wire evidence: `a_bad_share_is_an_illegal_parameter_for_every_group_version_and_role` (d43d148),
  `hostile_shares_for_the_nist_groups_are_illegal_parameters` (ca9263a), `what_is_no_hello_gets_one_alert`
  (13dc571), `malformed_alert_level_sends_decode_error_on_every_engine` (c3cd386).
- `crates/straumr-family-tests/tests/errors.rs`: error types, `Debug`, chains.

## Neighbours

- This session's ledger: "TLS-069 with TLS-006, TLS-068 and TLS-070. TLS-027 with TLS-024. TLS-008." are queued in
  that order. TLS-047/041/BUG-008 are in flight (above).
- TLS-065 (limits through one value; TLS-068's "Enforceable" rests on it) and TLS-012 (homes of limits, `ParseLimit`
  has numbers only in prose).
- TLS-008 (causes dropped by EC readers; `tls/crypto/sign.rs` "whatever ECDSA signing said becomes
  `HandshakeFailure`", the same line 314 as TLS-070).
- TLS-027 (parse-on-demand `Certificate`, the same readers as TLS-006), TLS-024 (`Time`, serials), TLS-004 (extension
  builders that make what readers call malformed).
- TLS-057, TLS-080 (`adopt_sent_client_hello` can fail with `Decode` blaming nobody else's message), TLS-081,
  TLS-075 (`InappropriateState` for bugs), TLS-077, TLS-082, TLS-085.
- TLS-038 (empty TLS 1.2 certificate list; 65 certificates give `Limit(CertificateCount)` from the codec), TLS-090
  (`io::ErrorKind` of TLS failures; wants `client_fault` public with a role), TLS-108 (signature causes dropped),
  TLS-114 (uncommitted, staple setter), SHR-006.
- `notes/structural.md` STR-904: a sound certificate is called `Malformed` for an unknown critical policy qualifier;
  "No variant of `x509::Error` fits".

## Settled work (removed entries over these sites)

- TLS-007 "Variants that name another event than the one that happened": af7eb10 (removed in 0d7bb2b).
- TLS-113 (`OcspResponse` reads): af7eb10. TLS-002, TLS-003, TLS-021 (one reader each; strictness by object): 60abfb9
  (removed in e720c17). TLS-005/022 (RSA half, PKCS#8 envelope): f4b6f11. TLS-038 (narrowed), TLS-039, TLS-101:
  8dfdb1c.
- TLS-071 (same fault, another error), TLS-064, TLS-055, TLS-042/043: 34d4370.
- TLS-066 (one hello, two verdicts), TLS-048, TLS-056, TLS-074: f8db1f4.
- TLS-076, TLS-086, TLS-096, TLS-097: 182c337. TLS-063, TLS-084 (engine smalls): 83fd261.
- TLS-054, TLS-061, TLS-072, TLS-073, TLS-078, TLS-011, TLS-026: 065c604. TLS-025, TLS-105, TLS-107: d71c52b.
  TLS-030, TLS-067, TLS-079: 9e7ebdd.

## Ledger rulings that bear

- HTTP-154+HTTP-133+HTTP-145 (0212f85): "A limit of this end is never the peer's fault."
- TLS-113+TLS-007 (af7eb10): an algorithm nobody knows is `X509(UnsupportedAlgorithm)`; after the policy has passed,
  `UnsupportedAlgorithm` from the registry stays `InvalidSignature`; a certificate with an empty signature or
  mismatched algorithms is `Malformed` before the policy is asked.
- TLS-002 group (60abfb9): one reader each; 64 extensions everywhere, "a duplicate is reported before the limit"; a
  certificate without a signature can be inspected and never verified; in a CRL a critical `cRLReason` or
  `invalidityDate`, and extensions without a version, are malformed.
- TLS-101 group (8dfdb1c): a refused certificate is told once; "what a call returns to its caller is no event as
  well"; SHR-006 stays open. (TLS-069's Move asks for an error, not an event.)
- TLS-110 (f3c284f): the 128 KiB bound is on the bytes that wait.
- straumr#178 (1cd0764): a hello of permitted size is never refused for how it is cut into records; bytes behind the
  hello in its last record are judged only after the hello and its version.
- AGENTS.md: a wrong accept is the worst bug; never weaken a check or a test.

## Lateral findings

- L1. TLS-085 (`notes/hygiene-tls.md`) says "Where a type can do it (findings TLS-056, TLS-058, TLS-060, TLS-069,
  TLS-076)": all but TLS-069 have been removed from the file, so it cites closed IDs, and its sentence needs another
  look if TLS-069 closes.

## Unchecked

- `tls/conn/*`, the codec files and the x509 readers were read through search hits, not whole: they are far over
  what one context holds. Read whole: `tls/error.rs`, `tls/limits.rs`, `reference/error-model.md`,
  `scripts/check_tls_evidence.py`, `notes/hygiene-tls.md` (before the uncommitted edit, whose diff was read).
  `x509/mod.rs` lines 1-200, `tls/crypto/sign.rs` 1-340, `connector/failure.rs` 1-110, `x509/sct.rs` 185-294,
  `tls/pki/error.rs` 55-399. HANDSHAKE.md was searched, not read through.
- Nothing was built or run.
- One scout command (file counts piped to `head`) was refused by permissions; the counts were taken without it.

## Checklist

- bz: Done. Searches listed under "bz"; #48 and #51 shown in full.
- Provenance: Done. Both hunt reports at b8f9701^ (findings 8, 10 listing; 19-21 and "Other error findings").
- Item drift: Done. Filed text via `git show b8f9701:notes/hygiene-tls.md`, rewrites dated with `git log -S`; TLS-006
  recounted at the filing commit.
- Standing procedure: Done. brokkr.toml textlints, check_tls_evidence.py, limits test, releasing.md hit.
- Standing decisions: Incomplete: HANDSHAKE.md searched, not read whole; all else as listed.
- History: Incomplete: `git log` by file and `-S` by expression, not a line-range history of every function; the
  footprint is several hundred sites.
- Churn: Done. Per-file `git log` counts and the sorted whole-repo list.
- Implementations: Done, best effort. `grep` for `tls::Error`/`x509::Error` across crates and devtools.
- Tests: Incomplete: introducing commits are by blame for the tls tests; the x509 tests are named by file only.
- Neighbours: Done. Section headings and entries of hygiene-tls.md, hygiene-shared SHR-006, structural STR-904.
- Settled work: Done, best effort. `git log -p -G'^## TLS-'` since b8f9701.
- Lateral findings: 1.
