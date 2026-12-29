# TLS connections: configuration, handshake, records and streams

Work whose fix lands in the part of `straumr-tls` that holds a connection: what a configuration means, the engines of TLS 1.2 and 1.3, signing, the streams over them, key logs and the ureq connector. Certificates and trust are in `certificates.md`. Older entries are in `hygiene-tls.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# What reaches a verifier

## HND-029 - Positions, entries and judgements are plain integers of one type

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

In `refusal.rs`, certificate position, OCSP entry and judgement are interchangeable integers within their respective widths. Use distinct certificate and entry indices, and an opaque judgement ID shared with diagnostics. The two indices can genuinely differ for a repeated certificate. Preserve equality independent of judgement. Keep the chosen alert distinct from the normalized outbound fatal alert. A chosen internal error and a closure code rewritten to internal error have different verifier outcomes.

# Hello and choice of version

## HND-041 - Which extensions are known, where they may be and who reads them is answered apart

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`codec/primitives.rs::extension_types!` names the extensions. `codec/extension.rs::places` repeats the known set with an unknown fallback. The current named entries appear covered. Omitting a new entry would give `check_request` unknown-extension behavior. `codec/offer.rs::OfferedHello::parse` separately indexes inputs, while `DecodedHello::decode` handles versions. `client::on_encrypted_extensions` and `on_certificate` rely on the intersection of placement and what the builder can offer, with `InternalFault::UnreadExtension` as their fallback. `peer::parse_certificate_request_13` and `codec/handshake.rs::validate_new_session_ticket` have different rules for extensions sent independently. Legal placement, local support and an obligation to decode are separate columns.

Generate the known identity and exhaustive placement match from one registry. Give each accepted response context a closed set of decoded cases, including an explicit ignored case where appropriate. Keep the unasked-cookie exception, private CRL handling, unknown request extensions and the ordered raw bytes needed for retry. A universal eager decoder would change which error wins and what peeking requires.

## HND-043 - A key share is a pair of a group and bytes, and a second retry is not ruled out by a type

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

A key share is repeatedly a pair of a wire group and bytes. `codec/offer.rs::KeyExchange` exposes two vectors after checking their relationship. `crypto/kex/tls13.rs` stores group tags beside `Reserved` and `Sent` values that already imply a group, and returns a pair of vectors from the server. Keep unknown wire groups through ordering checks, then select a supported group with its associated share or a typed request for a missing share. Derive the local tag from the key. Use separate client and server share types and an opaque shared input consumable by the schedule. `ClientExchange::retry(&mut self, Option<Group>)` currently relies on the caller's round to forbid a second retry. Make the first exchange consumable into a retry exchange.

## HND-045 - What a group means is spread over many mappings

*Design hunt, `tls-config`; paths relative to `crates/straumr-tls/src/`.*

`groups.rs` has `ALL`, `from_wire`, `to_wire`, a separate reverse search in `from_codepoint`, names and several classification matches. Wire constants live in `codec/primitives.rs`. `crypto/kex/ecdhe.rs::Curve::of` recognizes the three classical exchanges. `crypto/kex/tls13.rs::Reserved::new` and `answer` each recognize the two hybrid codes and choose their classical component. `NamedGroup::signing_curve` supplies the planner's curve mapping and `conn/peer.rs::admits_signing_curve` supplies the reverse for the engines.

They agree on the five local groups. The peer relation includes P-521, which has a wire name but no local exchange. Retain that asymmetry. A hybrid containing P-384 is also distinct from a listed plain P-384 signing curve. Use one registry row per known group with a wire code, name, optional local exchange description, allowed versions and optional certificate curve. Generate both conversions and the complete local list, with compile-time uniqueness as in 80782dea. Match exhaustively on the exchange description in both KEX roles. Keep role preference and default sharing as policy. `groups.rs::codepoints_and_names_round_trip` cannot catch a new variant omitted from the very list it iterates.

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`groups.rs::NamedGroup::{ALL,from_wire,to_wire,in_tls12,is_hybrid,signing_curve}`, `crypto/kex/ecdhe.rs::Curve::of`, `crypto/kex/tls13.rs::{Reserved::new,answer}`, and `conn/peer.rs::admits_signing_curve` encode overlapping mappings. TLS 1.2 adoption filters by `in_tls12`, then `Ephemerals::try_generate` filters by `Curve::of`. Server key exchange uses the latter and can report `UnsupportedGroup`. They agree for the implemented groups. P-521 is a real distinction here. A peer can name it for certificate signing even though no local P-521 exchange is offered. Keep a wire-to-signing-curve relation wider than the supported exchange set.

Hybrid component order is separately expressed by `Reserved::share`, `ClientExchange::agree`, `answer` and the two combination helpers. The X25519 hybrid puts the KEM first and the P-384 hybrid puts the curve first throughout. Use one closed exchange description per supported group with a typed layout for each direction and the combined input. Generate both wire mappings and require exhaustive client and server operations over the supported kind as in 80782dea. Leave preference, private profile and default first shares as policy. Keep the independent share layout checks in `conn/tests/key_shares.rs` and the OpenSSL scenarios outside the registry.

# Handshake messages and keys

## HND-053 - A TLS 1.2 suite and a TLS 1.3 suite have one type

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto/suite.rs` already has a good single row per supported suite. Its result loses information again. `SuiteParams` is a bundle of independently constructible fields, `sig_kind: Option<SigKind>` doubles as the version, `lookup_tls12` and `lookup` return the same type, and `KeySchedule::new` takes any supported ID. Generate `Suite12` with a required authentication family and `Suite13` with its schedule parameters from those rows. Let the common public ID project to one of them. Carry them into `Hello12`, `Asked`, `Round::Retried`, server plans and the schedule. Generate uniqueness checks for wire codes at compile time. `implemented_suites_round_trip_and_partition_by_version` currently exercises the reverse lookup.

# Key logs

## HND-089 - Windows codes of the key log are plain numbers, and a test can pass without its subject

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

The Windows effective token pseudo-handle is a literal -6 with a header reference. The Windows symlink test repeats error 1314 also found in `straumr-server/tests/web/static_files.rs`. Use the binding's privilege error or a shared test helper. Keep a Windows impersonation test for token selection and check a named pseudo-handle against the SDK where available. The current tests depend on icacls, persistent ACLs and hard-link support. A missing symlink privilege takes the explicit skip path, so a test listed as passed can have skipped its core assertion. Require at least one capable Windows job and record the capability.
