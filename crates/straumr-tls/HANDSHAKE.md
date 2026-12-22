# Handshake and record layer

## Connecting

Use `Connection::client` or `Connection::server` with the same configuration
for either driver. With the optional `tokio` feature, upgrade an existing
`AsyncRead + AsyncWrite + Unpin` transport with
`TlsStream::new_async(transport, connection).await?`. For STARTTLS, finish
the cleartext exchange first. Pass through any buffered TLS bytes in order.
Apply the application deadline to the entire upgrade. If the upgrade fails
or is cancelled, discard the transport. An external signer's readiness
descriptor is waited on by either driver: the asynchronous one waits on a
thread of the handshake's own, which a cancelled handshake releases within
one poll slice.

Use `AsyncWriteExt::flush` before waiting for a response and
`AsyncWriteExt::shutdown` for orderly closure. The blocking equivalents
are `Write::flush` and `TlsStream::close`. The drivers treat transport EOF
without close_notify as truncation. TLS 1.3 allows the two write sides to
close independently. Before that a reader that reaches the end owes the peer a
close_notify: the asynchronous one returns the end once it is out, the blocking
one tries once and leaves the rest to the next call.

A write that returns a count has handed that many bytes to the session,
even when pushing their records to the transport then failed: the peer may
have them. That failure is kept and reported, with its cause, by every later
write, flush, close and shutdown, and by reads once they have returned what was
already decrypted, unless the peer had said goodbye by then. A transport that
only has no room (`WouldBlock`) has not failed: the next call sends the rest.

## Negotiation

Pass an ordered slice of `tls::SupportedCipherSuite` to
`ConfigBuilder::cipher_suites`. Decode numeric configuration with
`SupportedCipherSuite::from_codepoint`. An empty restriction fails at
construction. A hybrid-only group list excludes TLS 1.2 from the client
offer and server selection. External signing still requires setting the
minimum version to TLS 1.3 explicitly.

Without a configured list, each version's suites are ranked for the CPU:
AES-128-GCM, AES-256-GCM, then ChaCha20-Poly1305 where AES-GCM runs on
hardware instructions, and ChaCha20-Poly1305 first where it does not. A
client offering both versions lists the TLS 1.3 suites first. An observer
can tell the two orders apart; configure a list for an offer that is the
same everywhere.

`Connection::negotiated_cipher_suite` returns the selected suite once known.
Use its `codepoint()` or `name()` for diagnostics. Signers, pending requests
and `Connection::peer_signature_scheme` use
`signature_registry::SignatureScheme`.

Both certificate directions take a `tls::CertTypePreference`. Empty input
defaults to X.509. The server follows client order among usable types. It
names a type for the client's certificate only if it requests one. Having none in
common with the client is fatal for the client's direction only with such a
request, and for the server's own certificate only in a full handshake: a PSK
handshake or a resumption has no certificates. A client accepts an answer about its
own certificate that no request follows, since some servers send one.
`negotiated_server_cert_type()` and `negotiated_client_cert_type()` report
the selected format for each role, defaulting to X.509. Check
`peer_certificates()` separately for the credentials presented, once the
handshake has completed.

## Extended Master Secret

Both roles require EMS by default in TLS 1.2. A missing extension gives
`Error::ExtendedMasterSecretRequired`. For a known legacy peer only, set
`require_extended_master_secret(false)` on its `ConfigBuilder` or ureq
`TlsConnector`. The client still sends the extension. There is no automatic
retry. Certificate checks and the version range remain independent.

Use `Connection::extended_master_secret()` after the handshake. A result
of `Some(false)` means the master secret lacks the transcript binding
provided by [RFC 7627](https://www.rfc-editor.org/rfc/rfc7627.html#section-5).
Only full handshakes are allowed in that mode. Neither endpoint can use
tickets or export keying material. Protocols relying on channel binding
should keep the default. TLS 1.3 and incomplete handshakes return `None`.

The engines support initial secure renegotiation signalling for TLS 1.2.
They decline renegotiation. Established server handover requires format
v2 on both processes. Drain v1 connections before a rolling upgrade.

## Limits

* Drain `Connection::pop` and `recv` regularly. A failed `feed` is terminal.
  A prefix may already have been accepted. Never retry the same bytes.
* The version selector retains up to 64 KiB while undecided. Handshake
  reassembly is bounded at 128 KiB and a chain at 64 certificates within
  that byte budget. At most 4 MiB of plaintext may await collection.
* The receiver permits 32 consecutive empty application records. A separate
  1,024-event budget covers empty records and selected control traffic
  between nonempty application records. These are local resource limits.
* Ticket age uses the live clock even with an explicit certificate validation
  time. Original authentication expires after one day for TLS 1.2 and seven
  days for TLS 1.3 at the latest. Renewal preserves that time and the
  original chain, OCSP staples and stapled CRL. The client rechecks the evidence before
  offering a verified session. Client credentials disable client tickets.
  A server requesting client authentication disables its ticket key.

## Conformance evidence

All source paths below are relative to `src/tls`. The checks cover the
implemented ECDHE and TLS 1.3 profile. The table identifies executable
examples and the code responsible for each rule.

| Requirement | Implementation | Regression examples |
| --- | --- | --- |
| [TLS 1.3 negotiation](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1), retry, PSK identity order and transcript | `conn/client.rs`, `conn/server.rs`, `codec/extension.rs` | `retry_keeps_unknown_extensions_and_psk_order`, `empty_retry_cookie_is_not_a_valid_change`, `psk_resumption_survives_hello_retry_request` |
| [Where a server's extensions may appear](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2), and that they answer the last ClientHello | `codec/extension.rs`, `conn/client.rs`, `conn/peer.rs` | `every_extension_of_a_server_certificate_is_judged`, `requests_and_tickets_refuse_only_misplaced_extensions`, `client_rejects_unsolicited_extensions` |
| TLS 1.3 key transitions, Finished, authentication and alerts | `conn/common.rs`, `conn/record13.rs`, both role engines, `crypto/sign.rs` | `client_rejects_handshake_bytes_trailing_finished_across_key_change`, `finished_mismatch_is_decrypt_error`, `signature_lists_have_distinct_scopes` |
| [Record layer](https://www.rfc-editor.org/rfc/rfc8446.html#section-5), fragmentation, nonce limits and closure | `crypto/aead.rs`, `crypto/aead12.rs`, `conn/records.rs`, `conn/record12.rs`, `conn/record13.rs`, `connection/` | `inner_plaintext_limit_includes_padding`, `per_aead_record_caps_and_the_closing_alert_exception`, `capacity_and_terminal_alert_slot`, `legacy_record_version_is_ignored_but_authenticated`, `receive_limits_and_progress`, `no_alert_follows_our_close_notify` |
| [TLS 1.2 state transitions](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4), downgrade protection and EMS | `conn/client12.rs`, `conn/server12.rs`, `crypto/prf.rs` | `tls12_client_rejects_handshake_fragment_spanning_ccs`, `tls12_server_writes_downgrade_sentinel`, `tls12_no_ems_is_full_handshake_only` |
| [ECC groups, signing keys and point formats](https://www.rfc-editor.org/rfc/rfc8422.html#section-5) | Both TLS 1.2 roles, `crypto/kex.rs` and `crypto/sign.rs` | `tls12_optional_ec_extensions_and_explicit_versions`, `tls12_group_policy_covers_exchange_and_signing_curve`, `shares_are_an_ordered_subset_of_supported_groups` |
| One judgement of a server's chain, staples and verifier, at one clock reading, before anything relies on them | `conn/peer.rs`, both client engines, `connection/mod.rs` | `tls12_chain_staple_and_verifier_share_one_reading`, `tls12_server_is_judged_with_its_key_exchange`, `what_a_peer_presented_is_reported_only_after_completion` |
| A verifier's own policy judges at that same reading, on the same evidence | `config.rs`, `pki/verify.rs`, `conn/peer.rs` | `a_verifier_with_a_policy_judges_as_the_handshake_does`, `a_verifier_with_a_policy_judges_clients_too`, `an_unreadable_stapled_crl_is_refused` |
| [OCSP responses on any certificate](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.1), judged on the path that is accepted | `pki/search.rs`, `pki/revocation.rs`, `conn/client.rs` | `a_staple_on_an_issuer_is_judged_like_one_on_the_leaf`, `a_refused_staple_leaves_another_path`, `openssl_staples_for_the_whole_chain` |
| [Certificate types](https://www.rfc-editor.org/rfc/rfc7250.html#section-4.2) are settled for certificates that are sent | `codec/extension.rs`, all four engines | `a_certificate_type_matters_only_for_a_certificate_that_is_sent`, `a_client_certificate_type_nobody_asked_for_is_harmless` |
| A refusal has the alert its version asks for: [RFC 8446 section 4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3), [RFC 5246 section 7.4.6](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.6). A verifier that could not check refuses nobody | `error.rs`, `refusal.rs`, `conn/peer.rs`, `crypto/sign.rs` | `a_peer_without_the_key_of_its_certificate_is_no_bad_certificate`, `a_missing_client_certificate_has_the_alert_of_its_version`, `a_verifier_that_cannot_check_is_told_from_one_that_refuses` |
| Resumption and issuer continuity | `connection/resumption.rs`, `conn/peer.rs`, `conn/resume/`, both client engines and `pki/revocation.rs` | `pki_ticket_revalidates_original_chain`, `staples_on_issuers_are_judged_again_on_resumption`, `a_stapled_crl_is_judged_again_before_a_session_is_offered`, `client12_session_scoping`, `tls12_ticket_expiry_uses_live_time_with_pinned_cert_time`, `stapled_ocsp_good` |

Run `brokkr test -p straumr-tls openssl_` with an installed OpenSSL that
supports X25519MLKEM768, the EMS switch and `s_server -status_all` (3.6). The local peers exchange data
in both directions. The suite tests cross compatible group and signing
choices, check client certificates and resumption per suite, and force a
retry on each TLS 1.3 suite. The TLS 1.2 PKCS#1 SHA-512 case expects refusal
by the default client signature policy and successful server signing.
Run `brokkr test -p straumr-tls tokio_starttls` for the one-byte duplex test.
