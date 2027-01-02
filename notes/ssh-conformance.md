# SSH conformance evidence for straumr#251

Rows follow attachment 18 in order. Held means a named test exercises the
behaviour within the owner's profile.
Profile means the design deliberately excludes or replaces that requirement.
Tests live in straumr-ssh except for the OpenSSH and Go replays, CONNECT and the clear padding test in straumr-live, and the SFTP adapter tests in straumr-sftp.

Short names used below

- Sessions covers `p384_login_file_and_close` and `rsa_login_file_and_close`.
  Both replay INIT, VERSION, OPEN, WRITE, READ, CLOSE, EOF and channel close
  through the core and both drivers at three fragment sizes.
- Cross means `signing_login_open_subsystem_data_and_close_cross_renewals`.
- Switches means `three_renewals_keep_service_and_first_hash_across_both_switches`.
- Offer means `exact_initial_offer_and_no_initial_wrap`.
- Selection means `directional_selection_and_both_guesses`.
- Early means `a_buffered_answer_cannot_overtake_login_open_or_subsystem`.
- Dispatch means `every_message_in_every_state` and `every_message_during_renewal`.
- Controls means `unilateral_extensions_and_service_controls`.
- Zero means `openssh_zero_window_and_packet_commitment`.

| Row | Requirement | Evidence and limits |
|---|---|---|
| 1 | Stream and port | Held. `openssh_through_connect` replays a recorded exchange after straumr-proxy CONNECT at 22 and 2222. The caller supplies the port. See also `scoped_names_hashes_and_ports`. |
| 2 | Client identification | Held. Offer checks exact fixed bytes. `inclusive_limits` and `first_version_is_final` check input syntax. |
| 3 | Prelines | Held. `every_split` and `first_version_is_final`. Discarded text stays private. |
| 4 | Versions | Held. `every_split` and `first_version_is_final` cover 1.99, LF, 1.5 and truncation. |
| 5 | Transcript identifications | Held. `exact_identification_hash_prefix` compares an independently framed prefix with preline, trailing spaces and both 1.99 endings. `foreign_exchanges` checks complete hashes. |
| 6 | Packet length | Held. `framing_at_every_cut_and_eof`, `lengths_and_padding`, `authenticated_before_dispatch` and Sessions cover lengths, EOF and coalescing. |
| 7 | Alignment | Held. `padding_draws_exactly_the_missing_bytes` and `authenticated_before_dispatch` cover clear and both GCM sizes. |
| 8 | Padding | Held. `lengths_and_padding` enumerates clear padding values. `padding_draws_exactly_the_missing_bytes` and `authenticated_before_dispatch` compare padding to independent entropy draws. |
| 9 | Packet bounds | Held. `retained_packet_capacity` measures Vec capacity during fragmented reads and invalid prefixes. `lengths_and_padding`, `authenticated_before_dispatch` and `exact_boundaries` cover payloads and nested strings. |
| 10 | Directional protection | Held. Offer, Selection and Switches include asymmetric ciphers and compression rejection. |
| 11 | Modern suite | Held for negotiation. Offer and Selection check the exact suite and reject legacy-only alternatives. Both crate READMEs explain the narrower suite. |
| 12 | Sequence arithmetic | Profile. Strict resets and exhaustion replace wrap. Offer, Switches and `exact_one_discard_and_strict_sequence_switches`. |
| 13 | Authentication before dispatch | Held. `authenticated_before_dispatch` changes ciphertext and tag with a valid packet behind them. Sessions supplies positive foreign records. |
| 14 | OpenSSH framing | Held for GCM. Sessions, Selection and `invocation_is_not_the_packet_sequence`. ChaCha excluded. |
| 15 | KEXINIT fields | Held. Offer and Switches check initial fields and fresh cookies. |
| 16 | Method and host choice | Held for one method. Selection and `possession_and_pin_are_both_required`. |
| 17 | Directional choices | Held. Selection removes overlaps separately and reverses preferences. MAC lists do not select GCM integrity. |
| 18 | Languages and markers | Held. Selection and Offer include unused languages and marker-only refusal. |
| 19 | Guess | Held. Selection and `exact_one_discard_and_strict_sequence_switches`. |
| 20 | Outbound gate | Held. Dispatch, Cross and `peer_offer_does_not_replace_a_partially_written_packet`. |
| 21 | Method sequencing | Held. Dispatch and `exact_one_discard_and_strict_sequence_switches` include coalesced input. |
| 22 | Finite-field DH | Profile. Offer checks its absence. |
| 23 | Hybrid hash | Held. `foreign_exchanges` and Sessions. |
| 24 | Signature and trust | Held. `possession_and_pin_are_both_required`, `renewal_rechecks_the_signature_and_rejects_a_second_trusted_key` and Sessions. |
| 25 | Origin | Profile. Frozen trust precedes I/O. `scoped_names_hashes_and_ports` and `default_port_wildcard_stays_on_port_22`. No approval callback. |
| 26 | Key derivation | Held for SHA-256 and keys up to one digest. Sessions and Switches. No separate MAC keys or hash changes. |
| 27 | Directional switches | Held. Switches and `exact_one_discard_and_strict_sequence_switches`. |
| 28 | Strict indicators | Profile. Only OpenSSH v00. Offer, Selection and Switches. |
| 29 | Initial strict order | Held. Dispatch and Offer. |
| 30 | Reset after every switch | Held. Switches and `exact_one_discard_and_strict_sequence_switches` check sequence numbers directly. |
| 31 | Renewal initiators | Held. Switches, Cross, Sessions and `renewal_rechecks_the_signature_and_rejects_a_second_trusted_key`. |
| 32 | Crossed traffic | Held within the bounded policy. Switches, Cross and `full_queue_keeps_reading_until_another_reply_is_required`. |
| 33 | Renewal thresholds | Held. `age_and_both_byte_limits_start_one_bounded_exchange`, `invocation_is_not_the_packet_sequence`, Cross and `late_extensions_exclude_transport_and_login_expiry_survives_rekey`. No blanket delay until login. |
| 34 | Service acceptance | Held. `service_requires_exact_accept_and_immediate_extensions`, Dispatch, Sessions. |
| 35 | IGNORE and DEBUG | Held. Controls and `disconnect_cancels_signing_and_stops_at_packet_end` exercise binary IGNORE and both DEBUG flags from service through close and renewal. Dispatch covers strict ordering. |
| 36 | UNIMPLEMENTED | Held. Controls checks a nonzero received sequence and silence on UNIMPLEMENTED. Switches checks zero after renewal. Dispatch distinguishes illegal messages. |
| 37 | DISCONNECT | Held for receipt. Dispatch, `framing_at_every_cut_and_eof`, `disconnect_destroys_pending_output_and_replies` and `disconnect_cancels_signing_and_stops_at_packet_end` cover clear and encrypted termination, trailing input and pending work. Local errors close immediately without an optional outbound DISCONNECT. |
| 38 | Extension indicator | Held. Offer, Selection and Switches check the marker roles and omission on renewal. Controls accepts initial extensions without requiring a server indicator. |
| 39 | Sending extensions | Profile. No client EXT_INFO. Sessions check actual output. |
| 40 | Receiving extensions | Held. `extension_slots_agree`, `extensions_replace_and_require_immediate_success`, `late_extensions_exclude_transport_and_login_expiry_survives_rekey`, Controls and Cross. |
| 41 | Binary extensions | Held. `extensions_at_packet_limit` and `extensions_replace_and_require_immediate_success`. |
| 42 | User signature choice | Held. `rsa_request_and_signature_names_follow_advertisement` and Sessions use different host and user key types. |
| 43 | Unilateral options | Held. Controls sends delay-compression, no-flow-control and global-requests-ok together, checks ordinary framing, zero and one byte of credit, and ordered responses across renewal. |
| 44 | In-auth extensions | Profile. No opt-in. Offer and `extensions_replace_and_require_immediate_success`. |
| 45 | Fixed login identity | Held. `password_and_none_exact_bytes_and_change` and `pending_is_one_attempt_and_the_answer_is_checked`. |
| 46 | Serialized attempts | Held. `changing_lists_filter_credentials_and_preserve_last_partial`, `no_implicit_login_or_silent_truncation`, `password_refusal` and Early. |
| 47 | Partial success | Held. `partial_success_survives_rejection_and_skips_completed_subject`, `delayed_read_and_failed_attempt_cannot_authorize_a_write` and Early. |
| 48 | Banners | Profile. Explicit retrieval of untrusted text. `banner_budget_is_cumulative_even_when_ignored` and Cross. Caller escapes before display. |
| 49 | Method numbers | Held. `all_numbers_in_every_receive_state`, `message_matrix_through_the_machine` and Dispatch. |
| 50 | Public-key proof | Profile. Sign directly. `pending_is_one_attempt_and_the_answer_is_checked`, `cancellation_and_early_success_drop_signer` and Sessions. |
| 51 | Signed input | Held. `pending_is_one_attempt_and_the_answer_is_checked` checks exact input. Cross preserves signing through renewal. Sessions verify foreign acceptance. |
| 52 | Host-bound method | Profile. Omitted. Sessions use ordinary signed requests. |
| 53 | Password | Held. `password_and_none_exact_bytes_and_change`, `password_refusal`, `possession_and_pin_are_both_required` and Controls. Go sessions `go_password_file_and_close` and `go_no_credentials_file_and_close` replay successful logins through the core and both drivers. |
| 54 | Preparation and change | Held. `application_prepares_utf8_and_change_is_terminal` checks both Unicode forms verbatim and a French Canadian change prompt. No replacement or fallback. |
| 55 | Global requests | Held. Controls checks reply order across renewal with keepalive, host keys and channel requests. `ordered_refusals_even_at_zero_credit` checks both flags. |
| 56 | Session open | Held. Zero, `service_dispatch_and_exact_lengths`, `only_completed_requests_can_receive_an_answer` and Early. |
| 57 | Unsolicited opens | Held. `ordered_refusals_even_at_zero_credit`. |
| 58 | Packet and send limits | Held. `packet_and_window_product` crosses credit, maximum and offered lengths through the local cap. Zero and `several_windows_both_ways_with_pauses` check resumption. |
| 59 | Credit arithmetic | Held. `packet_and_window_product` uses a u64 balance, fills to the exact maximum, alternates reservations with zero and positive adjustments and rejects one more byte. |
| 60 | Shared window | Held. `shared_credit_only_for_consumed_bytes_and_only_once`, `bounded_stderr_and_data` and `diagnostic_and_last_window_byte`. |
| 61 | Control at zero | Held. `stalled_tail_and_control_at_zero_in_both_directions`, `ordered_refusals_even_at_zero_credit` and `independent_halves_and_exit_evidence`. |
| 62 | Reply correlation | Held. Controls, `ordered_refusals_even_at_zero_credit`, `only_completed_requests_can_receive_an_answer` and Early. |
| 63 | Subsystem | Held. Zero, Early, Sessions and manual `ssh.openssh.no_sftp`. |
| 64 | Exit evidence | Held. `independent_halves_and_exit_evidence`, `exit_fields_require_one_exact_report_after_startup`, Sessions. |
| 65 | Half-close | Held for SSH. `independent_halves_and_exit_evidence`, `stalled_consumer_keeps_one_packet_and_renewal_deadline` and Cross. SFTP checks this with `channel_eof_cannot_complete_a_partial_version`. |
| 66 | Close crossings | Held. `close_crossings_preserve_unread_input_and_finish_once`, Cross and Sessions. |
| 67 | OpenSSH requests | Profile. No eow support or rotation. Zero and `ordered_refusals_even_at_zero_credit` cover announcements and extra opens. |
| 68 | Ping | Profile. No ping support. Dispatch rejects its numbers. |

Other limits and completion gates

- `inclusive_limits`, `import_limits_count_across_files` and `retained_packet_capacity`
  check identification, trust import and frame storage. Capacity excludes allocator overhead.
- `entire_request_must_fit_before_signing_or_queuing`, `banner_and_signature_boundaries`,
  `banner_budget_is_cumulative_even_when_ignored`, `no_implicit_login_or_silent_truncation`
  and `protected_failures_are_opaque` check login and key handling. The signature
  reservation makes the maximum signing input smaller than the writer ceiling.
- `full_queue_keeps_reading_until_another_reply_is_required` stalls output at both
  reply limits. `stalled_consumer_keeps_one_packet_and_renewal_deadline` holds a
  data suffix with coalesced EOF at the packet boundary. Rows 58-61 cover window,
  diagnostic and stderr limits.
- `budget_and_abandoned_offer_are_terminal`, `signer_does_not_extend_login_or_starve_behind_socket_activity`
  and row 33 cover the phase and retry clocks.
- Driver evidence includes `pending_releases_the_offer_and_a_busy_writer_preserves_input_and_wakes`,
  `cancel_after_short_write_and_during_flush_keeps_input_and_exact_suffix`,
  `unwinding_cannot_retry_an_unknown_write` and `every_tag_cut_and_retry_keeps_the_first_offer`.
  In straumr-sftp, `cancellation_and_loss_at_every_tag_cut` and
  `first_wire_byte_decides_across_every_short_write_and_retry` exercise
  the ledger. `version_must_arrive_within_the_original_budget` and
  `extended_data_is_retained_without_renewing_idle` exercise the deadlines.
  Both public drivers also run `encrypted_setup_idle_eof_and_transfer`,
  `encrypted_tag_cuts` and `encrypted_cancellation_and_unwind` in the
  SFTP suite. The blocking driver also runs
  `encrypted_opening_checks_endpoint_and_login_before_sftp`.
- OpenSSH 10.6p2 and Go 1.27.4 with golang.org/x/crypto v0.38.0 are the
  live peers. On 2027-01-02 all 13 OpenSSH SSH cases, all 34 SFTP cases
  and both Go cases passed. The large OpenSSH session transferred 4,915,200
  bytes each way. See [the runner](../devtools/live/README.md) for commands.
  Both Go cases reached SFTP, renewed keys, wrote and read back 24,576
  bytes, and closed with exit status zero. The AES-128 case used a password
  and AES-256 used explicit NoCredentials. Both used an isolated socket
  pair and the local OpenSSH SFTP server.
- Linux OpenSSH 10.7 is outstanding under #245. Run
  `ssh.openssh10.7.revoked_bare_host`, `ssh.openssh10.7.allow_procfs`
  and all 34 SFTP cases there. The offline
  `bare_revocation_and_explicit_other_port` only checks the trust policy.

## Where the client promises are checked

Paths below start at `crates/straumr-ssh/src`. The two public clients use the same `pump::Session`
and `exchange::Exchange`. The driver tests in `exchange/tests/drivers.rs` run the same script through
blocking and Tokio. The OpenSSH recordings in `devtools/live/src/ssh_exchange` exercise both and the core.

| Connection and limits | Code | Tests |
|---|---|---|
| Greeting, compatibility line, prelines, terminators and limits | `identification.rs`, `Exchange::receive` | `every_split`, `inclusive_limits`, `first_version_is_final`, `exact_identification_hash_prefix` |
| Initial suite, markers, guesses, no fallback | `exchange/offer.rs`, `Kex::initiated` | `exact_initial_offer_and_no_initial_wrap`, `directional_selection_and_both_guesses`, `exact_one_discard_and_strict_sequence_switches` |
| State ownership, strict first packet, wrong state, disconnect, unknown numbers and replies | `client.rs`, `Exchange::{dispatch,service}` | `every_message_in_every_state`, `every_message_during_renewal`, `unilateral_extensions_and_service_controls`, `message_matrix_through_the_machine` |
| Hybrid lengths, order, zero result, secret encoding and derivation | `exchange/hybrid.rs`, `Direction::new` | `foreign_exchanges`, `openssh_p384`, `openssh_rsa_sha512`, `openssh_rsa_sha256` |
| Alignment, authentication, packet storage, splits and EOF | `wire/clear.rs`, `exchange/gcm.rs`, `Exchange::receive` | `lengths_and_padding`, `authenticated_before_dispatch`, `retained_packet_capacity`, `framing_at_every_cut_and_eof` |
| Coalesced keys, switches, first hash, crossed offers, service gates and immutability | `Exchange::{method,settled,dispatch,prepare}`, `Client::{action,sender}` | `three_renewals_keep_service_and_first_hash_across_both_switches`, `peer_offer_does_not_replace_a_partially_written_packet`, `signing_login_open_subsystem_data_and_close_cross_renewals` |
| Directional counters, renewal reserve, age and phase deadlines | `Direction::{due,next}`, `Exchange::{tick,deadline,prepare}`, `Session::advance` | `invocation_is_not_the_packet_sequence`, `age_and_both_byte_limits_start_one_bounded_exchange`, `renewal_preserves_the_earlier_phase_and_closes_extension_window`, `both_drivers_preserve_read_marks_and_loss` |
| Both extension slots, replacement and immediate success | `Reader::extensions`, `Client::action`, `Machine::input` | `extension_slots_agree`, `service_requires_exact_accept_and_immediate_extensions`, `extensions_replace_and_require_immediate_success`, `late_extensions_exclude_transport_and_login_expiry_survives_rekey` |

| Trust and login | Code | Tests |
|---|---|---|
| Intended endpoint, immutable snapshot, usable pins, provenance, evidence | `HostStore::{freeze,records}`, `HostTrust::resolve`, `Exchange::start`, `Verified::evidence` | `both_drivers_preserve_read_marks_and_loss`, `openssh_through_connect`, `unsupported_is_reported_and_grants_nothing` |
| Name lists, negation, wildcards, port isolation and hashes | `trust/scope.rs` | `scoped_names_hashes_and_ports`, `default_port_wildcard_stays_on_port_22`, `hashed_and_plain_entries_share_one_pattern_limit` |
| All-or-nothing imports, unsupported and unknown kinds, authorities and certificates | `HostStore::{import_known_hosts,line}`, `trust/key.rs` | `invalid_file_never_returns_a_store`, `known_unsupported_plain_and_revoked_keys`, `unknown_plain_and_revoked_keys`, `unimplemented_composite_plain_and_revoked`, `import_limits_count_across_files` |
| Canonical subjects, revocation priority, scheme order, proof and continuity | `Candidates::{schemes,source}`, `Reply::verify`, `exchange/offer.rs` | `expired_certificate_revokes_subject_across_files_in_both_orders`, `p384_point_identity_and_exact_pins`, `possession_and_pin_are_both_required`, `mixed_pins_narrow_to_the_original_key_on_renewal`, `renewal_rechecks_the_signature_and_rejects_a_second_trusted_key` |
| Ordered explicit attempts, filtering, partial factors and refusal detail | `Login::new`, `Active::choose`, `Machine::input` | `no_implicit_login_or_silent_truncation`, `partial_success_survives_rejection_and_skips_completed_subject`, `changing_lists_filter_credentials_and_preserve_last_partial`, `password_refusal` |
| Verified destination, direct signing, scheme names, signature format and cancellation | `Exchange::login`, `login/{identity,request}.rs`, `PublicKey::verify` | `pending_is_one_attempt_and_the_answer_is_checked`, `rsa_request_and_signature_names_follow_advertisement`, `disconnect_cancels_signing_and_stops_at_packet_end`, `signer_failure_never_falls_back` |
| Answer eligibility, banners, change refusal and input budgets | `login/reply.rs`, `Machine::{sent,input}`, `Exchange::deliver` | `delayed_read_and_failed_attempt_cannot_authorize_a_write`, `a_buffered_answer_cannot_overtake_login_open_or_subsystem`, `banner_budget_is_cumulative_even_when_ignored`, `banner_and_signature_boundaries`, `password_and_none_exact_bytes_and_change` |
| Key files, opaque errors, wiping through encryption and verification | `key_file.rs`, `settings.rs`, `Writer`, `Pending::resume`, `PublicKey::verify`, `Direction::seal` | `openssh_fingerprints`, `protected_failures_are_opaque`, `login_secrets_are_wiped_before_free` |

| Channel and driver boundary | Code | Tests |
|---|---|---|
| Single session, immediate subsystem request, no second service, zero window and refusal | `Exchange::deliver`, `Channel::{control,written,send}`, `Session::work` | `openssh_zero_window_and_packet_commitment`, `unilateral_extensions_and_service_controls`, `both_drivers_flush_before_reporting_subsystem_refusal` |
| Control FIFO, mandatory replies, limits and shutdown ordering | `Replies`, `Exchange::{prepare,finished}`, `channel/input.rs` | `ordered_refusals_even_at_zero_credit`, `full_queue_keeps_reading_until_another_reply_is_required`, `closing_does_not_strand_mandatory_replies` |
| Shared credit, batching, packet size, stderr tail and diagnostics | `Receive`, `Channel::{consume_data,written}`, `diagnostic` | `shared_credit_only_for_consumed_bytes_and_only_once`, `packet_and_window_product`, `stalled_tail_and_control_at_zero_in_both_directions`, `adjustment_threshold_and_signal_diagnostic`, `diagnostic_and_last_window_byte` |
| Half-closes, exit and final flush | `Shutdown`, `Channel::dispatch`, both clients' `finished` | `independent_halves_and_exit_evidence`, `close_crossings_preserve_unread_input_and_finish_once`, `p384_login_file_and_close`, `rsa_login_file_and_close` |
| Offer publication, short writes, pending polls, loss, read marks, suffixes, DEBUG and banners | `packet.rs`, `Pump::{step,read,consume}`, both `Socket` implementations, `Exchange::{receive,service}` | `every_tag_cut_and_retry_keeps_the_first_offer`, `only_the_offered_end_counts_and_loss_is_final`, `pending_releases_the_offer_and_a_busy_writer_preserves_input_and_wakes`, `both_drivers_preserve_read_marks_and_loss`, `stalled_consumer_keeps_one_packet_and_renewal_deadline` |
