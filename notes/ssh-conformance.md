# SSH5e test report for straumr#251

Rows follow attachment 18 in order. Held means a named test exercises the
behaviour within the owner's profile.
Profile means the design deliberately excludes or replaces that requirement.
Tests live in straumr-ssh except for the OpenSSH replays, CONNECT and the clear padding test in straumr-live.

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
| 11 | Modern suite | Held for negotiation. Offer and Selection check the exact suite and reject legacy-only alternatives. Step 8 owns README disclosure. |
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
| 53 | Password | Held. `password_and_none_exact_bytes_and_change`, `password_refusal`, `possession_and_pin_are_both_required` and Controls. Success under both methods uses a test peer. Step 8 owns successful live logins. |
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
| 65 | Half-close | Held for SSH. `independent_halves_and_exit_evidence`, `stalled_consumer_keeps_one_packet_and_renewal_deadline` and Cross. Step 7 owns EOF within an SFTP frame. |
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
  Step 7 must verify the actual SFTP ledger through these interfaces.
- Manual OpenSSH 10.6p2 cases are in devtools/live/README.md. The large case
  transfers 4,915,200 bytes each way. Go and OpenSSH 10.7 remain release work.
- Step 8 needs a peer with disposable accounts for successful live password and
  NoCredentials tests. The current OpenSSH runner sets UsePAM=no and supplies
  authorized keys, with no fixture password database. PermitEmptyPasswords
  requires an account with an empty password. The refusal recording uses an
  invalid user. No host account or system authentication policy was changed.
