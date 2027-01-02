# SSH5d test report for straumr#251

Rows follow attachment 18 in order. Held means a named test exercises the
behaviour within the owner's profile. Partial names the missing evidence.
Profile means the design deliberately excludes or replaces that requirement.
Tests live in straumr-ssh except for the OpenSSH replays in straumr-live.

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
- Zero means `openssh_zero_window_and_packet_commitment`.

| Row | Requirement | Evidence and limits |
|---|---|---|
| 1 | Stream and port | Partial. Sessions and `scoped_names_hashes_and_ports`. Caller supplies port including 22. No proxy replay. |
| 2 | Client identification | Held. Offer checks exact fixed bytes. `inclusive_limits` and `first_version_is_final` check input syntax. |
| 3 | Prelines | Held. `every_split` and `first_version_is_final`. Discarded text stays private. |
| 4 | Versions | Held. `every_split` and `first_version_is_final` cover 1.99, LF, 1.5 and truncation. |
| 5 | Transcript identifications | Partial. `foreign_exchanges`, Offer and `every_split`. No independent LF-only transcript hash. |
| 6 | Packet length | Partial. `lengths_and_padding` and Sessions. No systematic EOF at every field. |
| 7 | Alignment | Held. `padding_draws_exactly_the_missing_bytes` and `authenticated_before_dispatch` cover clear and both GCM sizes. |
| 8 | Padding | Held. `lengths_and_padding` enumerates all byte values. `padding_draws_exactly_the_missing_bytes` checks entropy. |
| 9 | Packet bounds | Partial. `lengths_and_padding`, `authenticated_before_dispatch` and `exact_boundaries`. No allocation measurements on these cases. |
| 10 | Directional protection | Held. Offer, Selection and Switches include asymmetric ciphers and compression rejection. |
| 11 | Modern suite | Partial. Offer and Selection enforce the profile. README disclosure remains in step 8. |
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
| 35 | IGNORE and DEBUG | Partial. Dispatch, Switches and `service_requires_exact_accept_and_immediate_extensions`. No display checks in every service phase. |
| 36 | UNIMPLEMENTED | Held. Dispatch, Switches and `exact_one_discard_and_strict_sequence_switches`. |
| 37 | DISCONNECT | Partial. `disconnect_destroys_pending_output_and_replies` and Dispatch. No exhaustive disconnect with pending signer or locally generated disconnect. |
| 38 | Extension indicator | Held. Offer, Selection and Switches. |
| 39 | Sending extensions | Profile. No client EXT_INFO. Sessions check actual output. |
| 40 | Receiving extensions | Held. `extensions_replace_and_require_immediate_success`, `late_extensions_exclude_transport_and_login_expiry_survives_rekey` and Cross. |
| 41 | Binary extensions | Held. `extensions_at_packet_limit` and `extensions_replace_and_require_immediate_success`. |
| 42 | User signature choice | Held. `rsa_request_and_signature_names_follow_advertisement` and Sessions use different host and user key types. |
| 43 | Unilateral options | Partial. `extensions_at_packet_limit` ignores unknown names. No targeted fixture naming all three options. |
| 44 | In-auth extensions | Profile. No opt-in. Offer and `extensions_replace_and_require_immediate_success`. |
| 45 | Fixed login identity | Held. `password_and_none_exact_bytes_and_change` and `pending_is_one_attempt_and_the_answer_is_checked`. |
| 46 | Serialized attempts | Held. `changing_lists_filter_credentials_and_preserve_last_partial`, `no_implicit_login_or_silent_truncation`, `password_refusal` and Early. |
| 47 | Partial success | Held. `partial_success_survives_rejection_and_skips_completed_subject`, `delayed_read_and_failed_attempt_cannot_authorize_a_write` and Early. |
| 48 | Banners | Profile. Explicit retrieval of untrusted text. `banner_budget_is_cumulative_even_when_ignored` and Cross. Caller escapes before display. |
| 49 | Method numbers | Held. `all_numbers_in_every_receive_state`, `message_matrix_through_the_machine` and Dispatch. |
| 50 | Public-key proof | Profile. Sign directly. `pending_is_one_attempt_and_the_answer_is_checked`, `cancellation_and_early_success_drop_signer` and Sessions. |
| 51 | Signed input | Held. `pending_is_one_attempt_and_the_answer_is_checked` checks exact input. Cross preserves signing through renewal. Sessions verify foreign acceptance. |
| 52 | Host-bound method | Profile. Omitted. Sessions use ordinary signed requests. |
| 53 | Password | Held for request encoding and refusal. `password_and_none_exact_bytes_and_change`, `password_refusal` and `possession_and_pin_are_both_required`. No successful live password. |
| 54 | Preparation and change | Partial. `password_and_none_exact_bytes_and_change` checks typed refusal. No normalization pair or localized prompt test. Password changes excluded. |
| 55 | Global requests | Held. `ordered_refusals_even_at_zero_credit`, Zero and Cross. |
| 56 | Session open | Held. Zero, `service_dispatch_and_exact_lengths`, `only_completed_requests_can_receive_an_answer` and Early. |
| 57 | Unsolicited opens | Held. `ordered_refusals_even_at_zero_credit`. |
| 58 | Packet and send limits | Partial. Zero and `several_windows_both_ways_with_pauses`. No generated product of credit and maximum. |
| 59 | Credit arithmetic | Partial. Zero checks maximum and overflow. No independent wide-counter model. |
| 60 | Shared window | Held. `shared_credit_only_for_consumed_bytes_and_only_once` and `bounded_stderr_and_data`. |
| 61 | Control at zero | Held. `ordered_refusals_even_at_zero_credit`, `independent_halves_and_exit_evidence` and Cross. |
| 62 | Reply correlation | Held. `ordered_refusals_even_at_zero_credit`, `only_completed_requests_can_receive_an_answer` and Early. |
| 63 | Subsystem | Held. Zero, Early, Sessions and manual `ssh.openssh.no_sftp`. |
| 64 | Exit evidence | Held. `independent_halves_and_exit_evidence`, `exit_fields_require_one_exact_report_after_startup`, Sessions. |
| 65 | Half-close | Partial. `independent_halves_and_exit_evidence` and Cross. Mid-frame SFTP EOF belongs to step 7. |
| 66 | Close crossings | Held. `close_crossings_preserve_unread_input_and_finish_once`, Cross and Sessions. |
| 67 | OpenSSH requests | Profile. No eow support or rotation. Zero and `ordered_refusals_even_at_zero_credit` cover announcements and extra opens. |
| 68 | Ping | Profile. No ping support. Dispatch rejects its numbers. |

Other limits and completion gates

- `inclusive_limits`, `entire_request_must_fit_before_signing_or_queuing`,
  `signer_does_not_extend_login_or_starve_behind_socket_activity` and
  `protected_failures_are_opaque` cover additional design limits. The full
  below/at/above product with stalled consumers remains incomplete.
- Driver evidence includes `pending_releases_the_offer_and_a_busy_writer_preserves_input_and_wakes`,
  `cancel_after_short_write_and_during_flush_keeps_input_and_exact_suffix`,
  `unwinding_cannot_retry_an_unknown_write` and `every_tag_cut_and_retry_keeps_the_first_offer`.
  Step 7 must verify the actual SFTP ledger through these interfaces.
- Manual OpenSSH 10.6p2 cases are in devtools/live/README.md. The large case
  transfers 4,915,200 bytes each way. Go and OpenSSH 10.7 remain release work.
