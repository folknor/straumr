# SHR-024 + EDGE-022 | Best effort snapshot ceca43ffd569de930b0a726344e9c8cc5e9c056b

## Record and drift

b8f9701 filed foundations A15 and proxy F2 from a22706d (hunt-foundations.md 340 and hunt-proxy.md 567). F3 immediately alongside records that KDE retains the entire process environment until resolver drop. The second SHR source, hunt-tls-symmetric.md §12, independently describes release and refill and proposes one owner including HTTP. These are hunter proposals. The ledger assigns this pair together on write-l2. Account 1 records SHR-002+CRY-001+004+005 bc01cf4 bringing crypto to SFTP and the stale dependency rationale, corrected fd26bee following the TLS to crypto rename 7dbfc6b. a8a9da2 removes WS reliance on TLS. 0d7bb2b folds the parallel report into SHR. Account 5 distinguishes register-local values from the cpu.rs array wipe contract. No general transient credential decision surfaced in ledger/account wipe searches.

At filing keys.rs release iterated over Batched.pool writing zeros then took the vector. 9e7ebdd replaced that path with wipe before take and retained fill on refill error. 182c337 added Drop calling wipe. At snapshot from_source failure and wipe pass the pool through black_box, release calls wipe, failed refill sets used to length and fills, successful draws clear four spent bytes. The two release descriptions in SHR predate these edits.

## Ownership and contracts

crypto zeroize.rs provides generic Zeroize, Zeroizing Drop, redacted Debug and independent Clone. Vec covers spare capacity and clears length, String uses byte storage. Volatile writes and compiler fence live inside the owner. 065c604 changed spare handling before the split. SFTP ssh.rs Secret wraps String for Auth password and optional passphrase, checked before use, redacted Debug, live and spare volatile stores plus SeqCst compiler fence on drop. WS connection memory wrappers wipe retained capacity on disposal and relocation, send also owns inline state. HTTP core buffer wiping is selectable by client/server, HPACK HeaderList wipe covers spare bytes and lost method storage. HTTP-028 in notes/hygiene-http.md tracks protocol and driver coverage. notes/todo.md unsafe inventory covers ssh.rs and zeroize.rs.

ProxyConfig feeds resolver slots. System mod and WinInet call parse_endpoint alongside public parsing. POSIX strings and KDE variable values use Zeroizing, macOS text and Windows decoded lists cross platform boundaries. Credentials password uses Zeroizing<Vec<u8>>. Basic constructs a guarded pair then returns HeaderValue through basic_authorization, used by forward and auth/attempt. Digest session mode reassigns ha1. Handshake Phase::Send exposes a suffix through Step::Send. holds_secret selects CONNECT login, SOCKS4 carries_user and SOCKS5 login. sends_credentials excludes SOCKS4 explicitly. docs/proxy-discovery.md credentials grammar, KDE snapshot, SOCKS and password refusal sections distinguish identity from password proof. docs/security.md RemoteName and volatile memory wiping describe separate scopes.

## Tracker

bz search --closed wipe, zeroiz, maskgen and proxy searched bodies and comments too. Open #149 WS read buffer lifecycle and #181 ChaCha wipe cost, closed #23 bignum temporaries and #29 Debug exposure are adjacent. Closed #7 KDE variables, #64 shared GNOME settings, #66 MATE, #5 ordered Windows entries, #16 FTP routing, #28 bounded file reads, #94 system connector and open #192 environment default touch discovery. #32 closed concerns SSH login diagnostics.

## File histories and test index

Best effort. Newest first, path history including unrelated edits. Counts total / messages matching fix(es,ed,ing). Busiest Rust paths [('crates/straumr-tls/src/tls/conn/client.rs', 69), ('crates/straumr-tls/src/tls/config.rs', 61), ('crates/straumr-tls/src/tls/conn/client12.rs', 60), ('crates/straumr-tls/src/tls/conn/server.rs', 58), ('crates/straumr-server/src/web/drive.rs', 58)]

### crates/straumr-crypto/src/zeroize.rs 1 / 0

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
- primitives 7dbfc6b
- arrays_and_slices 7dbfc6b
- wordwise_wipe_covers_every_alignment_and_length 7dbfc6b
- option_becomes_none 7dbfc6b
- vec_wipes_whole_capacity 7dbfc6b
- string_and_boxes 7dbfc6b
- zeroizing_wipes_on_drop 7dbfc6b
- zeroizing_deref_and_explicit_wipe 7dbfc6b
- zeroizing_debug_is_redacted 7dbfc6b

### crates/straumr-sftp/src/ssh.rs 22 / 1

    c772375 sftp: one search for the ssh program, an environment that can be supplied, and more to tell from a failed connection
    83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    7e424ab straumr-sftp: only the ssh that was started here says how the login went
    12c3972 straumr-sftp: the server cannot add lines to the log of ssh, and no descendant keeps a thread
    285464e straumr-sftp: extra options replace neither port nor user, and an impossible read count is a failure
    4b869d4 straumr-sftp: an error says what is known of a change, and a dropped call can be asked about
    fa31eea straumr-sftp: a session waits on its own clock, and that clock can wake it
    0ac88c0 straumr-sftp, straumr-http: a refused setting is never quoted, Debug shows no header values, and a failed body stays failed
    57b2edd straumr-sftp: protocol apart from model; drivers, transfers and atomic upload split
    0e54215 straumr-sftp: dropped files close their handles; writes checked before sending
    173ac8b straumr-sftp: typed paths, handles, open options, limits and timeouts
    526f8ad straumr-sftp: one process supervisor; startup classified once
    2a861a1 CI-FIX: what the first Windows and macOS runs found
    f498294 Land the SFTP pass and HYG-106 operation and cleanup diagnostics
    e26a923 sftp: centralize protocol limits and validate SSH settings
    611397b PSL through AMBIENT: integrate the networking workspace changes
    e24f874 SFTP: build straumr-sftp, an SFTP client over the system ssh
- empty_search_entries_follow_the_platform 065c604
- empty_path_uses_the_preparation_directory_only_on_unix c772375
- hosts_cannot_carry_options_users_or_urls e24f874
- users_cannot_carry_options_or_shell_syntax e24f874
- preparation_uses_only_the_supplied_environment c772375
- invalid_snapshots_are_rejected_without_printing_the_entry c772375
- rooted_settings_keep_the_base_drive_or_share c772375
- invalid_environment_names_are_rejected_before_lookup 83fd261
- refused_settings_are_named_and_never_quoted 0ac88c0
- paths_are_one_literal_word e24f874
- secrets_ssh_would_garble_are_refused e24f874
- marks_come_first_and_only_where_the_program_can_have_them 7e424ab
- default_search_has_no_drive_relative_prefix 182c337
- fixed_options_are_rejected_case_insensitively 182c337
- connect_timeout_rounds_up_for_openssh e26a923

### crates/straumr-ws/src/keys.rs 14 / 0

    0d34a4c ws: report engine failures and opening policy refusals at their source
    bc01cf4 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    6410be5 Release readiness: straumr-tls, straumr-proxy and straumr-ws, and a check that builds the family it has just packed
    ea63d18 straumr-ws: share the opening scan and preserve final HTTP refusals
    76cc52c straumr-ws: own the accept key, trim re-exports, engine owns the close deadline
    1311ed5 straumr-ws: one entropy source for nonce and masks
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2d75c39 WS: build straumr-ws, a WebSocket client and server with blocking and tokio drivers
- test_os_keys_distinct_across_refills 2d75c39
- failed_refill_after_release_discards_partial_output 611397b

### crates/straumr-ws/src/conn/memory.rs 4 / 0

    83c54f6 ws: large messages take fewer reads, copies and allocations
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    851afa7 straumr-ws: split conn by job; one frame header encoder

### crates/straumr-ws/src/conn/send.rs 12 / 0

    0d34a4c ws: report engine failures and opening policy refusals at their source
    c016578 ws, time: timers that run while a blocking call waits, a write timeout, a keepalive that can be changed, and a limit on every opening
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    e427c1e straumr-ws: no Pong follows the end, and what was accepted before a failure still goes out
    af58a17 Enforce WebSocket opening, reply, and connection limits
    1f5b5b6 straumr-ws: authorize HTTP upgrades and separate handshake failures by role
    851afa7 straumr-ws: split conn by job; one frame header encoder

### crates/straumr-http-core/src/buffer.rs 6 / 1

    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    0d25c4d Reject CONNECT bodies at the head and correct HTTP streaming state
    1033a17 HTTP/1.1: a request's head starts with its request line; empty lines before it are only counted
    521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    611397b PSL through AMBIENT: integrate the networking workspace changes
- test_buffer_never_exceeds_cap 611397b
- test_buffer_compaction_keeps_pinned_head 611397b
- test_commit_clamps_any_count_to_the_spare_space 611397b
- test_full_buffer_compacts_when_it_pays_or_once_for_a_waiting_parser 611397b
- test_pinned_head_is_copied_once 611397b
- test_buffer_eof_flag 611397b

### crates/straumr-http-core/src/h2/hpack/mod.rs 10 / 0

    92d0ace HTTP/2: the server that answers a request answers an oversized one too
    17459db server: one set of head limits for both HTTP versions, and uploads bounded by their limit
    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    182d6cc straumr-http-core: a received trailer that may not be sent is dropped, in both versions
    20692f6 straumr-http-core: padding over mandatory HTTP/2 fields is a protocol error
    487e0ca Bound HPACK literal scratch by the destinations that can store a field
    56c1fa9 Keep HTTP/2 stream framing, shutdown and write readiness in sync
    534797e straumr-http-core, straumr-http: a 205 is empty, Debug shows no text of a message, and a silent address outweighs one that refused
    e1bf72e Design rulings live in the code; a manual Rust 1.95 workflow
    521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors

### crates/straumr-proxy/src/resolver.rs 38 / 3

    d884178 proxy: events of a shared read come after it, and a SOCKS 5 proxy is asked for the other family
    87f6521 proxy: an event says which route, list or source it is about, and comes when there is news
    ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
    f109896 proxy: a lookup says what became of its PAC script, helpers can be given their environment, and a script is reached only by its turn
    ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    02be464 straumr-proxy: a PAC script held as text in the macOS settings is run
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    1f5a2b8 straumr-proxy: plain HTTP is pooled by path only where a script could tell paths apart
    b63a168 straumr-proxy: a file server that is gone holds up no lookup past its time
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    71f3bea Honor proxy discovery settings and preserve PAC routing decisions
    cf75ee1 straumr-http, straumr-proxy, straumr-ws: an error keeps its cause, names the limit, and says whose TLS failed
    818a65b straumr-proxy: WPAD goes on only past an address known to have no script
    9fb1d23 straumr-proxy: a PAC script that fails on macOS is an error; untried addresses blame nobody
    e1bf72e Design rulings live in the code; a manual Rust 1.95 workflow
    892bffd One clock per deadline: a Cutoff carries both, in HTTP, proxies and WebSockets
    4f9693a straumr-proxy: no work or blame after the deadline; callers share a blocked lookup
    6a0d8cc One rule for timeouts: Duration::MAX is off, anything else is finite and can be armed
    349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    37b94bd straumr-proxy: a typed Error with closed reasons; exhaustive adapters
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    2bd195a straumr-proxy: budgets use the injected clock
    2a861a1 CI-FIX: what the first Windows and macOS runs found
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    77e90bb GREEN: reconcile workspace lints and restore the full gate
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- empty_first_copy_shadows_a_duplicate 34d4370
- discovery_environment_precedence 71f3bea
- discovery_loopback_override_reaches_system_routes 71f3bea
- variables 2b7ce3f
- environment_validation_and_loopback_defaults a590e60
- a_short_deadline_is_only_shared_with_the_current_readers d71c52b
- a_busy_reader_does_not_poison_the_settings_cache d71c52b
- system_read_failure_is_shared_and_expires a590e60
- a_read_is_shared_and_only_what_needs_it_waits 4f9693a
- an_abandoned_read_does_not_go_on_to_the_script 4f9693a
- an_engine_is_missing_only_where_there_is_none 1f5a2b8
- only_a_script_makes_the_route_depend_on_the_path 1f5a2b8
- explicit_config 2b7ce3f
- unreadable_environment_slot_identifies_the_selected_variable bed5bd0
- unreadable_system_slot_identifies_the_settings_source bed5bd0
- proxy_login_keys_ignore_a_single_dns_root_label 349c617
- system_settings_come_after_the_environment 2b7ce3f
- a_failed_discovery_has_no_successor 818a65b
- a_script_without_an_engine 2b7ce3f

### crates/straumr-proxy/src/proxy.rs 24 / 1

    87f6521 proxy: an event says which route, list or source it is about, and comes when there is news
    4715896 Hygiene wave 9: rules that several crates had, in one place each
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    2619f5c straumr-proxy: GNOME's HTTP proxy is used for all protocols
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    807457c straumr-proxy: a setting that is misread no longer sends traffic past the proxy or to another one
    71f3bea Honor proxy discovery settings and preserve PAC routing decisions
    a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
    349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
    521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    6ef8659 straumr-proxy: caller authorization has its own outcome; shared legacy digests
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    37b94bd straumr-proxy: a typed Error with closed reasons; exhaustive adapters
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    e19c8b9 straumr-proxy: check SOCKS logins when the proxy is named
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    77e90bb GREEN: reconcile workspace lints and restore the full gate
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- manual_routes_select_only_the_applicable_slot bed5bd0
- connect_fields_reserve_routing_framing_and_connection_control bed5bd0
- vendor_proxy_schemes 3ea368a
- discovery_scheme_can_only_precede_the_authority 71f3bea
- a_login_that_ends_the_authority_early_names_no_proxy 807457c
- proxy_urls 2b7ce3f
- credentials_decode_and_stay_hidden 2b7ce3f
- socks_logins_are_checked_when_named e19c8b9

### crates/straumr-proxy/src/system/mod.rs 24 / 2

    d884178 proxy: events of a shared read come after it, and a SOCKS 5 proxy is asked for the other family
    f109896 proxy: a lookup says what became of its PAC script, helpers can be given their environment, and a script is reached only by its turn
    ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    02be464 straumr-proxy: a PAC script held as text in the macOS settings is run
    d88b517 straumr-proxy: MATE's proxy is read from the schema it shares with GNOME
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    b63a168 straumr-proxy: a file server that is gone holds up no lookup past its time
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    807457c straumr-proxy: a setting that is misread no longer sends traffic past the proxy or to another one
    71f3bea Honor proxy discovery settings and preserve PAC routing decisions
    9fb1d23 straumr-proxy: a PAC script that fails on macOS is an error; untried addresses blame nobody
    5fcf497 straumr-proxy: count accepted login bytes and check macOS on its own target
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    2a861a1 CI-FIX: what the first Windows and macOS runs found
    a188678 proxy, server, tls system trust: platform code split and tidy-ups
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- a_proxy_that_cannot_be_read_never_becomes_direct 2b7ce3f

### crates/straumr-proxy/src/system/posix.rs 33 / 2

    d884178 proxy: events of a shared read come after it, and a SOCKS 5 proxy is asked for the other family
    84f6382 proxy: discovery says when it goes on with less, and a slow name is not a missing one
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    f109896 proxy: a lookup says what became of its PAC script, helpers can be given their environment, and a script is reached only by its turn
    ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
    83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    02be464 straumr-proxy: a PAC script held as text in the macOS settings is run
    d88b517 straumr-proxy: MATE's proxy is read from the schema it shares with GNOME
    2619f5c straumr-proxy: GNOME's HTTP proxy is used for all protocols
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    b63a168 straumr-proxy: a file server that is gone holds up no lookup past its time
    20ddb34 straumr-proxy: a leftover setting of KDE and an equals sign in a login send nothing past the proxy
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    807457c straumr-proxy: a setting that is misread no longer sends traffic past the proxy or to another one
    71f3bea Honor proxy discovery settings and preserve PAC routing decisions
    cf75ee1 straumr-http, straumr-proxy, straumr-ws: an error keeps its cause, names the limit, and says whose TLS failed
    9fb1d23 straumr-proxy: a PAC script that fails on macOS is an error; untried addresses blame nobody
    892bffd One clock per deadline: a Cutoff carries both, in HTTP, proxies and WebSockets
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    e19c8b9 straumr-proxy: check SOCKS logins when the proxy is named
    2bd195a straumr-proxy: budgets use the injected clock
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- desktop_helpers_share_one_cutoff_and_classify_exits_before_decoding ccbb953
- active_methods_follow_profile_order 182c337
- vanished_profiles_restart_from_the_active_list_once 83fd261
- missing_profiles_retry_once_and_other_exits_are_final 83fd261
- a_locked_kde_file_ends_the_reading b63a168
- a_kioslaverc_that_cannot_be_read_in_time_is_left_behind b63a168
- kde_files_share_one_limit b63a168
- an_unknown_mode_is_not_an_absent_one 807457c
- discovery_kde_looks_up_the_merged_names_once a7a9732
- only_possible_kde_readers_keep_named_variables f8db1f4
- the_first_of_two_variables_with_one_name_counts 20ddb34
- kde_files_are_merged_and_can_be_locked 807457c
- a_reversed_kde_list_is_known_by_any_yes 807457c
- kde_directories_end_with_the_users_own 807457c
- discovery_gsettings_preserves_escaped_values 71f3bea
- discovery_gnome_enabled_slots_and_https_default 71f3bea
- a_gnome_http_proxy_is_used_for_all_protocols 2619f5c
- gnome_settings 2b7ce3f
- kde_settings 2b7ce3f
- a_gnome_proxy_for_ftp 5f862ef
- a_kde_proxy_for_ftp 5f862ef
- manual_endpoint_validation_agrees_across_readers a590e60
- discovery_configured_script_is_never_replaced_by_wpad 71f3bea
- discovery_separate_port_must_be_a_port 71f3bea
- network_manager_settings 2b7ce3f
- the_running_desktop_decides 2b7ce3f
- a_proxy_for_ftp_alone_waits_for_the_other_sources 5f862ef

### crates/straumr-proxy/src/system/macos.rs 17 / 0

    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    02be464 straumr-proxy: a PAC script held as text in the macOS settings is run
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    ba43113 Debug shows no big integers, WebSocket messages or proxy settings
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    cf75ee1 straumr-http, straumr-proxy, straumr-ws: an error keeps its cause, names the limit, and says whose TLS failed
    9fb1d23 straumr-proxy: a PAC script that fails on macOS is an error; untried addresses blame nobody
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- system_configuration 02be464
- the_configured_script_is_the_one_that_is_named 02be464
- a_read_that_failed_is_not_a_machine_without_settings 02be464
- a_text_script_is_asked_before_everything_else 02be464

### crates/straumr-proxy/src/system/wininet.rs 12 / 0

    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    5f862ef straumr-proxy: a proxy set for FTP alone is used for FTP
    ba43113 Debug shows no big integers, WebSocket messages or proxy settings
    20ddb34 straumr-proxy: a leftover setting of KDE and an equals sign in a login send nothing past the proxy
    a7a9732 straumr-proxy: keep ordered Windows routes and resolve KDE proxy variables
    807457c straumr-proxy: a setting that is misread no longer sends traffic past the proxy or to another one
    71f3bea Honor proxy discovery settings and preserve PAC routing decisions
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    5e8be2e straumr-proxy: an unreadable slot blocks only its own targets; shared host patterns
    3ea368a straumr-proxy: one scheme table for every proxy vocabulary
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels
- discovery_windows_proxy_lists a7a9732
- a_proxy_for_ftp 5f862ef
- malformed_specific_proxy_blocks_fallback_for_its_targets 5e8be2e
- discovery_unqualified_proxy_applies_to_every_scheme 71f3bea
- an_equals_sign_does_not_hide_a_proxy 807457c
- internet_options 2b7ce3f

### crates/straumr-proxy/src/handshake.rs 24 / 3

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    039ce8c straumr-proxy: a login that works holds nobody up, and stricter handshakes take the proxies there are
    b24e14a Validate proxy handshakes and keep login and failover decisions consistent
    b579122 straumr-proxy: what is known of a Digest nonce belongs to the login, and one renewal is one renewal
    a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
    521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
    6ef8659 straumr-proxy: caller authorization has its own outcome; shared legacy digests
    1e3e621 straumr-proxy: shared login verdicts; manual slots and one named PAC source
    c532c7c straumr-http-core: one persistence decision, one response classification
    37b94bd straumr-proxy: a typed Error with closed reasons; exhaustive adapters
    95dfa2b straumr-http-core: one budget per limit
    e19c8b9 straumr-proxy: check SOCKS logins when the proxy is named
    fba5d23 straumr-proxy: validate Limits at construction
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    e28d177 proxy: unify resolver policy and redact credentials
    77e90bb GREEN: reconcile workspace lints and restore the full gate
    611397b PSL through AMBIENT: integrate the networking workspace changes
    3a06c10 TLS-ASYNC, PROXY-AUTH: one async TLS stream for the family; Digest and NTLMv2 proxy logins
    d855d90 HTTP-REV: HTTPS, ALPN and forward proxies in straumr-http, and the defects a cold review found
    2b7ce3f Build straumr-proxy: proxy discovery and CONNECT, SOCKS and TLS tunnels

### crates/straumr-proxy/src/handshake/socks.rs 4 / 0

    039ce8c straumr-proxy: a login that works holds nobody up, and stricter handshakes take the proxies there are
    b24e14a Validate proxy handshakes and keep login and failover decisions consistent
    a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules

### crates/straumr-proxy/src/auth/basic.rs 3 / 0

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules

### crates/straumr-proxy/src/auth/digest.rs 8 / 0

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    065c604 Hygiene wave 1: small defects and duplicated rules across the family
    c09525c Reuse the Digest session client nonce before drawing entropy
    039ce8c straumr-proxy: a login that works holds nobody up, and stricter handshakes take the proxies there are
    b24e14a Validate proxy handshakes and keep login and failover decisions consistent
    b579122 straumr-proxy: what is known of a Digest nonce belongs to the login, and one renewal is one renewal
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
- rfc_7616_section_3_9_1 403b305
- rfc_7616_section_3_9_2_userhash 403b305
- sess_counts_and_stale 403b305
- a_session_key_has_one_client_nonce 039ce8c
- unusable_digest_is_not_offered 403b305
- nonce_count_never_wraps b24e14a

### crates/straumr-proxy/src/auth/credentials.rs 6 / 0

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
    a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
    349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules
- defaults_fill_only_missing_credentials_on_the_exact_peer bed5bd0

### crates/straumr-proxy/src/auth/attempt.rs 8 / 0

    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    b24e14a Validate proxy handshakes and keep login and failover decisions consistent
    b579122 straumr-proxy: what is known of a Digest nonce belongs to the login, and one renewal is one renewal
    a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
    349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
    bed5bd0 straumr-proxy: CONNECT on ClientConn; routing types owned; decision tables
    403b305 straumr-proxy: auth, handshake and forwarding split into their own modules

### crates/straumr-ws/tests/wipe.rs 3 / 0

    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    851afa7 straumr-ws: split conn by job; one frame header encoder
    2d75c39 WS: build straumr-ws, a WebSocket client and server with blocking and tokio drivers
- test_freed_buffers_hold_no_message_bytes 2d75c39

## Document hits and neighbours

Best effort grep, including incidental mentions.

~~~
ceca43ffd569de930b0a726344e9c8cc5e9c056b:docs/lints.md:103:its `SAFETY` comments: CPU instructions, assembly, wiping memory, and calls into
ceca43ffd569de930b0a726344e9c8cc5e9c056b:docs/security.md:144:  wipes its allocation with volatile writes on drop. `RemoteName::as_local`
ceca43ffd569de930b0a726344e9c8cc5e9c056b:docs/security.md:367:  `src/cipher/`), volatile memory wiping (`src/zeroize.rs`,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:docs/security.md:380:- **`straumr-sftp` (`#![deny(unsafe_code)]`):** volatile wiping of `Secret` on
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/bugs.md:12:`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:46:  `straumr-http-core` and `straumr-sftp` want wiping and nothing else. `straumr-proxy` uses the
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:61:| `cipher`, `hash`, `kdf`, `rng`, `ec`, `rsa`, `mldsa`, `mlkem`, `bignum`, `ct`, `cpu`, `zeroize` | record layer, key schedule, engines, drivers, connector |
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:88:- A digest result that can be held in `Zeroizing`, and a MAC over several parts.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:201:randomness (CRY-006), kernels (CRY-015, CRY-030, PERF-001), wiping (CRY-057), RSA
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:204:Wiping in `straumr-http-core` and `straumr-sftp` (SHR-024) is a question of its own: neither crate should depend on
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:205:all of the cryptography only to wipe a buffer.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:229:| `bignum` 88, `cipher` 68, `cpu` 7, `ct` 24, `der` 52, `ec` 102, `hash` 43, `kdf` 13, `mldsa` 16, `mlkem` 36, `rng` 37, `rsa` 112, `zeroize` 9, `wycheproof` 58 | 665 |
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:412:- There is no type for a wiped digest. `Digest::Output` and `Digest::Block` are `Zeroize`, so `Zeroizing<D::Output>` is one.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:413:  `DigestBuffer` and `Zeroizing::digest` are gone. `mac_parts` returns the bare output, as `mac` and `finalize` do: a tag is
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:444:  `crate::zeroize::` (`tls/crypto/sign.rs`, `tls/secret.rs`, `tls/keylog.rs`) take the names from the root, so
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:445:  `zeroize` stays private. The plan had foreseen all kinds of them but `RsaPolicy::GENERATION` and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/crypto-split.md:563:crate has its own wiping.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:4:randomness, constant time, wiping, CPU dispatch, big integers, curves, RSA and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:176:## CRY-057 - Wiping is done by the type and again by hand
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:180:`BoxedUint` implements `Drop` and wipes itself. On top of that:
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:182:- `rsa/private_op.rs` calls `.zeroize()` on `BoxedUint` locals about forty times,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:183:  including `core::mem::swap` dances whose only purpose is to wipe the old value.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:185:  `BoxedEcdsaPrivateKey` and `BoxedEcdhPrivateKey` have `Drop` impls that wipe
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:186:  fields which wipe themselves. For the two EC keys and the two CRT structs that is
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:194:Where the type does not wipe, the hand-written calls do matter, and there the style
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:195:varies too: `mlkem/indcpa.rs::pke_keygen` wipes `g_in`, `g` and `sigma32` at the
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:197:file uses `Zeroizing`. `boxed_montgomery.rs` calls `zeroize_limbs` at the end of
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:198:each function on plain `Vec<Limb>`, over twenty times, where `Zeroizing` or a
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:201:Rule to adopt: a secret is held in a type that wipes on drop. Then `.zeroize()` is
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:202:needed only inside such types. Enforceable by a textlint on `\.zeroize\(\)` in
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:203:`rsa/`, and by making `BoxedUint::zeroize` private to `bignum`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-crypto.md:205:Bench: COVERED - `brokkr bench signature --key rsa2048,rsa4096`, kv.us_per_op, for the wipes in `private_op.rs` and `boxed_montgomery.rs`; `brokkr bench key-load --key rsa2048,ecdsa-p384` and `brokkr bench mlkem --op keygen`, wall, for the keys and `pke_keygen`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:118:## EDGE-022 - Proxy secrets are wiped on one platform and by one reader
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:122:The desktop reader keeps everything that can hold a password in `Zeroizing`, down to
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:123:decoding GVariant strings in place so that no unwiped copy exists, and says why. Next to
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:133:  (whose input `pair` is wiped), `HA1` as a hex `String` in `digest.rs`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:134:- `Credentials::user` is not wiped, though `docs/proxy-discovery.md` treats a SOCKS 4
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:135:  user as a secret and `holds_secret` says so for it.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-edge.md:137:Either the policy is "the stored credentials are wiped, transient copies are not", and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:276:## HTTP-028 - Wiping exists for one protocol of two, and no driver can turn it on
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:280:`ServerConn::set_wipe` and `ClientConn::set_wipe` zero finished messages, and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:281:`OwnedRequestHead::wipe` and `HeaderList::wipe` go with them. Tests cover growth,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:288:  `synth`, `list`, the HPACK tables and the decoder's scratch. `HeaderList::wipe` is
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:291:- Two methods do it: `buffer::zero` fills and passes the slice to `black_box`;
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:292:  `HeaderList::wipe` passes each byte. `straumr-ws` has a third (`wipe_vec` in
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:294:  crate calls `black_box` best effort (`ct/barrier.rs`).
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:295:- `OwnedRequestHead::wipe` zeroes the bytes on request only, so a head dropped on an
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:296:  error path, or cloned, is not wiped. The docs say it. A type that wipes on drop
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:302:(`wipe_growth::inspect` in `spare` and `drop`), and gives a promise that no user of
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:304:Enforce: one owner for "zero this" and a textlint on `black_box` in this crate.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-http.md:306:Bench: PARTLY - `brokkr bench http-send --protocol h1` and `brokkr bench server-reply --protocol h1`: wall and server_cpu_us_per_request with the branch and without it, probably below the noise. Missed: no bench turns wiping on, so what wiping costs needs a parameter once a driver has the setting.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:15:`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:319:## SHR-024 - Secrets are wiped with several strengths
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:322:*Wiping secrets: three strengths.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:324:`straumr_crypto::Zeroizing` (volatile writes, a fence), `Secret` in
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:326:effort through `black_box` in `straumr-http-core/src/buffer.rs` (`zero`),
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:327:`h2/hpack/mod.rs`, `straumr-ws/src/conn/memory.rs` (`wipe_vec`), `conn/send.rs`,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:330:the mask keys. `MaskGen::release` shows what a second copy costs: it fills the pool
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:331:with zeros and drops it without the `black_box` that `wipe`, ten lines above, uses for
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:335:Move: ws uses `straumr_crypto::Zeroizing`, and so can straumr-sftp, which depends on
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:337:Enforceable: textlint on `write_volatile` and `black_box` outside the owners.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:340:*Other crates wipe in their own ways.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:342:`straumr-ws` has `black_box` wipes in `keys.rs`, `conn/memory.rs` and `conn/send.rs`,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:343:although it depends on `straumr-crypto`, whose `Zeroizing` is public. In
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:344:`MaskGen::release` the bytes are filled with zeros and freed with no barrier at
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:345:all, and on a failed refill filled with none, while `wipe` and `from_source` have one.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:351:wipe, used by all. That also takes `unsafe` out of `straumr-sftp`'s `Secret`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:353:Enforceable: a textlint on `write_volatile|black_box` in `crates/*/src` with one
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:357:*Base64 and wiping are the crate's own again.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:359:- Six wipes of its own: `MaskGen::from_source`, `wipe`, `release` and `next_key` in `keys.rs`, `wipe_vec` in
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:361:  `next_key` fill with zeros and have no `black_box`, and `release` frees the memory in the next line, which
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:364:The rustdoc of `Connection::wipe` gives the reason: "a guaranteed wipe needs volatile writes, which need
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:365:`unsafe`, which this crate forbids". straumr-crypto exports `Zeroize` and `Zeroizing` with volatile writes, for a `Vec` with
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:367:`unsafe`. The comment in `wipe_vec` is about speed, and a message buffer is wiped on every free, so measure:
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:370:Enforced by: a text rule on `black_box` in `src/` and one on the alphabet.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:373:*Volatile wiping, a second time, and only of the original.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:375:`Drop for Secret` is a copy of what straumr-crypto has in `zeroize.rs`, with `unsafe` of
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:379:But the wipe does not reach what matters. `set_askpass` copies the secret into an
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:384:secret on, the wiped copy is one of at least three. `docs/security.md` says
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:385:"`Secret` wipes its allocation", which is true and will be read as more.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:388:copies in `Command` and in the child, which nobody can wipe. Then say so in
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:389:`docs/security.md`. If the wiping is to have one owner, it is a crate of its own below both.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-shared.md:393:Bench: PARTLY - `brokkr bench ws-messages --transport memory --size 1048576 --flow recv,send` (wall) for the message buffers, and `brokkr bench ws-messages --transport memory --flow send --side client --size 16 --send queued --depth 64` for the mask keys. The wipes of straumr-http-core are off by default and no bench turns them on, no bench uses the `Secret` of straumr-sftp, and whether a wipe really happens is for a test. See straumr#152.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:14:`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:155:## TLS-023 - Whether an exported private key is wiped depends on its type
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:158:*The same secret is wiped or not, by key type.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:160:`PrivateKey::to_pkcs8_der` of ML-DSA returns `Zeroizing<Vec<u8>>`. The ones of RSA, ECDSA and X25519, and the two for SEC1 and PKCS#1,
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:162:(`Zeroizing::new(self.to_pkcs8_der())` and its kin, eleven times), and an application that does not know has the key left in freed
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:164:`Zeroizing` buffer and return a plain one.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:166:Inside, two spellings of the same care exist: `Zeroizing::der_tlv` and `der_concat` (RSA, ML-DSA), whose comment says why, and the older
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:167:`Zeroizing::new(encode_octet_string(..))` with a hand-sized `Vec` and a loop (`encode_curve_private_key`, `to_sec1_der` and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:175:*Five ways to build a PKCS#8 key, and two promises about wiping it.*
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:181:same shape. RSA and ML-DSA use `Zeroizing::der_tlv` and `der_concat`. EC and X25519
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:185:The results differ as well: ML-DSA returns `Zeroizing<Vec<u8>>`, and RSA, EC and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:190:One `der::pkcs8::encode(alg, params, key) -> Zeroizing<Vec<u8>>` for all four.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:191:Enforceable by return type: private key material leaves only in `Zeroizing`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:196:- `BoxedEcdsaPrivateKey::to_bytes` returns `Zeroizing<Vec<u8>>`.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:197:- `X25519PrivateKey::to_bytes` returns `[u8; 32]` and tells the caller to wipe it.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/hygiene-tls.md:202:with the caller, while `from_seeds` and ML-DSA borrow. Return `Zeroizing` and
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:55:  intrinsics, unaligned vector loads and stores, zeroed vectors, wiping. The base of
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:67:  branch out of a secret mask. Without it only `black_box` is left, which promises
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:71:straumr-crypto, wiping secrets:
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:73:- [ ] `src/zeroize.rs`: volatile writes, spare capacity of vectors, strings as bytes.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:74:  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-chacha20 --record-bytes 200,16384` and `brokkr bench key-agreement --group x25519` (wall). The wipes of vectors and strings are not told apart in any bench. See straumr#181.
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:75:- [ ] `src/bignum/uint.rs`: calls the same for its limbs. The `zeroize` crate would
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:111:- [ ] `src/ssh.rs`: wipes a `Secret` when it is dropped. The code in straumr-crypto, which
ceca43ffd569de930b0a726344e9c8cc5e9c056b:notes/todo.md:124:  `tests/{connections,memory,read_into,soak,wipe}.rs` in straumr-ws. The trait

~~~

## L1. Sensitive header and intermediate storage

auth/basic.rs sets the returned HeaderValue sensitive after STANDARD.encode and format! create separate owned text. The sensitive flag belongs to the header. The pair guard belongs to the raw bytes.

## Checklist after rereading (best effort)

- Incomplete - bz search --closed terms above, broader ticket links and comment threads remain.
- Done - git show a22706d A15, F2-3 and symmetric §12 before deletion.
- Incomplete - git log -U0 and git show b8f9701, targeted EDGE diff through concurrent ceca43f remains.
- Incomplete - docs/security.md unsafe inventory read in part, full gate and lint rules remain.
- Incomplete - git grep document hits above, full ledger, accounts and contract reads remain.
- Incomplete - git log per path above and git show 9e7ebdd, 182c337, function ranges, predecessor paths and post-filing sweep remain.
- Done - git log --name-only and message counts for indexed paths against busiest Rust files.
- Incomplete - git grep source sites above, whole-file reads and remaining callers including platform adapters remain.
- Incomplete - git log -S test index above, external tests and change impact remain.
- Incomplete - git grep notes above, session neighbours beyond wipe terms remain.
- Incomplete - git log -G wipe|zeroiz notes, deleted entries and settlement beyond the cited histories remain.
- Done - one lateral observation from auth/basic.rs.
