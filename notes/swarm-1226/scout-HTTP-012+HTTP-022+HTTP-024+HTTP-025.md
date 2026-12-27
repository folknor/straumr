# HTTP-012, 022, 024, 025 at a21e35b

Best effort inventory. All paths below relative to crates/straumr- unless expanded. Historical appendix uses current paths.

## Churn and file log (newest first)

Top paths by touches [('crates/straumr-tls/src/tls/conn/client.rs', 69), ('crates/straumr-tls/src/tls/config.rs', 61), ('notes/structural.md', 61), ('crates/straumr-tls/src/tls/conn/client12.rs', 60), ('crates/straumr-tls/src/tls/conn/server.rs', 59), ('crates/straumr-server/src/web/drive.rs', 58)]

### crates/straumr-http-core/src/body.rs

Touches 11 subject matches fix/bug/repair/correct 1

ee88718 9e7ebdd 065c604 0d25c4d a8b3a3e 521f963 34de9f2 214ccb1 95dfa2b ff4fc30 611397b

### crates/straumr-http-core/src/client.rs

Touches 26 subject matches fix/bug/repair/correct 2

8fd1712 f8db1f4 d71c52b 9e7ebdd 34d4370 065c604 182d6cc 68de15f 0d25c4d 27be109 aae15f1 bc0f11d 1033a17 29e1783 349c617 521f963 09b4908 34de9f2 214ccb1 f2fad1a c532c7c 4d6a7f2 95dfa2b c5efa40 a590e60 611397b

- test_terminal_phases_retire_upload_tokens 09b4908

### crates/straumr-http-core/src/error.rs

Touches 17 subject matches fix/bug/repair/correct 2

ee88718 d71c52b 9e7ebdd 065c604 0a0496f 9811d9e 0d25c4d 27be109 aae15f1 0fa9bc9 534797e 1033a17 349c617 521f963 f2fad1a 95dfa2b 611397b

### crates/straumr-http-core/src/h2/conn/client/tests.rs

Touches 25 subject matches fix/bug/repair/correct 1

31e3bc0 92d0ace f01b05b 3b19fff 17459db 9e7ebdd de2c225 065c604 182d6cc 90fff34 f5cf740 009c990 a97f78c 673667f 56c1fa9 0d25c4d 6485797 aabc15e 89cc544 1b1f195 29e1783 1a37ccc 7893a56 349c617 521f963

- adaptive_window_keeps_growing_across_samples 521f963

- adaptive_window_grows_when_the_connection_limits_the_stream a97f78c

### crates/straumr-http-core/src/h2/conn/fields.rs

Touches 17 subject matches fix/bug/repair/correct 1

92d0ace 17459db 4715896 9e7ebdd 34d4370 065c604 182d6cc 4dbf1df 1dc7aed 701317a 673667f 0d25c4d 856a5fe 89cc544 29e1783 349c617 521f963

### crates/straumr-http-core/src/h2/conn/mod.rs

Touches 37 subject matches fix/bug/repair/correct 4

31e3bc0 92d0ace f01b05b 3b19fff 17459db 182c337 f8db1f4 9e7ebdd 34d4370 de2c225 065c604 182d6cc 90fff34 5a05f64 f5cf740 009c990 7958481 a6bf7bb 31ef468 a97f78c 2b0c41d 701317a 673667f 56c1fa9 0d25c4d 6485797 aabc15e 534797e 856a5fe 89cc544 1b1f195 29e1783 1a37ccc 7893a56 37a7dd6 349c617 521f963

### crates/straumr-http-core/src/h2/conn/server/tests.rs

Touches 27 subject matches fix/bug/repair/correct 2

31e3bc0 92d0ace f01b05b 17459db 182c337 9e7ebdd de2c225 182d6cc 90fff34 5a05f64 f5cf740 009c990 7958481 a6bf7bb 31ef468 4dbf1df 2b0c41d 701317a 673667f 56c1fa9 0d25c4d 6485797 aabc15e 29e1783 1a37ccc 349c617 521f963

- a_field_block_that_has_begun_is_told 701317a

- a_field_block_without_an_event_is_told_from_the_next 009c990

- a_field_block_may_be_as_large_as_its_limits 90fff34

### crates/straumr-http-core/src/lib.rs

Touches 22 subject matches fix/bug/repair/correct 1

ee88718 72fc795 4507778 8fd1712 83fd261 d71c52b 9e7ebdd bc0f11d 0fa9bc9 e25f99c a8b3a3e 349c617 521f963 4726a60 34de9f2 214ccb1 c532c7c f35f613 ff4fc30 a590e60 be5b631 611397b

### crates/straumr-http-core/src/parse/parts.rs

Touches 7 subject matches fix/bug/repair/correct 0

0212f85 34d4370 1033a17 349c617 521f963 09b4908 4726a60

### crates/straumr-http-core/src/raw.rs

Touches 15 subject matches fix/bug/repair/correct 1

c1dea5f 9e7ebdd 34d4370 0a0496f aae15f1 0fa9bc9 534797e 1033a17 349c617 521f963 09b4908 4726a60 34de9f2 c532c7c 611397b

- a_built_head_is_the_one_the_wire_gives 0a0496f

- no_part_of_a_built_head_can_become_another 0a0496f

- a_built_head_is_refused_for_what_the_parser_refuses 0a0496f

- a_built_head_has_the_budgets_of_the_parser 0a0496f

### crates/straumr-http-core/src/server.rs

Touches 25 subject matches fix/bug/repair/correct 3

6521311 d71c52b 9e7ebdd 34d4370 065c604 182d6cc 68de15f f84ed7b 9811d9e 0d25c4d 27be109 534797e 1033a17 a19d9cc e25f99c 349c617 521f963 09b4908 34de9f2 214ccb1 c532c7c f35f613 ff4fc30 a590e60 611397b

### crates/straumr-http-core/src/write.rs

Touches 14 subject matches fix/bug/repair/correct 1

d71c52b 9e7ebdd 34d4370 065c604 68de15f 9811d9e 534797e 349c617 521f963 34de9f2 214ccb1 f35f613 ff4fc30 611397b

- test_body_token_rejects_late_calls_on_pipelined_stream f35f613

- test_body_token_rejects_replaced_and_foreign_streams f35f613

### crates/straumr-http-core/tests/upgrade.rs

Touches 4 subject matches fix/bug/repair/correct 0

aae15f1 349c617 521f963 4726a60

### crates/straumr-http/src/session/http1.rs

Touches 15 subject matches fix/bug/repair/correct 0

4507778 84bd618 9e7ebdd 34d4370 ef12192 9811d9e a0ebbae cf75ee1 6485797 89cc544 1b1f195 115f6c3 7508524 349c617 521f963

### crates/straumr-http/src/session/http2.rs

Touches 24 subject matches fix/bug/repair/correct 0

31e3bc0 fbdc9ab 3b19fff 182c337 f8db1f4 9e7ebdd 34d4370 de2c225 04fe23c 4040991 5a05f64 3b25577 673667f cf75ee1 6485797 856a5fe 89cc544 1b1f195 115f6c3 7508524 6a0d8cc 7893a56 349c617 521f963

### crates/straumr-server/src/lib.rs

Touches 47 subject matches fix/bug/repair/correct 2

a755975 ee88718 72fc795 82c2863 4d4edc8 8fd1712 1924484 37ad965 17459db 4715896 83fd261 182c337 9e7ebdd 34d4370 de2c225 065c604 701317a bdaf7b5 0e533a7 eaa344a 2ce0dce 4df1b75 bc0f11d 30b9d10 21c1566 e1bf72e a19d9cc ac120ab 200c4b4 e25f99c 9a87e54 349c617 521f963 2a34830 d563efc bd7a913 f5271a6 f35f613 a0921f1 a590e60 d878684 611397b 39f46f5 fa06eed 37472d4 82f36cf 2336f15

### crates/straumr-server/src/web/body.rs

Touches 17 subject matches fix/bug/repair/correct 0

a755975 4d4edc8 c1dea5f 1924484 17459db 713573c 2e94ad6 bdaf7b5 e88d05a eb2cea4 30b9d10 a19d9cc d9136fc 9a87e54 521f963 2a34830 bd7a913

### crates/straumr-server/src/web/build.rs

Touches 1 subject matches fix/bug/repair/correct 0

0a0496f

### crates/straumr-server/src/web/drive.rs

Touches 58 subject matches fix/bug/repair/correct 3

a755975 6521311 ee88718 3093b8e 8dd7a49 82c2863 c1dea5f 1924484 83fd261 182c337 065c604 c15048b 06589e7 753823e bf9e2be 68de15f 47920ef 2b0c41d 701317a bdaf7b5 26f5981 6b66ade 4087729 a6ea75a b26894e f84ed7b eaa344a 0d25c4d cffe3d5 eb2cea4 30b9d10 21c1566 c41c563 e1bf72e 279100e a19d9cc d9136fc ac120ab 200c4b4 e25f99c 9a87e54 349c617 521f963 2a34830 d563efc bd7a913 f5271a6 c532c7c f35f613 60494f7 ff4fc30 a590e60 d878684 77e90bb 611397b 39f46f5 fa06eed 37472d4

### crates/straumr-server/src/web/h2.rs

Touches 28 subject matches fix/bug/repair/correct 1

80023dd a755975 31e3bc0 6521311 ee88718 92d0ace 82c2863 8fd1712 488b620 17459db c15048b 06589e7 753823e 756baf9 b278a00 621c072 d46e415 ae22468 33e0c4c 4ce9568 cb6ee8b 5a0b81b 04db044 bf9e2be d9b0874 68de15f 2b0c41d 701317a

### crates/straumr-server/src/web/h2/mail.rs

Touches 14 subject matches fix/bug/repair/correct 1

a755975 ee88718 92d0ace 17459db 065c604 06589e7 4f26a56 2e94ad6 5a0b81b 98475b3 b38a89a b1badec 2b0c41d 701317a

### crates/straumr-server/src/web/h2/tests.rs

Touches 23 subject matches fix/bug/repair/correct 1

a755975 31e3bc0 6521311 92d0ace 488b620 06589e7 753823e 756baf9 b278a00 621c072 ae22468 33e0c4c 4ce9568 cb6ee8b 5a0b81b 04db044 bf9e2be 98475b3 d9b0874 b38a89a b1badec 2b0c41d 701317a

### crates/straumr-ws/src/client/verify.rs

Touches 10 subject matches fix/bug/repair/correct 0

0212f85 d71c52b 34d4370 065c604 64ab29b e427c1e af58a17 349c617 4726a60 ea63d18

### crates/straumr-ws/src/server/request.rs

Touches 16 subject matches fix/bug/repair/correct 0

0d34a4c 0212f85 fa87412 83fd261 182c337 f8db1f4 d71c52b 34d4370 de2c225 64ab29b af58a17 9682b60 1033a17 349c617 4726a60 ea63d18

### devtools/fuzz/src/main.rs

Touches 21 subject matches fix/bug/repair/correct 0

9ca92f6 92d0ace 0ddd8a7 7dbfc6b 4a2e9c5 f8db1f4 d71c52b de2c225 065c604 6eadc7f 87f0161 68a4c14 2d62662 d6a595f a0ebbae aabc15e 89cc544 29e1783 a8b3a3e 3c12fbd 3f7aee9

## Search record

### bz search --closed adaptive window

    straumr#143 p4 Can the adaptive window still not grow enough where the connection window is small? [http2,question,unverified]

### bz search --closed HeadBuffer

    (none)

### bz search --closed BodyToken

    (none)

### bz search --closed body token

    (none)

### bz search --closed map_request

    straumr#10 p2 closed straumr-http-core: a CONNECT request with a body is accepted, though RFC 9110 9.3.6 says it has none [http,smuggling]

### bz search --closed field block

    straumr#80 p3 closed HTTP/2 server: one field block that stays incomplete ends every request of the connection [web]
    straumr#71 p2 closed HTTP/2 partial head deadline can cross a silently discarded field block

### bz search --closed partial HTTP/2

    (none)

### bz search --closed receiving_head

    straumr#71 p2 closed HTTP/2 partial head deadline can cross a silently discarded field block

### bz search --closed field_blocks

    straumr#71 p2 closed HTTP/2 partial head deadline can cross a silently discarded field block
    straumr#72 p3 closed straumr-http-core: an idle HTTP/2 connection keeps the header list and Huffman scratch it promises to let go [http]

### bz search --closed set_time

    (none)

### bz search --closed OwnedRequestHead

    straumr#55 p2 closed straumr-server: build in-process requests and read replies without straumr-http-core and futures-lite [api,web]
    straumr#86 p2 closed straumr-server: route and group middleware, composable apps and per-request values, so jaerlogg can leave axum [api,server]

### bz search --closed FrameHeader

    (none)

### bz search --closed 64-bit atomics

    (none)

### bz search --closed partial data

    (none)

### bz search --closed stream idle

    (none)

- briefs/swarm-1226/ledger.md (733 lines) HTTP-077, HTTP-119, HTTP-147, HTTP-164, HTTP-012, HTTP-022, HTTP-024, HTTP-025, HTTP-013, HTTP-153, HTTP-163, HTTP-153, HTTP-163, HTTP-159, HTTP-159, HTTP-153, HTTP-163, HTTP-141, HTTP-141, HTTP-159, HTTP-141, HTTP-004, HTTP-160, HTTP-154, HTTP-133, HTTP-145, HTTP-133, HTTP-145, HTTP-154, HTTP-161, HTTP-110, HTTP-160, HTTP-160, HTTP-109, HTTP-109, HTTP-109, HTTP-161, HTTP-097

- briefs/swarm-1226/account-1.md (120 lines) HTTP-160, HTTP-141, HTTP-109, HTTP-141, HTTP-159, HTTP-160, HTTP-097, HTTP-159, HTTP-160, HTTP-141

- briefs/swarm-1226/account-2.md (80 lines) HTTP-161, HTTP-161, HTTP-162, HTTP-160, HTTP-161, HTTP-162

- briefs/swarm-1226/account-3.md (67 lines) HTTP-163, HTTP-004, HTTP-154, HTTP-133, HTTP-145, HTTP-163, HTTP-161, HTTP-133, HTTP-145, HTTP-154, HTTP-161, HTTP-145, HTTP-154, HTTP-154, HTTP-133, HTTP-145, HTTP-004, HTTP-163, HTTP-004

- briefs/swarm-1226/account-4.md (61 lines) HTTP-013, HTTP-153, HTTP-163

- briefs/swarm-1226/account-5.md (142 lines) HTTP-153, HTTP-163, HTTP-153, HTTP-163, HTTP-153, HTTP-163, HTTP-163

- briefs/swarm-1226/account-6.md (79 lines) HTTP-159, HTTP-159, HTTP-159

## Record and drift

All four are from notes/hunt-http-core.md at a22706d, §§2.3, 5.4, 5.7 and 6.1 respectively, filed b8f9701 in notes/hygiene-http.md. The raw report uses the same mechanisms and proposals. Its §5.7 says field_blocks and FrameHeader. Its §6.1 says aarch64 and riscv64 and names straumr-sftp. Use those spellings. No separate verdict cited. Filing diff against HEAD and log -G Bench show 5d254ba added benchmark annotations (012 driver only, 022 costs only, 024 all client input, 025 N/A). The field count change in the neighbouring table belongs to HTTP-004. The notes introduction requires site comments for declined findings and contract comments where applicable.

## Contracts, callers and settlement

- 012. Core h2/conn/mod.rs Config defaults off, Connection::set_time stores Some(now). Its rustdoc explicitly says "Without it the window stays where it started." The stored sample persists. 521f963 brought the shared configuration, 611397b already has the growth test, a97f78c starts at the smaller window. Client session/http2.rs H2Engine enables it and samples before nonempty feed, web/h2.rs samples via self.now(), devtools/fuzz/src/main.rs sets time on setup. bz #143 open questions growth with a small connection window even with sampling, comment distinguishes loopback from delayed peers. HTTP-012 remains filed. Both adaptive tests in the appendix exercise clocked growth. A feed signature change reaches ordinary fixed-window callers too.
- 022. 4726a60 introduced parse/parts.rs for WS. Client verify reconstructs responses, server request reconstructs requests. Borrowed views reuse storage. The byte ceiling includes serialization and final CRLF, capped at twice HARD_CAP. Both interpret with unlimited body size. Outer whitespace fails direct field insertion. 0a0496f brought raw.rs owned build for web/build.rs in-process requests (#55, also #86 middleware context). Serialization and scanning apply parser budgets and trim OWS. The built_head tests below cover equivalence, injection, parser refusal and budgets. tests/upgrade.rs components_cannot_inject_lines_or_hide_fields (4726a60) explicitly rejects leading space. Accepting trimmed input there conflicts with that test. 521f963 h2/conn/fields.rs map_request takes decoded fields, END_STREAM, extended CONNECT mode and scratch storage. Pseudo ordering and authority precede HTTP interpretation. Limit errors are distinct from malformed input. #10 closed for HTTP/1 CONNECT body framing, zero length allowed, H2 tunnel semantics retained.
- Ledger and account-1 #81 landed 92d0ace, superseding the early ticket proposal. Driver owns oversized answers including date and CORS. ReceivedRequest or OversizedHead in Event::Request, one reset charged at head, no credit for answer, status at least 400. Malformed requests get no HTTP answer. See docs/security.md Request heads and Rapid resets. The associated rustdoc blocker HTTP-160 landed c276dd9 per account-2.
- 024. 3b25577 added session/http2.rs Incoming for per-exchange idle progress. Engine::feed advances exactly the accepted prefix. A complete nine-byte header selects DATA, HEADERS or CONTINUATION. The stream persists between fragments until END_HEADERS or completion of DATA. session.rs h2_partial_data_keeps_only_its_own_exchange_alive covers attribution. Server receiving_head (701317a) can report HEADERS at the type byte before stream identity exists, after polling to empty. field_blocks (009c990) counts even silent completions, used by web/h2.rs heads (5a0b81b). #71 closed after event-based restarts missed discarded blocks. #72 concerns retained scratch. #80 closed by draining after GOAWAY, refusing late requests and allowing existing work to finish under its deadlines. See docs/timeouts-and-errors.md HeadTimeouts::head, idle and The end of an HTTP/2 connection. Server tests web/h2/tests.rs h2_a_late_head_lets_an_open_request_finish and tests/http2.rs a_late_head_ends_no_other_request (06589e7), web/h2/tests.rs h2_a_late_head_leaves_the_last_reply_its_time (ae22468). Core field block tests below pin early visibility and identity. Ledger/account-4 #133 31e3bc0 leaves HTTP-013 retirement diagnostics open.
- 025. f35f613 covers server stream identity, 214ccb1 client uploads. body.rs BodyToken::issue has checked non-recycling increments, relaxed AtomicU64 with target_has_atomic 64, otherwise straumr_base::Lock. client.rs write_request issues for waiting continue and streaming, server.rs plan_response for BodyPlan::Stream. http/session/http1.rs and server web/drive.rs carry tokens through writes and end. Reset and completion invalidate copies. error.rs includes BodyTokenExhausted in error inventory. The tests below exercise stale and foreign tokens and terminal phases. Exhaustion and target coverage claims come from the hunt. HTTP-026 shares the order theme.

## L1. Field ceiling changed after filing

At b8f9701 HTTP-004 recorded no field ceiling. 0212f85 added MAX_FIELDS in parts.rs. Account-3 and ledger record HTTP-133 closed and HTTP-145/154 declined as proposed. Opening budgets belong to AcceptPolicy and ClientHandshake, shared across response heads, local limits are local failures. a74eea2 updated HTTP-004 to 65,536, leaving the contrary sentence in HTTP-022. This affects the comparison independently of whitespace.

## Procedure and coverage

docs/lints.md and the workspace gate cover lint policy. 458edfa added documentation link checks. The item names HTTP body/send, WS handshake, HTTP compression and server reply instruments. No executions here. Direct terminology search in docs, reference and notes (adaptive window, adaptive_window, body token, HeadBuffer, OwnedRequestHead, receiving_head, field_blocks, target_has_atomic, map_request) returned notes/hygiene-http.md and notes/todo.md only. Broader deadline and head hits above.

## Checklist

- Incomplete bz. Search transcript above covers titles, bodies and comments. Full linked threads including #69 and secondary hits remain unread.
- Incomplete provenance. git show a22706d:notes/hunt-http-core.md context search covered main passages only.
- Incomplete drift. git diff -U0 b8f9701 HEAD and bench log filtered by expression, individual intermediate rewrites not all compared.
- Incomplete procedure. Gate history identified, lint and target configuration full reads outstanding.
- Incomplete decisions. rg terms and git grep HeadTimeout and Request heads above, full contract and ledger reads outstanding. Accountant files scanned for IDs and terms only.
- Incomplete history. git log --name-only and -G origins above. Range histories across moves and classification of all later edits outstanding.
- Incomplete churn. Current-path message counts above omit earlier names and indirect files.
- Incomplete implementations. git grep and git show excerpts above. Full source reads and indirect feed callers outstanding.
- Incomplete tests. git log -S and -G names above. Indirect driver, WS and mapping coverage remains uncatalogued.
- Incomplete neighbours. rg notes and ledger above, wider shared-site sweep outstanding.
- Incomplete settled work. git log -G notes since filing and #71/#80 above. Earlier removed entries and other spellings outstanding.
- Done lateral count 1 from git log -G MAX_FIELDS and account-3.
