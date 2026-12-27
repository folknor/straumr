# Hygiene findings: checks, benches, fuzzers and releases

Everything whose fix lands in what builds, checks, measures, fuzzes and
releases the crates.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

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

## TOOL-046 - No bench has a client that cancels against the server

*Paths relative to the repository.*

`http-cancel` measures the straumr client against an origin, and the load generator in
`devtools/bench/src/server/load/h2.rs` only reads `RST_STREAM`, it never cancels a request. So nothing measures what
a straumr server spends on cancelled requests, on the requests that it refuses beyond its places, or on the
connections that follow once a connection's reset credit is used up (`Event::ResetsSpent`).

Move: a load generator that resets a share of its streams before the response, and a server bench over it.

Bench: NONE - that bench is what is missing.

## TOOL-033 - Nothing measures the arithmetic of P-256

*From `tls-pubkey` and `tooling`; paths relative to the repository.*

The timing tests of the cryptography are gone, since `brokkr bench` replaced them. Two of them measured what no bench
does: the field and the group operations of P-256. ECDSA, ECDH and RSA signing have benches of their own now,
`signature` and `key-agreement`. If somebody works on that code, `devtools/bench/src/crypto.rs` is the place for one.

Bench: PARTLY - `brokkr bench signature --key ecdsa-p256 --op sign,verify,keygen` (kv.us_per_op) and `brokkr bench key-agreement --group p256` (wall): whole operations. A single field or group operation is not measured by itself.

## TOOL-048 - `proxy-pac` asks for `load_us` and does not show it

The instrument in `devtools/bench/src/proxy/pac.rs` prints `load_us`, the time until a script can be
asked, and `benches/proxy/proxy-pac.lua` fails when it is missing. But the list of fields that the bench
puts out has only `first_load_us`, so the figure that its own comment explains is not in the result.

Move: add `load_us` to the list.

Bench: N/A

## TOOL-049 - Fuzz the readers of keys, requests, certificates, CRLs, OCSP responses and SCTs since cc06230e

A run for the user to start; agents do not. cc06230e changed parsers of `straumr-crypto` and `straumr-tls`, and only
the seeds and saved inputs have been replayed against them. A value of an unknown type can now have a tag number of 31
or more in PKCS#8 and CSR attributes, in the values of a name and in unknown policy qualifiers. An OCSP response has
the name of its responder and its list of certificates read more strictly, and an unknown hash in a row more
leniently. PSS and PBES2 parameters are judged after the algorithm is known.

2c2ba4f0 changed the reader of PKCS#8 after that: a version 2 private key without its public key is now read, whatever
its type. `private_keys` and `pbes2` in the command reach it; their seeds are all version 1.

60b8eb71 changed how `Identity::new` reads a chain: one strict reading of each certificate, from which the leaf's key,
usage and match with the private key are now taken. What is refused is meant to be as before. The `mldsa_der` target
reaches it with certificates it has mutated, and checks that an accepted leaf is for its key; only the seeds and saved
inputs have been replayed against it. `x509`, `crl` and `ocsp` run no changed parser for this commit.

1935ce0e rewrote the refusals of the readers of certificates, requests, CRLs, OCSP responses and lists of SCTs from
one unit error to a rule each. The grammar and the order of the checks are meant to be as before. What a run would add
to the tests and the replayed seeds is a panic in a conversion that cannot fail only by argument (the digits of a time,
the unused bits of a keyUsage, the ones of a mask) or in the `unreachable!` of `check_unread_name` in
`x509/cert/parse.rs`.

ae51d953 gave Base64 and PEM decoding in `straumr-crypto/src/der/pem.rs` a plain and a secret entry over one decoder and
one search for the boundaries, and added `mldsa::PrivateKey::from_pkcs8_pem`. `pem`, `private_keys` and `pbes2` reach
them, and `private_keys` now calls the new reader and reads back the PEM that `AnyPrivateKey` writes.

5f1f3b20 replaced the scanners for PEM blocks with one, `der::pem_blocks` (`straumr-crypto/src/der/pem/blocks.rs`).
`pem` compares it with `pem_decode` on a text that the latter accepts, and `private_keys` and `x509` call
`AnyPrivateKey::from_pem` and `RootCertStore::add_all_pem`. That the scanner takes time in proportion to the text, and
never slices inside a character, rests on reading and on one test. What a run could find: such a panic, a sound block
that lacks one of its boundaries, or a text that takes far longer than its length accounts for. The same commit changed
what reads PEM for `jose` and for `CrlStore::add_pem`, which `private_keys` and `crl` reach.

5903e4b3 changed `parse_certificate_policies` in `crates/straumr-tls/src/x509/cert/parse.rs`: an unknown qualifier in a
critical extension is no longer refused at once but framed and read past, so bytes reach the reader behind it that did
not before, and strict decoding accepts more certificates. `x509` has `Certificate::parse_der` and the comparison of it
with inspection.

a8c5f54a gave the rules of RSASSA-PSS parameters and of X25519 keys errors of their own (`keys/pss.rs` and
`keys/public.rs` of straumr-crypto). What is refused, and in which order, is meant to be as before. `keys`,
`private_keys` and `x509` reach them.

80782dea rewrote how the `AlgorithmIdentifier` of a signature and the key become the algorithm that verifies it
(`resolve` in `straumr-tls/src/signature_registry/resolve.rs`), with what is accepted meant to be as before. `x509`
reaches it where it verifies the signatures of certificates, requests, CRLs and OCSP responses.

The work that put the checks of EC numbers into their types decodes the scalar of a private key and the two numbers of an
ECDSA signature with new code: `read` in `crates/straumr-crypto/src/ec/values.rs`, over `Uint::read_be_bytes`
(`bignum/uint.rs`). It takes octets of any number, folds what does not fit into the verdict and decodes the rest in
place. SEC 1 points are read there too (`Affine::from_sec1`), with the checks they had. What is accepted and how it is
refused are meant to be unchanged. `keys`, `private_keys`, `pbes2` and `x509` reach it, and the peer's point in a
handshake is reached by the two `p384_mlkem1024` share targets (TOOL-052 has their command). What a run could add is a
panic on an odd length, or a verdict that differs.

2048f24c made the strict reader of certificates accept a critical `subjectAltName` with an `otherName`, `x400Address`,
`ediPartyName` or `registeredID`, which it refused, and gave the reader of SCT lists (`x509/sct.rs`) a cursor of its
own. What is refused of an SCT list, and in which order, is meant to be as before. `x509` and `sct` reach them, and
`x509` has a seed with a critical name of each of those forms. That path validation refuses such a certificate is
checked by the target `path` (TOOL-057).

f51331c0 gave the reader of private keys two errors in place of `PrivateKeyError::Malformed`
(`keys/private.rs` of straumr-crypto), with what is accepted meant to be as before. `private_keys` reaches it.

The work on Base64 and the calendar moved both into `straumr-base` (`base64.rs`, `calendar.rs`). The Base64 reader came
from `straumr-crypto/src/der/pem.rs`, where whitespace is now taken out before it, and the days of X.509 times
(`straumr-tls/src/x509/time.rs`) come from the calendar, which also refuses the dates that do not exist. Unit tests
compare the reader with the crate `base64` over all short texts and walk the calendar day by day. `pem` and
`private_keys` reach the reader, and `x509`, `crl` and `ocsp` the times.

From `devtools/fuzz`: `python3 run_all.py 10 - der pem keys private_keys pbes2 x509 csr crl ocsp sct mldsa_der`

Bench: N/A

## TOOL-050 - Fuzz the WebSocket `url` target since its two oracles changed

A run for the user to start; agents do not. de145175 changed both checks of the `url` target in `devtools/fuzz-ws`, and
only the seeds and saved inputs have been replayed against them. `drivers::refused` is a new oracle for names that are
refused for the connector (`UrlError::Connector`); that check had not run since 085ec43, because `WsUrl::parse` refuses
such names before the target got that far. `drivers::route` now fails on any URL error from dialing what `WsUrl::parse`
accepted, so a mutated authority that parses and then fails to dial is a finding. The same commit changed what
`WsUrl::parse` takes for a scheme, which decides between its two scheme errors.

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 url`

Bench: N/A

## TOOL-053 - Fuzz the drivers of the WebSocket since bce234e9

A run for the user to start; agents do not. bce234e9 changed the blocking and the asynchronous driver of `straumr-ws`,
how they keep their timers and what a failed send wakes, and only the seeds and saved inputs have been replayed
against them. The commit that let `tls::Stream` of `straumr-server` take part in those timers then changed in `ending.rs`,
for both drivers, which failures count once both Closes are through. The targets `blocking_driver` and `async_driver` of
`devtools/fuzz-ws` run them.

4f5a59dc changed the blocking waits of these drivers again (`Waits::until`, `Until::bar`) and what an interrupted call
does, which the same two targets reach. It also gave the asynchronous driver of `straumr-tls` and the session pump of
`straumr-http` new control flow for interrupted calls: how often a call is made again in one poll, and what a read
concludes after that. No target gives those two a transport that is interrupted, so only the tests cover them. A target
for them needs `Interrupted` among the answers of the scripted transport of an asynchronous `TlsStream`, and has to be
written before there is anything to run. The one for the TLS stream is TOOL-060.

6673aff8 rewrote the same two once more: the drivers ask a stream through `straumr_time::ask`, a read that was put off is
told apart from an empty one, and the pump judges and uploads after so many steps counted across polls. Such a target
needs a transport that puts a read off among its answers too.

1d4929b9 changed how the asynchronous WebSocket driver judges a read that gave `Pending` (`watch_read` in `tokio.rs`):
it goes through `straumr_time::ask` now. `async_driver` reaches it with a transport that wakes within the call. The same
commit gave the reads of an opening (`opening.rs`) and the blocking stream of `dial` searches that go on past yields and
interruptions up to a limit. The one opening that a target runs over a transport, with the stream of `dial` below it
(`dialled` in `devtools/fuzz-ws/src/drivers.rs`), is answered at once, in whole and well, so only the tests cover what
those two searches do.

The work that has a WebSocket wait after a failed write for the peer's last words changed what both drivers and the
opening do with what a peer sends (`Driver::lost` and `unanswered` in `ending.rs`; `receive`, `drive_client` and
`refuse` in `opening.rs`; `take_in` in `blocking.rs`; `poll_fill` in `tokio.rs`): behind the failure they go on to read
and parse for up to a second, without the times that judge a peer. `blocking_driver` and `async_driver` reach none of
it, since their transport never fails a call for good and their blocking WebSocket is not one `with_bounded_reads`. A
target needs a write and a flush that fail for good, a loss of output said beside a read (`straumr_time::say_loss`, and
`news_of_loss` for the blocking driver), a clock that moves, and openings of a client whose answer comes from the input.
It should demand: every call ends, what came before the Close is delivered however it is cut, and the error of the
failed write is told unless a refusal or an alert of the peer explains it. It has to be written before there is anything
to run.

The work that has the client wait after a failed write for the answer that says why changed the pump once more
(`die`, `judge`, `room` and `flush` in `crates/straumr-http/src/session.rs`): a time for the final head, which the
answer renews once it has begun and which stands still while the caller does not read. No target runs the pump. Such a
target needs, beside the interrupted and put-off reads above, a write and a flush that fail, a loss of output said
beside a read (`straumr_time::say_loss`, which the pump takes for a failed write), an answer that comes after that, and
a clock that moves. It has to be written before there is anything to run.

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 blocking_driver async_driver`

Bench: N/A

## TOOL-052 - Fuzz the reading of TLS handshake messages since ef450a93

A run for the user to start; agents do not. ef450a93 changed `parse_server_name` in
`crates/straumr-tls/src/tls/codec/extension.rs`, and only the seeds and saved inputs have been replayed against it. It
reads the whole list now: an empty host name or a cut entry is a decode error, and a name type that comes again is
`illegal_parameter`. The `client_hello` target of `devtools/fuzz` reaches it through `peek_client_hello`. That target's
one seed is the RFC 8448 hello, and it checks that a complete hello stays complete and that no prefix of it is an
error, not what name was read.

The commit also changed how a client that offers TLS 1.2 and 1.3 judges an alert before the server has chosen
(`InboundAlertPolicy::Unversioned`, set by `ConnectionCore::new_client` in `tls/conn/record13.rs`). The targets
`tls13_client` and `tls12_client` reach that, each with a seed for it (TOOL-059 has their command). `client_hello`
reaches the same rule where a server applies it to alerts ahead of the hello, which did not change in what it accepts.

de7bce45 rewrote the checks of the limits on what a peer sends. Three of them are on the way of the peeker, and the
target reaches them: the length of a ClientHello, the number of extensions in a list (`parse_extensions` in
`tls/codec/handshake.rs`) and the number of messages ahead of a hello (`ReceiveBudget` in `tls/conn/records.rs`). What
is accepted, what is refused first and the alert are meant to be as before. The limits that only a connection has are
for the targets of TOOL-059: the lengths of the other handshake messages, the bytes kept while the version is undecided
(`ClientSelector` in `tls/connection/select.rs`) and the cookie of a HelloRetryRequest (`tls/conn/client.rs`).

The work that made the limit of the Certificate message a setting moved the check of the length of a ClientHello from
`handshake_len`, which is gone, into `HandshakeReassembly::push_client_hello` (`tls/conn/records.rs`), with what is
accepted and the alert meant to be as before. `client_hello` reaches it.

99b8f40b then replaced the cursor under every TLS message (`tls/codec/mod.rs`): each read is told what it reads, and
an error names the rule. It rewrote the refusals of the message codecs and of both engines with it; what is refused,
what is refused first and the alerts are meant to be as before. `client_hello` reaches the hello. The two
`p384_mlkem1024` targets run whole handshakes but mutate only the key share, and `sct` reaches the separate
cursor of the list of SCTs in `x509/sct.rs`. The targets of TOOL-059 give a client and a server bytes of their own
choosing for the other messages.

The work that put secrets and codepoints into types changed the codecs again: identifiers are made from what is read
through `from_wire` (`tls/codec/primitives.rs`), and the length prefixes are written without a conversion that could
fail (`tls/codec/mod.rs`). What is accepted and what is sent are meant to be as before. `client_hello` reaches the
reading of the hello, and the two `p384_mlkem1024` targets write every message of a handshake.

From `devtools/fuzz`: `python3 run_all.py 10 - client_hello p384_mlkem1024_client_share p384_mlkem1024_server_share sct`

Bench: N/A

## TOOL-054 - Fuzz the frames of HTTP/2, and the heads made from parts or changed, since ef8f5ccc

A run for the user to start; agents do not. Only the seeds and saved inputs have been replayed against what ef8f5ccc
changed.

`poll` and `poll_at` of `crates/straumr-http-core/src/h2/conn/mod.rs` are one function now, and both `h2_client` and
`h2_server` of `devtools/fuzz` read frames through it. `h2_client` got a clock that moves, a small stream window, the
answer to our PING among its words and a seed whose window grows, so it can reach the growth of a window, which it never
could.

`HeadBuffer` is gone: a head made from parts is written out and read by the scanner of the wire (`parse/parts.rs`).
339b7275 added `OwnedRequestHead::set_headers` (`raw.rs`), which changes the fields of a head and reads it again.
`built_head` and `changed_head` (`devtools/fuzz/src/heads.rs`) are the targets for these. The first builds a request and
a response from any parts under any small limits. The second changes the fields and the path of one head again and again.
Both compare with the parser and with the reference of the tests of straumr-http-core. They have had only short runs in
debug mode, which are no pass.

The work that made the fields of a message the only record of its upgrade also put all events of an HTTP/2 step into one
queue (`h2/conn/mod.rs`), `ResetsSpent` among them. `h2_client` and `h2_server` reach it. What to look for: an event of a
step that comes after one that its frame queued, or that is lost.

From `devtools/fuzz`: `python3 run_all.py 10 - built_head changed_head h2_client h2_server`

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 handshake_key`

Bench: N/A

## TOOL-055 - Fuzz the limits of HTTP heads and field lists since d48b5f2f

A run for the user to start; agents do not. d48b5f2f changed how the limits of `straumr-http-core` are made, checked and
told, and only the seeds and saved inputs have been replayed against it. `UpgradeHeadScan` starts over with a shorter
buffer and takes any budget as it is; one budget over a whole head now holds for responses too; the number of fields is
judged in another order against the slots of the caller of `parse_request_head`; and trailers of HTTP/2 are held to the
limits of HTTP/1.1 by another path. The proxy's reading of an answer to `CONNECT` (`handshake/connect.rs`) and the
judging of a head's errors in `straumr-ws/src/head.rs` changed with it.

`upgrade_scan` (`devtools/fuzz/src/heads.rs`) gives one `UpgradeHeadScan` buffers that grow, shrink and are replaced, with
any budget, as requests and as responses, and compares it with a model of its documentation and with a new scanner. It
has had only short runs in debug mode, which are no pass.

71ea23e3 changed what the HPACK decoder keeps of a field that its list has no room for (`h2/hpack/`): a Huffman-coded
name up to ten bytes in place of seven, and the lengths of a lost `:authority` and `:protocol` beside that of a `:path`,
from which the server picks 414 or 431. `hpack` and `h2_server` reach it. What to look for: a table out of step after a
list that is over its budget, scratch space that grows over its bound, and an oversized request with another status.

1d4929b9 changed how the WebSocket client holds a response head: `Refusal` sizes its storage for the values from the
head (`head.rs`), which `client_head` reaches, and the buffer of `ClientOpening` grows by its own rule and is wiped
(`client/opening.rs`), which no target reaches.

The check of a WebSocket opening key (`is_opening_key` in `straumr-ws/src/keys.rs`) goes through the Base64 reader of
`straumr-base` now, in place of rules of its own, with what is accepted meant to be as before. `server_head` and
`handshake_key` reach it.

From `devtools/fuzz`:
`python3 run_all.py 10 - upgrade_scan field_section obs_fold reference_diff chunk_line http1_server http1_client h2_client h2_server hpack proxy_reply`

From `devtools/fuzz-ws`: `python3 run_all.py 60 1 server_head client_head handshake_key`

Bench: N/A

## TOOL-056 - Run the fuzz targets for dates, proxy challenges, Basic credentials and `Accept-Encoding`

`http_date`, `proxy_challenge`, `basic` and `accept_encoding` in `devtools/fuzz` hold these readers to a second reading of
the same text. They have had runs of 20 seconds in debug mode only, which are not in the log. The long run is left, for the
user to start.

From `devtools/fuzz`: `python3 run_all.py 10 - http_date proxy_challenge basic accept_encoding`

Bench: N/A

## TOOL-057 - Fuzz path validation over changed certificates

A run for the user to start; agents do not. The target `path` of `devtools/fuzz` is there (`src/path.rs`) and has only
had short runs in debug mode. It changes the certificates of a chain, with policies, mappings, their limits and name
constraints among their extensions, signs them again, and gives the chain to `CertificatePolicy::verify_server_path`.
It compares the verdict in both directions with a second judgement written from RFC 5280 (`src/path/reference.rs`): a
chain that is accepted without a path that holds is a finding, and so is one that is refused although a path holds. A
short input can also stand for a path of up to eleven certificates, to find work that multiplies from one certificate
to the next.

3706d654, which rewrote how certificate policies are processed (`crates/straumr-tls/src/tls/pki/policy.rs`), has not had
a long run.

From `devtools/fuzz`: `python3 run_all.py 100 - path`

Bench: N/A

## TOOL-059 - The fuzz targets of the four TLS handshakes have yet to have their long run

*Paths relative to `devtools/fuzz`.*

The targets `tls13_client`, `tls13_server`, `tls12_client` and `tls12_server` (`src/tls_handshake.rs`,
`src/tls_handshake/`, `src/tls_wire.rs`) give one engine each the messages of a peer that departs from the protocol.
They have only had runs of 20 seconds or less in debug mode, which are no pass. What is left is the run for the user to
start, from `devtools/fuzz`:

    python3 run_all.py 100 - tls13_client tls13_server tls12_client tls12_server

They do not reach what no configuration of theirs has: RSA and ML-DSA certificates, the hybrid groups, stapled OCSP
answers, and KeyUpdates and data that the subject itself starts. The secrets come from the key log, so a schedule that
is wrong and consistent with itself is for the vectors and the OpenSSL peers.

Bench: N/A

## TOOL-060 - The fuzz target of the TLS stream has yet to have its long run

*Paths relative to the repository.*

A run for the user to start; agents do not. The target `tls_stream` (`devtools/fuzz/src/tls_stream.rs`) runs a `TlsStream`
of `crates/straumr-tls`, blocking, over Tokio and over futures-io, in TLS 1.2 and 1.3 and as client and server. The
transport is scripted, with a live peer behind it. It has had nothing but runs of 20 seconds in debug mode. Of 25 faults that were put into
the stream on purpose it found 24, before the last changes to how it judges.

It does not reach:

- TLS over TLS;
- the wait for a signer, and verifiers that block, which go by the real clock and by threads;
- the limit on bytes without data, for which an input is too short;
- what a blocking handshake does about a refusal, unless the input asks for that: otherwise the transport of the target
  makes the call again itself.

It accepts one difference by how the peer is cut: if something is wrong behind the last flight of the peer and comes in the same
read, the handshake fails, and data between the two is not given.

From `devtools/fuzz`: `python3 run_all.py 100 - tls_stream`

Bench: N/A

## TOOL-062 - The fuzz target of a connection of straumr-server has yet to have its long run

*Paths relative to the repository.*

The target `server_connection` of `devtools/fuzz` (`src/server.rs` and `src/server/`) runs `serve_connection` of the
Tokio driver over a scripted wire, with HTTP/1.1 and HTTP/2. It has only had runs of 20 seconds or less in debug mode,
which are no pass. What is left is the run for the user to start, from `devtools/fuzz`:

    python3 run_all.py 100 - server_connection

It does not reach four things, each of which only tests cover: that a connection loses its place to another peer, the
tasks that a listener gives the requests of HTTP/2, `connection_timeout`, and the branches of `Conn::read` and
`Conn::write` in `crates/straumr-server/src/web/h2.rs` for an operation that was interrupted, which the driver never
passes on to them.

Bench: N/A

## TOOL-066 - Fuzz the client's decoding of a compressed body

*Paths relative to the repository.*

A run for the user to start; agents do not. The target `bodies` of `devtools/fuzz` is there (`src/bodies.rs`) and has
only had short runs in debug mode, which are no pass. A `Client` gets a `gzip`, `br` or `zstd` body over a scripted
connection, whole and cut up, and the result is compared with a second reading by an own inflater
(`src/bodies/inflate.rs`), mbrotli and ruzstd. The input is kept in `artifacts/bodies` if the two disagree. The RFC of
the coding then says which one is wrong.

Two departures from the formats are decided, and the target knows them:

- The client refuses a DEFLATE block that describes 31 or 32 distance codes, as zlib does. RFC 1951 (3.2.7) allows it.
- `mzstd` takes literals whose Huffman streams do not end where RFC 8878 (4.2.2) has them end, as the C decoder of the
  zstd project does. The target compares nothing from such a block on, and says at the end of a run how often that was,
  as "not compared".

From `devtools/fuzz`: `python3 run_all.py 100 - bodies`

Bench: N/A

## TOOL-067 - The WebSocket tests of a late answer can pass without one having come late

*Paths relative to the repository. From reading, not run.*

In `crates/straumr-ws/tests/last_answers.rs` the peer's thread (`say`) sleeps a fixed time from its own start, not from
the write that fails, before it says anything. If the thread of the test is not scheduled for that long, the answer is
there before the write fails, and the case passes without having shown that a late one is heard. The test cannot fail
through this.

Move: release the peer after the failure, as `crates/straumr-server/tests/last_answers.rs` does, in the cases that write
first. A failure that is found in a read or in the opening needs a stream that tells of its first failed write.

Bench: N/A
