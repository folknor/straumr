# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong.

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

Paths are relative to the crate's `src/` unless they name the crate.

---

## TLS

## STR-740 - A TLS 1.2 client sends certificates whose own signatures the server did not list

RFC 5246 section 7.4.4 has every certificate of a client signed with an algorithm from
the list in the `CertificateRequest`, which is also the list for the client's own
signature. `suitable_client_cert_scheme` in `straumr-tls/src/tls/conn/client12.rs` looks at
the key and the certificate type only. Our server has the other half: its list is what
the policy permits in handshakes, so by default it leaves out RSA PKCS#1 with SHA-512,
which it accepts on certificates. If it listed that as well, a client could sign with it and be
refused. TLS 1.3 has a list for each. Not changed on purpose for now: declining to send
the certificate turns handshakes that work into failures, such as those with a
self-signed client certificate or with a server that lists handshake algorithms only,
and the server judges the chain anyway. Move: decide it with the policies of W4 in the
post-quantum plan, which know both uses.

## STR-741 - A version can be offered that no authentication can complete

`Config::client_versions` in `straumr-tls/src/tls/config.rs` turns a version off if the
signature policy permits no scheme in it. It does not look further: a TLS 1.2 client
whose policy permits P-521 alone offers a scheme, but no server can use it, since the
groups cannot name that curve. The same goes for a policy of ECDSA with suites of RSA.
Such a handshake fails, and nothing wrong is accepted or sent. Move: W4 of the
post-quantum plan resolves key, algorithm, use and version together. From reading.

## STR-742 - A client with a pin and a distrusted CA still asks for OCSP responses

`RootCertStore::has_issuer` in `straumr-tls/src/tls/pki/store.rs` is a flag set when an
anchor that can issue is added, and distrust does not change it. With a pinned CA-issued
leaf and no CA but a distrusted one, the client asks, and a server that staples is
refused with `NoIssuer`. Fails safely. Move: work it out from the anchors with
`anchor_cert_distrusted` and `check_distrust_spki`, stopping at the first that counts. From a
review, not run.

## STR-743 - Signature offers know nothing of the key floors, nor of the version they were made for

Two faults of the offers, both safe, from a review and not run. `SignaturePolicy::schemes` in
`straumr-tls/src/signature_registry/mod.rs` asks `permits_some`, which leaves out
`min_ec_bits` and `min_rsa_bits`: P-256 alone with a floor of 384 bits is offered, and no key
can satisfy it. Move: a pair counts only if its curve meets the floor, and RSA only if the
floor is within `MAX_RSA_BITS`. The check of a TLS 1.3 server's `CertificateVerify` in
`tls/conn/client.rs` holds the scheme against the offer for TLS 1.3 alone, although a hello
for both versions may have listed it for TLS 1.2. With P-384 permitted with SHA-256 and
SHA-384, a server that signs 0x0403 gets `IllegalParameter` and not `DisallowedSignature`.
Move: hold it against what was offered.

## STR-744 - What the key update tests and comments leave open

From a review of the code after RFC 9846 section 4.7.3, not run. The product code behaves as
meant except for the first point.

- With all 2^48-1 updates sent, `before_application_record` in
  `straumr-tls/src/tls/conn/record13.rs` still tries to rekey at the soft limit and fails.
  A write of several records then stops half way, with its first records queued. Move: rekey
  only while an update is left. No connection gets there in practice.
- `ask` in `stream/tests.rs` uses `request_key_update`, which asks only once while nothing
  comes back. So the two tests of blocked output do not show that repeated requests add no
  output, on which the removal of the drivers' 64 KiB limit rests. The engine's test
  `a_silent_endpoint_answers_once_and_again_before_its_data` does show it. Move: a test hook
  on `Connection` that sends the request regardless.
- `a_request_waits_for_the_one_before_it` would pass if every call asked, since the silent
  server answers once anyway. Move: a server that sends data after each update, whose
  answers the client does not read.
- `an_answer_does_not_wait_for_the_next_poll` does not look at the data it gets, and
  `a_client_with_nothing_but_pins_asks_for_no_responses` tries the unasked staple in TLS 1.3 only.
- `HANDSHAKE.md`, `tls/limits.rs` and `receive_key_update` count one answer for each application
  record sent. It is one more, for the first request. The comment on `receive_key_update` also
  still says that each request costs a record.

## STR-710 - P-384 has no precomputed table for its base point, and most clients pay for it

A client that offers TLS 1.3 with the default groups shares a P-384 key in its first hello,
even if the server then takes the hybrid or TLS 1.2.
`mul_generator` in `straumr-tls/src/ec/weierstrass.rs` is the general constant-time
multiplication, which builds its table of 16 points anew each time, while P-256 has a precomputed table (`ec/p256_gtable.rs`) and
X25519 one of its own. On a Ryzen 9 9950X3D2 that share takes about 220 of the 240 us of a
first ClientHello (`brokkr bench tls-key-exchange`); it is probably several times as much on
Sandy Bridge, where nobody has measured it. A server that settles on P-384 pays it as well,
and so does every P-384 signature. Move: a fixed-base table for P-384, read by a masked scan
of whole rows as the one for P-256 is, which saves all the doublings. P-521 could share the
code. The general multiplication of the peer's point stays as it is.

## Proxy

## STR-401 - An inline PAC script of macOS is not read

System Configuration can hold the text of a script (`ProxyAutoConfigJavaScript`)
in place of its location. `straumr-proxy/src/system/macos.rs` reads the location
only, so such a machine gets `PacSource::Unreadable` and every lookup fails. That
is safe but useless. Move: read the text and run it with
`CFNetworkExecuteProxyAutoConfigurationScript`. The output of `scutil --proxy` is
split into lines here, which a script does not survive, so the settings would
have to come from `CFNetworkCopySystemProxySettings`. From reading, not run.
