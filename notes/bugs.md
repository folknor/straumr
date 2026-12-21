# Bugs from the design hunt

Defects the design hunters turned up on the way. Each entry is a hunter's
reading of the code, not a verified fact: it may be wrong. Where the defect is
the visible end of a scattered decision, the whole account of that decision
lives here rather than in `consolidations.md`.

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

## BUG-005 - Share PKCS#8 dispatch with the algorithm decoders

`x509/privkey.rs` still reparses the version and algorithm OID before
calling a per-key DER parser. After decryption, parse the borrowed
`der::pkcs8::PrivateKeyInfo` once and pass it to each algorithm's inner
decoder. Preserve the password and unsupported-algorithm diagnostics,
algorithm parameter checks and matching of any embedded public key.

## BUG-013 - Share outgoing field roles and keep proxy credentials off origin requests

- `straumr-ws/src/grammar.rs` allows `Proxy-Authorization` on an opening
  request. The dialer checks it separately, leaving blocking and Tokio
  `connect_with` able to send credentials to the origin. Reject it at
  handshake admission along with the remaining hop-by-hop names
  (`keep-alive`, `te`, `trailer`, `proxy-connection`).
- `straumr-http-core/src/fields.rs` allows `te` on requests, but the
  serializer never writes `Connection: te` as RFC 9110 section 7.6.1
  requires. The high-level client refuses `te`.
- The HTTP/2 engine silently drops connection-specific fields in
  `send_request` and `send_head`, and `host` on requests. Reject illegal
  caller fields before writing. Keep the content-length cross-check.
- Move field roles to http-core so request, response, forwarding, HTTP/2,
  WebSocket and CONNECT policies can share classification. Include framing,
  hop-by-hop, routing, expectation, proxy credential, credential and trailer
  restrictions. Preserve the HTTP client's typed `ReservedHeader` source
  on `ErrorKind::Invalid`. CONNECT must reserve Host, Expect and all
  HTTP/1 managed fields while allowing a single proxy credential.

## BUG-016 - Share the loopback classifier between HTTP and proxy

`straumr-http` uses `socket::loopback_name` for admission and local resolution
and canonicalises IPs in `RequestPolicy::route`. The proxy uses its own
`host::loopback` for bypass and login policy. Share one typed classification
of canonical loopback IP literals and localhost names across the crates.
HTTP and bypass accept both. The loopback exception in `LoginPolicy::allows`
must stay limited to literals.

## BUG-023 - Share the content-coding vocabulary and client decode policy

Move `straumr-server/src/web/coding.rs`'s `ContentCoding` vocabulary to
`straumr-http-core` and use it in `straumr-http/src/decode.rs`. Derive the
advertised encodings and decoder selection from one set, keeping the
`x-gzip` alias and passing through unknown or stacked encodings.

Compute one client decode plan for advertising, following redirects,
decoding complete representations and handling range or resume requests.
The decisions are split across the client, request builder and resume path.
Keep HEAD and incomplete representations out of automatic decoding.



## BUG-400 - The wipe test reads uninitialized allocation bytes

In `straumr-http-core/tests/wipe_growth.rs`, the inspecting global
allocator builds a byte slice covering the entire layout of every block
freed while a marker is armed. The layout can include uninitialized spare
capacity and padding. A live allocation alone does not make those bytes
valid to read as `u8`. An unrelated vector reusing a freed fixture block
can even expose the fixture's marker in its spare capacity. Preallocating
the wire fixture avoids that particular false positive.

Instrument the byte buffers under test at release so the probe inspects
only ranges known to be initialized. Keep coverage of growth, owned head
spare capacity containing a previous message, and the unwiped controls.
Avoid publishing the marker pointer and length separately to concurrent
deallocations, which can otherwise observe different generations.

## BUG-396 - An unrelated distrust entry changes the answer for malformed DER

In `straumr-tls/src/tls/pki/store.rs`, `RootCertStore::is_distrusted`
documents that unparseable certificates report false. For `[0x30, 0]`
the envelope parses but SPKI extraction fails. An empty distrust list
returns false, while adding any unrelated fingerprint makes the query
return true. An invalid envelope still returns false. Path verification
separately rejects malformed certificates.

Give the public query one consistent outcome for parse errors. Test both
malformed inputs with empty and unrelated distrust lists, and retain the
fingerprint and SPKI checks for valid certificates.
