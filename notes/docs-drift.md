# Stale and misplaced code documentation from the design hunt

Doc comments and code comments that the design hunters found stating something
the code does not do, naming code that does not exist, or attached to the wrong
item. These are hunter readings and may be wrong. Per the house rule, reword a
stale claim to what the code does, so the drifting specific is no longer
hard-coded, rather than updating it to today's value. Where a misleading doc is
the visible end of a defect, the account lives in `bugs.md` instead (the
`rsa_bits` "agrees with verify" promise, for example).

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

## DOC-001 - Symmetric-crypto docs name primitives and modules that do not exist

Reported by the tls-crypto-sym hunter.

- `cipher/mod.rs:172-173` names `ChaCha20::apply_keystream_djb` and
  `Salsa20::apply_keystream`. There is no `Salsa20` in the crate.
- `cipher/mod.rs:30,143` and `AeadError` mention AES-CCM and GCM-SIV, neither
  of which exists. They also mention `try_seal`/`try_open`, which do not exist
  either.
- `hash/block.rs:1-8` claims an MD4/MD5/RIPEMD family that the crate does not
  have, since only SHA-1 uses `MdState`. The proxy hunter read the same doc as a
  promise and found the proxy carrying its own MD4/MD5 instead (see
  `structural.md`).
- `hash/sha256.rs:90` says the state is "shared by SHA-256 (they differ only in
  ...)", left over from a removed SHA-224.
- `hash/sha256.rs:241` cites XMSS keygen profiling, but there is no XMSS here.
- `rng/hmac_drbg.rs:233` references `kdf::kbkdf` / `HmacPrf`, which do not
  exist.
- `tls/crypto/aead.rs:88-91` justifies the 2^23 per-key record limit by
  AES-CCM_8, a suite the crate does not implement. The limit itself is BUG-008
  in `bugs.md`, so reword this comment together with that fix.

## DOC-002 - Elliptic-curve docs describe custom curves and a dependency rule that do not exist

Reported by the tls-crypto-asym hunter.

- The `BoxedCurve` docs describe custom curves with cofactors, a subgroup check
  and a `from_params` constructor, none of which exist
  (`ec/boxed_curve.rs:78-114, 244-249`; `ec/boxed.rs:102-103, 410-411`).
  `types.md` proposes deleting the single-variant `BoxedCurve`, which would
  remove these docs with it.
- `ec/boxed.rs:16-18` claims that `ec` cannot import `x509`, which is why
  `EC_PUBLIC_KEY_OID` is a local copy. `ec/curves.rs:120` and
  `ec/registry.rs:40` already import `crate::x509::oid`. BUG-004 in `bugs.md`
  covers the duplicated OIDs themselves.

## DOC-003 - Two stale or stacked docs in the TLS 1.3 engines

Reported by the tls-handshake hunter.

- The `on_post_handshake` doc on the server (`tls/conn/server.rs:1701`) says
  "future commits may handle...", a stale forward reference.
- `tls/conn/client.rs:1901-1906`: the doc of the `transcript_len_for_test` hook
  is attached to `handle_handshake_for_test`, giving two doc paragraphs stacked
  on one item.

## DOC-004 - `Error::is_certificate_error`'s doc list omits `PathLimit`

Reported by the tls-session hunter.

`Error::is_certificate_error` includes `PathLimit`, but its doc list does not
mention it. The `PeerMisbehaved` doc, which describes the variant too narrowly,
is filed in `types.md`, because the fix may be a new variant rather than a
reworded doc.

## DOC-005 - The h2 connection module doc describes only the server

Reported by the http-client hunter.

`straumr-http/src/h2/conn/mod.rs:1-2` says "The server side of an HTTP/2
connection", but the module holds both roles.

## DOC-006 - The http-core head-bytes cap leaves unsaid which cap the buffer relies on

Reported by the http-core hunter.

`Limits::try_with_max_head_bytes` allows up to `2 * HARD_CAP` (32 MiB), while
`HARD_CAP` is documented as "keeps every buffer offset inside u32". The hunter
finds this consistent but surprising, and asks for the doc to say which cap the
buffer actually relies on.

## DOC-007 - A proxy connector doc line sits on the wrong method

Reported by the proxy hunter.

At `straumr-proxy/src/connector.rs:173`, the line "How an `https://` proxy is
authenticated." sits on `with_down_ttl`. It belongs on `with_proxy_tls`.

## DOC-008 - Two SFTP docs: a stale timeout name and a misplaced module comment

Reported by the sftp hunter.

- `straumr-sftp/src/api.rs:310-313`: the `close` doc says the process is
  killed "if it does not [finish] within the idle timeout". The code uses
  `shutdown_timeout` (`client.rs:1291`).
- `straumr-sftp/src/lib.rs:16-17`: the comment about `wire`/`Session` sits on
  the `windows_pipe` module.
