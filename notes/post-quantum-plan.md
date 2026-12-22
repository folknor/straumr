# Plan: post-quantum TLS, and the way off 256-bit curves

Started 2026-12-22 against `9682b60`. W1 through W4, W6 and W7 are implemented. The physical qualification
commands are collected below. W5 and the March change belong to the owner.

- Background and sources: `notes/post-quantum.md`.
- Survey of 127 external peers and our own services: `research/tls-report.md`
  (gitignored, on `bygg`). "The survey" below.
- Code to port and test vectors: `research/purecrypto` (MIT) and
  `research/rscrypto` (Apache-2.0), both gitignored.

## Why

In December 2026 the NSA urged everyone to move to post-quantum cryptography
quickly. Mozilla says it understands there has been a substantial classical
advance against at least one widely deployed public-key system. Nobody has
publicly named which. We plan as if standalone 256-bit elliptic curves (P-256,
X25519, Ed25519) are the ones in doubt.

If that is right, recorded traffic is not the only concern: forged
authentication becomes possible too, without a quantum computer.

## The position

**Support only what we should support. Where the other end is not ours, permit
what real peers need, and say plainly what that does not guarantee.**

| | PRIVATE | PUBLIC client | PUBLIC SERVER |
|---|---|---|---|
| For | Both TLS endpoints are ours | Web, APIs and mail | Listeners others connect to; the `straumr-server` default |
| Versions | TLS 1.3 | 1.3 and 1.2 | 1.3 and 1.2 |
| Key exchange, in order | X25519MLKEM768 alone by default, SecP384r1MLKEM1024 alone by explicit choice | X25519MLKEM768, P-384, X25519, P-256 | X25519MLKEM768, P-384, X25519 |
| First key shares | The hybrid | X25519MLKEM768 and P-384 | n/a |
| Peer authentication | P-384 by default, P-384 or ML-DSA and ML-DSA alone by explicit choice | RSA from 2048 bits, P-256, P-384 | Certificate we present: P-384 when we generate it |
| P-256 CA keys | Refused | Accepted until the default flips, see "The March deadline" | n/a |
| Skipping certificate checks | Not available | Explicit, dangerous, per account | n/a |

**What each one promises**

- **PRIVATE** guarantees a post-quantum hybrid key exchange, and no
  authentication by a 256-bit curve.
- **PUBLIC client** *prefers* the hybrid, then P-384. It does not exclude
  256-bit key exchange, and a server can defeat the preference. A TLS 1.2 server
  that prefers P-256 gets it, even if it also supports P-384.
- **PUBLIC SERVER** controls the choice, so it can enforce its order. A client
  that supports only P-256 key exchange is refused. That is deliberate.

**Rules that hold everywhere**

- Callers can narrow a profile, never widen it. One exception, already decided:
  `require_extended_master_secret(false)` for an old TLS 1.2 server. It is never
  available in PRIVATE.
- No automatic retry with weaker settings.
- Every choice we advertise must have a permitted way to complete. What cannot be
  said on the wire is not offered, and if nothing is left the configuration cannot be
  built.
- Every connection authenticates afresh. There is no session resumption.
- The application can always see which group was negotiated.

### Decisions that may look odd

- **Why P-256 stays in PUBLIC.** The survey found almost nobody who needs P-256
  key exchange. But one list covers key exchange and certificate curves in
  TLS 1.2, and the same list serves TLS 1.3. Leaving P-256 out breaks TLS 1.2
  servers with only a P-256 certificate (`directory.peppol.eu`), the HTTP/2
  baseline over TLS 1.2 (RFC 9113 section 9.2.2), and mail servers nobody has
  surveyed. We must permit standalone X25519 or P-256 for GitHub anyway. The
  cost is real, as shown above, so measure it (W1).
- **Why no resumption.** Nothing outside `straumr-tls` uses it, server tickets
  are off by default, and HTTP reuse comes from pooling. In TLS 1.3 it saves no
  round trip without 0-RTT. The project notes record 1,500 to 1,750 full
  handshakes per second on the Sandy Bridge Xeon, and call that not a cost to
  worry about. Without resumption there is no inherited authentication to
  reason about. Known casualty: FTPS servers that demand session reuse. No
  project of ours needs FTPS; `straumr-sftp` is SSH.
- **Why web and mail share one profile.** No surveyed mail provider needs more
  than PUBLIC. If a real server does, that is a new decision with evidence.
- **Why Extended Master Secret stays switchable.** It was settled earlier, and
  tickets in several projects point to the switch for old mail servers. Most of
  the attack it prevents needs resumption, which goes away. The sparring partner
  would remove the switch; keeping it is my call, following the earlier decision.

## Work items, in order

W1 and W2 are independent of each other. W3 comes before W4, so that W4 covers
less. W5 needs W4. W6 joins the profiles after W4.

### W1. Better key exchange by default

Do:

- Order the TLS 1.3 groups X25519MLKEM768, P-384, X25519, P-256. For TLS 1.2:
  P-384, X25519, P-256.
- Send first key shares for X25519MLKEM768 and P-384 only.
- Stop deriving the default shares from the position in the group list.
- Server: find the best group both sides support, using the whole order. Ask for
  a retry only when that group was not shared. The server used to pick among the
  shares it was sent, and the single preferred-group setting could force a retry
  to a *worse* group.
- Leave P-256 out of the default server's groups.
- Expose the negotiated group, and whether a retry happened, through
  `straumr-server`, `straumr-http` and the ureq connector.

Watch out:

- "P-256 is never shared" applies to the first ClientHello only. If a server's
  retry asks for P-256, the client must send it.

Done when:

- Tests pin the exact groups and shares on the wire, for both versions.
- Server tests cover: best group shared, best group supported but not shared, and
  nothing in common.
- The proposed ClientHello has been run against the surveyed peers, with and
  without P-256 listed, recording group, retry, cipher suite and signature.
- P-384 cost per connection is measured on Sandy Bridge. The client will now
  compute a P-384 share for every connection, even when the hybrid wins.

**State: done except for the physical Xeon measurements below.**

The defaults of both roles, and what a client shares, are in
`straumr-tls/src/tls/groups.rs`. The engines get lists that are resolved there, so W4
only has to replace where those come from. `NamedGroup::ALL` is what is implemented
and sets no default, so adding a group changes no offer.

Settled with the sparring partner:

- The order of the list is the preference. The preferred-group setting is gone.
- Without `key_shares`, the shares are those of the hybrid and P-384 that the offer has,
  or its first group if it has neither. Narrowing or reordering the list never makes a
  client volunteer X25519 or P-256 beside a better group. A share outside the offer fails
  at `build`, and an empty list is sent as one.
- A server takes the first of its groups that the client supports. A client that
  supports P-384 and shares only X25519 is asked again.
- The versions follow the range, the suites and the groups, the same for both roles.
  Before, a client whose suites were all for TLS 1.2 still offered 1.3 and failed with
  servers that had both.
- The hybrid has an X25519 key of its own, so a retry for X25519 never sends the
  hybrid's again.
- A second ClientHello may change its key shares, but not move their extension.
- ureq has no way from a response to its connection, so its connector calls
  `on_handshake` for every handshake it completes.

**Against the surveyed peers**, 2026-12-22, one handshake each per offer, without
certificate checks and without requiring Extended Master Secret, which every TLS 1.2
peer had. Two of the 115 addresses refuse TCP, as before. This also is the run
that W3 asks for: no peer objected to the new ClientHello.

| | Default offer | Without P-256 |
|---|---|---|
| Completed | 113 | 111 |
| X25519MLKEM768, no retry | 73 | 73 |
| P-384, no retry | 30 | 30 |
| X25519 after a retry | 6 | 6 |
| P-256 after a retry | 1 | 0 |
| TLS 1.2, X25519 | 3 | 2 |

- GitHub's path through a retry works: `github.com`, `api.github.com`,
  `codeload.github.com`, `ghcr.io` and `models.github.ai`. The sixth is
  `imap.mail.me.com`, which has P-384 by the survey and asks for X25519 all the same.
- `smtp.domeneshop.no` has P-384 too, got a share for it, and asked for P-256. Without
  P-256 in the list it takes P-384 at once. That is the cost of listing P-256 which
  "Why P-256 stays in PUBLIC" speaks of: one peer of 113.
- `directory.peppol.eu` is the only one that needs P-256 in the list. It has TLS 1.2 and
  a P-256 certificate, and answered `handshake_failure` without it.
  `datafeed.dukascopy.com` is the other one missing there: its TCP connection timed out in
  the second run.
- Handshake signatures: RSA-PSS with SHA-256 67, ECDSA with SHA-256 40, ECDSA with SHA-384
  6. No PKCS#1.

To repeat: `SURVEY_HOSTS=/path brokkr test survey_of_key_exchange -p straumr-tls --sweep all --timeout 280`,
with `SURVEY_GROUPS=X25519MLKEM768,secp384r1,x25519` for the other column.

### W2. A rule for who may issue certificates

**Calendar-bound: it must be in and exercised well before 2027-03-15.**
Ticket straumr#4.

Do:

- Give certificate path validation its own rule for issuer keys, separate from
  leaf keys. It belongs to certificate policy, usable without TLS. This is the
  permanent mechanism, not a flag threaded through the engines.
- Setting: refuse P-256 issuers. Off by default for now.
- Judge every issuing anchor and intermediate, whichever store it came from:
  bundled, system or added by hand. Adding a root by hand does not make it
  private.
- A private authority with a P-256 key must be marked as private explicitly. That
  mark never overrides PRIVATE, or a caller's ban on 256-bit authentication.

Watch out:

- Judge during path search, so that a refused path does not hide a good one.
  Neither scan every certificate the server sent, nor stop at the first valid
  path.
- A root counts even when the server did not send it.
- The search remembers signature results. Whether a path is *permitted* depends on
  its anchor, so do not store that in the same memo.
- An exact end-entity pin is not an issuer.
- **Pins are not exclusive.** A pin added to a store with ordinary roots adds a
  path; it does not restrict the server to it. To reach a host that has not moved
  after the deadline, use a separate store. The platform verifiers cannot take
  such a pin today.
- Windows and macOS: judge the path the system chose, after its verdict. Windows
  can return several connected chains, so keep their roles straight. A refusal is
  final; do not fall back to our own verifier.
- **Keep P-521 verification.** The bundled "e-Szigno TLS Root CA 2023" uses it,
  and roots we cannot load are skipped silently.

Done when tests show:

- P-256 root refused; P-256 intermediate refused; P-256 leaf under a P-384 CA
  accepted.
- A second, permitted path is found when the first is refused.
- A root omitted by the server is still judged.
- An explicitly private authority is accepted, but not in PRIVATE.
- The refusal has its own error, distinct from a bad signature or unknown issuer.

**State: done.** The rule is `tls::IssuerPolicy`: `accept_p256()`, the default for
now, `only_private_p256(fingerprints)` and `refuse_p256()`, which PRIVATE and a ban
on 256-bit authentication will use. It is part of `CertificatePolicy`, `Config`
and the ureq connector, for servers and for client certificates.

Settled with the sparring partner:

- A private authority is named by the fingerprint of its certificate, in the rule
  and not in the root store: roots of a system bundle and of the Windows and macOS
  stores could not be marked otherwise. It exempts the whole hierarchy below it, and
  only where that certificate is the anchor of the path. `refuse_p256()` cannot hold
  a name.
- The search first visits only paths whose issuers are permitted, in an order that
  the others do not influence. Judging them on the way would have let forbidden
  ones use up the 64 signatures, 512 expansions or 32 complete paths, and hide a
  good path that way. Every path is judged again where it leaves the search.
- `CertificateReason::P256Issuer` means that the path holds in every other respect.
  A second search over what was left out finds that, and can only give a reason. A
  revoked leaf stays `Revoked`.
- Windows and macOS: the verifiers return the path they accepted, and one function
  for both judges it, revoked staples first. Every simple chain of Windows has its
  own anchor. All its certificates count as issuers but the server's own. The first
  one of a later chain does too, since Windows does not document its role.
- An issuer key in such a path that cannot be told from P-256 by its algorithm
  identifier is refused with `DisallowedKey`. Ed25519 and other known keys pass:
  only P-256 is meant here.
- A caller's own `platform_verifier` does not tell its path, so a rule that refuses
  anything beside it fails at `build`. When the default flips, such a configuration
  has to say `accept_p256()`.

### W3. Delete what nobody uses

Delete from `straumr-tls`:

- all session resumption, both versions and both roles: tickets, ticket keys,
  stored sessions, session evidence, PSK modes, and the ticket-key rotation in
  `straumr-server`;
- 0-RTT, both sending and accepting;
- external pre-shared keys;
- raw public keys (RFC 7250);
- export and import of live connections between processes;
- Ed25519 as a TLS authentication algorithm: certificates, local keys and
  handshake signatures.

Keep:

- the shared Edwards arithmetic, which X25519 uses for its public keys;
- `TlsStream::into_parts`, which `straumr-proxy` uses to move a connection between
  drivers;
- TLS exporters, KeyUpdate, and TLS 1.3 compatibility session IDs;
- the key schedule's step without a PSK, which every full handshake needs;
- CBC suite *names*, for diagnosing old servers;
- client certificates. No project note shows a use, but private connections may
  want them.

Watch out. Deleting a feature does not remove the need to refuse it properly:

- A server must still ignore offered PSKs, and check that the extensions around
  them are well-formed.
- A server must still discard early data a client sends unasked, within a bound,
  including when it asks for a retry.
- A client must still ignore session tickets it did not ask for.
- Both ClientHello builders should stop advertising tickets and PSK modes.

Done when:

- Full handshakes work against peers that send tickets, offer PSKs, and attempt
  early data.
- Tests that covered Ed25519 now use permitted algorithms, and one test per role
  proves Ed25519 is refused.
- The surveyed peers have been tried again, since the ClientHello changed.
- `HANDSHAKE.md` and the READMEs match. Tickets in other projects that mention
  tickets or `take_session` are corrected.

**State: done.** The surveyed peers were tried again with the ClientHello of W1.
Everything under "Delete" is gone from the code,
the tests and the documents.

Settled with the sparring partner:

- A server checks an offered `pre_shared_key` in full and never selects one:
  binders of 32 to 255 bytes, a length out of range is `decode_error`, unequal
  counts `illegal_parameter`. It still compares the identities across a retry. A
  hello for `psk_ke` alone, without a key share, is `handshake_failure`.
- Declined early data is skipped within 32 KiB, headers included. After a retry the
  window ends with the first byte of the second ClientHello.
- A TLS 1.3 client checks the form of an unasked ticket and drops it. A TLS 1.2
  client refuses one, since the server has to announce it and may not unasked.
- The code points of raw keys, PSKs and tickets stay known, so that one out of
  place is still refused.
- An identity without a certificate fails at `build` with `IdentityChainEmpty`. The
  public `Identity::cert_chain` stays an `Option` until W4.
- An Ed25519 leaf key is `DisallowedKey`. An Ed25519 issuer is reported as
  `RejectedIssuerCandidate(DisallowedKey)` at its own position, since its key fails
  before any signature is looked at. An issuer inside a path that Windows or macOS
  chose is not judged here: that is for W2 and W4. Nor is who signed a CA-issued
  leaf that is installed as an exact pin.
- While early data is skipped, a record too short for a tag of ours is skipped too:
  it can come under a suite with an eight-byte tag.
- For a client with a session id the compatibility `change_cipher_spec` follows the
  HelloRetryRequest, if there is one, and not the ServerHello (RFC 8446 section D.4).

### W4. One policy, three profiles

Replace the scattered settings (signature policy, group list, share list,
preferred group, version bounds, suites) with one policy per role that starts
from PRIVATE, PUBLIC or PUBLIC SERVER and can only be narrowed. It is checked
into a plan when the configuration is built, and the engines follow the plan.

Do:

- Allow algorithms explicitly, by use. No bit-size floors except for RSA.
- Judge the real key, algorithm, use and version together. Derive the lists on
  the wire from that.
- Include the uses that are easy to forget: which of *our* identities may sign, as
  client and as server; external signers; OCSP responders, which are neither leaf
  nor always CA; CRL signers.
- Narrowings needed: no standalone 256-bit key exchange; hybrid only; TLS 1.3
  only; no 256-bit authentication.
- Take the certificate rule from W2 as it is.
- Trust is a separate choice from algorithms: normal verification, explicit
  authorities or an exact leaf, or dangerous unchecked. Unchecked still enforces
  algorithms and the handshake signature, never reports the peer as verified, and
  for an origin stays separate from its HTTPS proxy.
- `straumr-server::Acceptor::new` uses PUBLIC SERVER and gets a clearly named
  PRIVATE counterpart. Generated identities become P-384.
- Errors name the cause when we know it. When a server just sends
  `handshake_failure`, say that, and include what we offered. Do not guess.

Watch out:

- **One wire value, different meanings.** `ecdsa_secp256r1_sha256` means P-256 in
  TLS 1.3, but any permitted curve with SHA-256 in TLS 1.2. Removing that value
  to ban P-256 would break P-384 servers there, and would not ban P-256.
- In TLS 1.2 the group list also limits certificate curves. Without P-256 in the
  list, P-256 leaves cannot be used in TLS 1.2.
- HTTP/2 over TLS 1.2 formally needs P-256 key exchange. A client narrowed to no
  standalone 256-bit exchange must require TLS 1.3, drop `h2` from its offer, or
  be refused. A server that one day offers `h2` should select it only on TLS 1.3.
- TLS 1.2 RSA PKCS#1 SHA-256 handshake signatures must stay in PUBLIC. A surveyed
  peer selected them.

Done when:

- Every profile has a test of its exact offer, and of each refusal: P-256, X25519
  and Ed25519, as leaf, issuer, handshake signature and key exchange, in each
  version where they apply.
- Each impossible narrowing fails when the configuration is built.
- No setting outside the policy can change a cryptographic decision, apart from
  the Extended Master Secret switch.

**State: done.** `tls::{ClientPolicy, ServerPolicy}` start from a profile, and
`ClientConfig` and `ServerConfig` are built from them, in every crate. What it all means is in
`straumr-tls/HANDSHAKE.md`, under "Negotiation". The refusals, by profile, version, role and
place, are in `straumr-tls/src/tls/tests/profiles.rs`. The default offer of a client is that of
W1, so the survey was not repeated.

It differs from the text above in this:

- What cannot be said on the wire is not offered, and is an error only if nothing is left. So a
  public client without 256-bit authentication offers no ECDSA in TLS 1.2 as long as P-256 is
  among its groups.
- "No setting outside the policy can change a cryptographic decision" means that none can permit
  more, or put another policy in the place of the one that was given. An identity can take away:
  an external key turns TLS 1.2 off, and a server has the suites of its own key. The rule for
  issuers can be set on the builder too, as the one part of a policy that goes both ways. Which
  trust was chosen decides who judges a certificate chain, and PRIVATE always has the built-in
  check. A verifier beside that one can only refuse.
- With verification switched off, or a `platform_verifier` in its place, nobody holds the
  issuers to the policy. The key of the leaf and the handshake signature always are.
- The bans on 256-bit authentication and on 256-bit key exchange are two. With one alone P-256
  still has its other use, and `hybrid_only` too says nothing of signatures.

The groups and the signatures of each profile are listed one by one, so one that
is added changes no profile. Suites are not: a profile has every suite of its versions. The
tables of `profiles.rs` have to name what is added.

### W5. Use PRIVATE on our own connections

Only where both *TLS endpoints* are ours. Owning the application is not enough:
the survey found P-256 certificates on Tailscale Serve, TLS 1.2-only IIS, and
Caddy sites that refuse P-384.

Done when each such connection is listed with the software at each end, and
reports a hybrid key exchange and a permitted certificate on both sides.

### W6 and W7. Private TLS 1.3

Physical qualification and native CI remain for W6. W7 supplied ML-KEM-1024 and
SecP384r1MLKEM1024. Both roles now choose a single hybrid independently of
the authentication mode at profile construction. See `crates/straumr-tls/HANDSHAKE.md`
for the exact lists, verification rules and evidence. Public and private defaults
are unchanged. The client reserves entropy for a local ML-DSA signature before
its first hello. The server retains its cryptographic RNG and draws directly.

The primitive tests previously passed 615 ACVP and 1,138 Wycheproof cases,
RFC 9881 imports and the instrumented Valgrind run with both controls on Linux
x86-64. The checker observes executed branches and addresses in one build.
Repeat the release-code inspection when changing arithmetic, flags or compiler.
The checker requires the local RFC fixtures and a baseline build. Regenerate
the vector fixtures from the crate root with
`python3 testdata/mldsa/convert.py ../../research/rscrypto/testdata/mldsa`.

On Linux x86-64, OpenSSL 3.6.5 passed all 48 handshake cases. The matrix
covers both roles, three parameter sets, both hybrids, ordinary and mutual
authentication, each with and without retry. The in-process profile tests
also exercise fragmented ML-DSA-87 chains with 64-byte record limits under
Sandy Bridge and AVX2-without-AES dispatch masks. These masks only remove
features. They do not substitute for the physical runs.

To repeat the decoder runs from `devtools/fuzz`, use
`python3 run_all.py 20 6 mldsa_keys mldsa_signature mldsa_der p384_mlkem1024_client_share p384_mlkem1024_server_share`.
Each target gets a separate brokkr run. Inputs can edit full-size fixtures
even when the object is larger than the engine's input limit.

### Commands for the two physical servers

On **both** the Sandy Bridge Xeon and the AVX2 machine without AES-NI,
run from the workspace root with OpenSSL 3.5 or newer on PATH. Use a
generic baseline on both so the compiler cannot assume AES-NI. Leave the
CPU mask unset. Record the commit, CPU features, compiler and peer version,
test results and bench IDs with the measurements. The ML-KEM bench measures
768 only. The tests cover both sizes. Use debug tests on both hosts.

```sh
openssl version
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-tls --sweep all mlkem
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-tls --sweep all mldsa::vectors
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-tls --sweep all mldsa::tests::openssl
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-tls --sweep all profiles::
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-tls --sweep all openssl_mldsa
RUSTFLAGS=-Ctarget-cpu=x86-64 brokkr test --debug -p straumr-server --sweep all mldsa_identities
brokkr bench --iterations 3 mlkem --build native --mask none --op keygen,encapsulate,decapsulate --count 80000
```

On the **Xeon only**, measure the extra P-384 share as the difference of
the first pair and record the whole handshakes separately.

```sh
brokkr bench --rounds 3 --versus shares tls-key-exchange --shares hybrid,hybrid-p384
brokkr bench --rounds 3 --versus server tls-key-exchange --work handshake --server hybrid,p384,x25519
```

## The March deadline

Chrome and Firefox both stop trusting P-256 roots and intermediates in public
chains on **2027-03-15**. P-256 leaves are unaffected.

We flip a default in a commit instead of building in a date, so that no program
changes behaviour without a deployment. The price: a program built before the
flip keeps the old rule until it is rebuilt.

1. As soon as W2 lands: run the strict setting against the surveyed peers. On
   2026-12-22, 15 of them still had a P-256 intermediate, including GitHub,
   Anthropic and OpenAI. The list is in straumr#4.
   Done on 2026-12-22, with the 115 public addresses of the survey, one handshake
   each. The private ones cannot be reached under their made-up names. Refused with
   `P256Issuer`, always for the intermediate, were exactly the 15 hosts of
   straumr#4. 94 were accepted. Four Microsoft update and telemetry hosts have a
   root that Mozilla does not bundle, with or without the rule.
   `logs-01.loggly.com` and `telemetry.acronis.com` refused the TCP connection.
2. By early March: repeat, prepare the change, and list every program that must be
   rebuilt. To repeat, put the addresses into a file, one `host:port` per line with
   `/smtp` behind it for STARTTLS, and run
   `SURVEY_HOSTS=/path brokkr test survey_of_p256_issuers -p straumr-tls --sweep all --timeout 280`.
   `research/survey-hosts.txt` is that file on `bygg`. The change itself is
   `IssuerPolicy::default`.
3. On or after March 15: flip the default if the hosts we need have moved. Record
   any that have not.

This does not wait for W3 to W7.

## Measurements to run alongside

- What the P-384 share costs on Sandy Bridge. Before precomputation, the W1 measurements
  on a Ryzen 9 9950X3D2 were 18 us for a first ClientHello with the hybrid alone, 30 us
  with X25519 and P-256 beside it, and 240 us with P-384 beside it. Whole handshakes took
  0.41 ms with the hybrid, 1.03 ms with P-384 and 0.39 ms with X25519 after a retry.
  In a separate comparison on the Ryzen with both the Sandy Bridge build and mask,
  the 24 KiB P-384 comb reduced the extra share from 239 to 50 us (difference of
  medians, three rounds of 4,000 hellos, brokkr invocations
  `ffb4a8f9da5948abb50f3211c1379e5f` and `e0a1dae4979b4bb4b2af4f9b91cd5e41`).
  The two peer-point multiplications in a P-384 handshake still use the general ladder.
  Both Xeon benchmarks take `--commit` too. The shares that we sent before, `hybrid-x25519-p256`, cannot be
  asked for since W4: a client cannot be told to send them.
  Their figure is the 30 us above.
- Of the peers with only TLS 1.2, Peppol and mail.ru accept our AEAD suites:
  `directory.peppol.eu` took ECDHE-ECDSA with AES-256-GCM, `imap.mail.ru` and
  `smtp.mail.ru` ECDHE-RSA with AES-128-GCM. Orchid and Loggly are open: the first is a
  private name, the second refuses the connection.
- 20 to 30 small or self-hosted IMAP and SMTP servers: versions, groups, suites,
  certificate keys, Extended Master Secret.
- How often PUBLIC ends up on X25519 or P-256. That is the evidence for removing
  them one day. Of the surveyed peers 10 of 113 did, see W1. Programs can now count it
  themselves with `Connection::handshake_info`.

## Testing against OpenSSL

Post-quantum tests need OpenSSL 3.5 or newer.

| Where | Version |
|---|---|
| Linux, locally on `bygg` | 3.6.5 when checked |
| Windows CI | 4.1.0 as reported, from Git for Windows; changes with the image |
| macOS CI | Installs OpenSSL 4; was 3.5.10 from Homebrew |
| Linux CI | Rust 1.95 baseline tests with OpenSSL 4 |

Check the version of the binary actually called. macOS also has LibreSSL as
`/usr/bin/openssl`. If OpenSSL is missing or too old in CI, the test must fail,
not skip.

## Decisions left for the owner

None of these blocks W1, W2 or W3.

1. When should PRIVATE require ML-DSA, with P-384 no longer accepted?
2. Should PRIVATE default to SecP384r1MLKEM1024? Both policies offer it alone through
   `private_with(PrivateExchange::Secp384r1MlKem1024, authentication)` under [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
   Strict CNSA 2.0 may want ML-KEM-1024 alone. Read `draft-becker-cnsa2-tls-profile` before deciding.
3. When does PUBLIC drop standalone 256-bit key exchange? A published attack would
   settle it.
4. Should mail delivery between servers (opportunistic STARTTLS) ever accept less
   than PUBLIC? Refusing can mean falling back to plaintext, which is worse. Only
   matters if a project delivers mail directly.
