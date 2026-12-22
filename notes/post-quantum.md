# Post-quantum, and the end of 256-bit curves

Written 2026-12-22, against straumr `534797e`. Research and a proposed
direction, not an agreed plan. Nothing here was built or run: claims about code
come from reading it, claims about the outside world from the sources listed at
the end.

Markers:

- **[read]**: I read the primary text or code.
- **[summary]**: I read it through a fetch tool that condenses pages. Quotes
  came through that tool; check them before reusing them.
- **[secondary]**: other people's reports of something I could not open.
- **[inference]**: my conclusion.

## In short

- In early December 2026 the NSA told everyone to hurry to post-quantum
  cryptography, and to use P-384 or RSA 3072 until they get there. Mozilla
  says it understands there has been a substantial *classical* advance against
  at least one widely deployed public-key cryptosystem. No details are public
  in anything I found.
- Go and rustls changed their TLS defaults within days: X25519MLKEM768 plus
  P-384, with X25519 and P-256 demoted.
- straumr-tls has the right first choice (X25519MLKEM768) but the old fallback
  order: X25519, P-256, then P-384.
- straumr-tls cannot verify or make ML-DSA signatures. purecrypto, which it was
  adapted from, can.
- What we do about it is in `notes/post-quantum-plan.md`.

## The world this happens in

From the project's opening prompt [S1], the candidate search brief [S2] and
`AGENTS.md`. The figures are theirs; I did not check them.

- Published CVEs went from about 4,300 in January 2026 to about 15,000 a month
  by September. Audited, mature stacks are where bugs are found by the
  thousand, so age and audits no longer buy safety.
- Agents write, verify and publish real infrastructure in days. Several
  complete pure-Rust TLS stacks appeared in the ten weeks before December 20.
- So stars, age, downloads and audits are not evidence. Test vectors,
  differential tests, fuzzing, interop runs and proofs are.
- "Too hard", "the standard" and "does not exist" are not arguments from
  memory. Search first, and read the source.
- Formal verification is cheap enough to plan for. Design pieces so that they
  can be specified and proved.
- Permissively licensed code may be copied with attribution. Everything must be
  pure Rust and run on Sandy Bridge, with a portable fallback.
- No stubs, no baby steps, no compatibility shims. And bold is not careless: a
  wrong accept is the worst bug there is.

What I saw fits that picture:

- OpenSSL 4.1.1 (December 1) fixed 16 CVEs in one patch release [S10].
- rustls 0.23.46 (October 14) credits OpenAI with 13 findings [S8].

**Why it matters here** [inference]. The same speed applies to cryptanalysis.
A primitive can go from sound to doubtful between two of our releases, so
dropping an algorithm should be a configuration change, not a redesign. It also
makes a fast response realistic: the code to port exists, and so do the vectors.

## What happened

| Date (2026) | Event | Source |
|---|---|---|
| Oct 6 | OpenSSH 10.6 enables `ssh-mldsa44-ed25519` signatures; sshd logs clients whose key agreement is not post-quantum | [S11] |
| Dec 1-2 | NSA advisory PP-26-4956 (the PDF says only "December 2026") | [S3] |
| Dec 2 | ONCD, NSA and CISA joint statement | [S5] |
| Dec 2 | Filippo Valsorda's reading of the advisory | [S4] |
| Dec 3 | Mozilla's post | [S6] |
| Dec 3 | Chrome announces the end of P-256 CA keys | [S12] |
| Dec 3 | rustls 0.23.48 prefers P-384 over X25519 and P-256 | [S8] |
| Dec 4 | Go sends P-384 as its second key share, and adds policy settings | [S7] |
| Dec 11 | rustls 0.23.49 changes the default key shares | [S8] |
| Dec 11 | BoringSSL adds ML-DSA to its default verification algorithms | [S9] |

### The NSA advisory [read]

Its actions are to take inventory, move TLS to 1.3 with approved algorithms,
stand up PQ certificate authorities, replace certificates, update software, and
isolate what cannot be updated. The parts that touch a TLS library:

- Flag what neither CNSA 2.0 nor CNSA 1.0 approves: "DSA, elliptic curves other
  than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman
  groups, pairing-based cryptography".
- Enable PQ where available, otherwise the strongest approved classical
  options. Remove "all weaker elliptic-curve and deprecated DH options".
- A hybrid key exchange, if needed, should follow RFC 10024.
- Roots: RSA 3072 or P-384 as the base size. RSA 2048 only for legacy.
- After upgrading: "Do not leave non-PQC defaults in place."

| | CNSA 2.0 | CNSA 1.0 (interim) |
|---|---|---|
| Key exchange | ML-KEM-1024 | ECDH P-384, or DH/RSA of at least 3072 bits |
| Signatures | ML-DSA-87 | ECDSA P-384, or RSA of at least 3072 bits |
| Cipher | AES-256 | AES-256 |
| Hash | SHA-384 or SHA-512 | SHA-384 |

What it does **not** say: that any curve is broken, that there was a discovery,
or anything about AI. It sets no deadlines. P-256 and EdDSA were already outside
CNSA 1.0, so their absence is not news in itself. The urgency is.

### The joint statement [secondary]

nsa.gov refused my request, so I have only coverage of it. Reported content: US
AI labs privately reported weaknesses in some deployed cryptography, and the
agencies assess that the advances "do not present an immediate and widespread
threat to that cryptography". The coverage found no curve named in it.

### Is it a classical or a quantum attack?

- **Classical.** Mozilla has not been told the nature of the discoveries, but
  "understands there has been a substantial advance in classical cryptanalysis
  of at least one widely deployed public-key cryptosystem", and assumes one
  could be within reach of well-resourced state actors. It does not believe
  P-384 and RSA-4096 are at immediate risk [S6, summary]. Filippo Valsorda reads
  the advisory the same way, and concludes that 256-bit curves are likely broken
  or much weaker than believed [S4, summary].
- **Quantum.** purecrypto demoted 256-bit curves for another reason: public
  estimates in 2026 from Google, a Chinese group and IonQ sharply cut the
  quantum resources needed to break them [S12, read; the estimates themselves
  I did not read].

Both can be true. Nobody has publicly named the affected cryptosystem in
anything I read, so "256-bit curves" is a well-supported guess, not a fact.

**Working assumption** [inference]: plan for a classical attack on 256-bit
curves. It is the worse case, because it changes the priorities:

- Against a future quantum computer, key exchange is urgent (recorded traffic)
  and signatures can wait.
- Against a classical attack, signatures are urgent as well: a forged
  certificate or handshake works today.
- A hybrid stays safe if either half holds, so X25519 *inside* X25519MLKEM768
  is fine.
- P-384 and larger RSA are stopgaps. Neither survives a quantum computer.

### What others did

**Go** [S7, read: commit messages]

- Default shares are X25519MLKEM768 and P-384. P-384 and P-521 are listed before
  X25519 and P-256. Described as "a cheap contingency mechanism".
- Two settings, `tlskex` and `tlsauth`, each `all`, `no256ecc` or `pq`.
  `no256ecc` leaves RSA and the PQ hybrids alone.
- No session is resumed if the peer's leaf key is not allowed by `tlsauth`, even
  if the chain was never verified. Up to TLS 1.2, the original key exchange must
  also be allowed.
- Separately, in November, Go stopped sending `signature_algorithms_cert`:
  some middleboxes reject it when it lists algorithms they do not know, such as
  ML-DSA. Relevant once we advertise ML-DSA.

**rustls** [S8, read: release notes]

- The client shares its most preferred PQ group and its most preferred classical
  one: with aws-lc-rs, X25519MLKEM768 and P-384. This avoids an extra round trip
  with servers that prefer P-384 but will not send a HelloRetryRequest for it.
- The server picks the most secure group the client supports: PQ first, then
  P-384, P-521 and X448, then the rest.
- SECP384R1MLKEM1024 is available with aws-lc-rs, but off by default.
- GHSA-w44r-93j7-qv28, fixed in October: an unauthenticated ServerHello could
  poison remembered key-exchange hints, so later ClientHellos carried only an
  X25519 share. If we ever remember a server's group, save it only after the
  handshake is confirmed.

**Mozilla** [S6, summary]

- Firefox keeps preferring X25519MLKEM768, and will put P-384 ahead of X25519
  and P-256 where there is no hybrid.
- There are no publicly trusted PQ certificate authorities yet. Mozilla sees
  Merkle Tree Certificates as the way forward for the web.

**Chrome and Mozilla, on CA keys** [summary]

- Mozilla set the same date as Chrome, on December 10: Firefox stops trusting
  P-256 roots and intermediates in public chains.
  <https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c>
- Chrome's announcement:
  <https://blog.google/security/keeping-https-connections-safe-in-chrome/>

- From 2027-03-15, Chrome refuses a server chain to a Chrome Root Store root if
  any CA in it has a P-256 key. P-256 leaves are unaffected for now. Private CAs
  are outside the rule.

**BoringSSL** [S9, read: commit titles only]

- ML-DSA on by default for verification; RSA-PKCS1-SHA1 removed from that list;
  new P-384 assembly; P-384 support in HPKE.

**No reaction found.** The OpenSSL 4.1.1 notes and the GnuTLS 3.8.14 entries say
nothing about this. I saw OpenSSL's commits only from December 11 on, and
judged them by title. OpenSSH's changes predate the advisory.

## Where straumr-tls stands [read]

**Key exchange**

- `NamedGroup::TLS13` is X25519MLKEM768, X25519, P-256, P-384. TLS 1.2 uses the
  same order without the hybrid. The comment on `SECP384R1` says it is last
  because it is slower.
- The default client sends the first three as key shares
  (`DEFAULT_SHARE_GROUPS`), so reordering the list also changes the shares.
- The server already uses its own preference order, not the client's. But when
  the client sent usable shares, it chooses among those. A client that supports
  P-384 but shared only X25519 therefore gets X25519, not a HelloRetryRequest,
  unless a preferred group is configured.
- ML-KEM is written for the 768 parameter set only. There are no NIST-curve
  hybrids; a comment in `conn/client.rs` still mentions SecP256r1MLKEM768.

**Signatures**

- ML-DSA code points exist, but nothing implements them. The six
  `rfc9881::ml-dsa-*` limbo cases are listed as expected `UnsupportedAlgorithm`.
- `SignaturePolicy` separates handshake from chain use for *algorithms*, but its
  key-size floors, `min_rsa_bits` and `min_ec_bits`, apply to every key.
- The floor cannot express Chrome's rule: it refuses P-256 leaves too.
- There is no resumption and no Ed25519 (W3 of the plan removed both).

## What to do about it

See `notes/post-quantum-plan.md`. It replaces the direction this note first
proposed, which differed on several points: it kept session resumption, and it
offered more settings than anyone needs.

## Where the code and vectors are

`research/` is local and gitignored.

| | purecrypto | rscrypto |
|---|---|---|
| Path and commit | `research/purecrypto`, `965061f` | `research/rscrypto`, `3b17f007` |
| License | MIT | Apache-2.0 |
| ML-DSA | 44, 65, 87 | 44, 65, 87, with SIMD backends |
| X.509 and TLS | its own | only through a rustls provider |
| NIST-curve hybrids | both | both, in the provider |
| Use | implementation to port | vectors, and a second opinion |

- rscrypto's `testdata/mldsa/` has ACVP, Wycheproof and RFC 9881 sets, including
  deliberately inconsistent PKCS#8 keys. `rscrypto-rustls/tests/vectors/` has
  certificate chains for all three levels. Check the terms on each set before
  copying it (`NIST-NOTICE.txt`, the README files).
- The candidate notes [S13] found purecrypto's CPU dispatch safe on Sandy Bridge.
  They record that rscrypto once crashed on CPUs without BMI2, since fixed.
  Neither ML-DSA implementation has been checked there.
- oxi-ssl (Apache-2.0) is a third independent implementation, with ML-DSA and
  the same hybrids according to its README [S13].

## Open questions

1. Which cryptosystem is affected, and how badly? Watch for a paper or CVE.
2. Do we want composite signatures (RFC 10073)? purecrypto has them for
   certificates, but notes there is no TLS code point yet.
3. `straumr-sftp` uses the system `ssh`, so its algorithms are OpenSSH's. A
   future SSH transport of our own should start from ML-KEM hybrids and
   `ssh-mldsa44-ed25519`.

## Sources

Accessed 2026-12-22.

- **[S1]** Project opening prompt. `research/STRAUMR-PROMPT.md` [read]
- **[S2]** Candidate search brief. `research/SEARCH-BRIEF.md` [read]
- **[S3]** NSA, *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956,
  December 2026, version 1.0.
  <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
  Local copy: `research/CSA_Immediate_Actions_Push_Toward_PQC.PDF` [read]
- **[S4]** Filippo Valsorda, 2026-12-02. <https://words.filippo.io/nsa-advisory/>
  [summary]
- **[S5]** ONCD, NSA and CISA, *Joint Statement on Recent Advances in
  Cryptographic and Cybersecurity Capabilities*, 2026-12-02. NSA press release
  4662453, not opened. Seen only in search-result coverage [secondary]:
  - <https://www.secureworld.io/industry-news/post-quantum-cryptography-nsa-ai-warning>
  - <https://quantumreadinesscheck.com/news/nsa-cisa-oncd-post-quantum-advisory>
  - <https://ahmedshaikh.dev/blog/ai-cryptography-warning/>
  - <https://www.tigertrust.io/blog/nsa-pqc-advisory-december-2026-certificate-teams>
- **[S6]** Mozilla, 2026-12-03.
  <https://blog.mozilla.org/en/mozilla/post-quantum-transition/> [summary]
- **[S7]** Go commits [read]:
  - key shares, `9d5807a09`: <https://go-review.googlesource.com/c/go/+/869761>
  - `tlskex` and `tlsauth`, `1c52a60bf`: <https://go-review.googlesource.com/c/go/+/868964>
  - `signature_algorithms_cert`, `a28ebaf5c`: <https://go-review.googlesource.com/c/go/+/864567>
- **[S8]** rustls release notes for 0.23.46, 0.23.48 and 0.23.49.
  <https://github.com/rustls/rustls/releases> [read]. The hint-poisoning bug:
  <https://github.com/rustls/rustls/security/advisories/GHSA-w44r-93j7-qv28>
  [described in the release notes; advisory not opened]
- **[S9]** BoringSSL commits since 2026-12-01; ML-DSA default is `df4897da9`.
  <https://github.com/google/boringssl/commit/df4897da9> [titles only]
- **[S10]** OpenSSL 4.1.1 release notes, 2026-12-01.
  <https://github.com/openssl/openssl/releases/tag/openssl-4.1.1> [read]
- **[S11]** OpenSSH release notes, 10.5 to 10.6p2.
  <https://www.openssh.org/releasenotes.html> [summary]. GnuTLS:
  <https://gitlab.com/gnutls/gnutls/-/raw/master/NEWS> [summary]
- **[S12]** purecrypto `CHANGELOG.md`, `docs/recommended-usage.md` and
  `docs/validation.md`, at `965061f`. <https://github.com/KarpelesLab/purecrypto>
  [read in part]
- **[S13]** TLS and crypto candidate notes, 2026-12-20.
  `research/candidates/tls-crypto.md`; I read the copy on plantasjen [read]

Not read, and worth reading before the plan is written: the joint statement
itself, RFC 10024, `draft-becker-cnsa2-tls-profile`
(<https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>),
`draft-ietf-tls-mldsa`, RFC 9881, and
`draft-ietf-tls-key-share-prediction`.
