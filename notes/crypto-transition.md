# The warnings about elliptic curves, and what straumr should do

State of 2026-12-31. The assessment, written before any code was changed. Items 1 and 3 to 6 of section 3 are done since then, and
sections 1 to 3 describe the code as it was before. Sparred in three
rounds with Codex (write-l4, session 01a2cb1f-b2be-7a50-8064-203ae4357dc7).

**Answer.** Yes, act, but no emergency: 256-bit curves are officially on the way out, for key agreement and for signatures,
and no practical break of them is public. Take X25519 out of the public server now, fix the way to do
without short curves before the next release, flip the issuer rule by early March, and keep the public client as it is,
because GitHub and others have nothing better.

How the sources were read is marked for each in section 5. The statement of 12-30, NIST, Chrome and Mozilla were checked again for their exact words:
**section 6, "Checked wording", is what a README or `docs/` may rest on.** The rest came through a fetch tool that summarises and is not to be published as it stands.

## 1. What is known

### What the primary sources say

| Date | Source | What it says |
|---|---|---|
| 2026-12-02 | ONCD, NSA, CISA, joint statement [1] | The advances "do not present an immediate and widespread threat". No algorithm named |
| 2026-12-02 | NSA advisory PP-26-4956 [2], read only through Valsorda [3] | For national security systems. Inventory "elliptic curves other than P-384 or P-521". RSA 3K or P-384 as the base size for roots, 2K for legacy. A hybrid, if needed, after RFC 10024 |
| 2026-12-03 | Chrome [4], updated 12-11 | "As of March 15, 2027, Chrome intends to stop trusting" CA keys on P-256, in chains to its own root store. "Locally trusted private PKIs" are not affected, nor are leaf keys "at this time". The announcement of 12-04 [22] reserves an earlier date, with less notice |
| 2026-12-03 | Mozilla [5] | "a substantial advance in classical cryptanalysis of at least one widely deployed public-key cryptosystem", as Mozilla understands it. P-384 goes "ahead of X25519 and P-256" for key exchange, X25519MLKEM768 stays first |
| 2026-12-05 | Anthropic and OpenAI [6] | "weaknesses in some of the cryptography that protects the internet", in the mathematics. Not an immediate threat to the public, NIST's post-quantum standards not affected. "not publishing our methods". Their own migration by the first half of 2027. No algorithm named |
| 2026-12-10 | Mozilla root programme [7] | From 2027-03-15 no P-256 roots or intermediates. "The change does not affect leaf certificates that contain P-256 keys" |
| 2026-12-15, updated 12-18 | BSI [8] | 256-bit curves to be replaced promptly, as a precaution, by at least 384 bits. The new papers are "noch nicht wissenschaftlich validiert". If confirmed and improved, 256-bit and 384-bit curves could fall below 120 bits |
| 2026-12-18 | ANSSI, annex [9] | X25519MLKEM768 and SecP256r1MLKEM768 "ne satisfont pas complètement les recommandations formulées, mais sont acceptés transitoirement". SecP384r1MLKEM1024 has no such note. For TLS 1.2 only a change of curve is possible |
| 2026-12-28 | OpenSSH 10.7 [10] | P-384 and P-521 ahead of curve25519 and P-256. The next release will "disable by default elliptic curve Diffie-Hellman for prime fields <384 bits in the server" |
| 2026-12-30 | ODNI, ONCD, NSA, CISA, NIST, joint statement [11] | See below |
| 2026-12-30 | NIST, transitions [12] and timelines [13] | See below |

The statement of 12-30: "mathematical discoveries by US frontier SI labs have revealed novel findings" that "pose a risk to some
traditional public key cryptography". "Our assessment has not changed." Two levels:

- "the most vulnerable and should be mitigated immediately": DSA, deprecated Diffie-Hellman groups (IKE 22, 23, 24), pairing-based curves.
- "should be quickly transitioned": the sentence says "Elliptic curve cryptography", without an exception. The exception stands in the list of what to migrate
  "on an accelerated timeline": prime-field curves "other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)". So key
  agreement and signatures. X25519 is not named. That the description covers it is our reading: its field is a prime field.
- The target is post-quantum cryptography. What NIST still approves, P-384 among it, is only "an interim step".
- RSA, ML-KEM and hybrids are not mentioned, and there is no deadline.

The dates of NIST, for key agreement and signatures alike. SP 800-131A, whose terms they use, is written for federal agencies; for others we take them as advice. They replace
those of IR 8547 (final, October 2026: deprecated after 2030, disallowed after 2035) and of SP 800-131A. NIST's data cites a "SP 800-131A Rev. 3" that is not
published: only the draft of October 2024 was found. Cite the web page with its date, not Rev. 3.

| Algorithm | Deprecated | Disallowed |
|---|---|---|
| Curves below 384 bits (P-256, Ed25519) | now | after 2027-12-31, except verifying and recomputing for what is protected already |
| X25519 alone | | not listed by name. SP 800-56A does not list the curve as approved, and ECDH "not conforming to SP 800-56A" is disallowed now. That this row is X25519's is our inference |
| Finite-field DH with FIPS 186 parameters | | now |
| RSA from 2048 bits, P-384, P-521, DH with safe primes | after 2028-12-31 | planned after 2032-12-31, except verifying and recomputing |
| AES, SHA-2 and SHA-3 from 256 bits, ML-KEM, ML-DSA, SLH-DSA | no | no |

A disallowed scheme may stay one input of an approved hybrid, if another input comes from an approved scheme. X25519MLKEM768 is not named, but IR 8547
allows the second secret to come from "an unapproved source (including a disallowed algorithm)", so X25519 beside ML-KEM fits the rule. IR 8547 expects hybrids to be temporary.
ML-KEM-768 and ML-DSA-65 are the recommended defaults. "Deprecated" means "May still be used in the specified manner but may present some level of security risk."

### What the press adds

- Reuters (read at NBC [14]): P-256 is the most meaningful entry. An official called the threat not "immediate and widespread" and did not
  say whether an adversary has broken any of these.
- Nextgov [15]: an official called the methods of the first level "a fairly low-resource attack comparatively". That is about DSA, old DH
  and pairings, and not about P-256.
- CyberScoop [16]: "We haven't seen anything that has made it more dire", and there is "a responsible disclosure process".

### What is speculation

- **"Curves are dead next month."** No source gives a date in January. One commenter on Hacker News [17] expects an announcement in the middle of
  January, another attacks on DH in the first half of 2027. The dates that exist: Apple stops new issuance from P-256 CA keys on 01-15, Windows drops
  P-256 roots on 02-23, browsers on 03-15 (Apple's and the Edge date from secondary sources).
- **A cube-root attack** (about 2^85 for 256 bits and 2^128 for 384). It fits what the agencies recommend, and nobody has published it. Fourth-root
  claims on Hacker News are, in the words of their author, "No source, intuition".
- Schneier [18] has it from "a reliable source that ECC P-256 was broken", and does not know the details.
- The public papers of December (Zhang, Kiltz, Wu, ePrint 2026/3020, 3145, 3187, listed in [19] and [20]) claim subexponential algorithms.
  They are largely unreviewed, and none is shown to beat 2^128 at 256 bits.
- Classical or quantum: Mozilla and Valsorda say classical, as their understanding. NIST gives both as reasons.

**How sure.** That the governments, browsers and OpenSSH are moving off 256-bit curves is certain. That there is a real classical weakness
is likely, by the weight of who acts. How large it is, and whether it can be used, is not public. I found nobody of weight who calls it baseless.
The disagreement is about urgency (Symbolic Software [21]: "no basis for panic-driven changes to 256-bit curves today") and about P-384 (NIST: a few years,
BSI: perhaps less than hoped).

## 2. What it means for straumr

| Part | Today | Judgement |
|---|---|---|
| Public client, key agreement | X25519MLKEM768, P-384, X25519, P-256. First shares for the first two | Good order. The last two are what the warning is about |
| Public server, key agreement | X25519MLKEM768, P-384, X25519 | X25519 serves only clients that have neither of the others |
| Private profile | SecP384r1MLKEM1024, P-384 signatures, ML-DSA by choice | Outside the accelerated list in both halves |
| Bulk ciphers, hashes, HKDF | AES-GCM, ChaCha20, SHA-2 | Not affected |
| Handshake signatures and leaves | RSA from 2048, P-256, P-384 | P-256 leaves are everywhere and no browser drops them yet |
| `IssuerPolicy` | accepts P-256 issuers by default | Has to flip, issue 4 |
| Bundled roots | three with P-256 keys, one P-521 (counted in issue 4, not recounted) | The three go with the issuer rule. Keep P-521 |
| SFTP | the `ssh` of the system | Nothing of ours. `UpdateHostKeys` is off, so a server that replaces its Ed25519 host key is refused as changed until the new key is recorded |
| Tokens | PS256 only | No curve. RSA is deprecated after 2028 |
| Proxy: Basic, Digest, NTLM, SSPI | no curves of ours | Not affected. TLS to the proxy follows the client policy |
| DSA, old DH groups, pairings | none | The most urgent level does not concern us |

**TLS 1.2 without curves has nothing left**: every suite we have is ECDHE. Static RSA and FFDHE would be ways out and should not come back: the
first has no forward secrecy, the second is deprecated on the same date as P-384. If P-384 goes, TLS 1.2 goes.

**Recorded traffic.** What is recorded today over X25519 or P-256 alone can be read once the curve falls, and no later change repairs it. With
X25519MLKEM768 it stays closed as long as ML-KEM-768 holds. A forged signature works only from the day it is possible, so authentication can
follow later, but has to be done before.

### Measured today, with OpenSSL 4.0.3

| Peer | Offer | Result |
|---|---|---|
| github.com, ghcr.io, directory.peppol.eu | X25519MLKEM768, P-384 | refused |
| github.com, directory.peppol.eu | the same with X25519 and P-256, our public offer | X25519 |
| github.com, ghcr.io, directory.peppol.eu | without X25519 | P-256 |
| imap.mail.ru, smtp.mail.ru, TLS 1.2 | P-384, X25519, P-256 | X25519, although they have P-384 |
| imap.mail.ru, smtp.mail.ru, TLS 1.2 | P-384, P-256 | P-256 |
| api.anthropic.com | X25519MLKEM768, P-384 | X25519MLKEM768, issuer WE1 with a P-256 key |
| github.com, chain | | new since 12-27: Let's Encrypt YE2, all issuers P-384. It would now pass `refuse_p256()`, and is one of the 15 that failed on 12-22 |

Two things follow:

- No peer in `notes/tls-report.md` has X25519 and lacks P-256. Taking X25519 alone out of the client loses nobody there, and moves GitHub and Peppol from X25519
  to P-256, which gains nothing.
- In TLS 1.2 our preference for P-384 is only a wish. Only leaving out both short curves gets P-384 from a server like that. In TLS 1.3 it is stronger,
  since we share a key for it, but a server can still ask for a short curve.

### A gap in the way out

`no_256_bit_key_exchange()` is the answer for whoever can do without short curves. A client that offers `h2` and TLS 1.2 is refused with it at build
(`Http2Baseline`, `tls/config.rs`, after RFC 9113 section 9.2.2, which wants P-256). straumr-http uses HTTP/1.1 unless told otherwise, so it hits those who turn
HTTP/2 on: they have to give up HTTP/2 or TLS 1.2.

## 3. What to do

### At once

1. **Take X25519 out of `ServerPolicy::public()`**, in both versions. It leaves X25519MLKEM768 and P-384.
   - Breaks: clients with neither of these. They exist in theory (small devices, narrow configurations). Which clients our servers have is not surveyed.
     A client that has P-384 and shares only X25519 already pays the extra round trip today.
   - Protects: from recorded traffic of such clients, and in TLS 1.2 from a changed client list, which the server's signature does not cover.
   - `notes/todo.md` names the occasion as evidence against 256-bit curves. This is it.
   - The check of the wording strengthens this: X25519 without ML-KEM is not on NIST's list of approved curves at all, so for it there is not even the period until the end of 2027.
   - Back a tier: a client that somebody needs and that has nothing else.
2. **Programs that talk only to peers with the hybrid or P-384: set `no_256_bit_key_exchange()` now**, or `hybrid_only()` where secrets have to last. Not those that talk
   to GitHub or Peppol.
3. **Correct the texts** that say there is no reason to hold 256-bit curves for broken, or that they have no date: `policy.rs`, `groups.rs`, `HANDSHAKE.md`,
   `docs/security.md`, the settled entry in `notes/todo.md`. Say three things apart: published evidence of risk, no public practical break, kept for measured reachability. Say also that the
   preference for P-384 is no guarantee.

### Before the next release

4. **Let HTTP/2 clients do without P-256**: with TLS 1.2 and `h2`, require the baseline suite and P-256 *or* P-384. X25519 alone stays refused, and the same rule holds when the offer is built and
   when the server has answered. A deliberate departure from RFC 9113, to be documented as such. Breaks nothing that works today.
5. **Add SecP384r1MLKEM1024 to both public profiles, second**, without a first key share.
   - Gains: a peer that has it and not X25519MLKEM768 gets a hybrid in place of P-384 alone, and there is a hybrid with a classical half that nobody doubts today.
   - Not first: our servers would ask most clients for another share on every connection, and there is no resumption. A share is 1665 bytes.
   - Mind: `shared_by_default()` would share it at once, and the private profile has to go on doing so. Public and private ends then have a group in common, which `HANDSHAKE.md` and
     `CHANGELOG.md` deny.
   - Up: if ML-KEM-768 or lattices of that size come into doubt, or X25519 is shown to be practically broken, it goes first.
6. **Private authentication: keep P-384 as the default, and write down when that ends.** Whichever is first:
   - composites of ML-DSA with a classical signature have assigned code points in TLS and a second implementation to test with;
   - the time left before a date that applies is no longer than it takes to replace the keys and anchors in use;
   - a credible published result, not only an official one, puts 384-bit curves below about 120 bits. Then ML-DSA alone.

   Recommend `PrivateAuthentication::MlDsa` for new installations whose anchors outlast 2028. ML-DSA alone as the default would rest on lattices alone, which the private profile avoids for key agreement.
   The README's sentence that TLS has no code points for composites needs care: draft-ietf-tls-composite-mldsa proposes some and is in last call.

### On a date: the issuer rule (issue 4)

7. **`IssuerPolicy::default` becomes `refuse_p256()` in a version released in early March**, not on March 15: a program has to be rebuilt to have it.
   - **Changed by the check of the wording:** Chrome reserves "moving this date earlier", perhaps "with less notice than we would normally give". So have the change finished and tested by the survey in
     mid-January, and follow at once if Chrome moves. Early March stays the plan if it does not.
   - Mid-January: repeat the strict survey. Cloudflare wants its managed certificates on P-384 by 01-15.
   - Before 02-23: private authorities, and Windows, which drops P-256 roots that day.
   - Early March: survey again, release. Name what has not moved.
   - Breaks today: 15 of 115 public addresses on 12-22, GitHub no longer among them, api.anthropic.com still. Also private P-256 authorities (exempt them with
     `only_private_p256`, not with `accept_p256`), client certificates below such an authority, and a `platform_verifier` of one's own.
   - Protects from: forged certificates under a P-256 authority.
   - Earlier: a practical break of P-256, an earlier date from Chrome, or a survey without failures.
8. **P-256 leaves**: survey and decide during 2027. 40 of 127 peers had one. Measure `no_256_bit_authentication()` together with `no_256_bit_key_exchange()`: the first alone
   switches the ECDSA suites of TLS 1.2 off.

### Prepared behind a setting

All there: `no_256_bit_key_exchange()` (complete with item 4), `hybrid_only()`, `no_256_bit_authentication()`, `IssuerPolicy::refuse_p256()`, `PrivateAuthentication::MlDsa`.

**If a practical break of a 256-bit curve is published**, the public client drops that curve the same day, whatever that costs. If it is the whole class, both go: of the peers looked at, GitHub, ghcr.io, Peppol,
Loggly and Ivory are then out of reach until they change. The two curves are not tied to each other.

### Only watched

- P-384 and RSA: papers that lower either, and the dates of NIST and BSI.
- GitHub's key exchange. When it has the hybrid or P-384, most of the reason for short curves in the client is gone.
- draft-ietf-tls-mldsa (approved, with the RFC editor) and composites.
- Merkle Tree Certificates: Let's Encrypt aims at February 2027 (secondary source), Firefox at the first quarter. That is the public web's way to post-quantum authentication, and straumr has nothing for it.

### Nothing

SFTP, tokens, proxy logins, bulk ciphers and hashes, P-521 in chains, static RSA or FFDHE for TLS 1.2, an automatic second dial with a weaker policy.

## 4. The spar

What Codex changed: my reason for X25519 in the client was wrong (nobody in the survey needs it), the consequences of the second hybrid for `shared_by_default()` and for public and private ends, early March in place of March 15, a review of
P-256 leaves, the narrower HTTP/2 rule, the trigger of the migration window.

What it gave up: removing X25519 from the client, once measurement showed that the traffic goes to P-256, and ML-DSA as the private default.

**Left open: nothing on the decisions.** Two things neither of us could settle: which clients the public servers of straumr users have, and whether P-384 or ML-DSA is likelier to fail within the life of an anchor. Codex named a server configuration
(nginx with OpenSSL, `ssl_ecdh_curve X25519:secp384r1:prime256v1`, TLS 1.2) for which dropping X25519 alone would gain P-384. The two peers of that kind that I tried went to P-256.

## 5. Sources

**Read**: the text itself. **Checked**: exact passages asked for word by word, see section 6. **Summary**: opened by the fetch tool, of which I saw the summary and its quotations. **Second hand**: known only from somebody who quotes or
reports it.

1. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/ - second hand: from Mozilla and Valsorda, and from Codex, which opened it
2. https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF - second hand: from Valsorda. 403 for me and not opened by Codex either
3. https://words.filippo.io/nsa-advisory/ - summary
4. https://blog.google/security/keeping-https-connections-safe-in-chrome/ - checked
5. https://blog.mozilla.org/en/mozilla/post-quantum-transition/ - checked for the sentences on algorithms
6. https://www.anthropic.com/news/joint-statement-cryptography - summary
7. https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c - checked
8. https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html - summary
9. https://cyber.gouv.fr/documents/872/ECC256_annexe.pdf - read, all of it. The notice itself, https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/ , came back empty for me: second hand, from Codex
10. https://www.openssh.org/txt/release-10.7 - summary
11. https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography , the same at https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography - checked, both pages
12. https://csrc.nist.gov/projects/crypto-transitions - checked
13. https://csrc.nist.gov/projects/crypto-transitions/timelines - checked. Its data as CSV - read
14. https://www.nbcnews.com/politics/national-security/weeks-speculation-nsa-identifies-vulnerable-cryptographic-algorithms-rcna617096 - summary. It carries the Reuters article. The Reuters page itself, https://www.reuters.com/business/finance/after-weeks-speculation-nsa-identifies-vulnerable-cryptographic-algorithms-2026-12-30/ , could **not be opened**
15. https://www.nextgov.com/cybersecurity/2026/12/us-officials-detail-cryptography-most-risk-recent-ai-labs-discoveries/418028/ - summary
16. https://cyberscoop.com/federal-agencies-warn-mitigate-encryption-algorithms-post-quantum-immediately/ - summary
17. https://news.ycombinator.com/item?id=51125724 - read, as a copy of the page that arrived as a message in the session of this agent and that the coordinator does not know of.
    The fetch tool also opened the page, in summary and not to its last part. The three comments used here (eterm, Chance-Device, cgio) were looked up on the page
    again afterwards and are there. They stand under speculation, and no conclusion rests on them
18. https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html - summary
19. https://research.cafesecurity.com/pqc/december-2026/ - summary
20. https://cryptosec.com/cryptanalysis/ai-elliptic-curve-papers-december-2026/ - summary
21. https://symbolic.software/blog/2026-12-31-usg-post-quantum-follow-up/ - summary
22. https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o - checked

Also used: https://postquantum.com/post-quantum/is-p256-broken/ (summary), https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md (Windows, search results only; the date is also in the summary of [8]),
https://www.rfc-editor.org/rfc/rfc10024.html and https://blog.cloudflare.com/pq-your-domain (second hand, from Codex).
Search results only: Apple's date, Edge's date, the plans of Let's Encrypt, the state of draft-ietf-tls-mldsa and of the composites (Codex opened both drafts' pages).
The code, `notes/tls-report.md` up to its list of certificates, issue 4 and the handshakes of today are first hand.

Not opened: BleepingComputer and Axios (403), the New York Times, the papers themselves, the posts of Let's Encrypt, Apple and Edge. Of the TLS libraries (rustls, BoringSSL, OpenSSL, Go) I found in search results no change of
the upstream defaults against X25519 or P-256, and have not read their changelogs. Downstream, OpenShift and Chainguard are at it.

## 6. Checked wording

Checked on 2026-12-31. How each was read:

- **File**: the document itself, downloaded and searched as text. The texts are in `research/crypto-transition/` (gitignored).
- **Pages agree**: the fetch tool does not hand over the text of a web page. It was asked for the exact words in short pieces, and two separately published pages gave the same words.
- **One page**: the same, but there is only one page. It was asked at least twice with different questions, and the answers agreed. That is weaker: open the page in a browser before a verbatim quotation goes out.

web.archive.org cannot be reached from here, so nothing was compared with an archived copy.

### The joint statement

"USG Follow-Up Joint Statement on Post Quantum Cryptography", released 2026-12-30, by ODNI, ONCD, NSA, CISA and NIST. No numbered sections.
https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography and
https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography . Pages agree, except where noted.

| Fact | Words |
|---|---|
| The list | "We are advising that the following cryptographic algorithms should be migrated to PQC on an accelerated timeline to ensure the security of sensitive information:" "DSA (Digital Signature Algorithm)"; "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)"; "Elliptic Curve Pairing-based cryptography"; "Cryptography based on Prime Field Elliptic Curves other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)" |
| Immediately | "Of the above, DSA, the deprecated Diffie-Hellman groups, and pairing-based cryptography are the most vulnerable and should be mitigated immediately by configuring or updating to approved cryptography, implementing other compensating controls which eliminate exposure to adversary attack, and/or adding layers of protection until full configuration or updates can be implemented." |
| Quickly | "Elliptic curve cryptography should be quickly transitioned in accordance with NSA's CSA and guidance from NIST and CISA." |
| P-384 and P-521 | Only the exception in the list above. No reason is given |
| Interim | "Where needed as an interim step, industry should migrate to algorithms that remain approved in NIST's revised cryptographic algorithm guidelines." |
| Why | "mathematical discoveries by US frontier SI labs have revealed novel findings that pose a risk to some traditional public key cryptography" (CISA writes "U.S.") |
| Urgency | "Our assessment has not changed, and this call for accelerated Post Quantum Cryptographic (PQC) migration should be treated with an increased sense of urgency and prioritization." (one page, NIST) |
| Not in it | "X25519", "Curve25519", "RSA", "ML-KEM", "hybrid", "2027", "2030": reported absent on both pages. No deadline |

May be said: the statement names P-256 and Ed25519 and describes a class to which Curve25519 belongs. May not be said: that it names X25519, that it judges RSA or hybrids, or that it asks for elliptic curves to be dropped "immediately".

### NIST: status and dates

"Cryptographic Algorithm Transitions", last updated 2026-12-30, https://csrc.nist.gov/projects/crypto-transitions , and its page "Transition Timelines", /timelines . Pages agree.

| Fact | Words |
|---|---|
| Now | "elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. NIST recommends migrating off these curves now. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are disallowed." |
| After 2027 | "After December 31, 2027: those elliptic curves are disallowed. The only exception is legacy use: verifying signatures and recomputing keys for information that is already protected." |
| After 2028 | "After December 31, 2028: other quantum-vulnerable public-key algorithms, such as RSA and elliptic-curve cryptography on P-384 and larger curves, are deprecated." |
| After 2032 | "After December 31, 2032: quantum-vulnerable public-key algorithms are planned to be generally disallowed." |
| What it replaces | "The statuses and dates on this page supersede the transition guidelines in SP 800-131A and NIST IR 8547." |
| Why | "Continued progress toward a cryptanalytically relevant quantum computer, along with cryptanalytic advances recently disclosed by U.S. frontier SI labs that affect traditional public-key algorithms, has made the migration to post-quantum cryptography (PQC) more urgent." |
| May change | "NIST will update this page as it assesses new research results and risks." |
| Deprecated (/timelines and the JSON data) | "May still be used in the specified manner but may present some level of security risk. Relying parties must carefully assess this risk." |
| Disallowed (/timelines and the JSON data) | "No longer allowed for the stated purpose." |

The data behind it, https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv , linked from /Download (page dated 2026-12-30). **File.** Columns "Through 2027", "2028-2032", "2033 and later":

| Row | Status |
|---|---|
| ECDH, "Curve: P-224, P-256, K-233, K-283, B-233, B-283", "New key establishment" | "Deprecated", "Disallowed", "Disallowed" |
| ECDSA, "Curve: P-224, P-256", and EdDSA, "Curve: Ed25519", "Signing" | "Deprecated", "Disallowed", "Disallowed" |
| The same, "Verifying" | "Deprecated", "Legacy use", "Legacy use" |
| ECDH and ECDSA, "Curve: P-384, P-521", new keys and signing | "Acceptable", "Acceptable through Dec. 31, 2028; Deprecated after Dec. 31, 2028", "Disallowed" |
| RSASSA-PKCS1-v1_5 and RSASSA-PSS, "Modulus: ≥ 2048 bits", signing | the same as P-384 |
| "Elliptic-curve DH and MQV not conforming to SP 800-56A", "New key establishment" | "Disallowed" in all three |
| ML-KEM and ML-DSA, "All uses" | "Acceptable" in all three. "NIST recommends using ML-KEM-768 as the default parameter set", "NIST recommends using ML-DSA-65 as the default parameter set" |

So P-256 and P-384 fare the same in key agreement and in signatures. Binary curves of 409 and 571 bits are deprecated now too: "from 384 bits" is right for P-384 and P-521 only.

### NIST: X25519 and hybrids

| Fact | Words | Where |
|---|---|---|
| A disallowed scheme may stay in a hybrid | "After initiation is disallowed, the scheme can still be one input to an approved composite (hybrid) key-establishment technique, such as one that combines it with ML-KEM, as long as another input comes from an approved key-establishment scheme." | the same CSV, rows for ECDH, finite-field DH and RSA. File |
| The other input need not be approved | "The generic composite key-establishment technique is allowed, even if T is derived from an unapproved source (including a disallowed algorithm)." | IR 8547, October 2026, section 3.2.1, https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf . File |
| | "as long as at least one of the inputs to an approved composite (i.e., hybrid) key-establishment technique comes from an approved key-establishment scheme, the combination can be FIPS 140-validated, even if other inputs are disallowed" | IR 8547, section 4.1.2. File |
| | "This publication approves the use of the key combiner (14) for any t > 1 if at least one shared secret (i.e., S_j for some j) is generated from the key-establishment methods in SP 800-56A [1] or SP 800-56B [2] or an approved KEM." | SP 800-227, September 2025, final, section 4.6.2, https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf . File |
| Hybrids are temporary | "hybrid solutions are typically expected to be temporary measures that lead to a second transition to cryptographic tools that use only PQC algorithms" | IR 8547, section 3.2. File |
| X25519 is not an approved curve there | "The ECC domain parameters for key establishment for U.S. Government applications shall be selected only from the elliptic-curve domain parameters in SP 800-186 that are listed in Appendix D". Table 24 has P-224 to P-521 and K- and B- curves. Curve25519 does not occur in the document, which warns that additions may appear in FIPS 140 guidance (IG D.13, not read) | SP 800-56A Rev. 3, https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf . File |
| The hybrid group and NIST | "for X25519MLKEM768, the ML-KEM implementation must be certified"; the document calls these "informal notes" | RFC 10024, section 5, https://www.rfc-editor.org/rfc/rfc10024.txt . One page, asked only once |

X25519MLKEM768 may stay by these rules. The conclusion is ours: write it as "NIST's rules allow a classical input that is not approved or no longer allowed beside ML-KEM", not as "NIST approves X25519MLKEM768". For signatures the CSV says the same of a
"dual signature, as long as at least one other component algorithm is approved for signature generation". File.

### NIST: what the new dates replace

IR 8547, "Transition to Post-Quantum Cryptography Standards", October 2026, final. **File.** Tables 2 and 4: ECDSA, EdDSA, RSA, DH and MQV "Deprecated after 2030", "Disallowed after 2035". Superseded by the page above, for the dates; do not cite it for them.
Section 4.1: SP 800-131A "describes the transitions associated with the use of cryptography by Federal Government agencies to protect controlled unclassified information".

SP 800-131A Rev. 3: the CSV cites it in nearly every row, but the address of a final version answers 404, and the JSON data gives it no date and no URL ("published": null). The same holds for "IR 8547 Rev. 1".
https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd is the draft of 2024-10-21.

### Chrome

Two texts: the blog, 2026-12-03, updated 2026-12-11, https://blog.google/security/keeping-https-connections-safe-in-chrome/ , and the Chrome Root Program on the CCADB list, 2026-12-04, https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o .
They agree on date and scope, in different words. Each quotation is from one page.

| Fact | Words |
|---|---|
| Date and scope, blog | "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1) in certificate chains that lead to a root included in the Chrome Root Store." |
| Date and scope, list | "starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key." "This covers roots and subordinate CAs (including cross-certificates)." |
| Leaves, list | "Subscriber keys are not affected at this time." "A leaf certificate with a P-256 key will continue to work as long as no CA certificate in its chain uses P-256." |
| Leaves, blog | "We strongly encourage website operators to migrate their own server's keys away from ECDSA P-256" |
| Private PKI, blog | "Chrome will not block P-256 root or intermediate CAs in locally trusted private PKIs as a part of this change." |
| May change, list | "That could mean moving this date earlier, or restricting additional algorithms or key sizes, including for subscriber certificates. We may need to do so with less notice than we would normally give." |

### Mozilla

Ben Wilson, "Mozilla's PQ Transition and Intent to Distrust P-256 CA Certificates for TLS in Firefox on March 15, 2027", dev-security-policy, 2026-12-10, https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c . One page.

- "On March 15, 2027, Firefox will stop accepting publicly trusted certificate chains that include a P-256 signature."
- "From that date, Firefox will no longer trust intermediate or root certificates that use a P-256 key."
- "The change does not affect leaf certificates that contain P-256 keys."
- Private roots are not mentioned, apart from the words "publicly trusted".

Mozilla blog, 2026-12-03, https://blog.mozilla.org/en/mozilla/post-quantum-transition/ . One page. "We will continue to prefer X25519MLKEM768 where possible, but promote the use of the stronger P-384 elliptic curve ahead of X25519 and P-256 where hybrid PQ is unavailable."

### Do not publish

Not confirmed in the words of the source:

- **NSA advisory PP-26-4956 [2]**, all of it: 403. That covers "elliptic curves other than P-384 or P-521", RSA 3K or P-384 for roots, and the remark on hybrids. The statement of 12-30 has the exception for P-384 and P-521 in its own words, use that.
- **The statement of 2026-12-02 [1]**: 403. That covers "do not present an immediate and widespread threat".
- "NIST has published SP 800-131A Rev. 3", or a date for it.
- "NIST approves X25519MLKEM768", "NIST names X25519", and "NIST has disallowed X25519" as statements of NIST. They are readings.
- The dates of Apple, Edge and Windows (01-15, 02-23, 03-15).

Not part of this check, so still as section 5 marks them, and not to be published without one: BSI, OpenSSH 10.7, Anthropic and OpenAI, the press, Schneier, the papers, Let's Encrypt, Cloudflare, the TLS drafts. ANSSI's annex [9] was read as a file, and its footnote
says what section 1 quotes.
