# Chosen numbers, their homes and the texts that repeat them

Work on the numbers that somebody chose: limits, budgets, thresholds and defaults, where each is written, which rule of `brokkr.toml` guards it, and what checks the copies in guides and rustdoc. It touches every crate, but each entry can be done by itself. A number that is wrong today is in `bugs.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# Inventories

## SET-001 - The performance choices of the ciphers and digests have no list

*Hygiene hunt, `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

12. **There is no inventory of performance choices.** The ownership checks described in `docs/lints.md` and exemplified by 75be4664 cover other crates. Here the following choices are scattered, several inside functions.

| Owner today | Choice |
|---|---|
| `cipher/cbc.rs::decrypt` | W of 16 AES blocks per scratch window |
| `cipher/gcm/mod.rs::gctr` | WINDOW of 1024 bytes |
| `cipher/gcm/fused_x86.rs` and `cipher/wide_x86.rs` | LAG of two groups and G of eight vectors |
| `cipher/chacha20.rs` | Scalar tails up to 64 bytes for AVX-512 and 128 each for AVX2, XMM and NEON |
| `cipher/poly1305.rs` | Two and four stripes at 64 and 512 bytes, AVX2 and IFMA at 256 and 384 |
| `hash/sha512.rs::x86_backend` | AVX2 from two blocks |

Give independent tuning choices a crate-private home with units, architecture, rationale and benchmark names. Keep structural widths with the kernels and list them separately where changing them entails rewriting a schedule. Equal cutoffs measured for different backends need not move together. Enforce ownership with a scoped source rule for dispatch thresholds and scratch windows, plus const checks for nonzero windows, whole blocks and minimum group counts. For example, GCTR rounds a chunk up to 16 inside an array of WINDOW bytes. A nonmultiple would panic on a full window. Express it in blocks. No production environment knobs are needed.

## SET-002 - The work budgets of RSA are spread over four files

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**RSA work budgets.** A reader of `rsa/mod.rs` finds the accepted and generated key sizes in `RsaPolicy`. The rest of the work limits take a search through `rsa/keygen.rs` (64 rounds, a window of 32,768, eight windows and 512 pairs), `bignum/prime.rs` (sieve bound and 128 draws, also used by EC through `ec/values.rs`), and `rsa/private_op.rs` (refresh every 64 uses and an unrelated literal 64 in `find_blinder`). The last two can change independently. Give each budget a name under its operation, with one internal index of limits and their rationale. Keep the common sampler under bignum. Put its draw budget there with it. Keep algorithm requirements fixed. No application setting is needed. A scoped brokkr owner rule like the ones introduced in 75be4664 can catch new limit declarations and literal retry ranges outside the owners. Use the existing rejection callbacks to test the final permitted attempt and exhaustion separately. Keep the ML-DSA 821-attempt expectation in `mldsa/sign.rs::last_attempt` independent of `ATTEMPTS` as a check on the chosen specification revision.

# Numbers with more than one owner

# Texts and checks of texts

