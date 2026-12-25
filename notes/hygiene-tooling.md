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

## TOOL-021 - Vectors and fixtures follow different rules of provenance

*From `tooling`; paths relative to the repository.*
*Converters check their input with `assert`, or not at all.*

- `crates/straumr-tls/testdata/mldsa/convert.py` verifies the SHA-256 of each pinned input with
  `assert`. `python3 -O` or `PYTHONOPTIMIZE` removes it, and with it every other sanity check of
  the file, among them that prompts and answers belong together. No argument gives an `IndexError`.
- `crates/straumr-tls/tools/wycheproof/convert.py` converts whatever commit is checked out, and writes it
  into the headers. All files say `3fa63dd0...` today, as does `NOTICE` twice, but the script has no pin, so a
  rerun from a newer checkout silently mixes or moves them. It also does not remove a file whose name has left
  `INCLUDE`.
- Only `public_suffix_list.py` has both a pin and `--check`.

These vectors decide whether the crypto is right, so a wrong one is worth an explicit refusal. Fix: the
same shape for all three: pinned input, `--check` that compares with the tree, `sys.exit` with a
message. Enforceable: a unit test can compare the commit in each vector file's header with
`NOTICE`, as the one for the suffix list does; the comparison with upstream needs the upstream files.

The input of the ML-DSA converter is the `testdata` directory of a third project (rscrypto), and the test
`mldsa/tests.rs` for RFC 9881 looks for that project under `research/`, which is ignored by git and does not
have it here. So the vectors cannot be rebuilt or that test run from what is documented. `NOTICE` names the primary sources with
commits; the converter should take those.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Three provenance rules for four sets of vectors.*

| Set | Converter | Input pinned | Output pinned |
|---|---|---|---|
| ML-DSA | `testdata/mldsa/convert.py` | `sources.sha256`, checked | SHA-256 in `mldsa/vectors.rs` |
| Wycheproof | `tools/wycheproof/convert.py` | no; writes the commit into the header | count of cases only |
| ML-KEM ACVP | none, copied (NOTICE) | commits in NOTICE | count of lines |
| `ec-explicit`, PEM fixtures | none | a comment | no |

An edit to an expected value in a Wycheproof file changes no count. A test would
most likely fail, but the edit could as well be made to let one pass, and nothing
marks it. All files name the same upstream commit; nothing checks that either.

Do for all what ML-DSA does: one `testdata/SHA256SUMS`, checked by a script in
`brokkr check`, and the Wycheproof commit pinned in the converter and compared with
the checkout, where it now records whatever `HEAD` is. The converters should live in
one place; one is in `tools/`, one inside the data it writes. `convert.py` for
Wycheproof also does not notice a dirty checkout.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `rfc9881_local` (`mldsa/tests.rs`) reads
  `../../research/rscrypto/testdata/mldsa/rfc9881`, a gitignored checkout that is
  not in this tree. `rfc9881_encodings` already pins the same encodings by digest.
  Its three "inconsistent" key files are the only thing it adds, and those are
  covered by constructed cases. Delete it.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Where a fixture came from is told for some.*

The PSS certificates have their `openssl` commands in a comment, `testdata/mldsa` and `wycheproof` have converters and hashes. `ec-explicit/`, the
512-bit pair and `p256_pkcs8_openssl_default.pem` have the version or the kind of command only, at the test that reads them. A list
in `testdata/` with the command for each would let somebody make them again. I found every file for this scope in use. Enforce: a script check that each file in
`testdata/` is named in that list and in some source.

## TOOL-033 - Nothing measures the arithmetic of P-256

*From `tls-pubkey` and `tooling`; paths relative to the repository.*

The timing tests inside `straumr-tls` are gone, since `brokkr bench` replaced them. Two of them measured what no bench
does: the field and the group operations of P-256. ECDSA, ECDH and RSA signing have no bench of their own either, and
show only as part of a handshake. If somebody works on that code, `devtools/bench/src/crypto.rs` is the place for one.

## TOOL-040 - The scripts themselves are not tested

*From `tooling`; paths relative to the repository.*

`check_deps.py` tests its licence parser on every run. The others have nothing that shows they can fail:
`check_workspace.py`, `check_package_files.py`, `check_release.py`, `ci_required_tests.py` (which decides whether a platform counts as tested) and
`ci_doctest_runner.py` (which decides whether a hang is noticed). TOOL-001 is what that costs. A `scripts/tests/` with a small broken
workspace and a few JUnit files, run by a script check.
