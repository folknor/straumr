# Hygiene findings: certificates, trust and protocol of straumr-tls

Everything whose fix lands in `straumr-tls`, or in the DER of `straumr-crypto`: X.509,
trust, the protocol engines, the configuration, the drivers and the ureq
connector.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

Since then the cryptography has become `straumr-crypto`. Where an entry gives paths relative to
`crates/straumr-tls/src/`, those of `algorithm_oid`, `bignum`, `cipher`, `cpu`, `ct`, `der`, `ec`, `hash`,
`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.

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

## TLS-006 - `Error::Malformed` says nothing, some two hundred times

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

The readers and builders under `x509/` use `Error::Malformed` throughout. It carries no field, no rule and no position, and `Display` is "malformed X.509 structure". So a refused peer is
`CertificateReason::Malformed(Some(Malformed))`, the diagnostic event is `CertificateRejection::Malformed`, and an operator learns
that something in 2 KB of DER is wrong. Rule 6 of `reference/error-model.md` says of our errors: "They say which field broke
which rule." This one does not. It is a unit variant, so the information is lost where it is known. The comments at the sites
already hold the text.

Move: `Malformed(Fault)` with a closed, `Copy` enum of rules ("empty subjectAltName", "duplicate extension", "notBefore after
notAfter", "explicit FALSE", ...). It holds no text of the peer's, so rule 6 stays intact, and tests could pin the reason
instead of "is malformed", which today passes for the wrong cause as well. Enforce: by the type, as a unit
`Malformed` no longer exists.

Bench: N/A

## TLS-012 - The limits of the TLS crate have several homes, and no page lists them

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*
*`limits.rs` promises every bound and does not have every bound.*

"Every bound the TLS engines and drivers place on what a peer may send or make them hold." Missing:

- `KEY_UPDATE_SOFT_LIMIT` (`crypto/aead.rs`) and the AES-GCM cap `23_726_566` (`crypto/suite.rs`).
  The relation that `updates_for_write` relies on, soft limit below the cap, is asserted in a test
  module, against a second copy of the number.
- `MAX_CERTIFICATE_ENTRIES`, from `pki`, enforced in `codec/certificate.rs`.
- `PSK_BINDER_MIN` in `codec/extension.rs`.

`tls-limits-owner` cannot notice. It wants `MAX_` or `MIN_` at the start of the name and the
declaration at the start of a line, so a suffix, another word, or a constant inside a function or
module passes. `codec/certificate.rs`, `codec/record.rs`, `codec/mod.rs` and `crypto/` are not in its
paths.

Move: bring the key update threshold and its assertion into the module, or explain which
bounds live elsewhere and why. The certificate count, for example, belongs to `pki`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*There is no list of the tunables, and the ones that are fixed cannot be found.*

`tls/limits.rs` is a good owner for what engines and drivers enforce, and `tls-limits-owner` holds it. What is outside:

| Value | Where | Why the lint misses it |
|---|---|---|
| `Backoff::FIRST` 50 us, `Backoff::LONGEST` 10 ms | `stream/signing.rs` | indented, and named neither `MAX_` nor `MIN_` |
| `MAX_CHAIN` | `tls/identity.rs` | the path is not listed |
| 64 for the record size limit | `tls/config.rs` | an associated constant named `MIN` |

`SIGNER_WAIT_SLICE` is in `limits.rs`, and the backoff of the same wait is not. Neither are the two limits on threads for
verifiers that block, `CHECKS` in `stream/crew.rs`: a test beside it holds the rustdoc of `VerifierLimit` to the numbers,
and nothing holds `HANDSHAKE.md`, `docs/tls-trust.md` and the rustdoc of `TlsStream::new_async`, which name them too. The lint's pattern anchors at the start of a
line, so any constant in an `impl` gets past it.

For a caller: none of the bounds can be changed (1 MiB of quiet bytes, 4 MiB queues, 128 KiB of handshake,
64 KiB of hello, 512 KiB while a signer works). That can be the right choice, but no page says "these are fixed on purpose", and
`docs/timeouts-and-errors.md` mentions TLS readiness but has no table for straumr-tls. It leaves the reader
to work out that the stream relies on the caller for its deadline.

Move: these constants into `limits.rs`, widen the lint to `^\s*(pub..)?const \w+` with an allow list or at least drop the anchor and add `tls/identity.rs` and `tls/config.rs`, and add a section for the TLS crate to the timeouts page. Enforced by: the wider textlint.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*The budgets of trust have several homes.*

- `x509/limits.rs`: the path and parse limits.
- `tls/limits.rs`: calls itself "every bound the TLS engines and drivers place on what a peer
  may send".
- `x509/ocsp.rs`: `DEFAULT_MAX_AGE`, 24 hours.
- `system/windows.rs`: `REVOCATION_MILLIS`, 5 seconds.
- `roots.rs`: `MAX_HASHED_FILE_BYTES`, declared inside a function.

The textlint `tls-limits-owner` covers `conn/` and a few files, and leaves out `tls/pki`,
`roots.rs` and `system/`. Somebody who asks what can be tuned about trust finds no list. The
guide lists the search budgets but leaves out the policy tree (1000 nodes), the entries of a
policy extension (256) and the attributes of an RDN (8), each of which can refuse a chain.

Two of these numbers are related and nothing says so to the compiler.
`VERIFY_LIMITS.certificate_bytes` and `MAX_HANDSHAKE_REASSEMBLY` are both `128 * 1024`. The framing of a Certificate message leaves less space for its entries than either
the per-certificate limit or the 512 KiB chain limit. Both can bind outside a handshake.

Repair: one module for trust with every bound and its relations. Generate the section of the
guide from it, or check the numbers against it by a test.

Enforce: extend the paths of `tls-limits-owner`, plus `const _: () = assert!(..)` for the
relations, as `tls/limits.rs` does already.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Limits outside `limits.rs`, and their numbers copied into prose.*

`x509/limits.rs` holds "fixed bounds for X.509 parsing and path verification". Elsewhere:

- `sct::MAX_SCTS` (32);
- 20 octets of magnitude in `Tbs::serial`, versus 20 INTEGER contents octets including sign padding
  for newly issued serials and list numbers. External CRL and OCSP serials can be wider;
- OCSP nonces of 32 to 128 octets in requests and 1 to 128 in responses, 32 for a random one;
- `DEFAULT_MAX_AGE` in `x509/ocsp.rs`;
- `Pbes2Params::MAX_SALT_LEN` and the configurable iteration bounds in `Pbes2Limits`.

The numbers are copied into text that nothing keeps in step: `ParseLimit` (64 extensions, "256" twice),
`certificate_policies` and `policy_mappings` ("At most 256"), the certificate size limit in the trust guide ("128 KiB"). `ParseLimit` is the public answer to "how much?", and it has the number only in prose. Move: public
associated constants, or `ParseLimit::max(self) -> usize`, which `Display` can then print (rule 6 allows numbers), and rustdoc
that links them. Enforce: `tls-limits-owner` in `brokkr.toml` does this for the engines; its `paths` do not include `x509/`
or `straumr-crypto/src/der/`. Inline numbers escape it.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*The answer to "what does this module limit or tune" is spread.*

`docs/tls-trust.md`, "Path limits and search budgets", has about half of `VerifyLimits`: certificates, bytes, depth, signatures, expansions,
closures and comparisons. It is a hand copy of `x509/limits.rs`, checked by `scripts/check_tls_evidence.py` under `tls-evidence`. The section leaves out the limits of 64 extensions,
256 policy entries, 1,000 policy nodes and 8 attributes in an RDN. It also omits the SCT and PBES2 bounds. The caller can see a parse limit without its value. Move: `ParseLimit` can give the value, and the table in `docs/tls-trust.md` gets the rest. Enforce: a unit test
that finds each number of `VERIFY_LIMITS` in that section, as `public_suffix.rs` reads its notice and generator.

Bench: N/A

## TLS-023 - Whether an exported private key is wiped depends on its type

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*The same secret is wiped or not, by key type.*

`PrivateKey::to_pkcs8_der` of ML-DSA returns `Zeroizing<Vec<u8>>`. The ones of RSA, ECDSA and X25519, and the two for SEC1 and PKCS#1,
return `Vec<u8>`, and `into_plain` exists to take the wrapper off. The PEM writers wrap the result again
(for example, `Zeroizing::new(self.to_pkcs8_der())`), and an application that does not know has the key left in freed
memory. All `*_pem` functions return a `String`. Reading is alike: `base64_decode` and `pem_decode` build the bytes in a
`Zeroizing` buffer and return a plain one.

Inside, two spellings of the same care exist: `Zeroizing::der_tlv` and `der_concat` (RSA, ML-DSA), whose comment says why, and the older
`Zeroizing::new(encode_octet_string(..))` with a hand-sized `Vec` and a loop (`encode_curve_private_key`, `to_sec1_der` and
`to_pkcs8_der` in `straumr-crypto/src/ec/boxed.rs`). The older one ends in a plain `encode_sequence`.

RSA and EC keys also have `to_pkcs8_*_encrypted`; X25519 and ML-DSA lack those methods. `AnyPrivateKey` can read
all four and write none. Move: a `Secret` return type for all of them, the `der_*` helpers everywhere, and the writers on
`AnyPrivateKey`. Enforce: the signature. A text rule for `fn to_(?:pkcs8|pkcs1|sec1)\w* .*-> .*(?:Vec<u8>|String)` would hold it.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Five ways to build a PKCS#8 key, and two promises about wiping it.*

The envelope (version, algorithm, OCTET STRING) is assembled in
`straumr-crypto/src/rsa/codec.rs::to_pkcs8_der`, `straumr-crypto/src/ec/boxed.rs::to_pkcs8_der`,
`der::pkcs8::encode_curve_private_key` (X25519) and
`straumr-crypto/src/mldsa/encoding.rs::to_pkcs8_der`; the SEC1 form in `straumr-crypto/src/ec/boxed.rs` is a fifth of the
same shape. RSA and ML-DSA use `Zeroizing::der_tlv` and `der_concat`. EC and X25519
size a `Vec` by hand and `extend_from_slice`. All four need the same care, and the
helpers that give it exist in `straumr-crypto/src/der/writer.rs`.

The results differ as well: ML-DSA returns `Zeroizing<Vec<u8>>`, and RSA, EC and
X25519 return a plain `Vec<u8>` with the private key in it. The PEM writers
wrap it again; outside callers have to know. All `*_pem` forms return a plain
`String`.

One `der::pkcs8::encode(alg, params, key) -> Zeroizing<Vec<u8>>` for all four.
Enforceable by return type: private key material leaves only in `Zeroizing`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Raw secret bytes leave the types in three ways.*

- `BoxedEcdsaPrivateKey::to_bytes` returns `Zeroizing<Vec<u8>>`.
- `X25519PrivateKey::to_bytes` returns `[u8; 32]` and tells the caller to wipe it.
- `MlKem*DecapsKey::to_bytes` returns `[u8; 2400]` or `[u8; 3168]`, likewise.

Imports have the same split: `X25519PrivateKey::from_bytes` and
`MlKem*DecapsKey::from_bytes_validated` take the array by value, so a copy stays
with the caller, while `from_seeds` and ML-DSA borrow. Return `Zeroizing` and
borrow on import.

Bench: N/A

## TLS-038 - Two refusals before the judgement of a certificate give no event

*Paths relative to `crates/straumr-tls/src/tls/`. From reading, not run.*

`TlsPeerRefused` is told where a judgement ends, by `Judgement::settle` in `pki/judgement.rs`. Two refusals
that are an `Error::Certificate` come before there is a judgement, and no event has them:

- When a TLS 1.2 server sends an empty certificate list, `on_certificate` in `conn/client12.rs` returns
  `CertificateReason::Missing`. The TLS 1.3 client returns `Decode` for the same input.
- In `codec/certificate.rs`, `CertificateList::decode` rejects a list of more than 64 certificates
  with `CertificateReason::Limit(PathLimit::CertificateCount)` before the engine judges the chain.

Move: let the TLS 1.2 client keep an `Option<CertChain>` and have `judge_server` refuse none. For the second, either the
decoder says that there are too many without calling that a refused certificate, or it goes with SHR-006, whose event for
the end of a connection would have both.

Bench: N/A

## TLS-050 - Production never has a policy requirement, and tests run another verifier

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*

`pki/policy.rs` begins: "used to decide whether a validated certification path satisfies a
caller-supplied policy requirement." No caller can supply one. `PolicyOptions` is
`#[cfg(test)]`. Outside tests `PolicyState::new` fixes the four inputs at "no requirement", and
`user_set` is always `None`, so most of `has_acceptable_policy` is unreachable.

The machinery itself is needed, since a CA can demand a policy. The user set is not.
Worse for confidence, `Verifier` and `PolicyState::new` have an extra field and an extra
argument under `cfg(test)`. What the unit tests exercise is not what ships.

Repair: decide. Either offer the inputs in `CertificatePolicy`, which some closed networks
need, or drop the user set and test with constraints in certificates alone.

Enforce: a textlint against `#[cfg(test)]` on a parameter or a field in `tls/pki`.
`CheckTime::Skip` is a third switch of the kind: it turns off validity checks and exists only
in tests.

Bench: PARTLY - `brokkr bench web-verify --staple none`, wall, and kv.allocations_per_op with `--build allocations`: the leaf and its issuer have certificatePolicies, so the policy state is in there, under the signatures. Missed: a caller's policy requirement, which nothing can set, and the state by itself.

## TLS-053 - Some codes of macOS are still only typed by hand

*From `tls-trust`; paths relative to `crates/straumr-tls/src/system/`.*

A test on macOS compares eight codes for trust and certificates in `macos_decide.rs` with the headers of the SDK. The
operational codes there have no such check. Neither have the keys that `SecTrustCopyExceptions` uses ("SHA1Digest",
"SSLHostname" and so on), which Apple does not document. If a release of macOS renames one, the exemption of the name
starts to refuse and an unknown issuer loses its reason. Both fail closed, and only the workflow for macOS would show it.

Bench: N/A

## TLS-065 - No limit can be changed, by an operator or by a test

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The receive budgets in `limits.rs` are fixed at compile time. Two consequences:

- A deployment with something larger, a long ML-DSA chain with staples or a proxy that sends
  thousands of tickets, meets `MAX_HANDSHAKE_REASSEMBLY` or the quiet budgets and has no setting.
  `Identity::new` accepts a chain of up to 16 MiB (`MAX_CHAIN`), and its rustdoc warns that our own
  engines read 128 KiB.
- Tests exercise the full output cap, peek buffer and quiet message count. The rejected early-data budget is one exception.
  `skip_rejected_early_data(budget)` takes it as an argument, and its tests use 64 and 1024 bytes.

Move: a `ReceiveLimits` value held by `RecordBuffers` and the selectors, `Default` from the constants,
handed in through `EngineCommon`. Which fields become public settings is a separate decision. The
compile-time relations become a `validate` at `build`, plus the assertions on the default.

Bench: N/A

## TLS-068 - Local limits are reported as faults of the message, each in another way

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

| Limit | What the operator is told |
| --- | --- |
| hello over `MAX_CLIENT_HELLO`, or an unfinished ServerHello over `MAX_HS_PEEK` | `Decode`, "TLS decode error" |
| more than `MAX_EXTENSIONS` | `Decode` |
| buffered handshake bytes over 128 KiB | `RecordOverflow`, "TLS record-size limit exceeded", though every record was fine |
| retry cookie extension body over 8 KiB | `IllegalParameter` |
| too many certificates | `Certificate` with `CertificateReason::Limit(PathLimit::CertificateCount)` |
| floods | `PeerFlood` or `QuietLimit` |
| unread plaintext | `PlaintextBufferFull` |

The error model asks that a kind name one event and whose it was, and that a limit be named. The
variant `RecordOverflow` documents only the two record bounds. A chain that is too large for us is the
likely case in practice, and its message sends the reader after the record layer or a TLS proxy.

Move: `Error::Limit(TlsLimit)` with a variant for each constant, and one function from it to the alert
that each has today.

Enforceable: if the limits come through one type (finding TLS-065), its check functions return that error
and no site chooses.

Bench: N/A

## TLS-069 - Whoever reads the error learns the kind of fault and nothing else

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Decode`, `IllegalParameter`, `UnexpectedMessage` and `HandshakeFailure` carry nothing, and cover
nearly all refusals of the engines. "TLS illegal parameter" can be any of dozens of checks: the
sentinel, a session id, an unoffered suite, a second share or an oversized retry cookie. The code knows exactly which, usually with an RFC section in the comment above the `return`,
and drops it. No diagnostic event tells it either. A handshake that fails over one of these
between two parties leaves its operator with a debugger or a capture.

`NothingInCommon`, `OfferRefused` and `Certificate` show that the crate can do better, and they are
where it matters most. This is the rest.

Move: `struct ProtocolFault { alert, message: HandshakeKind, rule: Rule }` with a fieldless enum of
rules. It is small, `Copy`, says which field broke which rule as error-model rule 6 wants, and quotes
nothing of the peer. The four variants become one. Tests that pin `Err(IllegalParameter)` today, and
would pass if another check fired first, would pin the rule.

Enforceable: by the type, since an error without a rule could not be made.

Bench: N/A

## TLS-075 - The state of a handshake is spread over options that the state enum implies

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

`Session12` was made so that "a handler that needs both takes them from one place instead of trusting
the call order". The TLS 1.3 engines and the rest of the 1.2 ones still trust it. `ClientConnection`
has `suite`, `hs`, `client_hs_secret`, `exporter_secret`, `cert_chain`, `negotiated_group`,
`pending_flight` and `certificate_answer` as separate fields
beside a `State` that determines which are set. The servers also keep optional fields such as `client_leaf_key`,
`negotiated_sig_scheme`, `ske_scheme`, `group`, `ephemeral`. The result:

- handlers use `ok_or(Error::InappropriateState)` to guard assumptions about call order;
- both TLS 1.3 engines take the pending flight in `provide_signature` after checking the state;
- cleanup by hand: `send_close_notify` lists what to drop, differently in all four engines. The 1.3
  client goes to `State::Cancelled`, and the 1.3 server has no such state and stays in `WaitClientFinished`;
- `on_client_finished` in `server12.rs` re-checks that a required certificate was seen, and says that
  the invariant otherwise depends on the order of the states.

`ClientExchange` inside `State::WaitServerHello` shows the other way: advancing drops the keys.

Move: each state carries what it needs, and what outlives the handshake goes into one
`Negotiated` value, built once at the end. This is a rewrite of the four engines' state and would
put the guarantee in the type. A server that requires a certificate could enter `Connected`
only with evidence that it verified one.

Bench: COVERED - `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.held_bytes_per_connection and kv.inline_bytes_per_connection, for what is left of the handshake; `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake, for a handshake with the new states. The hand cleanup in `send_close_notify` is not measured.

## TLS-077 - Four engines repeat what is the same for all

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

All four engines implement `is_handshaking`, `is_handshake_complete`, `close`, `abort`,
`write_tls_into`, `wants_write`, `pending_output` and `take_received_into`. Both TLS 1.3
engines also expose key update counters. The implementations repeat the forwarding to
the record layer. In `connection/engine.rs` each engine forwards calls again through
`Observed` and `SessionEngine` and builds its own `EngineReport`. The loops already have shared owners
in `conn/common.rs` and `conn/record12.rs` for `Engine13` and `Engine12`.

The TLS 1.3 client checks completion in `take_received_into` because the server can send
data while the client is still waiting for a signature.

Move: a shell `Engine<V: Version, R: Role>` that owns the record core, `Closed` and the accessors,
with the role's handlers as the only thing that differs. `Observed` is then implemented once.

Bench: COVERED - `brokkr bench tls-bulk --suite tls13-aes128-gcm,tls12-ecdhe-ecdsa-aes128-gcm --record-bytes 256`, wall, for the record paths of both versions (`feed` and `compact`); `brokkr bench tls-negotiation --versions tls12,tls13`, kv.us_per_handshake; `brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13`, kv.inline_bytes_per_connection.

## TLS-082 - `TlsServerSelected12` cannot be acted on

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

It is reported once per downgrade, with no field: not which connection or suite, and nothing to tell
two apart. Its counterpart, a server that serves TLS 1.2 to a client, has no event. A client pinned to
1.2 has none either. If the question is "who still speaks 1.2", neither side answers it. The events
of straumr-server have an `id`. The TLS engines have none to give.

Move: a completed-handshake event with version, suite, group and whether there was a retry, all
numeric or fieldless and so within the rules of the diagnostics crate, for both roles, emitted where
`Connection` first sees completion. `TlsServerSelected12` is then a special case and can go.

Bench: N/A

## TLS-085 - The engine lints miss some ways of writing the same rule

*From `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The rules in `brokkr.toml` depend on spelling and on which paths they cover.

| Rule | Passes today | Why |
| --- | --- | --- |
| `tls-limits-owner` | `PSK_BINDER_MIN` and `KEY_UPDATE_SOFT_LIMIT` | The rule checks prefixes and omits `crypto/`. |
| `tls-codepoint-owner` | The table in `codec/primitives.rs` used by `SupportedCipherSuite::offer_name` | The rule omits the codec and looks for numeric constructor arguments. |
| `tls-engine-no-expect-set` | The length checks in `crypto/schedule.rs` | The rule checks only `conn/` and requires the word "set". |

Where a type can do it (finding TLS-069), it is the better tool, since none of these
patterns could be written so that the next variation is caught.

Bench: N/A

## TLS-090 - The `io::ErrorKind` of a TLS failure is chosen at each call site

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`TlsStream::fail(kind, error)` takes both. All callers but one pass `InvalidData`, and `hear` passes `UnexpectedEof` for
`Truncated`. `into_parts` uses `other` for `OutputQueued`. `stream::invalid` and `invalid` in straumr-http's `tls.rs` are the same function
twice, and the example in the documentation of `Connection::drive` uses `other` for the same errors.

A signer that failed, no entropy, no clock reading and a verifier that could not check are all `InvalidData`, which says that the
peer sent something bad. The error model separates exactly these ("could not check is not refused"). The split exists in the crate, as
`Error::client_fault`, but only under `cfg(feature = "ureq")` and `pub(crate)`.

Move: `Error::kind()` in `tls/error.rs`, exhaustive, and `Failure::Own(Error)` without a kind. Make `client_fault`
independent of ureq and public, with a role: straumr-proxy (`ProxyTlsFault`) and straumr-http want that answer as well. Do not
add `From<tls::Error> for io::Error`, since `Error::of` relies on the stream having made the payload.
Enforced by: the signature, since a kind can then not be passed.

Bench: N/A

## TLS-094 - The rule for issuers can be set on both policy and builder

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`ClientPolicy::issuers` and `ClientConfigBuilder::issuers` write the same field, and the last call counts, whichever it was. The doc
calls it "the one part of a policy that a builder can change". straumr-http has a third, `TlsPolicy::with_issuer_policy`, over
both. It exists because `TlsPolicy::custom` hands over a finished configuration that must still be overridden, and a
policy cannot be changed after that. Move: if `to_builder` gave access to narrow the policy
(`narrow(|policy| ..)`, which can only remove), the special setter would go, since a rule for issuers is part of that. Enforced by: not
having the method.

Bench: N/A

## TLS-099 - Outside Unix the key log has almost no protection, and only the docs say so

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

On Windows neither owner nor permissions are looked at. A new file can inherit permissions from its directory that let other users
read the session secrets. The rustdoc has it in its last paragraph. Nothing at run time tells the caller, who asked for an "owner-only" file by
using this function and not `File::create`. Move: set a DACL for the owner (`windows-sys` is already there, but optional), or
refuse on systems without a check unless called by a name that says so. Enforced by: a Windows test in CI.

Bench: N/A

## TLS-104 - The blocking and the asynchronous driver each have the rules of the stream

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`push` and `drain_wire`, `receive` and `receive_async`, `tell_peer` and `send_last_alert`, `read_plain` and `read_plain_async`,
`shake_hands` and `handshake` are pairs with the same rules: what latches which direction, that
`Interrupted` is retried, that zero bytes written is an error, that an alert is told only while the output is usable, and in which
order failure, data and end are reported. The shared state (`WireQueue`, `Latch`, `hear`, `heard`, `fill`, `say_goodbye`) is already
common. What is left twice are the loops. Checks such as `usable && tells_peer(..)` are written out in both, and
both drivers repeat the checks for `Interrupted`.

I found no divergence that is not deliberate (a timeout of a read, and the wait at the end). Each later rule
has to be put in twice all the same. Move: write the loops once against `Wire`, whose `Poll` a blocking transport gives by
mapping `WouldBlock` to `Pending` with the error kept beside it, and have the blocking driver decide what a `Pending` means. That is a
real rewrite of the most delicate file here, and `stream/tests.rs` is a good net for it. Enforced by: there being one loop.

Bench: COVERED - `brokkr bench tls-stream --driver blocking,tokio,futures-io --transport memory,choppy`, wall, and kv.writes_per_record, flushes_per_record and reads_per_record; per call `--read-bytes 1` or `--write-bytes 1` with kv.ns_per_read and kv.ns_per_write. Constructors: `brokkr bench tls-connect --driver blocking,tokio,futures-io`. The alerts and the order of failures are for the tests.

## TLS-108 - Path validation and OCSP drop why a signature was refused

*Paths relative to `crates/straumr-tls/src/`. From reading, not reproduced.*

`verify_cert_against_issuer` in `tls/pki/verify.rs` turns whatever `signature_registry::verify` returned into the unit
`SignatureFault::Invalid`, which `tls/pki/search.rs` reports as `CertificateReason::InvalidSignature` and
`tls/pki/revocation.rs` as `OcspCheckError::ResponderSignature`. `OcspResponse::verify_signature_with_policy` in
`x509/ocsp.rs` turns it into the unit `OcspCheckError::InvalidSignature`. So a signature that is malformed (a wrong length,
broken DER) looks like one of another key, although the RSA, EC and ML-DSA errors tell the two apart. A handshake
signature keeps that cause as the source of `tls::Error::PeerSignatureInvalid`. Rule 7 of `reference/error-model.md` says
that a cause survives until the caller has it. The verdict is right in every case; only whoever looks for the fault, say a
CA whose signer writes a bad encoding, learns less than we knew.

Move: the reasons carry the `x509::Error` as their source, as `CertificateReason::Malformed` carries its own. Enforced by:
a test with a malformed signature in a chain and in a response.

Bench: N/A

## TLS-115 - Loading an identity reads the same certificates repeatedly

In `tls/shown.rs`, `ShownChain::of` runs `decode_checked` and then `Certificate::parse_der`
on successful inputs. In `tls/identity.rs`, `checked` parses the leaf again. Reuse the checked
fields while retaining the separate handling of unreadable links and leaf errors.
Count strict reads for a valid multi-certificate identity. The cost is unmeasured.

Bench: Compare identity construction with one and several certificates.

## TLS-116 - A rejected ML-DSA public key is described as a signature failure

In `x509/mod.rs`, both the docs and Display of `Error::MlDsa` mention only signatures.
Reading a subject key one byte short yields this error with `InvalidKey` before any signature
check. Cover keys in both places and pin the outer message and source on that input.

Bench: N/A

## TLS-117 - Direct tests missing at eight X.509 boundaries

Paths are relative to `crates/straumr-tls/src/`. The review at f790a1d found eight gaps in the tests.

- `x509/cert/parse/checked.rs` accepts a zero serial and `tls/pki/store.rs` permits it on an anchor.
  In `tls/pki/search.rs`, `candidate` refuses a peer with `InvalidSerial` before checking policy.
  Test that strict parsing and anchor installation both succeed on the same zero-serial
  certificate and that peer verification returns `InvalidSerial`.

- In `x509/cert/parse.rs` and `x509/cert/parse/inspection.rs`, outer metadata survives a broken
  TBS. Dependent fields require readable preceding names and dates. Verification requires matching algorithms. In
  `tls/pki/verify.rs`, `verify_cert_against_issuer` checks parameter syntax before policy and
  policy before the signature. Inspection cannot
  replace the strict checks in `x509/cert/parse/checked.rs`. Extend `inspection_order_does_not_hide_readable_fields`
  to inspect a bad serial, name, date or signature parameter before submitting each certificate
  for trust. Compare each refusal with a fresh read and assert the first error when several faults coexist.

- In `x509/cert/parse.rs`, `Tbs::split_at_extensions` allows each unique ID once from v2 onward,
  issuer before subject. Each must encode a canonical BIT STRING. Add cases that reject either
  ID in v1 and reject invalid unused bits in otherwise legal IDs.

- In `tls/pki/identity.rs`, `verify_hostname` requires an exact IP family match. Test that a mapped
  IPv6 reference fails against an IPv4 SAN. In `x509/name_constraints.rs`, `parse_subtrees` requires
  equal address and mask widths and a contiguous mask. Test an odd combined length on the wire. Check that
  `IpSubtree::new` rejects IPv6 /129. Check `address()` and `prefix_len()`, then show that `contains` keeps a
  mapped base distinct from IPv4 and distinguishes addresses on opposite sides of a prefix that
  ends inside a byte.

- In `x509/time.rs`, `Time::from_unix` accepts every `u64`, but `encode` refuses years above 9999.
  Assert what `Display` prints beyond that boundary. `Validity::accepts` includes both endpoints.
  Test a certificate whose validity spans the Unix epoch at both endpoints and at the epoch.

- In `x509/crl.rs`, `Entry::read` requires a minimal unsigned DER INTEGER for a revoked serial
  of any width. Extend `wire_crl` cases to reject a negative serial and a redundant sign pad.

- In `x509/crl.rs`, `crl_number` distinguishes absence from a malformed number. Test both results
  and the `MissingOrInvalidNumber` skip in `tls/pki/revocation.rs` for each. Issuance stops at
  159 bits, but a received number can be wider. Take a signed list with more than 20 number
  contents octets through `check_revocation` and assert coverage. In `x509/serial.rs`, `CrlNumber`
  orders by magnitude and increments without truncation. Test equal-width ordering and a
  successor that keeps its width.

- In `x509/ocsp.rs`, `read_single_response` requires a minimal unsigned serial of any width and
  `rows_about` matches its exact magnitude. Test zero, negative values, redundant and necessary
  sign pads, a wide match and a serial wider than a certificate permits beside a valid match.
  `check_current` requires Unix times and saturates the inclusive age bound when `nextUpdate`
  is absent. Test a received pre-epoch time for `InvalidTime` and an age that takes the bound
  to `u64::MAX`.

Bench: N/A
