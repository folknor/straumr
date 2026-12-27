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

Where a type can do it, as `ProtocolFault` does for the reason of a refusal, it is the better tool, since none of these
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

## TLS-118 - The example for renewing a staple drops the stapled CRL

The rustdoc of `ServerIdentity` in `crates/straumr-tls/src/tls/identity.rs` renews an OCSP response with
`ServerIdentity::new(server.identity().identity().clone())`, which staples nothing but the new response. A server that
also stapled a CRL loses it without a word. `server.identity().clone().stapled_ocsp_response(..)` keeps it.

Move: the example starts from `server.identity().clone()`, and the sentence above it says that starting from
`identity()` drops every staple.

Bench: N/A

## TLS-119 - Client authentication and a single staple cannot be changed on a built server configuration

*Paths relative to `crates/straumr-tls/src/tls/`.*

`ServerConfig::to_builder` keeps the settings, but `ServerConfigBuilder::client_auth` takes a whole `ClientAuth` and
nothing takes it away again. `ClientAuth.required` (`trust.rs`) cannot be read back, and `client_policy` gives the roots
only, so a caller cannot change the roots and keep the rest without remembering it. `ServerIdentity` has no way to drop
one staple and keep the other, and the getters of the staples are `pub(crate)`.

Move: decide which of these an application that reloads needs, and give it those.

Bench: N/A

## TLS-120 - A key in a device cannot request a certificate

*Paths relative to `crates/straumr-tls/src/x509/`.*

Certificates, CRLs and OCSP responses can be prepared, signed elsewhere and finished (`prepare`, `tbs`, `finish`).
`CertificationRequest` in `csr.rs` has only functions that take a `CertSigner`, which needs the key in the process. A
random source of the caller's can be given to them, a signature made elsewhere cannot.

Move: a `CertificationRequest::prepare(sig_alg, subject, subject_key, extensions)` that makes the checks of
`create_with_extensions`, and a `PreparedRequest`, exported from `mod.rs`. A request holds the key that has to verify it,
so its `finish` can check the signature, which `PreparedCertificate::finish` cannot.

Bench: N/A

## TLS-121 - Two module docs of certificate verification describe less than the code does

*Paths relative to `crates/straumr-tls/src/`. Documentation only.*

- The module doc of `x509/crl.rs` says that the chain validator uses a `CrlStore` "to short-circuit any
  signed-by-the-anchor certificate that appears in a covering CRL". `check_edge` in `tls/pki/search.rs` calls
  `check_revocation` for each certificate of a path under whatever issued it, so also for those under an intermediate,
  and a list that names the issuer but cannot be used makes the path fail.
- The module doc of `tls/pki/verify.rs` states the rules for the leaf for servers only ("it must include
  `id-kp-serverAuth`"), while `check_leaf_profile` in that file takes a `ChainPurpose` and asks for the purpose of a
  client where a client is judged. It also says "Search the supplied issuer pool with a shared work budget", and that
  search is in `search.rs`.

Move: say what the code does in both.

Bench: N/A

## TLS-123 - The reader of SCT lists has a second cursor in the TLS codec

*Paths relative to `crates/straumr-tls/src/`.*

`tls/codec/mod.rs` has `Cursor`, under every TLS message, and `ReadCursor`, which only `x509/sct.rs` uses. An SCT list
is read outside any TLS message and has errors of its own, so the reader of X.509 reaches into the TLS codec for a
cursor whose error it replaces.

Move: give `x509/sct.rs` a reader of its own, or one that both can use and that names no error of TLS.

Bench: N/A

## TLS-124 - The macro `described!` is written twice

*Paths relative to `crates/straumr-tls/src/`.*

`tls/fault.rs` and `x509/fault.rs` each define a `macro_rules! described` that makes a closed enum with a text per
variant.

Move: one macro, used by both.

Bench: N/A

## TLS-125 - `CrlStore` cannot add every list of a PEM text

*Paths relative to `crates/straumr-tls/src/tls/pki/`.*

`RootCertStore::add_all_pem` adds every certificate of a text and reports what it left out. `CrlStore` in `crls.rs` has
`add_pem`, which reads one CRL, so a caller with a bundle of lists has to split it.

Move: `CrlStore::add_all_pem`, with a report like that of the roots.

Bench: N/A

## TLS-126 - A file of roots that starts with the digit 0 is read as DER

*Paths relative to `crates/straumr-tls/src/`. From reading, not run.*

The loader in `roots.rs` takes a file whose first byte is `0x30` for DER, since that is the tag of a SEQUENCE. It is
also ASCII `0`, so a PEM bundle whose text before the first block starts with that digit is refused as a whole.

Move: take a file for DER only if it reads as one certificate, or has no PEM block.

Bench: N/A

## TLS-127 - A critical `subjectAltName` with a form of name that is not read makes the certificate unreadable

*Paths relative to `crates/straumr-tls/src/`. From reading, not run.*

`SubjectAltNames::add` in `x509/cert/parse/checked.rs` frames an `otherName`, `x400Address`, `ediPartyName` or
`registeredID` and records its form. If the extension is critical it then gives `x509::Error::UnsupportedName`. So
`Certificate::parse_der` refuses the certificate, a peer's is `CertificateReason::Malformed(Some(UnsupportedName))`, "the
certificate cannot be read", and `Identity::new` refuses a leaf of our own that peers can read, such as a client
certificate with an empty subject and one critical `otherName`. The error also hides what is wrong in a later extension
or in the key. The same contents without the critical bit are read. It takes a certificate with such a SAN, which some
client certificates for Windows logon have, though mostly not critical.

Move: `add` loses its `critical`, and `CaRole::check_critical_extensions` (`x509/mod.rs`) refuses a critical
`subjectAltName` whose `forms` have one of the four, with `UnsupportedCritical`, as it does for every other critical
extension that cannot be processed. `UnsupportedName` stays for a `directoryName` with a value of an unknown type, for
`parse_general_names` and for requests. It changes what `parse_der` and `Identity::new` accept. Hostname verification,
the rules for an empty subject and the name constraints were read for it, and none relies on the refusal. A test needs a
critical SAN with a matching DNS name beside the `otherName`: without one the hostname check refuses the certificate
anyway and hides a missing role check. Two tests in `x509/cert/build.rs` pin the present behaviour, and the last sentence
on X.509 structures in `reference/error-model.md` names this exception and goes with it.

Bench: N/A
