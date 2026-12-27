# TLS and X.509 errors

Spar 01a2b4c3-a937-7232-a808-54465726e308 agreed on four links.
The starting tree had 286 lines matching `Error::Malformed` in 17 files
under `src/x509` and 415 matching the four bare errors under `src/tls`,
including tests. Each grammar needs its own review of first faults.

## Rules across links

Keep acceptance, the first refusal and the actual alert unchanged. Derive
the alert exhaustively from the reason. Decide whose failure it was separately.
An alert received from a peer still tells only what that peer sent. Keep the
certificate refusal, negotiation, signer and backpressure contracts of
`reference/error-model.md`. A returned error needs no second event.

Use small typed reasons with no rejected text. Make growing public enums
non-exhaustive and match them exhaustively inside the crate. Keep real causes
in `source()` and give each layer its own sentence. Preserve the size check
on `tls::Error`. Update all callers and tests, including exact reasons beside
independent expected wire codes, and run the full gate for each link.

## 1. TLS-070, local failures

The first link separates `Internal(InternalFault)`, `Exporter(ExporterFault)`
and `RsaSigning(rsa::Error)`. All three are local to ureq. RSA entropy and
failed self-check retain their existing errors. ECDSA was settled by b9fa872.
The TLS 1.2 client already uses `Ephemerals::agree` and InappropriateState
for a missing key. Both offer paths retain recognized suite IDs. A TLS 1.3
server selecting a TLS 1.2 suite from a mixed offer is still a peer fault.

Preserve a21e35b's injected retry failures and wire tests. Carry the checked
suite with the group through CH2. KeyUpdate checks decoding before traffic,
then flood accounting and pending bytes before the application epoch.
TLS 1.2 checks exporter label then context before handshake readiness.
TLS 1.3 checks readiness before output then label. Public dispatch first
requires a live session. Exporter misuse leaves output and session intact.

## 2. TLS-068, limits

Use `Limit(TlsLimit)` to name conflated implementation budgets. Inventory
the live constants and both roles again. Cover hello and peek bounds,
extension count, reassembly, retry cookie, flood budgets, rejected early data
and sent updates. Keep certificate limits under Certificate and preserve
recoverable queue behavior. For extension lists, read type and body first,
then check count, then duplicates. Give the live engine its current chance
to select a version before charging the peek bound.

Split three uses of alert 22. Handshake reassembly is a local budget on
bytes waiting. Oversized inbound records violate protocol. Outbound guards
in codec/record and crypto/aead and aead12 are local production failures
under Internal. Test rollback, sequence use and first latched write error.
Leave BadRecordMac and its early-data skip behavior intact.

## 3. TLS-006, X.509 grammar

Replace unit Malformed with `Malformed(Fault)` across inspection, strict
readers, builders and conversions. Preserve lazy inspection and the separate
strict path of f790a1d, cause handling of c4741e8, and duplicate-before-limit
order for X.509 extensions. Check the SCT list's TLS cursor boundary and the
certificate and issuer candidate conversions. Pin the precise rule through
the wrappers, including Limbo expectations. A builder can also fail here.

## 4. TLS-069, TLS grammar

Replace Decode, IllegalParameter, UnexpectedMessage and HandshakeFailure
with `Protocol(Rule)`. Group rules by grammar where useful. Let the rule
identify the field and enclosing message or record. A cursor knows short
reads and trailing bytes. Its caller supplies the field, with no blanket
conversion to a generic decode failure. Audit aliases, peek, version selection,
record handling and callers outside the crate. Keep codec ownership of
framing, validated offers for selection and the single transcript handoff.
Strengthen a21e35b's assertions without moving any validation, including
CH2 identity checks before PSK order and CH1 identity checks after it.
