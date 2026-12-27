# TLS and X.509 errors

The design has four links. The first landed in debb69a. TLS-068, TLS-006 and
TLS-069 remain open. Each grammar needs its own review of first faults.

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

## 1. Local failures (landed in debb69a)

Commit debb69a added `Internal(InternalFault)`, `Exporter(ExporterFault)`
and `RsaSigning(rsa::Error)`. In `tls/error.rs`, `Error::client_fault` classifies
all three as local for ureq. Keep their alert mappings and sources when
changing the remaining errors.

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
under `Internal` with new reasons for these guards. Test rollback, sequence use and first latched write error.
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
