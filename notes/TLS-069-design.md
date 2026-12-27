# TLS and X.509 errors

The design has four links. The first three, local failures, limits and the X.509 grammar, have
landed. TLS-069 remains open. Each grammar needs its own review of first faults.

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

## 2. Limits (landed)

`Error::Limit(TlsLimit)` names every bound that ends a connection or refuses a write for want of
room under a key. `Bound` in `tls/limits.rs` joins a number to its name, and sites call `check`,
`check_next` or `check_add`. Two early-data variants exist because their alerts differ. `ReadEpoch::skip_record` picks one.
`OutputBufferFull` stays apart as backpressure, and certificate limits stay under Certificate.

`RecordOverflow` is now only a peer's record over a protocol bound, so the last link can take it as a
rule. Guards on our own records are `InternalFault::RecordLength` and `RecordSeal`, the latter with
the cipher's error as its source. `BadRecordMac` without a skip window is unchanged.

What the last link must leave alone: the count of extensions comes after the type and the body and before
duplicates, the bound on the cookie extension after the key share and before its form, and the live engine has its
chance before an undecided client is charged.

## 3. X.509 grammar (landed)

`x509::Error::Malformed(Fault)` names the rule, in `x509/fault.rs`. `Fault` is `Copy`, closed inside the
crate and non-exhaustive outside, has a sentence for `Display`, holds nothing of the peer's, and is no
`std::error::Error` and so no `source()`. A rule with one field is one flat variant. A grammar that
several fields share is a pair of field and rule, such as `Name(NameField, NameRule)`.

What the last link can take over from it:

- The shared reader gets the field as an argument from its caller and puts it into the error once.
  Nobody renames it later, neither an accessor nor a cache. So `subject()` can answer with a rule about the
  issuer, which it read first.
- One macro makes the text of a unit variant its rustdoc as well as its `Display`. A variant with fields has both.
- A helper that can break one rule only returns an `Option` or the bare rule, and its caller makes
  the error. That is how the order of the checks stays visible at the site.
- `x509/sct.rs` reads with the cursor of the TLS codec and maps each read by itself (`short(SctField)`). That
  holds because `take`, `u8` and `vec_u16` fail for nothing but a lack of bytes, and trailing bytes are
  asked for with `is_empty`. A cursor that is told its field can replace `short`.
- `CertificateRejection::Malformed` in the diagnostics stays a bare class. The exact rule is in
  the returned error, if there is one: that of an intermediate that is skipped on the way to a good path is told nowhere.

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
