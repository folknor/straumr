use super::{Tables, bytes, count, time};
use std::fmt::Write;
pub(super) fn tables(out: &mut Tables) {
    use straumr_tls::limits as l;
    let table = format!(
        "| Setting | Default | What it bounds |
| --- | --- | --- |
| `record_size_limit` | not sent | The records that the peer may send, by `RecordSizeLimit`. |
| `ClientConfigBuilder::max_certificate_message`, `ClientAuth::max_certificate_message` | {certificate} | The Certificate message of a server or of a client, with the whole chain and what is stapled to it. From {min_certificate} to {max_certificate}. A longer one is `TlsLimit::CertificateMessage`, and the peer hears `certificate_unknown`. |
| `OcspCheckOptions::with_max_age` | {max_age} | Age of an OCSP response that names no `nextUpdate`, when you check it yourself. A handshake always goes by the default. |",
        certificate = bytes(l::DEFAULT_CERTIFICATE_MESSAGE),
        min_certificate = bytes(l::MIN_CERTIFICATE_MESSAGE),
        max_certificate = bytes(l::MAX_CERTIFICATE_MESSAGE),
        max_age = format_args!("{} (`OcspCheckOptions::DEFAULT_MAX_AGE`)", time(straumr_pki::OcspCheckOptions::DEFAULT_MAX_AGE))
    );
    out.push(("tls", table));
    let table = format!(
        "| Bound | Value | What it bounds |
| --- | --- | --- |
| Handshake message | {handshake_message} | Any message but a ClientHello and a Certificate that is due, by the length that its header gives. |
| ClientHello | {clienthello} | The message, with its header. |
| Version selection | {version_selection} | What a client that offers both versions keeps until the ServerHello is complete. |
| Retry cookie | {retry_cookie} | The cookie of a HelloRetryRequest. |
| Extensions | {extensions} | Extensions in one list. |
| Quiet bytes | {quiet_bytes} | Bytes in a row from the peer that bring the driver no application data. |
| Quiet messages | {quiet_messages} | Messages in a row without application data. |
| Empty records | {empty_records} | A nonempty application record or a handshake fragment resets this count. Only nonempty application data resets the quiet-message count. |
| Key updates | {key_updates} | Key updates of the peer in a row. |
| Unread plaintext | {unread_plaintext} | Received data that nobody has taken from the `Connection`. |
| Pending output | {pending_output} | Sealed bytes after `Connection::send` adds to a nonempty queue. On `Error::OutputBufferFull` nothing was accepted. Drain and retry the whole write. An empty queue accepts one larger write. This limit does not apply to handshake output. |
| Input during a signature | {input_during_a_signature} | After so much a driver that waits for a signer reads no more until it is done. No error. |
| Signer polling | {signer_polling} | Without a descriptor the driver waits before asking again. Each pause grows by 1/{part} up to the stated maximum. |
| Skipped early data | {skipped_early_data} | Early data that a server has declined. |",
        handshake_message = bytes(l::MAX_HANDSHAKE_MESSAGE),
        clienthello = bytes(l::MAX_CLIENT_HELLO),
        version_selection = bytes(l::MAX_VERSION_SELECTION),
        retry_cookie = bytes(l::MAX_HRR_COOKIE_LEN),
        extensions = count(l::MAX_EXTENSIONS),
        quiet_bytes = bytes(l::MAX_QUIET_BYTES),
        quiet_messages = count(l::MAX_QUIET_MESSAGES),
        empty_records = count(l::MAX_EMPTY_RECORDS),
        key_updates = count(l::MAX_CONSECUTIVE_KEY_UPDATES),
        unread_plaintext = bytes(l::MAX_PENDING_PLAINTEXT),
        pending_output = bytes(l::MAX_PENDING_OUTPUT),
        input_during_a_signature = bytes(l::SIGNER_LISTEN_BYTES),
        part = l::SIGNER_PAUSE_PART,
        signer_polling = format_args!("{} to {}",time(l::SIGNER_FIRST_PAUSE),time(l::SIGNER_LONGEST_PAUSE)),
        skipped_early_data = bytes(l::REJECTED_EARLY_DATA_BUDGET)
    );
    out.push(("bounds", table));
}
pub(super) fn pbes2() -> String {
    use straumr_crypto::keys::pbes2::{Pbes2Limits, Pbes2Params};
    let mut table = String::from(
        "| PBES2 profile | PBKDF2 iterations | Salt bytes | Ciphers |
|---|---|---|---|
",
    );
    for (name, p) in [
        ("Default reader", Pbes2Limits::DEFAULT),
        ("Writer", Pbes2Limits::WRITE),
    ] {
        writeln!(
            table,
            "| {name} | {}-{} | {}-{} | AES-256-GCM{} |",
            count(p.min_iterations()),
            count(p.max_iterations()),
            count(p.min_salt_len()),
            count(Pbes2Params::MAX_SALT_LEN),
            if p.allow_cbc() {
                " and AES-256-CBC"
            } else {
                ""
            }
        )
        .unwrap();
    }
    table
}
