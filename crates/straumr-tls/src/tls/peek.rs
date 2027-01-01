//! Non-destructive ClientHello inspection.
//!
//! A TLS server normally binds a single identity at
//! [`Connection::server`](crate::tls::Connection::server). Choosing the
//! certificate (or ALPN) per connection - virtual hosting by SNI, on-demand
//! ACME issuance, or answering a TLS-ALPN-01 (`acme-tls/1`) challenge - needs
//! the SNI and offered ALPN list *before* the connection is built.
//!
//! Use [`ClientHelloPeeker::accept`] to start the selected server from
//! the decoded offer, or [`peek_client_hello`] for non-consuming inspection.

use alloc::string::String;
use alloc::vec::Vec;

use crate::tls::Error;
use crate::tls::codec::{
    could_start_tls,
    offer::{DecodedHello, OfferedHello},
};
use crate::tls::conn::Opening;

/// The raw host_name offered by the client. This is untrusted peer input.
/// The wire spelling is retained even if it cannot be a DNS reference name.
#[derive(Clone, PartialEq, Eq)]
pub struct OfferedName(pub(crate) String);
impl OfferedName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Normalize a DNS name for comparison. IP literals cannot be DNS names.
    pub fn as_dns_name(&self) -> Result<super::DnsName, super::ReferenceNameError> {
        match super::ReferenceName::parse(self.as_str())? {
            super::ReferenceName::Dns(name) => Ok(name),
            super::ReferenceName::Ip(_) => Err(super::ReferenceNameError::InvalidDns),
        }
    }
}
impl core::ops::Deref for OfferedName {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl core::fmt::Debug for OfferedName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OfferedName(..)")
    }
}

/// SNI and offered ALPN extracted from a ClientHello by [`peek_client_hello`].
///
/// `Debug` reports only whether SNI was present and how many protocols were offered.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientHelloInfo {
    /// The `server_name` (SNI host_name, RFC 6066 §3), if the client sent one.
    pub server_name: Option<OfferedName>,
    /// The offered ALPN protocol IDs (RFC 7301), in the client's order - e.g.
    /// `[b"h2".to_vec(), b"acme-tls/1".to_vec()]`. Empty when no ALPN extension
    /// was offered.
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl core::fmt::Debug for ClientHelloInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientHelloInfo")
            .field("has_server_name", &self.server_name.is_some())
            .field("alpn_count", &self.alpn_protocols.len())
            .finish()
    }
}

/// Inspects the start of a TLS stream - a (possibly still-incomplete) buffer of
/// TLS records - and extracts the SNI + offered ALPN from the initial
/// ClientHello, **without consuming `buf`**.
///
/// - `Ok(None)` - the ClientHello isn't fully buffered yet; read more bytes and
///   use [ClientHelloPeeker] for repeated calls to avoid rescanning records.
/// - `Ok(Some(info))` - the ClientHello is complete; `info` carries its SNI and
///   ALPN. `buf` is untouched, so the caller now feeds the same bytes to
///   [`Connection::server`](crate::tls::Connection::server) of the chosen
///   [`ServerConfig`](crate::tls::ServerConfig).
/// - `Err(Error::NotTls)` - the first byte already rules out TLS.
/// - `Err(Error::AlertReceived(_))` - the client sent an alert in place of a hello, and
///   wants no answer. A `user_canceled` at warning level is passed over, and nothing else:
///   the versions differ about the level of that one and about `no_renegotiation`, and
///   nobody knows yet which is spoken. A server for one version alone can be more lenient.
/// - `Err(Error::Limit(TlsLimit::ClientHello))` if the declared ClientHello including its handshake
///   header exceeds 64 KiB. Record headers and later messages do not count.
/// - `Err(Error::Limit(TlsLimit::QuietMessages))` - it sent too many `user_canceled` alerts.
/// - `Err(Error::Limit(TlsLimit::Extensions))` - it has more than 64 extensions.
/// - `Err(Error::Protocol(_))` - the bytes are not a well-formed TLS client handshake (e.g. the
///   first record isn't a handshake record, or the first handshake message
///   isn't a ClientHello).
///
/// A hello can come in records of a byte each and then takes six times its length, so
/// the buffer can grow beyond the handshake limit. No `buf` of
/// 407 KiB or more is answered `Ok(None)`. A server's [`Connection`](crate::tls::Connection)
/// drops the records as it reads them.
///
/// Works for both TLS 1.2 and TLS 1.3 ClientHellos (the message shape is
/// identical; 1.3 just carries `supported_versions`). The ClientHello is read
/// from one or more plaintext handshake records - the client's first flight is
/// never encrypted - so no keys are involved.
pub fn peek_client_hello(buf: &[u8]) -> Result<Option<ClientHelloInfo>, Error> {
    if buf.first().is_some_and(|b| !could_start_tls(*b)) {
        return Err(Error::NotTls);
    }
    Opening::default()
        .read(buf)?
        .as_ref()
        .map(extract_client_hello_info)
        .transpose()
}

/// Pulls the SNI host name and offered ALPN list out of a decoded ClientHello.
fn extract_client_hello_info(offer: &DecodedHello) -> Result<ClientHelloInfo, Error> {
    let fields = OfferedHello::parse(&offer.hello);
    Ok(ClientHelloInfo {
        server_name: fields.server_name()?,
        alpn_protocols: fields
            .alpn()?
            .unwrap_or_default()
            .into_iter()
            .map(super::config::AlpnName::into_bytes)
            .collect(),
    })
}

/// Incremental routing inspection. Pass each byte once. After `feed`
/// returns routing information, call [`Self::accept`] with the selected
/// configuration and feed the unconsumed suffix to that connection.
#[derive(Default)]
pub struct ClientHelloPeeker {
    opening: Opening,
    pending: Vec<u8>,
    consumed: usize,
    ready: Option<DecodedHello>,
    ended: bool,
}

/// A routing decision that could not start a server. Send any `outgoing`
/// bytes before dropping the transport, as after a failed connection feed.
pub struct RejectedHello {
    /// The reason for rejection.
    pub error: Error,
    /// Records queued before the failure, including any fatal alert.
    pub outgoing: Vec<u8>,
}

impl core::fmt::Debug for RejectedHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RejectedHello")
            .field("error", &self.error)
            .field("outgoing_bytes", &self.outgoing.len())
            .finish()
    }
}

impl core::fmt::Display for RejectedHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.error, f)
    }
}

impl core::error::Error for RejectedHello
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        // It shows the text of that error, so that is no link of its own.
        self.error.source()
    }
}
impl straumr_base::QuotesNobody for RejectedHello {}

impl ClientHelloPeeker {
    /// Continue from the decoded hello with the chosen configuration.
    /// The opening checks record versions and the receive budget just as
    /// [`Connection::server`](super::Connection::server) does. Calling
    /// this before a successful inspection returns [`Error::InappropriateState`].
    pub fn accept(self, config: &super::ServerConfig) -> Result<super::Connection, RejectedHello> {
        let Some(offer) = self.ready else {
            return Err(RejectedHello {
                error: Error::InappropriateState,
                outgoing: Vec::new(),
            });
        };
        let start = super::conn::Start::routed(config, self.opening, offer);
        let mut connection = super::Connection::starting_server(config, start, self.consumed);
        connection.feed(&[]).map_err(|error| RejectedHello {
            error,
            outgoing: connection.pop(),
        })?;
        Ok(connection)
    }

    /// Returns the number of bytes consumed from this chunk and, when
    /// the record containing the end of the hello is complete, its routing
    /// information. After a result or error further input is refused.
    pub fn feed(&mut self, buf: &[u8]) -> Result<(usize, Option<ClientHelloInfo>), Error> {
        if self.ended {
            return Err(Error::InappropriateState);
        }
        self.ended = true;
        if self.consumed == 0 && buf.first().is_some_and(|b| !could_start_tls(*b)) {
            return Err(Error::NotTls);
        }
        let mut consumed = 0;
        for chunk in buf.chunks(super::limits::FEED_CHUNK) {
            self.pending.extend_from_slice(chunk);
            consumed += chunk.len();
            if let Some(hello) = self.opening.read(&self.pending)? {
                consumed -= self.pending.len() - self.opening.at();
                self.pending = Vec::new();
                let info = extract_client_hello_info(&hello)?;
                self.consumed += consumed;
                self.ready = Some(hello);
                return Ok((consumed, Some(info)));
            }
            self.opening.compact(&mut self.pending);
        }
        self.consumed += consumed;
        self.ended = false;
        Ok((consumed, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::codec::{CipherSuite, ClientHello, ExtensionType, extension as ext, hs_type};
    use crate::tls::{ContentType, FormRule, HandshakeField, HandshakeMessage, RecordRule};

    const TOO_LONG: Error = Error::Limit(crate::tls::TlsLimit::ClientHello);

    /// Wraps an encoded handshake message in one or more TLS handshake records
    /// of at most `chunk` fragment bytes each.
    fn records(msg: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for frag in msg.chunks(chunk.max(1)) {
            out.push(ContentType::Handshake.as_u8());
            out.extend_from_slice(&0x0301u16.to_be_bytes());
            out.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
            out.extend_from_slice(frag);
        }
        out
    }

    fn sample_client_hello() -> Vec<u8> {
        ClientHello {
            legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([0x42u8; 32]),
            session_id: Default::default(),
            cipher_suites: alloc::vec![CipherSuite::numbered(0x1301)],
            extensions: alloc::vec![
                ext::server_name("example.com"),
                ext::alpn_protocols(&[b"h2".as_slice(), b"acme-tls/1".as_slice()]),
            ],
        }
        .encode()
    }

    #[test]
    fn peeking_leaves_version_and_key_exchange_checks_to_the_engine() {
        let mut hello = ClientHello::decode(&sample_client_hello()[4..]).unwrap();
        let expected = peek_client_hello(&records(&hello.encode(), 4096))
            .unwrap()
            .unwrap();
        hello
            .extensions
            .push((ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0]));
        hello
            .extensions
            .push((ExtensionType::KEY_SHARE, Vec::new()));
        assert_eq!(
            peek_client_hello(&records(&hello.encode(), 4096)),
            Ok(Some(expected))
        );
    }

    #[test]
    fn record_headers_do_not_consume_the_hello_budget() {
        let mut hello = ClientHello::decode(&sample_client_hello()[4..]).unwrap();
        let padding = crate::tls::limits::MAX_CLIENT_HELLO.max() - hello.encode().len() - 4;
        hello
            .extensions
            .push((ExtensionType::PADDING, alloc::vec![0; padding]));
        let msg = hello.encode();
        assert_eq!(msg.len(), crate::tls::limits::MAX_CLIENT_HELLO.max());
        for chunk in [1, 16384] {
            assert!(peek_client_hello(&records(&msg, chunk)).unwrap().is_some());
        }
        let mut header = msg[..4].to_vec();
        header[3] += 1;
        assert_eq!(peek_client_hello(&records(&header, 1)), Err(TOO_LONG));
    }

    /// The most that a stranger can have a caller hold: every alert that may precede a
    /// hello, all of the hello but a byte in records of one, and all of a last record but
    /// its end. `limits.rs` has the sum.
    #[test]
    fn the_longest_undecided_buffer() {
        use crate::tls::limits::{MAX_CLIENT_HELLO, MAX_PLAINTEXT_FRAGMENT, MAX_QUIET_MESSAGES};
        let mut wire = [21, 3, 1, 0, 2, 1, 90].repeat(usize::from(MAX_QUIET_MESSAGES.max()));
        let mut hello = alloc::vec![0; MAX_CLIENT_HELLO.max() - 1];
        hello[..4].copy_from_slice(&[hs_type::CLIENT_HELLO, 0, 0xff, 0xfc]);
        wire.extend(records(&hello, 1));
        wire.extend_from_slice(&[22, 3, 1, 0x40, 0]);
        wire.resize(wire.len() + MAX_PLAINTEXT_FRAGMENT - 1, 0);
        assert_eq!(wire.len(), 407 * 1024 - 2);
        let mut peeker = ClientHelloPeeker::default();
        assert_eq!(peek_client_hello(&wire), Ok(None));
        assert_eq!(peeker.feed(&wire), Ok((wire.len(), None)));
        // Its body is no hello, which only a complete one is refused for.
        wire.push(0);
        let suites = HandshakeMessage::ClientHello.field(HandshakeField::CipherSuites);
        let refused = Err(suites.breaks(FormRule::Empty));
        assert_eq!(peek_client_hello(&wire), refused);
        assert_eq!(peeker.feed(&[0]).map(|(_, info)| info), refused);
    }

    #[test]
    fn oversized_hello_is_rejected_by_both_peekers() {
        let wire = records(&[hs_type::CLIENT_HELLO, 0xff, 0xff, 0xff], 1);
        assert_eq!(peek_client_hello(&wire), Err(TOO_LONG));
        let mut peeker = ClientHelloPeeker::default();
        assert_eq!(peeker.feed(&wire[..18]).unwrap(), (18, None));
        assert_eq!(peeker.feed(&wire[18..]), Err(TOO_LONG));
    }

    #[test]
    fn inspection_stops_at_the_completing_record() {
        let hello = records(&sample_client_hello(), 7);
        let mut cursor = ClientHelloPeeker::default();
        assert_eq!(cursor.feed(&hello[..3]), Ok((3, None)));
        let tail = [&hello[3..], b"more"].concat();
        assert_eq!(
            cursor.feed(&tail),
            Ok((hello.len() - 3, peek_client_hello(&hello).unwrap()))
        );
        assert_eq!(cursor.feed(b"more"), Err(Error::InappropriateState));
        let mut failed = ClientHelloPeeker::default();
        assert_eq!(failed.feed(b"GET"), Err(Error::NotTls));
        assert_eq!(failed.feed(&hello), Err(Error::InappropriateState));
    }

    #[test]
    fn peeks_sni_and_alpn_in_one_record() {
        let buf = records(&sample_client_hello(), 4096);
        let before = buf.clone();
        let info = peek_client_hello(&buf).unwrap().unwrap();
        assert_eq!(info.server_name.as_deref(), Some("example.com"));
        assert_eq!(
            info.alpn_protocols,
            alloc::vec![b"h2".to_vec(), b"acme-tls/1".to_vec()]
        );
        assert_eq!(buf, before, "peek must not consume the buffer");
    }

    #[test]
    fn offered_name_keeps_the_wire_spelling_and_checks_dns_separately() {
        let raw = super::OfferedName("Server.Example".into());
        assert_eq!(raw.as_str(), "Server.Example");
        assert_eq!(raw.as_dns_name().unwrap().as_str(), "server.example");
        assert!(!alloc::format!("{raw:?}").contains(raw.as_str()));
        for bad in ["127.0.0.1", "::1", "a..test"] {
            assert!(super::OfferedName(bad.into()).as_dns_name().is_err());
        }
    }

    #[test]
    fn debug_omits_peer_names_and_protocol_bytes() {
        let info = peek_client_hello(&records(&sample_client_hello(), 4096))
            .unwrap()
            .unwrap();
        assert_eq!(
            alloc::format!("{info:?}"),
            "ClientHelloInfo { has_server_name: true, alpn_count: 2 }"
        );
    }

    #[test]
    fn reassembles_client_hello_split_across_records() {
        // Tiny fragments force the ClientHello to span many handshake records.
        let buf = records(&sample_client_hello(), 7);
        let info = peek_client_hello(&buf).unwrap().unwrap();
        assert_eq!(info.server_name.as_deref(), Some("example.com"));
        assert_eq!(info.alpn_protocols.len(), 2);
    }

    #[test]
    fn incomplete_buffer_needs_more_bytes() {
        let full = records(&sample_client_hello(), 4096);
        // Every strict prefix is "need more bytes", never an error or a result.
        for n in 0..full.len() {
            assert_eq!(
                peek_client_hello(&full[..n]).unwrap(),
                None,
                "prefix of length {n} should ask for more bytes"
            );
        }
        assert!(peek_client_hello(&full).unwrap().is_some());
    }

    #[test]
    fn client_hello_without_sni_or_alpn() {
        let msg = ClientHello {
            legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([0u8; 32]),
            session_id: Default::default(),
            cipher_suites: alloc::vec![CipherSuite::numbered(0x1301)],
            extensions: Vec::new(),
        }
        .encode();
        let info = peek_client_hello(&records(&msg, 4096)).unwrap().unwrap();
        assert_eq!(info.server_name, None);
        assert!(info.alpn_protocols.is_empty());
    }

    /// What was read is not there any more, or is in front of where the next call goes on. So
    /// no record can be read twice.
    fn nothing_is_read_again(peeker: &ClientHelloPeeker) {
        // With the hello complete nothing is kept.
        let rest = peeker
            .pending
            .get(peeker.opening.at()..)
            .unwrap_or_default();
        assert_eq!(
            crate::tls::codec::read_record(rest).unwrap().map(|r| r.len),
            None
        );
    }

    /// Repeated calls at the same record boundary must do no extra record work.
    #[test]
    fn incremental_peek_of_a_fragmented_client_hello_is_not_quadratic() {
        let mut hello = ClientHello::decode(&sample_client_hello()[4..]).unwrap();
        hello
            .extensions
            .push((ExtensionType::PADDING, alloc::vec![0; 7000]));
        let full = records(&hello.encode(), 6);
        let mut peeker = ClientHelloPeeker::default();
        let mut end = 0;
        for record in full.chunks(11) {
            end += record.len();

            if end == full.len() {
                let (used, info) = peeker.feed(record).unwrap();
                assert_eq!(used, record.len());
                let info = info.unwrap();
                assert_eq!(info.server_name.as_deref(), Some("example.com"));
            } else {
                assert_eq!(peeker.feed(record), Ok((record.len(), None)));
                assert_eq!(peeker.feed(&[]), Ok((0, None)));
            }
            nothing_is_read_again(&peeker);
            assert!(peeker.pending.is_empty());
        }
    }

    /// RFC 8446 §5.1: zero-length handshake fragments MUST NOT
    /// be sent; a peer that emits them is only spending our parse budget.
    #[test]
    fn zero_length_handshake_fragment_is_rejected() {
        let mut buf = alloc::vec![22u8, 0x03, 0x01, 0x00, 0x00];
        buf.extend_from_slice(&records(&sample_client_hello(), 4096));
        assert_eq!(
            peek_client_hello(&buf),
            Err(RecordRule::EmptyHandshake.into())
        );
        // Also mid-message, not just as the first record.
        let mut buf = records(&sample_client_hello(), 7);
        let cut = 5 + 7; // after the first record
        buf.splice(cut..cut, [22u8, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(
            peek_client_hello(&buf),
            Err(RecordRule::EmptyHandshake.into())
        );
    }

    /// The incremental peeker must parse each record exactly
    /// once no matter how the transport segments the bytes. A ClientHello
    /// padded to a few thousand bytes, chopped into one-byte-payload records
    /// and delivered one byte at a time used to be re-scanned from offset 0
    /// on every byte (quadratic in the record count).
    #[test]
    fn incremental_peeker_parses_each_record_once() {
        // Pad with an unknown-type extension so the message stays decodable.
        let msg = ClientHello {
            legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([0x42u8; 32]),
            session_id: Default::default(),
            cipher_suites: alloc::vec![CipherSuite::numbered(0x1301)],
            extensions: alloc::vec![
                ext::server_name("example.com"),
                (ExtensionType::PADDING, alloc::vec![0u8; 3000]),
            ],
        }
        .encode();
        let full = records(&msg, 1);

        let mut peeker = ClientHelloPeeker::default();
        let mut consumed = 0;
        let mut resolved = None;
        for &b in &full {
            let (used, info) = peeker.feed(&[b]).unwrap();
            consumed += used;
            nothing_is_read_again(&peeker);
            if let Some(ch) = info {
                resolved = Some(ch);
                break;
            }
        }
        let ch = resolved.expect("the ClientHello must resolve");
        assert_eq!(ch, peek_client_hello(&full).unwrap().unwrap());
        assert_eq!(consumed, full.len());
    }

    #[test]
    fn non_handshake_first_record_is_rejected() {
        // An application_data record where a handshake was expected (e.g. a peer
        // speaking the wrong protocol).
        let buf = alloc::vec![23u8, 0x03, 0x03, 0x00, 0x02, 0xAB, 0xCD];
        assert_eq!(
            peek_client_hello(&buf),
            Err(RecordRule::ApplicationDataWithoutKey.into())
        );
    }
}
