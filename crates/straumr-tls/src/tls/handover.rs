//! Export / import of an *established* TLS server connection, for live
//! process handover.
//!
//! A server doing a seamless binary upgrade hands its listening sockets and
//! its live connections to the replacement process (the socket file
//! descriptor travels over `SCM_RIGHTS`; everything else in a byte blob). For
//! a TLS connection the replacement must resume the record layer exactly
//! where the old process stopped: same traffic keys, same record sequence
//! numbers, same negotiated parameters. [`Connection::export_established`]
//! snapshots that state into an [`ExportedState`]; the other process rebuilds
//! the connection with [`Connection::import_established`]. The peer notices
//! nothing.
//!
//! # What is carried
//!
//! * protocol version, cipher suite and role (server only);
//! * TLS 1.3: the *current* client and server application traffic secrets
//!   (after any number of `KeyUpdate`s), the exporter master secret and the
//!   resumption master secret, plus the `KeyUpdate` counters;
//! * TLS 1.2: the master secret, both randoms (the key block is re-derived),
//!   and the extended-master-secret flag;
//! * the read and write record sequence numbers;
//! * the RFC 8449 record size limits in force in each direction;
//! * the negotiated ALPN protocol, SNI host name, key-exchange group, the
//!   client's certificate chain and signature scheme (mTLS), the certificate
//!   types (RFC 7250), and the resumption / PSK / HelloRetryRequest /
//!   0-RTT flags behind the introspection accessors.
//!
//! The importer has no ECH acceptance or certificate compression history.
//! The current format (v2) rejects v1 snapshots.
//!
//! # Wire format
//!
//! ```text
//! magic "PCTLSEST" (8) ‖ format_version u16 ‖ field*
//! field = tag u8 ‖ length u32 ‖ value[length]
//! ```
//!
//! All integers are big-endian. Fields appear in ascending tag order; only
//! the peer-certificate tag may repeat (once per certificate, leaf first).
//! An importer refuses an unknown `format_version` with
//! [`Error::UnsupportedExportFormat`], and anything malformed - an unknown
//! tag, a duplicate, a missing required field, a length that does not match
//! the suite - with [`Error::Decode`]. Either way the caller's fallback is to
//! close the connection.
//!
//! [`Connection::export_established`]: super::Connection::export_established
//! [`Connection::import_established`]: super::Connection::import_established
//! [`Config`]: super::Config

use crate::signature_registry::SignatureScheme;
use crate::tls::{Error, ProtocolVersion};
use crate::zeroize::Zeroizing;
use alloc::string::String;
use alloc::vec::Vec;

/// Leading magic of every exported blob.
/// The letters name the library this crate was cut from. The magic stays:
/// a handover moves a live connection into another process, typically a
/// newer build, which must recognise what the older one exported, and a
/// new magic would buy nothing but a second one to accept.
const MAGIC: &[u8; 8] = b"PCTLSEST";

/// The format this build writes. Bump on any change an older importer could
/// misread. Only the versions listed above are accepted.
const FORMAT_VERSION: u16 = 2;

/// The role byte for a server connection (the only role exported today).
const ROLE_SERVER: u8 = 1;

// Field tags. Common fields first, then the TLS 1.3 block, then TLS 1.2.
const T_VERSION: u8 = 1;
const T_ROLE: u8 = 2;
const T_SUITE: u8 = 3;
const T_READ_SEQ: u8 = 4;
const T_WRITE_SEQ: u8 = 5;
const T_FLAGS: u8 = 6;
const T_ALPN: u8 = 7;
const T_SERVER_NAME: u8 = 8;
const T_GROUP: u8 = 9;
const T_PEER_CERT: u8 = 10;
const T_PEER_SIG_SCHEME: u8 = 11;
const T_PEER_RECORD_LIMIT: u8 = 12;
const T_INBOUND_RECORD_LIMIT: u8 = 13;
const T_CERT_TYPES: u8 = 14;

const T13_CLIENT_SECRET: u8 = 32;
const T13_SERVER_SECRET: u8 = 33;
const T13_EXPORTER_SECRET: u8 = 34;
const T13_RESUMPTION_SECRET: u8 = 35;
const T13_KEY_UPDATES: u8 = 36;
const T13_PSK_MODE: u8 = 37;
const T13_EXTERNAL_PSK_ID: u8 = 38;

const T12_MASTER: u8 = 64;
const T12_CLIENT_RANDOM: u8 = 65;
const T12_SERVER_RANDOM: u8 = 66;

// `T_FLAGS` bits.
const F_RESUMED: u32 = 1 << 0;
const F_EMS: u32 = 1 << 1;
const F_HRR: u32 = 1 << 2;
const F_EARLY_DATA_OFFERED: u32 = 1 << 3;
const F_EARLY_DATA_ACCEPTED: u32 = 1 << 4;
const F_RECORD_LIMIT_NEGOTIATED: u32 = 1 << 5;
const F_PSK_USED: u32 = 1 << 7;
const F_KNOWN: u32 = F_RESUMED
    | F_EMS
    | F_HRR
    | F_EARLY_DATA_OFFERED
    | F_EARLY_DATA_ACCEPTED
    | F_RECORD_LIMIT_NEGOTIATED
    | F_PSK_USED;

/// An established connection's exported state: an opaque, versioned byte
/// blob produced by [`Connection::export_established`] and consumed by
/// [`Connection::import_established`].
///
/// **The blob contains live traffic secrets.** Anyone holding it can decrypt
/// and forge the connection's records, so hand it only to the process taking
/// the connection over, over a channel you trust as much as the process
/// itself (a Unix socket between the old and the new binary). It is wiped
/// on drop and its [`Debug`](core::fmt::Debug) output is redacted.
///
/// [`Connection::export_established`]: super::Connection::export_established
/// [`Connection::import_established`]: super::Connection::import_established
pub struct ExportedState(Zeroizing<Vec<u8>>);

impl ExportedState {
    /// The serialized state, to transfer to the importing process.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The serialized length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: an exported state is never empty. Present for the
    /// `len` / `is_empty` convention.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for ExportedState {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for ExportedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ExportedState([REDACTED; {} bytes])", self.0.len())
    }
}

/// The decoded state, version-independent part. Built by the engines'
/// `export_established` and consumed by their `import_established`.
pub(crate) struct Established {
    pub(crate) version: ProtocolVersion,
    pub(crate) suite: super::SupportedCipherSuite,
    /// Next inbound record's sequence number under the current read key.
    pub(crate) read_seq: u64,
    /// Next outbound record's sequence number under the current write key.
    pub(crate) write_seq: u64,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) server_name: Option<String>,
    pub(crate) group: Option<u16>,
    pub(crate) peer_certificates: Option<crate::tls::CertChain>,
    pub(crate) peer_signature_scheme: Option<SignatureScheme>,
    /// The peer's `record_size_limit`, bounding what we send.
    pub(crate) peer_record_size_limit: Option<crate::tls::RecordSizeLimit>,
    /// Our `record_size_limit` in force on inbound records.
    pub(crate) inbound_record_size_limit: Option<crate::tls::RecordSizeLimit>,
    /// The client offered `record_size_limit` (drives the
    /// `record_size_limit_negotiated` accessor).
    pub(crate) record_size_limit_negotiated: bool,
    pub(crate) server_cert_type: super::CertType,
    pub(crate) client_cert_type: super::CertType,
    pub(crate) detail: VersionDetail,
}

/// The version-specific part of [`Established`].
pub(crate) enum VersionDetail {
    Tls13(Tls13Detail),
    Tls12(Tls12Detail),
}

/// TLS 1.3 key material and counters.
pub(crate) struct Tls13Detail {
    /// Current `client_application_traffic_secret_N`.
    pub(crate) client_secret: Zeroizing<Vec<u8>>,
    /// Current `server_application_traffic_secret_N`.
    pub(crate) server_secret: Zeroizing<Vec<u8>>,
    pub(crate) exporter_secret: Zeroizing<Vec<u8>>,
    pub(crate) resumption_secret: Option<Zeroizing<Vec<u8>>>,
    pub(crate) peer_key_updates: u32,
    pub(crate) sent_key_updates: u32,
    pub(crate) consecutive_key_updates: u32,
    pub(crate) psk: super::conn::PskOutcome,
    pub(crate) hello_retry: bool,
    pub(crate) early_data_offered: bool,
    pub(crate) early_data_accepted: bool,
}

pub(crate) struct Tls12Detail {
    pub(crate) resumed: bool,
    pub(crate) master: crate::tls::secret::MasterSecret,
    pub(crate) client_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
    pub(crate) ems: bool,
}

impl Established {
    /// Serializes into a fresh [`ExportedState`]. Two passes - size, then
    /// write - so the secret-bearing buffer is allocated once at its final
    /// size and never reallocated (a reallocation would leave a copy of the
    /// secrets in freed memory).
    pub(crate) fn encode(&self) -> ExportedState {
        let mut len = MAGIC.len() + 2;
        self.fields(&mut |_, v| len += 5 + v.len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        self.fields(&mut |tag, v| {
            out.push(tag);
            out.extend_from_slice(
                &u32::try_from(v.len())
                    .expect("export field length fits the format")
                    .to_be_bytes(),
            );
            out.extend_from_slice(v);
        });
        debug_assert_eq!(out.len(), len);
        ExportedState(out)
    }

    /// Visits every field in ascending tag order.
    fn fields(&self, f: &mut dyn FnMut(u8, &[u8])) {
        f(T_VERSION, &self.version.as_u16().to_be_bytes());
        f(T_ROLE, &[ROLE_SERVER]);
        f(T_SUITE, &self.suite.codepoint().to_be_bytes());
        f(T_READ_SEQ, &self.read_seq.to_be_bytes());
        f(T_WRITE_SEQ, &self.write_seq.to_be_bytes());
        f(T_FLAGS, &self.flags().to_be_bytes());
        if let Some(a) = &self.alpn {
            f(T_ALPN, a);
        }
        if let Some(n) = &self.server_name {
            f(T_SERVER_NAME, n.as_bytes());
        }
        if let Some(g) = self.group {
            f(T_GROUP, &g.to_be_bytes());
        }
        for c in self
            .peer_certificates
            .as_ref()
            .map_or(&[][..], crate::tls::CertChain::as_slice)
        {
            f(T_PEER_CERT, c);
        }
        if let Some(s) = self.peer_signature_scheme {
            f(T_PEER_SIG_SCHEME, &s.0.to_be_bytes());
        }
        if let Some(l) = self.peer_record_size_limit {
            f(T_PEER_RECORD_LIMIT, &l.bytes().to_be_bytes());
        }
        if let Some(l) = self.inbound_record_size_limit {
            f(T_INBOUND_RECORD_LIMIT, &l.bytes().to_be_bytes());
        }
        f(
            T_CERT_TYPES,
            &[
                self.server_cert_type.codepoint(),
                self.client_cert_type.codepoint(),
            ],
        );
        match &self.detail {
            VersionDetail::Tls13(d) => {
                f(T13_CLIENT_SECRET, &d.client_secret);
                f(T13_SERVER_SECRET, &d.server_secret);
                f(T13_EXPORTER_SECRET, &d.exporter_secret);
                if let Some(r) = &d.resumption_secret {
                    f(T13_RESUMPTION_SECRET, r);
                }
                let mut ku = [0u8; 12];
                ku[..4].copy_from_slice(&d.peer_key_updates.to_be_bytes());
                ku[4..8].copy_from_slice(&d.sent_key_updates.to_be_bytes());
                ku[8..].copy_from_slice(&d.consecutive_key_updates.to_be_bytes());
                f(T13_KEY_UPDATES, &ku);
                if let Some(m) = d.psk.mode() {
                    f(T13_PSK_MODE, &[m.wire()]);
                }
                if let Some(id) = d.psk.identity() {
                    f(T13_EXTERNAL_PSK_ID, id);
                }
            }
            VersionDetail::Tls12(d) => {
                f(T12_MASTER, d.master.bytes());
                f(T12_CLIENT_RANDOM, &d.client_random);
                f(T12_SERVER_RANDOM, &d.server_random);
            }
        }
    }

    fn flags(&self) -> u32 {
        let mut fl = 0;
        let mut set = |b: bool, bit: u32| {
            if b {
                fl |= bit;
            }
        };
        set(self.record_size_limit_negotiated, F_RECORD_LIMIT_NEGOTIATED);
        match &self.detail {
            VersionDetail::Tls13(d) => {
                set(d.hello_retry, F_HRR);
                set(d.early_data_offered, F_EARLY_DATA_OFFERED);
                set(d.early_data_accepted, F_EARLY_DATA_ACCEPTED);
                set(d.psk.mode().is_some(), F_PSK_USED);
                set(d.psk.resumed(), F_RESUMED);
            }
            VersionDetail::Tls12(d) => {
                set(d.resumed, F_RESUMED);
                set(d.ems, F_EMS);
            }
        }
        fl
    }

    /// Parses an exported blob. See the module docs for the error mapping.
    pub(crate) fn decode(blob: &[u8]) -> Result<Self, Error> {
        let rest = blob.strip_prefix(MAGIC).ok_or(Error::Decode)?;
        let (ver, mut rest) = split(rest, 2)?;
        if u16::from_be_bytes([ver[0], ver[1]]) != FORMAT_VERSION {
            return Err(Error::UnsupportedExportFormat);
        }

        let mut raw = RawFields::default();
        let mut last_tag = 0u8;
        while !rest.is_empty() {
            let (hdr, r) = split(rest, 5)?;
            let tag = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let (value, r) = split(r, len)?;
            rest = r;
            // Ascending order; only a certificate may repeat.
            if tag < last_tag || (tag == last_tag && tag != T_PEER_CERT) {
                return Err(Error::Decode);
            }
            last_tag = tag;
            raw.set(tag, value)?;
        }
        raw.build()
    }
}

/// Splits `n` bytes off the front of `b`.
fn split(b: &[u8], n: usize) -> Result<(&[u8], &[u8]), Error> {
    if b.len() < n {
        return Err(Error::Decode);
    }
    Ok(b.split_at(n))
}

/// A required field's value.
fn req(v: Option<&[u8]>) -> Result<&[u8], Error> {
    v.ok_or(Error::Decode)
}

fn be_u16(v: &[u8]) -> Result<u16, Error> {
    let a: [u8; 2] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u16::from_be_bytes(a))
}

fn be_u32(v: &[u8]) -> Result<u32, Error> {
    let a: [u8; 4] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u32::from_be_bytes(a))
}

fn be_u64(v: &[u8]) -> Result<u64, Error> {
    let a: [u8; 8] = v.try_into().map_err(|_| Error::Decode)?;
    Ok(u64::from_be_bytes(a))
}

/// The fields of a blob as borrowed slices, before validation.
#[derive(Default)]
struct RawFields<'a> {
    version: Option<&'a [u8]>,
    role: Option<&'a [u8]>,
    suite: Option<&'a [u8]>,
    read_seq: Option<&'a [u8]>,
    write_seq: Option<&'a [u8]>,
    flags: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    server_name: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    peer_certs: Vec<&'a [u8]>,
    peer_sig_scheme: Option<&'a [u8]>,
    peer_record_limit: Option<&'a [u8]>,
    inbound_record_limit: Option<&'a [u8]>,
    cert_types: Option<&'a [u8]>,
    t13_client: Option<&'a [u8]>,
    t13_server: Option<&'a [u8]>,
    t13_exporter: Option<&'a [u8]>,
    t13_resumption: Option<&'a [u8]>,
    t13_key_updates: Option<&'a [u8]>,
    t13_psk_mode: Option<&'a [u8]>,
    t13_external_psk_id: Option<&'a [u8]>,
    t12_master: Option<&'a [u8]>,
    t12_client_random: Option<&'a [u8]>,
    t12_server_random: Option<&'a [u8]>,
}

impl<'a> RawFields<'a> {
    fn set(&mut self, tag: u8, v: &'a [u8]) -> Result<(), Error> {
        let slot = match tag {
            T_PEER_CERT => {
                self.peer_certs.push(v);
                return Ok(());
            }
            T_VERSION => &mut self.version,
            T_ROLE => &mut self.role,
            T_SUITE => &mut self.suite,
            T_READ_SEQ => &mut self.read_seq,
            T_WRITE_SEQ => &mut self.write_seq,
            T_FLAGS => &mut self.flags,
            T_ALPN => &mut self.alpn,
            T_SERVER_NAME => &mut self.server_name,
            T_GROUP => &mut self.group,
            T_PEER_SIG_SCHEME => &mut self.peer_sig_scheme,
            T_PEER_RECORD_LIMIT => &mut self.peer_record_limit,
            T_INBOUND_RECORD_LIMIT => &mut self.inbound_record_limit,
            T_CERT_TYPES => &mut self.cert_types,
            T13_CLIENT_SECRET => &mut self.t13_client,
            T13_SERVER_SECRET => &mut self.t13_server,
            T13_EXPORTER_SECRET => &mut self.t13_exporter,
            T13_RESUMPTION_SECRET => &mut self.t13_resumption,
            T13_KEY_UPDATES => &mut self.t13_key_updates,
            T13_PSK_MODE => &mut self.t13_psk_mode,
            T13_EXTERNAL_PSK_ID => &mut self.t13_external_psk_id,
            T12_MASTER => &mut self.t12_master,
            T12_CLIENT_RANDOM => &mut self.t12_client_random,
            T12_SERVER_RANDOM => &mut self.t12_server_random,
            _ => return Err(Error::Decode),
        };
        *slot = Some(v);
        Ok(())
    }

    fn has_tls13_fields(&self) -> bool {
        self.t13_client.is_some()
            || self.t13_server.is_some()
            || self.t13_exporter.is_some()
            || self.t13_resumption.is_some()
            || self.t13_key_updates.is_some()
            || self.t13_psk_mode.is_some()
            || self.t13_external_psk_id.is_some()
    }

    fn has_tls12_fields(&self) -> bool {
        self.t12_master.is_some()
            || self.t12_client_random.is_some()
            || self.t12_server_random.is_some()
    }

    fn build(self) -> Result<Established, Error> {
        let version = ProtocolVersion::from_u16(be_u16(req(self.version)?)?);
        if req(self.role)? != [ROLE_SERVER] {
            return Err(Error::Decode);
        }
        let suite = super::SupportedCipherSuite::from_codepoint(be_u16(req(self.suite)?)?)
            .filter(|s| s.version() == version)
            .ok_or(Error::Decode)?;
        let read_seq = be_u64(req(self.read_seq)?)?;
        let write_seq = be_u64(req(self.write_seq)?)?;
        let flags = be_u32(req(self.flags)?)?;
        if flags & !F_KNOWN != 0 {
            return Err(Error::Decode);
        }
        let flag = |bit: u32| flags & bit != 0;
        let opt_u16 = |v: Option<&[u8]>| v.map(be_u16).transpose();
        let server_name = match self.server_name {
            Some(n) => Some(String::from(
                core::str::from_utf8(n).map_err(|_| Error::Decode)?,
            )),
            None => None,
        };
        let cert_types = req(self.cert_types)?;
        if cert_types.len() != 2 {
            return Err(Error::Decode);
        }

        let detail = match version {
            ProtocolVersion::TLSv1_3 => {
                if self.has_tls12_fields() || flag(F_EMS) {
                    return Err(Error::Decode);
                }
                let params = suite.params();
                let hash_len = params.hash.output_len();
                let secret = |v: Option<&[u8]>| -> Result<Zeroizing<Vec<u8>>, Error> {
                    let v = v.ok_or(Error::Decode)?;
                    if v.len() != hash_len {
                        return Err(Error::Decode);
                    }
                    Ok(Zeroizing::new(v.to_vec()))
                };
                let resumption_secret = match self.t13_resumption {
                    Some(_) => Some(secret(self.t13_resumption)?),
                    None => None,
                };
                let ku = req(self.t13_key_updates)?;
                if ku.len() != 12 {
                    return Err(Error::Decode);
                }
                use super::{conn::PskOutcome, psk::PskKeyExchangeMode};
                let psk = match (
                    flag(F_PSK_USED),
                    self.t13_psk_mode,
                    self.t13_external_psk_id,
                ) {
                    (false, None, None) => PskOutcome::None,
                    (true, Some([m]), identity) => {
                        let mode = match m {
                            0 => PskKeyExchangeMode::PskKe,
                            1 => PskKeyExchangeMode::PskDheKe,
                            _ => return Err(Error::Decode),
                        };
                        if identity.is_some_and(<[u8]>::is_empty) {
                            return Err(Error::Decode);
                        }
                        PskOutcome::selected(mode, identity.map(<[u8]>::to_vec))
                    }
                    _ => return Err(Error::Decode),
                };
                if psk.resumed() != flag(F_RESUMED) {
                    return Err(Error::Decode);
                }
                VersionDetail::Tls13(Tls13Detail {
                    client_secret: secret(self.t13_client)?,
                    server_secret: secret(self.t13_server)?,
                    exporter_secret: secret(self.t13_exporter)?,
                    resumption_secret,
                    peer_key_updates: be_u32(&ku[..4])?,
                    sent_key_updates: be_u32(&ku[4..8])?,
                    consecutive_key_updates: be_u32(&ku[8..])?,
                    psk,
                    hello_retry: flag(F_HRR),
                    early_data_offered: flag(F_EARLY_DATA_OFFERED),
                    early_data_accepted: flag(F_EARLY_DATA_ACCEPTED),
                })
            }
            ProtocolVersion::TLSv1_2 => {
                if self.has_tls13_fields()
                    || flag(F_HRR)
                    || flag(F_EARLY_DATA_OFFERED)
                    || flag(F_EARLY_DATA_ACCEPTED)
                    || flag(F_PSK_USED)
                {
                    return Err(Error::Decode);
                }
                let master: [u8; 48] = req(self.t12_master)?
                    .try_into()
                    .map_err(|_| Error::Decode)?;
                let random = |v: Option<&[u8]>| -> Result<[u8; 32], Error> {
                    v.ok_or(Error::Decode)?
                        .try_into()
                        .map_err(|_| Error::Decode)
                };
                VersionDetail::Tls12(Tls12Detail {
                    master: master.into(),
                    client_random: random(self.t12_client_random)?,
                    server_random: random(self.t12_server_random)?,
                    resumed: flag(F_RESUMED),
                    ems: flag(F_EMS),
                })
            }
            _ => return Err(Error::Decode),
        };

        Ok(Established {
            version,
            suite,
            read_seq,
            write_seq,
            alpn: self.alpn.map(<[u8]>::to_vec),
            server_name,
            group: opt_u16(self.group)?,
            peer_certificates: crate::tls::CertChain::new(
                self.peer_certs.iter().map(|c| c.to_vec()).collect(),
            ),
            peer_signature_scheme: opt_u16(self.peer_sig_scheme)?.map(SignatureScheme),
            peer_record_size_limit: opt_u16(self.peer_record_limit)?
                .map(crate::tls::RecordSizeLimit::new)
                .transpose()
                .map_err(|_| Error::Decode)?,
            inbound_record_size_limit: opt_u16(self.inbound_record_limit)?
                .map(crate::tls::RecordSizeLimit::new)
                .transpose()
                .map_err(|_| Error::Decode)?,
            record_size_limit_negotiated: flag(F_RECORD_LIMIT_NEGOTIATED),
            server_cert_type: super::CertType::from_codepoint(cert_types[0])
                .ok_or(Error::Decode)?,
            client_cert_type: super::CertType::from_codepoint(cert_types[1])
                .ok_or(Error::Decode)?,
            detail,
        })
    }
}
