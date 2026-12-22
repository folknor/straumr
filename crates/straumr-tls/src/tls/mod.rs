//! TLS 1.2 and 1.3 sans-I/O protocol engines.
//!
//! Configure a peer with [Config::builder], then use [Connection::drive],
//! [Connection::feed] and [Connection::pop] for wire I/O. Application bytes
//! pass through [Connection::send] and [Connection::recv]. For blocking I/O
//! use [crate::TlsStream]. The TLS 1.2 suites require ECDHE and use AES-GCM
//! or ChaCha20-Poly1305. TLS 1.3 also supports X25519MLKEM768.

pub(crate) mod codec;
pub(crate) mod config;
pub(crate) mod conn;
mod connection;
pub(crate) mod crypto;
mod error;
mod groups;
pub(crate) mod keylog;
pub(crate) mod limits;
pub(crate) mod opts;
#[cfg(test)]
#[path = "tests/pair.rs"]
pub(crate) mod pair;
pub(crate) mod peek;
pub(crate) mod pki;
pub(crate) mod plan;
mod policy;
pub(crate) mod refusal;
mod secret;
mod signer;
mod version;

pub use crate::ident::{DnsName, ReferenceName};
pub(crate) use config::Versions;
pub use config::{
    CertificateVerification, CertificateVerifier, ClientAuth, Clock, Config, ConfigBuilder,
    ConfigError, EntropySource, Identity, PeerCertificates, RecordSizeLimit, SigningKey,
    SystemClock,
};
pub use connection::{Connection, HandshakeInfo, SignatureRequest, Step};
pub use crypto::SupportedCipherSuite;
pub use error::{Alert, AlertDescription, AlertLevel, Error};
pub use groups::NamedGroup;
pub use keylog::KeyLog;
pub use keylog::{WriterKeyLog, file_keylog};
pub use peek::{ClientHelloInfo, ClientHelloPeeker, peek_client_hello};
pub use pki::{
    CertChain, CertificatePolicy, CertificateReason, CrlStore, IssuerPolicy, NameForm, OcspRefusal,
    PathLimit, RootCertStore, StoreError, is_public_suffix,
};
pub use policy::{ClientPolicy, Offer, PolicySetting};
pub use refusal::{CertificateError, VerifierError, VerifierUnavailable};
pub use signer::LocalSigner;
pub use signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
pub use version::{ContentType, ProtocolVersion};
