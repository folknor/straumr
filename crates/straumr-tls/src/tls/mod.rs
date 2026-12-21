//! TLS 1.2 and 1.3 sans-I/O protocol engines.
//!
//! Configure a peer with [Config::builder], then use [Connection::drive],
//! [Connection::feed] and [Connection::pop] for wire I/O. Application bytes
//! pass through [Connection::send] and [Connection::recv]. For blocking I/O
//! use [crate::TlsStream]. The TLS 1.2 suites require ECDHE and use AES-GCM
//! or ChaCha20-Poly1305. TLS 1.3 also supports X25519MLKEM768.

pub(crate) mod codec;
mod config;
pub(crate) mod conn;
mod connection;
pub(crate) mod crypto;
mod error;
mod groups;
mod handover;
pub(crate) mod keylog;
pub(crate) mod limits;
pub(crate) mod opts;
pub(crate) mod peek;
pub(crate) mod pki;
pub(crate) mod psk;
mod secret;
mod signer;
#[cfg(test)]
mod tests_handover;
#[cfg(test)]
mod tests_options;
mod version;

pub use codec::{CertType, CertTypePreference};
pub use config::{
    CertificateVerifier, ClientAuth, Clock, Config, ConfigBuilder, ConfigError, EntropySource,
    Identity, PeerCertificates, SigningKey, SystemClock,
};
#[cfg(test)]
pub(crate) use conn::ClientCertConfig;
pub use conn::ReplayWindow;
pub use connection::{Connection, ResumptionSession, SignatureRequest, Step};
pub use crypto::{HashAlg, SupportedCipherSuite};
pub use error::{Alert, AlertDescription, AlertLevel, Error};
pub use groups::NamedGroup;
pub use handover::ExportedState;
pub use keylog::KeyLog;
pub use keylog::{WriterKeyLog, file_keylog};
pub use peek::{ClientHelloInfo, peek_client_hello};
pub use pki::{CrlStore, RootCertStore, StoreError, is_public_suffix};
pub use psk::{ExternalPsk, PskKeyExchangeMode};
pub use secret::Secret32;
pub use signer::LocalSigner;
pub use signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
pub use version::{ContentType, ProtocolVersion};
