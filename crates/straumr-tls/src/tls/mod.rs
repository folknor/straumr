//! TLS 1.2 and 1.3 sans-I/O protocol engines.
//!
//! Configure a peer with [ClientConfig::builder] or [ServerConfig::builder], then use [Connection::drive],
//! [Connection::feed] and [Connection::pop] for wire I/O. Application bytes
//! pass through [Connection::send] and [Connection::recv]. For blocking I/O
//! use [crate::TlsStream]. The TLS 1.2 suites require ECDHE and use AES-GCM
//! or ChaCha20-Poly1305. TLS 1.3 also supports X25519MLKEM768 and SecP384r1MLKEM1024.

pub(crate) mod codec;
pub(crate) mod config;
pub(crate) mod conn;
mod connection;
pub(crate) mod crypto;
mod error;
mod fault;
mod groups;
mod identity;
use straumr_pki::IdentityIndex;
mod judgement;
pub(crate) mod keylog;
pub(crate) mod limits;
pub(crate) mod opts;
#[cfg(test)]
#[path = "tests/pair.rs"]
pub(crate) mod pair;
pub(crate) mod peek;
#[cfg(test)]
pub(crate) use straumr_pki::{OcspCheckError, VerifiedStaple};
pub(crate) mod plan;
mod policy;
pub(crate) mod refusal;
mod secret;
mod shown;
mod signer;
pub(crate) mod trust;
mod version;

pub use crate::model::TlsFailureClass;
pub(crate) use crate::model::TlsRole as Role;
pub(crate) use crate::model::{ChainIndex, OcspIndex};
pub use codec::ExtensionType;
pub(crate) use config::Versions;
pub use config::{
    AlpnOffer, CertificateMessageLimit, CertificateVerification, CertificateVerifier, ClientConfig,
    ClientConfigBuilder, ClientTarget, ClientTargetBuilder, ConfigError, Http2Baseline, NoTrustYet,
    PeerCertificates, PeerCheckError, PeerKind, PlatformConflict, RecordSizeLimit, ServerConfig,
    ServerConfigBuilder,
};
pub(crate) use connection::StreamStop;
pub use connection::{
    AlertOutcome, Connection, HandshakeInfo, Negotiated, Negotiation, SignatureRequest, Step,
};
pub use crypto::SupportedCipherSuite;
pub(crate) use error::{Alert, AlertLevel};
pub use error::{
    AlertDescription, Disposition, Error, ExporterFault, InternalFault, Mismatch, OfferRefused,
    RetryRequest, TlsLimit, WriteLimit,
};
pub(crate) use fault::Place;
pub use fault::{
    Due, ExtensionRule, FormRule, HandshakeField, HandshakeMessage, KeyShareRule, ProtocolFault,
    RecordRule, VersionFault,
};
pub use groups::{NamedGroup, PrivateExchange};
pub use identity::{
    Identity, IdentityError, IdentityExclusion, IdentityRefusal, ManualSigner, NotSigningKey,
    ServerIdentity, SigningKey,
};
pub use keylog::{KeyLog, KeyLogRecord};
pub use keylog::{KeyLogMode, KeyLogRefusal, KeyLogStatus, WriterKeyLog, file_keylog};
pub use limits::{InvalidCertificateMessageLimit, InvalidRecordSizeLimit};
pub use peek::{ClientHelloInfo, ClientHelloPeeker, OfferedName, RejectedHello, peek_client_hello};
pub use policy::{ClientPolicy, Offer, PolicySetting, PrivateAuthentication, ServerPolicy};
pub use refusal::{CertificateError, VerifierError, VerifierUnavailable};
pub use signer::{HandshakeSigner, Readiness, SignOp, SignProgress, SignerFailure};
pub use signer::{LocalKeyRequired, LocalSigner};
pub use straumr_base::time::WallClock;
pub use straumr_host::SystemClock;
pub(crate) use straumr_pki::{
    CertChain, CertificatePolicy, CertificateRejection, CrlSkips, VerifiedPath,
};
#[cfg(test)]
pub(crate) use straumr_pki::{
    CertificateReason, CrlInputIndex, CrlLimits, CrlRefreshError, CrlStore, DistrustList,
    IssuerPolicy, PathLimit, RootCertStore,
};
pub(crate) use straumr_pki::{DnsName, ReferenceName, ReferenceNameError};
pub use trust::{ClientAuth, ClientAuthMode, EmptyRoots, RootTrust, SoleVerifier, Trust};
pub(crate) use version::ContentType;
pub use version::{ProtocolVersion, UnknownCode};

#[cfg(all(test, feature = "system-trust"))]
mod system_tests;
