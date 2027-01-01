//! TLS 1.2 and 1.3 sans-I/O protocol engines.
//!
//! Configure a peer with [ClientConfig::builder] or [ServerConfig::builder], then use [Connection::drive],
//! [Connection::feed] and [Connection::pop] for wire I/O. Application bytes
//! pass through [Connection::send] and [Connection::recv]. For blocking I/O
//! use [crate::TlsStream]. The TLS 1.2 suites require ECDHE and use AES-GCM
//! or ChaCha20-Poly1305. TLS 1.3 also supports X25519MLKEM768 and SecP384r1MLKEM1024.

// The modules are layers. Each uses only those before it, by the module that owns the item and
// not by the names below. Textlints find a path that breaks this: docs/lints.md. They do not see
// where an inherent item comes from, so what a later layer adds to a type of an earlier one is a
// function or a constant of its own.
//
// 1. The names: `version` and `signature_registry` beside this module, which know nothing of it,
//    then `model`, `groups`, `fault` and `limits`. Two codes of the wire belong to the codec and
//    are used here: the number of a group, which the table of the groups gives, and the extension
//    that a fault names.
// 2. `codec`: bytes to messages and back, and what the protocol itself says of them. It knows
//    neither the configuration nor what this side prefers.
// 3. `crypto`: the key schedule, the PRF, sealing, and key exchange over shares as bytes. It
//    builds no extension and knows no identity.
// 4. All others: configurations, identities, evidence, the engines in `conn` and the connection.
//
// `error` is of no layer. It is what the whole connection returns, so it names the faults of all
// of them, and the codec and the cryptography return it too.

pub(crate) mod codec;
pub(crate) mod config;
pub(crate) mod conn;
pub(crate) mod connection;
pub(crate) mod crypto;
pub(crate) mod error;
mod evidence;
mod fault;
mod groups;
mod identity;
use straumr_pki::IdentityIndex;
mod judgement;
pub(crate) mod keylog;
pub(crate) mod limits;
pub(crate) mod opts;
pub(crate) mod peek;
#[cfg(test)]
pub(crate) use straumr_pki::{OcspCheckError, VerifiedStaple};
pub(crate) mod plan;
mod policy;
pub(crate) mod refusal;
mod shown;
mod signer;
pub(crate) mod trust;

pub use crate::model::TlsFailureClass;
pub(crate) use crate::model::TlsRole as Role;
pub(crate) use crate::model::{ChainIndex, OcspIndex};
pub(crate) use crate::version::ContentType;
pub(crate) use crate::version::Versions;
pub use crate::version::{ProtocolVersion, UnknownCode};
pub use codec::{ExtensionType, OfferedName};
pub use config::{
    AlpnError, AlpnOffer, CertificateMessageLimit, ClientConfig, ClientConfigBuilder, ClientTarget,
    ClientTargetBuilder, ConfigError, Http2Baseline, InvalidAlpnName, NoTrustYet, PlatformConflict,
    RecordSizeLimit, ServerConfig, ServerConfigBuilder,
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
pub use evidence::{
    CertificateVerification, CertificateVerifier, PeerCertificates, PeerCheckError, PeerKind,
};
pub use fault::{
    Due, ExtensionRule, FormRule, HandshakeField, HandshakeMessage, KeyShareRule, ProtocolFault,
    RecordRule, VersionFault,
};
pub use groups::NamedGroup;
pub use identity::{
    Identity, IdentityError, IdentityExclusion, IdentityRefusal, ManualSigner, NotSigningKey,
    SelfSignedError, ServerIdentity, SigningKey, StapleError,
};
pub use keylog::{KeyLog, KeyLogRecord};
pub use keylog::{KeyLogMode, KeyLogRefusal, KeyLogStatus, WriterKeyLog, file_keylog};
pub use limits::{InvalidCertificateMessageLimit, InvalidRecordSizeLimit};
pub use peek::{ClientHelloInfo, ClientHelloPeeker, RejectedHello, peek_client_hello};
pub use policy::{
    ClientPolicy, Offer, PolicySetting, PrivateAuthentication, PrivateExchange, ServerPolicy,
};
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
pub(crate) use straumr_pki::{ReferenceName, ReferenceNameError};
pub use trust::{ClientAuth, ClientAuthMode, EmptyRoots, RootTrust, SoleVerifier, Trust};

#[cfg(test)]
#[cfg(feature = "system-trust")]
mod system_tests;
