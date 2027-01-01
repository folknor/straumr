//! The conversations there are, by the engine that is the subject of them.

use crate::tls_peers::Endpoint;

use std::sync::OnceLock;

use straumr_tls::tls::{ProtocolVersion, SupportedCipherSuite as Suites};

use super::Recording;
use crate::tls_peers::{Exchange, Keys, Setup, Short, Staple};

const V12: &[ProtocolVersion] = &[ProtocolVersion::TLSv1_2];
const V13: &[ProtocolVersion] = &[ProtocolVersion::TLSv1_3];
const BOTH: &[ProtocolVersion] = &[ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2];

/// The raised limit of a Certificate message in some scenarios.
const RAISED: usize = 512 * 1024;

pub(super) struct Scenario {
    pub(super) name: &'static str,
    pub(super) setup: Setup,
    /// Its honest peer has shown all that the subject insists on.
    pub(super) completes: bool,
    /// What the seed of the honest conversation reaches.
    pub(super) reaches: &'static [&'static str],
}

/// The scenarios of one engine, which is that of the client or that of the server.
pub(super) struct Engine {
    pub(super) role: Endpoint,
    pub(super) version: ProtocolVersion,
    pub(super) scenarios: &'static [Scenario],
    pub(super) recordings: &'static [OnceLock<Recording>; 16],
}

/// For the scenarios of each of the [`ENGINES`].
pub(super) static RECORDINGS: [[OnceLock<Recording>; 16]; 4] =
    [const { [const { OnceLock::new() }; 16] }; 4];

pub(super) static CLIENT13: Engine = Engine {
    role: Endpoint::Client,
    version: ProtocolVersion::TLSv1_3,
    recordings: &RECORDINGS[0],
    scenarios: &[
        Scenario {
            name: "honest",
            setup: Setup::of(V13),
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "with a certificate of the client",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual"],
        },
        Scenario {
            name: "without the certificate that is asked for",
            setup: Setup {
                client_auth: Some(false),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "after a retry",
            setup: Setup {
                retry: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "retry"],
        },
        Scenario {
            name: "with a signer of its own",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                client_signs_elsewhere: true,
                suites: Some(&[Suites::Aes256GcmSha384]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual", "signer"],
        },
        Scenario {
            name: "of both versions",
            setup: Setup {
                client_versions: BOTH,
                suites: Some(&[Suites::ChaCha20Poly1305Sha256]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "with other limits",
            setup: Setup {
                record_size_limit: Some(512),
                certificate_message: Some(RAISED),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "with RSA keys",
            setup: Setup {
                keys: Keys::Rsa,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual", "RSA"],
        },
        Scenario {
            name: "with a staple",
            setup: Setup {
                staple: Some(Staple::Good),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "stapled"],
        },
        Scenario {
            name: "with a staple that revokes",
            setup: Setup {
                staple: Some(Staple::Revoked),
                ..Setup::of(V13)
            },
            completes: false,
            reaches: &["wrong certificate"],
        },
        Scenario {
            name: "with a hybrid",
            setup: Setup {
                exchange: Exchange::X25519MlKem768,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "hybrid"],
        },
        Scenario {
            name: "with ML-DSA keys",
            setup: Setup {
                keys: Keys::MlDsa,
                exchange: Exchange::Secp384r1MlKem1024,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &[
                "complete",
                "data",
                "key update",
                "mutual",
                "hybrid",
                "ML-DSA",
            ],
        },
        Scenario {
            name: "with X25519 alone",
            setup: Setup {
                exchange: Exchange::Short(Short::X25519),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "X25519"],
        },
        Scenario {
            name: "with P-256 alone",
            setup: Setup {
                exchange: Exchange::Short(Short::P256),
                suites: Some(&[Suites::Aes256GcmSha384]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "P-256"],
        },
        Scenario {
            name: "with X25519 alone after a retry",
            setup: Setup {
                exchange: Exchange::Short(Short::X25519),
                retry: true,
                suites: Some(&[Suites::Aes256GcmSha384]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "retry", "X25519"],
        },
        Scenario {
            name: "with P-256 alone after a retry",
            setup: Setup {
                exchange: Exchange::Short(Short::P256),
                retry: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "retry", "P-256"],
        },
    ],
};

pub(super) static SERVER13: Engine = Engine {
    role: Endpoint::Server,
    version: ProtocolVersion::TLSv1_3,
    recordings: &RECORDINGS[1],
    scenarios: &[
        Scenario {
            name: "honest",
            setup: Setup::of(V13),
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "with a certificate of the client",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual"],
        },
        Scenario {
            name: "without the certificate that is asked for",
            setup: Setup {
                client_auth: Some(false),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update"],
        },
        Scenario {
            name: "after a retry",
            setup: Setup {
                retry: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "retry"],
        },
        Scenario {
            name: "without the certificate that is required",
            setup: Setup {
                client_auth: Some(true),
                ..Setup::of(V13)
            },
            completes: false,
            reaches: &["no certificate"],
        },
        Scenario {
            name: "with a signer of its own",
            setup: Setup {
                server_signs_elsewhere: true,
                suites: Some(&[Suites::Aes256GcmSha384]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "signer"],
        },
        Scenario {
            name: "of both versions",
            setup: Setup {
                server_versions: BOTH,
                client_auth: Some(true),
                client_shows: true,
                suites: Some(&[
                    Suites::ChaCha20Poly1305Sha256,
                    Suites::EcdheEcdsaChaCha20Poly1305Sha256,
                ]),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual"],
        },
        Scenario {
            name: "with other limits",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                record_size_limit: Some(512),
                certificate_message: Some(RAISED),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual"],
        },
        Scenario {
            name: "with RSA keys",
            setup: Setup {
                keys: Keys::Rsa,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "mutual", "RSA"],
        },
        Scenario {
            name: "with a staple",
            setup: Setup {
                staple: Some(Staple::Good),
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "stapled"],
        },
        Scenario {
            name: "with a hybrid",
            setup: Setup {
                exchange: Exchange::X25519MlKem768,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &["complete", "data", "key update", "hybrid"],
        },
        Scenario {
            name: "with ML-DSA keys",
            setup: Setup {
                keys: Keys::MlDsa,
                exchange: Exchange::Secp384r1MlKem1024,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V13)
            },
            completes: true,
            reaches: &[
                "complete",
                "data",
                "key update",
                "mutual",
                "hybrid",
                "ML-DSA",
            ],
        },
    ],
};

pub(super) static CLIENT12: Engine = Engine {
    role: Endpoint::Client,
    version: ProtocolVersion::TLSv1_2,
    recordings: &RECORDINGS[2],
    scenarios: &[
        Scenario {
            name: "honest",
            setup: Setup::of(V12),
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "with a certificate of the client",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                suites: Some(&[Suites::EcdheEcdsaChaCha20Poly1305Sha256]),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "mutual"],
        },
        Scenario {
            name: "without the certificate that is asked for",
            setup: Setup {
                client_auth: Some(false),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "of both versions",
            setup: Setup {
                client_versions: BOTH,
                suites: Some(&[Suites::EcdheEcdsaAes256GcmSha384]),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "with other limits",
            setup: Setup {
                record_size_limit: Some(512),
                certificate_message: Some(RAISED),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "with RSA keys",
            setup: Setup {
                keys: Keys::Rsa,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "mutual", "RSA"],
        },
        Scenario {
            name: "with a staple",
            setup: Setup {
                staple: Some(Staple::Good),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "stapled"],
        },
        Scenario {
            name: "with a staple that revokes",
            setup: Setup {
                staple: Some(Staple::Revoked),
                ..Setup::of(V12)
            },
            completes: false,
            reaches: &["wrong certificate"],
        },
        // One that has had shares of the client for better groups, as public servers do.
        Scenario {
            name: "with X25519 alone",
            setup: Setup {
                exchange: Exchange::Short(Short::X25519),
                client_versions: BOTH,
                retry: true,
                suites: Some(&[Suites::EcdheEcdsaAes256GcmSha384]),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "X25519"],
        },
        Scenario {
            name: "with P-256 alone",
            setup: Setup {
                exchange: Exchange::Short(Short::P256),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "P-256"],
        },
    ],
};

pub(super) static SERVER12: Engine = Engine {
    role: Endpoint::Server,
    version: ProtocolVersion::TLSv1_2,
    recordings: &RECORDINGS[3],
    scenarios: &[
        Scenario {
            name: "honest",
            setup: Setup::of(V12),
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "with a certificate of the client",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                suites: Some(&[Suites::EcdheEcdsaChaCha20Poly1305Sha256]),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "mutual"],
        },
        Scenario {
            name: "without the certificate that is asked for",
            setup: Setup {
                client_auth: Some(false),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "without the certificate that is required",
            setup: Setup {
                client_auth: Some(true),
                ..Setup::of(V12)
            },
            completes: false,
            reaches: &["no certificate"],
        },
        Scenario {
            name: "of both versions",
            setup: Setup {
                server_versions: BOTH,
                suites: Some(&[Suites::Aes256GcmSha384, Suites::EcdheEcdsaAes256GcmSha384]),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data"],
        },
        Scenario {
            name: "with other limits",
            setup: Setup {
                client_auth: Some(true),
                client_shows: true,
                record_size_limit: Some(512),
                certificate_message: Some(RAISED),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "mutual"],
        },
        Scenario {
            name: "with RSA keys",
            setup: Setup {
                keys: Keys::Rsa,
                client_auth: Some(true),
                client_shows: true,
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "mutual", "RSA"],
        },
        Scenario {
            name: "with a staple",
            setup: Setup {
                staple: Some(Staple::Good),
                ..Setup::of(V12)
            },
            completes: true,
            reaches: &["complete", "data", "stapled"],
        },
    ],
};

pub(super) static ENGINES: [&Engine; 4] = [&CLIENT13, &SERVER13, &CLIENT12, &SERVER12];
