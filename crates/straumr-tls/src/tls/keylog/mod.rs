//! `SSLKEYLOGFILE`-format key-material sink for TLS.
//!
//! Wireshark, NSS, curl and friends use a de-facto file format known as
//! `SSLKEYLOGFILE` to dump the per-handshake secrets needed to decrypt a
//! captured TLS trace offline. The format is one line per secret:
//!
//! ```text
//! <LABEL> <client_random_hex> <secret_hex>
//! ```
//!
//! [`KeyLog`] is the trait every TLS engine in this crate calls into
//! when it derives a logged secret. The sink is registered once, on the
//! [`super::ClientConfig`] or [`super::ServerConfig`], and the engine invokes
//! [`KeyLog::log`] right after each derivation. When no sink is registered
//! (the default), nothing is logged and the engine fast-paths the
//! [`Option::is_some`] check.
//!
//! Labels emitted by this crate are the NSS / Wireshark / curl canon:
//!
//! | label | scope |
//! |---|---|
//! | `CLIENT_RANDOM` | TLS 1.2: the 48-byte master secret |
//! | `CLIENT_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 |
//! | `SERVER_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 |
//! | `CLIENT_TRAFFIC_SECRET_0` | TLS 1.3 application secret |
//! | `SERVER_TRAFFIC_SECRET_0` | TLS 1.3 application secret |
//! | `EXPORTER_SECRET` | TLS 1.3 exporter master secret |
//!
//! The convenience implementation [`WriterKeyLog`] wraps any
//! `std::io::Write` (a dedicated private file or a test buffer) behind a
//! `Mutex` so it can be shared across connections from one configuration.
//!
//! ```no_run
//! use std::path::Path;
//! use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust, KeyLogMode, file_keylog};
//!
//! fn logged(trust: Trust, private_dir: &Path) -> Result<ClientConfig, Box<dyn std::error::Error>> {
//!     let sink = file_keylog(&private_dir.join("keys.log"), KeyLogMode::CreateNew, 1 << 20)?;
//!     Ok(ClientConfig::builder(ClientPolicy::public(), trust).key_log(sink).build()?)
//! }
//! ```

mod file;
mod limits;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
mod writer;
pub use file::{KeyLogMode, KeyLogRefusal, file_keylog};
pub use writer::{KeyLogStatus, WriterKeyLog};

/// Sink for handshake secrets in NSS `SSLKEYLOGFILE` format.
///
/// Implementations are called from the handshake state machine and must be
/// cheap: don't block on the network, don't take a slow lock. A
/// `Mutex<impl Write>` is fine.
///
/// `Send + Sync` because the same configuration (and therefore the same
/// `straumr_base::Shared<dyn KeyLog>`) can back multiple concurrent connections.
pub trait KeyLog: Send + Sync {
    /// Record one borrowed secret. Do not retain copies beyond their intended use.
    fn log(&self, record: KeyLogRecord<'_>);
}

/// A borrowed NSS record. Only the handshake constructs these views.
pub struct KeyLogRecord<'a> {
    random: &'a [u8; 32],
    value: Logged<'a>,
}

use super::crypto::{ApplicationSecrets, ExporterSecret, HandshakeSecrets, TrafficSecret};

enum Logged<'a> {
    Master(&'a [u8; 48]),
    ClientHandshake(&'a TrafficSecret),
    ServerHandshake(&'a TrafficSecret),
    ClientApplication(&'a TrafficSecret),
    ServerApplication(&'a TrafficSecret),
    Exporter(&'a ExporterSecret),
}

impl<'a> KeyLogRecord<'a> {
    /// Canonical NSS label.
    pub fn label(&self) -> &'static str {
        match self.value {
            Logged::Master(_) => "CLIENT_RANDOM",
            Logged::ClientHandshake(_) => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            Logged::ServerHandshake(_) => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            Logged::ClientApplication(_) => "CLIENT_TRAFFIC_SECRET_0",
            Logged::ServerApplication(_) => "SERVER_TRAFFIC_SECRET_0",
            Logged::Exporter(_) => "EXPORTER_SECRET",
        }
    }
    /// Random from the ClientHello.
    pub fn client_random(&self) -> &'a [u8; 32] {
        self.random
    }
    /// Raw secret bytes.
    pub fn secret(&self) -> &'a [u8] {
        match self.value {
            Logged::Master(s) => s,
            Logged::ClientHandshake(s)
            | Logged::ServerHandshake(s)
            | Logged::ClientApplication(s)
            | Logged::ServerApplication(s) => s.as_slice(),
            Logged::Exporter(s) => s.as_slice(),
        }
    }
}

impl dyn KeyLog {
    pub(crate) fn log_master_secret(
        &self,
        random: &crate::tls::codec::ClientRandom,
        master: &crate::tls::crypto::MasterSecret,
    ) {
        self.tell(random, Logged::Master(master.bytes()));
    }

    /// The sink is the application's, and its marks are none of the stream that shakes hands.
    fn tell(&self, random: &crate::tls::codec::ClientRandom, value: Logged<'_>) {
        straumr_base::ambient::foreign(|| {
            self.log(KeyLogRecord {
                random: &random.0,
                value,
            });
        });
    }

    pub(crate) fn log_handshake_secrets(
        &self,
        random: &crate::tls::codec::ClientRandom,
        secrets: &HandshakeSecrets,
    ) {
        for value in [
            Logged::ClientHandshake(&secrets.client),
            Logged::ServerHandshake(&secrets.server),
        ] {
            self.tell(random, value);
        }
    }

    pub(crate) fn log_application_secrets(
        &self,
        random: &crate::tls::codec::ClientRandom,
        secrets: &ApplicationSecrets,
    ) {
        for value in [
            Logged::ClientApplication(&secrets.client),
            Logged::ServerApplication(&secrets.server),
            Logged::Exporter(&secrets.exporter),
        ] {
            self.tell(random, value);
        }
    }
}
