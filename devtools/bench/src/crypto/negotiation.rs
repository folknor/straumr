//! `tls-negotiation`: whole handshakes of two sans-IO `Connection`s in memory,
//! by what each end permits, who they are and how it ends.

use super::signature::key_name;
use super::{Identity, put_kernels};
use crate::common::{Args, Failure, Outcome, Report};
use straumr_bench::figure::field;
use straumr_crypto::ec::CurveId;
use straumr_pki::{CertificateReason, IssuerPolicy};
use straumr_tls::tls::{
    AlertDescription, ClientAuth, ClientConfig, ClientPolicy, Connection, Error, HandshakeInfo,
    Mismatch, NamedGroup, PrivateAuthentication, PrivateExchange, ProtocolVersion, ServerConfig,
    ServerPolicy, SigningKey, Trust,
};

const OLD: ProtocolVersion = ProtocolVersion::TLSv1_2;
const NEW: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// What the client permits, what the server does, and what they agree on.
struct Versions {
    name: &'static str,
    client: &'static [ProtocolVersion],
    server: &'static [ProtocolVersion],
    agreed: ProtocolVersion,
}

const VERSIONS: &[Versions] = &[
    Versions {
        name: "both",
        client: &[NEW, OLD],
        server: &[NEW, OLD],
        agreed: NEW,
    },
    Versions {
        name: "tls12",
        client: &[OLD],
        server: &[OLD],
        agreed: OLD,
    },
    Versions {
        name: "tls13",
        client: &[NEW],
        server: &[NEW],
        agreed: NEW,
    },
    Versions {
        name: "server-tls12",
        client: &[NEW, OLD],
        server: &[OLD],
        agreed: OLD,
    },
    Versions {
        name: "client-tls12",
        client: &[OLD],
        server: &[NEW, OLD],
        agreed: OLD,
    },
];

const GROUPS: &[(&str, Option<NamedGroup>)] = &[
    ("default", None),
    ("x25519mlkem768", Some(NamedGroup::X25519MlKem768)),
    ("p384", Some(NamedGroup::Secp384r1)),
    ("secp384r1mlkem1024", Some(NamedGroup::Secp384r1MlKem1024)),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Completed,
    /// The client has only P-256, which no server of this crate takes.
    NoGroup,
    /// The client trusts another root than the server's.
    UnknownIssuer,
    /// The server demands a certificate and the client has none.
    NoCertificate,
}

const ENDINGS: &[(&str, Ending)] = &[
    ("completed", Ending::Completed),
    ("no-group", Ending::NoGroup),
    ("unknown-issuer", Ending::UnknownIssuer),
    ("no-certificate", Ending::NoCertificate),
];

fn pick<'a, T>(
    args: &mut Args,
    name: &str,
    all: &'a [T],
    of: fn(&T) -> &'static str,
) -> Result<&'a T, Failure> {
    let names: Vec<&str> = all.iter().map(of).collect();
    let chosen = args.choice(name, &names)?;
    all.iter()
        .find(|item| of(item) == chosen)
        .ok_or_else(|| format!("unknown --{name}").into())
}

/// Everything until neither end has more to say, alerts included.
#[derive(Default)]
struct Exchange {
    client: Option<Error>,
    server: Option<Error>,
    client_bytes: u64,
    server_bytes: u64,
}

impl Exchange {
    fn run(c: &mut Connection, s: &mut Connection, wire: &mut Vec<u8>) -> Self {
        let mut all = Self::default();
        loop {
            let up = pass(c, s, wire, &mut all.server);
            let down = pass(s, c, wire, &mut all.client);
            all.client_bytes += up;
            all.server_bytes += down;
            if up == 0 && down == 0 {
                return all;
            }
        }
    }
}

/// Hands on what `from` has to say. An end that failed is told nothing more.
fn pass(
    from: &mut Connection,
    to: &mut Connection,
    wire: &mut Vec<u8>,
    failed: &mut Option<Error>,
) -> u64 {
    wire.clear();
    let n = from.pop_into(wire);
    if n > 0 && failed.is_none() {
        *failed = to.feed(wire).err();
    }
    n as u64
}

/// What both ends say of a handshake that completed.
type Settled = (Option<HandshakeInfo>, Option<HandshakeInfo>);

/// Checks that `exchange` ended as asked for, at both ends.
fn check(
    ending: Ending,
    exchange: &Exchange,
    c: &Connection,
    s: &Connection,
) -> Result<Settled, Failure> {
    use Error::{AlertReceived, Certificate, CertificateRequired, NothingInCommon, OfferRefused};
    let as_asked = match (ending, &exchange.client, &exchange.server) {
        (Ending::Completed, None, None) => c.is_handshake_complete() && s.is_handshake_complete(),
        (Ending::NoGroup, Some(OfferRefused(_)), Some(NothingInCommon(Mismatch::Group))) => true,
        (
            Ending::UnknownIssuer,
            Some(Certificate(why)),
            Some(AlertReceived(AlertDescription::UnknownCa)),
        ) => *why.reason() == CertificateReason::UnknownIssuer,
        (
            Ending::NoCertificate,
            Some(AlertReceived(
                AlertDescription::CertificateRequired | AlertDescription::HandshakeFailure,
            )),
            Some(CertificateRequired),
        ) => true,
        _ => false,
    };
    if !as_asked {
        return Err(format!(
            "it ended otherwise: client {:?}, server {:?}",
            exchange.client, exchange.server
        )
        .into());
    }
    Ok((c.handshake_info(), s.handshake_info()))
}

struct Setting<'a> {
    versions: &'a Versions,
    group: Option<NamedGroup>,
    ending: Ending,
    client_auth: bool,
    server: &'a Identity,
    client: Option<&'a Identity>,
    /// Whom the clients of this family are vouched for by.
    client_roots: &'a Identity,
}

impl Setting<'_> {
    /// Measure the larger hybrid under the private policy, also used for ML-DSA.
    fn private(&self) -> Option<(PrivateExchange, PrivateAuthentication)> {
        let mldsa = matches!(self.server.key, SigningKey::MlDsa(_));
        let large = self.group == Some(NamedGroup::Secp384r1MlKem1024);
        (mldsa || large).then_some((
            if large {
                PrivateExchange::Secp384r1MlKem1024
            } else {
                PrivateExchange::X25519MlKem768
            },
            if mldsa {
                PrivateAuthentication::MlDsa
            } else {
                PrivateAuthentication::P384
            },
        ))
    }

    /// With a named group the client has that one alone, so that it makes no key
    /// for another and is not asked again. Where TLS 1.2 is what comes of it, the
    /// curve of an ECDSA certificate has to be there too: that version reads the
    /// list for certificates as well.
    fn client_groups(&self) -> Option<Vec<NamedGroup>> {
        if self.ending == Ending::NoGroup {
            return Some(vec![NamedGroup::Secp256r1]);
        }
        let mut groups = vec![self.group?];
        if self.versions.agreed == OLD
            && let SigningKey::Ecdsa(key) = &self.server.key
        {
            groups.extend(match key.curve() {
                CurveId::P256 => Some(NamedGroup::Secp256r1),
                CurveId::P384 => Some(NamedGroup::Secp384r1),
                CurveId::P521 => None,
            });
        }
        Some(groups)
    }

    fn client_config(&self) -> Result<straumr_tls::tls::ClientTarget, Failure> {
        let mut policy = match self.private() {
            Some((exchange, authentication)) => {
                ClientPolicy::private_with(exchange, authentication)
            }
            None => ClientPolicy::public().issuers(IssuerPolicy::accept_p256()),
        };
        policy = policy.versions(self.versions.client);
        if let Some(groups) = self.client_groups() {
            policy = policy.key_exchange_groups(&groups);
        }
        let trusted = if self.ending == Ending::UnknownIssuer {
            self.client_roots
        } else {
            self.server
        };
        let mut builder = ClientConfig::builder(
            policy,
            Trust::roots(trusted.roots.clone()).map_err(|e| format!("roots: {e:?}"))?,
        )
        .server_name("localhost");
        if let Some(client) = self.client {
            builder = builder.identity(client.own.clone());
        }
        builder
            .build()
            .map_err(|e| format!("client config: {e:?}").into())
    }

    fn server_config(&self) -> Result<ServerConfig, Failure> {
        let mut policy = match self.private() {
            Some((exchange, authentication)) => {
                ServerPolicy::private_with(exchange, authentication)
            }
            None => ServerPolicy::public().issuers(IssuerPolicy::accept_p256()),
        };
        policy = policy.versions(self.versions.server);
        if let Some(group) = self.group {
            policy = policy.key_exchange_groups(&[group]);
        }
        let mut builder = ServerConfig::builder(policy, self.server.own.clone());
        if self.client_auth || self.ending == Ending::NoCertificate {
            builder = builder.client_auth(
                ClientAuth::new(
                    self.client_roots.roots.clone(),
                    straumr_tls::tls::ClientAuthMode::Required,
                )
                .map_err(|e| format!("roots: {e:?}"))?,
            );
        }
        builder
            .build()
            .map_err(|e| format!("server config: {e:?}").into())
    }

    /// The first handshake against what was asked for. The others are held to it.
    fn check_first(&self, settled: &Settled) -> Outcome {
        let (Some(client), Some(server)) = settled else {
            return Err("an end that completed does not say what it settled"
                .to_owned()
                .into());
        };
        let same = |a: &HandshakeInfo, b: &HandshakeInfo| {
            (a.version(), a.cipher_suite(), a.group(), a.retried())
                == (b.version(), b.cipher_suite(), b.group(), b.retried())
        };
        if !same(client, server) {
            return Err(format!("the ends disagree: {client:?}, {server:?}").into());
        }
        if client.version() != self.versions.agreed {
            return Err(format!("negotiated {:?}", client.version()).into());
        }
        if let Some(group) = self.group
            && (client.group() != group || client.retried())
        {
            return Err(format!("not {group:?} at once: {client:?}").into());
        }
        if client.peer_signature_scheme().is_none()
            || server.peer_signature_scheme().is_some() != self.client_auth
        {
            return Err(format!("not authenticated as asked: {server:?}").into());
        }
        Ok(())
    }
}

fn versions(list: &[ProtocolVersion]) -> String {
    let names: Vec<String> = list.iter().map(|v| format!("{v:?}")).collect();
    names.join(":")
}

fn groups(list: &[NamedGroup]) -> String {
    let names: Vec<&str> = list.iter().map(|g| g.name()).collect();
    names.join(":")
}

pub(super) fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let versions_of = pick(args, "versions", VERSIONS, |v| v.name)?;
    let (group_name, group) = *pick(args, "group", GROUPS, |g| g.0)?;
    let (ending_name, ending) = *pick(args, "outcome", ENDINGS, |e| e.0)?;
    let client_auth = args.string("client-auth")? == "yes";
    let count = args.u64("count")?;

    let (client_root, client_leaf) = (args.path("client-root")?, args.path("client-leaf")?);
    let key = args.path("key")?;
    let server = Identity::load(&args.path("root")?, &args.path("leaf")?, &key)?;
    args.finish()?;
    // The same key, read again: an RSA key caches what its signatures need, and
    // the two ends share no such cache.
    let client = Identity::load(&client_root, &client_leaf, &key)?;
    // In TLS 1.2 the list of groups is about certificates too, so any other ECDSA
    // identity would be a second reason to refuse.
    if ending == Ending::NoGroup && !server.has_curve(CurveId::P256) {
        return Err(args.reject("--outcome no-group needs a P-256 identity"));
    }
    let setting = Setting {
        versions: versions_of,
        group,
        ending,
        client_auth,
        server: &server,
        client: client_auth.then_some(&client),
        client_roots: &client,
    };
    let client_config = setting.client_config()?;
    let server_config = setting.server_config()?;
    // Groups, suites and an identity can each turn a version off.
    if client_config.offer().versions() != versions_of.client
        || server_config.versions() != versions_of.server
    {
        return Err(format!(
            "the client offers {} and the server {}",
            versions(client_config.offer().versions()),
            versions(server_config.versions())
        )
        .into());
    }

    let mut wire = Vec::new();
    let mut handshake = || -> Result<(Exchange, Settled), Failure> {
        let mut c = Connection::client(&client_config).map_err(|e| format!("client: {e:?}"))?;
        let mut s = Connection::server(&server_config);
        let exchange = Exchange::run(&mut c, &mut s, &mut wire);
        let settled = check(ending, &exchange, &c, &s)?;
        Ok((exchange, settled))
    };
    let (_, first) = handshake()?;
    if ending == Ending::Completed {
        setting.check_first(&first)?;
    }
    let public = server
        .key
        .public_key()
        .ok_or("the key has no public half")?;
    report.describe(field::VERSIONS, versions_of.name);
    report.describe(field::GROUP, group_name);
    report.describe(field::OUTCOME, ending_name);
    report.describe(field::CLIENT_AUTH, if client_auth { "yes" } else { "no" });
    report.describe(field::IDENTITY, key_name(&public));
    let profile = setting.private().map_or("public", |_| "private");
    report.describe(field::PROFILE, profile);
    let offer = client_config.offer();
    report.describe(field::CLIENT_VERSIONS, versions(offer.versions()));
    report.describe(field::CLIENT_GROUPS, groups(offer.groups()));
    report.describe(field::CLIENT_SHARES, groups(&offer.first_shares));
    report.describe(field::SERVER_VERSIONS, versions(server_config.versions()));
    report.describe(
        field::SERVER_GROUPS,
        groups(server_config.key_exchange_groups()),
    );
    report.describe(
        field::SERVER_ASKS_CERTIFICATE,
        if server_config.client_policy().is_some() {
            "yes"
        } else {
            "no"
        },
    );
    if let Some(info) = &first.0 {
        report.describe(field::AGREED_VERSION, format!("{:?}", info.version()));
        report.describe(field::AGREED_SUITE, info.cipher_suite().name());
        report.describe(field::AGREED_GROUP, info.group().name());
        if let Some(scheme) = info.peer_signature_scheme() {
            report.describe(field::SERVER_SCHEME, format!("x{:04x}", scheme.codepoint()));
        }
    }
    put_kernels(report);

    let (mut client_bytes, mut server_bytes, mut retried) = (0u64, 0u64, 0u64);
    let measuring = setup.open();
    for _ in 0..count {
        let (exchange, settled) = handshake()?;
        if settled != first {
            return Err(format!("not as the first: {settled:?}, {first:?}").into());
        }
        client_bytes += exchange.client_bytes;
        server_bytes += exchange.server_bytes;
        retried += u64::from(
            settled
                .0
                .is_some_and(straumr_tls::tls::HandshakeInfo::retried),
        );
    }
    let measured = measuring.close();
    report.measure(field::COUNT, count);
    report.measure(field::RETRIED, retried);
    report.measure(field::CLIENT_BYTES, client_bytes);
    report.measure(field::SERVER_BYTES, server_bytes);
    let finished = measured.finish(report);
    Ok(finished)
}
