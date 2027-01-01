//! Symmetric crypto, digests, ML-KEM and constant-time comparison.
//!
//! Compare the Sandy Bridge dispatch with other CPU masks. For byte
//! equality, vary the length to see the cost of processing whole words
//! and tail bytes with two optimisation barriers per equal-length pair.
//!
//! Every workload does a fixed amount of work through the public API inside
//! the window and reports how much it did. Outside the window it reports the
//! kernel each accelerated primitive dispatches to (`kernel_NAME=`, from
//! `straumr_crypto::bench`, so under the `STRAUMR_TEST_CPU` mask the bench
//! passes).
//!
//! - `tls-bulk`: application data one way through an in-memory
//!   client/server `Connection` pair, the suite forced on both sides.
//! - `tls-handshake`: fresh full TLS 1.2 ECDHE-ECDSA handshakes with both
//!   AEADs offered in a chosen order, counting which suite each selected.
//! - `tls-key-exchange`: TLS 1.3 ClientHellos, or whole handshakes, by which
//!   groups the client sends key shares for.
//! - `tls-negotiation` ([`negotiation`]): whole handshakes by the versions, groups
//!   and identities of the two ends, and refused ones.
//! - `signature`, `key-agreement` ([`signature`]): the public-key operations by
//!   themselves.
//! - `digest`: one streaming hash over a fixed number of bytes.
//! - `chacha20poly1305` ([`parts`]): the AEAD, or its cipher or authenticator alone, over
//!   messages of one size.
//! - `mlkem`: ML-KEM-768 or ML-KEM-1024 key generation, encapsulation or decapsulation.
//! - `ct-eq`: `[u8]::ct_eq` over a batch of buffer pairs.

mod negotiation;
mod parts;
mod signature;

#[cfg(straumr_bench)]
use crate::common::Origin;
use crate::common::{Args, Failure, Outcome, Report};
use std::hint::black_box;
use std::path::Path;
use straumr_bench::figure::field;
use straumr_crypto::ct::ConstantTimeEq as _;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::{
    Digest, ExtendableOutput as _, Sha1, Sha3_256, Sha256, Sha384, Sha512, Shake128, XofReader as _,
};
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_crypto::mlkem::{MlKem768DecapsKey, MlKem1024DecapsKey};
use straumr_pki::{IssuerPolicy, RootCertStore};
use straumr_tls::{
    tls,
    tls::{
        ClientConfig, ClientPolicy, Connection, NamedGroup, ProtocolVersion, ServerConfig,
        ServerPolicy, SigningKey, SupportedCipherSuite, Trust,
    },
};

#[path = "generated/crypto.rs"]
pub(crate) mod commands;

/// Puts `kernel_NAME=KERNEL` for every accelerated primitive: what the
/// dispatch selects in this process, mask included. Read once, outside the
/// window. Absent from a build without `straumr_bench`.
fn put_kernels(report: &mut Report) {
    #[cfg(straumr_bench)]
    for primitive in straumr_crypto::kernels::Primitive::ALL {
        let key = format!("kernel_{primitive}");
        report.label(&key, Origin::Observed, primitive.selected());
    }
    #[cfg(not(straumr_bench))]
    let _unused = report;
}

#[cfg(not(straumr_bench))]
fn arithmetic(
    _: &mut Args,
    _: &mut Report,
    _: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    Err(crate::common::Class::Unavailable.error("this build is without straumr_bench"))
}

#[cfg(straumr_bench)]
fn arithmetic(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    use straumr_crypto::bench::P256Work;
    let part = args.string("part")?;
    let count = args.u64("count")?;
    args.finish()?;

    let work = P256Work::checked().ok_or("P-256 arithmetic check failed")?;
    put_kernels(report);
    macro_rules! measure {
        ($operation:ident) => {{
            let measuring = setup.open();
            for _ in 0..count {
                work.$operation();
            }
            measuring.close()
        }};
    }
    let measured = match part.as_str() {
        "multiply" => measure!(multiply),
        "square" => measure!(square),
        "add" => measure!(add),
        "double" => measure!(double),
        _ => return Err("unknown P-256 operation".to_owned().into()),
    };
    let finished = measured.finish(report);
    report.describe(field::PART, part);
    report.measure(field::COUNT, count);
    Ok(finished)
}

#[cfg(all(test, straumr_bench))]
#[test]
fn public_arithmetic_agrees() {
    assert!(straumr_crypto::bench::P256Work::checked().is_some());
}

fn to_usize(args: &mut Args, name: &str, value: u64) -> Result<usize, Failure> {
    usize::try_from(value).map_err(|e| args.reject(format!("--{name} {value}: {e}")))
}

/// A filler byte for position `i`: a pattern with no short period.
fn filler(i: usize) -> u8 {
    u8::try_from(i % 251).unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _infallible = write!(s, "{b:02x}");
        s
    })
}

// ---- TLS ----

/// A server identity and the trust anchor for it, read from the fixture
/// directory's three files.
struct Identity {
    own: tls::Identity,
    key: SigningKey,
    roots: RootCertStore,
    kind: String,
}

impl Identity {
    fn load(root: &Path, leaf: &Path, key: &Path) -> Result<Self, Failure> {
        let root = straumr_bench::fixture::Fixture::Object.read(root)?;
        let leaf = straumr_bench::fixture::Fixture::Object.read(leaf)?;
        let key_der = straumr_bench::fixture::Fixture::Object.read(key)?;
        let parsed = PrivateKeyReadOptions::new()
            .read_der(&key_der)
            .map(|loaded| loaded.key)
            .map_err(|e| format!("{}: {e:?}", key.display()))?;
        let kind = crate::plan::key_name(&parsed.public_key());
        let key = match parsed {
            AnyPrivateKey::Rsa(k) => SigningKey::Rsa(k),
            AnyPrivateKey::Ecdsa(k) => SigningKey::Ecdsa(k),
            AnyPrivateKey::MlDsa(k) => SigningKey::MlDsa(k),
            other @ AnyPrivateKey::X25519(_) => {
                return Err(format!("{}: {other:?} cannot sign", key.display()).into());
            }
        };
        let mut roots = RootCertStore::new();
        roots
            .add_der(root)
            .map_err(|e| format!("root certificate: {e:?}"))?;
        let own =
            tls::Identity::new(vec![leaf], key.clone()).map_err(|e| format!("identity: {e:?}"))?;
        Ok(Self {
            own,
            key,
            roots,
            kind,
        })
    }

    fn has_curve(&self, curve: CurveId) -> bool {
        matches!(&self.key, SigningKey::Ecdsa(key) if key.curve() == curve)
    }

    fn from_args(args: &mut Args) -> Result<Self, Failure> {
        let root = args.path("root")?;
        let leaf = args.path("leaf")?;
        let key = args.path("key")?;
        Self::load(&root, &leaf, &key)
    }
}

/// The suites `tls-bulk` takes, by its `--suite` name.
const BULK_SUITES: &[(&str, SupportedCipherSuite)] = &[
    ("tls13-aes128-gcm", SupportedCipherSuite::Aes128GcmSha256),
    ("tls13-aes256-gcm", SupportedCipherSuite::Aes256GcmSha384),
    (
        "tls13-chacha20",
        SupportedCipherSuite::ChaCha20Poly1305Sha256,
    ),
    (
        "tls12-ecdhe-ecdsa-aes128-gcm",
        SupportedCipherSuite::EcdheEcdsaAes128GcmSha256,
    ),
    (
        "tls12-ecdhe-ecdsa-chacha20",
        SupportedCipherSuite::EcdheEcdsaChaCha20Poly1305Sha256,
    ),
];

/// The issuer of the default identity has a P-256 key, which the policy may
/// refuse by default one day. The runs before and after that must compare.
fn client_config(
    identity: &Identity,
    policy: ClientPolicy,
) -> Result<straumr_tls::tls::ClientTarget, Failure> {
    ClientConfig::builder(
        policy.issuers(IssuerPolicy::accept_p256()),
        Trust::roots(identity.roots.clone()).map_err(|e| format!("roots: {e:?}"))?,
    )
    .server_name("localhost")
    .build()
    .map_err(|e| format!("client config: {e:?}").into())
}

fn server_config(identity: &Identity, policy: ServerPolicy) -> Result<ServerConfig, Failure> {
    ServerConfig::builder(policy, identity.own.clone())
        .build()
        .map_err(|e| format!("server config: {e:?}").into())
}

/// Moves whatever `from` has to send into `to`. Returns the bytes moved.
fn flight(
    from: &mut Connection,
    to: &mut Connection,
    wire: &mut Vec<u8>,
) -> Result<usize, Failure> {
    wire.clear();
    let n = from.pop_into(wire);
    if n > 0 {
        let taken = to.feed(wire).map_err(|e| format!("feed: {e:?}"))?;
        if taken != n {
            return Err(format!("the peer took {taken} of {n} bytes").into());
        }
    }
    Ok(n)
}

/// Runs a fresh handshake to completion on both sides.
fn handshake(c: &mut Connection, s: &mut Connection, wire: &mut Vec<u8>) -> Outcome {
    while !(c.is_handshake_complete() && s.is_handshake_complete()) {
        let a = flight(c, s, wire)?;
        let b = flight(s, c, wire)?;
        if a == 0 && b == 0 {
            return Err("the handshake stalled".to_owned().into());
        }
    }
    Ok(())
}

fn tls_bulk(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let names: Vec<&str> = BULK_SUITES.iter().map(|(name, _)| *name).collect();
    let suite_name = args.choice("suite", &names)?;
    let record_bytes = args.u64("record-bytes")?;
    let bytes = args.u64("bytes")?;
    let sends = bytes / record_bytes;
    let record_len = to_usize(args, "record-bytes", record_bytes)?;

    let identity = Identity::from_args(args)?;
    args.finish()?;
    let suite = BULK_SUITES
        .iter()
        .find(|(name, _)| *name == suite_name)
        .map(|(_, suite)| *suite)
        .ok_or("unknown suite")?;
    let version = suite.version();
    let client = client_config(&identity, ClientPolicy::public().cipher_suites(&[suite]))?;
    let server = server_config(&identity, ServerPolicy::public().cipher_suites(&[suite]))?;
    let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
    let mut s = Connection::server(&server);
    let mut wire = Vec::new();
    handshake(&mut c, &mut s, &mut wire)?;
    // Whatever follows the handshake, so the window carries only
    // application data.
    for _ in 0..2 {
        flight(&mut s, &mut c, &mut wire)?;
        flight(&mut c, &mut s, &mut wire)?;
    }
    for (side, conn) in [("client", &c), ("server", &s)] {
        if conn.negotiated_cipher_suite() != Some(suite) {
            return Err(format!(
                "{side} negotiated {:?}, not {}",
                conn.negotiated_cipher_suite_name(),
                suite.name()
            )
            .into());
        }
        if conn.negotiated_version() != Some(version) {
            return Err(format!("{side} negotiated {:?}", conn.negotiated_version()).into());
        }
    }
    let data: Vec<u8> = (0..record_len).map(filler).collect();
    let mut plain = Vec::new();
    // One checked round trip of the record outside the window: the bytes
    // arrive intact.
    c.send(&data).map_err(|e| format!("send: {e:?}"))?;
    flight(&mut c, &mut s, &mut wire)?;
    s.recv_into(&mut plain);
    if plain != data {
        return Err("the first record arrived changed".to_owned().into());
    }
    report.describe(field::SUITE, suite.name());
    report.describe(field::OBSERVED_PROTOCOL, format!("{version:?}"));
    report.describe(field::IDENTITY, &identity.kind);
    report.measure(field::RECORD_BYTES, record_bytes);
    put_kernels(report);

    let mut wire_bytes = 0u64;
    let mut records = 0u64;
    let mut reverse_bytes = 0u64;
    let measuring = setup.open();
    for i in 0..sends {
        c.send(&data).map_err(|e| format!("send: {e:?}"))?;
        wire.clear();
        let n = c.pop_into(&mut wire);
        records += straumr_bench::records::count(&wire)?;
        wire_bytes += n as u64;
        let taken = s.feed(&wire).map_err(|e| format!("feed: {e:?}"))?;
        if taken != n {
            return Err(format!("the server took {taken} of {n} bytes").into());
        }
        plain.clear();
        let got = s.recv_into(&mut plain);
        if got != record_len {
            return Err(format!("received {got} of {record_len} bytes").into());
        }
        // Anything the receiver owes the sender (a key update answer), now
        // and then, so a long run never stalls on it.
        if i % 4096 == 4095 {
            reverse_bytes += flight(&mut s, &mut c, &mut wire)? as u64;
        }
    }
    let measured = measuring.close();
    report.measure(field::ASKED_BYTES, bytes);
    report.measure(field::SENDS, sends);
    report.measure(field::RECORDS, records);
    report.measure(field::WIRE_BYTES, wire_bytes);
    report.measure(field::REVERSE_BYTES, reverse_bytes);
    let finished = measured.finish(report);
    Ok(finished)
}

fn tls_handshake(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    const AES: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes128GcmSha256;
    const CHACHA: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaChaCha20Poly1305Sha256;
    let order = args.string("order")?;
    let count = args.u64("count")?;

    let identity = Identity::from_args(args)?;
    args.finish()?;
    if identity.kind != "ecdsa-p256" {
        return Err(format!(
            "the ECDHE-ECDSA suites need an ECDSA identity, not {}",
            identity.kind
        )
        .into());
    }
    let offer: [SupportedCipherSuite; 2] = if order == "aes-first" {
        [AES, CHACHA]
    } else {
        [CHACHA, AES]
    };
    let version = ProtocolVersion::TLSv1_2;
    let client = client_config(&identity, ClientPolicy::public().cipher_suites(&offer))?;
    // The server keeps its own suite list and order: which suite it picks
    // from the offer is the question. The group is P-384, so that the cost does
    // not follow the server's default.
    let policy = ServerPolicy::public()
        .versions(&[version])
        .key_exchange_groups(&[NamedGroup::Secp384r1]);
    let server = server_config(&identity, policy)?;
    report.describe(field::ORDER, order.as_str());
    report.describe(
        field::OFFERED,
        offer
            .iter()
            .copied()
            .map(SupportedCipherSuite::name)
            .collect::<Vec<_>>()
            .join(":"),
    );
    report.describe(field::IDENTITY, &identity.kind);
    put_kernels(report);

    let mut wire = Vec::new();
    let (mut aes, mut chacha) = (0u64, 0u64);
    let measuring = setup.open();
    for _ in 0..count {
        let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
        let mut s = Connection::server(&server);
        handshake(&mut c, &mut s, &mut wire)?;
        if c.negotiated_version() != Some(version) {
            return Err(format!("negotiated {:?}", c.negotiated_version()).into());
        }
        match c.negotiated_cipher_suite() {
            Some(AES) => aes += 1,
            Some(CHACHA) => chacha += 1,
            other => return Err(format!("negotiated {other:?}").into()),
        }
    }
    let measured = measuring.close();
    report.measure(field::ASKED_HANDSHAKES, count);
    report.measure(field::SELECTED_AES128GCM, aes);
    report.measure(field::SELECTED_CHACHA20, chacha);
    let finished = measured.finish(report);
    Ok(finished)
}

/// The key shares `tls-key-exchange` takes, by its `--shares` name: all that a client of the
/// public profile can be told to send.
const SHARES: &[(&str, &[NamedGroup])] = &[
    ("hybrid", &[NamedGroup::X25519MlKem768]),
    (
        "hybrid-p384",
        &[NamedGroup::X25519MlKem768, NamedGroup::Secp384r1],
    ),
    ("p384", &[NamedGroup::Secp384r1]),
];

/// The groups its server accepts, by its `--server` name.
const ACCEPTED: &[(&str, NamedGroup)] = &[
    ("hybrid", NamedGroup::X25519MlKem768),
    ("p384", NamedGroup::Secp384r1),
    ("secp384r1mlkem1024", NamedGroup::Secp384r1MlKem1024),
];

fn tls_key_exchange(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    const SUITE: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
    let work = args.string("work")?;
    let share_names: Vec<&str> = SHARES.iter().map(|(name, _)| *name).collect();
    let shares_name = args.choice("shares", &share_names)?;
    let server_names: Vec<&str> = ACCEPTED.iter().map(|(name, _)| *name).collect();
    let server_name = args.choice("server", &server_names)?;
    let count = args.u64("count")?;

    let identity = Identity::from_args(args)?;
    args.finish()?;
    let shares = SHARES
        .iter()
        .find(|(name, _)| *name == shares_name)
        .map(|(_, shares)| *shares)
        .ok_or("unknown shares")?;
    let accepted = ACCEPTED
        .iter()
        .find(|(name, _)| *name == server_name)
        .map(|(_, group)| *group)
        .ok_or("unknown server group")?;
    // The offer is the default one for all shares.
    let policy = ClientPolicy::public().cipher_suites(&[SUITE]);
    let client = client_config(&identity, policy.first_shares(shares))?;
    let policy = ServerPolicy::public()
        .cipher_suites(&[SUITE])
        .key_exchange_groups(&[accepted]);
    let server = server_config(&identity, policy)?;
    report.describe(field::WORK, work.as_str());
    report.describe(field::SHARES, shares_name.as_str());
    report.describe(field::SERVER, server_name.as_str());
    report.describe(field::IDENTITY, &identity.kind);
    put_kernels(report);

    let mut wire = Vec::new();
    let (mut hello_bytes, mut retried) = (0u64, 0u64);
    let measuring = setup.open();
    for _ in 0..count {
        let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
        if work == "client-hello" {
            wire.clear();
            hello_bytes += c.pop_into(&mut wire) as u64;
            black_box(&wire);
            continue;
        }
        let mut s = Connection::server(&server);
        handshake(&mut c, &mut s, &mut wire)?;
        if c.negotiated_group() != Some(accepted) {
            return Err(format!("negotiated {:?}", c.negotiated_group()).into());
        }
        retried += u64::from(c.hello_retry_request_used());
    }
    let measured = measuring.close();
    let expected = if work == "handshake" && !shares.contains(&accepted) {
        count
    } else {
        0
    };
    if retried != expected {
        return Err(format!("{retried} retries, want {expected}").into());
    }
    report.measure(field::COUNT, count);
    report.measure(field::RETRIED, retried);
    report.measure(field::HELLO_BYTES, hello_bytes);
    let finished = measured.finish(report);
    Ok(finished)
}

// ---- digests ----

/// Feeds `updates` chunks into a fresh `D` and returns its digest.
fn hash_with<D: Digest>(chunk: &[u8], updates: u64) -> Vec<u8> {
    let mut h = D::new();
    for _ in 0..updates {
        h.update(black_box(chunk));
    }
    h.finalize().as_ref().to_vec()
}

fn digest(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let algo = args.string("algo")?;
    let chunk_bytes = args.u64("chunk")?;
    let bytes = args.u64("bytes")?;
    args.finish()?;
    let updates = bytes / chunk_bytes;

    let chunk: Vec<u8> = (0..to_usize(args, "chunk", chunk_bytes)?)
        .map(filler)
        .collect();
    report.describe(field::ALGO, algo.as_str());
    report.measure(field::CHUNK, chunk_bytes);
    put_kernels(report);

    let measuring = setup.open();
    let out = match algo.as_str() {
        "sha1" => hash_with::<Sha1>(&chunk, updates),
        "sha256" => hash_with::<Sha256>(&chunk, updates),
        "sha384" => hash_with::<Sha384>(&chunk, updates),
        "sha512" => hash_with::<Sha512>(&chunk, updates),
        "sha3-256" => hash_with::<Sha3_256>(&chunk, updates),
        "shake128" => {
            let mut x = Shake128::new();
            for _ in 0..updates {
                x.update(black_box(&chunk[..]));
            }
            let mut out = vec![0u8; 32];
            x.finalize_xof().read(&mut out);
            out
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    let out = black_box(out);
    let measured = measuring.close();
    report.measure(field::ASKED_BYTES, bytes);
    report.measure(field::UPDATES, updates);
    // Prefixed, so the record keeps it as text even when every digit is
    // decimal.
    report.describe(
        field::DIGEST_PREFIX,
        format!("x{}", hex(out.get(..8).unwrap_or(&out))),
    );
    let finished = measured.finish(report);
    Ok(finished)
}

// ---- ML-KEM ----

/// A 32-byte seed whose first eight bytes are `i`, so every iteration's
/// input differs and none can be hoisted.
fn seed(base: u8, i: u64) -> [u8; 32] {
    let mut s = [base; 32];
    s[..8].copy_from_slice(&i.to_le_bytes());
    s
}

/// The instrument for one parameter set. The two have separate types.
macro_rules! mlkem_set {
    ($name:ident, $key:ident) => {
        fn $name(
            op: &str,
            count: u64,
            report: &mut Report,
            setup: straumr_bench::window::Setup,
        ) -> straumr_bench::window::Completed {
            let (dk, ek) = $key::from_seeds(&straumr_crypto::mlkem::KeySeeds::import(
                straumr_crypto::mlkem::SeedMaterial {
                    d: &[1; 32],
                    z: &[2; 32],
                },
            ));
            let (ct, shared) = ek.encapsulate_deterministic(
                straumr_crypto::mlkem::EncapsulationRandomness(&[3; 32]),
            );
            // Decapsulation recovers the encapsulated secret, outside the window.
            if dk.decapsulate(&ct)[..] != shared[..] {
                return Err("decapsulation did not recover the shared secret"
                    .to_owned()
                    .into());
            }
            report.describe(field::OP, op);
            report.measure(field::PUBLIC_KEY_BYTES, ek.to_bytes().len());
            put_kernels(report);

            let mut fold = 0u8;
            let measuring = setup.open();
            match op {
                "keygen" => {
                    for i in 0..count {
                        let (dk, ek) = $key::from_seeds(&straumr_crypto::mlkem::KeySeeds::import(
                            straumr_crypto::mlkem::SeedMaterial {
                                d: &seed(1, i),
                                z: &[2; 32],
                            },
                        ));
                        fold ^= black_box(&dk).as_bytes()[0] ^ black_box(ek).to_bytes()[0];
                    }
                }
                "encapsulate" => {
                    for i in 0..count {
                        let (ct, ss) = black_box(&ek).encapsulate_deterministic(
                            straumr_crypto::mlkem::EncapsulationRandomness(&seed(3, i)),
                        );
                        fold ^= black_box(ct).to_bytes()[0] ^ ss[0];
                    }
                }
                "decapsulate" => {
                    for _ in 0..count {
                        let ss = black_box(&dk).decapsulate(black_box(&ct));
                        fold ^= ss[0];
                    }
                }
                _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
            }
            let measured = measuring.close();
            report.measure(field::COUNT, count);
            report.measure(field::FOLD, black_box(fold));
            let finished = measured.finish(report);
            Ok(finished)
        }
    };
}

mlkem_set!(mlkem_768, MlKem768DecapsKey);
mlkem_set!(mlkem_1024, MlKem1024DecapsKey);

fn mlkem(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let op = args.string("op")?;
    let count = args.u64("count")?;
    // Without --set it is the one that this instrument had before it had two.
    let set = args.optional("set")?;
    args.finish()?;
    match set.as_deref() {
        None => mlkem_768(&op, count, report, setup),
        Some("1024") => mlkem_1024(&op, count, report, setup),
        Some(other) => Err(args.reject(format!("--set {other:?}: expected 1024 or nothing"))),
    }
}

// ---- constant-time comparison ----

/// Buffer pairs in the batch `ct-eq` cycles through.
const CT_PAIRS: usize = 64;

fn ct_eq(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let len_arg = args.u64("len")?;
    let equal = args.string("equal")? == "yes";
    let count = args.u64("count")?;
    args.finish()?;
    let len = to_usize(args, "len", len_arg)?;

    let mut a = Vec::with_capacity(CT_PAIRS);
    let mut b = Vec::with_capacity(CT_PAIRS);
    for p in 0..CT_PAIRS {
        let x: Vec<u8> = (0..len).map(|i| filler(i * 7 + p * 13)).collect();
        let mut y = x.clone();
        if !equal {
            // Differ in the last byte only, where a comparison that stopped
            // early would have done all the work anyway.
            if let Some(last) = y.last_mut() {
                *last ^= 0x80;
            }
        }
        a.push(x);
        b.push(y);
    }
    report.measure(field::LEN, len_arg);
    report.describe(field::EQUAL, if equal { "yes" } else { "no" });

    let mut matched = 0u64;
    let mut p = 0;
    let measuring = setup.open();
    for _ in 0..count {
        let x: &[u8] = black_box(&a[p]);
        let y: &[u8] = black_box(&b[p]);
        matched += u64::from(black_box(x.ct_eq(y).declassify()));
        p = (p + 1) % CT_PAIRS;
    }
    let measured = measuring.close();
    let want = if equal { count } else { 0 };
    if matched != want {
        return Err(format!("{matched} of {count} comparisons matched, want {want}").into());
    }
    report.measure(field::COUNT, count);
    report.measure(field::DERIVED_BYTES, count.saturating_mul(len_arg));
    report.measure(field::MATCHED, matched);
    let finished = measured.finish(report);
    Ok(finished)
}

#[test]
fn incomplete_work_is_usage() {
    for (bytes, unit) in [(0, 1), (1, 0), (7, 4)] {
        let words = [
            "--algo".to_owned(),
            "sha256".into(),
            "--chunk".into(),
            unit.to_string(),
            "--bytes".into(),
            bytes.to_string(),
        ]
        .map(Into::into);
        let mut args = Args::parse(&words).unwrap();
        assert!(crate::plan::preflight("digest", &mut args, &mut Report::default()).is_err());
        assert_eq!(args.failure_code(), 2.into());
    }
}
