//! Symmetric crypto, digests, ML-KEM and constant-time comparison.
//!
//! Compare the Sandy Bridge dispatch with other CPU masks. For byte
//! equality, vary the length to see the cost of processing whole words
//! and tail bytes with two optimisation barriers per equal-length pair.
//!
//! Every workload does a fixed amount of work through the public API inside
//! the window and reports how much it did. Outside the window it reports the
//! kernel each accelerated primitive dispatches to (`kernel_NAME=`, from
//! `straumr_tls::bench`, so under the `STRAUMR_TEST_CPU` mask the bench
//! passes).
//!
//! - `tls-bulk`: application data one way through an in-memory
//!   client/server `Connection` pair, the suite forced on both sides.
//! - `tls-handshake`: fresh full TLS 1.2 ECDHE-ECDSA handshakes with both
//!   AEADs offered in a chosen order, counting which suite each selected.
//! - `tls-key-exchange`: TLS 1.3 ClientHellos, or whole handshakes, by which
//!   groups the client sends key shares for.
//! - `digest`: one streaming hash over a fixed number of bytes.
//! - `mlkem`: ML-KEM-768 key generation, encapsulation or decapsulation.
//! - `ct-eq`: `[u8]::ct_eq` over a batch of buffer pairs.

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use std::hint::black_box;
use std::path::Path;
use straumr_tls::ct::ConstantTimeEq as _;
use straumr_tls::hash::{
    Digest, ExtendableOutput as _, Sha1, Sha3_256, Sha256, Sha384, Sha512, Shake128, XofReader as _,
};
use straumr_tls::mlkem::{MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey};
use straumr_tls::tls::{
    Config, ConfigBuilder, Connection, NamedGroup, ProtocolVersion, RootCertStore, SigningKey,
    SupportedCipherSuite,
};
use straumr_tls::x509::{AnyPrivateKey, Pkcs8ReadOptions};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    let outcome = match name {
        "tls-bulk" => tls_bulk(args, report, markers),
        "tls-handshake" => tls_handshake(args, report, markers),
        "tls-key-exchange" => tls_key_exchange(args, report, markers),
        "digest" => digest(args, report, markers),
        "mlkem" => mlkem(args, report, markers),
        "ct-eq" => ct_eq(args, report, markers),
        _ => return None,
    };
    Some(outcome)
}

/// Puts `kernel_NAME=KERNEL` for every accelerated primitive: what the
/// dispatch selects in this process, mask included. Read once, outside the
/// window. Absent from a build without `straumr_bench`.
fn put_kernels(report: &mut Report) {
    #[cfg(straumr_bench)]
    for (name, kernel) in straumr_tls::bench::kernels() {
        report.put(&format!("kernel_{name}"), kernel);
    }
    #[cfg(not(straumr_bench))]
    let _unused = report;
}

fn to_usize(name: &str, value: u64) -> Result<usize, Failure> {
    usize::try_from(value).map_err(|e| format!("--{name} {value}: {e}"))
}

/// `total / unit`, refusing a zero unit or a total that is not a whole
/// number of units, so the work done is exactly what was asked for.
fn whole_units(total: u64, unit: u64, what: &str) -> Result<u64, Failure> {
    if unit == 0 || total == 0 || !total.is_multiple_of(unit) {
        return Err(format!(
            "{what}: {total} is not a positive multiple of {unit}"
        ));
    }
    Ok(total / unit)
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
    leaf: Vec<u8>,
    key: SigningKey,
    roots: RootCertStore,
    kind: &'static str,
}

impl Identity {
    fn load(root: &Path, leaf: &Path, key: &Path) -> Result<Self, Failure> {
        let root = read_fixture(root)?;
        let leaf = read_fixture(leaf)?;
        let key_der = read_fixture(key)?;
        let parsed = AnyPrivateKey::from_pkcs8_der(&key_der, Pkcs8ReadOptions::new())
            .map_err(|e| format!("{}: {e:?}", key.display()))?;
        let (key, kind) = match parsed {
            AnyPrivateKey::Rsa(k) => (SigningKey::Rsa(k), "rsa"),
            AnyPrivateKey::Ecdsa(k) => (SigningKey::Ecdsa(k), "ecdsa"),
            other => return Err(format!("{}: {other:?} cannot sign", key.display())),
        };
        let mut roots = RootCertStore::new();
        roots
            .add_der(root)
            .map_err(|e| format!("root certificate: {e:?}"))?;
        Ok(Self {
            leaf,
            key,
            roots,
            kind,
        })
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

fn client_builder(
    identity: &Identity,
    version: ProtocolVersion,
    suites: &[SupportedCipherSuite],
) -> ConfigBuilder {
    Config::builder()
        .os_rng()
        .versions(version, version)
        .cipher_suites(suites)
        .roots(identity.roots.clone())
        .server_name("localhost")
}

fn client_config(
    identity: &Identity,
    version: ProtocolVersion,
    suites: &[SupportedCipherSuite],
) -> Result<Config, Failure> {
    client_builder(identity, version, suites)
        .build()
        .map_err(|e| format!("client config: {e:?}"))
}

fn server_config(
    identity: &Identity,
    version: ProtocolVersion,
    suites: Option<&[SupportedCipherSuite]>,
    groups: Option<&[NamedGroup]>,
) -> Result<Config, Failure> {
    let builder = Config::builder()
        .os_rng()
        .versions(version, version)
        .identity(vec![identity.leaf.clone()], identity.key.clone());
    let builder = match suites {
        Some(suites) => builder.cipher_suites(suites),
        None => builder,
    };
    let builder = match groups {
        Some(groups) => builder.key_exchange_groups(groups),
        None => builder,
    };
    builder.build().map_err(|e| format!("server config: {e:?}"))
}

/// Moves whatever `from` has to send into `to`. Returns the bytes moved.
fn flight(
    from: &mut Connection,
    to: &mut Connection,
    wire: &mut Vec<u8>,
) -> Result<usize, Failure> {
    wire.clear();
    let n = from.pop_into(wire).map_err(|e| format!("pop: {e:?}"))?;
    if n > 0 {
        let taken = to.feed(wire).map_err(|e| format!("feed: {e:?}"))?;
        if taken != n {
            return Err(format!("the peer took {taken} of {n} bytes"));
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
            return Err("the handshake stalled".to_owned());
        }
    }
    Ok(())
}

/// The TLS records in `wire`, by walking their five-byte headers.
fn count_records(wire: &[u8]) -> u64 {
    let mut records = 0;
    let mut rest = wire;
    while let [_, _, _, hi, lo, body @ ..] = rest {
        records += 1;
        rest = body
            .get(usize::from(u16::from_be_bytes([*hi, *lo]))..)
            .unwrap_or(&[]);
    }
    records
}

fn tls_bulk(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let names: Vec<&str> = BULK_SUITES.iter().map(|(name, _)| *name).collect();
    let suite_name = args.choice("suite", &names)?;
    let record_bytes = args.u64("record-bytes")?;
    let bytes = args.u64("bytes")?;
    let sends = whole_units(bytes, record_bytes, "--bytes")?;
    let record_len = to_usize("record-bytes", record_bytes)?;
    let mut phases = Phases::start(markers);
    let identity = Identity::from_args(args)?;
    let suite = BULK_SUITES
        .iter()
        .find(|(name, _)| *name == suite_name)
        .map(|(_, suite)| *suite)
        .ok_or("unknown suite")?;
    let version = suite.version();
    let client = client_config(&identity, version, &[suite])?;
    let server = server_config(&identity, version, Some(&[suite]), None)?;
    let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
    let mut s = Connection::server(&server).map_err(|e| format!("server: {e:?}"))?;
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
            ));
        }
        if conn.negotiated_version() != Some(version) {
            return Err(format!("{side} negotiated {:?}", conn.negotiated_version()));
        }
    }
    let data: Vec<u8> = (0..record_len).map(filler).collect();
    let mut plain = Vec::new();
    // One checked round trip of the record outside the window: the bytes
    // arrive intact.
    c.send(&data).map_err(|e| format!("send: {e:?}"))?;
    flight(&mut c, &mut s, &mut wire)?;
    s.recv_into(&mut plain)
        .map_err(|e| format!("recv: {e:?}"))?;
    if plain != data {
        return Err("the first record arrived changed".to_owned());
    }
    report.put("suite", suite.name());
    report.put("protocol", format!("{version:?}"));
    report.put("identity", identity.kind);
    report.put("record_bytes", record_bytes);
    put_kernels(report);

    let mut wire_bytes = 0u64;
    let mut records = 0u64;
    let mut reverse_bytes = 0u64;
    phases.open_window();
    for i in 0..sends {
        c.send(&data).map_err(|e| format!("send: {e:?}"))?;
        wire.clear();
        let n = c.pop_into(&mut wire).map_err(|e| format!("pop: {e:?}"))?;
        records += count_records(&wire);
        wire_bytes += n as u64;
        let taken = s.feed(&wire).map_err(|e| format!("feed: {e:?}"))?;
        if taken != n {
            return Err(format!("the server took {taken} of {n} bytes"));
        }
        plain.clear();
        let got = s
            .recv_into(&mut plain)
            .map_err(|e| format!("recv: {e:?}"))?;
        if got != record_len {
            return Err(format!("received {got} of {record_len} bytes"));
        }
        // Anything the receiver owes the sender (a key update answer), now
        // and then, so a long run never stalls on it.
        if i % 4096 == 4095 {
            reverse_bytes += flight(&mut s, &mut c, &mut wire)? as u64;
        }
    }
    phases.close_window();
    report.put("bytes", bytes);
    report.put("sends", sends);
    report.put("records", records);
    report.put("wire_bytes", wire_bytes);
    report.put("reverse_bytes", reverse_bytes);
    phases.finish(report);
    Ok(())
}

fn tls_handshake(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    const AES: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes128GcmSha256;
    const CHACHA: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaChaCha20Poly1305Sha256;
    let order = args.choice("order", &["aes-first", "chacha-first"])?;
    let count = args.u64("count")?;
    if count == 0 {
        return Err("--count must be positive".to_owned());
    }
    let mut phases = Phases::start(markers);
    let identity = Identity::from_args(args)?;
    if identity.kind != "ecdsa" {
        return Err(format!(
            "the ECDHE-ECDSA suites need an ECDSA identity, not {}",
            identity.kind
        ));
    }
    let offer: [SupportedCipherSuite; 2] = if order == "aes-first" {
        [AES, CHACHA]
    } else {
        [CHACHA, AES]
    };
    let version = ProtocolVersion::TLSv1_2;
    let client = client_config(&identity, version, &offer)?;
    // The server keeps its own suite list and order: which suite it picks
    // from the offer is the question. The group is X25519, so that the cost does
    // not follow the server's default.
    let server = server_config(&identity, version, None, Some(&[NamedGroup::X25519]))?;
    report.put("order", order.as_str());
    report.put(
        "offered",
        offer
            .iter()
            .copied()
            .map(SupportedCipherSuite::name)
            .collect::<Vec<_>>()
            .join(":"),
    );
    report.put("identity", identity.kind);
    put_kernels(report);

    let mut wire = Vec::new();
    let (mut aes, mut chacha) = (0u64, 0u64);
    phases.open_window();
    for _ in 0..count {
        let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
        let mut s = Connection::server(&server).map_err(|e| format!("server: {e:?}"))?;
        handshake(&mut c, &mut s, &mut wire)?;
        if c.negotiated_version() != Some(version) {
            return Err(format!("negotiated {:?}", c.negotiated_version()));
        }
        match c.negotiated_cipher_suite() {
            Some(AES) => aes += 1,
            Some(CHACHA) => chacha += 1,
            other => return Err(format!("negotiated {other:?}")),
        }
    }
    phases.close_window();
    report.put("handshakes", count);
    report.put("selected_aes128gcm", aes);
    report.put("selected_chacha20", chacha);
    phases.finish(report);
    Ok(())
}

/// The key shares `tls-key-exchange` takes, by its `--shares` name.
const SHARES: &[(&str, &[NamedGroup])] = &[
    ("hybrid", &[NamedGroup::X25519MlKem768]),
    (
        "hybrid-p384",
        &[NamedGroup::X25519MlKem768, NamedGroup::Secp384r1],
    ),
    (
        "hybrid-x25519-p256",
        &[
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
        ],
    ),
    ("p384", &[NamedGroup::Secp384r1]),
    ("x25519", &[NamedGroup::X25519]),
];

/// The groups its server accepts, by its `--server` name.
const ACCEPTED: &[(&str, NamedGroup)] = &[
    ("hybrid", NamedGroup::X25519MlKem768),
    ("p384", NamedGroup::Secp384r1),
    ("x25519", NamedGroup::X25519),
];

fn tls_key_exchange(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    const SUITE: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
    let work = args.choice("work", &["client-hello", "handshake"])?;
    let share_names: Vec<&str> = SHARES.iter().map(|(name, _)| *name).collect();
    let shares_name = args.choice("shares", &share_names)?;
    let server_names: Vec<&str> = ACCEPTED.iter().map(|(name, _)| *name).collect();
    let server_name = args.choice("server", &server_names)?;
    let count = args.u64("count")?;
    if count == 0 {
        return Err("--count must be positive".to_owned());
    }
    let mut phases = Phases::start(markers);
    let identity = Identity::from_args(args)?;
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
    let version = ProtocolVersion::TLSv1_3;
    // The offer is the same for all shares, and as long as the default one.
    let client = client_builder(&identity, version, &[SUITE])
        .key_exchange_groups(&[
            NamedGroup::X25519MlKem768,
            NamedGroup::Secp384r1,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
        ])
        .key_shares(shares)
        .build()
        .map_err(|e| format!("client config: {e:?}"))?;
    let server = server_config(&identity, version, Some(&[SUITE]), Some(&[accepted]))?;
    report.put("work", work.as_str());
    report.put("shares", shares_name.as_str());
    report.put("server", server_name.as_str());
    report.put("identity", identity.kind);
    put_kernels(report);

    let mut wire = Vec::new();
    let (mut hello_bytes, mut retried) = (0u64, 0u64);
    phases.open_window();
    for _ in 0..count {
        let mut c = Connection::client(&client).map_err(|e| format!("client: {e:?}"))?;
        if work == "client-hello" {
            wire.clear();
            hello_bytes += c.pop_into(&mut wire).map_err(|e| format!("pop: {e:?}"))? as u64;
            black_box(&wire);
            continue;
        }
        let mut s = Connection::server(&server).map_err(|e| format!("server: {e:?}"))?;
        handshake(&mut c, &mut s, &mut wire)?;
        if c.negotiated_group() != Some(accepted) {
            return Err(format!("negotiated {:?}", c.negotiated_group()));
        }
        retried += u64::from(c.hello_retry_request_used());
    }
    phases.close_window();
    let expected = if work == "handshake" && !shares.contains(&accepted) {
        count
    } else {
        0
    };
    if retried != expected {
        return Err(format!("{retried} retries, want {expected}"));
    }
    report.put("count", count);
    report.put("retried", retried);
    report.put("hello_bytes", hello_bytes);
    phases.finish(report);
    Ok(())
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

fn digest(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let algo = args.choice(
        "algo",
        &["sha1", "sha256", "sha384", "sha512", "sha3-256", "shake128"],
    )?;
    let chunk_bytes = args.u64("chunk")?;
    let bytes = args.u64("bytes")?;
    let updates = whole_units(bytes, chunk_bytes, "--bytes")?;
    let mut phases = Phases::start(markers);
    let chunk: Vec<u8> = (0..to_usize("chunk", chunk_bytes)?).map(filler).collect();
    report.put("algo", algo.as_str());
    report.put("chunk", chunk_bytes);
    put_kernels(report);

    phases.open_window();
    let out = match algo.as_str() {
        "sha1" => hash_with::<Sha1>(&chunk, updates),
        "sha256" => hash_with::<Sha256>(&chunk, updates),
        "sha384" => hash_with::<Sha384>(&chunk, updates),
        "sha512" => hash_with::<Sha512>(&chunk, updates),
        "sha3-256" => hash_with::<Sha3_256>(&chunk, updates),
        _ => {
            let mut x = Shake128::new();
            for _ in 0..updates {
                x.update(black_box(&chunk[..]));
            }
            let mut out = vec![0u8; 32];
            x.finalize_xof().read(&mut out);
            out
        }
    };
    let out = black_box(out);
    phases.close_window();
    report.put("bytes", bytes);
    report.put("updates", updates);
    // Prefixed, so the record keeps it as text even when every digit is
    // decimal.
    report.put(
        "digest_prefix",
        format!("x{}", hex(out.get(..8).unwrap_or(&out))),
    );
    phases.finish(report);
    Ok(())
}

// ---- ML-KEM ----

/// A 32-byte seed whose first eight bytes are `i`, so every iteration's
/// input differs and none can be hoisted.
fn seed(base: u8, i: u64) -> [u8; 32] {
    let mut s = [base; 32];
    s[..8].copy_from_slice(&i.to_le_bytes());
    s
}

fn mlkem(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let op = args.choice("op", &["keygen", "encapsulate", "decapsulate"])?;
    let param_set = args.choice("param-set", &["ml-kem-768"])?;
    let count = args.u64("count")?;
    if count == 0 {
        return Err("--count must be positive".to_owned());
    }
    let mut phases = Phases::start(markers);
    let (dk, ek): (MlKem768DecapsKey, MlKem768EncapsKey) =
        MlKem768DecapsKey::from_seeds(&[1; 32], &[2; 32]);
    let (ct, shared): (MlKem768Ciphertext, _) = ek.encapsulate_deterministic(&[3; 32]);
    // Decapsulation recovers the encapsulated secret, outside the window.
    if dk.decapsulate(&ct)[..] != shared[..] {
        return Err("decapsulation did not recover the shared secret".to_owned());
    }
    report.put("op", op.as_str());
    report.put("param_set", param_set.as_str());
    put_kernels(report);

    let mut fold = 0u8;
    phases.open_window();
    match op.as_str() {
        "keygen" => {
            for i in 0..count {
                let (dk, ek) = MlKem768DecapsKey::from_seeds(&seed(1, i), &[2; 32]);
                fold ^= black_box(&dk).to_bytes()[0] ^ black_box(ek).to_bytes()[0];
            }
        }
        "encapsulate" => {
            for i in 0..count {
                let (ct, ss) = black_box(&ek).encapsulate_deterministic(&seed(3, i));
                fold ^= black_box(ct).to_bytes()[0] ^ ss[0];
            }
        }
        _ => {
            for _ in 0..count {
                let ss = black_box(&dk).decapsulate(black_box(&ct));
                fold ^= ss[0];
            }
        }
    }
    phases.close_window();
    report.put("count", count);
    report.put("fold", black_box(fold));
    phases.finish(report);
    Ok(())
}

// ---- constant-time comparison ----

/// Buffer pairs in the batch `ct-eq` cycles through.
const CT_PAIRS: usize = 64;

fn ct_eq(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let len_arg = args.u64("len")?;
    let equal = args.choice("equal", &["yes", "no"])? == "yes";
    let count = args.u64("count")?;
    if len_arg == 0 || count == 0 {
        return Err("--len and --count must be positive".to_owned());
    }
    let len = to_usize("len", len_arg)?;
    let mut phases = Phases::start(markers);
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
    report.put("len", len_arg);
    report.put("equal", if equal { "yes" } else { "no" });
    put_kernels(report);

    let mut matched = 0u64;
    let mut p = 0;
    phases.open_window();
    for _ in 0..count {
        let x: &[u8] = black_box(&a[p]);
        let y: &[u8] = black_box(&b[p]);
        matched += u64::from(black_box(x.ct_eq(y).declassify()));
        p = (p + 1) % CT_PAIRS;
    }
    phases.close_window();
    let want = if equal { count } else { 0 };
    if matched != want {
        return Err(format!(
            "{matched} of {count} comparisons matched, want {want}"
        ));
    }
    report.put("count", count);
    report.put("bytes", count.saturating_mul(len_arg));
    report.put("matched", matched);
    phases.finish(report);
    Ok(())
}
