//! `signature` and `key-agreement`: the public-key operations of a handshake
//! by themselves.
//!
//! A signature is made through [`LocalSigner`], the public way to what a
//! TLS 1.3 handshake runs for a key in the process, so checks of the result on
//! any layer below are in it. One is verified as a peer does it, through the
//! signature registry. The message has the size of a `CertificateVerify` input
//! over a SHA-256 transcript.
//!
//! Every input follows from the number of the operation and not from the thread
//! that runs it, so each thread count does the same work.

use super::{put_kernels, seed};
use crate::common::{
    Args, Failure, Markers, Outcome, Phases, Report, needs_observer, observe, read_fixture,
};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
#[path = "../../../../crates/straumr-crypto/src/fixture_drbg.rs"]
mod fixture_drbg;
use fixture_drbg::FixtureDrbg;
use straumr_crypto::ec::{
    CurveId, EcPublicKey, EcdhPrivateKey, EcdsaPrivateKey, X25519PrivateKey, X25519PublicKey,
};
use straumr_crypto::hash::Sha256;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::mldsa::{ParameterSet, PrivateKey as MlDsaPrivateKey};
use straumr_crypto::rng::RngCore as _;
use straumr_crypto::rng::{EntropySource, OsRng, RngError};
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_diagnostics::Event;
use straumr_tls::signature_registry::{Use, find_by_tls_scheme};
use straumr_tls::tls::{
    HandshakeSigner as _, LocalSigner, ProtocolVersion, SignProgress, SigningKey,
};

/// Draws of randomness that `sign` cycles through.
const DRAWS: usize = 1024;
/// Signatures that `verify` cycles through. Setup makes them, and it is in the
/// ranked wall, so there are few.
const SIGNATURES: usize = 64;
/// More than any one signature draws: a salt and a blinding salt for RSA-PSS, or
/// the 32 bytes of a hedged ML-DSA signature.
const DRAW: usize = 64;

#[derive(Clone, Copy)]
enum Kind {
    Ecdsa(CurveId),
    Rsa,
    MlDsa(ParameterSet),
}

const KINDS: &[(&str, Kind)] = &[
    ("ecdsa-p256", Kind::Ecdsa(CurveId::P256)),
    ("ecdsa-p384", Kind::Ecdsa(CurveId::P384)),
    ("rsa2048", Kind::Rsa),
    ("rsa3072", Kind::Rsa),
    ("rsa4096", Kind::Rsa),
    ("mldsa44", Kind::MlDsa(ParameterSet::MlDsa44)),
    ("mldsa65", Kind::MlDsa(ParameterSet::MlDsa65)),
    ("mldsa87", Kind::MlDsa(ParameterSet::MlDsa87)),
];

/// The key of number `i`: always the same one, on any revision.
fn ecdsa_key(curve: CurveId, i: u64) -> Result<EcdsaPrivateKey, Failure> {
    let mut scalar = vec![0x5a; curve.order_len()];
    if let Some(low) = scalar.last_chunk_mut() {
        *low = i.to_be_bytes();
    }
    EcdsaPrivateKey::from_bytes(curve, &scalar).map_err(|e| format!("ECDSA key: {e:?}"))
}

fn load(kind: Kind, args: &mut Args) -> Result<SigningKey, Failure> {
    let pem = args.raw("pem");
    args.finish()?;
    Ok(match kind {
        Kind::Ecdsa(curve) => SigningKey::Ecdsa(ecdsa_key(curve, 0)?),
        Kind::MlDsa(set) => SigningKey::MlDsa(MlDsaPrivateKey::from_seed(set, &seed(7, 0))),
        Kind::Rsa => {
            let pem = pem.ok_or_else(|| args.reject("--pem is required for an RSA key"))?;
            let pem = std::path::Path::new(&pem);
            let text = String::from_utf8(read_fixture(pem)?).map_err(|e| e.to_string())?;
            let key = straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(&text)
                .map_err(|e| format!("{}: {e:?}", pem.display()))?;
            SigningKey::Rsa(key)
        }
    })
}

pub(super) fn key_name(key: &AnyPublicKey) -> String {
    match key {
        AnyPublicKey::Rsa(k) => format!("rsa{}", k.modulus().bit_len()),
        AnyPublicKey::Ecdsa(k) => format!("ecdsa-{:?}", k.curve()).to_ascii_lowercase(),
        AnyPublicKey::MlDsa(k) => format!("{:?}", k.parameter_set()).to_ascii_lowercase(),
        AnyPublicKey::RsaPss(..) | AnyPublicKey::X25519(_) => "unknown".to_owned(),
    }
}

/// 64 spaces, the context, a zero and a hash of 32 bytes: that of number `i`.
fn message(i: u64) -> [u8; 130] {
    let mut m = [b' '; 130];
    m[64..97].copy_from_slice(b"TLS 1.3, server CertificateVerify");
    m[97] = 0;
    m[98..].copy_from_slice(&seed(9, i));
    m
}

/// Random bytes drawn before the window, so that no generator is timed. One of
/// these serves one signature, and a signature that wants more fails.
struct Drawn<'a> {
    bytes: &'a [u8],
    at: AtomicUsize,
}

impl EntropySource for Drawn<'_> {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        let at = self.at.fetch_add(dest.len(), Ordering::Relaxed);
        let from = self.bytes.get(at..at + dest.len());
        dest.copy_from_slice(from.ok_or(RngError::Unavailable)?);
        Ok(())
    }
}

impl Kind {
    /// What the key signs with, by its number. Another would be other work.
    fn scheme(self) -> u16 {
        match self {
            Self::Ecdsa(CurveId::P256) => 0x0403,
            Self::Ecdsa(CurveId::P384 | CurveId::P521) => 0x0503,
            Self::Rsa => 0x0804,
            Self::MlDsa(ParameterSet::MlDsa44) => 0x0904,
            Self::MlDsa(ParameterSet::MlDsa65) => 0x0905,
            Self::MlDsa(ParameterSet::MlDsa87) => 0x0906,
        }
    }
}

/// The signer, its first scheme and the randomness.
struct Signing {
    signer: LocalSigner,
    scheme: straumr_tls::signature_registry::SignatureScheme,
    bank: Vec<[u8; DRAW]>,
}

impl Signing {
    fn new(key: SigningKey) -> Result<Self, Failure> {
        let signer = LocalSigner::new(key).map_err(|e| e.to_string())?;
        let scheme = *signer.schemes().first().ok_or("the key has no scheme")?;
        let mut drbg = FixtureDrbg::<Sha256>::new(b"straumr-bench/signature", b"entropy")
            .map_err(|e| format!("entropy: {e}"))?;
        let mut bank = vec![[0; DRAW]; DRAWS];
        for draw in &mut bank {
            drbg.try_fill_bytes(draw)
                .map_err(|e| format!("entropy: {e}"))?;
        }
        Ok(Self {
            signer,
            scheme,
            bank,
        })
    }

    fn sign(&self, i: u64) -> Result<Vec<u8>, Failure> {
        let entropy = Drawn {
            bytes: &self.bank[slot(i, DRAWS)],
            at: AtomicUsize::new(0),
        };
        let mut op = self
            .signer
            .start_sign(self.scheme, &message(i), &entropy)
            .map_err(|e| format!("sign: {e:?}"))?;
        match op.resume().map_err(|e| format!("sign: {e:?}"))? {
            SignProgress::Done(signature) => Ok(signature),
            _ => Err("a key in the process kept us waiting".to_owned()),
        }
    }
}

fn slot(i: u64, of: usize) -> usize {
    usize::try_from(i % of as u64).unwrap_or(0)
}

/// How often a signature found the blinding cache of its RSA key in use by
/// another thread, and did without it.
static BUSY: AtomicU64 = AtomicU64::new(0);

fn count_busy(event: Event) {
    if matches!(event, Event::RsaBlindingCacheBusy) {
        BUSY.fetch_add(1, Ordering::Relaxed);
    }
}

/// How far the workers and the thread that times them have come.
#[derive(Default)]
struct Progress {
    warm: u64,
    done: u64,
    /// Whether to start. `false` sends everybody home.
    go: Option<bool>,
    closed: bool,
}

#[derive(Default)]
struct Gate {
    progress: Mutex<Progress>,
    moved: Condvar,
}

impl Gate {
    fn change(&self, by: impl FnOnce(&mut Progress)) {
        by(&mut self.progress.lock().unwrap_or_else(PoisonError::into_inner));
        self.moved.notify_all();
    }

    fn wait<T>(&self, mut until: impl FnMut(&Progress) -> Option<T>) -> T {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(reached) = until(&progress) {
                return reached;
            }
            progress = self
                .moved
                .wait(progress)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A panic as a failure, so that a worker always says that it is through.
fn guarded<T>(work: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .unwrap_or_else(|_| Err("a worker panicked".to_owned()))
}

/// Runs `work` for the numbers up to `count`, an equal run of them on each of
/// `threads`. The window opens when all threads have done `warm`, and closes when
/// the last has done its share: neither starting nor ending them is in it.
fn spread(
    phases: &mut Phases<'_>,
    threads: u64,
    count: u64,
    warm: &(dyn Fn(u64) -> Outcome + Sync),
    work: &(dyn Fn(u64) -> Result<u8, Failure> + Sync),
) -> Result<u8, Failure> {
    let each = count / threads;
    let run = |thread: u64| -> Result<u8, Failure> {
        let mut fold = 0;
        for i in thread * each..(thread + 1) * each {
            fold ^= black_box(work(black_box(i))?);
        }
        Ok(fold)
    };
    if threads == 1 {
        warm(0)?;
        BUSY.store(0, Ordering::Relaxed);
        phases.open_window();
        let fold = run(0)?;
        phases.close_window();
        return Ok(fold);
    }
    let gate = Gate::default();
    let worker = |thread: u64| -> Result<u8, Failure> {
        let warmed = guarded(|| warm(thread));
        gate.change(|p| p.warm += 1);
        if !gate.wait(|p| p.go) {
            return warmed.map(|()| 0);
        }
        let result = warmed.and_then(|()| guarded(|| run(thread)));
        gate.change(|p| p.done += 1);
        gate.wait(|p| p.closed.then_some(()));
        result
    };
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for thread in 0..threads {
            let worker = &worker;
            match std::thread::Builder::new().spawn_scoped(scope, move || worker(thread)) {
                Ok(handle) => workers.push(handle),
                Err(e) => {
                    gate.change(|p| p.go = Some(false));
                    return Err(format!("thread {thread}: {e}"));
                }
            }
        }
        gate.wait(|p| (p.warm == threads).then_some(()));
        BUSY.store(0, Ordering::Relaxed);
        phases.open_window();
        gate.change(|p| p.go = Some(true));
        gate.wait(|p| (p.done == threads).then_some(()));
        phases.close_window();
        gate.change(|p| p.closed = true);
        workers.into_iter().try_fold(0, |fold, worker| {
            let result = worker.join().map_err(|_| "a worker panicked".to_owned())?;
            Ok(fold ^ result?)
        })
    })
}

pub(super) fn signature(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    // For every key, so that all kinds are timed in one build.
    needs_observer()?;
    let op = args.choice("op", &["sign", "verify", "keygen"])?;
    let names: Vec<&str> = KINDS.iter().map(|(name, _)| *name).collect();
    let name = args.choice("key", &names)?;
    let kind = KINDS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, kind)| *kind)
        .ok_or("unknown key")?;
    if matches!(kind, Kind::Rsa) && op == "keygen" {
        return Err(args.reject("RSA key generation has unpredictable work"));
    }
    let threads = args.u64("threads")?;
    let count = args.u64("count")?;
    if threads == 0 || count == 0 || !count.is_multiple_of(threads) {
        return Err(args.reject(format!(
            "--count {count} is not a positive multiple of --threads {threads}"
        )));
    }
    let mut phases = Phases::start(markers);
    let key = load(kind, args)?;
    let public = key.public_key().ok_or("the key has no public half")?;
    if key_name(&public) != name {
        return Err(format!("the key is {}, not {name}", key_name(&public)));
    }
    let rsa = matches!(kind, Kind::Rsa);
    if rsa {
        observe(count_busy)?;
    }
    let signing = Signing::new(key)?;
    if signing.scheme.codepoint() != kind.scheme() {
        return Err(format!(
            "{name} signs with {:#06x}",
            signing.scheme.codepoint()
        ));
    }
    let algorithm = find_by_tls_scheme(ProtocolVersion::TLSv1_3, Use::Handshake, signing.scheme)
        .ok_or("the scheme is not in the registry")?;
    let verify = |i: u64, signature: &[u8]| {
        algorithm
            .verify(&public, &message(i), signature)
            .map_err(|e| format!("verify: {e:?}"))
    };
    let first = signing.sign(0)?;
    verify(0, &first)?;
    if verify(1, &first).is_ok() {
        return Err("a signature verifies for another message".to_owned());
    }
    report.put("op", op.as_str());
    report.put("key", name.as_str());
    report.text("scheme", format!("x{:04x}", signing.scheme.codepoint()));
    report.put("signature_bytes", first.len());
    report.put("threads", threads);
    put_kernels(report);

    let head = |bytes: &[u8]| bytes.last().copied().unwrap_or(0);
    let fold = match op.as_str() {
        "sign" => {
            let warm = |thread| signing.sign(thread).map(drop);
            let work = |i| signing.sign(i).map(|s| head(&s));
            spread(&mut phases, threads, count, &warm, &work)?
        }
        "verify" => {
            let bank = (0..SIGNATURES as u64)
                .map(|i| signing.sign(i))
                .collect::<Result<Vec<_>, _>>()?;
            let check = |i: u64| {
                let at = slot(i, SIGNATURES);
                verify(at as u64, &bank[at])
            };
            spread(&mut phases, threads, count, &check, &|i| {
                check(i).map(|()| 0)
            })?
        }
        _ => {
            let work = |i: u64| {
                Ok(match kind {
                    Kind::Ecdsa(curve) => head(&ecdsa_key(curve, i)?.public_key().to_sec1()),
                    Kind::MlDsa(set) => {
                        let key = MlDsaPrivateKey::from_seed(set, &seed(7, i));
                        head(key.public_key().as_bytes())
                    }
                    Kind::Rsa => unreachable!("RSA keygen rejected during parsing"),
                })
            };
            let warm = |i| work(i).map(drop);
            spread(&mut phases, threads, count, &warm, &work)?
        }
    };
    let busy = BUSY.load(Ordering::Relaxed);
    if threads == 1 && busy > 0 {
        return Err(format!("{busy} times the cache was in use, by one thread"));
    }
    report.put("count", count);
    if rsa {
        report.put("cache_busy", busy);
    }
    report.put("fold", fold);
    phases.finish(report);
    Ok(())
}

/// The key pair of one end, made anew, and the secret with the peer's key as it
/// comes off the wire.
fn agree(curve: Option<CurveId>, peer: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let Some(curve) = curve else {
        let key = X25519PrivateKey::try_generate(&mut OsRng).map_err(|e| e.to_string())?;
        let peer = peer.try_into().map_err(|_| "not 32 bytes".to_owned())?;
        let secret = key
            .diffie_hellman(&X25519PublicKey::from_bytes(peer))
            .map_err(|e| format!("agree: {e:?}"))?;
        return Ok((key.public_key().to_bytes().to_vec(), secret[..].to_vec()));
    };
    let key = EcdhPrivateKey::try_generate(curve, &mut OsRng).map_err(|e| e.to_string())?;
    let share = key.public_key().to_sec1();
    let peer = EcPublicKey::from_sec1(curve, peer).map_err(|e| format!("peer: {e:?}"))?;
    let secret = key
        .diffie_hellman(&peer)
        .map_err(|e| format!("agree: {e:?}"))?;
    Ok((share, secret.to_vec()))
}

/// The secret that a fixed peer gets from the share of the other end.
type Agree = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, Failure>>;

pub(super) fn agreement(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let group = args.choice("group", &["x25519", "p256", "p384"])?;
    let count = args.u64("count")?;
    args.finish()?;
    if count == 0 {
        return Err(args.reject("--count must be positive"));
    }
    let mut phases = Phases::start(markers);
    let curve = match group.as_str() {
        "p256" => Some(CurveId::P256),
        "p384" => Some(CurveId::P384),
        _ => None,
    };
    // A peer whose secret is known, so that both ends can be compared.
    let (peer, theirs): (Vec<u8>, Agree) = match curve {
        None => {
            let key = X25519PrivateKey::from_bytes(&seed(5, 0));
            let share = key.public_key().to_bytes().to_vec();
            let secret = move |other: &[u8]| {
                let other = other.try_into().map_err(|_| "not 32 bytes".to_owned())?;
                key.diffie_hellman(&X25519PublicKey::from_bytes(other))
                    .map(|s| s[..].to_vec())
                    .map_err(|e| format!("peer: {e:?}"))
            };
            (share, Box::new(secret))
        }
        Some(curve) => {
            // The same key in every run.
            let mut drbg = FixtureDrbg::<Sha256>::new(b"straumr-bench/key-agreement", b"peer")
                .map_err(|e| e.to_string())?;
            let key = EcdhPrivateKey::try_generate(curve, &mut drbg).map_err(|e| e.to_string())?;
            let share = key.public_key().to_sec1();
            let secret = move |other: &[u8]| {
                let other =
                    EcPublicKey::from_sec1(curve, other).map_err(|e| format!("peer: {e:?}"))?;
                key.diffie_hellman(&other)
                    .map(|s| s.to_vec())
                    .map_err(|e| format!("peer: {e:?}"))
            };
            (share, Box::new(secret))
        }
    };
    let (share, secret) = agree(curve, &peer)?;
    if theirs(&share)? != secret {
        return Err("the two ends have different secrets".to_owned());
    }
    report.put("group", group.as_str());
    report.put("share_bytes", share.len());
    put_kernels(report);

    let mut fold = 0u8;
    phases.open_window();
    for _ in 0..count {
        let (share, secret) = agree(curve, black_box(&peer))?;
        fold ^= black_box(&share)[1] ^ black_box(&secret)[0];
    }
    phases.close_window();
    report.put("count", count);
    report.put("fold", fold);
    phases.finish(report);
    Ok(())
}

#[test]
fn absent_rsa_fixture_argument_is_usage() {
    let mut args = Args::parse(&[]).unwrap();
    assert!(load(Kind::Rsa, &mut args).is_err());
    assert_eq!(args.failure_code(), 2.into());
}
