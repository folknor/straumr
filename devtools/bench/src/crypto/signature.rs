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

#[path = "../generated/signature.rs"]
mod keys;
use super::{put_kernels, seed};
use crate::common::{Args, Failure, Outcome, Report, needs_observer, observe};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use straumr_bench::figure::field;
#[path = "../../../../crates/straumr-crypto/src/fixture_drbg.rs"]
mod fixture_drbg;
use fixture_drbg::FixtureDrbg;
use straumr_base::entropy::{EntropyError, EntropySource, OsRng};
use straumr_crypto::ec::{
    Curve, CurveId, EcdhPrivateKey, EcdhPublicKey, EcdsaPrivateKey, P256, P384, X25519PrivateKey,
    X25519PublicKey,
};
use straumr_crypto::hash::Sha256;
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
use straumr_crypto::rng::RngCore as _;
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_diagnostics::EventRef;
use straumr_pki::signature_registry::Use;
use straumr_tls::signature_registry::find_by_tls_scheme;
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

/// The key of number `i`: always the same one, on any revision.
fn ecdsa_key(curve: CurveId, i: u64) -> Result<EcdsaPrivateKey, Failure> {
    let mut scalar = vec![0x5a; curve.order_len()];
    if let Some(low) = scalar.last_chunk_mut() {
        *low = i.to_be_bytes();
    }
    EcdsaPrivateKey::from_bytes(curve, &scalar).map_err(|e| format!("ECDSA key: {e:?}").into())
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
            let text = String::from_utf8(straumr_bench::fixture::Fixture::Object.read(pem)?)
                .map_err(|e| e.to_string())?;
            let key = straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(&text)
                .map_err(|e| format!("{}: {e:?}", pem.display()))?;
            SigningKey::Rsa(key)
        }
    })
}

pub(super) use crate::plan::key_name;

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
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        let at = self.at.fetch_add(dest.len(), Ordering::Relaxed);
        let from = self.bytes.get(at..at + dest.len());
        dest.copy_from_slice(from.ok_or(EntropyError::Unavailable)?);
        Ok(())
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
            _ => Err("a key in the process kept us waiting".to_owned().into()),
        }
    }
}

fn slot(i: u64, of: usize) -> usize {
    usize::try_from(i % of as u64).unwrap_or(0)
}

/// How often a signature found the blinding cache of its RSA key in use by
/// another thread, and did without it.
static BUSY: AtomicU64 = AtomicU64::new(0);

fn count_busy(event: &EventRef<'_>) {
    if *event == straumr_crypto::telemetry::Event::RsaBlindingCacheBusy {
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
        .unwrap_or_else(|_| Err("a worker panicked".to_owned().into()))
}

/// Runs `work` for the numbers up to `count`, an equal run of them on each of
/// `threads`. The window opens when all threads have done `warm`, and closes when
/// the last has done its share: neither starting nor ending them is in it.
fn spread(
    setup: straumr_bench::window::Setup,
    threads: u64,
    count: u64,
    warm: &(dyn Fn(u64) -> Outcome + Sync),
    work: &(dyn Fn(u64) -> Result<u8, Failure> + Sync),
) -> Result<(u8, straumr_bench::window::Closed), Failure> {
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
        let measuring = setup.open();
        let fold = run(0)?;
        let measured = measuring.close();
        return Ok((fold, measured));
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
                    return Err(format!("thread {thread}: {e}").into());
                }
            }
        }
        gate.wait(|p| (p.warm == threads).then_some(()));
        BUSY.store(0, Ordering::Relaxed);
        let measuring = setup.open();
        gate.change(|p| p.go = Some(true));
        gate.wait(|p| (p.done == threads).then_some(()));
        let measured = measuring.close();
        gate.change(|p| p.closed = true);
        workers
            .into_iter()
            .try_fold(0, |fold, worker| {
                let result = worker.join().map_err(|_| "a worker panicked".to_owned())?;
                Ok(fold ^ result?)
            })
            .map(|fold| (fold, measured))
    })
}

pub(super) fn signature(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    // For every key, so that all kinds are timed in one build.
    needs_observer()?;
    let op = args.string("op")?;
    let name = args.string("key")?;
    let (kind, expected) = keys::resolve(args, &name)?;
    let threads = args.u64("threads")?;
    let count = args.u64("count")?;

    let key = load(kind, args)?;
    let public = key.public_key().ok_or("the key has no public half")?;
    if key_name(&public) != name {
        return Err(format!("the key is {}, not {name}", key_name(&public)).into());
    }
    let rsa = matches!(kind, Kind::Rsa);
    if rsa {
        observe(|e| count_busy(&e))?;
    }
    let signing = Signing::new(key)?;
    if signing.scheme.codepoint() != expected {
        return Err(format!("{name} signs with {:#06x}", signing.scheme.codepoint()).into());
    }
    let algorithm = find_by_tls_scheme(ProtocolVersion::TLSv1_3, Use::Proof, signing.scheme)
        .ok_or("the scheme is not in the registry")?;
    let verify = |i: u64, signature: &[u8]| {
        algorithm
            .with_key(&public)
            .expect("benchmark key fits scheme")
            .verify(&message(i), straumr_crypto::signature::Signature(signature))
            .map_err(|e| format!("verify: {e:?}").into())
    };
    let first = signing.sign(0)?;
    verify(0, &first)?;
    if verify(1, &first).is_ok() {
        return Err("a signature verifies for another message".to_owned().into());
    }
    report.describe(field::OP, op.as_str());
    report.describe(field::ASKED_KEY, name.as_str());
    report.describe(
        field::SCHEME,
        format!("x{:04x}", signing.scheme.codepoint()),
    );
    report.measure(field::SIGNATURE_BYTES, first.len());
    report.measure(field::ASKED_THREADS, threads);
    put_kernels(report);

    let head = |bytes: &[u8]| bytes.last().copied().unwrap_or(0);
    let (fold, measured) = match op.as_str() {
        "sign" => {
            let warm = |thread| signing.sign(thread).map(drop);
            let work = |i| signing.sign(i).map(|s| head(&s));
            spread(setup, threads, count, &warm, &work)?
        }
        "verify" => {
            let bank = (0..SIGNATURES as u64)
                .map(|i| signing.sign(i))
                .collect::<Result<Vec<_>, _>>()?;
            let check = |i: u64| {
                let at = slot(i, SIGNATURES);
                verify(at as u64, &bank[at])
            };
            spread(setup, threads, count, &check, &|i| check(i).map(|()| 0))?
        }
        "keygen" => {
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
            spread(setup, threads, count, &warm, &work)?
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    let busy = BUSY.load(Ordering::Relaxed);
    if threads == 1 && busy > 0 {
        return Err(format!("{busy} times the cache was in use, by one thread").into());
    }
    report.measure(field::COUNT, count);
    if rsa {
        report.measure(field::CACHE_BUSY, busy);
    }
    report.measure(field::FOLD, fold);
    let finished = measured.finish(report);
    Ok(finished)
}

/// A share and the secret with the peer's share as it comes off the wire, both for a key.
type Agreed = Result<(Vec<u8>, Vec<u8>), Failure>;
type Peer = Box<dyn Fn(&[u8]) -> Agreed>;

fn with_x25519(key: &X25519PrivateKey, peer: &[u8]) -> Agreed {
    let peer = peer.try_into().map_err(|_| "not 32 bytes".to_owned())?;
    let secret = key
        .diffie_hellman(&X25519PublicKey::from_bytes(peer))
        .map_err(|e| format!("agree: {e:?}"))?;
    Ok((key.public_key().to_bytes().to_vec(), secret.to_vec()))
}

fn with_point<C: Curve>(key: &EcdhPrivateKey<C>, peer: &[u8]) -> Agreed {
    let share = key.public_key().to_sec1();
    let peer = EcdhPublicKey::from_uncompressed_sec1(peer).map_err(|e| format!("peer: {e:?}"))?;
    Ok((share, key.diffie_hellman(&peer).to_vec()))
}

/// One end of an exchange over one group.
struct Exchange {
    /// The share of a fixed peer, the same in every run.
    peer: Vec<u8>,
    /// What that peer makes of the share of the other end.
    theirs: Peer,
    /// A new key with the share of the peer.
    ours: fn(&[u8]) -> Agreed,
}

impl Exchange {
    fn x25519() -> Self {
        let key = X25519PrivateKey::from_bytes(&seed(5, 0));
        Self {
            peer: key.public_key().to_bytes().to_vec(),
            theirs: Box::new(move |other| with_x25519(&key, other)),
            ours: |peer| {
                let key = X25519PrivateKey::try_generate(&mut OsRng).map_err(|e| e.to_string())?;
                with_x25519(&key, peer)
            },
        }
    }

    fn on<C: Curve>() -> Result<Self, Failure> {
        let mut drbg = FixtureDrbg::<Sha256>::new(b"straumr-bench/key-agreement", b"peer")
            .map_err(|e| e.to_string())?;
        let key = EcdhPrivateKey::<C>::try_generate(&mut drbg).map_err(|e| e.to_string())?;
        Ok(Self {
            peer: key.public_key().to_sec1(),
            theirs: Box::new(move |other| with_point(&key, other)),
            ours: |peer| {
                let key = EcdhPrivateKey::<C>::try_generate(&mut OsRng);
                with_point(&key.map_err(|e| e.to_string())?, peer)
            },
        })
    }
}

pub(super) fn agreement(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let group = args.string("group")?;
    let count = args.u64("count")?;
    args.finish()?;

    // A peer whose secret is known, so that both ends can be compared.
    let Exchange { peer, theirs, ours } = match group.as_str() {
        "p256" => Exchange::on::<P256>()?,
        "p384" => Exchange::on::<P384>()?,
        "x25519" => Exchange::x25519(),
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    let (share, secret) = ours(&peer)?;
    if theirs(&share)?.1 != secret {
        return Err("the two ends have different secrets".to_owned().into());
    }
    report.describe(field::GROUP, group.as_str());
    report.measure(field::SHARE_BYTES, share.len());
    put_kernels(report);

    let mut fold = 0u8;
    let measuring = setup.open();
    for _ in 0..count {
        let (share, secret) = ours(black_box(&peer))?;
        fold ^= black_box(&share)[1] ^ black_box(&secret)[0];
    }
    let measured = measuring.close();
    report.measure(field::COUNT, count);
    report.measure(field::FOLD, fold);
    let finished = measured.finish(report);
    Ok(finished)
}

#[test]
fn absent_rsa_fixture_argument_is_usage() {
    let mut args = Args::parse(&[]).unwrap();
    assert!(load(Kind::Rsa, &mut args).is_err());
    assert_eq!(args.failure_code(), 2.into());
}
