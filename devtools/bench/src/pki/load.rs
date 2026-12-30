//! `roots-load`, `key-load` and `cert-issue`: what a program does with
//! certificates and keys before it has a connection.

use super::{Manifest, key_name, load_key};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use crate::manifest::{PASSWORD, bundled_roots};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use straumr_bench::figure::field;
use straumr_crypto::ec::CurveId;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_tls::tls::RootCertStore;
use straumr_tls::x509::{CertSigner, Certificate, SignatureAlgId};

/// Where `roots-load` takes the roots from.
enum Source {
    Bundled,
    Pem(PathBuf),
    Directory {
        first: PathBuf,
        directory: PathBuf,
    },
    /// The file once more, into a store that has all of it.
    Again {
        file: PathBuf,
        held: RootCertStore,
    },
}

impl Source {
    /// Loads them into a new store, or a copy of the one that has them. Gives how many
    /// it holds and how many were left out.
    fn load(&self) -> Result<(RootCertStore, usize), Failure> {
        let mut store = RootCertStore::new();
        // Both kinds of source are always named. One that is not would be the
        // system's own.
        let loaded = match self {
            Self::Bundled => {
                let skipped = store.add_webpki_roots().skipped.len();
                return Ok((store, skipped));
            }
            Self::Pem(file) => store.add_native_roots_from(Some(file), Some(&[])),
            Self::Again { file, held } => {
                store = held.clone();
                store.add_native_roots_from(Some(file), Some(&[]))
            }
            Self::Directory { first, directory } => {
                let directories = std::slice::from_ref(directory);
                store.add_native_roots_from(Some(first), Some(directories))
            }
        };
        if let Err(e) = loaded.outcome() {
            return Err(format!("the roots were not read: {e}"));
        }
        if let Some(skipped) = loaded.skipped().first() {
            return Err(format!("a root was left out: {skipped}"));
        }
        Ok((store, 0))
    }
}

pub fn roots(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let name = args.string("source")?;
    let manifest = args.path("manifest")?;
    let count = args.u64("count")?;
    let bundle = if name == "bundled" {
        None
    } else {
        Some(args.path("bundle")?)
    };
    let scratch = if name == "directory" {
        Some(args.scratch()?)
    } else {
        None
    };
    args.finish()?;
    let manifest = Manifest::read(&manifest)?;
    let (expected, digest) = match (name.as_str(), manifest) {
        ("bundled", Manifest::Bundled { roots, sha256 }) => (roots, Some(sha256)),
        ("pem" | "directory" | "again", Manifest::Roots { roots }) => (roots, None),
        _ => return Err("wrong roots manifest for source".into()),
    };
    let iteration;
    let source = match name.as_str() {
        "bundled" => {
            let (found, actual) = bundled_roots();
            if found != expected || digest.as_ref() != Some(&actual) {
                return Err(format!(
                    "this build has another bundle of {found} roots, {actual}: its runs do not \
                     compare with those of the bundle in the manifest"
                ));
            }
            Source::Bundled
        }
        "pem" => Source::Pem(bundle.unwrap()),
        "again" => {
            let file = bundle.unwrap();
            let (held, _) = Source::Pem(file.clone()).load()?;
            Source::Again { file, held }
        }
        _ => {
            iteration = crate::common::Iteration::create(scratch.unwrap())?;
            split_bundle(&bundle.unwrap(), iteration.0.clone())?
        }
    };
    let (store, skipped) = source.load()?;
    if store.len() + skipped != expected {
        return Err(format!(
            "{} roots and {skipped} left out, of {expected}",
            store.len()
        ));
    }

    phases.open_window();
    for i in 0..count {
        let (loaded, _) = black_box(&source).load()?;
        if black_box(&loaded).len() != store.len() {
            return Err(format!("load {i}: {} roots", loaded.len()));
        }
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::SOURCE, name);
    report.measure(field::ROOTS, store.len());
    report.measure(field::SKIPPED, skipped);
    Ok(())
}

/// Writes every certificate of the bundle to a file of its own, named as
/// `c_rehash` does. The hash in the name is not looked at, so a number is enough.
fn split_bundle(bundle: &Path, directory: PathBuf) -> Result<Source, Failure> {
    const END: &str = "-----END CERTIFICATE-----\n";
    let text = String::from_utf8(read_fixture(bundle)?).map_err(|e| e.to_string())?;
    let write = |i: usize, pem: &str| {
        let path = directory.join(format!("{i:08x}.0"));
        crate::common::write_new(&path, pem.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok::<_, Failure>(path)
    };
    let mut first = None;
    for (i, pem) in text.split_inclusive(END).enumerate() {
        let path = write(i, pem)?;
        first.get_or_insert(path);
    }
    Ok(Source::Directory {
        first: first.ok_or("the bundle is empty")?,
        directory,
    })
}

pub fn key(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let plain = args.path("plain")?;
    let encrypted = args.path("encrypted")?;
    let form = args.string("form")?;
    let count = args.u64("count")?;
    args.finish()?;
    let options = || match form.as_str() {
        "plain" => PrivateKeyReadOptions::new(),
        _ => PrivateKeyReadOptions::new().password(PASSWORD.as_bytes()),
    };
    let input = read_fixture(if form == "plain" { &plain } else { &encrypted })?;
    let load = |der: &[u8]| {
        options()
            .read_der(der)
            .map(|loaded| loaded.key)
            .map_err(|e| format!("key: {e:?}"))
    };
    // Both files have the same key.
    let public = public_key(&load(&input)?)?;
    if public.to_spki_der() != public_key(&load_key(&plain)?)?.to_spki_der() {
        return Err("the two files have different keys".to_owned());
    }

    phases.open_window();
    for _ in 0..count {
        drop(black_box(load(black_box(&input))?));
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::FORM, form);
    report.describe(field::OBSERVED_KEY, key_name(&public));
    report.measure(field::INPUT_BYTES, input.len());
    Ok(())
}

fn public_key(key: &AnyPrivateKey) -> Result<straumr_crypto::keys::AnyPublicKey, Failure> {
    let signer = CertSigner::try_from(key).map_err(|e| format!("key: {e:?}"))?;
    Ok(signer.public_key())
}

pub fn issue(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let template = read_fixture(&args.path("template")?)?;
    let key = load_key(&args.path("key")?)?;
    let work = args.string("work")?;
    let count = args.u64("count")?;
    args.finish()?;

    let read = |e| format!("template: {e:?}");
    let template = Certificate::parse_der(&template).map_err(read)?;
    let issuer = template.issuer().map_err(read)?;
    let subject = template.subject().map_err(read)?;
    let subject_key = template.subject_public_key().map_err(read)?;
    let validity = template.validity().map_err(read)?;
    let extensions = template.extensions().map_err(read)?;
    let signer = CertSigner::try_from(&key).map_err(|e| format!("key: {e:?}"))?;
    let algorithm = match &key {
        AnyPrivateKey::Rsa(_) => SignatureAlgId::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
        AnyPrivateKey::MlDsa(key) => SignatureAlgId::MlDsa(key.parameter_set()),
        AnyPrivateKey::Ecdsa(key) => match key.curve() {
            CurveId::P256 => SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha256),
            CurveId::P384 => SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            CurveId::P521 => SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha512),
        },
        AnyPrivateKey::X25519(_) => return Err("this key signs no certificates".to_owned()),
    };
    // The serial is the only thing that differs from call to call.
    let issue = |serial| {
        Certificate::issue_with_extensions(
            &signer,
            &issuer,
            &subject,
            &subject_key,
            &validity,
            serial,
            &extensions,
        )
        .map_err(|e| format!("not issued: {e:?}"))
    };
    let prepare = |serial| {
        Certificate::prepare(
            algorithm,
            &issuer,
            &subject,
            &subject_key,
            &validity,
            serial,
            &extensions,
        )
        .map_err(|e| format!("not prepared: {e:?}"))
    };
    const FIRST: u64 = 1 << 40;
    let issued = issue(FIRST)?;
    issued
        .verify_signature_with(&signer.public_key())
        .map_err(|e| format!("the certificate that was issued: {e:?}"))?;
    let prepared = prepare(FIRST)?;
    // What is signed is the start of what is issued, after the outer header.
    if !issued
        .to_der()
        .windows(prepared.tbs().len())
        .take(8)
        .any(|start| start == prepared.tbs())
    {
        return Err("prepare and issue disagree about the certificate".to_owned());
    }

    phases.open_window();
    for i in 0..count {
        if work == "issue" {
            drop(black_box(issue(FIRST + i)?));
        } else {
            drop(black_box(prepare(FIRST + i)?));
        }
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::WORK, work);
    report.describe(field::ISSUER_KEY, key_name(&signer.public_key()));
    report.measure(field::EXTENSIONS, extensions.len());
    report.measure(field::TBS_BYTES, prepared.tbs().len());
    Ok(())
}
