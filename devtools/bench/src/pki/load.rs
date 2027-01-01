//! `roots-load`, `key-load` and `cert-issue`: what a program does with
//! certificates and keys before it has a connection.

use super::{Manifest, key_name, load_key};
use crate::common::{Args, Failure, Report};
use crate::manifest::{PASSWORD, bundled_roots};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use straumr_bench::figure::field;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_pki::x509::{CertSigner, Certificate};
use straumr_pki::{RootCertStore, RootPlan};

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
            Self::Pem(file) => RootPlan::with_overrides(Some(file), Some(&[]))
                .and_then(|plan| plan.load(&mut store)),
            Self::Again { file, held } => {
                store = held.clone();
                RootPlan::with_overrides(Some(file), Some(&[]))
                    .and_then(|plan| plan.load(&mut store))
            }
            Self::Directory { first, directory } => {
                let directories = std::slice::from_ref(directory);
                RootPlan::with_overrides(Some(first), Some(directories))
                    .and_then(|plan| plan.load(&mut store))
            }
        };
        let loaded = loaded.map_err(|e| format!("the roots were not read: {e}"))?;
        if let Some(skipped) = loaded.report().skipped().first() {
            return Err(format!("a root was left out: {skipped}").into());
        }
        Ok((store, 0))
    }
}

pub fn roots(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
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
                )
                .into());
            }
            Source::Bundled
        }
        "pem" => Source::Pem(bundle.unwrap()),
        "again" => {
            let file = bundle.unwrap();
            let (held, _) = Source::Pem(file.clone()).load()?;
            Source::Again { file, held }
        }
        "directory" => {
            iteration = straumr_bench::scratch::Iteration::create(scratch.unwrap())?;
            split_bundle(&bundle.unwrap(), iteration.0.clone())?
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    let (store, skipped) = source.load()?;
    if store.len() + skipped != expected {
        return Err(format!(
            "{} roots and {skipped} left out, of {expected}",
            store.len()
        )
        .into());
    }

    let measuring = setup.open();
    for i in 0..count {
        let (loaded, _) = black_box(&source).load()?;
        if black_box(&loaded).len() != store.len() {
            return Err(format!("load {i}: {} roots", loaded.len()).into());
        }
    }
    let measured = measuring.close();
    let finished = measured.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::SOURCE, name);
    report.measure(field::ROOTS, store.len());
    report.measure(field::SKIPPED, skipped);
    Ok(finished)
}

/// Writes every certificate of the bundle to a file of its own, named as
/// `c_rehash` does. The hash in the name is not looked at, so a number is enough.
fn split_bundle(bundle: &Path, directory: PathBuf) -> Result<Source, Failure> {
    const END: &str = "-----END CERTIFICATE-----\n";
    let text = String::from_utf8(straumr_bench::fixture::Fixture::Object.read(bundle)?)
        .map_err(|e| e.to_string())?;
    let write = |i: usize, pem: &str| {
        let path = directory.join(format!("{i:08x}.0"));
        straumr_bench::scratch::write_new(&path, pem.as_bytes())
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

pub fn key(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let plain = args.path("plain")?;
    let encrypted = args.path("encrypted")?;
    let form = args.choice("form", &["plain", "encrypted"])?;
    let count = args.u64("count")?;
    args.finish()?;
    let options = || {
        if form == "plain" {
            PrivateKeyReadOptions::new()
        } else {
            PrivateKeyReadOptions::new()
                .password(straumr_crypto::kdf::Password(PASSWORD.as_bytes()))
        }
    };
    let input = straumr_bench::fixture::Fixture::Object.read(if form == "plain" {
        &plain
    } else {
        &encrypted
    })?;
    let load = |der: &[u8]| {
        options()
            .read_der(der)
            .map(|loaded| loaded.key)
            .map_err(|e| format!("key: {e:?}"))
    };
    // Both files have the same key.
    let public = public_key(&load(&input)?)?;
    if public.to_spki_der() != public_key(&load_key(&plain)?)?.to_spki_der() {
        return Err("the two files have different keys".to_owned().into());
    }

    let measuring = setup.open();
    for _ in 0..count {
        drop(black_box(load(black_box(&input))?));
    }
    let measured = measuring.close();
    let finished = measured.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::FORM, form);
    report.describe(field::OBSERVED_KEY, key_name(&public));
    report.measure(field::INPUT_BYTES, input.len());
    Ok(finished)
}

fn public_key(key: &AnyPrivateKey) -> Result<straumr_crypto::keys::AnyPublicKey, Failure> {
    let signer = CertSigner::try_from(key).map_err(|e| format!("key: {e:?}"))?;
    Ok(signer.public_key())
}

pub fn issue(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let template = straumr_bench::fixture::Fixture::Object.read(&args.path("template")?)?;
    let key = load_key(&args.path("key")?)?;
    let work = args.string("work")?;
    let count = args.u64("count")?;
    args.finish()?;

    let read = |e| format!("template: {e:?}");
    let template = Certificate::from_der(template.clone()).map_err(read)?;
    let issuer = template.issuer();
    let subject = template.subject();
    let subject_key = template.decoded_key().clone();
    let validity = template.validity();
    let mut extensions = template.extensions();
    let signer = CertSigner::try_from(&key).map_err(|e| format!("key: {e:?}"))?;
    use straumr_pki::issue::{Issuer, Profile};
    use straumr_pki::x509::DeclaredRole;
    let ca = Issuer::self_signed(
        signer,
        Profile::new(
            &issuer,
            &signer.public_key(),
            &validity,
            1,
            DeclaredRole::Ca { path_len: None },
        ),
    )
    .map_err(|e| format!("issuer: {e:?}"))?;
    let authority = Issuer::from_certificate(&ca, signer).map_err(|e| format!("issuer: {e:?}"))?;
    // The benchmark rotates the signing key independently of the template.
    for e in &mut extensions {
        if e.oid == straumr_pki::x509::oid::AUTHORITY_KEY_IDENTIFIER {
            *e = straumr_pki::x509::extension::authority_key_identifier(
                &ca.subject_key_identifier()
                    .map_err(|e| format!("CA identifier: {e:?}"))?
                    .ok_or("missing CA identifier")?,
            );
        }
    }
    let profile =
        |serial| Profile::from_extensions(&subject, &subject_key, &validity, serial, &extensions);
    let issue = |serial| {
        authority
            .issue(profile(serial))
            .map_err(|e| format!("not issued: {e:?}"))
    };
    let prepare = |serial| {
        authority
            .prepare(profile(serial))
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
        return Err("prepare and issue disagree about the certificate"
            .to_owned()
            .into());
    }

    let measuring = setup.open();
    for i in 0..count {
        if work == "issue" {
            drop(black_box(issue(FIRST + i)?));
        } else {
            drop(black_box(prepare(FIRST + i)?));
        }
    }
    let measured = measuring.close();
    let finished = measured.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::WORK, work);
    report.describe(field::ISSUER_KEY, key_name(&signer.public_key()));
    report.measure(field::EXTENSIONS, extensions.len());
    report.measure(field::TBS_BYTES, prepared.tbs().len());
    Ok(finished)
}
