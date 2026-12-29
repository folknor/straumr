//! Every public function of straumr-crypto and straumr-tls that makes something of DER, PEM, a
//! SEC 1 encoding or SCTs, and what shows that the fuzzer gets something into it.
//!
//! The list is held against the source, so a new reader does not go in without an entry. The
//! names in it follow a few patterns ([`is_reader`]), and what else reads foreign bytes, like
//! the codec of the handshake, is not found by them. Nor can the test tell whether a target
//! reports a mark for what it stands for, or whether [`Evidence::Through`] is right: that is
//! for whoever adds the entry.

use std::{collections::BTreeSet, fs, path::Path};

use Evidence::{Mark, Through};

#[derive(Clone, Copy)]
enum Evidence {
    /// The target with this name calls it on every input that reaches the mark, and gets an
    /// answer out of it.
    Mark(&'static str, &'static str),
    /// The other reader cannot give an answer without calling this one.
    Through(&'static str),
}

const READERS: &[(&str, Evidence)] = &[
    // Keys in the open, and what goes with them.
    ("DerElement::from_der", Mark("keys", "algorithm")),
    ("AlgorithmIdentifier::from_der", Mark("keys", "algorithm")),
    (
        "SignatureAlgorithmIdentifier::from_der",
        Mark("keys", "algorithm"),
    ),
    ("EcdsaSignature::from_der", Mark("keys", "signature")),
    ("CurveId::from_ec_parameters_der", Mark("keys", "explicit")),
    ("EcPublicKey::from_sec1", Mark("keys", "point")),
    (
        "SubjectPublicKeyInfo::from_der",
        Through("AnyPublicKey::from_spki_der"),
    ),
    ("AnyPublicKey::from_spki_der", Mark("keys", "default")),
    ("AnyPublicKey::from_spki_pem", Mark("keys", "default")),
    (
        "AnyPublicKey::from_spki_der_with_rsa_policy",
        Mark("keys", "rsa"),
    ),
    (
        "AnyPublicKey::from_spki_pem_with_rsa_policy",
        Mark("keys", "rsa"),
    ),
    (
        "RsaPublicKey::from_pkcs1_der",
        Mark("keys", "pkcs1 default"),
    ),
    (
        "RsaPublicKey::from_pkcs1_pem",
        Mark("keys", "pkcs1 default"),
    ),
    (
        "RsaPublicKey::from_pkcs1_der_with_policy",
        Mark("keys", "pkcs1"),
    ),
    (
        "RsaPublicKey::from_pkcs1_pem_with_policy",
        Mark("keys", "pkcs1"),
    ),
    ("PublicKey::from_spki_der", Mark("keys", "mldsa")),
    ("CtLog::from_spki_der", Mark("keys", "log")),
    // Private keys.
    ("AnyPrivateKey::from_pkcs8_der", Mark("private_keys", "ec")),
    ("AnyPrivateKey::from_pem", Mark("private_keys", "ec")),
    (
        "EcdsaPrivateKey::from_pkcs8_der",
        Mark("private_keys", "ec"),
    ),
    (
        "EcdsaPrivateKey::from_pkcs8_pem",
        Mark("private_keys", "ec"),
    ),
    (
        "EcdsaPrivateKey::from_sec1_der",
        Mark("private_keys", "sec1"),
    ),
    (
        "EcdsaPrivateKey::from_sec1_pem",
        Mark("private_keys", "sec1"),
    ),
    (
        "X25519PrivateKey::from_pkcs8_der",
        Mark("private_keys", "x25519"),
    ),
    (
        "X25519PrivateKey::from_pkcs8_pem",
        Mark("private_keys", "x25519"),
    ),
    ("PrivateKey::from_pkcs8_der", Mark("private_keys", "mldsa")),
    ("PrivateKey::from_pkcs8_pem", Mark("private_keys", "mldsa")),
    (
        "RsaPrivateKey::from_pkcs8_der",
        Mark("private_keys", "rsa default"),
    ),
    (
        "RsaPrivateKey::from_pkcs8_pem",
        Mark("private_keys", "rsa default"),
    ),
    (
        "RsaPrivateKey::from_pkcs8_der_with_policy",
        Mark("private_keys", "rsa"),
    ),
    (
        "RsaPrivateKey::from_pkcs8_pem_with_policy",
        Mark("private_keys", "rsa"),
    ),
    (
        "RsaPrivateKey::from_pkcs1_der",
        Mark("private_keys", "pkcs1 default"),
    ),
    (
        "RsaPrivateKey::from_pkcs1_pem",
        Mark("private_keys", "pkcs1 default"),
    ),
    (
        "RsaPrivateKey::from_pkcs1_der_with_policy",
        Mark("private_keys", "pkcs1"),
    ),
    (
        "RsaPrivateKey::from_pkcs1_pem_with_policy",
        Mark("private_keys", "pkcs1"),
    ),
    ("Ps256Signer::from_pkcs8_der", Mark("private_keys", "jose")),
    ("Ps256Signer::from_pem", Mark("private_keys", "jose")),
    // Private keys with a password.
    ("decrypt_with_limits", Mark("pbes2", "opened")),
    ("decrypt", Mark("pbes2", "default")),
    ("decrypt_pem_with_limits", Through("decrypt_pem")),
    ("decrypt_pem", Mark("pbes2", "default")),
    (
        "EcdsaPrivateKey::from_pkcs8_der_encrypted",
        Mark("pbes2", "ec"),
    ),
    (
        "RsaPrivateKey::from_pkcs8_der_encrypted",
        Mark("pbes2", "rsa default"),
    ),
    (
        "RsaPrivateKey::from_pkcs8_der_encrypted_with_policy",
        Mark("pbes2", "rsa"),
    ),
    // Certificates, and what is signed like one.
    (
        "Certificate::from_der_with_budget",
        Through("Certificate::from_der"),
    ),
    ("Certificate::from_der", Mark("x509", "read")),
    (
        "Certificate::from_pem_with_budget",
        Through("Certificate::from_pem"),
    ),
    ("Certificate::from_pem", Mark("x509", "read")),
    ("Certificate::parse_der", Mark("x509", "read")),
    ("Name::from_der", Mark("x509", "read")),
    ("reconstruct_precert_tbs", Mark("x509", "rebuilt")),
    ("RootCertStore::add_der", Mark("x509", "anchor")),
    ("RootCertStore::add_pem", Mark("x509", "anchor")),
    ("RootCertStore::add_all_pem", Mark("x509", "anchor")),
    (
        "CertificationRequest::from_der_with_budget",
        Through("CertificationRequest::from_der"),
    ),
    ("CertificationRequest::from_der", Mark("csr", "read")),
    (
        "CertificationRequest::from_pem_with_budget",
        Through("CertificationRequest::from_pem"),
    ),
    ("CertificationRequest::from_pem", Mark("csr", "read")),
    ("Certificate::issue_from_csr", Mark("csr", "issued")),
    (
        "CertificateRevocationList::from_der_with_budget",
        Through("CertificateRevocationList::from_der"),
    ),
    ("CertificateRevocationList::from_der", Mark("crl", "read")),
    (
        "CertificateRevocationList::from_pem_with_budget",
        Through("CertificateRevocationList::from_pem"),
    ),
    ("CertificateRevocationList::from_pem", Mark("crl", "read")),
    (
        "CrlStore::add_der_with_budget",
        Through("CrlStore::add_der"),
    ),
    ("CrlStore::add_der", Mark("crl", "stored")),
    (
        "CrlStore::add_all_pem_with_budget",
        Through("CrlStore::add_all_pem"),
    ),
    ("CrlStore::add_all_pem", Mark("crl", "stored")),
    (
        "CrlStore::add_pem_with_budget",
        Through("CrlStore::add_pem"),
    ),
    ("CrlStore::add_pem", Mark("crl", "stored")),
    (
        "OcspResponse::from_der_with_budget",
        Through("OcspResponse::from_der"),
    ),
    ("OcspResponse::from_der", Mark("ocsp", "read")),
    (
        "OcspResponse::from_pem_with_budget",
        Through("OcspResponse::from_pem"),
    ),
    ("OcspResponse::from_pem", Mark("ocsp", "read")),
    ("parse_sct_list", Mark("sct", "valid")),
    ("sct_list_from_extension", Mark("sct", "valid")),
];

/// Whether a function with this name, in a file with this path, makes something of an encoding.
/// The parts of the name are compared, not the letters: "header" is no DER.
fn is_reader(path: &str, name: &str) -> bool {
    let begins = ["from_", "parse", "decrypt", "add_", "sct_list_from"]
        .iter()
        .any(|verb| name.starts_with(verb));
    let encoded = |part| ["der", "pem", "sec1", "sct"].contains(&part);
    let envelope = path.contains("keys/pbes2") && name.starts_with("decrypt");
    begins && name.split('_').any(encoded) || envelope
}

/// The public functions in a source file, by `Type::name` or `name`, and whether each is a
/// reader. It goes by the layout that rustfmt gives. What is only there for tests is left out.
fn functions(path: &str, source: &str) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    // The indentation of the block that is passed over, and of the `impl` with its type.
    let mut skipped: Option<usize> = None;
    let mut owner: Option<(usize, &str)> = None;
    let mut only_tests = false;
    for line in source.lines() {
        let code = line.trim_start();
        let indent = line.len() - code.len();
        if code.is_empty() || code.starts_with("//") {
            continue;
        }
        if let Some(block) = skipped {
            if code.starts_with('}') && indent == block {
                skipped = None;
            }
            continue;
        }
        if code.starts_with("#[") {
            only_tests |= code.starts_with("#[cfg(test") || code.starts_with("#[cfg(all(test");
            continue;
        }
        if std::mem::take(&mut only_tests) {
            if code.ends_with('{') {
                skipped = Some(indent);
            }
            continue;
        }
        if code.starts_with('}') && owner.is_some_and(|(block, _)| block == indent) {
            owner = None;
        } else if code.starts_with("impl") {
            owner = Some((indent, implemented(code)));
        }
        let signature = ["pub fn ", "pub const fn "]
            .iter()
            .find_map(|start| code.strip_prefix(start));
        if let Some(signature) = signature {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            let name = signature.split(|c| !word(c)).next().unwrap_or_default();
            let key = match owner {
                Some((_, owner)) => format!("{owner}::{name}"),
                None => name.to_owned(),
            };
            found.push((key, is_reader(path, name)));
        }
    }
    found
}

/// The type that an `impl` is for, without its parameters.
fn implemented(code: &str) -> &str {
    let mut rest = code.trim_start_matches("impl");
    if rest.starts_with('<') {
        let mut depth = 0;
        let end = rest.find(|c| {
            depth += i32::from(c == '<') - i32::from(c == '>');
            depth == 0
        });
        rest = end.map_or("", |end| &rest[end + 1..]);
    }
    let of = rest.split(" for ").last().unwrap_or_default().trim_start();
    of.split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or_default()
}

fn sources(directory: &Path, each: &mut impl FnMut(&str, &str)) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, each);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            // Windows writes it another way.
            let name = path.to_str().unwrap().replace('\\', "/");
            each(&name, &fs::read_to_string(&path).unwrap());
        }
    }
}

/// What is wrong with the list of `readers`, given the public functions and the marks that
/// the seeds of the targets state.
fn faults(
    functions: &[(String, bool)],
    readers: &[(&str, Evidence)],
    stated: &BTreeSet<(&str, &str)>,
) -> Vec<String> {
    let mut faults = Vec::new();
    let entry = |name: &str| readers.iter().find(|entry| entry.0 == name);
    for (name, _) in functions.iter().filter(|function| function.1) {
        if entry(name).is_none() {
            faults.push(format!("{name} has no entry"));
        }
    }
    for (i, &(name, evidence)) in readers.iter().enumerate() {
        match functions
            .iter()
            .filter(|function| function.0 == name)
            .count()
        {
            0 => faults.push(format!("{name} is no public function")),
            1 => {}
            _ => faults.push(format!("{name} is not the only one with that name")),
        }
        if readers[..i].iter().any(|other| other.0 == name) {
            faults.push(format!("{name} is there twice"));
        }
        // Where there are more steps than entries they go in circles.
        let mut last = Some(evidence);
        for _ in readers {
            if let Some(Through(other)) = last {
                last = entry(other).map(|entry| entry.1);
            }
        }
        match last {
            Some(Mark(target, mark)) if stated.contains(&(target, mark)) => {}
            Some(Mark(target, mark)) => {
                faults.push(format!("{name}: no seed of {target} states {mark:?}"));
            }
            Some(Through(_)) | None => faults.push(format!("{name} does not end in a mark")),
        }
    }
    faults
}

#[test]
fn every_public_reader_is_reached() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut found = Vec::new();
    for package in ["straumr-crypto/src", "straumr-tls/src"] {
        sources(&root.join(package), &mut |path, source| {
            found.extend(functions(path, source));
        });
    }
    let targets = crate::targets();
    let mut stated = BTreeSet::new();
    for target in &targets {
        for seed in (target.seeds)() {
            stated.extend(seed.reaches().iter().map(|&mark| (target.name, mark)));
        }
    }
    let faults = faults(&found, READERS, &stated);
    assert!(faults.is_empty(), "{faults:#?}");
}

#[test]
fn a_reader_is_found_by_its_name() {
    let source = "
impl<'a, T: Into<Vec<u8>>> From<Thing<'a>> for Other<T> {
}
impl<'a> Thing<'a> {
    /// pub fn from_der(
    pub fn from_der(der: &'a [u8]) -> Self {
        if der.is_empty() {
        }
    }
    pub const fn from_header(header: &[u8]) -> Self {}
    #[cfg(test)]
    /// Not here.
    pub fn from_pem(
        pem: &str,
    ) -> Self {
    }
    pub(crate) fn from_sec1() {}
}
pub fn parse_sct_list() {}
mod inner {
    impl Trait for Deep {
        pub fn add_pem(&mut self) {}
    }
    pub fn sct_list() {}
}
#[cfg(test)]
mod tests {
    pub fn from_der() {}
}
pub fn decrypt() {}
";
    let named = |path| {
        functions(path, source)
            .into_iter()
            .map(|(name, reader)| format!("{name} {reader}"))
            .collect::<Vec<_>>()
    };
    let expected = |envelope| {
        [
            "Thing::from_der true".to_owned(),
            "Thing::from_header false".to_owned(),
            "parse_sct_list true".to_owned(),
            "Deep::add_pem true".to_owned(),
            "sct_list false".to_owned(),
            format!("decrypt {envelope}"),
        ]
    };
    assert_eq!(named("src/aead.rs"), expected(false));
    assert_eq!(named("src/keys/pbes2.rs"), expected(true));
}

#[test]
fn the_list_has_no_gaps() {
    let functions =
        [("A::from_der", true), ("b", false)].map(|(name, reader)| (name.into(), reader));
    let stated = BTreeSet::from([("t", "read")]);
    let check = |readers: &[(&str, Evidence)]| faults(&functions, readers, &stated);
    let good = ("A::from_der", Mark("t", "read"));
    assert_eq!(check(&[good, ("b", Through("A::from_der"))]), [""; 0]);
    assert_eq!(check(&[]), ["A::from_der has no entry"]);
    assert_eq!(check(&[good, good]), ["A::from_der is there twice"]);
    assert_eq!(
        check(&[good, ("c", Mark("t", "read"))]),
        ["c is no public function"]
    );
    assert_eq!(
        check(&[("A::from_der", Mark("t", "other"))]),
        ["A::from_der: no seed of t states \"other\""]
    );
    for circle in ["b", "nothing"] {
        assert_eq!(
            check(&[good, ("b", Through(circle))]),
            ["b does not end in a mark"]
        );
    }
}
