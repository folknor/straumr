//! One wire format for generated and committed PKI descriptions.
use crate::common::Failure;
use serde::{Deserialize, Serialize};
use std::path::Path;
use straumr_pki::{ReferenceName, x509::Time};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Issuers {
    Accepted,
    Refused,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Verified,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "format", deny_unknown_fields)]
pub enum Manifest {
    #[serde(rename = "crl-v1")]
    Crl {
        verification_time: String,
        hostname: String,
        crl_entries: usize,
        entries_with_reason: usize,
        p256_issuers: Issuers,
    },
    #[serde(rename = "chain-v1")]
    Chain {
        verification_time: String,
        hostname: String,
        roots: usize,
        chain_certs: usize,
        crls: usize,
        fixture: String,
        expect: Expect,
        cert_signatures_per_verify: u32,
        crl_signatures_per_verify: u32,
        memo_hits_per_verify: u32,
    },
    #[serde(rename = "web-v2")]
    Web {
        kind: String,
        issuer_key: String,
        subject_key: String,
        verification_time: String,
        hostname: String,
        names_few: usize,
        names_many: usize,
    },
    #[serde(rename = "roots-v1")]
    Roots { roots: usize },
    #[serde(rename = "bundled-v1")]
    Bundled { roots: usize, sha256: String },
}

impl Manifest {
    pub fn read(path: &Path) -> Result<Self, Failure> {
        (|| {
            let bytes = crate::fixture::Fixture::Manifest.read(path)?;
            let manifest: Self =
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            manifest
                .validate()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(manifest)
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Fixture))
    }

    pub fn encode(&self) -> Result<String, Failure> {
        self.validate()?;
        let mut text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        text.push('\n');
        Ok(text)
    }

    fn validate(&self) -> Result<(), Failure> {
        let (hostname, time) = match self {
            Self::Crl {
                hostname,
                verification_time,
                crl_entries,
                entries_with_reason,
                ..
            } if *crl_entries > 0 && entries_with_reason <= crl_entries => {
                (hostname, verification_time)
            }
            Self::Chain {
                hostname,
                verification_time,
                roots,
                chain_certs,
                fixture,
                ..
            } if *roots > 0
                && *chain_certs > 0
                && !fixture.is_empty()
                && fixture
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                (hostname, verification_time)
            }
            Self::Web {
                hostname,
                verification_time,
                names_few,
                names_many,
                kind,
                issuer_key,
                subject_key,
            } if [kind, issuer_key, subject_key]
                .iter()
                .all(|s| !s.is_empty())
                && *names_few > 0
                && names_few < names_many =>
            {
                (hostname, verification_time)
            }
            Self::Roots { roots } if *roots > 0 => return Ok(()),
            Self::Bundled { roots, sha256 }
                if *roots > 0
                    && sha256.len() == 64
                    && sha256.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                return Ok(());
            }
            _ => return Err("invalid fixture declaration".into()),
        };
        reference(hostname)?;
        instant(time)?;
        Ok(())
    }
}

pub fn reference(host: &str) -> Result<ReferenceName, Failure> {
    ReferenceName::parse(host).map_err(|reason| reason.to_string().into())
}
pub fn instant(text: &str) -> Result<Time, Failure> {
    let bad = || crate::common::Class::Fixture.error(format!("invalid verification time {text:?}"));
    let bytes = text.as_bytes();
    let shape = bytes.len() == 20
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':')
        && bytes.get(19) == Some(&b'Z');
    if !shape
        || bytes
            .iter()
            .enumerate()
            .any(|(i, b)| !matches!(i, 4 | 7 | 10 | 13 | 16 | 19) && !b.is_ascii_digit())
    {
        return Err(bad());
    }
    let field = |range: std::ops::Range<usize>| -> Result<u8, Failure> {
        text.get(range).and_then(|s| s.parse().ok()).ok_or_else(bad)
    };
    let year: u64 = text
        .get(0..4)
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    Time::utc_checked(
        year,
        field(5..7)?,
        field(8..10)?,
        field(11..13)?,
        field(14..16)?,
        field(17..19)?,
    )
    .map_err(|_| bad())
}

#[test]
fn manifests_round_trip() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/pki");
    let mut count = 0;
    for entry in root.read_dir().unwrap() {
        let path = entry.unwrap().path().join("manifest.json");
        if path.try_exists().unwrap() {
            let manifest = Manifest::read(&path).unwrap();
            assert_eq!(
                manifest.encode().unwrap().as_bytes(),
                crate::fixture::Fixture::Manifest.read(&path).unwrap(),
                "{}",
                path.display()
            );
            count += 1;
        }
    }
    assert_eq!(count, 15);
    let scratch = straumr_test_support::Scratch::new("manifest");
    let path = scratch.path().join("manifest.json");
    for text in [
        r#""format":"roots-v1","roots":1"#,
        r#"{{"format":"roots-v1","roots":1}}"#,
        r#"{"format":"roots-v1" "roots":1}"#,
        r#"{"format":"roots-v1","roots":1,}"#,
        r#"{"format":"roots-v1","roots":1,"roots":2}"#,
        r#"{"format":"roots-v1","roots":1,"extra":"unknown"}"#,
        r#"{"format":"roots-v1","roots":0}"#,
        r#"{"format":"crl-v1","crl_entries":1,"entries_with_reason":0,"hostname":"localhost","verification_time":"2026-06-01T00:00:00Z"}"#,
    ] {
        std::fs::write(&path, text).unwrap();
        assert!(Manifest::read(&path).is_err(), "{text}");
    }
    std::fs::write(&path, r#"{"format":"roots-v1","r\u006fots":1}"#).unwrap();
    assert!(matches!(
        Manifest::read(&path),
        Ok(Manifest::Roots { roots: 1 })
    ));
    std::fs::write(&path, vec![b' '; 16385]).unwrap();
    assert!(crate::fixture::Fixture::Manifest.read(&path).is_err());
}

/// What the encrypted keys are encrypted with.
pub const PASSWORD: &str = "straumr-bench";

/// How many roots are compiled in, and the SHA-256 over all of them, each after
/// its length.
pub fn bundled_roots() -> (usize, String) {
    use straumr_crypto::hash::Digest as _;
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    let mut all = Vec::new();
    for der in roots {
        all.extend_from_slice(&(der.len() as u64).to_be_bytes());
        all.extend_from_slice(der);
    }
    let digest = straumr_crypto::hash::Sha256::digest(&all);
    (
        roots.len(),
        digest.iter().map(|byte| format!("{byte:02x}")).collect(),
    )
}
