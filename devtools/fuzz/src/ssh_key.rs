//! Raw binary mutations reach certificate fields without passing through Base64.
use straumr_base::base64;
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    settings::Server,
    trust::{HostStore, PublicKey, Scope, TrustError},
};

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend(bytes);
}
const CERT: &str = "ssh-rsa-cert-v01@openssh.com";
pub(super) fn rsa(cert: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if cert {
        string(&mut out, CERT.as_bytes());
        string(&mut out, b"nonce");
    } else {
        string(&mut out, b"ssh-rsa");
    }
    string(&mut out, &[1, 0, 1]);
    let mut n = vec![0; 385];
    n[1] = 128;
    n[384] = 1;
    string(&mut out, &n);
    if cert {
        out.extend([0; 8]);
        out.extend(2u32.to_be_bytes());
        out.extend([0; 8 + 16 + 12]);
        let mut ca = Vec::new();
        string(&mut ca, b"ssh-ed25519");
        string(&mut ca, &[1; 32]);
        string(&mut out, &ca);
        let mut sig = Vec::new();
        string(&mut sig, b"ssh-ed25519");
        string(&mut sig, &[1; 64]);
        string(&mut out, &sig);
    }
    out
}
pub(super) fn host() -> Server {
    Server {
        host: "host.example".into(),
        port: 22.try_into().unwrap(),
    }
}
fn run(data: &[u8], marks: &mut Marks) {
    if let Ok(key) = PublicKey::parse(data) {
        marks.reached("plain");
        assert_eq!(PublicKey::parse(key.blob()).unwrap().blob(), key.blob());
    }
    let mut store = HostStore::new();
    let raw = rsa(false);
    store
        .pin(Scope::any(), PublicKey::parse(&raw).unwrap())
        .unwrap();
    let text = format!("@revoked * {CERT} {}", base64::encode(data));
    if let Ok(store) = store.import_known_hosts(text.as_bytes()) {
        assert!(PublicKey::parse(data).is_err());
        let trust = store.freeze().unwrap();
        let after_name = &data[4 + CERT.len()..];
        let nonce = u32::from_be_bytes(after_name[..4].try_into().unwrap());
        let fields = &after_name[4 + usize::try_from(nonce).unwrap()..];
        let revoked = matches!(trust.resolve(&host()), Err(TrustError::Revoked));
        assert_eq!(revoked, fields.starts_with(&raw[11..]));
        if revoked {
            marks.reached("subject revoked");
        }
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_key",
    run,
    words: &[b"ssh-rsa", CERT.as_bytes(), b"ssh-ed25519"],
    seeds: || {
        vec![
            Seed::new("plain", rsa(false), &["plain"]),
            Seed::new("certificate", rsa(true), &["subject revoked"]),
        ]
    },
    mutate: None,
}];
