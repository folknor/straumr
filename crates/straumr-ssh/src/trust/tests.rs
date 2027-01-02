use super::*;
use crate::wire::Writer;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

fn server(host: &str, port: u16) -> Server {
    Server {
        host: host.into(),
        port: port.try_into().unwrap(),
    }
}
fn line(hosts: &str, name: &str, blob: &[u8]) -> String {
    format!("{hosts}\t{name} {} comment\r\n", base64::encode(blob))
}
fn rsa(bits: usize, last: u8) -> Vec<u8> {
    let mut n = vec![0; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() = last;
    let mut w = Writer::new(600).unwrap();
    w.name("ssh-rsa").unwrap();
    w.positive(&[1, 0, 1]).unwrap();
    w.positive(&n).unwrap();
    w.finish().to_vec()
}
fn ed() -> Vec<u8> {
    let mut w = Writer::new(64).unwrap();
    w.name("ssh-ed25519").unwrap();
    w.string(&[1; 32]).unwrap();
    w.finish().to_vec()
}
fn certificate(plain: &[u8]) -> Vec<u8> {
    let mut w = Writer::new(2048).unwrap();
    let n = usize::try_from(u32::from_be_bytes(plain[..4].try_into().unwrap())).unwrap();
    let kind = str::from_utf8(&plain[4..4 + n]).unwrap();
    w.name(&format!("{kind}-cert-v01@openssh.com")).unwrap();
    w.string(b"nonce").unwrap();
    w.raw(&plain[4 + n..]).unwrap();
    w.uint64(111).unwrap();
    w.uint32(2).unwrap();
    w.string(b"id").unwrap();
    w.string(b"\0\0\0\x03abc").unwrap();
    w.uint64(0).unwrap();
    w.uint64(1).unwrap();
    for _ in 0..3 {
        w.string(b"").unwrap();
    }
    w.string(&ed()).unwrap();
    let mut sig = Writer::new(100).unwrap();
    sig.name("ssh-ed25519").unwrap();
    sig.string(&[1; 64]).unwrap();
    w.string(&sig.finish()).unwrap();
    w.finish().to_vec()
}
fn load(s: &str) -> HostTrust {
    HostStore::new()
        .import_known_hosts(s.as_bytes())
        .unwrap()
        .freeze()
        .unwrap()
}

#[test]
fn expired_certificate_revokes_subject_across_files_in_both_orders() {
    let a = rsa(3072, 1);
    let b = rsa(3072, 5);
    let cert = certificate(&a);
    let grant = line("*", "ssh-rsa", &a);
    let revoked = line("@revoked h", "ssh-rsa-cert-v01@openssh.com", &cert);
    let h = server("h", 22);
    for (one, two) in [(&grant, &revoked), (&revoked, &grant)] {
        let store = HostStore::new()
            .import_known_hosts(one.as_bytes())
            .unwrap()
            .import_known_hosts(two.as_bytes())
            .unwrap();
        let trust = store.freeze().unwrap();
        assert_eq!(trust.resolve(&h).err(), Some(TrustError::Revoked));
    }
    let trust = load(&format!("{grant}{revoked}{}", line("h", "ssh-rsa", &b)));
    let choices = trust.resolve(&h).unwrap();
    assert_eq!(
        choices.schemes().collect::<Vec<_>>(),
        [Scheme::RsaSha512, Scheme::RsaSha256]
    );
    for scheme in choices.schemes() {
        assert_eq!(
            choices.source(scheme, &PublicKey::parse(&a).unwrap()),
            Err(TrustError::Revoked)
        );
        assert_eq!(
            choices.source(scheme, &PublicKey::parse(&b).unwrap()),
            Ok(Source::File { import: 1, line: 3 })
        );
    }
    assert!(PublicKey::parse(&cert).is_err());
    for n in 0..cert.len() {
        assert!(key::parse(&cert[..n], key::Purpose::Strict).is_err(), "{n}");
    }
    let mut trailer = cert;
    trailer.push(0);
    assert!(key::parse(&trailer, key::Purpose::Strict).is_err());
}

#[test]
fn unsupported_is_reported_and_grants_nothing() {
    let entries = [
        line("h", "ssh-ed25519", &ed()),
        line("h", "ssh-rsa", &rsa(3071, 1)),
        line("@cert-authority h", "ssh-rsa", &rsa(3072, 1)),
        line(
            "h",
            "ssh-rsa-cert-v01@openssh.com",
            &certificate(&rsa(3072, 1)),
        ),
        line("@revoked h", "ssh-ed25519", &ed()),
    ];
    let store = HostStore::new()
        .import_known_hosts(entries.concat().as_bytes())
        .unwrap();
    use Disposition::*;
    assert_eq!(
        store.records().map(|e| e.disposition).collect::<Vec<_>>(),
        [Unsupported, Unsupported, Authority, Certificate, Revocation]
    );
    let trust = store.freeze().unwrap();
    assert_eq!(
        trust.resolve(&server("h", 22)).err(),
        Some(TrustError::Unsupported)
    );
    assert_eq!(
        trust.resolve(&server("other", 22)).err(),
        Some(TrustError::Unknown)
    );
}

#[test]
fn scoped_names_hashes_and_ports() {
    let key = rsa(3072, 1);
    // Independent HMAC-SHA1 answers for host.example and [2001:db8::1]:2200.
    let text = [
        "*.example,!bad.example",
        "[h?st.example]:2222",
        "[2001:0DB8::1]:2200",
        "[a]:22",
        "@revoked |1|AAECAwQFBgcICQoLDA0ODxAREhM=|IZ1zV0swCfFUvwvqRtiJbYJ0/LA=",
        "@revoked |1|AAECAwQFBgcICQoLDA0ODxAREhM=|4QJMUrzin0WV1wB+mGHHZbafc7w=",
    ]
    .map(|s| line(s, "ssh-rsa", &key))
    .concat();
    let trust = load(&text);
    for (name, port, expected) in [
        ("HOST.Example", 22, Some(TrustError::Revoked)),
        ("GOOD.example", 22, None),
        ("bad.example", 22, Some(TrustError::Unknown)),
        ("host.example", 2222, None),
        ("host.example", 23, Some(TrustError::Unknown)),
        ("[2001:db8:0::1]", 2200, Some(TrustError::Revoked)),
        ("a", 22, None),
    ] {
        assert_eq!(trust.resolve(&server(name, port)).err(), expected, "{name}");
    }
}

#[test]
fn invalid_file_never_returns_a_store() {
    let mut tail = ed();
    tail.push(1);
    for bad in [
        line("h", "ssh-ed25519", &tail),
        line("h", "ssh-rsa", &ed()),
        line("@revoked |2|a|b", "ssh-ed25519", &ed()),
        line("@revoked *,|1|a|b", "ssh-ed25519", &ed()),
        line("@revoked h", "ssh-rsa-cert-v01@openssh.com", &rsa(3072, 1)),
        line("@unknown h", "ssh-ed25519", &ed()),
        "h ssh-rsa !!!".into(),
        "@revoked".into(),
        " ".repeat(limits::HOST_LINE + 1),
    ] {
        let text = format!("# hi\n\t\r\n{}{bad}", line("*", "ssh-rsa", &rsa(3072, 1)));
        assert_eq!(
            HostStore::new()
                .import_known_hosts(text.as_bytes())
                .err()
                .unwrap()
                .line,
            4
        );
    }
}

#[test]
fn p384_point_identity_and_exact_pins() {
    let q = EcdsaPrivateKey::from_bytes(CurveId::P384, &[1; 48])
        .unwrap()
        .public_key()
        .to_sec1();
    let blob = |point: &[u8]| {
        let mut w = Writer::new(140).unwrap();
        w.name("ecdsa-sha2-nistp384").unwrap();
        w.name("nistp384").unwrap();
        w.string(point).unwrap();
        w.finish().to_vec()
    };
    assert!(PublicKey::parse(&blob(&[4; 97])).is_err());
    let key = PublicKey::parse(&blob(&q)).unwrap();
    let mut short = q[..49].to_vec();
    short[0] = 2 + (q[96] & 1);
    let compressed = PublicKey::parse(&blob(&short)).unwrap();
    assert_eq!(key.blob(), compressed.blob());
    let cert = certificate(&blob(&short));
    let trust = load(
        &[
            line("*", key.name(), key.blob()),
            line(
                "@revoked *",
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                &cert,
            ),
        ]
        .concat(),
    );
    assert_eq!(
        trust.resolve(&server("a", 22)).err(),
        Some(TrustError::Revoked)
    );
    let mut hosts = HostStore::new();
    hosts
        .pin(Scope::exact(&server("A", 22)).unwrap(), key.clone())
        .unwrap();
    hosts
        .pin(Scope::any(), PublicKey::parse(&rsa(3072, 1)).unwrap())
        .unwrap();
    let trust = hosts.freeze().unwrap();
    let c = trust.resolve(&server("a", 22)).unwrap();
    assert_eq!(c.schemes().next(), Some(Scheme::P384));
    assert_eq!(c.source(Scheme::RsaSha512, &key), Err(TrustError::Mismatch));
    assert_eq!(c.source(Scheme::P384, &compressed), Ok(Source::Direct(1)));
    let mut hosts = HostStore::new();
    hosts.pin(Scope::any(), key).unwrap();
    hosts.revoke(Scope::any(), compressed).unwrap();
    assert_eq!(
        hosts.freeze().unwrap().resolve(&server("a", 22)).err(),
        Some(TrustError::Revoked)
    );
}

#[test]
fn default_port_wildcard_stays_on_port_22() {
    let trust = load(&line("[*]:22", "ssh-rsa", &rsa(3072, 1)));
    assert!(trust.resolve(&server("a", 22)).is_ok());
    assert_eq!(
        trust.resolve(&server("a", 2222)).err(),
        Some(TrustError::Unknown)
    );
}

fn unsupported_blob(kind: &str) -> Vec<u8> {
    let mut w = Writer::new(4096).unwrap();
    w.name(kind).unwrap();
    match kind {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => w.string(&[1; 32]).unwrap(),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let point = EcdsaPrivateKey::from_bytes(CurveId::P256, &[1; 32])
                .unwrap()
                .public_key()
                .to_sec1();
            w.name("nistp256").unwrap();
            w.string(&point).unwrap();
        }
        "ssh-dss" => {
            for n in [23, 11, 2, 4] {
                w.positive(&[n]).unwrap();
            }
        }
        "ssh-mldsa44-ed25519" => w.string(&[1; 1344]).unwrap(),
        "ssh-mldsa87-p384" => {
            let point = EcdsaPrivateKey::from_bytes(CurveId::P384, &[1; 48])
                .unwrap()
                .public_key()
                .to_sec1();
            let mut body = Writer::new(2800).unwrap();
            body.raw(&[1; 2592]).unwrap();
            body.string(&point).unwrap();
            w.string(&body.finish()).unwrap();
        }
        "future@example.org" => w.raw(b"opaque\xff").unwrap(),
        _ => panic!("missing fixture for {kind}"),
    }
    if kind.starts_with("sk-") {
        w.string(b"ssh:").unwrap();
    }
    w.finish().to_vec()
}

fn check_unsupported(kind: &str, blob: &[u8], revocable: bool) {
    let pin = line("other", "ssh-rsa", &rsa(3072, 1));
    for (host, expected) in [
        ("h", Disposition::Unsupported),
        ("@revoked h", Disposition::Revocation),
    ] {
        let text = format!("# header\n{}{pin}", line(host, kind, blob));
        let result = HostStore::new().import_known_hosts(text.as_bytes());
        if expected == Disposition::Revocation && !revocable {
            assert_eq!(
                result.err(),
                Some(ImportError {
                    line: 2,
                    reason: TrustError::Key
                }),
                "{kind}"
            );
            continue;
        }
        let store = result.unwrap();
        let records = store.records().collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].kind, kind);
        assert_eq!(records[0].disposition, expected, "{kind}");
        assert_eq!(records[0].source, Source::File { import: 1, line: 2 });
        assert_eq!(records[1].disposition, Disposition::Pin);
        let trust = store.freeze().unwrap();
        assert_eq!(
            trust.resolve(&server("h", 22)).err(),
            Some(TrustError::Unsupported),
            "{kind}"
        );
        assert!(trust.resolve(&server("other", 22)).is_ok());
    }
    assert!(PublicKey::parse(blob).is_err());
}

#[test]
fn known_unsupported_plain_and_revoked_keys() {
    for kind in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-dss",
        "ssh-mldsa44-ed25519",
    ] {
        let mut blob = unsupported_blob(kind);
        check_unsupported(kind, &blob, true);
        blob.push(0);
        for host in ["h", "@revoked h"] {
            assert!(
                HostStore::new()
                    .import_known_hosts(line(host, kind, &blob).as_bytes())
                    .is_err(),
                "{kind}"
            );
        }
    }
}

#[test]
fn unimplemented_composite_plain_and_revoked() {
    let kind = "ssh-mldsa87-p384";
    let mut blob = unsupported_blob(kind);
    check_unsupported(kind, &blob, true);
    blob.truncate(4 + kind.len());
    check_unsupported(kind, &blob, false);
}

#[test]
fn unknown_plain_and_revoked_keys() {
    let kind = "future@example.org";
    let blob = unsupported_blob(kind);
    check_unsupported(kind, &blob, false);
    for bad in [
        line("h", "different@example.org", &blob),
        line("h", kind, &[0, 0, 0, 5, 1]),
        format!("h {kind} !!!"),
    ] {
        assert!(HostStore::new().import_known_hosts(bad.as_bytes()).is_err());
    }
}

#[test]
fn import_limits_count_across_files() {
    for extra in 0..=2 {
        let allowed = extra <= 1;
        let check = |text: &[u8]| {
            assert_eq!(HostStore::new().import_known_hosts(text).is_ok(), allowed);
        };
        check(&vec![b' '; limits::HOST_LINE - 1 + extra]);
        check(&vec![b'\n'; limits::HOST_LINES - 1 + extra]);
        let block = [b' '; 1023];
        let mut file = [block.as_slice(), b"\n"]
            .concat()
            .repeat(limits::HOST_FILE / 1024);
        file.pop();
        let store = HostStore::new().import_known_hosts(&file).unwrap();
        assert_eq!(
            store.import_known_hosts(&[b' '; 2][..extra]).is_ok(),
            allowed
        );
        let name = "a".repeat(limits::HOST_NAME - 1 + extra);
        assert_eq!(Scope::exact(&server(&name, 22)).is_ok(), allowed);
        let pattern = "*".repeat(limits::HOST_TOKEN - 1 + extra);
        check(line(&pattern, "ssh-ed25519", &ed()).as_bytes());
        let mut blob = b"\0\0\0\x06opaque".to_vec();
        blob.resize(limits::HOST_BLOB - 1 + extra, 0);
        check(line("h", "opaque", &blob).as_bytes());
        let first = line(&format!("{}a", "a,".repeat(32767)), "ssh-ed25519", &ed());
        let second = line(
            &format!("{}a", "b,".repeat(32766 + extra)),
            "ssh-ed25519",
            &ed(),
        );
        let store = HostStore::new()
            .import_known_hosts(first.as_bytes())
            .unwrap();
        assert_eq!(store.import_known_hosts(second.as_bytes()).is_ok(), allowed);
    }
}

#[test]
fn hashed_and_plain_entries_share_one_pattern_limit() {
    let hashed = line(
        "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|IZ1zV0swCfFUvwvqRtiJbYJ0/LA=",
        "ssh-ed25519",
        &ed(),
    );
    let plain = line("a,b", "ssh-ed25519", &ed());
    for (first, last) in [(&hashed, &plain), (&plain, &hashed)] {
        let mut store = HostStore::new();
        store.patterns = limits::HOST_PATTERNS - 3;
        let store = store
            .import_known_hosts(first.as_bytes())
            .unwrap()
            .import_known_hosts(last.as_bytes())
            .unwrap();
        assert_eq!(
            store.import_known_hosts(first.as_bytes()).err(),
            Some(ImportError {
                line: 1,
                reason: TrustError::Limit
            })
        );
    }
}
