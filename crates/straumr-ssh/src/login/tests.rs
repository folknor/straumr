use super::*;
use crate::{key_file, settings::Password};
use std::{
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Waker,
};

const EC: &[u8] = include_bytes!("../../testdata/p384");
const RSA: &[u8] = include_bytes!("../../testdata/rsa");
const BANNER: &[u8] = b"5\0\0\0\x02\x1b!\0\0\0\x02en";
const CHANGE: &[u8] = b"<\0\0\0\x01?\0\0\0\0";
const EXT: &[u8] = b"\x07\0\0\0\x01\0\0\0\x01x\0\0\0\x02\0\xff";
const UPDATED: &[u8] = b"\x07\0\0\0\x01\0\0\0\x0fserver-sig-algs\0\0\0\x0crsa-sha2-256";

fn local(file: &[u8]) -> Identity {
    Identity::local(key_file::decode(file, None).unwrap()).unwrap()
}
fn password() -> Credential<Identity> {
    Credential::Password(Password(Zeroizing::new("påss\n".to_owned())))
}
fn dest(algs: Option<&str>) -> Destination {
    use std::sync::OnceLock;
    static HOST: OnceLock<PublicKey> = OnceLock::new();
    Destination {
        server: Server {
            host: "example.org".to_owned(),
            port: NonZeroU16::new(2222).unwrap(),
        },
        host: HOST.get_or_init(|| local(EC).key).clone(),
        session: [42; 32],
        algorithms: algs.map(str::to_owned),
    }
}
fn machine(plan: Vec<Credential<Identity>>, algs: Option<&str>) -> Machine {
    Machine::start(Login::new("ø".to_owned(), plan).unwrap(), dest(algs))
}
fn advance(m: &mut Machine) -> Result<()> {
    m.advance(&mut Context::from_waker(Waker::noop()))
}
fn send(m: &mut Machine) -> Zeroizing<Vec<u8>> {
    advance(m).unwrap();
    let bytes = m.take_payload().unwrap();
    assert!(m.take_payload().is_none());
    m.sent().unwrap();
    bytes
}
fn fail(m: &mut Machine, list: &str, partial: bool) -> Result<()> {
    let mut w = Writer::new(256)?;
    w.byte(51)?;
    w.names(list)?;
    w.boolean(partial)?;
    assert!(matches!(
        m.input(&w.finish(), m.read_mark())?,
        Event::Continue
    ));
    Ok(())
}

#[test]
fn password_and_none_exact_bytes_and_change() {
    let mut m = machine(vec![Credential::NoCredentials, password()], None);
    assert_eq!(
        &**send(&mut m),
        b"2\0\0\0\x02\xc3\xb8\0\0\0\x0essh-connection\0\0\0\x04none"
    );
    fail(&mut m, "password", false).unwrap();
    assert_eq!(
        &**send(&mut m),
        b"2\0\0\0\x02\xc3\xb8\0\0\0\x0essh-connection\0\0\0\x08password\0\0\0\0\x06p\xc3\xa5ss\n"
    );
    assert!(matches!(
        m.input(CHANGE, m.read_mark()),
        Err(Error::PasswordChangeRequired)
    ));
    assert_eq!(advance(&mut m), Err(Error::Closed));
}

#[test]
fn delayed_read_and_failed_attempt_cannot_authorize_a_write() {
    for stage in 0..4 {
        let mut m = machine(vec![password(), password()], None);
        send(&mut m);
        let old = m.read_mark();
        fail(&mut m, "password", false).unwrap();
        if stage >= 1 {
            advance(&mut m).unwrap();
        }
        if stage >= 2 {
            m.take_payload().unwrap();
        }
        if stage >= 3 {
            m.sent().unwrap();
        }
        assert!(matches!(m.input(&[52], old), Err(Error::Unexpected)));
        assert_eq!(advance(&mut m), Err(Error::Closed));
    }
    let mut m = machine(vec![password()], None);
    advance(&mut m).unwrap();
    m.take_payload().unwrap();
    let early = m.read_mark();
    m.sent().unwrap();
    assert!(matches!(m.input(&[52], early), Err(Error::Unexpected)));
}

#[test]
fn extensions_replace_and_require_immediate_success() {
    for initial in [None, Some("old")] {
        for late in [None, Some(EXT), Some(UPDATED)] {
            let mut m = machine(vec![Credential::NoCredentials], initial);
            send(&mut m);
            let mark = m.read_mark();
            if let Some(bytes) = late {
                m.input(bytes, mark).unwrap();
                assert!(m.requires_success());
            }
            let Event::Authenticated { server_sig_algs } = m.input(&[52], mark).unwrap() else {
                panic!()
            };
            assert_eq!(
                server_sig_algs.as_deref(),
                match late {
                    None => initial,
                    Some(UPDATED) => Some("rsa-sha2-256"),
                    _ => None,
                }
            );
            assert!(matches!(m.input(&[52], mark), Err(Error::Closed)));
        }
    }
}

#[test]
fn all_numbers_in_every_receive_state() {
    for expect in [
        Expect::BannerOnly,
        Expect::Response(Method::NoCredentials),
        Expect::Response(Method::Password),
        Expect::Response(Method::PublicKey(Scheme::P384)),
        Expect::SuccessOnly,
    ] {
        for n in 0..=255 {
            let bytes = match n {
                7 => EXT,
                51 => b"3\0\0\0\0\0",
                53 => BANNER,
                60 => CHANGE,
                _ => &[n],
            };
            let allowed: &[u8] = match expect {
                Expect::BannerOnly => &[53],
                Expect::Response(Method::Password) => &[7, 51, 52, 53, 60],
                Expect::Response(_) => &[7, 51, 52, 53],
                Expect::SuccessOnly => &[52],
            };
            assert_eq!(decode(bytes, expect).is_ok(), allowed.contains(&n), "{n}");
            if allowed.contains(&n) {
                for len in 0..bytes.len() {
                    assert!(decode(&bytes[..len], expect).is_err());
                }
                assert!(decode(&[bytes, &[0]].concat(), expect).is_err());
            }
        }
    }
    for bad in [
        b"3\0\0\0\x04none\0".as_slice(),
        b"3\0\0\0\x02a,\0",
        b"5\0\0\0\x01\xff\0\0\0\0",
        b"3\0\0\0\0\x01",
    ] {
        assert!(decode(bad, Expect::Response(Method::NoCredentials)).is_err());
    }
}

#[test]
fn partial_success_survives_rejection_and_skips_completed_subject() {
    let mut m = machine(
        vec![
            Credential::PublicKey(local(EC)),
            Credential::PublicKey(local(EC)),
            password(),
            Credential::PublicKey(local(RSA)),
            password(),
        ],
        None,
    );
    send(&mut m);
    fail(&mut m, "publickey,password", true).unwrap();
    send(&mut m);
    fail(&mut m, "publickey", false).unwrap();
    send(&mut m);
    fail(&mut m, "password", true).unwrap();
    send(&mut m);
    let Error::Refused(r) = fail(&mut m, "keyboard-interactive,unknown", false).unwrap_err() else {
        panic!()
    };
    assert_eq!(
        r.completed,
        [
            Attempt {
                slot: 0,
                method: Method::PublicKey(Scheme::P384)
            },
            Attempt {
                slot: 3,
                method: Method::PublicKey(Scheme::RsaSha512)
            }
        ]
    );
    assert_eq!(
        r.last,
        Attempt {
            slot: 4,
            method: Method::Password
        }
    );
    assert_eq!(r.methods(), "keyboard-interactive,unknown");
    assert!(!format!("{r:?}").contains("unknown"));
}

#[test]
fn rsa_request_and_signature_names_follow_advertisement() {
    for (list, expected) in [
        (None, Scheme::RsaSha512),
        (Some("rsa-sha2-256,rsa-sha2-512"), Scheme::RsaSha512),
        (Some("ssh-rsa,rsa-sha2-256"), Scheme::RsaSha256),
    ] {
        let mut m = machine(vec![Credential::PublicKey(local(RSA))], list);
        let payload = send(&mut m);
        wire::decode(&payload, |r| {
            assert_eq!(r.byte()?, 50);
            assert_eq!(r.string()?, "ø".as_bytes());
            assert_eq!(r.name()?, "ssh-connection");
            assert_eq!(r.name()?, "publickey");
            assert_eq!(r.byte()?, 1);
            assert_eq!(r.name()?, expected.name());
            assert_eq!(PublicKey::parse(r.string()?)?.name(), "ssh-rsa");
            r.nested(|s| {
                assert_eq!(s.name()?, expected.name());
                assert_eq!(s.string()?.len(), 384);
                Ok(())
            })
        })
        .unwrap();
    }
    for list in ["", "ssh-rsa", "rsa-sha2-512x"] {
        let mut m = machine(vec![Credential::PublicKey(local(RSA))], Some(list));
        assert_eq!(advance(&mut m), Err(Error::NoCommonSignature));
    }
}

struct Device {
    calls: Arc<AtomicUsize>,
    wrong_message: bool,
}

impl Device {
    fn answer(&self, r: &SignRequest<'_>) -> Zeroizing<Vec<u8>> {
        assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 0);
        assert_eq!(r.server.host, "example.org");
        assert_eq!(r.server.port.get(), 2222);
        assert_eq!(r.host_key, dest(None).host.blob());
        assert_eq!(r.scheme, Scheme::P384);
        // Use the original outer blob of the OpenSSH fixture, independent
        // of the request writer and of the regenerated public key.
        let decoded = straumr_crypto::der::PemLabel::OpensshPrivateKey
            .decode_secret_document(str::from_utf8(EC).unwrap())
            .unwrap();
        let blob = &decoded[43..43 + 136];
        assert_eq!(r.identity, blob);
        let mut expected = b"\0\0\0 ".to_vec();
        expected.extend([42; 32]);
        expected.extend(b"2\0\0\0\x02\xc3\xb8\0\0\0\x0essh-connection\0\0\0\x09publickey\x01\0\0\0\x13ecdsa-sha2-nistp384\0\0\0\x88");
        expected.extend(blob);
        assert_eq!(r.message, expected);
        if self.wrong_message {
            expected[4] ^= 1;
        }
        let key_file::PrivateKey::P384(key) = key_file::decode(EC, None).unwrap() else {
            panic!()
        };
        let sig = key.sign_natural(&expected).unwrap();
        let mut w = Writer::new(106).unwrap();
        for n in sig.components() {
            w.positive(&n).unwrap();
        }
        w.finish()
    }
}

impl LoginSigner for Device {
    fn start_sign(&self, r: SignRequest<'_>) -> std::result::Result<SignOp, SignError> {
        let mut answer = Some(self.answer(&r));
        let calls = Arc::clone(&self.calls);
        Ok(SignOp::new(std::future::poll_fn(move |cx| {
            if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                straumr_base::time::repoll(cx.waker());
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(answer.take().unwrap()))
            }
        })))
    }
}
fn device(calls: &Arc<AtomicUsize>, wrong_message: bool) -> Credential<Identity> {
    Credential::PublicKey(
        Identity::external(
            local(EC).key,
            &[Scheme::P384],
            Box::new(Device {
                calls: Arc::clone(calls),
                wrong_message,
            }),
        )
        .unwrap(),
    )
}

#[test]
fn pending_is_one_attempt_and_the_answer_is_checked() {
    for wrong in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut m = machine(vec![device(&calls, wrong), password()], None);
        advance(&mut m).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(m.signing());
        assert!(m.take_payload().is_none());
        let Event::Banner(b) = m.input(BANNER, m.read_mark()).unwrap() else {
            panic!()
        };
        assert_eq!((b.message, b.language), ("\x1b!", "en"));
        if wrong {
            assert_eq!(advance(&mut m), Err(Error::InvalidSignature));
            assert_eq!(advance(&mut m), Err(Error::Closed));
        } else {
            advance(&mut m).unwrap();
            assert!(!m.signing());
            let payload = send(&mut m);
            assert_eq!(payload[0], 50);
            assert!(matches!(
                m.input(&[52], m.read_mark()),
                Ok(Event::Authenticated { .. })
            ));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert_eq!(Arc::strong_count(&calls), 1);
    }
}

#[test]
fn cancellation_and_early_success_drop_signer() {
    for cancel in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut m = machine(vec![device(&calls, false)], None);
        advance(&mut m).unwrap();
        assert_eq!(Arc::strong_count(&calls), 2);
        if cancel {
            drop(m);
        } else {
            assert!(matches!(
                m.input(&[52], m.read_mark()),
                Err(Error::Unexpected)
            ));
        }
        assert_eq!(Arc::strong_count(&calls), 1);
    }
}

#[test]
fn entire_request_must_fit_before_signing_or_queuing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = Login::new("u".repeat(MAX_PAYLOAD - 250), vec![device(&calls, false)]).unwrap();
    let mut m = Machine::start(plan, dest(None));
    assert_eq!(advance(&mut m), Err(Error::TooLong));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let mut m = machine(vec![password()], None);
    let overhead = send(&mut m).len() - "påss\n".len();
    for extra in 0..=1 {
        let secret = Password(Zeroizing::new("x".repeat(MAX_PAYLOAD - overhead + extra)));
        let mut m = machine(vec![Credential::Password(secret)], None);
        if extra == 0 {
            assert_eq!(send(&mut m).len(), MAX_PAYLOAD);
        } else {
            assert_eq!(advance(&mut m), Err(Error::TooLong));
        }
    }
}

#[test]
fn banner_budget_is_cumulative_even_when_ignored() {
    let mut m = machine(vec![password()], None);
    let mut w = Writer::new(limits::BANNER_BYTES).unwrap();
    w.byte(53).unwrap();
    w.string(&vec![b'a'; limits::BANNER_BYTES - 9 - BANNER.len()])
        .unwrap();
    w.string(b"").unwrap();
    m.input(&w.finish(), m.read_mark()).unwrap();
    send(&mut m);
    m.input(BANNER, m.read_mark()).unwrap();
    assert!(matches!(
        m.input(BANNER, m.read_mark()),
        Err(Error::BannerLimit)
    ));
}

struct FixedSigner(Option<SignError>);
impl LoginSigner for FixedSigner {
    fn start_sign(&self, _: SignRequest<'_>) -> std::result::Result<SignOp, SignError> {
        match self.0 {
            None => Ok(SignOp::new(std::future::pending())),
            Some(SignError::Refused) => Err(SignError::Refused),
            Some(SignError::Failed) => Ok(SignOp::new(std::future::ready(Err(SignError::Failed)))),
        }
    }
}
fn fixed(error: Option<SignError>) -> Credential<Identity> {
    Credential::PublicKey(
        Identity::external(
            dest(None).host,
            &[Scheme::P384],
            Box::new(FixedSigner(error)),
        )
        .unwrap(),
    )
}

#[test]
fn signer_failure_never_falls_back() {
    for (error, expected) in [
        (SignError::Refused, SignError::Refused),
        (SignError::Failed, SignError::Failed),
    ] {
        let mut m = machine(vec![fixed(Some(error)), password()], None);
        assert_eq!(advance(&mut m), Err(Error::Signer(expected)));
        assert!(m.take_payload().is_none());
        assert_eq!(advance(&mut m), Err(Error::Closed));
    }
}

#[test]
fn message_matrix_through_the_machine() {
    for n in 0..=255 {
        let payload = match n {
            7 => EXT,
            51 => b"3\0\0\0\x08password\0",
            53 => BANNER,
            60 => CHANGE,
            _ => &[n],
        };
        let mut choosing = machine(vec![password()], None);
        let mut selected = machine(vec![password(), password()], None);
        send(&mut selected);
        fail(&mut selected, "password", false).unwrap();
        let mut signing = machine(vec![fixed(None)], None);
        advance(&mut signing).unwrap();
        let mut ready = machine(vec![password()], None);
        advance(&mut ready).unwrap();
        let mut writing = machine(vec![password()], None);
        advance(&mut writing).unwrap();
        writing.take_payload().unwrap();
        for m in [
            &mut choosing,
            &mut selected,
            &mut signing,
            &mut ready,
            &mut writing,
        ] {
            let event = m.input(payload, m.read_mark());
            if n == 53 {
                assert!(matches!(event, Ok(Event::Banner(_))));
            } else {
                assert!(matches!(event, Err(Error::Unexpected)));
                assert_eq!(advance(m), Err(Error::Closed));
            }
        }
        let mut sent = machine(vec![password(), password()], None);
        send(&mut sent);
        let result = sent.input(payload, sent.read_mark());
        match n {
            7 | 51 => assert!(matches!(result, Ok(Event::Continue))),
            52 => assert!(matches!(result, Ok(Event::Authenticated { .. }))),
            53 => assert!(matches!(result, Ok(Event::Banner(_)))),
            60 => assert!(matches!(result, Err(Error::PasswordChangeRequired))),
            _ => assert!(matches!(result, Err(Error::Unexpected))),
        }
        let mut late = machine(vec![password()], None);
        send(&mut late);
        late.input(EXT, late.read_mark()).unwrap();
        assert_eq!(late.input(payload, late.read_mark()).is_ok(), n == 52);
        assert!(matches!(
            late.input(payload, late.read_mark()),
            Err(Error::Closed)
        ));
    }
}

#[test]
fn changing_lists_filter_credentials_and_preserve_last_partial() {
    let mut m = machine(vec![password(), fixed(None), password()], None);
    send(&mut m);
    fail(&mut m, "password", false).unwrap();
    send(&mut m);
    let Error::Refused(r) = fail(&mut m, "", true).unwrap_err() else {
        panic!()
    };
    assert_eq!(r.last.slot, 2);
    assert_eq!(r.completed, [r.last]);
    assert_eq!(r.methods(), "");
}

#[test]
fn application_prepares_utf8_and_change_is_terminal() {
    for text in ["é", "e\u{301}"] {
        let secret = Password(Zeroizing::new(text.to_owned()));
        let plan = Login::new(
            text.to_owned(),
            vec![Credential::Password(secret), password()],
        )
        .unwrap();
        let mut m = Machine::start(plan, dest(None));
        wire::decode(&send(&mut m), |r| {
            assert_eq!(r.byte()?, 50);
            assert_eq!(r.string()?, text.as_bytes());
            assert_eq!(r.name()?, "ssh-connection");
            assert_eq!(r.name()?, "password");
            assert_eq!(r.byte()?, 0);
            assert_eq!(r.string()?, text.as_bytes());
            Ok(())
        })
        .unwrap();
        let mut prompt = Writer::new(128).unwrap();
        prompt.byte(60).unwrap();
        prompt.string("Mot de passe expiré".as_bytes()).unwrap();
        prompt.string(b"fr-CA").unwrap();
        assert!(matches!(
            m.input(&prompt.finish(), m.read_mark()),
            Err(Error::PasswordChangeRequired)
        ));
        assert_eq!(advance(&mut m), Err(Error::Closed));
        assert!(m.take_payload().is_none());
    }
}

#[test]
fn banner_and_signature_boundaries() {
    for n in [
        limits::BANNER_BYTES - 1,
        limits::BANNER_BYTES,
        limits::BANNER_BYTES + 1,
    ] {
        let mut m = machine(vec![password()], None);
        send(&mut m);
        let mut banner = Writer::new(n).unwrap();
        banner.byte(53).unwrap();
        banner.string(&vec![b'x'; n - 9]).unwrap();
        banner.string(b"").unwrap();
        let banner = banner.finish();
        let result = m.input(&banner, m.read_mark());
        if n > limits::BANNER_BYTES {
            assert!(matches!(result, Err(Error::BannerLimit)));
        } else {
            assert!(matches!(result, Ok(Event::Banner(_))));
            assert!(matches!(
                m.input(&[52], m.read_mark()),
                Ok(Event::Authenticated { .. })
            ));
        }
    }
    // Include the largest possible P-384 signature, even for a pending device.
    let overhead = 1 + 12 + 14 + 9 + 1 + 8 + 19 + 136 + 12 + 19 + 106;
    for size in [MAX_PAYLOAD - 1, MAX_PAYLOAD, MAX_PAYLOAD + 1] {
        let plan = Login::new("u".repeat(size - overhead), vec![fixed(None)]).unwrap();
        let mut m = Machine::start(plan, dest(None));
        if size > MAX_PAYLOAD {
            assert_eq!(advance(&mut m), Err(Error::TooLong));
        } else {
            advance(&mut m).unwrap();
            assert!(m.signing());
        }
    }
}
