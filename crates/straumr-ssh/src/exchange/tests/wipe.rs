use super::*;
use crate::{
    key_file,
    settings::{
        Credential, Login, LoginSigner, Passphrase, Password, SignError, SignOp, SignRequest,
    },
};
use straumr_test_base::freed::{Freed, search};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

straumr_test_wait::isolated_test!(login_secrets_are_wiped_before_free, exercise);

const ANSWER: [u8; 32] = [0x5a; 32];
struct Device;
impl LoginSigner for Device {
    fn start_sign(&self, _: SignRequest<'_>) -> std::result::Result<SignOp, SignError> {
        Ok(SignOp::new(std::future::ready(Ok(Zeroizing::new(
            ANSWER.to_vec(),
        )))))
    }
}

fn exercise() {
    use std::task::{Context, Waker};
    let trust = trust(b"host");
    let mut rng = drbg(b"wipe", b"");
    let mut cx = Context::from_waker(Waker::noop());
    let accepted = || {
        let mut x = start(&trust);
        drain(&mut x);
        x.state = running(verified(), false);
        x.state.sender().unwrap().service = Service::Accepted;
        x
    };
    let password = "fixture password for the memory probe";
    let pass = b"SECRET-PASS";
    let protected = include_bytes!("../../../testdata/protected");
    let raw = straumr_crypto::der::PemLabel::OpensshPrivateKey
        .decode_secret_document(include_str!("../../../testdata/p384"))
        .unwrap();
    let markers = vec![
        password.as_bytes().to_vec(),
        pass.to_vec(),
        raw[337..369].to_vec(),
        ANSWER.to_vec(),
    ];
    let rsa = login::Identity::local(
        key_file::decode(include_bytes!("../../../testdata/rsa"), None).unwrap(),
    )
    .unwrap();
    let identity = login::Identity::external(
        rsa.public_key().clone(),
        &[Scheme::RsaSha512],
        Box::new(Device),
    )
    .unwrap();
    assert_eq!(
        search(markers, || {
            let pass = Passphrase(Zeroizing::new(pass.to_vec()));
            drop(key_file::decode(protected, Some(pass)).unwrap());
            let mut x = accepted();
            let credential = Credential::Password(Password(Zeroizing::new(password.to_owned())));
            x.login(Login::new("user".into(), vec![credential]).unwrap())
                .unwrap();
            x.poll_session(x.now, &mut cx, &mut rng).unwrap();
            assert!(!drain(&mut x).is_empty());
            let mut x = accepted();
            x.login(Login::new("user".into(), vec![Credential::PublicKey(identity)]).unwrap())
                .unwrap();
            assert_eq!(
                x.poll_session(x.now, &mut cx, &mut rng),
                Err(Error::Login(login::Error::InvalidSignature))
            );
        }),
        None
    );
}
