//! In-memory server for repository SFTP workloads. Only accepts complete
//! packets from our drivers. Its fixed private keys are public test data.
use super::*;
use crate::{
    settings::{Credential, Login, Settings},
    trust::{HostStore, Scope},
};
use straumr_base::entropy::OsRng;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

const EC: &str = "ecdsa-sha2-nistp384";
const ID: &[u8] = b"SSH-2.0-peer";
pub type Config = Settings<HostTrust, login::Identity>;

pub struct Peer {
    key: EcdsaPrivateKey,
    public: PublicKey,
    stage: usize,
    pub refuse_login: bool,
    prefix: Option<Sha256>,
    keys: Option<(Direction, Direction)>,
}

pub fn pair() -> (Peer, Config) {
    let key = EcdsaPrivateKey::from_bytes(CurveId::P384, &[3; 48]).unwrap();
    let mut w = Writer::new(150).unwrap();
    w.name(EC).unwrap();
    w.name("nistp384").unwrap();
    w.string(&key.public_key().to_sec1()).unwrap();
    let public = PublicKey::parse(&w.finish()).unwrap();
    let mut store = HostStore::new();
    let server = Server {
        host: "fixture.test".into(),
        port: 22.try_into().unwrap(),
    };
    store
        .pin(Scope::exact(&server).unwrap(), public.clone())
        .unwrap();
    (
        Peer {
            key,
            public,
            stage: 0,
            refuse_login: false,
            prefix: None,
            keys: None,
        },
        Settings {
            server,
            trust: store.freeze().unwrap(),
            login: Login::new("fixture".into(), vec![Credential::NoCredentials]).unwrap(),
        },
    )
}

impl Peer {
    pub fn seal(&mut self, body: &[u8]) -> Vec<u8> {
        self.keys
            .as_mut()
            .unwrap()
            .1
            .seal(body, &mut OsRng)
            .unwrap()
    }
    /// Advance through subsystem acceptance, then return decrypted messages.
    #[expect(
        clippy::unwrap_in_result,
        reason = "None denotes a handshake packet. A malformed fixture must fail the test."
    )]
    pub fn accept(&mut self, packet: &mut [u8], out: &mut Vec<u8>) -> Option<Vec<u8>> {
        self.stage += 1;
        if self.stage == 1 {
            assert_eq!(packet, b"SSH-2.0-straumr\r\n");
            out.extend_from_slice(ID);
            out.extend(b"\r\n");
            return None;
        }
        if self.stage <= 4 {
            let body = clear::Length::parse(packet[..4].try_into().unwrap())
                .unwrap()
                .payload(&packet[4..])
                .unwrap();
            match self.stage {
                2 => {
                    assert_eq!(body[0], 20);
                    let mut offer = Writer::new(1024).unwrap();
                    offer.byte(20).unwrap();
                    offer.raw(&[42; 16]).unwrap();
                    for list in [
                        "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
                        EC,
                        "aes256-gcm@openssh.com",
                        "aes128-gcm@openssh.com",
                        "hmac-sha2-256",
                        "hmac-sha2-256",
                        "none",
                        "none",
                        "",
                        "",
                    ] {
                        offer.names(list).unwrap();
                    }
                    offer.boolean(false).unwrap();
                    offer.uint32(0).unwrap();
                    let offer = offer.finish();
                    self.prefix = Some(
                        hybrid::transcript([identification::CLIENT, ID, body, &offer]).unwrap(),
                    );
                    out.extend(clear::encode(&offer, &mut OsRng).unwrap());
                }
                3 => {
                    assert_eq!(body[0], 30);
                    let (a, reply) = hybrid::respond(
                        self.prefix.take().expect("KEXINIT received"),
                        self.public.blob(),
                        &body[5..],
                    );
                    let mut sig = Writer::new(108).unwrap();
                    for n in self.key.sign_natural(&a.h).unwrap().components() {
                        sig.positive(&n).unwrap();
                    }
                    let mut blob = Writer::new(160).unwrap();
                    blob.name(EC).unwrap();
                    blob.string(&sig.finish()).unwrap();
                    let mut w = Writer::new(1600).unwrap();
                    w.byte(31).unwrap();
                    w.string(self.public.blob()).unwrap();
                    w.string(&reply).unwrap();
                    w.string(&blob.finish()).unwrap();
                    out.extend(clear::encode(&w.finish(), &mut OsRng).unwrap());
                    out.extend(clear::encode(&[21], &mut OsRng).unwrap());
                    self.keys = Some((
                        Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap(),
                        Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap(),
                    ));
                }
                _ => assert_eq!(body, [21]),
            }
            return None;
        }
        let body = self
            .keys
            .as_mut()
            .expect("keys installed")
            .0
            .open(packet)
            .unwrap();
        let response: &[u8] = match (self.stage, body[0]) {
            (5, 5) => b"\x06\0\0\0\x0cssh-userauth",
            (6, 50) => {
                assert!(body.ends_with(b"\0\0\0\x04none"));
                if self.refuse_login {
                    b"\x33\0\0\0\x09publickey\0"
                } else {
                    &[52]
                }
            }
            (7, 90) => b"\x5b\0\0\0\0\0\0\0\x09\0\x20\0\0\0\0\x80\0",
            (8, 98) => {
                assert!(body.ends_with(b"\0\0\0\x04sftp"));
                &[99, 0, 0, 0, 0]
            }
            (9.., _) => return Some(body.to_vec()),
            _ => panic!("unexpected SSH request"),
        };
        out.extend(self.seal(response));
        None
    }
}
