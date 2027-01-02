//! Public, deterministic SSH test credentials. Never use on a real account.
//! One fresh fixture per capture or replay. Advance once per protocol packet,
//! including each identification, independently of transport fragmentation.
use crate::Recorder;
use std::{io, process::Command, sync::Arc, time::Duration};
use straumr_base::time::{Reading, UnixSecond};
use straumr_crypto::{ec::EcdsaPrivateKey, hash::Sha256};
use straumr_ssh::{
    settings::{LoginSigner, Scheme, SignError, SignOp, SignRequest},
    wire::Writer,
};
use straumr_test_crypto::{FixtureDrbg, drbg, p384_key};
use straumr_test_support::HandClock;
use straumr_test_wire::replay::{Inputs, Replay};

pub struct Fixture {
    pub entropy: FixtureDrbg<Sha256>,
    pub signer: Signer,
    pub clock: Arc<HandClock>,
}
pub struct Signer {
    key: EcdsaPrivateKey,
    identity: Vec<u8>,
}

pub fn inputs(case: &str) -> Inputs<'_> {
    Inputs {
        case,
        entropy: "HMAC-DRBG SHA256 seed=straumr-ssh-v1 nonce=wire",
        clock: "unix=1800000000 +1ms per completed identification or packet, either direction",
        signer: match case {
            "ssh.openssh.session256" => "straumr-ssh testdata rsa, PKCS1v15 SHA512",
            "ssh.go.aes128-gcm" => "password fixture",
            "ssh.go.aes256-gcm" => "none",
            "ssh.openssh.refusal" => "none, invalid-test-user password fixture",
            "ssh.encrypted_key" => "straumr-ssh testdata protected, P384",
            _ => "p384_key(straumr-ssh-v1) RFC6979 SHA384",
        },
    }
}
pub fn capture<'a>(
    case: &'a str,
    version: &str,
    peer: &Command,
) -> io::Result<(Fixture, Recorder<'a>)> {
    // Preserve the arguments but omit the local installation or checkout directory.
    let name = std::path::Path::new(peer.get_program())
        .file_name()
        .ok_or_else(|| io::Error::other("missing SSH peer name"))?;
    let public = Recorder::new(
        inputs(case),
        version,
        Command::new(name).args(peer.get_args()),
    )?;
    Ok((fixture(), public))
}
pub fn replay<'a>(case: &str, bytes: &'a [u8]) -> io::Result<(Fixture, Replay<'a>)> {
    Ok((fixture(), Replay::open(bytes, inputs(case))?))
}
pub fn fixture() -> Fixture {
    let seed = b"straumr-ssh-v1";
    let key = p384_key(seed);
    let mut w = Writer::new(140).unwrap();
    w.name("ecdsa-sha2-nistp384").unwrap();
    w.name("nistp384").unwrap();
    w.string(&key.public_key().to_sec1()).unwrap();
    Fixture {
        entropy: drbg(seed, b"wire"),
        clock: HandClock::dated(UnixSecond::new(1_800_000_000)),
        signer: Signer {
            key,
            identity: w.finish().to_vec(),
        },
    }
}
impl Fixture {
    pub fn now(&self) -> Reading {
        self.clock.time()
    }
    pub fn completed(&self) -> Reading {
        self.clock.advance(Duration::from_millis(1));
        self.now()
    }
}
impl Signer {
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }
}
impl LoginSigner for Signer {
    fn start_sign(&self, request: SignRequest<'_>) -> Result<SignOp, SignError> {
        if request.scheme != Scheme::P384 || request.identity != self.identity() {
            return Err(SignError::Refused);
        }
        let sig = self
            .key
            .sign_natural(request.message)
            .map_err(|_| SignError::Failed)?;
        let mut w = Writer::new(106).map_err(|_| SignError::Failed)?;
        for n in sig.components() {
            w.positive(&n).map_err(|_| SignError::Failed)?;
        }
        Ok(SignOp::new(std::future::ready(Ok(w.finish()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        task::{Context, Waker},
    };
    use straumr_base::time::Deadline;
    use straumr_crypto::{
        ec::{CurveId, EcdsaSignature},
        hash::Sha384,
        rng::RngCore,
    };
    use straumr_ssh::{
        identification::{GREETING, Identification},
        settings::{Server, SignProgress},
        wire::decode,
    };

    fn sample(f: &mut Fixture) -> Vec<u8> {
        let mut bytes = [0; 32];
        f.entropy.try_fill_bytes(&mut bytes).unwrap();
        let server = Server {
            host: "fixture".into(),
            port: 22.try_into().unwrap(),
        };
        let request = SignRequest {
            server: &server,
            host_key: b"fixture",
            identity: f.signer.identity(),
            scheme: Scheme::P384,
            message: &bytes,
        };
        let op = f.signer.start_sign(request).unwrap();
        let SignProgress::Ready(Ok(sig)) = op.resume(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("fixture signer")
        };
        let (r, s) = decode(&sig, |r| Ok((r.positive()?, r.positive()?))).unwrap();
        let signature = EcdsaSignature::from_components(CurveId::P384, r, s).unwrap();
        f.signer
            .key
            .public_key()
            .verify::<Sha384>(&bytes, &signature)
            .unwrap();
        sig.to_vec()
    }

    #[test]
    fn padding_draws_exactly_the_missing_bytes() {
        use straumr_ssh::wire::clear::{Length, encode};
        let mut first = fixture().entropy;
        let mut second = fixture().entropy;
        for n in (1..=32).chain([32768, 34990, 262135]) {
            let payload = vec![11; n];
            let packet = encode(&payload, &mut first).unwrap();
            let length = Length::parse(packet[..4].try_into().unwrap()).unwrap();
            assert_eq!(length.payload(&packet[4..]).unwrap(), payload);
            let mut padding = vec![0; usize::from(packet[4])];
            assert!((4..12).contains(&padding.len()));
            second.try_fill_bytes(&mut padding).unwrap();
            assert_eq!(&packet[n + 5..], padding);
        }
        assert!(encode(&[], &mut first).is_err());
        assert!(encode(&vec![0; 262136], &mut first).is_err());
    }

    #[test]
    fn deterministic_across_fragmentation() -> io::Result<()> {
        let (mut f, mut rec) = capture(
            "ssh.test",
            "fixture 1",
            Command::new("/checkout/install/fixture").arg("profile"),
        )?;
        rec.sent(GREETING)?;
        f.completed();
        rec.received(b"line\r\nSSH-2.0-peer\r\n")?;
        f.completed();
        let expected = sample(&mut f);
        let bytes = rec.finish()?;
        assert!(replay("different", &bytes).is_err());
        let (mut f, mut stream) = replay("ssh.test", &bytes)?;
        assert_eq!(stream.peer.argv, ["fixture", "profile"]);
        let end = Deadline::after(f.now(), Duration::from_millis(2));
        for byte in GREETING {
            stream.write_all(&[*byte])?;
        }
        assert_eq!(end.passed(f.completed()), Some(false));
        let mut id = Identification::default();
        while id.server().is_none() {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            id.feed(&byte)
                .map_err(|_| io::Error::other("invalid identification"))?;
        }
        assert_eq!(id.finish(), Ok(b"SSH-2.0-peer".to_vec()));
        assert_eq!(end.passed(f.completed()), Some(true));
        assert_eq!(sample(&mut f), expected);
        stream.finish()
    }
}
