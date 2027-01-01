//! What a handshake calls of the application has no part in the read that drives it.
use super::*;
use alloc::collections::BTreeMap;
use std::sync::Mutex;
use straumr_base::{ambient, entropy::EntropyError};
use straumr_host::stream::{
    Bound, Operation, TransportTimeout, WritePolicy, put_off, read_past_loss, say_loss,
    waits_past_loss,
};

/// Everything that was asked for, and whether the call around it showed there.
#[derive(Default)]
pub(super) struct Seen(Mutex<BTreeMap<&'static str, bool>>);

impl Seen {
    /// Looks for the marks of the call around, as a socket of its own would, and leaves some.
    fn intrude(&self, what: &'static str) {
        let clock = HandClock::new();
        let until = TransportWaits::default().until(
            Way::Read,
            &Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off),
        );
        let shows = until.end() != Deadline::Never || waits_past_loss();
        *self.0.lock().unwrap().entry(what).or_default() |= shows;
        put_off();
        say_loss(|| ErrorKind::ConnectionReset.into());
    }

    /// Does `work` in a bounded read that is a part of a poll, which hears of nothing.
    pub(super) fn beside<T>(&self, work: impl FnOnce() -> T) -> T {
        let bound = Bound {
            cutoff: straumr_base::time::Cutoff::after(
                HandClock::new().handle(),
                Duration::from_secs(1),
            ),
            write: WritePolicy::FinalAttempt,
            transport: TransportTimeout::Keep,
        };
        let ((done, lost), deferred) = ambient::poll(|| {
            read_past_loss(|| Operation::default().within(Some(bound), work).unwrap())
        });
        assert!(lost.is_none() && !deferred, "{:?}", self.0.lock().unwrap());
        done
    }

    /// All of `expected` was asked for, and nothing else, and none of it saw the read.
    pub(super) fn saw_nothing(&self, expected: &[&'static str]) {
        let expected = expected.iter().map(|&what| (what, false)).collect();
        assert_eq!(*self.0.lock().unwrap(), expected);
    }
}

/// A part of the application, whose drop counts as well.
pub(super) struct Nosy(pub(super) Arc<Seen>, pub(super) &'static str);
impl Nosy {
    pub(super) fn asked(&self, what: &'static str) {
        self.0.intrude(what);
    }
}
impl fmt::Debug for Nosy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }
}
impl fmt::Display for Nosy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for Nosy {}
impl Drop for Nosy {
    fn drop(&mut self) {
        self.0.intrude(self.1);
    }
}

#[test]
fn a_pause_discarded_by_a_read_has_no_part_in_it() {
    use crate::stream::drive::{Port, Stop};
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    let seen = Arc::new(Seen::default());
    stream.get_mut().intruder = Some(Arc::clone(&seen));
    seen.beside(|| assert_eq!(stream.write(b"request").unwrap(), 7));
    seen.saw_nothing(&["write error"]);
    let seen = Arc::new(Seen::default());
    stream.get_mut().intruder = Some(Arc::clone(&seen));
    stream.get_mut().say(b"answer");
    let mut out = [0; 6];
    let result = seen.beside(|| stream.read_immediate(&mut out));
    assert!(matches!(result, Attempt::Done(Received::Data(_))));
    assert_eq!(&out, b"answer");
    seen.saw_nothing(&["write error"]);

    // Two pauses compete for one slot. Exercise both clearing the slot
    // and leaving a pause in it when the call ends.
    for clear in [true, false] {
        let seen = Arc::new(Seen::default());
        stream.get_mut().intruder = Some(Arc::clone(&seen));
        seen.beside(|| {
            let mut port = Blocking::default();
            let mut next = || {
                let Err(Stop::Later(pause)) = Blocking::default().write(stream.get_mut(), b"x")
                else {
                    panic!("there is no room");
                };
                pause
            };
            <Blocking as Port<Pipe>>::no_room(&mut port, next());
            <Blocking as Port<Pipe>>::no_room(&mut port, next());
            if clear {
                <Blocking as Port<Pipe>>::may_wait(&mut port);
            }
        });
        seen.saw_nothing(&["write error"]);
    }
}

#[test]
fn the_last_look_drops_the_read_error_apart() {
    for silence in [ErrorKind::WouldBlock, ErrorKind::ConnectionReset] {
        let mut stream = open(TLS13);
        hang_up(&mut stream);
        assert_eq!(stream.write(b"x").unwrap(), 1);
        let seen = Arc::new(Seen::default());
        stream.get_mut().silence = silence;
        stream.get_mut().intruder = Some(Arc::clone(&seen));
        let (result, deferred) = ambient::poll(|| stream.read_past_output(&mut [0]));
        assert_eq!(kind(result), ErrorKind::BrokenPipe);
        assert!(!deferred);
        seen.saw_nothing(&["read error"]);
    }
}

struct Signer(Nosy, LocalSigner);
impl HandshakeSigner for Signer {
    fn schemes(&self) -> Vec<SignatureScheme> {
        self.1.schemes()
    }
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, SignerFailure> {
        self.0.asked("start_sign");
        let signed = self.1.start_sign(scheme, message, entropy)?;
        let nosy = Nosy(Arc::clone(&self.0.0), "the end of an operation");
        Ok(Box::new(Signing(nosy, signed, false)))
    }
}
/// The signature is there when it is asked for the second time.
struct Signing(Nosy, Box<dyn SignOp>, bool);
impl SignOp for Signing {
    fn resume(&mut self) -> Result<SignProgress, SignerFailure> {
        self.0.asked("resume");
        if core::mem::replace(&mut self.2, true) {
            self.1.resume()
        } else {
            Ok(SignProgress::Pending)
        }
    }
    fn readiness(&self) -> Option<Readiness> {
        self.0.asked("readiness");
        None
    }
}

struct Sink(Nosy);
impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.asked("a line of the key log");
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.asked("a flush of the key log");
        Ok(())
    }
}

struct Verifier(Nosy);
impl CertificateVerifier for Verifier {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        self.0.asked("verify");
        Ok(())
    }
    fn blocks(&self) -> bool {
        self.0.asked("blocks");
        false
    }
}

struct Random(Nosy);
impl EntropySource for Random {
    fn try_fill(&self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0.asked("try_fill");
        straumr_base::entropy::OsRng.try_fill(out)
    }
}

#[test]
fn a_handshake_keeps_its_read_from_the_code_of_the_application() {
    let key = straumr_test_crypto::p384_key(b"apart");
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("localhost"),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["localhost"],
    )
    .unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let plain = Identity::new(chain.clone(), SigningKey::Ecdsa(key.clone())).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    for at_server in [true, false] {
        let seen = Arc::new(Seen::default());
        let nosy = |name| Nosy(Arc::clone(&seen), name);
        let signer = LocalSigner::new(SigningKey::Ecdsa(key.clone())).unwrap();
        let signer = Arc::new(Signer(nosy("the end of the signer"), signer));
        let own = Identity::with_signer(chain.clone(), signer).unwrap();
        let random = Arc::new(Random(nosy("the end of the randomness")));
        let verifier = Arc::new(Verifier(nosy("the end of the verifier")));
        let log = Arc::new(crate::tls::WriterKeyLog::new(Sink(nosy(
            "the end of the key log",
        ))));
        let (for_server, for_client) = if at_server {
            (own, plain.clone())
        } else {
            (plain.clone(), own)
        };
        let auth = ClientAuth::new(roots.clone(), crate::tls::ClientAuthMode::Required).unwrap();
        let mut server = ServerConfig::builder(ServerPolicy::public().tls13_only(), for_server)
            .client_auth(auth);
        let mut client = ClientConfig::builder(
            ClientPolicy::public().tls13_only(),
            Trust::roots(roots.clone()).unwrap(),
        )
        .server_name("localhost")
        .identity(for_client);
        if at_server {
            server = server
                .certificate_verifier(verifier)
                .rng(straumr_base::entropy::SharedEntropy::from_arc(random))
                .key_log(log);
        } else {
            client = client
                .certificate_verifier(verifier)
                .rng(straumr_base::entropy::SharedEntropy::from_arc(random))
                .key_log(log);
        }
        let (server, client) = (server.build().unwrap(), client.build().unwrap());
        // What the application did by itself is not asked about.
        seen.0.lock().unwrap().clear();
        seen.beside(|| {
            let (server, client) = (server, client);
            let near = Connection::server(&server);
            let far = Connection::client(&client).unwrap();
            let (own, peer) = if at_server { (near, far) } else { (far, near) };
            // The session has the last of everything.
            ambient::apart(|| drop((server, client)));
            let mut pipe = Pipe::new(peer);
            pipe.collect();
            let mut stream = TlsStream::new(pipe, own).unwrap();
            assert_eq!(stream.write(b"hello").unwrap(), 5);
            stream.flush().unwrap();
            assert_eq!(stream.get_mut().peer.recv(), b"hello");
            drop(stream);
        });
        seen.saw_nothing(&[
            "a flush of the key log",
            "a line of the key log",
            "blocks",
            "readiness",
            "resume",
            "start_sign",
            "the end of an operation",
            "the end of the key log",
            "the end of the randomness",
            "the end of the signer",
            "the end of the verifier",
            "try_fill",
            "verify",
        ]);
    }
}

/// The callback uses the transport, so its calls are within the read. What it owns is not.
#[test]
fn what_a_blocking_wait_owns_goes_apart() {
    for breaks in [false, true] {
        let seen = Arc::new(Seen::default());
        let owner = Nosy(Arc::clone(&seen), "the end of the callback");
        let (conn, mut pipe) = unsigned(Fault::Waits, true, false);
        pipe.broken = breaks;
        seen.beside(|| {
            let shaken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                TlsStream::new_awaiting(pipe, conn, move |_, _, _| {
                    let _owner = &owner;
                    Err(ErrorKind::TimedOut.into())
                })
                .is_ok()
            }));
            assert_eq!(shaken.ok(), (!breaks).then_some(false));
        });
        seen.saw_nothing(&["the end of the callback"]);
    }
}

/// The peer has ended the handshake, and nobody takes what the signer said beside that.
#[test]
fn an_answer_of_the_signer_that_nobody_takes_goes_apart() {
    let seen = Arc::new(Seen::default());
    seen.beside(|| {
        let mut news = Shaking::news(Some(1), Some(Nosy(Arc::clone(&seen), "the answer")));
        assert!(matches!(news.next(), Some(drive::News::Peer(1))));
        drop(news);
    });
    seen.saw_nothing(&["the answer"]);

    let mut news = Shaking::news(None::<()>, Some(2));
    assert!(matches!(news.next(), Some(drive::News::Signer(2))));
    assert!(news.next().is_none());
}
