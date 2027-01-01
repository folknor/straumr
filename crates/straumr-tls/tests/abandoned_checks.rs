//! Certificate checks that hang after their handshakes were given up. The limit on them is
//! one for the whole process, so the test runs in a child.
#![cfg(feature = "tokio")]
use std::{
    error::Error as _,
    io,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use straumr_pki::CertificateRejection;
use straumr_test_support::process_events;
use straumr_test_support::{eventually_async, patience, watched};
use straumr_tls::model::{TlsRole, TlsVerifierLimit};
use straumr_tls::telemetry::Event;
use straumr_tls::{
    TlsStream, VerifierLimit,
    tls::{
        AlertDescription, CertificateVerifier, ClientAuth, ClientConfig, ClientPolicy, Connection,
        Error, Identity, PeerCertificates, ProtocolVersion, RootTrust, ServerConfig, ServerPolicy,
        VerifierError, VerifierUnavailable,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const LIMIT: usize = 64;

/// Lets nobody go until it is told to, and then as many as that.
#[derive(Default)]
struct Gate {
    state: Mutex<State>,
    changed: Condvar,
    /// Whom it lets go it refuses.
    refuses: bool,
}
#[derive(Default)]
struct State {
    entered: usize,
    left: usize,
    may_leave: usize,
}
impl Gate {
    fn entered(&self) -> usize {
        self.state.lock().unwrap().entered
    }
    fn release(&self, more: usize) {
        self.state.lock().unwrap().may_leave += more;
        self.changed.notify_all();
    }
}
impl CertificateVerifier for Gate {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test"
    )]
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        let mut state = self.state.lock().unwrap();
        state.entered += 1;
        while state.left == state.may_leave {
            state = self.changed.wait(state).unwrap();
        }
        state.left += 1;
        if self.refuses {
            return Err(AlertDescription::AccessDenied.into());
        }
        Ok(())
    }
    fn blocks(&self) -> bool {
        true
    }
}

/// Finds nothing wrong, and may say that it can block.
struct Anyone(bool);
impl CertificateVerifier for Anyone {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        Ok(())
    }
    fn blocks(&self) -> bool {
        self.0
    }
}

struct Ends {
    own: Identity,
    roots: straumr_pki::RootCertStore,
    version: ProtocolVersion,
}
impl Ends {
    fn client(&self, verifier: Arc<dyn CertificateVerifier>) -> Connection {
        let policy = ClientPolicy::public().versions(&[self.version]);
        let trust = RootTrust::new(self.roots.clone()).unwrap();
        let client = ClientConfig::builder(policy, trust.certificate_verifier(verifier))
            .server_name("localhost")
            .identity(self.own.clone());
        Connection::client(&client.build().unwrap()).unwrap()
    }
    fn server(&self, verifier: Arc<dyn CertificateVerifier>) -> Connection {
        let server = ServerConfig::builder(ServerPolicy::public(), self.own.clone()).client_auth(
            ClientAuth::new(
                self.roots.clone(),
                straumr_tls::tls::ClientAuthMode::Required,
            )
            .unwrap()
            .certificate_verifier(verifier),
        );
        Connection::server(&server.build().unwrap())
    }
    /// The client and the server, each with its verifier.
    async fn both(
        &self,
        client: Arc<dyn CertificateVerifier>,
        server: Arc<dyn CertificateVerifier>,
    ) -> [io::Result<()>; 2] {
        let (a, b) = duplex(1 << 16);
        let server = TlsStream::new_async(b, self.server(server));
        let server = tokio::spawn(async move {
            let mut stream = server.await?;
            // In TLS 1.3 the client can be done before the server has judged it.
            stream.write_all(b"!").await?;
            stream.shutdown().await
        });
        let client = async {
            let mut stream = TlsStream::new_async(a, self.client(client)).await?;
            stream.read_exact(&mut [0]).await.map(drop)
        };
        let both = async { [client.await, server.await.unwrap()] };
        straumr_test_support::woken_within(patience(), both)
            .await
            .expect("they wait for ever")
    }
    fn healthy() -> Arc<dyn CertificateVerifier> {
        Arc::new(Anyone(false))
    }
    /// Gives up as many handshakes as `at_once` whose checks have begun.
    async fn abandon(&self, gate: &Arc<Gate>, at_client: bool, at_once: usize) {
        let before = gate.entered();
        let hanging = || Arc::<Gate>::clone(gate) as Arc<dyn CertificateVerifier>;
        let tasks: Vec<_> = (0..at_once)
            .map(|_| {
                let (a, b) = duplex(1 << 16);
                let (own, peer) = if at_client {
                    (self.client(hanging()), self.server(Self::healthy()))
                } else {
                    (self.server(hanging()), self.client(Self::healthy()))
                };
                let own = tokio::spawn(TlsStream::new_async(a, own));
                (own, tokio::spawn(TlsStream::new_async(b, peer)))
            })
            .collect();
        while gate.entered() < before + at_once {
            tokio::task::yield_now().await;
        }
        for (own, peer) in tasks {
            own.abort();
            assert!(own.await.unwrap_err().is_cancelled());
            drop(peer.await.unwrap());
        }
    }
    /// A session that is complete needs nobody to verify anything, also if its driver has
    /// output left from before and reads meanwhile.
    async fn complete(&self, verifier: Arc<dyn CertificateVerifier>) {
        const LEFT: usize = 4000;
        let mut client = self.client(verifier);
        let mut server = self.server(Self::healthy());
        while !(client.is_handshake_complete() && server.is_handshake_complete()) {
            server.feed(&client.pop()).unwrap();
            client.feed(&server.pop()).unwrap();
        }
        assert!(client.verifier_blocks());
        client.send(&[7; LEFT]).unwrap();
        server.send(b"early").unwrap();
        // Not all that is left fits, and there is something to read.
        let (a, mut b) = duplex(1000);
        b.write_all(&server.pop()).await.unwrap();
        let peer = tokio::spawn(async move {
            let mut data = Vec::new();
            let mut part = [0; 1000];
            while data.len() < LEFT {
                let n = b.read(&mut part).await.unwrap();
                assert_ne!(n, 0, "the rest never came");
                server.feed(&part[..n]).unwrap();
                server.recv_into(&mut data);
            }
            assert_eq!(data, [7; LEFT]);
            b
        });
        let stream = TlsStream::new_async(a, client).await;
        let mut data = [0; 5];
        stream.unwrap().read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
        drop(peer.await.unwrap());
    }
}

/// The limit behind an error of a constructor.
fn refused(result: &io::Result<()>) -> Option<VerifierLimit> {
    match Error::of(result.as_ref().unwrap_err()) {
        Some(Error::VerifierUnavailable(why)) => source_of(why).downcast_ref().copied(),
        other => panic!("{other:?}"),
    }
}

fn source_of(why: &VerifierUnavailable) -> &(dyn std::error::Error + 'static) {
    why.source().unwrap()
}

fn told(result: &io::Result<()>) -> Option<AlertDescription> {
    Error::of(result.as_ref().unwrap_err()).and_then(Error::peer_alert)
}

/// Threads of ours, on the one system where that can be read.
fn threads() -> Option<straumr_test_support::LiveThreads> {
    straumr_test_support::live_threads(straumr_test_support::ThreadRole::TlsJob)
}

async fn refusing(ends: &Ends) -> bool {
    let [client, _] = ends.both(Arc::new(Anyone(true)), Ends::healthy()).await;
    client.is_err() && refused(&client) == Some(VerifierLimit::Abandoned)
}

/// Until there is room again.
async fn room(ends: &Ends) {
    eventually_async("room for a check", async || !refusing(ends).await).await;
}

async fn both_limits_hold(versions: [Ends; 2]) {
    let gate = Arc::new(Gate::default());
    let hanging = || Arc::<Gate>::clone(&gate) as Arc<dyn CertificateVerifier>;
    let blocking = || Arc::new(Anyone(true)) as Arc<dyn CertificateVerifier>;

    // Somebody tries again and again.
    for i in 0..LIMIT {
        versions[i % 2].abandon(&gate, i % 4 < 2, 1).await;
    }
    assert!(process_events::snapshot().is_empty(), "nobody was refused");
    let first_refusal = Instant::now();
    let threads_at_limit = threads();
    assert!(
        threads_at_limit
            .as_ref()
            .is_none_or(|n| n.initial().get() >= LIMIT)
    );
    let verifiers: [&dyn Fn() -> Arc<dyn CertificateVerifier>; 2] = [&hanging, &blocking];
    for verifier in verifiers.repeat(5) {
        for ends in &versions {
            let [client, server] = ends.both(verifier(), Ends::healthy()).await;
            assert_eq!(refused(&client), Some(VerifierLimit::Abandoned));
            assert_eq!(told(&server), Some(AlertDescription::InternalError));
            let [client, server] = ends.both(Ends::healthy(), verifier()).await;
            assert_eq!(refused(&server), Some(VerifierLimit::Abandoned));
            assert_eq!(told(&client), Some(AlertDescription::InternalError));
        }
    }
    assert_eq!(gate.entered(), LIMIT);
    // Fewer if some that were idle have ended.
    if let Some(before) = threads_at_limit {
        assert!((LIMIT..=before.initial().get()).contains(&before.current()));
    }
    // Whoever needs no thread is not concerned.
    for ends in &versions {
        for end in ends.both(Ends::healthy(), Ends::healthy()).await {
            end.unwrap();
        }
        ends.complete(blocking()).await;
    }

    // One comes back, and there is room for one.
    let [ends, _] = &versions;
    gate.release(1);
    room(ends).await;
    ends.abandon(&gate, true, 1).await;
    assert!(refusing(ends).await);
    gate.release(LIMIT);
    room(ends).await;

    // More than that may run while somebody waits, also if all hang and are given up
    // together. No other one begins then. The first ones may be on their way out still, so
    // these have a gate of their own.
    let gate = Arc::new(Gate::default());
    ends.abandon(&gate, true, 2 * LIMIT).await;
    let [client, _] = ends.both(Arc::<Gate>::clone(&gate), Ends::healthy()).await;
    assert_eq!(refused(&client), Some(VerifierLimit::Abandoned));
    assert_eq!(gate.entered(), 2 * LIMIT);
    gate.release(2 * LIMIT);
    room(ends).await;

    // An operator hears of it, and not each time.
    let warnings = process_events::take();
    let first = Event::TlsVerifierLimitReached {
        limit: TlsVerifierLimit::Abandoned,
        refused: 1,
        since: None,
    };
    assert_eq!(warnings[0], first);
    // Even if a slow run crosses a reporting interval, each additional
    // warning must have had a whole interval of its own.
    let quiet = Duration::from_secs(60);
    assert!(
        (warnings.len() - 1) as u128 <= first_refusal.elapsed().as_nanos() / quiet.as_nanos(),
        "{warnings:?}"
    );

    // The end of a judgement is told whenever it comes, also if its handshake is long over.
    let gate = Arc::new(Gate {
        refuses: true,
        ..Gate::default()
    });
    ends.abandon(&gate, true, 1).await;
    assert!(process_events::snapshot().is_empty());
    gate.release(1);
    // Its session has the last one, and is gone once there is no more to tell.
    while Arc::strong_count(&gate) > 1 {
        tokio::task::yield_now().await;
    }
    let told: Vec<Event> = process_events::take()
        .iter()
        .map(|e| e.get().unwrap())
        .collect();
    let refused = matches!(
        told[..],
        [Event::TlsPeerRefused {
            role: TlsRole::Client,
            cause: CertificateRejection::Verifier,
            alert: straumr_tls::tls::AlertDescription::AccessDenied,
            ..
        }]
    );
    assert!(refused, "{told:?}");
}

straumr_test_support::isolated_test!(
    abandoned_checks_have_a_limit,
    run_abandoned_checks_have_a_limit,
    // Longer than the guard inside, which says more.
    4 * patience()
);

fn run_abandoned_checks_have_a_limit() {
    let _capture = process_events::filtered(|event| {
        matches!(
            event.get::<Event>(),
            Some(Event::TlsVerifierLimitReached { .. } | Event::TlsPeerRefused { .. })
        )
    });
    watched(3 * patience(), || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (key, cert, _, roots) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
            straumr_crypto::ec::CurveId::P384,
        ));
        let own = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
        let versions = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3];
        runtime.block_on(both_limits_hold(versions.map(|version| Ends {
            own: own.clone(),
            roots: roots.clone(),
            version,
        })));
    });
}
