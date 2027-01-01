use crate::tunnel::*;

#[test]
fn logins() {
    let origin = greeter();
    let origin = origin.address();
    for (scheme, login) in [("http", "Basic dTpw"), ("socks5h", "u\0p")] {
        let (addr, log) = proxy(Rules {
            login: Some(login.into()),
            ..Rules::default()
        });
        let with = |user: &str| through(&[&format!("{scheme}://{user}{addr}"), "direct"]);
        talk(&mut with("u:p@").connect_blocking(&at(origin)).unwrap());
        assert!(matches!(
            why(with("").connect_blocking(&at(origin))),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            )
        ));
        let wrong = with("u:wrong@");
        block_on(wrong.check(&at(origin))).unwrap();
        log.lock().unwrap().clear();
        // Together or in turn, a wrong password is sent once.
        let fresh = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| match why(wrong.connect_blocking(&at(origin))) {
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::AuthenticationRejected { remembered },
                    ) => {
                        fresh.fetch_add(usize::from(!remembered), SeqCst);
                    }
                    e => panic!("{e:?}"),
                });
            }
        });
        assert_eq!(log.lock().unwrap().len(), 1);
        // And whoever counts refusals counts one.
        assert_eq!(fresh.load(SeqCst), 1);
        let e = block_on(wrong.check(&at(origin))).unwrap_err();
        assert!(matches!(
            e.route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
            )
        ));
        assert!(matches!(e.route(), Some(RouteTaken::Proxy(p)) if p.port() == addr.port()));
        wrong.clone().clear_refusals();
        block_on(wrong.check(&at(origin))).unwrap();
        assert!(wrong.connect_blocking(&at(origin)).is_err());
        assert_eq!(log.lock().unwrap().len(), 2);
    }
}

#[test]
fn connect_password_verdict_matches_the_blocking_handshake() {
    let reply = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=proxy\r\nContent-Length: 0\r\n\r\n";
    let addr = serve(move |mut stream| {
        head_so_far(&mut stream);
        stream.write_all(reply).unwrap();
    });
    let addr = addr.address();
    let target = Target::parse("https://example.invalid/").unwrap();
    let address = format!("http://alice:secret@{addr}");
    let proxy = Proxy::parse(&address).unwrap();
    let connector = through(&[&address]);
    assert!(matches!(
        why(block_on(connector.connect(&target))),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false }
        )
    ));

    struct Script<'a>(&'a [u8]);
    impl Read for Script<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            Read::read(&mut self.0, out)
        }
    }
    impl Write for Script<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut handshake = straumr_proxy::Handshake::new(&proxy, &target).unwrap();
    assert!(matches!(
        straumr_proxy::drive(&mut Script(reply), &mut handshake),
        Err(straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false })
    ));
}

#[test]
fn half_a_reply_to_a_password_slows_the_next_attempt() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = std::sync::Arc::<_>::clone(&seen);
    let addr = serve(move |mut s| {
        head_so_far(&mut s);
        count.fetch_add(1, SeqCst);
        drop(s.write_all(b"H"));
    });
    let addr = addr.address();
    let clock = HandClock::new();
    let half = Duration::from_millis(500);
    let c = through_on(&clock, &[&format!("http://u:p@{addr}")])
        .with_timeout(straumr_base::time::Timeout::After(half));
    let target = Target::new("x", "o.x", 1).unwrap();
    assert!(matches!(
        why(c.connect_blocking(&target)),
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Closed)
    ));
    let mut attempt = Attempt::new(c.connect(&target));
    // For its turn with the password, and for the end of its own time.
    attempt.waits_after(|| {
        clock.waiting(straumr_test_support::Wait::One(Duration::from_secs(2)))
            && clock.waiting(straumr_test_support::Wait::One(half))
    });
    clock.advance(half);
    let e = why(attempt.end());
    let login = RouteStep::Login;
    assert!(
        matches!(e, Error::Timeout { step, .. } if step == login),
        "{e:?}"
    );
    assert_eq!(seen.load(SeqCst), 1);
}

/// Whoever is refused is not sent the password again, whatever limit of ours the
/// refusal met.
#[test]
fn a_refusal_counts_whatever_limit_it_meets() {
    let refusal = |length: usize| {
        format!(
            "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=p\r\nContent-Length: {length}\r\n\r\n"
        )
    };
    let all = 1 << 17;
    for (length, total, requests) in [
        // The last request, the last byte, and more to come than is read.
        (0, all, 1),
        (0, refusal(0).len(), 6),
        (all + 1, all, 6),
    ] {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let reply = refusal(length);
        let addr = serve(move |mut s| {
            head_so_far(&mut s);
            seen.fetch_add(1, SeqCst);
            drop(s.write_all(reply.as_bytes()));
        });
        let addr = addr.address();
        let limits = straumr_proxy::Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 1024,
            total_bytes: total,
            login_requests: requests,
        })
        .unwrap();
        let c = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
        for remembered in [false, true] {
            let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
            let expected = matches!(
                e,
                straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::AuthenticationRejected { remembered: r }) if r == remembered
            );
            assert!(expected, "{length} {e:?}");
        }
        assert_eq!(count.load(SeqCst), 1);
    }
}

/// The first message of NTLM is the same for everybody, so nothing that a proxy
/// says to it is about the password.
#[test]
fn a_login_is_judged_only_by_answers_to_a_proof() {
    use straumr_proxy::{LoginPolicy, Ntlm};
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let addr = serve(move |mut s| {
        seen.fetch_add(1, SeqCst);
        while !head_so_far(&mut s).is_empty() {
            drop(s.write_all(
                b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
            ));
        }
    });
    let addr = addr.address();
    let ntlm = Ntlm::new(LoginPolicy::new(["127.0.0.1"]).unwrap());
    let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(ntlm));
    for _ in 0..2 {
        let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
        let fresh = matches!(
            e,
            straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::ExchangeRejected)
        );
        assert!(fresh, "{e:?}");
    }
    assert_eq!(count.load(SeqCst), 2);
}

/// A provider that runs out of answers before it has proved anything leaves the
/// credentials unjudged as well.
#[test]
fn an_exchange_without_an_answer_refuses_only_what_was_sent() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, Proof};
    #[derive(Clone, Copy)]
    struct Mute(Proof);
    impl LoginProvider for Mute {
        fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            Some(
                straumr_proxy::LoginIdentity::configured(proxy)
                    .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT),
            )
        }

        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            Ok(Box::new(*self))
        }
    }
    impl Exchange for Mute {
        fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            Ok(straumr_proxy::LoginOutput {
                token: b"token".to_vec().into(),
                proof: self.0,
            })
        }
        fn respond(
            &mut self,
            _: &[u8],
        ) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            Err(LoginError::AuthenticationRejected)
        }
        fn finish(self: Box<Self>, _: &[u8]) -> std::result::Result<(), LoginError> {
            Ok(())
        }
    }
    let addr = serve(|mut s| {
        for challenge in ["NTLM", "NTLM dG9rZW4="] {
            head_so_far(&mut s);
            let reply = format!(
                "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
            );
            drop(s.write_all(reply.as_bytes()));
        }
    });
    let addr = addr.address();
    for (proof, kept) in [(Proof::None, false), (Proof::Partial, true)] {
        let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(Mute(proof)));
        for again in [false, true] {
            let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
            let expected = again && kept;
            assert!(
                if kept {
                    matches!(e, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::AuthenticationRejected { remembered }) if remembered == expected)
                } else {
                    matches!(
                        e,
                        straumr_proxy::RouteError::Handshake(
                            straumr_proxy::HandshakeError::ExchangeRejected
                        )
                    )
                },
                "{proof:?} {e:?}"
            );
        }
    }
}

/// Somebody else's login neither waits for the password's turn nor suffers from its
/// refusal. If the proxy wants the password after all, both hold.
#[test]
fn a_login_as_somebody_else_leaves_the_password_alone() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, Proof};
    struct Other;
    impl LoginProvider for Other {
        fn select(&self, _: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            Some(straumr_proxy::LoginIdentity::INDEPENDENT)
        }

        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            Ok(Box::new(Self))
        }
    }
    impl Exchange for Other {
        fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            Ok(straumr_proxy::LoginOutput {
                token: b"token".to_vec().into(),
                proof: Proof::Complete,
            })
        }
        fn respond(
            &mut self,
            _: &[u8],
        ) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            self.initial()
        }
        fn finish(self: Box<Self>, _: &[u8]) -> std::result::Result<(), LoginError> {
            Ok(())
        }
    }
    // Takes any token, and no password.
    let negotiates = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let offers = Arc::clone(&negotiates);
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        loop {
            let request = head_so_far(&mut s);
            if request.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            log.lock().unwrap().push(request);
            let reply = if text.contains("Negotiate dG9rZW4=") {
                "HTTP/1.1 200 OK\r\n\r\n".to_owned()
            } else {
                let scheme = if offers.load(SeqCst) {
                    "Negotiate"
                } else {
                    "Basic realm=p"
                };
                format!(
                    "HTTP/1.1 407 No\r\nProxy-Authenticate: {scheme}\r\nContent-Length: 0\r\n\r\n"
                )
            };
            drop(s.write_all(reply.as_bytes()));
        }
    });
    let addr = addr.address();
    let target = Target::new("x", "o.x", 1).unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]);
    let other = plain.clone().with_login(Arc::new(Other));
    negotiates.store(false, SeqCst);
    assert!(matches!(
        why(plain.connect_blocking(&target)),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false }
        )
    ));
    negotiates.store(true, SeqCst);
    block_on(other.check(&target)).unwrap();
    assert!(block_on(plain.check(&target)).is_err());
    drop(other.connect_blocking(&target).unwrap());
    negotiates.store(false, SeqCst);
    heads.lock().unwrap().clear();
    for c in [&other, &plain] {
        assert!(matches!(
            why(c.connect_blocking(&target)),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
            )
        ));
    }
    let heads = heads.lock().unwrap();
    assert!(
        heads
            .iter()
            .all(|h| !String::from_utf8_lossy(h).contains("Basic"))
    );
}

/// A proxy that asks for Digest is not sent Basic again, also if the login could
/// not go on.
#[test]
fn a_challenge_is_kept_when_the_login_ends_behind_it() {
    const CHALLENGE: &[u8] = b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 0\r\n\r\n";
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        log.lock().unwrap().push(head_so_far(&mut s));
        drop(s.write_all(CHALLENGE));
    });
    let addr = addr.address();
    // The last byte of the head is the last that is read.
    let limits = straumr_proxy::Limits::new(straumr_proxy::HandshakeBudget {
        head_bytes: 1024,
        total_bytes: CHALLENGE.len(),
        login_requests: 6,
    })
    .unwrap();
    let c = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
    let target = Target::new("x", "o.x", 1).unwrap();
    assert!(matches!(
        why(c.connect_blocking(&target)),
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Protocol(_))
    ));
    drop(c.connect_blocking(&target));
    let heads = heads.lock().unwrap();
    let sent: Vec<_> = heads.iter().map(|h| String::from_utf8_lossy(h)).collect();
    assert!(sent[0].contains("Proxy-Authorization: Basic "));
    assert!(sent[1].contains("Proxy-Authorization: Digest "));
}

/// A connection that begins without a login, since a provider wants the proxy, knows
/// what became of the Digest nonces before. A proxy that calls every nonce stale has
/// the password twice, however many connections that takes, and is never sent Basic.
#[test]
fn a_provider_does_not_make_the_nonces_forgotten() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme};
    struct Idle {
        own: bool,
    }
    impl LoginProvider for Idle {
        fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            Some(if self.own {
                straumr_proxy::LoginIdentity::configured(proxy)
                    .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT)
            } else {
                straumr_proxy::LoginIdentity::INDEPENDENT
            })
        }

        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("the proxy offers no scheme of a provider's");
        }
    }
    for own in [false, true] {
        let heads = Log::default();
        let log = Arc::clone(&heads);
        let basic = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let only_basic = Arc::clone(&basic);
        let addr = serve(move |mut s| {
            loop {
                let request = head_so_far(&mut s);
                if request.is_empty() {
                    return;
                }
                let count = {
                    let mut log = log.lock().unwrap();
                    log.push(request);
                    log.len()
                };
                let challenge = if only_basic.load(SeqCst) {
                    "Basic realm=r".to_owned()
                } else {
                    format!("Digest realm=r, nonce=n{count}, qop=auth, stale=true")
                };
                let reply = format!(
                    "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
                );
                drop(s.write_all(reply.as_bytes()));
            }
        });
        let addr = addr.address();
        // One request without a login and one with.
        let limits = straumr_proxy::Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 1024,
            total_bytes: 1 << 17,
            login_requests: 2,
        })
        .unwrap();
        let c = through(&[&format!("http://u:p@{addr}")])
            .with_limits(limits)
            .with_login_backoff(straumr_base::time::Timeout::After(Duration::ZERO))
            .with_login(Arc::new(Idle { own }));
        let target = Target::new("x", "o.x", 1).unwrap();
        let with = |scheme: &str| {
            let scheme = format!("Proxy-Authorization: {scheme} ");
            let heads = heads.lock().unwrap();
            let has = |h: &&Vec<u8>| String::from_utf8_lossy(h).contains(&scheme);
            heads.iter().filter(has).count()
        };
        assert!(matches!(
            why(c.connect_blocking(&target)),
            straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Protocol(_))
        ));
        // It is known to want Digest.
        basic.store(true, SeqCst);
        assert!(matches!(
            why(c.connect_blocking(&target)),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            )
        ));
        basic.store(false, SeqCst);
        for remembered in [false, true] {
            let e = why(c.connect_blocking(&target));
            let expected = matches!(
                e,
                straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::DigestRenewalExhausted { remembered: r }) if r == remembered
            );
            assert!(expected, "{own} {e:?}");
        }
        assert_eq!((with("Digest"), with("Basic")), (2, 0), "{own}");
    }

    // The challenge is known as well if the login gets no turn behind it. Whoever
    // has the same login without a provider begins with Digest.
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        log.lock().unwrap().push(head_so_far(&mut s));
        drop(s.write_all(b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 0\r\n\r\n"));
    });
    let addr = addr.address();
    let limits = straumr_proxy::Limits::new(straumr_proxy::HandshakeBudget {
        head_bytes: 1024,
        total_bytes: 1 << 17,
        login_requests: 1,
    })
    .unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
    let provided = plain.clone().with_login(Arc::new(Idle { own: false }));
    let target = Target::new("x", "o.x", 1).unwrap();
    for c in [&provided, &plain] {
        drop(c.connect_blocking(&target).unwrap_err());
    }
    let heads = heads.lock().unwrap();
    let sent: Vec<_> = heads.iter().map(|h| String::from_utf8_lossy(h)).collect();
    assert!(!sent[0].contains("Proxy-Authorization"));
    assert!(sent[1].contains("Proxy-Authorization: Digest "));
}

/// What a provider says of its own login is remembered only for the credentials
/// that it was made with, and only a denial is.
#[test]
fn a_provider_that_fails_here_is_not_a_proxy_that_refuses() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, Proof};
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Fails {
        Start,
        First,
        Later,
        /// It has given its token, and the proxy asks again.
        Done,
    }
    #[derive(Clone)]
    struct Local {
        at: Fails,
        denied: bool,
        own: bool,
        asked: Arc<AtomicUsize>,
    }
    impl Local {
        fn failure(&self) -> LoginError {
            if self.denied {
                LoginError::denied("the controller says no")
            } else {
                LoginError::other("no controller")
            }
        }
    }
    impl LoginProvider for Local {
        fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            Some(if self.own {
                straumr_proxy::LoginIdentity::configured(proxy)
                    .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT)
            } else {
                straumr_proxy::LoginIdentity::INDEPENDENT
            })
        }

        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            self.asked.fetch_add(1, SeqCst);
            if self.at == Fails::Start {
                return Err(self.failure());
            }
            Ok(Box::new(self.clone()))
        }
    }
    impl Exchange for Local {
        fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            if self.at == Fails::First {
                return Err(self.failure());
            }
            Ok(straumr_proxy::LoginOutput {
                token: b"token".to_vec().into(),
                proof: if self.at == Fails::Done {
                    Proof::Complete
                } else {
                    Proof::Partial
                },
            })
        }
        fn respond(
            &mut self,
            _: &[u8],
        ) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
            Err(self.failure())
        }
        fn finish(self: Box<Self>, _: &[u8]) -> std::result::Result<(), LoginError> {
            Err(self.failure())
        }
    }
    let addr = serve(|mut s| {
        for challenge in ["NTLM", "NTLM dG9rZW4="] {
            if head_so_far(&mut s).is_empty() {
                return;
            }
            let reply = format!(
                "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
            );
            drop(s.write_all(reply.as_bytes()));
        }
    });
    let addr = addr.address();
    let target = Target::new("x", "o.x", 1).unwrap();
    for at in [Fails::Start, Fails::First, Fails::Later, Fails::Done] {
        for denied in [false, true] {
            for own in [false, true] {
                let asked = Arc::new(AtomicUsize::new(0));
                let provider = Local {
                    at,
                    denied,
                    own,
                    asked: Arc::clone(&asked),
                };
                let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(provider));
                let fresh = |e: &Error| match e {
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false },
                    ) => own && at == Fails::Done,
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::ExchangeRejected,
                    ) => !own && at == Fails::Done,
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::LoginDenied { identity, .. },
                    ) => identity.is_configured() == own && denied && at != Fails::Done,
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::LoginProvider(_),
                    ) => !denied && at != Fails::Done,
                    _ => false,
                };
                let e = why(c.connect_blocking(&target));
                assert!(fresh(&e), "{at:?} {denied} {e:?}");
                let e = why(c.connect_blocking(&target));
                let kept = own && (denied || at == Fails::Done);
                let remembered = matches!(
                    e,
                    straumr_proxy::RouteError::Handshake(
                        straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
                    )
                );
                assert_eq!(remembered, kept, "{at:?} {denied} {own} {e:?}");
                assert!(remembered || fresh(&e));
                assert_eq!(asked.load(SeqCst), if kept { 1 } else { 2 });
            }
        }
    }
}

/// The rest of a challenge is the proxy's to send, whatever was prepared meanwhile.
#[test]
fn the_step_goes_back_to_the_proxy_after_a_login() {
    use straumr_base::entropy::{EntropyError, EntropySource, OsRng};
    /// Digest asks for some when the login is prepared.
    struct Prepared(Asked);
    impl EntropySource for Prepared {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            self.0.fetch_add(1, SeqCst);
            OsRng.try_fill(dest)
        }
    }
    let (challenge, _) = silent_after(|s| {
        whole_head(s);
        s.write_all(b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 1\r\n\r\n")
            .unwrap();
    });
    let challenge = challenge.address();
    let clock = HandClock::new();
    let prepared = Asked::default();
    let c = through_on(&clock, &[&format!("http://u:p@{challenge}")]).with_entropy(
        straumr_base::entropy::SharedEntropy::new(Prepared(Arc::clone(&prepared))),
    );
    let target = Target::new("x", "o.x", 1).unwrap();
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| prepared.load(SeqCst) > 0);
    clock.advance(CONNECT_TIME);
    let e = why(attempt.end());
    let handshake = RouteStep::Handshake;
    assert!(
        matches!(e, Error::Timeout { step, .. } if step == handshake),
        "{e:?}"
    );
}

#[test]
fn provider_selection_and_password_admission_use_one_decision() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme};

    // A policy update becomes visible on the next lookup.
    struct Changing(AtomicBool);
    impl LoginProvider for Changing {
        fn select(&self, _: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            if self.0.swap(true, SeqCst) {
                Some(straumr_proxy::LoginIdentity::INDEPENDENT)
            } else {
                None
            }
        }

        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("no provider scheme offered");
        }
    }
    let addr = serve(|mut s| {
        drop(head_so_far(&mut s));
        drop(s.write_all(
            b"HTTP/1.1 407 No\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
        ));
    });
    let addr = addr.address();
    let target = Target::new("x", "o.x", 1).unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]);
    let changing = plain
        .clone()
        .with_login(Arc::new(Changing(AtomicBool::new(false))));
    assert!(matches!(
        why(changing.connect_blocking(&target)),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false }
        )
    ));
    assert!(matches!(
        why(block_on(plain.check(&target))),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
        )
    ));
}

/// A SOCKS proxy that asks for no password has none to judge. A connection whose origin
/// is slow keeps nobody else waiting.
#[test]
fn a_proxy_that_wants_no_password_keeps_nobody_waiting() {
    let asked = Asked::default();
    let count = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        socks_greeting(&mut s);
        s.write_all(&[5, 0]).unwrap();
        // The request for an IPv4 address.
        s.read_exact(&mut [0; 10]).unwrap();
        if count.fetch_add(1, SeqCst) == 0 {
            drop(std::io::copy(&mut s, &mut std::io::sink()));
        } else {
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        }
    });
    let addr = addr.address();
    let c = through(&[&format!("socks5://u:p@{addr}")]);
    let target = Target::new("x", "192.0.2.1", 1).unwrap();
    let mut slow = Attempt::new(c.connect(&target));
    slow.waits_after(|| asked.load(SeqCst) == 1);
    drop(c.connect_blocking(&target).unwrap());
    assert_eq!(asked.load(SeqCst), 2);
}
