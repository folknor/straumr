//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::auth::{
    Active, Challenges, Change, FollowUp, LastVerdict, LoginAction, LoginVerdict, Nonces,
    PreparedStep, RequestLogin, Selected, Unsent,
};
use crate::error::{
    HandshakeError as Error, HandshakeResult as Result, HttpViolation, Invariant, ProxyViolation,
};
use crate::handshake::{Limits, Phase};
use crate::proxy::Proxy;
use crate::secret::SecretBuf;
use crate::target::Target;
use crate::tuning::handshake::HANDSHAKE_READ_SIZE;
use std::sync::Arc;
use straumr_http_core::{
    HttpRule,
    grammar::{TunnelAuthority, WebAuthority},
    h1::{ClientConn, ClientEvent},
};

pub(super) struct Connect {
    proxy: Proxy,
    authority: TunnelAuthority<String>,
    conn: ClientConn,
    requests_left: usize,
    pub entropy: straumr_base::entropy::SharedEntropy,
    pub login: RequestLogin,
    pub news: LastVerdict,
    /// What is known of the proxy's Digest nonces, together with everybody else
    /// who has this login.
    nonces: Arc<Nonces>,
    retry: Option<http::HeaderValue>,
    /// A provider has taken over. What its exchange takes says nothing of Digest.
    exchanges: bool,
}

/// What `log_in` has to do.
pub(super) enum Retry {
    Reconnect,
    Drain,
}
pub(super) enum Due {
    Answer {
        plan: LoginAction,
        retry: Retry,
    },
    Finish {
        active: Active,
        token: Vec<u8>,
        verdict: LoginVerdict,
    },
}
impl Due {
    pub fn needs_credentials(&self) -> bool {
        match self {
            Self::Answer { plan, .. } => plan.needs_credentials(),
            Self::Finish { active, .. } => active.configured(),
        }
    }
}

use straumr_http_core::fields::{CONNECT_AUTHORIZATION, PROXY_AUTHENTICATE};

fn response_error(error: HttpRule) -> Error {
    Error::Protocol(ProxyViolation::HttpResponse(error))
}

fn unsent(authority: &TunnelAuthority<String>, requests_left: usize) -> Unsent<'_> {
    Unsent {
        method: "CONNECT",
        uri: authority.view().as_str(),
        follow_up: if requests_left > 0 {
            FollowUp::Possible
        } else {
            FollowUp::None
        },
    }
}

impl Connect {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        http: crate::credentials::HttpLogin<Selected>,
        entropy: straumr_base::entropy::SharedEntropy,
        nonces: Arc<Nonces>,
    ) -> Result<(Self, Phase)> {
        let authority = WebAuthority::parse_owned(format!("{}:{}", target.host, target.port()))
            .and_then(|authority| TunnelAuthority::try_from(authority).ok());
        let authority =
            authority.ok_or(Error::Invalid(crate::error::HandshakeInput::TargetHost))?;
        let requests_left = limits.login_requests() - 1;
        let crate::auth::Prepared {
            login,
            authorization,
        } = RequestLogin::initial(
            http,
            &nonces,
            unsent(&authority, requests_left),
            entropy.as_ref(),
        )?;
        let conn = ClientConn::with_limits(limits.response);
        let mut this = Self {
            proxy: proxy.clone(),
            authority,
            conn,
            requests_left,
            entropy,
            login,
            news: LastVerdict::none(),
            nonces,
            retry: None,
            exchanges: false,
        };
        let bytes = this.request(authorization.as_ref())?;
        Ok((this, Phase::send(bytes)))
    }

    /// From here on these are the nonces of the login.
    pub fn share(&mut self, nonces: Arc<Nonces>) {
        self.nonces = nonces;
    }

    fn request(&mut self, authorization: Option<&http::HeaderValue>) -> Result<SecretBuf> {
        let own = self.proxy.connect_headers.iter();
        let fields: Vec<_> = authorization
            .map(|value| (CONNECT_AUTHORIZATION, value.as_bytes()))
            .into_iter()
            .chain(own.map(|(name, value)| (name.as_str(), value.as_bytes())))
            .map(|(name, value)| straumr_http_core::HeaderField::sensitive(name.as_bytes(), value))
            .collect();
        let mut out = SecretBuf::default();
        self.conn
            .send_request(
                straumr_http_core::h1::Request::connect(self.authority.view())
                    .with_fields(&fields, &[]),
                &mut out,
            )
            .map_err(Error::InvalidConnect)?;
        Ok(out)
    }

    pub fn disclosure(&self) -> crate::auth::Disclosure {
        use crate::auth::Disclosure;
        match self.login.disclosure() {
            Disclosure::Public if !self.proxy.connect_headers.is_empty() => Disclosure::Private,
            other => other,
        }
    }

    /// No request is made any more.
    pub fn abandon(&mut self) {
        self.retry = None;
    }

    pub fn needed(&self) -> usize {
        self.conn.handoff_read_bound().min(HANDSHAKE_READ_SIZE)
    }

    pub fn receive(&mut self, bytes: &[u8], heard: &mut super::Evidence) -> Result<Phase> {
        if self.conn.feed(bytes) != bytes.len() {
            return Err(Error::Internal(Invariant::HttpInput));
        }
        self.advance(heard)
    }

    fn advance(&mut self, heard: &mut super::Evidence) -> Result<Phase> {
        loop {
            let event = self.conn.poll().map_err(response_error)?;
            match event {
                ClientEvent::NeedInput => return Ok(Phase::Read),
                ClientEvent::Response(head) => {
                    heard.reply = Some(super::Reply::Connect);
                    match head.status() {
                        status if status.class() == straumr_http_core::StatusClass::Success => {
                            continue;
                        } // wait for Upgraded
                        straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED => {
                            let offers = Challenges::new(head.header_all(PROXY_AUTHENTICATE));
                            let reusable = self.conn.reusable_after_drain();
                            let bound = self.login.connection_bound();
                            // First, so that no limit of ours hides a refusal.
                            let judgement = self.login.take().judge(&offers, &self.nonces)?;
                            self.news.is(judgement.verdict());
                            let plan = judgement.answer()?;
                            self.exchanges = plan.is_exchange();
                            let http = |v| Error::Protocol(ProxyViolation::Http(v));
                            self.requests_left = self
                                .requests_left
                                .checked_sub(1)
                                .ok_or(http(HttpViolation::TooManyLoginRequests))?;
                            if !reusable && bound {
                                return Err(http(HttpViolation::ClosedDuringLogin));
                            }
                            let retry = if reusable {
                                Retry::Drain
                            } else {
                                Retry::Reconnect
                            };
                            return Ok(Phase::Login(Box::new(Due::Answer { plan, retry })));
                        }
                        _ => {
                            return Err(Error::Refused {
                                status: head.status(),
                            });
                        }
                    }
                }
                ClientEvent::Body(_) => {}
                ClientEvent::ResponseEnd => {
                    if !self.conn.is_reusable() {
                        return Err(Error::Internal(Invariant::HttpEvent));
                    }
                    let retry = self
                        .retry
                        .take()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    return self.request(Some(&retry)).map(Phase::send);
                }
                ClientEvent::Upgraded => {
                    let head = self
                        .conn
                        .response()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    let offers = Challenges::new(head.header_all(PROXY_AUTHENTICATE));
                    let (verdict, token) =
                        self.login
                            .take()
                            .success(head.status(), &offers, &self.nonces)?;
                    let Some((active, token)) = token else {
                        self.news.is(verdict);
                        return Ok(Phase::Open);
                    };
                    return Ok(Phase::Login(Box::new(Due::Finish {
                        active,
                        token,
                        verdict,
                    })));
                }
                _ => return Err(Error::Internal(Invariant::HttpEvent)),
            }
        }
    }

    /// Whoever comes next with this login has to know if it was a limit that ended this. Another
    /// connector with the same logins can have more room. All that it loses is that it asks first.
    pub fn failed(&mut self, error: &Error) {
        let limited = matches!(
            error,
            Error::Protocol(
                ProxyViolation::ReplyTooLong
                    | ProxyViolation::Http(HttpViolation::TooManyLoginRequests)
                    | ProxyViolation::HttpResponse(HttpRule::OverLimit(_))
            )
        );
        if limited && !self.exchanges {
            self.nonces.confine();
        }
    }

    /// If nothing of the request was sent and others have learned since of the
    /// answer that the proxy wants, this is the same request with that, or without a
    /// login if it has to be asked for one of its own.
    pub fn before_write(&mut self, untouched: bool) -> Result<Option<SecretBuf>> {
        let unsent = untouched.then(|| unsent(&self.authority, self.requests_left));
        let entropy = self.entropy.as_ref();
        let answer = match self.login.recheck(&self.nonces, unsent, entropy)? {
            Change::Keep => return Ok(None),
            Change::Remove => None,
            Change::Replace(answer) => Some(answer),
        };
        self.conn.reset();
        self.request(answer.as_ref()).map(Some)
    }

    pub fn log_in(&mut self, due: Due) -> Result<Phase> {
        match due {
            Due::Answer { plan, retry } => {
                let answer = plan.carry_out(
                    &self.proxy,
                    self.authority.view().as_str(),
                    &self.nonces,
                    self.entropy.as_ref(),
                    &mut self.news,
                );
                match answer? {
                    PreparedStep::Started(active) => Ok(Phase::Login(Box::new(Due::Answer {
                        plan: LoginAction::Initial(active),
                        retry,
                    }))),
                    PreparedStep::Send(login, header) => {
                        self.login = login;
                        match retry {
                            Retry::Reconnect => {
                                self.conn.reset();
                                self.request(Some(&header)).map(Phase::Reconnect)
                            }
                            Retry::Drain => {
                                self.retry = Some(header);
                                self.advance(&mut super::Evidence::default())
                            }
                        }
                    }
                }
            }
            Due::Finish {
                active,
                token,
                verdict,
            } => {
                active.finish(&token, &mut self.news)?;
                self.news.is(verdict);
                Ok(Phase::Open)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Exchange, Handshake, HandshakeError, HttpViolation, Limits, LoginError, LoginIdentity,
        LoginProvider, LoginScheme, Proxy, ProxyViolation, Step, Target,
        auth::{Nonces, RouteLogin},
        credentials::HttpLogin,
    };
    use std::sync::Arc;
    use straumr_http_core::HttpRule;

    /// It wants a proxy that never offers a scheme of its own.
    struct Idle;
    impl LoginProvider for Idle {
        fn select(&self, _: &Proxy) -> Option<LoginIdentity> {
            Some(LoginIdentity::INDEPENDENT)
        }
        fn start(
            &self,
            _: LoginScheme,
            _: &Proxy,
        ) -> std::result::Result<Box<dyn Exchange>, LoginError> {
            panic!("the proxy offers no scheme of a provider's");
        }
    }

    fn tunnel(nonces: &Arc<Nonces>, provided: bool) -> Handshake {
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let provider = provided.then(|| -> Arc<dyn LoginProvider> { Arc::new(Idle) });
        Handshake::selected(
            &proxy,
            &Target::parse("https://o/").unwrap(),
            Limits::default(),
            RouteLogin::select(&proxy, provider.map(straumr_base::Shared::new)),
            straumr_base::entropy::SharedEntropy::default(),
            Arc::clone(nonces),
        )
        .unwrap()
    }
    fn nonce(head: &str) -> Option<&str> {
        let (_, rest) = head.split_once(" nonce=\"")?;
        rest.split('"').next()
    }
    /// Sends the request and says which nonce it has.
    fn asks(tunnel: &mut Handshake) -> Option<String> {
        let Step::Send { bytes: head, .. } = tunnel.step().unwrap() else {
            panic!("it has a request")
        };
        let text = String::from_utf8(head.to_vec()).unwrap();
        let n = text.len();
        tunnel.sent(n).unwrap();
        tunnel.flushed().unwrap();
        nonce(&text).map(str::to_owned)
    }
    fn answers(tunnel: &mut Handshake, reply: &str) -> crate::HandshakeResult<()> {
        for byte in reply.as_bytes().chunks(1) {
            tunnel.received(byte)?;
        }
        Ok(())
    }
    /// No word of `stale`, as from a proxy that binds its nonces to connections.
    fn offers(tunnel: &mut Handshake, nonce: &str) -> crate::HandshakeResult<()> {
        answers(
            tunnel,
            &format!(
                "HTTP/1.1 407 Login\r\nContent-Length: 0\r\n\
                 Proxy-Authenticate: Digest realm=r, nonce={nonce}, qop=auth\r\n\r\n"
            ),
        )
    }
    fn opens(tunnel: &mut Handshake) {
        answers(tunnel, "HTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert!(tunnel.accepted());
    }

    /// The other connection is challenged first, before the head of this one goes out or after.
    /// With a provider neither had a login in it.
    #[test]
    fn a_tunnel_answers_the_challenge_of_its_own_connection() {
        for waits in [false, true] {
            let nonces = Arc::<Nonces>::default();
            let [mut other, mut own] = [(); 2].map(|()| tunnel(&nonces, true));
            assert_eq!(asks(&mut other), None);
            if !waits {
                assert_eq!(asks(&mut own), None);
            }
            offers(&mut other, "b").unwrap();
            if waits {
                assert_eq!(asks(&mut own), None);
            }
            offers(&mut own, "c").unwrap();
            for (tunnel, nonce) in [(&mut own, "c"), (&mut other, "b")] {
                tunnel.log_in().unwrap();
                assert_eq!(asks(tunnel).as_deref(), Some(nonce));
                opens(tunnel);
            }
        }
    }

    /// The proxy takes a nonce back, and offers it again to a request without a login. That is
    /// news only if the request began after the end of the nonce.
    #[test]
    fn a_head_that_waits_is_as_new_as_its_first_byte() {
        for waits in [false, true] {
            let nonces = Arc::<Nonces>::default();
            let mut first = tunnel(&nonces, true);
            assert_eq!(asks(&mut first), None);
            offers(&mut first, "a").unwrap();
            first.log_in().unwrap();
            assert_eq!(asks(&mut first).as_deref(), Some("a"));
            opens(&mut first);

            let (mut own, mut other) = (tunnel(&nonces, true), tunnel(&nonces, false));
            if !waits {
                assert_eq!(asks(&mut own), None);
            }
            assert_eq!(asks(&mut other).as_deref(), Some("a"));
            offers(&mut other, "b").unwrap();
            if waits {
                assert_eq!(asks(&mut own), None);
            }
            offers(&mut own, "a").unwrap();
            own.log_in().unwrap();
            let expected = if waits { "a" } else { "b" };
            assert_eq!(asks(&mut own).as_deref(), Some(expected));
        }
    }

    /// A nonce that works is used on two new connections at once, and the proxy takes it on
    /// neither. Each has its own again, in whatever order they go on.
    #[test]
    fn tunnels_that_lose_a_nonce_together_keep_their_own_challenges() {
        for turned in [false, true] {
            let nonces = Arc::<Nonces>::default();
            let mut first = tunnel(&nonces, true);
            assert_eq!(asks(&mut first), None);
            offers(&mut first, "a").unwrap();
            first.log_in().unwrap();
            assert_eq!(asks(&mut first).as_deref(), Some("a"));
            opens(&mut first);

            let [mut one, mut two] = [(); 2].map(|()| tunnel(&nonces, false));
            for tunnel in [&mut one, &mut two] {
                assert_eq!(asks(tunnel).as_deref(), Some("a"));
            }
            for (tunnel, nonce) in [(&mut one, "b"), (&mut two, "c")] {
                offers(tunnel, nonce).unwrap();
                tunnel.log_in().unwrap();
            }
            let mut both = [(&mut one, "b"), (&mut two, "c")];
            if turned {
                both.reverse();
            }
            for (tunnel, nonce) in &mut both {
                assert_eq!(asks(tunnel).as_deref(), Some(*nonce));
            }
            for (tunnel, _) in both {
                opens(tunnel);
            }
        }
    }

    /// The proxy binds its nonces to connections. A tunnel begins, or still waits with its head,
    /// between the end of a nonce and the first success after that. It asks first, and the
    /// password is not refused over the challenge of the other connection.
    #[test]
    fn a_tunnel_does_not_begin_with_the_unproven_challenge_of_another() {
        for waits in [false, true] {
            let nonces = Arc::<Nonces>::default();
            let mut first = tunnel(&nonces, true);
            assert_eq!(asks(&mut first), None);
            offers(&mut first, "a").unwrap();
            first.log_in().unwrap();
            assert_eq!(asks(&mut first).as_deref(), Some("a"));
            opens(&mut first);

            let mut other = tunnel(&nonces, false);
            let waiting = waits.then(|| tunnel(&nonces, false));
            assert_eq!(asks(&mut other).as_deref(), Some("a"));
            offers(&mut other, "b").unwrap();
            let mut own = waiting.unwrap_or_else(|| tunnel(&nonces, false));
            assert!(matches!(
                own.step().unwrap(),
                Step::Send {
                    disclosure: crate::Disclosure::Public | crate::Disclosure::Private,
                    ..
                }
            ));
            let Step::Send { bytes: head, .. } = own.step().unwrap() else {
                panic!("it has a request")
            };
            assert!(!String::from_utf8_lossy(head).contains("Proxy-Authorization"));
            assert_eq!(asks(&mut own), None);
            offers(&mut own, "c").unwrap();
            for (tunnel, nonce) in [(&mut own, "c"), (&mut other, "b")] {
                tunnel.log_in().unwrap();
                assert_eq!(asks(tunnel).as_deref(), Some(nonce));
                opens(tunnel);
            }
            assert!(!nonces.is_spent());
        }
    }

    /// Another round trip does not fit the limits of these, so to be asked first would end each of
    /// them. The first that finds that out is the last, and one that has no request left does not
    /// try.
    #[test]
    fn a_login_that_does_not_fit_its_limits_is_not_asked_twice() {
        use crate::HandshakeBudget;
        type Ends = fn(&HandshakeError) -> bool;
        let ample = HandshakeBudget {
            head_bytes: 1024,
            total_bytes: 4096,
            login_requests: 6,
        };
        let long = "x".repeat(900);
        let cases: [(HandshakeBudget, Option<Ends>); 3] = [
            (
                HandshakeBudget {
                    login_requests: 1,
                    ..ample
                },
                None,
            ),
            (
                HandshakeBudget {
                    head_bytes: 512,
                    ..ample
                },
                Some(|e| {
                    matches!(
                        e,
                        HandshakeError::Protocol(ProxyViolation::HttpResponse(
                            HttpRule::OverLimit(_)
                        ))
                    )
                }),
            ),
            (
                HandshakeBudget {
                    total_bytes: 512,
                    ..ample
                },
                Some(|e| matches!(e, HandshakeError::Protocol(ProxyViolation::ReplyTooLong))),
            ),
        ];
        for (budget, asks_first) in cases {
            let nonces = Arc::<Nonces>::default();
            // A connection with other limits brings the challenge, and never answers it.
            let mut other = tunnel(&nonces, true);
            assert_eq!(asks(&mut other), None);
            offers(&mut other, "n").unwrap();
            drop(other);
            let proxy = Proxy::parse("http://u:p@p").unwrap();
            let limited = || {
                let login = RouteLogin::select(&proxy, None);
                assert!(matches!(
                    login,
                    crate::credentials::Login::Http(HttpLogin::Password(_))
                ));
                Handshake::selected(
                    &proxy,
                    &Target::parse("https://o/").unwrap(),
                    Limits::new(budget).unwrap(),
                    login,
                    straumr_base::entropy::SharedEntropy::default(),
                    Arc::clone(&nonces),
                )
                .unwrap()
            };
            if let Some(ends) = asks_first {
                let mut first = limited();
                assert_eq!(asks(&mut first), None);
                let error = offers(&mut first, &long).unwrap_err();
                assert!(ends(&error), "{error:?}");
            }
            let mut next = limited();
            assert_eq!(asks(&mut next).as_deref(), Some("n"), "{budget:?}");
            opens(&mut next);
        }
    }

    /// The requests of one connector are used up, and the next one, with more of them, does not ask
    /// first. If it was the exchange of a provider that used them up, that is no reason.
    #[test]
    fn only_a_login_that_digest_is_for_runs_into_its_limits() {
        struct Negotiates;
        impl LoginProvider for Negotiates {
            fn select(&self, _: &Proxy) -> Option<LoginIdentity> {
                Some(LoginIdentity::INDEPENDENT)
            }
            fn start(
                &self,
                _: LoginScheme,
                _: &Proxy,
            ) -> std::result::Result<Box<dyn Exchange>, LoginError> {
                panic!("no request is left for it")
            }
        }
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        for (scheme, begins_with) in [
            ("Negotiate", None),
            ("Digest realm=r, nonce=m, qop=auth", Some("n")),
        ] {
            let nonces = Arc::<Nonces>::default();
            let mut other = tunnel(&nonces, true);
            assert_eq!(asks(&mut other), None);
            offers(&mut other, "n").unwrap();
            let once = crate::HandshakeBudget {
                head_bytes: 1024,
                total_bytes: 4096,
                login_requests: 1,
            };
            let mut ends = Handshake::selected(
                &proxy,
                &Target::parse("https://o/").unwrap(),
                Limits::new(once).unwrap(),
                RouteLogin::select(
                    &proxy,
                    Some(straumr_base::Shared::new(Arc::new(Negotiates))),
                ),
                straumr_base::entropy::SharedEntropy::default(),
                Arc::clone(&nonces),
            )
            .unwrap();
            assert_eq!(asks(&mut ends), None);
            let reply = format!(
                "HTTP/1.1 407 Login\r\nContent-Length: 0\r\nProxy-Authenticate: {scheme}\r\n\r\n"
            );
            assert!(matches!(
                answers(&mut ends, &reply),
                Err(HandshakeError::Protocol(ProxyViolation::Http(
                    HttpViolation::TooManyLoginRequests
                )))
            ));
            let mut next = tunnel(&nonces, false);
            assert_eq!(asks(&mut next).as_deref(), begins_with, "{scheme}");
        }
    }

    /// A password that is wrong is refused at its first proof, whose nonce others know as well.
    #[test]
    fn a_wrong_password_is_refused_with_its_own_challenge() {
        let nonces = Arc::<Nonces>::default();
        let [mut other, mut own] = [(); 2].map(|()| tunnel(&nonces, true));
        assert_eq!(asks(&mut other), None);
        assert_eq!(asks(&mut own), None);
        offers(&mut other, "b").unwrap();
        offers(&mut own, "c").unwrap();
        own.log_in().unwrap();
        assert_eq!(asks(&mut own).as_deref(), Some("c"));
        assert!(matches!(
            offers(&mut own, "d"),
            Err(HandshakeError::AuthenticationRejected { remembered: false })
        ));
    }
}
