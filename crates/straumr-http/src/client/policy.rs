//! Socket-free decisions for one request and the redirect chain it belongs to.
use super::*;
use straumr_http_core::Scheme;
#[cfg(test)]
use straumr_http_core::Status;

pub use straumr_http_core::fields::ReservedHeader;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Route {
    Configured(Option<SocketAddr>),
    // With no override, only a localhost name can take this path. Tcp
    // resolves it locally to both loopback addresses without a DNS lookup.
    Localhost,
    Loopback(LocalAddress),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LocalAddress(SocketAddr);

impl LocalAddress {
    pub(super) fn new(address: SocketAddr) -> Option<Self> {
        address
            .ip()
            .to_canonical()
            .is_loopback()
            .then_some(Self(address))
    }
    pub(super) fn socket(self) -> SocketAddr {
        self.0
    }
}

use crate::decode::Plan;
pub(super) struct Admitted {
    pub request: HopRequest,
    pub route: Route,
    decoded_limit: DecodedBytes,
    decode: Plan,
}

fn origin_failure(reason: InvalidOrigin) -> AdmissionFailure {
    AdmissionFailure::Request(match reason {
        InvalidOrigin::Target => AdmissionRule::Target,
        InvalidOrigin::Credentials => AdmissionRule::UrlCredentials,
        InvalidOrigin::Scheme => AdmissionRule::Scheme,
        InvalidOrigin::Identity | InvalidOrigin::Url(_) | InvalidOrigin::Authority => {
            AdmissionRule::Host
        }
    })
}

enum Chain {
    Initial(Option<resume::Download>),
    SameOrigin,
    LeftOrigin,
}
pub(super) struct RequestPolicy;

/// The rule that prevented dispatch, including when a redirect was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionFailure {
    Request(AdmissionRule),
    Reserved(ReservedHeader),
    Limit(LimitKind),
}
impl From<AdmissionFailure> for Error {
    fn from(reason: AdmissionFailure) -> Self {
        match reason {
            AdmissionFailure::Request(rule) => Self::new(Reason::Admission(rule)),
            AdmissionFailure::Reserved(field) => Self::new(Reason::Reserved(field)),
            AdmissionFailure::Limit(limit) => Self::limit(limit),
        }
    }
}

impl RequestPolicy {
    fn route(
        endpoint: &OriginHost,
        cfg: &Settings,
    ) -> std::result::Result<Route, AdmissionFailure> {
        let host = endpoint.host_str();
        let refused = || AdmissionFailure::Request(AdmissionRule::SchemePolicy);

        match (endpoint.scheme(), cfg.scheme_policy) {
            (Scheme::Https, _) | (Scheme::Http, SchemePolicy::Any) => {
                Ok(Route::Configured(cfg.addresses.get(host)))
            }
            (Scheme::Http, SchemePolicy::HttpsOrLoopback) => {
                use straumr_http_core::grammar::Loopback;
                let literal = match endpoint.loopback() {
                    Some(Loopback::Localhost) => None,
                    Some(Loopback::Literal(ip)) => Some(ip),
                    None => return Err(refused()),
                };
                let local = cfg.local_pin(host).or_else(|| {
                    literal.map(|ip| LocalAddress(SocketAddr::new(ip, endpoint.port())))
                });
                Ok(local.map_or(Route::Localhost, Route::Loopback))
            }
            (Scheme::Http, SchemePolicy::HttpsOnly) => Err(refused()),
            _ => Err(AdmissionFailure::Request(AdmissionRule::Scheme)),
        }
    }

    pub fn admit(request: impl Into<resume::Outgoing>, cfg: &Settings) -> Result<Admitted> {
        let (request, resume) = request.into().into_parts();
        let request = request
            .into_hop(OriginHost::from_url)
            .map_err(origin_failure)?;
        Self::check(request, cfg, Chain::Initial(resume)).map_err(Error::from)
    }

    fn check(
        mut request: HopRequest,
        cfg: &Settings,
        chain: Chain,
    ) -> std::result::Result<Admitted, AdmissionFailure> {
        if request.method == Method::CONNECT {
            return Err(AdmissionFailure::Request(AdmissionRule::Method));
        }
        if let Some(reason) = request.headers.keys().find_map(ReservedHeader::classify) {
            return Err(AdmissionFailure::Reserved(reason));
        }
        use straumr_http_core::OutgoingBody;
        let body = request
            .body
            .length()
            .map_or(OutgoingBody::Chunked, OutgoingBody::Full);
        if body.request_length(&request.method).is_err() {
            return Err(AdmissionFailure::Request(AdmissionRule::TraceBody));
        }
        if request.url.url().as_str().len() > cfg.limits.url_bytes.get() {
            return Err(AdmissionFailure::Limit(LimitKind::UrlBytes));
        }
        let route = Self::route(&request.url, cfg)?;
        let left_origin = matches!(chain, Chain::LeftOrigin);
        let decode = match chain {
            Chain::Initial(Some(pin)) => Plan::Resume(Arc::new(pin)),
            _ => Plan::prepare(&request.method, &mut request.headers, cfg.decode)
                .map_err(AdmissionFailure::Limit)?,
        };
        let headers = &mut request.headers;
        if let Some(agent) = &cfg.user_agent
            && (!left_origin || repeat::can_forward_cross_origin(&USER_AGENT, agent))
            && !headers.contains_key(USER_AGENT)
        {
            headers
                .try_insert(USER_AGENT, agent.clone())
                .map_err(|_| AdmissionFailure::Limit(LimitKind::HeaderMap))?;
        }
        // Once the client's own fields are in.
        if request.method == Method::TRACE
            && headers.iter().any(|(name, value)| {
                straumr_http_core::fields::trace_credential(
                    name.as_str().as_bytes(),
                    value.is_sensitive(),
                )
            })
        {
            return Err(AdmissionFailure::Request(AdmissionRule::TraceCredentials));
        }
        if headers.len() > cfg.limits.request_fields.0 {
            return Err(AdmissionFailure::Limit(LimitKind::RequestFields));
        }
        let left = headers
            .iter()
            .try_fold(cfg.limits.request_field_bytes.0, |left, (k, v)| {
                left.checked_sub(straumr_http_core::HeaderField::from((k, v)).size())
            });
        if left.is_none() {
            return Err(AdmissionFailure::Limit(LimitKind::RequestFieldBytes));
        }
        Ok(Admitted {
            decoded_limit: request.decoded_limit.unwrap_or(cfg.decoded_limit),
            request,
            route,
            decode,
        })
    }
}

mod hop;
mod redirect;
pub(super) use hop::Hop;
use hop::Sent;
pub(super) use redirect::{RedirectPolicy, RedirectStep};
#[cfg(test)]
mod tests {
    fn admit(request: Request, cfg: &Config) -> Result<Admitted> {
        RequestPolicy::admit(request, &Settings::new(cfg.clone())?)
    }
    use super::*;
    use std::error::Error as _;

    const URL: &str = "https://example.test/a";

    #[test]
    fn a_replacement_shares_the_head_and_only_supplied_bytes_replay() {
        let prepare = |body| {
            let mut request = get().into_builder().body(body).build().unwrap();
            request.expect_continue = true;
            let admitted = admit(request, &Config::default()).unwrap();
            futures_lite::future::block_on(admitted.prepare()).unwrap()
        };
        for data in [&b""[..], b"123"] {
            let hop = prepare(Body::bytes(data));
            let retry = hop.again().unwrap();
            assert!(Arc::ptr_eq(&hop.head, &retry.head));
            assert_eq!(
                hop.head
                    .upload
                    .is_some_and(|plan| plan.expect == straumr_http_core::ContinueState::Waiting),
                !data.is_empty()
            );
            assert_eq!(
                retry.submit(true).1.retry.unwrap().is_empty(),
                data.is_empty()
            );
            assert!(hop.submit(false).1.retry.is_none());
        }
        let verified = prepare(Body::stream(futures_lite::io::empty(), Some(0)));
        assert!(verified.again().is_none() && verified.head.upload.is_none());
        assert!(verified.submit(true).1.retry.is_none());
    }

    fn get() -> Request {
        Request::get(URL).build().unwrap()
    }

    fn reject(request: Request, cfg: &Config) -> Error {
        admit(request, cfg).err().unwrap()
    }

    #[test]
    fn admission_rejects_credentials_connect_and_managed_fields() {
        let cfg = Config::default();
        for (request, reason) in [
            (
                Request::get("ftp://example.test").build(),
                AdmissionRule::Scheme,
            ),
            (
                Request::get("https://user@example.test").build(),
                AdmissionRule::UrlCredentials,
            ),
            (
                Request::get("https://:pass@example.test").build(),
                AdmissionRule::UrlCredentials,
            ),
            (
                Request::builder(Method::CONNECT, URL).build(),
                AdmissionRule::Method,
            ),
            (
                Request::get("https://example.test/%zz").build(),
                AdmissionRule::Target,
            ),
        ] {
            let error = reject(request.unwrap(), &cfg);
            assert_eq!(error.kind(), ErrorKind::Invalid);
            let source = error.source().unwrap().downcast_ref::<AdmissionRule>();
            assert_eq!(source, Some(&reason));
        }
        use ReservedHeader::*;
        for (name, reason) in [
            ("Host", Routing),
            ("Expect", Expectation),
            ("Proxy-Authorization", ProxyCredential),
            ("Content-Length", Framing),
            ("Transfer-Encoding", Framing),
            ("TE", HopByHop),
            ("Connection", HopByHop),
            ("Upgrade", HopByHop),
            ("Keep-Alive", HopByHop),
            ("Proxy-Connection", HopByHop),
            ("Trailer", HopByHop),
        ] {
            let err = reject(
                get().into_builder().header(name, "x").build().unwrap(),
                &cfg,
            );
            assert_eq!(err.kind(), ErrorKind::Invalid);
            assert_eq!(
                err.source().unwrap().downcast_ref::<ReservedHeader>(),
                Some(&reason)
            );
        }
    }

    #[test]
    fn a_lost_request_is_made_again_if_it_is_idempotent_or_unprocessed() {
        use ErrorKind as Kind;
        let gone = [
            Kind::ConnectionClosed,
            Kind::Transport,
            Kind::Truncated,
            #[cfg(feature = "h2")]
            Kind::GoAway(h2::ErrorCode::NO_ERROR),
            Kind::PingTimeout,
        ];
        let others = [
            Kind::HeadTimeout,
            Kind::OriginTls,
            Kind::Protocol,
            Kind::PoolFull(PoolLimit::Streams),
            #[cfg(feature = "h2")]
            Kind::Reset(h2::ErrorCode::REFUSED_STREAM),
            Kind::Local(LocalKind::Task),
            Kind::Local(LocalKind::Tls),
        ];
        for silent in [true, false] {
            for unprocessed in [true, false] {
                let loss = session::Loss::observed(silent, unprocessed);
                for kind in gone {
                    for method in [
                        Method::GET,
                        Method::HEAD,
                        Method::OPTIONS,
                        Method::TRACE,
                        Method::PUT,
                        Method::DELETE,
                        Method::QUERY,
                    ] {
                        assert_eq!(repeats(kind, loss, &method), silent);
                    }
                    for method in [
                        Method::POST,
                        Method::PATCH,
                        Method::CONNECT,
                        "query".parse().unwrap(),
                        "CUSTOM".parse().unwrap(),
                    ] {
                        assert_eq!(repeats(kind, loss, &method), silent && unprocessed);
                    }
                }
                for kind in others {
                    for method in [Method::GET, Method::POST] {
                        assert!(!repeats(kind, loss, &method));
                    }
                }
            }
        }
    }

    #[test]
    fn both_default_field_limits_bind() {
        let cfg = Config::default();
        let mut request = get();
        for _ in 1..cfg.limits.request_fields.0 {
            request.headers.append("x", HeaderValue::from_static(""));
        }
        let mut request = admit(request, &cfg).unwrap().request;
        request.headers.append("x", HeaderValue::from_static(""));
        let count = Error::from(
            RequestPolicy::check(
                request,
                &Settings::new(cfg.clone()).unwrap(),
                Chain::Initial(None),
            )
            .err()
            .unwrap(),
        );
        assert_eq!(count.kind(), ErrorKind::Limit(LimitKind::RequestFields));

        let request = get()
            .into_builder()
            .header("x", vec![b'a'; cfg.limits.request_field_bytes.0])
            .build()
            .unwrap();
        let bytes = admit(request, &cfg).err().unwrap();
        assert_eq!(bytes.kind(), ErrorKind::Limit(LimitKind::RequestFieldBytes));
    }

    /// Before there is a connection, and the same for either protocol.
    #[test]
    fn a_trace_has_neither_a_body_nor_credentials() {
        let trace = || Request::builder(Method::TRACE, URL).build().unwrap();
        let unknown = || Body::stream(futures_lite::io::empty(), None);
        for (request, reason) in [
            (
                trace()
                    .into_builder()
                    .body(Body::bytes("x"))
                    .build()
                    .unwrap(),
                Some(AdmissionRule::TraceBody),
            ),
            (
                trace().into_builder().body(unknown()).build().unwrap(),
                Some(AdmissionRule::TraceBody),
            ),
            (
                trace()
                    .into_builder()
                    .header("Cookie", "a=b")
                    .build()
                    .unwrap(),
                Some(AdmissionRule::TraceCredentials),
            ),
            (
                trace().into_builder().bearer("secret").build().unwrap(),
                Some(AdmissionRule::TraceCredentials),
            ),
            (
                trace()
                    .into_builder()
                    .header("x-api-key", "secret")
                    .build()
                    .unwrap(),
                Some(AdmissionRule::TraceCredentials),
            ),
            (
                {
                    let mut request = trace()
                        .into_builder()
                        .header("x-id", "private")
                        .build()
                        .unwrap();
                    request.headers.get_mut("x-id").unwrap().set_sensitive(true);
                    request
                },
                Some(AdmissionRule::TraceCredentials),
            ),
            (trace(), None),
            (
                trace().into_builder().header("x-id", "1").build().unwrap(),
                None,
            ),
            (get().into_builder().bearer("secret").build().unwrap(), None),
        ] {
            let refused = admit(request, &Config::default()).err();
            let source = refused.map(|error| {
                assert_eq!(error.kind(), ErrorKind::Invalid);
                let source = error.source().unwrap();
                *source.downcast_ref::<AdmissionRule>().unwrap()
            });
            assert_eq!(source, reason);
        }
    }

    #[test]
    fn loopback_requires_both_local_host_and_local_pin() {
        let mut cfg = Config {
            scheme_policy: SchemePolicy::HttpsOrLoopback,
            ..Config::default()
        };
        let route = |host: &str, cfg: &Config| {
            let req = Request::get(&format!("http://{host}:88")).build().unwrap();
            admit(req, cfg).map(|a| a.route)
        };
        for name in ["localhost", "LOCALHOST.", "app.localhost", "a.b.localhost."] {
            assert_eq!(route(name, &cfg).unwrap(), Route::Localhost);
        }
        for (name, ip) in [
            ("127.0.0.2", "127.0.0.2:88"),
            ("[::1]", "[::1]:88"),
            ("[::ffff:127.0.0.1]", "127.0.0.1:88"),
        ] {
            assert_eq!(
                route(name, &cfg).unwrap(),
                Route::Loopback(LocalAddress(ip.parse().unwrap()))
            );
        }
        for name in [
            "notlocalhost",
            "localhost.example",
            "localhost..",
            "192.0.2.1",
            "[::ffff:192.0.2.1]",
        ] {
            assert_eq!(route(name, &cfg).unwrap_err().kind(), ErrorKind::Invalid);
        }
        let pin = "[::1]:8080".parse().unwrap();
        cfg.addresses.insert("app.localhost", pin).unwrap();
        cfg.addresses.insert("example.test", pin).unwrap();
        assert_eq!(
            route("app.localhost", &cfg).unwrap(),
            Route::Loopback(LocalAddress(pin))
        );
        assert_eq!(
            route("example.test", &cfg).unwrap_err().kind(),
            ErrorKind::Invalid
        );
        cfg.addresses
            .insert("app.localhost", "192.0.2.1:80".parse().unwrap())
            .unwrap();
        assert_eq!(
            route("app.localhost", &cfg).unwrap_err().kind(),
            ErrorKind::Invalid
        );
        assert!(matches!(
            cfg.validate()
                .unwrap_err()
                .source()
                .unwrap()
                .downcast_ref::<InvalidSetting>(),
            Some(InvalidSetting::NonlocalPin)
        ));
        cfg.scheme_policy = SchemePolicy::HttpsOnly;
        assert_eq!(
            route("localhost", &cfg).unwrap_err().kind(),
            ErrorKind::Invalid
        );
        assert_eq!(
            admit(get(), &cfg).unwrap().route,
            Route::Configured(Some(pin))
        );
    }

    #[test]
    fn admission_counts_defaults_and_checks_resume_before_dispatch() {
        let mut cfg = Config {
            user_agent: Some(HeaderValue::from_static("agent")),
            ..Config::default()
        };
        cfg.limits.url_bytes = UrlBytes::new(URL.len()).unwrap();
        cfg.limits.request_fields = RequestFields(2);
        cfg.limits.request_field_bytes = RequestFieldBytes(
            2 * straumr_http_core::FIELD_OVERHEAD
                + "user-agent".len()
                + "agent".len()
                + "accept-encoding".len()
                + decode::ACCEPTED_CODINGS.len(),
        );
        let admitted = admit(
            Request::get(&format!("{URL}#fragment")).build().unwrap(),
            &cfg,
        )
        .unwrap();
        assert_eq!(admitted.request.url.url().as_str(), URL);
        assert_eq!(admitted.request.headers[USER_AGENT], "agent");
        cfg.limits.request_field_bytes.0 -= 1;
        let limit = |cfg: &Config| match reject(get(), cfg).kind() {
            ErrorKind::Limit(limit) => limit,
            kind => panic!("{kind:?}"),
        };
        assert_eq!(limit(&cfg), LimitKind::RequestFieldBytes);
        cfg.limits.request_field_bytes.0 += 1;
        cfg.limits.request_fields.0 -= 1;
        assert_eq!(limit(&cfg), LimitKind::RequestFields);
        cfg.limits.request_fields.0 += 1;
        cfg.limits.url_bytes = UrlBytes::new(URL.len() - 1).unwrap();
        assert_eq!(limit(&cfg), LimitKind::UrlBytes);

        let download = resume::download(URL, resume::ByteOffset(4), "\"tag\"")
            .build()
            .unwrap();
        let error = download
            .into_builder()
            .header("If-Range", "other")
            .build()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Invalid);
        let source = error.source().unwrap().downcast_ref::<BuildError>();
        assert_eq!(source, Some(&BuildError::PinnedHeader));
    }

    #[test]
    fn decode_requires_a_complete_representation() {
        for (req, decode) in [
            (get(), true),
            (get().into_builder().range(1, None).build().unwrap(), false),
            (Request::builder(Method::HEAD, URL).build().unwrap(), false),
        ] {
            let sent = admit(req, &Config::default()).unwrap().sent();
            assert_eq!(sent.decode.automatic(straumr_http_core::status::OK), decode);
            for status in [
                straumr_http_core::status::PARTIAL_CONTENT,
                straumr_http_core::status::NO_CONTENT,
                straumr_http_core::status::NOT_MODIFIED,
            ] {
                assert!(!sent.decode.automatic(status));
            }
        }
    }

    fn step(
        policy: &mut RedirectPolicy,
        request: Request,
        status: u16,
        locations: &[&str],
    ) -> Result<RedirectStep> {
        let admitted = admit(request, &Config::default())?;
        let mut sent = admitted.sent();
        let origin = sent.head.host.url().origin();
        let mut head = session::Head {
            drain: None,
            status: Status::new(status)
                .ok_or_else(|| Error::new(Reason::Build(BuildError::HeaderValue)))?,
            headers: HeaderMap::new(),
            protocol: HttpProtocol::Http1,
            handshake: None,
        };
        for value in locations {
            head.headers.append(
                LOCATION,
                HeaderValue::from_str(value)
                    .map_err(|_| Error::new(Reason::Build(BuildError::HeaderValue)))?,
            );
        }
        Ok(policy.next(
            &mut sent,
            &origin,
            &mut head,
            &Settings::new(Config::default())?,
        ))
    }

    /// The next hop as the client makes it: admitted once, and with what its own
    /// admission added.
    fn follow_on(
        policy: &mut RedirectPolicy,
        admitted: Admitted,
        location: &str,
        cfg: &Config,
    ) -> Admitted {
        let mut sent = admitted.sent();
        let origin = sent.head.host.url().origin();
        let mut head = session::Head {
            drain: None,
            status: straumr_http_core::status::FOUND,
            headers: HeaderMap::from_iter([(LOCATION, HeaderValue::from_str(location).unwrap())]),
            protocol: HttpProtocol::Http1,
            handshake: None,
        };
        match policy.next(
            &mut sent,
            &origin,
            &mut head,
            &Settings::new(cfg.clone()).unwrap(),
        ) {
            RedirectStep::Follow { next, .. } => next,
            _ => panic!("{location} is not followed"),
        }
    }

    fn follow() -> RedirectPolicy {
        RedirectPolicy::new(Redirect::Follow(NonZeroUsize::MIN))
    }

    #[test]
    fn range_offer_tracks_the_redirected_request() {
        for explicit in [false, true] {
            let mut req = get()
                .into_builder()
                .header("range", "bytes=5-")
                .build()
                .unwrap();
            if explicit {
                req = req
                    .into_builder()
                    .header("accept-encoding", "br")
                    .build()
                    .unwrap();
            }
            let admitted = admit(req, &Config::default()).unwrap();
            assert_eq!(
                admitted.request.headers[ACCEPT_ENCODING],
                if explicit { "br" } else { "identity" }
            );
            assert!(
                !admitted
                    .sent()
                    .decode
                    .automatic(straumr_http_core::status::OK)
            );
            let req = if explicit {
                get()
                    .into_builder()
                    .range(5, None)
                    .header("accept-encoding", "br")
                    .build()
                    .unwrap()
            } else {
                get().into_builder().range(5, None).build().unwrap()
            };
            let mut redirects =
                RedirectPolicy::new(Redirect::Follow(NonZeroUsize::new(2).unwrap()));
            let cfg = Config::default();
            let admitted = admit(req, &cfg).unwrap();
            let next = follow_on(&mut redirects, admitted, "/same-origin", &cfg);
            assert!(next.request.headers.contains_key(RANGE));
            let next = follow_on(&mut redirects, next, "https://other.test/", &cfg);
            assert!(!next.request.headers.contains_key(RANGE));
            assert_eq!(
                next.request.headers[ACCEPT_ENCODING],
                if explicit { "br" } else { "gzip, br, zstd" }
            );
            assert!(next.sent().decode.automatic(straumr_http_core::status::OK));
        }
    }

    #[test]
    fn redirect_rewrites_only_selected_methods_and_strips_content_on_rewrite() {
        for code in [301, 302, 303, 307, 308] {
            for method in [Method::POST, Method::HEAD, Method::PUT] {
                let rewrite = (code == 303 && method != Method::HEAD)
                    || (matches!(code, 301 | 302) && method == Method::POST);
                let mut req = Request::builder(method.clone(), URL)
                    .body(Body::bytes("data"))
                    .expect_continue()
                    .decoded_limit(DecodedBytes(7))
                    .head_timeout(Duration::from_secs(2))
                    .build()
                    .unwrap();
                let fields = [
                    CONTENT_TYPE,
                    CONTENT_DISPOSITION,
                    CONTENT_LANGUAGE,
                    CONTENT_ENCODING,
                    CONTENT_RANGE,
                    CONTENT_LOCATION,
                    HeaderName::from_static("content-digest"),
                    HeaderName::from_static("repr-digest"),
                    HeaderName::from_static("content-md5"),
                    HeaderName::from_static("digest"),
                ];
                req.headers
                    .insert("want-content-digest", HeaderValue::from_static("sha-256=1"));
                for k in &fields {
                    req.headers.insert(k, HeaderValue::from_static("x"));
                }
                let RedirectStep::Follow { next, .. } =
                    step(&mut follow(), req, code, &["b"]).unwrap()
                else {
                    panic!()
                };
                let request = next.request;
                assert_eq!(request.url.url().as_str(), "https://example.test/b");
                assert_eq!(request.method, if rewrite { Method::GET } else { method });
                assert_eq!(request.expect_continue, !rewrite);
                assert_eq!(request.body.is_empty(), rewrite);
                assert_eq!(request.decoded_limit, Some(DecodedBytes(7)));
                assert_eq!(
                    request.head_timeout,
                    Some(straumr_base::time::Timeout::After(Duration::from_secs(2)))
                );
                assert_eq!(request.headers["want-content-digest"], "sha-256=1");
                for k in fields {
                    assert_eq!(request.headers.contains_key(k), !rewrite);
                }
            }
        }
    }

    #[test]
    fn a_single_header_keeps_its_sensitivity_for_trace_and_redirects() {
        let mut private = HeaderValue::from_static("private");
        private.set_sensitive(true);
        let trace = Request::builder(Method::TRACE, URL)
            .header("accept", &private)
            .build()
            .unwrap();
        let error = reject(trace, &Config::default());
        assert_eq!(
            error.source().unwrap().downcast_ref::<AdmissionRule>(),
            Some(&AdmissionRule::TraceCredentials)
        );

        let req = get()
            .into_builder()
            .header("accept", private)
            .build()
            .unwrap();
        let next = step(&mut follow(), req, 307, &["https://other.test/"]).unwrap();
        let RedirectStep::Follow { next, .. } = next else {
            panic!()
        };
        assert!(!next.request.headers.contains_key(ACCEPT));
    }

    #[test]
    fn cross_origin_preserves_the_order_of_eligible_field_lines() {
        let mut req = get();
        for (text, sensitive) in [("en", false), ("private", true), ("fr;q=0.5", false)] {
            let mut value = HeaderValue::from_static(text);
            value.set_sensitive(sensitive);
            req.headers.append(ACCEPT_LANGUAGE, value);
        }
        let next = step(&mut follow(), req, 307, &["https://other.test/"]).unwrap();
        let RedirectStep::Follow { next, .. } = next else {
            panic!()
        };
        let values = next.request.headers.get_all(ACCEPT_LANGUAGE);
        assert!(values.iter().eq(["en", "fr;q=0.5"]));
    }

    #[test]
    fn cross_origin_scrubs_sensitive_defaults_on_later_hops_too() {
        let mut agent = HeaderValue::from_static("private");
        agent.set_sensitive(true);
        let mut req = get()
            .into_builder()
            .bearer("secret")
            .header("x-extra", "x")
            .header("accept-language", "en")
            .build()
            .unwrap();
        req.headers.insert(ACCEPT, agent.clone());
        let cfg = Config {
            user_agent: Some(agent),
            ..Config::default()
        };
        let mut policy = RedirectPolicy::new(Redirect::Follow(NonZeroUsize::new(2).unwrap()));
        let mut admitted = admit(req, &cfg).unwrap();
        assert!(admitted.request.headers.contains_key(USER_AGENT));
        for location in ["https://other.test", "/next"] {
            admitted = follow_on(&mut policy, admitted, location, &cfg);
            let headers = &admitted.request.headers;
            assert_eq!(headers.len(), 2);
            assert_eq!(headers[ACCEPT_LANGUAGE], "en");
            assert!(headers.contains_key(ACCEPT_ENCODING));
        }
        assert!(policy.left_origin);
    }

    #[test]
    fn a_target_kept_out_of_tables_stays_so_in_every_redirect() {
        let marked = |mut request: Request| {
            request.never_index_target = true;
            request
        };
        let post = |body| {
            Request::builder(Method::POST, URL)
                .body(body)
                .build()
                .unwrap()
        };
        for (request, status, location) in [
            (get(), 302, "/b"),
            (get(), 302, "https://other.test/?signature=c"),
            (post(Body::bytes("x")), 303, "/b"),
            (post(Body::bytes("x")), 307, "/b"),
        ] {
            let next = step(&mut follow(), marked(request), status, &[location]);
            let Ok(RedirectStep::Follow { next, .. }) = next else {
                panic!()
            };
            assert!(next.request.never_index_target);
        }

        // A marked Location starts it, and the hops after that keep it.
        let mut policy = RedirectPolicy::new(Redirect::Follow(NonZeroUsize::new(4).unwrap()));
        let cfg = Config::default();
        let mut admitted = admit(get(), &cfg).unwrap();
        for (sensitive, expected) in [(false, false), (true, true), (true, true), (false, true)] {
            let mut sent = admitted.sent();
            let origin = sent.head.host.url().origin();
            let mut location = HeaderValue::from_static("https://other.test/?signature=c");
            location.set_sensitive(sensitive);
            let mut head = session::Head {
                drain: None,
                status: straumr_http_core::status::FOUND,
                headers: HeaderMap::from_iter([(LOCATION, location)]),
                #[cfg(feature = "h2")]
                protocol: HttpProtocol::Http2,
                #[cfg(not(feature = "h2"))]
                protocol: HttpProtocol::Http1,
                handshake: None,
            };
            let next = policy.next(
                &mut sent,
                &origin,
                &mut head,
                &Settings::new(cfg.clone()).unwrap(),
            );
            let RedirectStep::Follow { next, .. } = next else {
                panic!()
            };
            assert_eq!(next.request.never_index_target, expected);
            admitted = next;
        }
    }

    #[test]
    fn a_change_of_origin_cannot_turn_a_conditional_write_into_an_unconditional_one() {
        let other = &["https://other.test/"];
        for code in [307, 308] {
            for (method, name, value) in [
                (Method::DELETE, "If-Match", r#""v1""#),
                (Method::PUT, "if-none-match", "*"),
                (
                    Method::PATCH,
                    "if-unmodified-since",
                    "Sun, 06 Nov 1994 08:49:37 GMT",
                ),
                (Method::POST, "idempotency-key", "once"),
            ] {
                let request = || {
                    Request::builder(method.clone(), URL)
                        .header(name, value)
                        .build()
                        .unwrap()
                };
                let mut policy = follow();
                assert!(matches!(
                    step(&mut policy, request(), code, other),
                    Ok(RedirectStep::Refused(
                        RedirectRefusal::CrossOriginPrecondition
                    ))
                ));
                let RedirectStep::Follow { next, .. } =
                    step(&mut policy, request(), code, &["/same"]).unwrap()
                else {
                    panic!()
                };
                assert_eq!(next.request.method, method);
                assert_eq!(next.request.headers[name], value);
            }
        }
    }

    #[test]
    fn only_safe_methods_can_be_preserved_across_origins() {
        let other = &["https://other.test/"];
        for method in [
            Method::DELETE,
            Method::POST,
            Method::PUT,
            "CUSTOM".parse().unwrap(),
        ] {
            let req = Request::builder(method, URL).build().unwrap();
            assert!(matches!(
                step(&mut follow(), req, 307, other),
                Ok(RedirectStep::Refused(RedirectRefusal::CrossOriginMethod))
            ));
        }
        for code in [301, 302, 303] {
            let req = Request::builder(Method::POST, URL)
                .header("idempotency-key", "once")
                .build()
                .unwrap();
            let RedirectStep::Follow { next, .. } = step(&mut follow(), req, code, other).unwrap()
            else {
                panic!()
            };
            assert_eq!(next.request.method, Method::GET);
            assert!(!next.request.headers.contains_key("idempotency-key"));
        }
    }

    #[test]
    fn refusal_precedence_and_stream_rewrite() {
        let upload = || {
            Request::builder(Method::POST, URL)
                .body(Body::stream(futures_lite::io::empty(), None))
                .build()
                .unwrap()
        };
        let other = &["https://other.test"];
        let mut same = RedirectPolicy::new(Redirect::SameOrigin(NonZeroUsize::MIN));
        assert!(matches!(
            step(&mut same, upload(), 307, other),
            Ok(RedirectStep::Refused(RedirectRefusal::CrossOrigin))
        ));
        let mut policy = follow();
        assert!(matches!(
            step(&mut policy, upload(), 307, other),
            Ok(RedirectStep::Refused(RedirectRefusal::CrossOriginBody))
        ));
        assert!(matches!(
            step(&mut policy, upload(), 307, &["/b"]),
            Ok(RedirectStep::Refused(RedirectRefusal::UnreplayableBody))
        ));
        assert_eq!(policy.followed, 0);
        assert!(matches!(
            step(&mut policy, upload(), 303, other),
            Ok(RedirectStep::Follow { .. })
        ));
    }

    #[test]
    fn final_responses_location_checks_and_hop_budget() {
        let mut manual = RedirectPolicy::new(Redirect::Manual);
        let mut policy = follow();
        let duplicate = &["/a", "/b"];
        assert!(matches!(
            step(&mut manual, get(), 302, duplicate),
            Ok(RedirectStep::Final)
        ));
        assert!(matches!(
            step(&mut policy, get(), 304, duplicate),
            Ok(RedirectStep::Final)
        ));
        assert!(matches!(
            step(&mut policy, get(), 308, &[]),
            Ok(RedirectStep::Final)
        ));
        use RedirectRefusal::{Downgrade, Inadmissible, InvalidLocation, TooManyRedirects};
        let long = format!("https://example.test/{}", "a".repeat(1 << 16));
        for (locations, reason) in [
            (&duplicate[..], InvalidLocation),
            (&["https://["], InvalidLocation),
            // The URL parser takes these. HTTP does not.
            (&["/%zz"], InvalidLocation),
            (&["/a?%zz"], InvalidLocation),
            (&["http://localhost"], Downgrade),
            (
                &["https://user@example.test/"],
                Inadmissible(AdmissionFailure::Request(AdmissionRule::UrlCredentials)),
            ),
            (
                &[&long],
                Inadmissible(AdmissionFailure::Limit(LimitKind::UrlBytes)),
            ),
        ] {
            let step = step(&mut policy, get(), 302, locations);
            assert!(
                matches!(step, Ok(RedirectStep::Refused(got)) if got == reason),
                "{reason:?}"
            );
            assert_eq!(policy.followed, 0);
        }
        // What is no URL comes before where it leads.
        let mut same = RedirectPolicy::new(Redirect::SameOrigin(NonZeroUsize::MIN));
        assert!(matches!(
            step(&mut same, get(), 302, &["https://other.test/%zz"]),
            Ok(RedirectStep::Refused(InvalidLocation))
        ));
        assert!(!same.left_origin);
        assert!(matches!(
            step(&mut policy, get(), 302, &["/b"]),
            Ok(RedirectStep::Follow { .. })
        ));
        assert!(matches!(
            step(&mut policy, get(), 302, &["/c"]),
            Ok(RedirectStep::Refused(TooManyRedirects))
        ));
    }
}
