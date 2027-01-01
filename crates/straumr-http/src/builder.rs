use super::*;

/// A request in the making, for the client that will send it. No step fails: the first
/// mistake is kept, the steps after it do nothing, and [`send`](Self::send) or
/// [`build`](Self::build) returns it. It is about a request that was never sent, so
/// [`Error::unprocessed`] is true of it.
///
/// What the client refuses, such as a URL with credentials, it finds only when the
/// request is sent.
///
/// ```no_run
/// # #[cfg(feature = "blocking")]
/// fn rename(client: &straumr_http::BlockingClient, token: &str) -> straumr_http::Result<()> {
///     let response = client
///         .patch("https://example.com/files/7")
///         .bearer(token)
///         .json(&[("name", "new")])
///         .send()?;
///     assert!(response.status.is_success());
///     Ok(())
/// }
/// ```
#[must_use]
pub struct RequestBuilder<C = (), S = Request> {
    client: C,
    request: Result<S>,
}
impl<C, S: std::fmt::Debug> std::fmt::Debug for RequestBuilder<C, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}
/// Only the two finished forms implement this private module's trait.
/// The pinned form never gives out its request by value.
pub trait State: Sized {
    const PINNED: bool;
    fn request(&self) -> &Request;
    fn change(self, step: impl FnOnce(Request) -> Result<Request>) -> Result<Self>;
}
impl State for Request {
    const PINNED: bool = false;
    fn request(&self) -> &Request {
        self
    }
    fn change(self, step: impl FnOnce(Request) -> Result<Request>) -> Result<Self> {
        step(self)
    }
}
impl<S> RequestBuilder<(), S> {
    pub(crate) fn detached(request: Result<S>) -> Self {
        Self {
            client: (),
            request,
        }
    }
}
impl<C> RequestBuilder<C> {
    pub(crate) fn new(client: C, method: Method, url: &str) -> Self {
        Self {
            client,
            request: Request::start(method, url),
        }
    }
    /// Replace each supplied name, retaining the order of its values.
    pub fn headers(self, fields: HeaderMap) -> Self {
        self.step(|r| r.set_headers(fields))
    }
    pub fn query(self, fields: &impl Serialize) -> Self {
        self.step(|r| r.query(fields))
    }
    pub fn body(self, body: Body) -> Self {
        self.step(|r| Ok(r.set_body(body)))
    }
    pub fn json(self, value: &impl Serialize) -> Self {
        self.step(|r| r.json(value))
    }
    pub fn form(self, value: &impl Serialize) -> Self {
        self.step(|r| r.form(value))
    }
    pub fn multipart(self, form: Multipart) -> Self {
        self.step(|r| r.multipart(form))
    }
    pub fn range(self, start: u64, end: Option<u64>) -> Self {
        self.step(|r| r.range(start, end))
    }
    pub fn redirects(self, mode: Redirect) -> Self {
        self.setting(|r| r.redirects = Some(mode))
    }
}
impl<C, S: State> RequestBuilder<C, S> {
    fn step(mut self, step: impl FnOnce(Request) -> Result<Request>) -> Self {
        self.request = self.request.and_then(|state| state.change(step));
        self
    }
    fn setting(self, change: impl FnOnce(&mut Request)) -> Self {
        self.step(|mut request| {
            change(&mut request);
            Ok(request)
        })
    }
    /// Replace every field of this name. Preserve sensitivity and mark credentials sensitive.
    pub fn header(self, name: &str, value: impl HeaderInput) -> Self {
        self.step(|r| r.field::<S>(name, value, crate::request::Insertion::Replace))
    }
    /// Add another value without replacing earlier values.
    pub fn append_header(self, name: &str, value: impl HeaderInput) -> Self {
        self.step(|r| r.field::<S>(name, value, crate::request::Insertion::Append))
    }
    /// Set authorization. The token allocation is wiped when its last clone goes.
    /// Sending the request copies it into buffers that are not wiped.
    pub fn bearer(self, token: &str) -> Self {
        self.step(|r| r.bearer(token))
    }
    /// Set authorization, wiping temporary copies of the login.
    pub fn basic(self, user: &str, password: &str) -> Self {
        self.step(|r| r.basic(user, password))
    }
    pub fn timeout(self, timeout: impl Into<Timeout>) -> Self {
        self.setting(|r| r.timeout = Some(timeout.into()))
    }
    pub fn head_timeout(self, timeout: impl Into<Timeout>) -> Self {
        self.setting(|r| r.head_timeout = Some(timeout.into()))
    }
    pub fn expect_continue(self) -> Self {
        self.setting(|r| r.expect_continue = true)
    }
    pub fn replay(self, policy: Replay) -> Self {
        self.setting(|r| r.replay = Some(policy))
    }
    pub fn decoded_limit(self, limit: DecodedBytes) -> Self {
        self.setting(|r| r.decoded_limit = Some(limit))
    }
    /// Over HTTP/2, send `:path`, which includes the query, and `:authority`
    /// as never-indexed literals (RFC 7541 section 7.1.3). A proxy that
    /// forwards them has to keep them so. For a URL that is itself a
    /// credential, such as a signed one. What an earlier request left in a
    /// table stays there.
    ///
    /// It stays set for every redirect that is followed, and a redirect whose
    /// `Location` arrived marked that way sets it. It changes nothing on
    /// HTTP/1.1, and nothing about who sees the URL.
    pub fn never_index_target(self) -> Self {
        self.setting(|r| r.never_index_target = true)
    }
    pub fn so_far(&self) -> std::result::Result<&Request, &Error> {
        self.request.as_ref().map(State::request)
    }
    pub fn build(self) -> Result<S> {
        self.request
    }
}

impl RequestBuilder<Client> {
    /// See [`Client::send`].
    pub async fn send(self) -> Result<Response> {
        self.client.send(self.request?).await
    }
    /// See [`Client::send_within`].
    pub async fn send_within(self, cutoff: &Cutoff) -> Result<Response> {
        self.client.send_within(self.request?, cutoff).await
    }
}

#[cfg(feature = "blocking")]
impl RequestBuilder<BlockingClient> {
    /// See [`BlockingClient::send`].
    pub fn send(self) -> Result<BlockingResponse> {
        self.client.send(self.request?)
    }
    /// See [`BlockingClient::send_within`].
    pub fn send_within(self, cutoff: &Cutoff) -> Result<BlockingResponse> {
        self.client.send_within(self.request?, cutoff)
    }
}

macro_rules! starts {
    ($client:ty) => {
        /// These start a request that reports its first mistake when it is sent.
        impl $client {
            /// A mistake in `url` too is reported when the request is sent.
            pub fn request(&self, method: Method, url: &str) -> RequestBuilder<Self> {
                RequestBuilder::new(self.clone(), method, url)
            }
            pub fn get(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::GET, url)
            }
            pub fn head(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::HEAD, url)
            }
            pub fn post(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::POST, url)
            }
            pub fn put(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::PUT, url)
            }
            pub fn patch(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::PATCH, url)
            }
            pub fn delete(&self, url: &str) -> RequestBuilder<Self> {
                self.request(Method::DELETE, url)
            }
        }
    };
}
starts!(Client);
#[cfg(feature = "blocking")]
starts!(BlockingClient);

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;

    const URL: &str = "https://a.test/";

    fn why(error: &Error) -> Option<&BuildError> {
        assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
        assert!(error.unprocessed() && error.origin().is_none());
        std::error::Error::source(error)?.downcast_ref()
    }

    #[test]
    fn the_first_mistake_is_the_one_that_is_reported() {
        let client = BlockingClient::default();
        for (builder, reason) in [
            (client.get("a"), BuildError::Url),
            (client.get(URL).header("a b", ""), BuildError::HeaderName),
            (client.put(URL).bearer("\n"), BuildError::HeaderValue),
            (
                client.put(URL).basic("a:b", ""),
                BuildError::BasicCredentials,
            ),
            (client.get(URL).range(2, Some(1)), BuildError::Range),
            (
                client
                    .post(URL)
                    .multipart(Multipart::new().text("\0", "").text("a", "b")),
                BuildError::PartName,
            ),
        ] {
            assert_eq!(why(builder.so_far().unwrap_err()), Some(&reason));
            // Whatever comes after it, wrong or right.
            let builder = builder
                .header("c d", "")
                .json(&1)
                .setting(|_| panic!("there is no request"));
            let error = builder.send().err().unwrap();
            assert_eq!(why(&error), Some(&reason));
        }
    }

    #[test]
    fn nothing_of_the_callers_runs_after_a_mistake_in_a_form() {
        struct Never;
        impl From<Never> for Vec<u8> {
            fn from(_: Never) -> Self {
                panic!("a part that nobody wants")
            }
        }
        let form = Multipart::new().text("\0", "").text("a", Never);
        let request = Request::get(URL).multipart(form).build();
        assert_eq!(why(&request.unwrap_err()), Some(&BuildError::PartName));
    }

    #[test]
    fn the_steps_are_those_of_a_request() {
        let mut fields = HeaderMap::new();
        for (name, value) in [("x-a", "1"), ("x-a", "2"), ("cookie", "c=d")] {
            fields.append(name, HeaderValue::from_static(value));
        }
        let builder = BlockingClient::default()
            .post(URL)
            .header("x-a", "0")
            .headers(fields)
            .query(&[("q", "1")])
            .form(&[("f", "2")])
            .timeout(Duration::from_secs(3))
            .replay(Replay::StaleConnection);
        assert!(!format!("{builder:?}").contains("c=d"));
        assert_eq!(builder.so_far().unwrap().method, Method::POST);
        let request = builder.build().unwrap();
        assert_eq!(request.url.as_str(), "https://a.test/?q=1");
        let values = request.headers.get_all("x-a");
        assert!(values.iter().eq(["1", "2"]));
        assert!(request.headers["cookie"].is_sensitive());
        assert_eq!(
            request.headers[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        assert_eq!(
            request.timeout,
            Some(straumr_base::time::Timeout::After(Duration::from_secs(3)))
        );
        assert_eq!(request.replay, Some(Replay::StaleConnection));
    }
}
