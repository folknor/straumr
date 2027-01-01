use super::*;
use crate::error::Unbuilt;
use bytes::Bytes;
use std::time::Duration;
use straumr_base::base64;
use straumr_base::time::UnixTime;
use straumr_base::wipe::Zeroizing;

pub use straumr_http_core::HeaderInput;

/// A finished request. Framing and authority come from its body and URL.
/// Use [Self::into_builder] to add a signature after inspecting the fields.
pub struct Request {
    pub(crate) method: Method,
    pub(crate) url: Url,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Body,
    // None means: that of the configuration
    pub(crate) timeout: Option<straumr_base::time::Timeout>,
    // None means: that of the configuration
    pub(crate) head_timeout: Option<straumr_base::time::Timeout>,
    pub(crate) expect_continue: bool,
    pub(crate) redirects: Option<Redirect>,
    /// Override [`Config::replay`], for the redirects that are followed as well.
    pub(crate) replay: Option<Replay>,
    /// Override the default decoded response size for this redirect chain.
    pub(crate) decoded_limit: Option<DecodedBytes>,
    /// Over HTTP/2, send `:path`, which includes the query, and `:authority`
    /// as never-indexed literals (RFC 7541 section 7.1.3). A proxy that
    /// forwards them has to keep them so. For a URL that is itself a
    /// credential, such as a signed one. What an earlier request left in a
    /// table stays there.
    ///
    /// It stays set for every redirect that is followed, and a redirect whose
    /// `Location` arrived marked that way sets it. It changes nothing on
    /// HTTP/1.1, and nothing about who sees the URL.
    pub(crate) never_index_target: bool,
}
/// Bytes that are overwritten when they are dropped. They never move, since the buffer
/// has room for all of them from the start.
struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    fn of<const N: usize>(parts: [&[u8]; N]) -> Self {
        let len = parts.iter().map(|part| part.len()).sum();
        let mut bytes = Zeroizing::new(Vec::with_capacity(len));
        for part in parts {
            bytes.extend_from_slice(part);
        }
        Self(bytes)
    }
}
impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A bounded preview of the field names. A value can be or hold a secret under any
/// name: a token of the application's own, or a signed URL in `Location`.
pub(crate) fn debug_headers(map: &HeaderMap) -> impl std::fmt::Debug {
    straumr_http_core::header_names(map.len(), || {
        map.iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.is_sensitive()))
    })
}

/// Shows the names of the headers, no values, and not the URL.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("headers", &debug_headers(&self.headers))
            .finish_non_exhaustive()
    }
}

pub(crate) struct HopRequest {
    pub method: Method,
    pub url: OriginHost,
    pub headers: HeaderMap,
    pub body: Body,
    pub head_timeout: Option<Timeout>,
    pub expect_continue: bool,
    pub never_index_target: bool,
    pub decoded_limit: Option<DecodedBytes>,
}
impl Request {
    pub fn builder(method: Method, url: &str) -> RequestBuilder {
        RequestBuilder::new((), method, url)
    }
    pub fn get(url: &str) -> RequestBuilder {
        Self::builder(Method::GET, url)
    }
    pub fn into_builder(self) -> RequestBuilder {
        RequestBuilder::detached(Ok(self))
    }
    pub(crate) fn into_hop(
        self,
        f: impl FnOnce(Url) -> std::result::Result<OriginHost, InvalidOrigin>,
    ) -> std::result::Result<HopRequest, InvalidOrigin> {
        Ok(HopRequest {
            url: f(self.url)?,
            method: self.method,
            headers: self.headers,
            body: self.body,
            head_timeout: self.head_timeout,
            expect_continue: self.expect_continue,
            decoded_limit: self.decoded_limit,
            never_index_target: self.never_index_target,
        })
    }
    pub fn method(&self) -> &Method {
        &self.method
    }
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
    pub fn body(&self) -> &Body {
        &self.body
    }
    pub fn timeout(&self) -> Option<straumr_base::time::Timeout> {
        self.timeout
    }
    pub fn head_timeout(&self) -> Option<straumr_base::time::Timeout> {
        self.head_timeout
    }
    pub fn expect_continue(&self) -> bool {
        self.expect_continue
    }
    pub fn redirects(&self) -> Option<Redirect> {
        self.redirects
    }
    pub fn replay(&self) -> Option<Replay> {
        self.replay
    }
    pub fn decoded_limit(&self) -> Option<DecodedBytes> {
        self.decoded_limit
    }
    pub fn never_index_target(&self) -> bool {
        self.never_index_target
    }
    pub(crate) fn start(method: Method, url: &str) -> Result<Self> {
        let url = Url::parse(url).map_err(|e| Unbuilt::Construction(ConstructionError::Url(e)))?;
        Ok(Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: Body::empty(),
            timeout: None,
            head_timeout: None,
            expect_continue: false,
            redirects: None,
            replay: None,
            decoded_limit: None,
            never_index_target: false,
        })
    }

    /// Keeps a header value's sensitivity
    /// and marks credentials sensitive even if the caller did not.
    pub(crate) fn field<S: crate::builder::State>(
        mut self,
        name: &str,
        value: impl HeaderInput,
        mode: Insertion,
    ) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            // A valid token rejected by http exceeds its representation.
            if straumr_http_core::grammar::is_token(name.as_bytes()) {
                Unbuilt::HeaderMap
            } else {
                Unbuilt::Invalid(BuildError::HeaderName)
            }
        })?;
        if S::PINNED && [RANGE, IF_RANGE, ACCEPT_ENCODING, CONTENT_RANGE].contains(&name) {
            return Err(Unbuilt::Invalid(BuildError::PinnedHeader).into());
        }
        let value = value
            .header_value()
            .map_err(|_| Unbuilt::Invalid(BuildError::HeaderValue))?;
        self.insert_field(name, value, mode)?;
        Ok(self)
    }
    fn insert_field(
        &mut self,
        name: HeaderName,
        mut value: HeaderValue,
        mode: Insertion,
    ) -> Result<()> {
        if straumr_http_core::fields::is_credential(&name) {
            value.set_sensitive(true);
        }
        match mode {
            Insertion::Replace => self.headers.try_insert(name, value).map(drop),
            Insertion::Append => self.headers.try_append(name, value).map(drop),
        }
        .map_err(|_| Unbuilt::HeaderMap.into())
    }
    /// Each replaces the fields of its name, as [`RequestBuilder::header`] does. Several values of
    /// one name in `fields` stay together, in their order.
    pub(crate) fn set_headers(mut self, fields: HeaderMap) -> Result<Self> {
        let mut last = None;
        for (name, value) in fields {
            // Only the first value of a name comes with it.
            let first = name.is_some();
            last = name.or(last);
            let Some(name) = &last else { continue };
            self.insert_field(
                name.clone(),
                value,
                if first {
                    Insertion::Replace
                } else {
                    Insertion::Append
                },
            )?;
        }
        Ok(self)
    }
    /// Sets `authorization`, as [`RequestBuilder::header`] does. What this allocates for the token is
    /// overwritten when the last clone of the value goes. Sending the request copies it into
    /// buffers that are not.
    pub(crate) fn bearer(self, token: &str) -> Result<Self> {
        self.authorization([b"Bearer ", token.as_bytes()])
    }
    /// Sets `authorization`. The copies that this makes of the login are overwritten, as with
    /// [`Self::bearer`].
    pub(crate) fn basic(self, user: &str, password: &str) -> Result<Self> {
        if user.contains(':')
            || user
                .bytes()
                .chain(password.bytes())
                .any(|b| b.is_ascii_control())
        {
            return Err(Unbuilt::Invalid(BuildError::BasicCredentials).into());
        }
        let pair = Secret::of([user.as_bytes(), b":", password.as_bytes()]);
        let mut text = Secret(Zeroizing::new(Vec::with_capacity(base64::encoded_len(
            &pair.0,
        ))));
        text.0.extend(base64::groups(&pair.0).flatten());
        self.authorization([b"Basic ", &text.0])
    }
    fn authorization(mut self, value: [&[u8]; 2]) -> Result<Self> {
        // The value is the buffer itself, so there is no other copy.
        let value = Bytes::from_owner(Secret::of(value));
        let value = HeaderValue::from_maybe_shared(value)
            .map_err(|_| Unbuilt::Invalid(BuildError::HeaderValue))?;
        self.insert_field(AUTHORIZATION, value, Insertion::Replace)?;
        Ok(self)
    }
    pub(crate) fn query(mut self, fields: &impl Serialize) -> Result<Self> {
        let q = serde_urlencoded::to_string(fields)
            .map_err(|e| Unbuilt::Construction(ConstructionError::Query(e)))?;
        if !q.is_empty() {
            let q = self
                .url
                .query()
                .map_or_else(|| q.clone(), |old| format!("{old}&{q}"));
            self.url.set_query(Some(&q));
        }
        Ok(self)
    }
    pub(crate) fn set_body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
    pub(crate) fn json(self, value: &impl Serialize) -> Result<Self> {
        self.set_body(Body::bytes(
            serde_json::to_vec(value)
                .map_err(|e| Unbuilt::Construction(ConstructionError::Json(e)))?,
        ))
        .field::<Request>("content-type", "application/json", Insertion::Replace)
    }
    pub(crate) fn form(self, value: &impl Serialize) -> Result<Self> {
        self.set_body(Body::bytes(
            serde_urlencoded::to_string(value)
                .map_err(|e| Unbuilt::Construction(ConstructionError::Form(e)))?,
        ))
        .field::<Request>(
            "content-type",
            "application/x-www-form-urlencoded",
            Insertion::Replace,
        )
    }
    pub(crate) fn multipart(self, form: Multipart) -> Result<Self> {
        let (body, content_type) = form.finish()?;
        self.set_body(body)
            .field::<Request>("content-type", content_type, Insertion::Replace)
    }
    pub(crate) fn range(self, start: u64, end: Option<u64>) -> Result<Self> {
        self.field::<Request>(
            "range",
            straumr_http_core::range::range_field(start, end)
                .ok_or(Unbuilt::Invalid(BuildError::Range))?,
            Insertion::Replace,
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Insertion {
    Replace,
    Append,
}

pub(crate) enum Singleton<'a> {
    Missing,
    One(&'a HeaderValue),
    Repeated,
}

pub(crate) fn singleton(headers: &HeaderMap, name: HeaderName) -> Singleton<'_> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Singleton::Missing,
        (Some(value), None) => Singleton::One(value),
        _ => Singleton::Repeated,
    }
}

/// Why a present Retry-After field could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryAfterError {
    Repeated,
    Invalid,
}
impl std::fmt::Display for RetryAfterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Repeated => "multiple Retry-After fields",
            Self::Invalid => "invalid Retry-After value",
        })
    }
}
impl std::error::Error for RetryAfterError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for RetryAfterError {}

/// The suggested wait, with `Ok(None)` only when no field was supplied. `now` can be a
/// [`SystemTime`](std::time::SystemTime).
pub fn retry_after(
    headers: &HeaderMap,
    now: impl Into<UnixTime>,
) -> std::result::Result<Option<Duration>, RetryAfterError> {
    let value = match singleton(headers, RETRY_AFTER) {
        Singleton::Missing => return Ok(None),
        Singleton::Repeated => return Err(RetryAfterError::Repeated),
        Singleton::One(value) => value,
    };
    let s = value.to_str().map_err(|_| RetryAfterError::Invalid)?;
    use straumr_http_core::RetryAfter;
    let now = now.into();
    Ok(Some(
        match RetryAfter::parse(s, now.second()).ok_or(RetryAfterError::Invalid)? {
            RetryAfter::Delay(delay) => delay,
            RetryAfter::At(when) => UnixTime::from(when).since(now).unwrap_or_default(),
        },
    ))
}

/// The parser or serializer failure retained by [`Error::construction`].
/// Explicitly inspecting a serializer's error can reveal input data.
#[non_exhaustive]
pub enum ConstructionError {
    Url(url::ParseError),
    Json(serde_json::Error),
    Query(serde_urlencoded::ser::Error),
    Form(serde_urlencoded::ser::Error),
}

impl ConstructionError {
    pub(crate) fn rule(&self) -> BuildError {
        match self {
            Self::Url(_) => BuildError::Url,
            Self::Json(_) => BuildError::Json,
            Self::Query(_) => BuildError::Query,
            Self::Form(_) => BuildError::Form,
        }
    }
}
impl std::fmt::Display for ConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(category) => write!(f, "{} ({category})", self.rule()),
            Self::Json(error) => write!(f, "{} ({:?})", self.rule(), error.classify()),
            Self::Query(_) | Self::Form(_) => std::fmt::Display::fmt(&self.rule(), f),
        }
    }
}
impl std::fmt::Debug for ConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn debug_hides_sensitive_names_even_for_custom_headers() {
        let mut map = HeaderMap::new();
        let mut value = HeaderValue::from_static("sentinel");
        value.set_sensitive(true);
        map.append("x-private", value);
        map.append("x-public", HeaderValue::from_static("sentinel"));
        let names = debug_headers(&map);
        assert_eq!(format!("{names:?}"), r#"["..", "x-public"]"#);
    }

    #[test]
    fn debug_bounds_repeated_headers() {
        let mut map = HeaderMap::new();
        let key = http::HeaderName::from_bytes(&[b'x'; 1024]).unwrap();
        for _ in 0..1000 {
            map.append(key.clone(), HeaderValue::from_static("sentinel"));
        }
        let preview = debug_headers(&map);
        for text in [format!("{preview:?}"), format!("{preview:#?}")] {
            assert!(text.len() < 512 && text.contains("992 omitted") && !text.contains("sentinel"));
        }
    }
    use super::*;
    #[test]
    fn rejected_field_names_distinguish_capacity_from_syntax() {
        let get = || Request::get("https://example.org");
        let name = "a".repeat(65535);
        get().header(&name, "").build().unwrap();
        assert_eq!(
            get()
                .header(&format!("{name}b"), "")
                .build()
                .unwrap_err()
                .kind(),
            ErrorKind::Limit(LimitKind::HeaderMap)
        );
        assert_eq!(
            get()
                .header(&format!("{name} "), "")
                .build()
                .unwrap_err()
                .kind(),
            ErrorKind::Invalid
        );
    }
    #[test]
    fn repeated_credentials_keep_order_and_sensitivity() {
        let mut fields = HeaderMap::new();
        fields.append(AUTHORIZATION, HeaderValue::from_static("one"));
        fields.append(AUTHORIZATION, HeaderValue::from_static("two"));
        let req = Request::get("https://example.org")
            .bearer("old")
            .build()
            .unwrap();
        assert!(req.headers[AUTHORIZATION].is_sensitive());
        let req = req.into_builder().headers(fields).build().unwrap();
        let values = req
            .headers
            .get_all(AUTHORIZATION)
            .iter()
            .map(|v| (v.as_bytes(), v.is_sensitive()))
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            [(b"one".as_slice(), true), (b"two".as_slice(), true)]
        );
    }
    #[test]
    fn retry_delay_needs_one_usable_value() {
        let mut fields = HeaderMap::new();
        let delay = |h: &HeaderMap| {
            retry_after(
                h,
                std::time::SystemTime::UNIX_EPOCH + Duration::from_millis(750),
            )
        };
        assert_eq!(delay(&fields), Ok(None));
        fields.insert(RETRY_AFTER, HeaderValue::from_static("1"));
        assert_eq!(delay(&fields), Ok(Some(Duration::from_secs(1))));
        let date = HeaderValue::from_static("Thu, 01 Jan 1970 00:00:01 GMT");
        assert_eq!(
            delay(&HeaderMap::from_iter([(RETRY_AFTER, date)])),
            Ok(Some(Duration::from_millis(250)))
        );
        for other in ["1", "2"] {
            let mut pair = fields.clone();
            pair.append(RETRY_AFTER, other.parse().unwrap());
            assert_eq!(delay(&pair), Err(RetryAfterError::Repeated));
        }
        fields.insert(RETRY_AFTER, HeaderValue::from_bytes(&[255]).unwrap());
        assert_eq!(delay(&fields), Err(RetryAfterError::Invalid));
    }
}
