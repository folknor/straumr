use super::*;
use crate::error::Unbuilt;
use bytes::Bytes;
use std::time::Duration;
use straumr_base::base64;
use straumr_base::time::UnixTime;
use straumr_base::wipe::Zeroizing;

pub use straumr_http_core::HeaderInput;

/// Request framing and authority come exclusively from the body and URL.
///
/// A method here that fails says so of a request that was never sent:
/// [`Error::unprocessed`] is true of its error. To hear of the first mistake only when
/// the request is sent, start with [`Client::get`] and the like, which give a
/// [`RequestBuilder`].
pub struct Request<T = Url> {
    pub method: Method,
    pub url: T,
    pub headers: HeaderMap,
    pub body: Body,
    // None means: that of the configuration
    pub timeout: Option<straumr_base::time::Timeout>,
    // None means: that of the configuration
    pub head_timeout: Option<straumr_base::time::Timeout>,
    pub expect_continue: bool,
    pub redirects: Option<Redirect>,
    /// Override [`Config::replay`], for the redirects that are followed as well.
    pub replay: Option<Replay>,
    /// Override the default decoded response size for this redirect chain.
    pub decoded_limit: Option<DecodedBytes>,
    /// Over HTTP/2, send `:path`, which includes the query, and `:authority`
    /// as never-indexed literals (RFC 7541 section 7.1.3). A proxy that
    /// forwards them has to keep them so. For a URL that is itself a
    /// credential, such as a signed one. What an earlier request left in a
    /// table stays there.
    ///
    /// It stays set for every redirect that is followed, and a redirect whose
    /// `Location` arrived marked that way sets it. It changes nothing on
    /// HTTP/1.1, and nothing about who sees the URL.
    pub never_index_target: bool,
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
pub(crate) struct DebugHeaders<'a>(pub(crate) &'a HeaderMap);

impl std::fmt::Debug for DebugHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        for (name, value) in self.0.iter().take(8) {
            if value.is_sensitive() || name.as_str().len() > 64 {
                list.entry(&"..");
            } else {
                list.entry(name);
            }
        }
        if self.0.len() > 8 {
            list.entry(&format_args!("{} omitted", self.0.len() - 8));
        }
        list.finish()
    }
}

#[test]
fn debug_bounds_repeated_headers() {
    let mut map = HeaderMap::new();
    let key = http::HeaderName::from_bytes(&[b'x'; 1024]).unwrap();
    for _ in 0..1000 {
        map.append(key.clone(), HeaderValue::from_static("sentinel"));
    }
    let preview = DebugHeaders(&map);
    for text in [format!("{preview:?}"), format!("{preview:#?}")] {
        assert!(text.len() < 512 && text.contains("992 omitted") && !text.contains("sentinel"));
    }
}

/// Shows the names of the headers, no values, and not the URL.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("headers", &DebugHeaders(&self.headers))
            .finish_non_exhaustive()
    }
}

impl Request {
    pub(crate) fn map_url<T, E>(
        self,
        f: impl FnOnce(Url) -> std::result::Result<T, E>,
    ) -> std::result::Result<Request<T>, E> {
        Ok(Request {
            url: f(self.url)?,
            method: self.method,
            headers: self.headers,
            body: self.body,
            timeout: self.timeout,
            head_timeout: self.head_timeout,
            expect_continue: self.expect_continue,
            redirects: self.redirects,
            replay: self.replay,
            decoded_limit: self.decoded_limit,
            never_index_target: self.never_index_target,
        })
    }
    pub fn new(method: Method, url: &str) -> Result<Self> {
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
    pub fn get(url: &str) -> Result<Self> {
        Self::new(Method::GET, url)
    }
    /// Replaces all fields of this name. Keeps a header value's sensitivity
    /// and marks credentials sensitive even if the caller did not.
    pub fn header(mut self, name: &str, value: impl HeaderInput) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            // A valid token rejected by http exceeds its representation.
            if straumr_http_core::grammar::is_token(name.as_bytes()) {
                Unbuilt::HeaderMap
            } else {
                Unbuilt::Invalid(BuildError::HeaderName)
            }
        })?;
        let value = value
            .header_value()
            .map_err(|_| Unbuilt::Invalid(BuildError::HeaderValue))?;
        self.insert_field(name, value, Insertion::Replace)?;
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
    /// Each replaces the fields of its name, as [`Self::header`] does. Several values of
    /// one name in `fields` stay together, in their order.
    pub fn headers(mut self, fields: HeaderMap) -> Result<Self> {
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
    /// Sets `authorization`, as [`Self::header`] does. What this allocates for the token is
    /// overwritten when the last clone of the value goes. Sending the request copies it into
    /// buffers that are not.
    pub fn bearer(self, token: &str) -> Result<Self> {
        self.authorization([b"Bearer ", token.as_bytes()])
    }
    /// Sets `authorization`. The copies that this makes of the login are overwritten, as with
    /// [`Self::bearer`].
    pub fn basic(self, user: &str, password: &str) -> Result<Self> {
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
    pub fn query(mut self, fields: &impl Serialize) -> Result<Self> {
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
    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
    pub fn json(self, value: &impl Serialize) -> Result<Self> {
        self.body(Body::bytes(
            serde_json::to_vec(value)
                .map_err(|e| Unbuilt::Construction(ConstructionError::Json(e)))?,
        ))
        .header("content-type", "application/json")
    }
    pub fn form(self, value: &impl Serialize) -> Result<Self> {
        self.body(Body::bytes(
            serde_urlencoded::to_string(value)
                .map_err(|e| Unbuilt::Construction(ConstructionError::Form(e)))?,
        ))
        .header("content-type", "application/x-www-form-urlencoded")
    }
    pub fn multipart(self, form: Multipart) -> Result<Self> {
        let (body, content_type) = form.finish()?;
        self.body(body).header("content-type", content_type)
    }
    pub fn range(self, start: u64, end: Option<u64>) -> Result<Self> {
        self.header(
            "range",
            range_field(start, end).ok_or(Unbuilt::Invalid(BuildError::Range))?,
        )
    }
}

#[derive(Clone, Copy)]
enum Insertion {
    Replace,
    Append,
}

fn range_field(start: u64, end: Option<u64>) -> Option<String> {
    match end {
        Some(last) if last < start => None,
        Some(last) => Some(format!("bytes={start}-{last}")),
        None => Some(format!("bytes={start}-")),
    }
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
            RetryAfter::DelaySeconds(delay) => Duration::from_secs(delay),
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
    use super::*;
    #[test]
    fn rejected_field_names_distinguish_capacity_from_syntax() {
        let get = || Request::get("https://example.org").unwrap();
        let name = "a".repeat(65535);
        get().header(&name, "").unwrap();
        assert_eq!(
            get().header(&format!("{name}b"), "").unwrap_err().kind(),
            ErrorKind::Limit(LimitKind::HeaderMap)
        );
        assert_eq!(
            get().header(&format!("{name} "), "").unwrap_err().kind(),
            ErrorKind::Invalid
        );
    }
    #[test]
    fn repeated_credentials_keep_order_and_sensitivity() {
        let mut fields = HeaderMap::new();
        fields.append(AUTHORIZATION, HeaderValue::from_static("one"));
        fields.append(AUTHORIZATION, HeaderValue::from_static("two"));
        let req = Request::get("https://example.org")
            .unwrap()
            .bearer("old")
            .unwrap();
        assert!(req.headers[AUTHORIZATION].is_sensitive());
        let req = req.headers(fields).unwrap();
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
