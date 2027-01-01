//! Reading, collection and sticky terminal failures.
use super::*;
use crate::body::BodySource;

/// The body as read so far. How it ended is final.
pub(super) enum ResponseBody {
    Reading(Reading),
    Ended,
    /// What every later read gives as well: whoever reads on after an error
    /// must not take the part it has for the whole.
    Failed(Error),
}

pub(super) struct Reading {
    pub(super) reader: Reader,
    pub(super) total: Alarm,
    pub(super) budget: BodyBudget,
}

impl Reading {
    /// Read into `out`, which is not empty. Zero is the end of the body, with
    /// nothing missing.
    pub(super) fn poll(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        let late = || {
            Poll::Ready(Err(Error::new(crate::Reason::TotalTimeout {
                waiting: None,
            })))
        };
        if self.total.cutoff().expired() {
            return late();
        }
        let max = self.budget.probe().min(out.len());
        let read = match self.reader.poll_read(cx, &mut out[..max]) {
            Poll::Ready(read) => read,
            Poll::Pending if self.total.poll(cx).is_ready() => return late(),
            Poll::Pending => return Poll::Pending,
        };
        let result = read.and_then(|n| {
            self.budget.accept(n).map_err(|failure| match failure {
                BodyFailure::Limit(limit) => Error::limit(limit),
                BodyFailure::Range(reason) => Error::new(crate::Reason::Resume(reason)),
            })?;
            Ok(n)
        });
        Poll::Ready(within_total(self.total.cutoff(), result))
    }
}

/// Read the body with the methods here or as a reader. A failure that a read
/// reports is final: every later read gives the same one, and never a clean end.
/// A reader's `io::Error` has the [`Error`] as its payload, which `?` gets back.
/// It does not get back one from an `io::Error` that you make of an [`Error`]
/// yourself. The `io::Error` is never `TimedOut`, since reading on would not help.
pub struct Response {
    pub(super) hop: History,
    pub status: StatusCode,
    pub url: Url,
    pub protocol: HttpProtocol,
    /// What the TLS handshake with the origin settled, on the connection that this
    /// response came over: the version, the cipher suite, the group of the key
    /// exchange and more. `None` for `http`, or if a custom connector does not say.
    pub handshake: Option<straumr_tls::tls::HandshakeInfo>,
    pub headers: HeaderMap,
    /// The decoding decision for this response, before any body is read.
    pub coding: BodyCoding,
    /// The reason automatic redirect handling stopped at this response, if refused.
    pub redirect_refused: Option<RedirectRefusal>,
    pub(super) body: ResponseBody,
}
/// Shows the names of the headers and no values.
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("protocol", &self.protocol)
            .field("handshake", &self.handshake)
            .field("redirect_refused", &self.redirect_refused)
            .field("headers", &crate::request::debug_headers(&self.headers))
            .finish_non_exhaustive()
    }
}
impl Response {
    /// Whether the transport has accepted the request body. A successful
    /// response can arrive earlier. This does not prove remote persistence.
    pub fn upload_complete(&self) -> bool {
        self.hop
            .progress
            .as_ref()
            .is_some_and(|progress| progress.upload_complete())
    }
    /// The failures behind which this client made a request of the call again, for
    /// [`Replay::StaleConnection`]. Empty if it had to do that for none, neither for this
    /// request nor for a redirect before it. As [`Error::lost_attempts`]: if one of them is not
    /// [`unprocessed`](Error::unprocessed), the server can have acted on it before the
    /// request that this response answers.
    pub fn lost_attempts(&self) -> &[Error] {
        self.hop.lost_attempts()
    }
    /// Read the next portion into a caller-owned buffer, resizing it as needed.
    pub async fn chunk_into(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        data.resize(CHUNK, 0);
        let body: &mut dyn BodySource = self;
        match body.read(data).await {
            Ok(n) => {
                data.truncate(n);
                Ok(n)
            }
            Err(e) => {
                data.clear();
                Err(e)
            }
        }
    }

    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let mut data = Vec::new();
        let n = self.chunk_into(&mut data).await?;
        Ok((n != 0).then_some(data))
    }
    pub async fn bytes(mut self) -> Result<Vec<u8>> {
        self.buffer().await
    }
    async fn buffer(&mut self) -> Result<Vec<u8>> {
        if let ResponseBody::Reading(reading) = &mut self.body {
            reading.budget.collecting();
        }
        let mut data = Vec::new();
        let body: &mut dyn BodySource = self;
        body.read_to_end(&mut data).await?;
        Ok(data)
    }
    pub async fn text(mut self) -> Result<String> {
        String::from_utf8(self.buffer().await?).map_err(|e| {
            let valid_up_to = e.utf8_error().valid_up_to();
            let reason = TextError { valid_up_to };
            self.hop.failure(Error::new(Reason::Text(reason)))
        })
    }
    pub async fn json<T: serde::de::DeserializeOwned>(mut self) -> Result<T> {
        serde_json::from_slice(&self.buffer().await?).map_err(|e| {
            let reason = InvalidJson::new(&e);
            self.hop.failure(Error::new(crate::Reason::Json(reason)))
        })
    }
}
impl BodySource for Response {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        let s = self;
        Poll::Ready(match &mut s.body {
            ResponseBody::Failed(error) => Err(error.clone()),
            ResponseBody::Ended => Ok(0),
            ResponseBody::Reading(_) if out.is_empty() => Ok(0),
            ResponseBody::Reading(reading) => {
                let read = std::task::ready!(reading.poll(cx, out));
                if !matches!(read, Ok(1..)) {
                    // Letting go of the reader ends the exchange. What is known
                    // after that of how much was sent goes into the error once.
                    s.body = ResponseBody::Ended;
                }
                read.map_err(|error| {
                    let error = s.hop.failure(error);
                    s.body = ResponseBody::Failed(error.clone());
                    error
                })
            }
        })
    }
}
/// The only place where the failure of a response becomes an `io::Error`.
impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        BodySource::poll_read(self.get_mut(), cx, out).map_err(Error::into_read)
    }
}

#[cfg(feature = "blocking")]
pub struct BlockingResponse(pub(super) Response);
#[cfg(feature = "blocking")]
impl std::ops::Deref for BlockingResponse {
    type Target = Response;
    fn deref(&self) -> &Response {
        &self.0
    }
}
#[cfg(feature = "blocking")]
impl io::Read for BlockingResponse {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        block_on(futures_lite::AsyncReadExt::read(&mut self.0, out))
    }
}
#[cfg(feature = "blocking")]
impl BlockingResponse {
    pub fn chunk_into(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        block_on(self.0.chunk_into(data))
    }
    pub fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        block_on(self.0.chunk())
    }
    pub fn bytes(self) -> Result<Vec<u8>> {
        block_on(self.0.bytes())
    }
    pub fn text(self) -> Result<String> {
        block_on(self.0.text())
    }
    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        block_on(self.0.json())
    }
}

impl Response {
    /// The rest of the body as a stream, which ends after a failure.
    pub fn bytes_stream(self) -> impl futures_lite::Stream<Item = Result<Bytes>> + Send {
        futures_lite::stream::try_unfold(self, |mut response| async move {
            let chunk = response.chunk().await?;
            Ok(chunk.map(|chunk| (Bytes::from(chunk), response)))
        })
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = std::task::ready!(AsyncRead::poll_read(self, cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
