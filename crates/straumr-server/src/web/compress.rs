use super::{App, Reply, ReplyBody, coding::Preferences, drive::BLOCK, filter::BodyFilter};
use crate::RequestHead;
use crate::tuning::web::{DEFAULT_MIN_LENGTH, DEFAULT_ZSTD_LEVEL};
use std::io;
use straumr_http_core::ContentCoding;
mod deflate;
#[cfg(test)]
mod deflate_tests;
mod spares;

pub use spares::EncoderPool;
use spares::{Idle, Lease};

/// An encoder at work on one body.
enum Codec {
    Gzip(Box<deflate::Deflater>, crc32fast::Hasher),
    Zstd(mzstd::Level, Box<mzstd::EncoderSessionOwned>),
}
impl Codec {
    /// For another body.
    fn rest(self) -> Idle {
        match self {
            Self::Gzip(enc, _) => Idle::Gzip(enc),
            Self::Zstd(level, enc) => Idle::Zstd(level, Box::new(enc.into_compressor())),
        }
    }
    fn run(&mut self, data: &[u8], then: EncoderOperation, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Gzip(enc, crc) => {
                crc.update(data);
                enc.push(data, out);
                match then {
                    EncoderOperation::More => {}
                    EncoderOperation::Flush => enc.flush(out),
                    EncoderOperation::End => {
                        enc.finish(out);
                        out.extend_from_slice(&crc.clone().finalize().to_le_bytes());
                        out.extend_from_slice(&enc.len().to_le_bytes());
                    }
                }
                Ok(())
            }
            Self::Zstd(_, enc) => zstd(enc, data, then, out),
        }
    }
}
/// The Zstandard encoder neither consumed input nor produced output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdStalled(pub EncoderOperation);
impl std::fmt::Display for ZstdStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Zstandard encoder stalled during {:?}", self.0)
    }
}
impl std::error::Error for ZstdStalled {}

/// What comes behind the bytes that an encoder is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncoderOperation {
    More,
    /// Nothing for now, so all that there was has to come out.
    Flush,
    End,
}

/// What a reply is encoded with. The encoder itself is taken where the body
/// starts, which may be another thread, or never.
#[derive(Clone, Copy)]
enum Setup {
    Gzip { mtime: u32, os: u8 },
    Zstd(ZstdLevel),
}
enum Offer {
    Identity,
    Encode(Setup),
}
impl Compression {
    fn offer(&self, coding: ContentCoding) -> Option<Offer> {
        match coding {
            ContentCoding::Br => None,
            ContentCoding::Identity => Some(Offer::Identity),
            ContentCoding::Zstd => Some(Offer::Encode(Setup::Zstd(self.zstd_level))),
            ContentCoding::Gzip => Some(Offer::Encode(Setup::Gzip {
                mtime: self.gzip_mtime,
                os: self.gzip_os,
            })),
        }
    }
}
impl Setup {
    fn coding(self) -> ContentCoding {
        match self {
            Self::Gzip { .. } => ContentCoding::Gzip,
            Self::Zstd(_) => ContentCoding::Zstd,
        }
    }
    fn start(self, pool: &EncoderPool) -> io::Result<Codec> {
        match self {
            Self::Gzip { .. } => Ok(Codec::Gzip(pool.gzip(), crc32fast::Hasher::new())),
            Self::Zstd(ZstdLevel(level)) => {
                let enc = pool
                    .zstd(level)?
                    .into_session(mzstd::StreamConfig::default());
                Ok(Codec::Zstd(level, Box::new(enc)))
            }
        }
    }
    /// What goes out ahead of all that the encoder gives.
    fn head(self, out: &mut Vec<u8>) {
        match self {
            Self::Zstd(_) => {}
            Self::Gzip { mtime, os } => {
                out.extend_from_slice(&[31, 139, 8, 0]);
                out.extend_from_slice(&mtime.to_le_bytes());
                // XFL=4 stands for the fastest algorithm.
                out.extend_from_slice(&[4, os]);
            }
        }
    }
    /// All of a body at once.
    fn whole(self, data: &[u8], lease: Lease) -> io::Result<Vec<u8>> {
        match self {
            Self::Gzip { .. } => {
                let mut out = Vec::new();
                Encoder::new(self, lease).run(data, EncoderOperation::End, &mut out)?;
                Ok(out)
            }
            // It goes by the size, and needs none of the buffers of a stream.
            Self::Zstd(ZstdLevel(level)) => {
                let mut enc = lease.pool.zstd(level)?;
                let out = enc.compress(data).map_err(io::Error::other)?;
                lease.pool.keep(Idle::Zstd(level, enc));
                Ok(out)
            }
        }
    }
}
struct Encoder {
    setup: Setup,
    lease: Option<Lease>,
    /// None before the first bytes and after the last. It is not in here while it runs, so
    /// one that has failed or panicked is freed, and nobody gets it again.
    codec: Option<Codec>,
    /// Something has come out, and the head before it.
    begun: bool,
}
impl Encoder {
    fn new(setup: Setup, lease: Lease) -> Self {
        Self {
            lease: Some(lease),
            setup,
            codec: None,
            begun: false,
        }
    }
    fn run(&mut self, data: &[u8], then: EncoderOperation, out: &mut Vec<u8>) -> io::Result<()> {
        let Some(lease) = self.lease.take() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let mut codec = match self.codec.take() {
            Some(codec) => codec,
            None => self.setup.start(&lease.pool)?,
        };
        // The head alone is of no use to anybody, and would be a write of its own.
        let before = out.len();
        if !self.begun {
            self.setup.head(out);
        }
        let from = out.len();
        codec.run(data, then, out)?;
        if out.len() == from {
            out.truncate(before);
        } else {
            self.begun = true;
        }
        if then == EncoderOperation::End {
            // The last output may take long to send, and the reply may be kept.
            lease.pool.keep(codec.rest());
        } else {
            self.lease = Some(lease);
            self.codec = Some(codec);
        }
        Ok(())
    }
}
impl Drop for Encoder {
    fn drop(&mut self) {
        if let (Some(lease), Some(codec)) = (self.lease.take(), self.codec.take()) {
            lease.pool.keep(codec.rest());
        }
    }
}
fn zstd(
    enc: &mut mzstd::EncoderSessionOwned,
    mut data: &[u8],
    then: EncoderOperation,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let op = match then {
        EncoderOperation::More => mzstd::Operation::Continue,
        EncoderOperation::Flush => mzstd::Operation::Flush,
        EncoderOperation::End => mzstd::Operation::End,
    };
    let mut block = [0; BLOCK];
    loop {
        let p = enc
            .process(data, &mut block, op)
            .map_err(io::Error::other)?;
        out.extend_from_slice(&block[..p.produced]);
        data = &data[p.consumed..];
        let done = match p.status {
            mzstd::EncoderStatus::Finished => true,
            mzstd::EncoderStatus::NeedsInput => then != EncoderOperation::End,
            mzstd::EncoderStatus::NeedsOutput => false,
        };
        if done && data.is_empty() {
            return Ok(());
        }
        if p.produced == 0 && p.consumed == 0 {
            return Err(io::Error::other(ZstdStalled(then)));
        }
    }
}
impl BodyFilter for Encoder {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.run(data, EncoderOperation::More, out)
    }
    fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.run(&[], EncoderOperation::Flush, out)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.run(&[], EncoderOperation::End, out)
    }
}
/// A zstd compression level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdLevel(mzstd::Level);
impl ZstdLevel {
    /// None if there is no such level. The highest is 22, and the negative ones
    /// are faster still than 1.
    pub fn new(level: i32) -> Option<Self> {
        mzstd::Level::try_from(level).ok().map(Self)
    }
}
impl Default for ZstdLevel {
    /// Level 1, for replies made on the fly.
    #[expect(clippy::expect_used, reason = "a constant")]
    fn default() -> Self {
        Self::new(DEFAULT_ZSTD_LEVEL).expect("there is such a level")
    }
}

/// How replies are compressed, and which are worth it.
#[derive(Clone, Debug)]
pub struct Compression {
    /// On saturation send identity if acceptable, otherwise a 503.
    pub pool: EncoderPool,
    /// Compression level used when the client selects zstd.
    pub zstd_level: ZstdLevel,
    /// Modification time stored in the gzip header, in Unix seconds.
    /// Zero omits the timestamp.
    pub gzip_mtime: u32,
    /// Gzip operating system byte. The default, 255, indicates an unknown OS.
    pub gzip_os: u8,
    /// The shortest body to compress, where the length is known, 256 bytes by default.
    /// This saves work and not bytes: whatever the length, an encoder takes a few
    /// microseconds, and there is less and less to gain for them. JSON of 256 bytes gets
    /// about 60 shorter, with the header for the coding counted in. A buffered body that
    /// does not get shorter is sent as it is if the client accepts identity, see
    /// [`Reply::compress_with`].
    pub min_length: u64,
    /// Whether a body of this media type gets smaller, by default
    /// [`worth_compressing`]. It is given what `content-type` says ahead of
    /// any parameters, in lower case. A reply that has none, or none that is
    /// text, is compressed.
    ///
    /// ```
    /// use straumr_server::web::{Compression, worth_compressing};
    ///
    /// let compression = Compression {
    ///     worth_compressing: |kind| kind != "application/x-tiles" && worth_compressing(kind),
    ///     ..Compression::default()
    /// };
    /// assert!((compression.worth_compressing)("application/json"));
    /// ```
    pub worth_compressing: fn(&str) -> bool,
}
impl Default for Compression {
    fn default() -> Self {
        Self {
            pool: EncoderPool::default(),
            zstd_level: ZstdLevel::default(),
            gzip_mtime: 0,
            gzip_os: 255,
            min_length: DEFAULT_MIN_LENGTH,
            worth_compressing,
        }
    }
}

/// Everything but the media types that are compressed already: images other than
/// SVG, audio, video, web fonts, compressed files and archives, documents that
/// are a zip inside, and PDF. Nor is a `multipart/x-mixed-replace`, a stream of
/// parts that somebody waits for.
pub fn worth_compressing(media_type: &str) -> bool {
    let (kind, name) = media_type.split_once('/').unwrap_or((media_type, ""));
    let packed = ["+zip", "+gzip", "+zstd"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    !packed
        && match kind {
            "image" => name == "svg+xml",
            "audio" | "video" => false,
            "font" => !matches!(name, "woff" | "woff2"),
            "multipart" => name != "x-mixed-replace",
            "application" => {
                !name.starts_with("vnd.openxmlformats-officedocument.")
                    && !name.starts_with("vnd.oasis.opendocument.")
                    && !matches!(
                        name,
                        "font-woff"
                            | "gzip"
                            | "java-archive"
                            | "pdf"
                            | "vnd.android.package-archive"
                            | "vnd.rar"
                            | "x-7z-compressed"
                            | "x-brotli"
                            | "x-bzip"
                            | "x-bzip2"
                            | "x-font-woff"
                            | "x-gzip"
                            | "x-rar-compressed"
                            | "x-xz"
                            | "x-zip-compressed"
                            | "zip"
                            | "zstd"
                    )
            }
            _ => true,
        }
}

impl App {
    /// Compress the replies of this app with gzip or zstd, as
    /// [`Reply::compress`] does for one. It happens after the layers, which see
    /// the reply as it was, and before the headers of
    /// [`permissive_cors`](Self::permissive_cors).
    ///
    /// The length of a compressed reply gives a secret away that is in it
    /// beside something an attacker may choose. A route with such a secret says
    /// `cache-control: no-transform`, which also keeps a
    /// proxy from compressing it. The event streams of this crate have it, since a proxy may
    /// hold back what it compresses.
    ///
    /// A stream can be compressed while it is live: what it has given goes out when it
    /// flushes or has nothing more for now, as it does without compression. Each time costs
    /// some of the gain, and a stream keeps an encoder to itself until it ends. That is about
    /// 250 KiB for gzip, and more than a MiB for zstd.
    ///
    /// What a handler has compressed itself stays as it is, and so does a reply
    /// that came compressed from another app. That one has gone by the
    /// `accept-encoding` of the request it was given.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, Method, Response, web::{App, Compression, Request}};
    ///
    /// let mut app = App::default();
    /// app.compress(Compression::default());
    /// app.blocking_route(Method::GET, "/", BodyLimit(0), |_| {
    ///     Response::text(straumr_server::FinalStatus::OK, &"hello ".repeat(100))
    /// });
    /// let request = Request::build(Method::GET, "/")
    ///     .header("host", "localhost")
    ///     .header("accept-encoding", "gzip")
    ///     .body("")?;
    /// let reply = app.call_blocking(request);
    /// assert_eq!(reply.response().header_value("content-encoding"), Some(&b"gzip"[..]));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn compress(&mut self, options: Compression) {
        self.compression = Some(options);
    }
}

impl Reply {
    /// [`compress_with`](Self::compress_with) the default [`Compression`].
    #[must_use]
    pub fn compress(self, h: &RequestHead<'_>) -> Self {
        self.compress_with(h, Compression::default())
    }

    /// Compress a 200 with gzip or zstd, whichever the client prefers. Leave replies
    /// alone that have a secret beside something reflected from the request.
    /// [`App::compress`] does this for all replies of an app.
    ///
    /// A reply stays as it is, whatever the client accepts, if it has a
    /// `content-encoding` or a `content-range`, is a `text/event-stream`, says
    /// `cache-control: no-transform`, or has validators or digests, since those
    /// describe the bytes there are. Pending [trailers](Self::trailers) may
    /// carry those too, so the same applies to any reply with trailers already
    /// attached. All others vary by `accept-encoding`, and a
    /// client that accepts nothing on offer gets a 406.
    ///
    /// A body that is too short or not
    /// [worth it](Compression::worth_compressing) is sent as it is, but not to a
    /// client that refuses that.
    ///
    /// A buffered body of up to 16 KiB is compressed right here, also in
    /// answer to HEAD. It stays a buffered one with a length, and is left as it is if it does
    /// not get shorter and the client accepts identity. Any other is compressed
    /// as it is sent, and its length is not known before. The encoder gives
    /// what it has when a writer flushes, after each read of a
    /// synchronous reader and when an asynchronous source has nothing for now: see
    /// [`BodyFilter::flush`].
    #[must_use]
    pub fn compress_with(self, h: &RequestHead<'_>, options: Compression) -> Self {
        self.compress_for(Preferences::of(h), &options)
    }

    pub(super) fn compress_for(mut self, accepts: Preferences, options: &Compression) -> Self {
        let r = &self.response;
        if r.status() != 200 || r.header_value("content-encoding").is_some() {
            return self;
        }
        // Content-Type is one media type. Only what is before the first
        // parameter matters here.
        let media_type = r.header_value("content-type").and_then(|value| {
            let value = super::field::essence(value);
            Some(std::str::from_utf8(value).ok()?.trim().to_ascii_lowercase())
        });
        let allowed = !matches!(self.body, ReplyBody::Upgrade(_))
            && !self.has_trailers()
            && [
                "etag",
                "last-modified",
                "content-range",
                "digest",
                "content-digest",
                "repr-digest",
                "content-md5",
            ]
            .iter()
            .all(|k| r.header_value(k).is_none())
            && media_type.as_deref() != Some("text/event-stream")
            && !r
                .header_list("cache-control")
                .any(|s| s.eq_ignore_ascii_case(b"no-transform"));
        if !allowed {
            return self;
        }
        if !r
            .header_list("vary")
            .any(|item| item == b"*" || item.eq_ignore_ascii_case(b"accept-encoding"))
        {
            self.response = self.response.header("vary", "Accept-Encoding");
        }
        let gains = self.length().is_none_or(|n| n >= options.min_length)
            && media_type.is_none_or(|kind| (options.worth_compressing)(&kind));
        if !gains && accepts.accept(ContentCoding::Identity) {
            return self;
        }
        let setup = match accepts.ranked().find_map(|coding| options.offer(coding)) {
            Some(Offer::Encode(setup)) => setup,
            Some(Offer::Identity) => return self,
            None => {
                self.replace(super::coding::refusal(Some(&self.response)));
                return self;
            }
        };
        let lease = match options.pool.reserve() {
            Ok(lease) => lease,
            Err(_) if accepts.accept(ContentCoding::Identity) => return self,
            Err(reason) => {
                self.replace(
                    crate::Response::new(crate::failure::NO_CAPACITY)
                        .header("vary", "Accept-Encoding"),
                );
                self.trouble().refusal = Some(reason.into());
                return self;
            }
        };
        let coding = setup.coding().token();
        // An explicit empty body has a known encoded length too. A bare
        // Response::new must still tell HEAD nothing about the length of GET.
        let small = match (self.response.outgoing_body(), self.response.body_bytes()) {
            (crate::OutgoingBody::Full(_), Some(body))
                if body.len() <= crate::tuning::EAGER_COMPRESSION =>
            {
                body
            }
            _ => {
                return self
                    .header("content-encoding", coding)
                    .filter_body(Encoder::new(setup, lease));
            }
        };
        match setup.whole(small, lease) {
            Ok(packed) => {
                let header = "content-encoding: \r\n".len() + coding.len();
                if packed.len() + header >= small.len() && accepts.accept(ContentCoding::Identity) {
                    return self;
                }
                self = self.header("content-encoding", coding);
                self.response = self.response.body(packed);
            }
            Err(error) => self.spoil(error),
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::{super::coding::ranked, *};
    use futures_lite::{AsyncReadExt, future::block_on, io::Cursor};
    use straumr_http_core::{ServerConn, ServerEvent};

    #[test]
    fn live_encoder_admission_respects_identity_and_close() {
        for (offer, expected) in [("gzip", 200), ("gzip, identity;q=0", 503)] {
            let mut conn = ServerConn::new();
            let wire = format!("GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {offer}\r\n\r\n");
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(head) = conn.poll().unwrap() else {
                panic!("request")
            };
            let response = crate::Response::new(crate::FinalStatus::OK)
                .body(vec![1; 512])
                .close();
            let options = Compression {
                pool: EncoderPool::new(0, Some(0)),
                ..Compression::default()
            };
            let reply = Reply::from(response).compress_with(&head, options);
            assert_eq!(reply.response().status(), expected);
            assert!(reply.response().closes());
            assert_eq!(reply.refusal().is_some(), expected == 503);
            assert!(reply.response().header_value("content-encoding").is_none());
        }
    }
    #[test]
    fn compression_refusal_keeps_the_request_to_close() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: *;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let ok = crate::Response::new(crate::FinalStatus::OK).close();
        let reply = Reply::from(ok).compress(&head);
        assert_eq!(reply.response().status(), 406);
        assert!(reply.response().closes());
    }

    #[test]
    fn an_explicit_empty_body_keeps_its_encoded_length_for_head() {
        let mut conn = ServerConn::new();
        let wire = b"HEAD / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip, identity;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let ok = crate::Response::new(crate::FinalStatus::OK);
        let mut empty = Reply::from(ok.clone().body("")).compress(&head);
        empty.answers(&crate::Method::HEAD);
        assert_eq!(
            empty.response().outgoing_body(),
            crate::OutgoingBody::Full(20)
        );
        let mut bare = Reply::from(ok).compress(&head);
        bare.answers(&crate::Method::HEAD);
        assert_eq!(bare.response().outgoing_body(), crate::OutgoingBody::Empty);
    }

    #[test]
    fn compression_keeps_the_bytes_described_by_trailers() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let ok = crate::Response::new(crate::FinalStatus::OK);
        let mut reply = Reply::stream(ok, None, Cursor::new(b"abc"))
            .trailers(async { Ok(crate::web::Trailers::new().field("etag", "\"plain\"")) })
            .compress(&head);
        assert!(reply.response().header_value("content-encoding").is_none());
        let trailers = reply.take_trailers().unwrap();
        let mut bytes = Vec::new();
        reply.write_to(&mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
        let fields = block_on(trailers).unwrap();
        assert_eq!(fields.checked().unwrap(), [("etag", &b"\"plain\""[..])]);
    }

    #[test]
    fn compression_checks_list_members_and_unencoded_length() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: , gzip,\r\nAccept-Encoding: identity;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let response = crate::Response::new(crate::FinalStatus::OK)
            .header("Cache-Control", r#"example="x,no-transform,y""#);
        let denied = Reply::from(
            response
                .clone()
                .header("cache-control", "public, NO-TRANSFORM"),
        )
        .compress(&head);
        assert!(denied.response().header_value("content-encoding").is_none());
        // The same error as without compression.
        // It is short, but the client takes nothing else.
        for len in [2, 4] {
            let reply =
                Reply::stream(response.clone(), Some(len), Cursor::new(b"abc")).compress(&head);
            assert_eq!(
                reply.response().header_value("content-encoding"),
                Some(&b"gzip"[..])
            );
            let error =
                block_on(reply.into_reader().unwrap().read_to_end(&mut Vec::new())).unwrap_err();
            assert!(error.get_ref().unwrap().is::<crate::UsageError>());
        }
    }

    #[test]
    fn malformed_quoted_coding_cannot_hide_an_exclusion() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: *, \"oops, gzip;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        assert!(ranked(&head).next().is_none());
    }

    #[test]
    fn worth_compressing_goes_by_what_a_type_is_made_of() {
        for kind in [
            "application/json",
            "text/html",
            "image/svg+xml",
            "application/octet-stream",
            "application/xhtml+xml",
            "font/ttf",
            "application/x-tar",
            "application/msword",
            "multipart/mixed",
            "nonsense",
            "",
        ] {
            assert!(worth_compressing(kind), "{kind}");
        }
        for kind in [
            "image/png",
            "image/svg+xml, image/png",
            "image",
            "audio/ogg",
            "video/mp4",
            "font/woff2",
            "application/zip",
            "application/epub+zip",
            "model/3mf+zip",
            "application/gzip",
            "application/zstd",
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.oasis.opendocument.text",
            "multipart/x-mixed-replace",
        ] {
            assert!(!worth_compressing(kind), "{kind}");
        }
    }

    #[test]
    fn zstd_levels_are_checked_where_they_are_made() {
        assert_eq!(ZstdLevel::new(1), Some(ZstdLevel::default()));
        assert!(ZstdLevel::new(22).is_some() && ZstdLevel::new(-5).is_some());
        assert!(ZstdLevel::new(23).is_none() && ZstdLevel::new(i32::MIN).is_none());
    }
}
