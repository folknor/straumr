use super::{App, Reply, coding::Preferences, filter::BodyFilter};
use crate::RequestMessage;
use crate::tuning::web::{DEFAULT_MIN_LENGTH, DEFAULT_ZSTD_LEVEL};
use straumr_http_core::{ContentCoding, EntityTag, grammar::trim_ows};
mod deflate;
#[cfg(test)]
mod deflate_tests;
mod spares;

pub use spares::EncoderPool;
mod session;
use session::{Encoder, Setup};
pub use session::{EncoderOperation, ZstdStalled};
enum Offer {
    Identity,
    Encode(Setup),
}
impl Compression {
    fn gzip_setup(&self) -> Setup {
        Setup::Gzip {
            mtime: self.gzip_mtime,
            os: self.gzip_os,
        }
    }

    /// Reserve a gzip filter for a body whose coding has already been negotiated.
    /// The filter uses this configuration's header and encoder pool.
    pub fn gzip_filter(&self) -> Result<impl BodyFilter + use<>, super::NoPlace> {
        Ok(Encoder::new(self.gzip_setup(), self.pool.reserve()?))
    }

    /// Block size of the gzip filter, for checking the stored-block size bound.
    #[doc(hidden)]
    pub const fn gzip_block_size() -> usize {
        deflate::BLOCK
    }

    /// Exercise the same code construction used for dynamic blocks.
    #[doc(hidden)]
    pub fn gzip_codebook(freq: &[u32], limit: u32, lengths: &mut [u8], codes: &mut [u16]) {
        assert!(matches!(
            (freq.len(), limit),
            (286, 14) | (30, 15) | (19, 7)
        ));
        assert_eq!(freq.len(), lengths.len());
        assert_eq!(freq.len(), codes.len());
        deflate::huffman::lengths(freq, limit, lengths);
        deflate::huffman::codes(lengths, codes);
    }

    fn offer(&self, coding: ContentCoding) -> Option<Offer> {
        match coding {
            ContentCoding::Br => None,
            ContentCoding::Identity => Some(Offer::Identity),
            ContentCoding::Zstd => Some(Offer::Encode(Setup::Zstd(self.zstd_level))),
            ContentCoding::Gzip => Some(Offer::Encode(self.gzip_setup())),
        }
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
#[derive(Clone)]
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
    /// The shortest known length to compress when identity is acceptable. Defaults to 256 bytes.
    /// This saves work and not bytes: whatever the length, an encoder takes a few
    /// microseconds, and there is less and less to gain for them. JSON of 256 bytes gets
    /// about 60 shorter, with the header for the coding counted in. A buffered body that
    /// does not get shorter is sent as it is if the client accepts identity, see
    /// [`Reply::compress_with`].
    pub min_length: u64,
    /// Whether a body of this media type gets smaller, by default
    /// [`worth_compressing`]. It is given what `content-type` says ahead of
    /// any parameters, in lower case. Skipped when the client refuses identity.
    /// A missing or unreadable type passes this check.
    ///
    /// ```
    /// use straumr_server::web::{Compression, worth_compressing};
    ///
    /// let compression = Compression {
    ///     worth_compressing: std::sync::Arc::new(|kind| kind != "application/x-tiles" && worth_compressing(kind)),
    ///     ..Compression::default()
    /// };
    /// assert!((compression.worth_compressing)("application/json"));
    /// ```
    pub worth_compressing: std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>,
}
impl std::fmt::Debug for Compression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compression")
            .field("pool", &self.pool)
            .field("zstd_level", &self.zstd_level)
            .field("gzip_mtime", &self.gzip_mtime)
            .field("gzip_os", &self.gzip_os)
            .field("min_length", &self.min_length)
            .finish_non_exhaustive()
    }
}
impl Default for Compression {
    fn default() -> Self {
        Self {
            pool: EncoderPool::default(),
            zstd_level: ZstdLevel::default(),
            gzip_mtime: 0,
            gzip_os: 255,
            min_length: DEFAULT_MIN_LENGTH,
            worth_compressing: std::sync::Arc::new(worth_compressing),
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
    pub fn compress(self, h: &RequestMessage<'_>) -> Self {
        self.compress_with(h, &Compression::default())
    }

    /// Compress a 200 with gzip or zstd, whichever the client prefers. Leave replies
    /// alone that have a secret beside something reflected from the request.
    /// [`App::compress`] does this for all replies of an app.
    ///
    /// A reply stays as it is, whatever the client accepts, if it has a content coding
    /// other than identity or a `content-range`, is a `text/event-stream`, says
    /// `cache-control: no-transform`, or has a digest or `last-modified`.
    /// An `etag` permits compression only when it is a single valid weak tag.
    /// Pending [trailers](Self::trailers) may carry validators or digests,
    /// so a reply with trailers already attached stays as it is.
    /// All others vary by `accept-encoding`, and a
    /// client that accepts nothing on offer gets a 406. A 304 gets the same `vary` by the same
    /// rules, going by the headers that it has itself, and is otherwise left alone.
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
    pub fn compress_with(self, h: &RequestMessage<'_>, options: &Compression) -> Self {
        self.compress_for(Preferences::of(h), options)
    }

    pub(super) fn compress_for(mut self, accepts: Preferences, options: &Compression) -> Self {
        let r = self.response();
        // A 304 has the `vary` that its 200 would have, and nothing to compress.
        let unchanged = r.status() == 304;
        if !(r.status() == 200 || unchanged)
            || straumr_http_core::ContentCoding::is_coded(r.header_list("content-encoding"))
        {
            return self;
        }
        // Content-Type is one media type. Only what is before the first
        // parameter matters here.
        let media_type = r.header_value("content-type").and_then(|value| {
            let value = super::field::essence(value);
            Some(std::str::from_utf8(value).ok()?.trim().to_ascii_lowercase())
        });
        // A weak tag can describe equivalent encodings. A date has no
        // explicit strength and a recipient may use it to resume a download.
        // Only a strong tag compares strongly equal to itself.
        let mut tags = r.header_all("etag");
        let allows_encoding = tags.next().is_none_or(|value| {
            tags.next().is_none()
                && EntityTag::parse(trim_ows(value)).is_some_and(|tag| !tag.strong_eq(tag))
        });
        let allowed = !self.takes_over()
            && !self.has_trailers()
            && allows_encoding
            && [
                "last-modified",
                "content-range",
                "digest",
                "content-digest",
                "repr-digest",
                "content-md5",
            ]
            .iter()
            .all(|k| r.header_value(k).is_none())
            && media_type.as_deref() != Some(super::sse::MEDIA_TYPE)
            && !r
                .header_list("cache-control")
                .any(|s| s.eq_ignore_ascii_case(b"no-transform"));
        if !allowed {
            return self;
        }
        self = self.vary();
        if unchanged {
            return self;
        }
        if accepts.accept(ContentCoding::Identity)
            && (self.length().is_some_and(|n| n < options.min_length)
                || media_type.is_some_and(|kind| !(options.worth_compressing)(&kind)))
        {
            return self;
        }
        let setup = match accepts.ranked().find_map(|coding| options.offer(coding)) {
            Some(Offer::Encode(setup)) => setup,
            Some(Offer::Identity) => return self,
            None => {
                self.substitute(super::coding::copy_vary(
                    self.response(),
                    crate::FinalStatus::NOT_ACCEPTABLE.into(),
                ));
                return self;
            }
        };
        let lease = match options.pool.reserve() {
            Ok(lease) => lease,
            Err(_) if accepts.accept(ContentCoding::Identity) => return self,
            Err(reason) => {
                let refusal = super::coding::copy_vary(
                    self.response(),
                    Self::from(super::Refusal::from(reason)),
                );
                self.replace_refused(refusal);
                return self;
            }
        };
        let coding = setup.coding().token();
        // An explicit empty body has a known encoded length too. A bare
        // Response::new must still tell HEAD nothing about the length of GET.
        let small = match self.whole_mut() {
            Some(body) if body.len() <= crate::tuning::EAGER_COMPRESSION => body,
            _ => {
                return self
                    .without_header("content-encoding")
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
                *small = packed.into();
                self = self
                    .without_header("content-encoding")
                    .header("content-encoding", coding);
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
                .header("vary", "Origin")
                .body(vec![1; 512])
                .close();
            let options = Compression {
                pool: EncoderPool::new(0, Some(0)),
                ..Compression::default()
            };
            let reply = Reply::from(response).compress_with(&head, &options);
            assert_eq!(reply.response().status(), expected);
            assert_eq!(
                reply.response().header_list("vary").collect::<Vec<_>>(),
                [b"Origin".as_slice(), b"Accept-Encoding"]
            );
            assert!(reply.response().closes());
            assert_eq!(reply.refusal().is_some(), expected == 503);
            assert!(reply.response().header_value("content-encoding").is_none());
        }
    }
    /// RFC 9110, section 15.4.5: whatever the client accepts, and only where the 200 has it.
    #[test]
    fn a_304_varies_as_its_200_does() {
        for offer in ["gzip", "identity", "*;q=0"] {
            let mut conn = ServerConn::new();
            let wire = format!("GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {offer}\r\n\r\n");
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(head) = conn.poll().unwrap() else {
                panic!("request")
            };
            for (field, value, varies) in [
                ("etag", "W/\"a\"", true),
                ("etag", "\"a\"", false),
                ("cache-control", "no-transform", false),
                ("content-encoding", "br", false),
            ] {
                let vary = |status, body: &[u8]| {
                    let response = crate::Response::new(status).header(field, value);
                    let reply = Reply::from(response.body(body.to_vec())).compress(&head);
                    let vary = reply.response().header_list("vary").next().is_some();
                    (vary, reply)
                };
                let (of_200, _) = vary(crate::FinalStatus::OK, &[1; 512]);
                let (of_304, reply) = vary(crate::FinalStatus::NOT_MODIFIED, b"");
                assert_eq!(
                    (of_200, of_304),
                    (varies, varies),
                    "{offer} {field}: {value}"
                );
                assert_eq!(reply.response().status(), 304);
                assert!(reply.response().header_value("content-encoding") != Some(b"gzip"));
            }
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
    fn compression_replaces_all_identity_fields() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip, identity;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        for size in [12, crate::tuning::EAGER_COMPRESSION + 1] {
            let response = crate::Response::new(crate::FinalStatus::OK)
                .header("content-encoding", "IDENTITY, identity")
                .header("content-encoding", "")
                .body(vec![1; size]);
            let reply = Reply::from(response).compress(&head);
            assert!(
                reply
                    .response()
                    .header_all("content-encoding")
                    .eq([b"gzip".as_slice()])
            );
        }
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
        empty.for_method(&crate::Method::HEAD);
        assert_eq!(empty.outgoing_body(), crate::OutgoingBody::Full(20));
        let mut bare = Reply::from(ok).compress(&head);
        bare.for_method(&crate::Method::HEAD);
        assert_eq!(bare.outgoing_body(), crate::OutgoingBody::Empty);
    }

    #[test]
    fn compression_keeps_the_bytes_described_by_trailers() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let ok = crate::FinalStatus::OK;
        let mut reply = Reply::stream(ok, None, Cursor::new(b"abc"))
            .trailers(async { Ok(crate::web::Trailers::new().field("etag", "\"plain\"")) })
            .compress(&head);
        assert!(reply.response().header_value("content-encoding").is_none());
        let trailers = reply.take_trailers(true).unwrap();
        let mut bytes = Vec::new();
        reply.write_to(&mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
        let fields = block_on(trailers).unwrap();
        assert_eq!(
            fields.checked().unwrap().fields().collect::<Vec<_>>(),
            [("etag", &b"\"plain\""[..])]
        );
    }

    #[test]
    fn compression_checks_list_members_and_unencoded_length() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: , gzip,\r\nAccept-Encoding: identity;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let response = crate::Head::new(crate::FinalStatus::OK)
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
