use super::{App, Reply, ReplyBody, coding::Preferences, filter::BodyFilter};
use crate::RequestHead;
use std::io;
use straumr_http_core::ContentCoding;
mod deflate;
mod huffman;

enum Codec {
    Gzip(Box<deflate::Deflater>, crc32fast::Hasher),
    Zstd(mzstd::Level, Box<mzstd::EncoderSessionOwned>),
}

/// Encoders kept per codec on each thread. A gzip encoder holds a few
/// hundred KiB of zeroed tables and a zstd one its context, so building one
/// per response is the costliest allocation in the web layer, and its large
/// blocks go through `mmap` under glibc. Threads are pooled by every driver,
/// so the bound is this many per codec per thread, whatever the global
/// allocator.
const KEEP: usize = 2;

#[derive(Default)]
struct Spare {
    #[expect(
        clippy::vec_box,
        reason = "The cache retains the same boxed encoder that the active codec owns"
    )]
    gzip: Vec<Box<deflate::Deflater>>,
    zstd: Vec<(mzstd::Level, Box<mzstd::EncoderSessionOwned>)>,
}
thread_local! {
    static SPARE: std::cell::RefCell<Spare> = std::cell::RefCell::default();
}

impl Codec {
    fn gzip() -> Self {
        let spare = SPARE.try_with(|s| s.borrow_mut().gzip.pop()).ok().flatten();
        let enc = match spare {
            Some(mut enc) => {
                enc.reset();
                enc
            }
            None => Box::new(deflate::Deflater::new()),
        };
        Self::Gzip(enc, crc32fast::Hasher::new())
    }
    fn zstd(level: mzstd::Level) -> io::Result<Self> {
        let spare = SPARE
            .try_with(|s| {
                let mut spare = s.borrow_mut();
                let index = spare.zstd.iter().position(|(cached, _)| *cached == level)?;
                Some(spare.zstd.swap_remove(index).1)
            })
            .ok()
            .flatten();
        if let Some(mut enc) = spare {
            enc.reinit(Default::default());
            return Ok(Self::Zstd(level, enc));
        }
        let cfg = mzstd::EncoderConfig::default().with_level(level);
        // It refuses only a configuration, and this is none of those.
        let enc = mzstd::Compressor::new(cfg).map_err(io::Error::other)?;
        Ok(Self::Zstd(
            level,
            Box::new(enc.into_session(Default::default())),
        ))
    }
}

/// Hands its encoder to the spares of whichever thread drops the reply, so
/// it is reused there rather than freed across threads.
struct Pooled(Option<Codec>);
impl Drop for Pooled {
    fn drop(&mut self) {
        let Some(codec) = self.0.take() else { return };
        let _try_with_result = SPARE.try_with(|s| {
            let Ok(mut s) = s.try_borrow_mut() else {
                return;
            };
            match codec {
                Codec::Gzip(enc, _) if s.gzip.len() < KEEP => s.gzip.push(enc),
                Codec::Zstd(level, enc) if s.zstd.len() < KEEP => s.zstd.push((level, enc)),
                _ => {}
            }
        });
    }
}

/// What a reply is encoded with. The encoder itself is taken where the body
/// starts, which may be another thread, or never.
#[derive(Clone, Copy)]
enum Setup {
    Gzip { mtime: u32, os: u8 },
    Zstd(ZstdLevel),
}
impl Setup {
    /// The encoder, and what goes out ahead of its output.
    fn start(self, out: &mut Vec<u8>) -> io::Result<Codec> {
        match self {
            Self::Gzip { mtime, os } => {
                out.extend_from_slice(&[31, 139, 8, 0]);
                out.extend_from_slice(&mtime.to_le_bytes());
                // XFL=4 stands for the fastest algorithm.
                out.extend_from_slice(&[4, os]);
                Ok(Codec::gzip())
            }
            Self::Zstd(level) => Codec::zstd(level.0),
        }
    }
}
struct Encoder {
    setup: Setup,
    codec: Pooled,
}
impl Encoder {
    fn run(&mut self, data: &[u8], end: bool, out: &mut Vec<u8>) -> io::Result<()> {
        let codec = match &mut self.codec.0 {
            Some(codec) => codec,
            none => none.insert(self.setup.start(out)?),
        };
        match codec {
            Codec::Gzip(enc, crc) => {
                crc.update(data);
                enc.push(data, out);
                if end {
                    enc.finish(out);
                    out.extend_from_slice(&crc.clone().finalize().to_le_bytes());
                    out.extend_from_slice(&enc.len().to_le_bytes());
                }
                Ok(())
            }
            Codec::Zstd(_, enc) => zstd(enc, data, end, out),
        }
    }
}
fn zstd(
    enc: &mut mzstd::EncoderSessionOwned,
    mut data: &[u8],
    end: bool,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let op = if end {
        mzstd::Operation::End
    } else {
        mzstd::Operation::Continue
    };
    let mut block = [0; super::drive::BLOCK];
    loop {
        let p = enc
            .process(data, &mut block, op)
            .map_err(io::Error::other)?;
        out.extend_from_slice(&block[..p.produced]);
        data = &data[p.consumed..];
        if p.status != mzstd::EncoderStatus::NeedsOutput && data.is_empty() {
            return Ok(());
        }
        if p.produced == 0 && p.consumed == 0 {
            return Err(io::Error::other("stalled encoder"));
        }
    }
}
impl BodyFilter for Encoder {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.run(data, false, out)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.run(&[], true, out)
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
        Self::new(1).expect("there is a level 1")
    }
}

/// How replies are compressed, and which are worth it.
#[derive(Clone, Copy, Debug)]
pub struct Compression {
    /// Compression level used when the client selects zstd.
    pub zstd_level: ZstdLevel,
    /// Modification time stored in the gzip header, in Unix seconds.
    /// Zero omits the timestamp.
    pub gzip_mtime: u32,
    /// Gzip operating system byte. The default, 255, indicates an unknown OS.
    pub gzip_os: u8,
    /// The shortest body to compress, where the length is known. By default that
    /// is 256 bytes. JSON of 200 bytes gets about 45 shorter, and the headers and
    /// chunks of a compressed reply take that up again.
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
            zstd_level: ZstdLevel::default(),
            gzip_mtime: 0,
            gzip_os: 255,
            min_length: 256,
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
    /// An encoder gives nothing until it has a block, which for gzip is 64 KiB
    /// of the body, and a flush does not change that. And the length of a compressed reply gives a secret away that is in it
    /// beside something an attacker may choose. A route with a live stream or
    /// such a secret says `cache-control: no-transform`, which also keeps a
    /// proxy from compressing it. The event streams of this crate have it.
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

    /// Compress a 200 with gzip or zstd, whichever the client prefers. Encoders
    /// hold input back, so leave live streams alone, and replies that have a
    /// secret beside something reflected from the request.
    /// [`App::compress`] does this for all replies of an app.
    ///
    /// A reply stays as it is, whatever the client accepts, if it has a
    /// `content-encoding` or a `content-range`, is a `text/event-stream`, says
    /// `cache-control: no-transform`, or has validators or digests, since those
    /// describe the bytes there are. All others vary by `accept-encoding`, and a
    /// client that accepts nothing on offer gets a 406.
    ///
    /// A body that is too short or not
    /// [worth it](Compression::worth_compressing) is sent as it is, but not to a
    /// client that refuses that.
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
            let value = value.split(|&b| b == b';').next()?;
            Some(std::str::from_utf8(value).ok()?.trim().to_ascii_lowercase())
        });
        let allowed = !matches!(self.body, ReplyBody::Upgrade(_))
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
        let setup = match accepts.ranked().find(|c| *c != ContentCoding::Br) {
            Some(ContentCoding::Zstd) => Setup::Zstd(options.zstd_level),
            Some(ContentCoding::Gzip) => Setup::Gzip {
                mtime: options.gzip_mtime,
                os: options.gzip_os,
            },
            Some(ContentCoding::Identity) => return self,
            // It stands in for this reply, and varies by all that this one does.
            Some(ContentCoding::Br) | None => {
                let refusal = crate::Response::new(crate::FinalStatus::NOT_ACCEPTABLE);
                let refusal = self
                    .response
                    .header_fields()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(b"vary"))
                    .fold(refusal, |refusal, (_, value)| refusal.header("vary", value));
                self.replace(refusal);
                return self;
            }
        };
        let coding = match setup {
            Setup::Zstd(_) => ContentCoding::Zstd,
            Setup::Gzip { .. } => ContentCoding::Gzip,
        };
        self.header("content-encoding", coding.token())
            .filter_body(Encoder {
                setup,
                codec: Pooled(None),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{super::coding::ranked, *};
    use futures_lite::{AsyncReadExt, future::block_on, io::Cursor};
    use straumr_http_core::{ServerConn, ServerEvent};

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
