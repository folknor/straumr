use super::{Reader, Reply, ReplyBody, Source, SyncReader, coding::score};
use crate::{OutgoingBody, RequestHead, Response};
use futures_lite::{AsyncRead, io::Cursor};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use straumr_http_core::BodyLength;
mod crc;
mod encoder;
mod huffman;
mod progress;
use progress::{Progress, Status};

enum Codec {
    Gzip(Box<encoder::Deflater>, crc::Crc32),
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
    gzip: Vec<Box<encoder::Deflater>>,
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
            None => Box::new(encoder::Deflater::fast()),
        };
        Self::Gzip(enc, crc::Crc32::new())
    }
    fn zstd(level: mzstd::Level) -> Option<Self> {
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
            return Some(Self::Zstd(level, enc));
        }
        let cfg = mzstd::EncoderConfig::default().with_level(level);
        let enc = mzstd::Compressor::new(cfg).ok()?;
        Some(Self::Zstd(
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

struct Encoded<S> {
    source: S,
    codec: Pooled,
    left: Option<BodyLength>,
    output: Cursor<Vec<u8>>,
    done: bool,
}
impl<S> Encoded<S> {
    fn push(&mut self, mut data: &[u8]) -> io::Result<()> {
        let end = data.is_empty();
        // Compression changes the wire length. Count source bytes before
        // they enter the codec, independently of the chunked wire encoder.
        if let Some(length) = &mut self.left {
            length
                .consume(data.len())
                .map_err(|_| io::ErrorKind::InvalidData)?;
            if end {
                length.finish().map_err(|_| io::ErrorKind::UnexpectedEof)?;
            }
        }
        self.output.set_position(0);
        let out = self.output.get_mut();
        out.clear();
        let mut block = [0; super::drive::BLOCK];
        let Some(codec) = &mut self.codec.0 else {
            return Err(io::Error::other("encoder already released"));
        };
        loop {
            let (used, made, more) = match codec {
                Codec::Gzip(enc, crc) => {
                    let flush = if end {
                        encoder::Flush::Finish
                    } else {
                        encoder::Flush::None
                    };
                    let p = enc.compress(data, &mut block, flush)?;
                    crc.update(&data[..p.consumed]);
                    (p.consumed, p.produced, p.status == Status::NeedsOutput)
                }
                Codec::Zstd(_, enc) => {
                    let op = if end {
                        mzstd::Operation::End
                    } else {
                        mzstd::Operation::Continue
                    };
                    let p = enc
                        .process(data, &mut block, op)
                        .map_err(io::Error::other)?;
                    (
                        p.consumed,
                        p.produced,
                        p.status == mzstd::EncoderStatus::NeedsOutput,
                    )
                }
            };
            out.extend_from_slice(&block[..made]);
            data = &data[used..];
            if !more && data.is_empty() {
                break;
            }
            if made == 0 && used == 0 {
                return Err(io::Error::other("stalled encoder"));
            }
        }
        if end && let Codec::Gzip(_, crc) = codec {
            out.extend_from_slice(&crc.finish().to_le_bytes());
            out.extend_from_slice(&crc.len().to_le_bytes()[..4]);
        }
        self.done = end;
        Ok(())
    }
}
impl io::Read for Encoded<SyncReader> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        loop {
            let at = self.output.position();
            let start = usize::try_from(at).map_err(io::Error::other)?;
            let n = io::Read::read(&mut &self.output.get_ref()[start..], b)?;
            self.output.set_position(at + n as u64);
            if n > 0 || self.done || b.is_empty() {
                return Ok(n);
            }
            let mut input = [0; super::drive::BLOCK];
            let n = self.source.read(&mut input)?;
            self.push(&input[..n])?;
        }
    }
}
impl AsyncRead for Encoded<Reader> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = ready!(Pin::new(&mut self.output).poll_read(cx, b))?;
            if n > 0 || self.done || b.is_empty() {
                return Poll::Ready(Ok(n));
            }
            let mut input = [0; super::drive::BLOCK];
            let n = ready!(Pin::new(&mut self.source).poll_read(cx, &mut input))?;
            self.push(&input[..n])?;
            if self.output.get_ref().is_empty() && !self.done {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}
/// Optional metadata for the gzip member and the zstd compression level.
#[derive(Clone, Copy, Debug)]
pub struct Compression {
    /// Compression level used when the client selects zstd.
    pub zstd_level: i32,
    /// Modification time stored in the gzip header, in Unix seconds.
    /// Zero omits the timestamp.
    pub gzip_mtime: u32,
    /// Gzip operating system byte. The default, 255, indicates an unknown OS.
    pub gzip_os: u8,
}
impl Default for Compression {
    fn default() -> Self {
        Self {
            zstd_level: 1,
            gzip_mtime: 0,
            gzip_os: 255,
        }
    }
}

impl Reply {
    /// Negotiate compression for a finite public representation. Encoders buffer
    /// input, so leave live subscriptions uncompressed. Do not enable for
    /// replies mixing secrets with reflected input. Caller-provided validators
    /// and integrity fields describe the original bytes, so skip those replies.
    pub fn compress(self, h: &RequestHead<'_>) -> Self {
        self.compress_with(h, Compression::default())
    }

    /// Negotiate compression with a caller-selected zstd level. An invalid
    /// level is exposed through the reply error when zstd is selected.
    pub fn compress_with_zstd_level(self, h: &RequestHead<'_>, zstd_level: i32) -> Self {
        self.compress_with(
            h,
            Compression {
                zstd_level,
                ..Compression::default()
            },
        )
    }

    /// Negotiate compression with caller-selected gzip metadata and zstd level.
    pub fn compress_with(mut self, h: &RequestHead<'_>, options: Compression) -> Self {
        let r = &self.response;
        if r.status() != 200 || r.header_value("content-encoding").is_some() {
            return self;
        }
        let allowed = !matches!(self.body, ReplyBody::Upgrade(_))
            && [
                "etag",
                "content-range",
                "digest",
                "content-digest",
                "content-md5",
            ]
            .iter()
            .all(|k| r.header_value(k).is_none())
            && !r.header_value("content-type").is_some_and(|s| {
                // Content-Type is one media type. Only its prefix before
                // the first parameter matters here.
                s.split(|&b| b == b';')
                    .next()
                    .unwrap()
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"text/event-stream")
            })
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
        let identity = score(h, "identity");
        let gzip = score(h, "gzip");
        let zstd = score(h, "zstd");
        if gzip.max(zstd) < identity || gzip.max(zstd) == 0 {
            return if identity == 0 {
                Response::new(406).header("vary", "Accept-Encoding").into()
            } else {
                self
            };
        }
        let (name, codec, prefix) = if zstd >= gzip {
            let codec = mzstd::Level::try_from(options.zstd_level)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid zstd compression level",
                    )
                })
                .and_then(|level| {
                    Codec::zstd(level)
                        .ok_or_else(|| io::Error::other("compression encoder setup failed"))
                });
            let codec = match codec {
                Ok(codec) => codec,
                Err(error) => {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::ServerCompressionSetupFailed {
                            kind: error.kind(),
                        }
                    );
                    return error.into();
                }
            };
            ("zstd", codec, vec![])
        } else {
            let mut header = vec![31, 139, 8, 0];
            header.extend_from_slice(&options.gzip_mtime.to_le_bytes());
            // XFL=4 describes the fixed fast deflate encoder.
            header.extend_from_slice(&[4, options.gzip_os]);
            ("gzip", Codec::gzip(), header)
        };
        let codec = Pooled(Some(codec));
        let (source, left) = match self.body {
            ReplyBody::Buffered => {
                let bytes = self.response.take_body().unwrap();
                (Source::Async(Box::new(Cursor::new(bytes))), None)
            }
            ReplyBody::Stream(source) => {
                let left = match self.response.outgoing_body() {
                    OutgoingBody::Length(n) => Some(BodyLength::new(n)),
                    _ => None,
                };
                (source, left)
            }
            ReplyBody::Upgrade(_) => unreachable!("excluded before negotiation"),
        };
        let response = self.response.header("content-encoding", name);
        let output = Cursor::new(prefix);
        let done = false;
        match source {
            Source::Blocking(source) => Reply::reader(
                response,
                None,
                Encoded {
                    source,
                    codec,
                    left,
                    output,
                    done,
                },
            ),
            Source::Async(source) => Reply::stream(
                response,
                None,
                Encoded {
                    source,
                    codec,
                    left,
                    output,
                    done,
                },
            ),
            source => Reply::body(
                response,
                None,
                Source::Transform(Box::new(move |workers, threads, info| {
                    Ok(Box::new(Encoded {
                        source: source.try_into_async(workers, threads, info)?,
                        codec,
                        left,
                        output,
                        done,
                    }))
                })),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::{AsyncReadExt, future::block_on};
    use straumr_http_core::{ServerConn, ServerEvent};

    #[test]
    fn compression_checks_list_members_and_unencoded_length() {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: , gzip,\r\nAccept-Encoding: identity;q=0\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        let response = Response::new(200).header("Cache-Control", r#"example="x,no-transform,y""#);
        let denied = Reply::from(
            response
                .clone()
                .header("cache-control", "public, NO-TRANSFORM"),
        )
        .compress(&head);
        assert!(denied.response().header_value("content-encoding").is_none());
        for (len, expected) in [
            (2, io::ErrorKind::InvalidData),
            (4, io::ErrorKind::UnexpectedEof),
        ] {
            let reply =
                Reply::stream(response.clone(), Some(len), Cursor::new(b"abc")).compress(&head);
            assert_eq!(
                reply.response().header_value("content-encoding"),
                Some(&b"gzip"[..])
            );
            let error = block_on(reply.into_reader().read_to_end(&mut Vec::new())).unwrap_err();
            assert_eq!(error.kind(), expected);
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
        assert_eq!(score(&head, "gzip"), 0);
    }
}
