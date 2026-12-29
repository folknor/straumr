//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{
    Reply,
    coding::{ranked, unavailable},
    conditional::{self, ByteRange, Plan},
};
use crate::{Method, MethodSet, RequestHead, Response};
use std::io::{self, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};
use straumr_http_core::ContentCoding;
use straumr_http_core::EntityTag;

// Check the method before choosing a coding. The resource supports the
// same methods even when none of its representations is acceptable.
fn method_refusal(h: &RequestHead<'_>) -> Option<Reply> {
    let methods = MethodSet::of(&[Method::GET]);
    if methods.allows(&h.method()) {
        return None;
    }
    Some(crate::router::method_not_allowed(&methods).into())
}

enum Delivery {
    Empty(Response),
    Whole(Response, u64),
    Partial(Response, ByteRange),
}
impl Delivery {
    fn send(self, body: impl FnOnce(Response, u64, u64) -> Reply) -> Reply {
        match self {
            Self::Empty(r) => r.into(),
            Self::Whole(r, len) => body(r, 0, len),
            Self::Partial(r, span) => body(r, span.start(), span.count()),
        }
    }
}
struct Meta<'a> {
    len: u64,
    tag: &'a str,
    parsed: EntityTag<'a>,
    modified: Option<SystemTime>,
    encoding: ContentCoding,
    mime: ContentType<'a>,
}
impl Meta<'_> {
    fn plan(&self, h: &RequestHead<'_>, now: Option<SystemTime>) -> Delivery {
        use straumr_http_core::HttpDate;
        let m = self
            .modified
            // Use the same date for the field and preconditions even if
            // the publisher's clock runs ahead (RFC 9110 section 8.8.2.1).
            .map(|t| t.min(now.unwrap_or(t)))
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .filter(|&s| s <= HttpDate::MAX_SECONDS);
        let modified = m.map(HttpDate::from_unix_seconds);
        let response = |code| {
            let mut r = Response::new(code)
                .header("vary", "Accept-Encoding")
                .header("etag", self.tag);
            if let Some(d) = &modified {
                r = r.header("last-modified", d.as_str());
            }
            r
        };
        let selected = conditional::Selected {
            tag: Some(self.parsed),
            modified: m.map(conditional::Modified),
            extent: Some(conditional::Extent(self.len)),
        };
        let content = |code| {
            let mut r = response(code)
                .header("accept-ranges", "bytes")
                .header("content-type", self.mime.as_str());
            if self.encoding != ContentCoding::Identity {
                r = r.header("content-encoding", self.encoding.token());
            }
            r
        };
        use crate::FinalStatus as Status;
        match conditional::plan(h, selected, now) {
            Plan::NotModified => Delivery::Empty(response(Status::NOT_MODIFIED)),
            Plan::PreconditionFailed => Delivery::Empty(response(Status::PRECONDITION_FAILED)),
            Plan::Unsatisfiable => Delivery::Empty(
                response(Status::RANGE_NOT_SATISFIABLE)
                    .header("content-range", format!("bytes */{}", self.len)),
            ),
            Plan::Full => Delivery::Whole(content(Status::OK), self.len),
            Plan::Partial(span) => Delivery::Partial(
                content(Status::PARTIAL_CONTENT).header(
                    "content-range",
                    format!(
                        "bytes {}-{}/{}",
                        span.start(),
                        span.end_inclusive(),
                        self.len
                    ),
                ),
                span,
            ),
        }
    }
}
/// Supply a distinct, quoted strong entity tag for each immutable variant.
/// Supported codings include identity, gzip, br and zstd.
#[derive(Clone, Copy)]
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: ContentCoding,
    pub etag: &'static str,
}
/// A media type for the `Content-Type` of a file, checked when it is made. So a mistake shows
/// at setup, and not as a 500 for each request.
///
/// ```
/// use straumr_server::web::files::{AssetError, ContentType};
///
/// assert!(ContentType::new("text/html; charset=utf-8").is_ok());
/// for bad in ["", "html", "text/html; charset", "text/plain\r\nx: y"] {
///     assert_eq!(ContentType::new(bad), Err(AssetError::InvalidContentType));
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentType<'a>(&'a str);
impl<'a> ContentType<'a> {
    /// `type/subtype`, with any parameters behind it (RFC 9110 section 8.3.1).
    pub fn new(value: &'a str) -> Result<Self, AssetError> {
        let field = straumr_http_core::grammar::is_field_value(value.as_bytes());
        if !field || value.trim_ascii() != value || !super::media::is_media_type(value) {
            return Err(AssetError::InvalidContentType);
        }
        Ok(Self(value))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[test]
fn a_content_type_is_one_well_formed_media_type() {
    for value in [
        "",
        "  ",
        "text",
        "text/",
        "/plain",
        "text/plain ",
        "text/plain, text/html",
        "text/plain; charset",
        "text/plain; x=\"open",
        "text/plain\r\nx: y",
        "text/plain; x=\"\0\"",
    ] {
        assert_eq!(
            ContentType::new(value),
            Err(AssetError::InvalidContentType),
            "{value:?}"
        );
    }
    for value in [
        "text/plain",
        "text/plain; charset=utf-8",
        "a/b+c; d=\"e, f\"",
    ] {
        assert_eq!(ContentType::new(value).map(ContentType::as_str), Ok(value));
    }
}

/// Invalid resource metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    InvalidContentType,
    InvalidStrongTag,
    DuplicateCoding,
    DuplicateTag,
}
impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidContentType => "invalid media type for Content-Type",
            Self::InvalidStrongTag => "expected a quoted strong entity tag",
            Self::DuplicateCoding => "duplicate embedded content coding",
            Self::DuplicateTag => "embedded variants share an entity tag",
        })
    }
}
impl std::error::Error for AssetError where Self: Send + Sync + 'static {}

/// Immutable representations of one resource. The publisher must change
/// a tag whenever the bytes it identifies change.
pub struct Embedded<'a> {
    mime: ContentType<'a>,
    variants: Vec<(Asset, EntityTag<'static>)>,
}
impl<'a> Embedded<'a> {
    /// Check the [media type](ContentType), codings and validators once before serving.
    pub fn new(mime: &'a str, assets: &[Asset]) -> Result<Self, AssetError> {
        let mut set = Self {
            mime: ContentType::new(mime)?,
            variants: Vec::new(),
        };
        for &asset in assets {
            let tag = EntityTag::parse(asset.etag.as_bytes())
                .filter(|_| !asset.etag.starts_with("W/"))
                .ok_or(AssetError::InvalidStrongTag)?;
            for (other, parsed) in &set.variants {
                if other.encoding == asset.encoding {
                    return Err(AssetError::DuplicateCoding);
                }
                if *parsed == tag {
                    return Err(AssetError::DuplicateTag);
                }
            }
            set.variants.push((asset, tag));
        }
        Ok(set)
    }

    /// Serves the variant that the client likes best, by [`ranked`]. If it accepts none
    /// of them, that is a 406. A client that sends no `Accept-Encoding` gets the identity variant,
    /// or if there is none a compressed one, with gzip before br and zstd.
    pub fn serve(&self, h: &RequestHead<'_>) -> Reply {
        if let Some(reply) = method_refusal(h) {
            return reply;
        }
        let Some((asset, parsed)) =
            ranked(h).find_map(|coding| self.variants.iter().find(|(a, _)| a.encoding == coding))
        else {
            return unavailable();
        };
        let meta = Meta {
            len: asset.data.len() as u64,
            tag: asset.etag,
            parsed: *parsed,
            modified: None,
            encoding: asset.encoding,
            mime: self.mime,
        };
        // An asset has no modification time, so no date is compared with one.
        meta.plan(h, None).send(|r, s, n| {
            #[expect(
                clippy::expect_used,
                reason = "the range was cut to the length of the asset, which is a `usize`"
            )]
            let [start, end] = [s, s + n].map(|at| usize::try_from(at).expect("within the asset"));
            r.body(&asset.data[start..end]).into()
        })
    }
}

mod disk;
pub use disk::{Directory, FileError, FileOperation};
