//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{
    Reply,
    coding::{ranked, unavailable},
    conditional::{self, ByteRange, Plan},
};
use crate::{Head, Method, RequestMessage, methods::MethodSet};
use std::io::{self, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};
use straumr_http_core::{ContentCoding, StrongTag};

// Check the method before choosing a coding. The resource supports the
// same methods even when none of its representations is acceptable.
fn method_refusal(h: &RequestMessage<'_>) -> Option<Reply> {
    let methods = MethodSet::of(&[Method::GET]);
    if methods.allows(&h.method()) {
        return None;
    }
    Some(crate::router::method_not_allowed(&methods).into())
}

enum Delivery {
    Empty(Head),
    Whole(Head, u64),
    Partial(Head, ByteRange),
}
impl Delivery {
    fn send(self, body: impl FnOnce(Head, u64, u64) -> Reply) -> Reply {
        match self {
            Self::Empty(r) => r.into(),
            Self::Whole(r, len) => body(r, 0, len),
            Self::Partial(r, span) => body(r, span.start(), span.count()),
        }
    }
}
struct Meta<'a> {
    len: u64,
    tag: &'a StrongTag<'a>,
    modified: Option<SystemTime>,
    encoding: ContentCoding,
    mime: ContentType<'a>,
}
impl Meta<'_> {
    fn plan(&self, h: &RequestMessage<'_>, now: Option<SystemTime>) -> Delivery {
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
            let mut r = super::coding::vary(Head::new(code)).header("etag", self.tag);
            if let Some(d) = &modified {
                r = r.header("last-modified", d.as_str());
            }
            r
        };
        let selected = conditional::Selected {
            tag: Some(self.tag),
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
/// Supply a distinct entity tag for each immutable variant.
/// Supported codings include identity, gzip, br and zstd.
///
/// ```
/// use straumr_http_core::{ContentCoding, StrongTag};
/// use straumr_server::web::files::{Asset, Embedded};
///
/// const PAGE: [Asset; 1] = [Asset {
///     data: b"<p>hello</p>",
///     encoding: ContentCoding::Identity,
///     etag: StrongTag::parse(b"\"page-1\"").unwrap(),
/// }];
/// assert!(Embedded::new("text/html", PAGE).is_ok());
/// ```
#[derive(Clone)]
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: ContentCoding,
    pub etag: StrongTag<'static>,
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
    DuplicateCoding,
    DuplicateTag,
}
impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidContentType => "invalid media type for Content-Type",
            Self::DuplicateCoding => "duplicate embedded content coding",
            Self::DuplicateTag => "embedded variants share an entity tag",
        })
    }
}
impl std::error::Error for AssetError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for AssetError {}

/// Immutable representations of one resource. The publisher must change
/// a tag whenever the bytes it identifies change.
pub struct Embedded<'a> {
    mime: ContentType<'a>,
    variants: Vec<Asset>,
}
impl<'a> Embedded<'a> {
    /// Check the [media type](ContentType), and that no two assets share a coding or a tag,
    /// once before serving.
    pub fn new(mime: &'a str, assets: impl IntoIterator<Item = Asset>) -> Result<Self, AssetError> {
        let mut set = Self {
            mime: ContentType::new(mime)?,
            variants: Vec::new(),
        };
        for asset in assets {
            for other in &set.variants {
                if other.encoding == asset.encoding {
                    return Err(AssetError::DuplicateCoding);
                }
                if other.etag == asset.etag {
                    return Err(AssetError::DuplicateTag);
                }
            }
            set.variants.push(asset);
        }
        Ok(set)
    }

    /// Serves the variant that the client likes best, by [`ranked`]. If it accepts none
    /// of them, that is a 406. A client that sends no `Accept-Encoding` gets the identity variant,
    /// or if there is none a compressed one, with gzip before br and zstd.
    pub fn serve(&self, h: &RequestMessage<'_>) -> Reply {
        if let Some(reply) = method_refusal(h) {
            return reply;
        }
        let Some(asset) =
            ranked(h).find_map(|coding| self.variants.iter().find(|a| a.encoding == coding))
        else {
            return unavailable();
        };
        let meta = Meta {
            len: asset.data.len() as u64,
            tag: &asset.etag,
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
pub use disk::{Directory, FileError, FileOperation, Revision};
