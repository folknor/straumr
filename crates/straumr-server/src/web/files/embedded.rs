use super::{
    Conditions, ContentCoding, MediaType, Negotiated, Reply, Representation, StrongTag,
    method_refusal,
};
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
/// assert!(Embedded::new(straumr_server::web::MediaType::new("text/html").unwrap(), PAGE).is_ok());
/// ```
#[derive(Clone)]
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: ContentCoding,
    pub etag: StrongTag<'static>,
}
/// Invalid resource metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    DuplicateCoding,
    DuplicateTag,
}
impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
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
    mime: MediaType<'a>,
    variants: Vec<Asset>,
}
impl<'a> Embedded<'a> {
    /// Check that no two assets share a coding or a tag,
    /// once before serving.
    pub fn new(
        mime: MediaType<'a>,
        assets: impl IntoIterator<Item = Asset>,
    ) -> Result<Self, AssetError> {
        let mut set = Self {
            mime,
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

    /// Serves the variant that the client likes best, by [`ranked`](crate::web::coding::ranked). If it accepts none
    /// of them, that is a 406. A client that sends no `Accept-Encoding` gets the identity variant,
    /// or if there is none a compressed one, with gzip before br and zstd.
    pub fn serve(&self, conditions: Conditions<'_>) -> Reply {
        let h = &conditions.head;
        if let Some(reply) = method_refusal(h) {
            return reply;
        }
        let negotiation = Negotiated::of(h);
        let Some(asset) = negotiation
            .ranked()
            .find_map(|coding| self.variants.iter().find(|a| a.encoding == coding))
        else {
            return negotiation.unavailable(None);
        };
        let meta = Representation {
            negotiated: true,
            len: asset.data.len() as u64,
            tag: &asset.etag,
            modified: None,
            encoding: asset.encoding,
            mime: self.mime,
        };
        // An asset has no modification time, so no date is compared with one.
        meta.answer(conditions, |r, s, n| {
            #[expect(
                clippy::expect_used,
                reason = "the range was cut to the length of the asset, which is a `usize`"
            )]
            let [start, end] = [s, s + n].map(|at| usize::try_from(at).expect("within the asset"));
            r.body(&asset.data[start..end]).into()
        })
    }
}
