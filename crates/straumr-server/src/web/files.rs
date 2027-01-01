//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{
    MediaType, Reply,
    coding::{ranked, unavailable},
    conditional::{self, Conditions, Plan},
};
use crate::{Head, Method, RequestMessage, methods::MethodSet};
use std::time::SystemTime;
use straumr_base::time::UnixTime;
use straumr_http_core::{ContentCoding, EntityTag, StrongTag, range::ContentRange};

// Check the method before choosing a coding. The resource supports the
// same methods even when none of its representations is acceptable.
fn method_refusal(h: &RequestMessage<'_>) -> Option<Reply> {
    let methods = MethodSet::of(&[Method::GET]);
    if methods.allows(&h.method()) {
        return None;
    }
    Some(crate::router::method_not_allowed(&methods).into())
}

/// One selected GET or HEAD representation. Length and validators belong
/// to this coding. Mark negotiation even for identity when the choice
/// depended on Accept-Encoding.
pub struct Representation<'a> {
    pub len: u64,
    pub tag: &'a EntityTag<'a>,
    pub modified: Option<SystemTime>,
    pub encoding: ContentCoding,
    pub mime: MediaType<'a>,
    pub negotiated: bool,
}
impl Representation<'_> {
    /// Supply the head, first byte and count to the body builder only for
    /// 200 and 206. HEAD uses the same declaration and suppresses its bytes
    /// in the writer. Other methods receive 405 before conditions are applied.
    pub fn answer(
        &self,
        conditions: Conditions<'_>,
        body: impl FnOnce(Head, u64, u64) -> Reply,
    ) -> Reply {
        if let Some(reply) = method_refusal(&conditions.head) {
            return reply;
        }
        let now = conditions.now;
        use straumr_http_core::HttpDate;
        let m = self
            .modified
            .map(UnixTime::from)
            // Use the same date for the field and preconditions even if
            // the publisher's clock runs ahead (RFC 9110 section 8.8.2.1).
            .map(|t| t.min(now.unwrap_or(t)))
            .map(UnixTime::second)
            .filter(|t| HttpDate::is_representable(*t));
        let modified = m.map(HttpDate::clamped);
        let response = |code| {
            let mut r = Head::new(code).header("etag", self.tag);
            if self.negotiated {
                r = super::coding::vary(r);
            }
            if let Some(d) = &modified {
                r = r.header("last-modified", d.as_str());
            }
            r
        };
        let selected = conditional::Selected {
            tag: Some(self.tag),
            modified: m,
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
        match conditional::plan(conditions, selected) {
            Plan::NotModified => response(Status::NOT_MODIFIED).into(),
            Plan::PreconditionFailed => response(Status::PRECONDITION_FAILED).into(),
            Plan::Unsatisfiable => response(Status::RANGE_NOT_SATISFIABLE)
                .header(
                    "content-range",
                    ContentRange::unsatisfied(self.len).to_string(),
                )
                .into(),
            Plan::Full => body(content(Status::OK), 0, self.len),
            Plan::Partial(span) => {
                #[expect(clippy::expect_used, reason = "plan resolves against this same length")]
                let field = ContentRange::part(span, Some(self.len))
                    .expect("range clipped to selected representation");
                body(
                    content(Status::PARTIAL_CONTENT).header("content-range", field.to_string()),
                    span.start(),
                    span.count(),
                )
            }
        }
    }
}

mod embedded;
pub use embedded::{Asset, AssetError, Embedded};
mod disk;
pub use disk::{Directory, FileError, FileOperation, Revision, RootError};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_representation_only_builds_bodies_for_success() {
        let tag = EntityTag::parse(b"W/\"a\"").unwrap();
        let variant = Representation {
            len: 0,
            tag: &tag,
            modified: None,
            encoding: ContentCoding::Identity,
            negotiated: false,
            mime: MediaType::new("text/plain").unwrap(),
        };
        for (method, fields, status) in [
            (Method::GET, "If-None-Match: *", 304),
            (Method::GET, "If-Match: \"a\"", 412),
            (Method::GET, "Range: bytes=0-", 416),
            (Method::QUERY, "If-None-Match: *", 405),
            (Method::GET, "", 200),
        ] {
            let request = crate::web::test_head(&method, fields);
            let conditions = Conditions::new(request.view(), &crate::Clocks::default());
            let mut called = false;
            let reply = variant.answer(conditions, |head, start, count| {
                called = true;
                assert_eq!((start, count), (0, 0));
                head.into()
            });
            assert_eq!(reply.response().status(), status);
            assert_eq!(called, status == 200);
            assert!(reply.response().header_value("vary").is_none());
        }
    }
}
