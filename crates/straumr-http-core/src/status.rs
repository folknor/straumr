//! HTTP status registry, wire range and operation-specific subsets.
use crate::method::Kind;
use std::num::NonZeroU16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Status(NonZeroU16);
/// Method policy applicable when following a redirect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectKind {
    MayRewritePost,
    SeeOther,
    Preserve,
}

impl Status {
    const fn handoff_candidate(self) -> Option<HandOff> {
        match self {
            SWITCHING_PROTOCOLS => Some(HandOff::Upgrade),
            _ if matches!(self.class(), StatusClass::Success) => Some(HandOff::Tunnel),
            _ => None,
        }
    }

    /// Semantics of this response to the given request.
    pub fn response_to(self, method: &crate::Method) -> ResponseKind {
        response_kind(Kind::from(method), self)
    }
    pub const fn redirect(self) -> Option<RedirectKind> {
        match self {
            MOVED_PERMANENTLY | FOUND => Some(RedirectKind::MayRewritePost),
            SEE_OTHER => Some(RedirectKind::SeeOther),
            TEMPORARY_REDIRECT | PERMANENT_REDIRECT => Some(RedirectKind::Preserve),
            _ => None,
        }
    }
    pub const fn new(code: u16) -> Option<Self> {
        if code < 100 || code > 599 {
            return None;
        }
        match NonZeroU16::new(code) {
            Some(code) => Some(Self(code)),
            None => None,
        }
    }
    pub const fn as_u16(self) -> u16 {
        self.0.get()
    }
    pub const fn class(self) -> StatusClass {
        match self.as_u16() / 100 {
            1 => StatusClass::Informational,
            2 => StatusClass::Success,
            3 => StatusClass::Redirection,
            4 => StatusClass::ClientError,
            _ => StatusClass::ServerError,
        }
    }
    pub const fn is_informational(self) -> bool {
        self.as_u16() < 200
    }
    pub const fn is_redirect(self) -> bool {
        self.redirect().is_some()
    }
    /// Whether any ordinary request can have content in this response.
    pub const fn allows_content(self) -> bool {
        let kind = response_kind(Kind::Get, self);
        matches!(kind, ResponseKind::Body) && !must_be_empty(kind, self)
    }
    pub const fn has_complete_representation(self) -> bool {
        self.allows_content() && self.as_u16() != PARTIAL_CONTENT.as_u16()
    }
    /// Empty for unassigned and reserved codes.
    pub const fn reason(self) -> &'static str {
        phrase(self)
    }
}

macro_rules! display_code {
    ($name:ident) => {
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.as_u16().fmt(f)
            }
        }
        impl PartialEq<u16> for $name {
            fn eq(&self, other: &u16) -> bool {
                self.as_u16() == *other
            }
        }
    };
}
display_code!(Status);
macro_rules! subset {
    ($name:ident, $codes:pat) => {
        #[doc=concat!("HTTP status restricted to ", stringify!($codes), ".")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name(Status);
        impl $name {
            pub const fn new(code: u16) -> Option<Self> {
                if matches!(code, $codes) {
                    Some(Self(Status::new(code).unwrap()))
                } else {
                    None
                }
            }
            pub const fn as_status(self) -> Status {
                self.0
            }
            pub const fn as_u16(self) -> u16 {
                self.0.as_u16()
            }
        }
        impl From<$name> for Status {
            fn from(code: $name) -> Self {
                code.0
            }
        }
        display_code!($name);
    };
}
subset!(FinalStatus, 200..=599);
subset!(AnswerStatus, 101 | 200..=599);
impl From<FinalStatus> for AnswerStatus {
    fn from(status: FinalStatus) -> Self {
        Self(status.0)
    }
}
impl PartialEq<FinalStatus> for AnswerStatus {
    fn eq(&self, other: &FinalStatus) -> bool {
        self.0 == other.0
    }
}
subset!(InterimStatus, 102..=199);
subset!(RefusalStatus, 400..=599);

impl AnswerStatus {
    /// A candidate still needs the actual request and protocol checked.
    pub const fn handoff_candidate(self) -> Option<HandOff> {
        self.0.handoff_candidate()
    }
    pub const fn switches_protocols(self) -> bool {
        matches!(self.handoff_candidate(), Some(HandOff::Upgrade))
    }
}

#[test]
fn disposition_and_content_cover_all_statuses() {
    for code in 100..=599 {
        let status = Status::new(code).unwrap();
        let kind = status.response_to(&crate::Method::GET);
        assert_eq!(kind.is_interim(), matches!(code, 100 | 102..=199));
        assert_eq!(kind == ResponseKind::Continue, code == 100);
        assert_eq!(FinalStatus::new(code).is_some(), code >= 200);
        if let Some(f) = AnswerStatus::new(code) {
            assert_eq!(f.switches_protocols(), code == 101);
            assert_eq!(
                f.handoff_candidate().is_some(),
                matches!(code, 101 | 200..=299)
            );
            assert_eq!(
                status.allows_content(),
                !matches!(code, 101 | 204 | 205 | 304)
            );
        }
    }
}

impl From<RefusalStatus> for FinalStatus {
    fn from(code: RefusalStatus) -> Self {
        Self(code.0)
    }
}

macro_rules! registry {
    ($(($code:literal, $name:ident, $phrase:literal, $($range:ident)*)),* $(,)?) => {
        $(
            #[doc = concat!("`", stringify!($code), " ", $phrase, "`")]
            pub const $name: Status = Status::new($code).unwrap();
            $(impl $range {
                #[doc = concat!(stringify!($code), " ", $phrase)]
                pub const $name: Self = Self::new($code).unwrap();
            })*
        )*

        const fn phrase(status: Status) -> &'static str {
            match status.as_u16() {
                $($code => $phrase,)*
                _ => "",
            }
        }

        /// The whole status line, `HTTP/1.1 <code> <phrase>` CRLF, for a
        /// registered code, built at compile time so a response head starts
        /// with one copy.
        #[inline]
        pub(crate) const fn status_line(status: Status) -> Option<&'static [u8]> {
            match status.as_u16() {
                $($code => Some(
                    concat!("HTTP/1.1 ", stringify!($code), " ", $phrase, "\r\n").as_bytes()
                ),)*
                _ => None,
            }
        }

        #[cfg(test)]
        const REGISTERED: &[(u16, &str)] = &[$(($code, $phrase)),*];
    };
}

registry! {
    (100, CONTINUE, "Continue", ),
    (101, SWITCHING_PROTOCOLS, "Switching Protocols", AnswerStatus),
    (102, PROCESSING, "Processing", InterimStatus),
    (103, EARLY_HINTS, "Early Hints", InterimStatus),
    (104, UPLOAD_RESUMPTION_SUPPORTED, "Upload Resumption Supported", InterimStatus),
    (200, OK, "OK", FinalStatus),
    (201, CREATED, "Created", FinalStatus),
    (202, ACCEPTED, "Accepted", FinalStatus),
    (203, NON_AUTHORITATIVE_INFORMATION, "Non-Authoritative Information", FinalStatus),
    (204, NO_CONTENT, "No Content", FinalStatus),
    (205, RESET_CONTENT, "Reset Content", FinalStatus),
    (206, PARTIAL_CONTENT, "Partial Content", FinalStatus),
    (207, MULTI_STATUS, "Multi-Status", FinalStatus),
    (208, ALREADY_REPORTED, "Already Reported", FinalStatus),
    (226, IM_USED, "IM Used", FinalStatus),
    (300, MULTIPLE_CHOICES, "Multiple Choices", FinalStatus),
    (301, MOVED_PERMANENTLY, "Moved Permanently", FinalStatus),
    (302, FOUND, "Found", FinalStatus),
    (303, SEE_OTHER, "See Other", FinalStatus),
    (304, NOT_MODIFIED, "Not Modified", FinalStatus),
    (305, USE_PROXY, "Use Proxy", FinalStatus),
    (307, TEMPORARY_REDIRECT, "Temporary Redirect", FinalStatus),
    (308, PERMANENT_REDIRECT, "Permanent Redirect", FinalStatus),
    (400, BAD_REQUEST, "Bad Request", FinalStatus RefusalStatus),
    (401, UNAUTHORIZED, "Unauthorized", FinalStatus RefusalStatus),
    (402, PAYMENT_REQUIRED, "Payment Required", FinalStatus RefusalStatus),
    (403, FORBIDDEN, "Forbidden", FinalStatus RefusalStatus),
    (404, NOT_FOUND, "Not Found", FinalStatus RefusalStatus),
    (405, METHOD_NOT_ALLOWED, "Method Not Allowed", FinalStatus RefusalStatus),
    (406, NOT_ACCEPTABLE, "Not Acceptable", FinalStatus RefusalStatus),
    (407, PROXY_AUTHENTICATION_REQUIRED, "Proxy Authentication Required", FinalStatus RefusalStatus),
    (408, REQUEST_TIMEOUT, "Request Timeout", FinalStatus RefusalStatus),
    (409, CONFLICT, "Conflict", FinalStatus RefusalStatus),
    (410, GONE, "Gone", FinalStatus RefusalStatus),
    (411, LENGTH_REQUIRED, "Length Required", FinalStatus RefusalStatus),
    (412, PRECONDITION_FAILED, "Precondition Failed", FinalStatus RefusalStatus),
    (413, CONTENT_TOO_LARGE, "Content Too Large", FinalStatus RefusalStatus),
    (414, URI_TOO_LONG, "URI Too Long", FinalStatus RefusalStatus),
    (415, UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type", FinalStatus RefusalStatus),
    (416, RANGE_NOT_SATISFIABLE, "Range Not Satisfiable", FinalStatus RefusalStatus),
    (417, EXPECTATION_FAILED, "Expectation Failed", FinalStatus RefusalStatus),
    (421, MISDIRECTED_REQUEST, "Misdirected Request", FinalStatus RefusalStatus),
    (422, UNPROCESSABLE_CONTENT, "Unprocessable Content", FinalStatus RefusalStatus),
    (423, LOCKED, "Locked", FinalStatus RefusalStatus),
    (424, FAILED_DEPENDENCY, "Failed Dependency", FinalStatus RefusalStatus),
    (425, TOO_EARLY, "Too Early", FinalStatus RefusalStatus),
    (426, UPGRADE_REQUIRED, "Upgrade Required", FinalStatus RefusalStatus),
    (428, PRECONDITION_REQUIRED, "Precondition Required", FinalStatus RefusalStatus),
    (429, TOO_MANY_REQUESTS, "Too Many Requests", FinalStatus RefusalStatus),
    (431, REQUEST_HEADER_FIELDS_TOO_LARGE, "Request Header Fields Too Large", FinalStatus RefusalStatus),
    (451, UNAVAILABLE_FOR_LEGAL_REASONS, "Unavailable For Legal Reasons", FinalStatus RefusalStatus),
    (500, INTERNAL_SERVER_ERROR, "Internal Server Error", FinalStatus RefusalStatus),
    (501, NOT_IMPLEMENTED, "Not Implemented", FinalStatus RefusalStatus),
    (502, BAD_GATEWAY, "Bad Gateway", FinalStatus RefusalStatus),
    (503, SERVICE_UNAVAILABLE, "Service Unavailable", FinalStatus RefusalStatus),
    (504, GATEWAY_TIMEOUT, "Gateway Timeout", FinalStatus RefusalStatus),
    (505, HTTP_VERSION_NOT_SUPPORTED, "HTTP Version Not Supported", FinalStatus RefusalStatus),
    (506, VARIANT_ALSO_NEGOTIATES, "Variant Also Negotiates", FinalStatus RefusalStatus),
    (507, INSUFFICIENT_STORAGE, "Insufficient Storage", FinalStatus RefusalStatus),
    (508, LOOP_DETECTED, "Loop Detected", FinalStatus RefusalStatus),
    (510, NOT_EXTENDED, "Not Extended", FinalStatus RefusalStatus),
    (511, NETWORK_AUTHENTICATION_REQUIRED, "Network Authentication Required", FinalStatus RefusalStatus),
}

/// Status class (RFC 9110 section 15).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusClass {
    /// `1xx`: interim, the request was received and processing continues.
    Informational,
    /// `2xx`: the request was successfully received, understood, and accepted.
    Success,
    /// `3xx`: further action is needed to complete the request.
    Redirection,
    /// `4xx`: the request is wrong or cannot be fulfilled.
    ClientError,
    /// `5xx`: the server failed to fulfil a valid request.
    ServerError,
}

/// How a response transfers an HTTP/1 connection or HTTP/2 stream to another protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandOff {
    /// A successful CONNECT.
    Tunnel,
    /// A 101. The selected protocols are in the response's Upgrade fields.
    Upgrade,
}

/// Response semantics shared by HTTP/1 and HTTP/2. Only `Body` can
/// carry HTTP content. A tunnel can still carry bytes of another protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseKind {
    /// Framing determines how much content follows.
    Body,
    /// HEAD can describe the representation a GET would send.
    Head,
    /// A 304 can describe the length of the selected representation.
    NotModified,
    /// A 100 that may release an upload.
    Continue,
    /// Other provisional responses.
    Interim,
    /// A 204, or a 304 outside a retrieval request.
    NoBody,
    /// A protocol change on the connection (HTTP/1) or stream (HTTP/2).
    HandOff(HandOff),
}

impl ResponseKind {
    pub const fn is_interim(self) -> bool {
        matches!(self, Self::Continue | Self::Interim)
    }
    /// Whether the sender may supply Content-Length (RFC 9110 section 8.6)
    /// or, on HTTP/1.1, Transfer-Encoding (RFC 9112 section 6.1).
    #[must_use]
    pub const fn allows_framing_fields(self) -> bool {
        matches!(self, Self::Body | Self::Head | Self::NotModified)
    }
}

/// Classify a response after validating the status for the protocol.
/// A successful CONNECT establishes a tunnel even for status 204.
#[must_use]
pub(crate) const fn response_kind(method: Kind, status: Status) -> ResponseKind {
    match status.handoff_candidate() {
        Some(HandOff::Upgrade) => return ResponseKind::HandOff(HandOff::Upgrade),
        Some(HandOff::Tunnel) if matches!(method, Kind::Connect) => {
            return ResponseKind::HandOff(HandOff::Tunnel);
        }
        _ => {}
    }
    match (method, status.as_u16()) {
        (_, 100) => ResponseKind::Continue,
        (_, 102..=199) => ResponseKind::Interim,
        (Kind::Get | Kind::Head, 304) => ResponseKind::NotModified,
        (_, 204 | 304) => ResponseKind::NoBody,
        (Kind::Head, _) => ResponseKind::Head,
        _ => ResponseKind::Body,
    }
}

/// Whether a response has to be empty although it is framed like any other:
/// a server generates no content in a 205 (RFC 9110 section 15.3.6). For
/// `HEAD` too, which is told what `GET` would be. The bytes of a tunnel are no
/// content. This binds whoever sends one. A receiver goes by the framing
/// alone, since a peer that gets this wrong would otherwise have its content
/// read as the next response.
#[must_use]
pub(crate) const fn must_be_empty(kind: ResponseKind, status: Status) -> bool {
    status.as_u16() == 205 && !matches!(kind, ResponseKind::HandOff(_))
}

/// Begin an empty refusal. Append additional fields and a final CRLF.
pub fn write_refusal_head<O: crate::Output + ?Sized>(out: &mut O, status: RefusalStatus) {
    write_status_line(out, status.as_status());
    crate::wire::push_framing(
        out,
        crate::body::Encoder::Length(crate::body::BodyLength::new(0)),
    );
    out.put(crate::wire::CLOSE);
}

/// Writes `HTTP/1.1 <code> <phrase>` CRLF: one copy from the compile-time
/// table for a registered code, the parts otherwise (an unregistered code
/// still gets the space after it, RFC 9112 section 4).
#[inline]
pub fn write_status_line<O: crate::Output + ?Sized>(out: &mut O, status: Status) {
    if let Some(line) = status_line(status) {
        out.put(line);
    } else {
        out.put(b"HTTP/1.1 ");
        crate::wire::push_decimal(out, u64::from(status.as_u16()));
        out.put(b" \r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_status_line_table_matches_the_parts_for_every_code() {
        for code in 100..=599u16 {
            let status = Status::new(code).unwrap();
            let mut out = Vec::new();
            write_status_line(&mut out, status);
            let expected = format!("HTTP/1.1 {status} {}\r\n", status.reason());
            assert_eq!(out, expected.as_bytes(), "status {status}");
            assert_eq!(status_line(status).is_some(), !status.reason().is_empty());
        }
    }

    #[test]
    fn test_a_body_follows_as_rfc_9112_6_3_says() {
        let framed = |status, method| {
            let status = Status::new(status).unwrap();
            response_kind(method, status) == ResponseKind::Body
        };
        for status in 100..200 {
            assert!(!framed(status, Kind::Get));
        }
        for method in [Kind::Get, Kind::Post, Kind::Other] {
            assert!(framed(200, method));
            assert!(!framed(204, method));
            // It should have none, and is read like any other all the same.
            assert!(framed(205, method));
            assert!(!framed(304, method));
            assert!(framed(500, method));
        }
        for status in [200, 205, 404, 500] {
            assert!(!framed(status, Kind::Head));
        }
        for status in [200, 204, 205, 299] {
            assert!(!framed(status, Kind::Connect));
        }
        assert!(framed(300, Kind::Connect));
        assert!(framed(407, Kind::Connect));
    }

    #[test]
    fn complete_representation_excludes_empty_and_partial_responses() {
        for status in [
            CONTINUE,
            SWITCHING_PROTOCOLS,
            NO_CONTENT,
            RESET_CONTENT,
            PARTIAL_CONTENT,
            NOT_MODIFIED,
        ] {
            assert!(!status.has_complete_representation(), "{status}");
        }
        assert!(OK.has_complete_representation());
        assert!(NOT_FOUND.has_complete_representation());
    }

    #[test]
    fn test_reason_phrase_registry_has_every_iana_code() {
        // Include the temporary IANA assignment for 104.
        let added = [
            (102, "Processing"),
            (103, "Early Hints"),
            (104, "Upload Resumption Supported"),
            (207, "Multi-Status"),
            (208, "Already Reported"),
            (226, "IM Used"),
            (305, "Use Proxy"),
            (402, "Payment Required"),
            (407, "Proxy Authentication Required"),
            (423, "Locked"),
            (424, "Failed Dependency"),
            (425, "Too Early"),
            (451, "Unavailable For Legal Reasons"),
            (506, "Variant Also Negotiates"),
            (507, "Insufficient Storage"),
            (508, "Loop Detected"),
            (510, "Not Extended"),
            (511, "Network Authentication Required"),
        ];
        for (code, phrase) in added {
            assert_eq!(
                Status::new(code).map_or("", Status::reason),
                phrase,
                "{code}"
            );
        }
        assert_eq!(REGISTERED.len(), 62);
        for &(code, phrase) in REGISTERED {
            assert_eq!(Status::new(code).map_or("", Status::reason), phrase);
            assert!(Status::new(code).is_some());
        }
    }

    #[test]
    fn test_reason_phrase_unassigned_and_reserved_are_empty() {
        for code in [
            0, 99, 105, 199, 209, 299, 306, 399, 418, 420, 499, 509, 599, 600, 999,
        ] {
            assert_eq!(Status::new(code).map_or("", Status::reason), "", "{code}");
        }
    }

    #[test]
    fn test_status_class_boundaries() {
        assert_eq!(
            Status::new(100).map(Status::class),
            Some(StatusClass::Informational)
        );
        assert_eq!(
            Status::new(199).map(Status::class),
            Some(StatusClass::Informational)
        );
        assert_eq!(
            Status::new(200).map(Status::class),
            Some(StatusClass::Success)
        );
        assert_eq!(
            Status::new(399).map(Status::class),
            Some(StatusClass::Redirection)
        );
        assert_eq!(
            Status::new(400).map(Status::class),
            Some(StatusClass::ClientError)
        );
        assert_eq!(
            Status::new(599).map(Status::class),
            Some(StatusClass::ServerError)
        );
        assert_eq!(Status::new(0).map(Status::class), None);
    }
}
