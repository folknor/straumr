//! Owned request observations for comparing heads across parser calls and buffer lifetimes.

use straumr_http_core::{
    FieldSpan, Span, TargetForm,
    h1::{BodyFraming, Persistence, RequestHead, Version},
};

#[derive(Debug, PartialEq, Eq)]
pub struct RequestFacts {
    method: String,
    target: String,
    form: TargetForm,
    version: Version,
    framing: BodyFraming,
    length: Option<u64>,
    host: Option<String>,
    persistence: Persistence,
    upgrade: bool,
    expects_continue: bool,
    unknown_expectation: bool,
    headers: Vec<(String, Vec<u8>)>,
    bytes: Vec<u8>,
    fields: Vec<FieldSpan>,
    start: Span,
    method_span: Span,
    target_span: Span,
    version_span: Span,
}

pub fn request_facts(r: &RequestHead<'_>) -> RequestFacts {
    let raw = r.raw();
    RequestFacts {
        method: r.method_str().into(),
        target: r.target().into(),
        form: r.target_form(),
        version: r.version(),
        framing: r.framing(),
        length: r.content_length(),
        host: r.host().map(str::to_owned),
        persistence: r.persistence(),
        upgrade: r.is_upgrade(),
        expects_continue: r.expects_continue(),
        unknown_expectation: r.has_unknown_expectation(),
        headers: r.headers().map(|(n, v)| (n.into(), v.to_vec())).collect(),
        bytes: raw.bytes().to_vec(),
        fields: raw.fields().to_vec(),
        start: raw.start_line(),
        method_span: match raw.line() {
            straumr_http_core::h1::StartLine::Request { method, .. } => method,
            _ => panic!(),
        },
        target_span: match raw.line() {
            straumr_http_core::h1::StartLine::Request { target, .. } => target,
            _ => panic!(),
        },
        version_span: raw.version(),
    }
}
