//! What the fields of a message say of its framing, its host and its connection, in one pass
//! over the fields of a head or of a structured section.

use crate::{
    FieldSpan, HandOff, HttpRule, Span,
    fields::{Expectations, Role},
    grammar::{
        add_content_length, connection_options, is_host_value, is_upgrade_protocol, list_elements,
        transfer_codings,
    },
    method::Kind,
    status::ResponseKind,
    tuning::EMPTY_CODINGS,
};

/// What the framing-relevant fields of a message say.
#[derive(Default)]
pub(crate) struct FieldFacts {
    pub(crate) content_length: Option<u64>,
    pub(crate) transfer: Transfer,
    pub(crate) close: bool,
    pub(crate) proxy_close: bool,
    pub(crate) keep_alive: bool,
    pub(crate) upgrade_token: bool,
    pub(crate) malformed_connection: bool,
    pub(crate) malformed_upgrade: bool,
    /// An `Upgrade` element other than `h2c`.
    pub(crate) upgrade_offer: bool,
    pub(crate) expectations: Expectations,
    pub(crate) host: HostField,
}

#[derive(Default)]
pub(crate) enum HostField {
    #[default]
    Absent,
    One(Span),
    Duplicate,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Transfer {
    #[default]
    Absent,
    Empty,
    Other,
    Chunked,
    OtherThenChunked,
    NonFinalChunked,
    RepeatedChunked,
}

impl Transfer {
    fn observe(self, chunked: bool) -> Self {
        use Transfer::*;
        match (self, chunked) {
            (RepeatedChunked, _) => RepeatedChunked,
            (Absent | Empty, true) => Chunked,
            (Other, true) => OtherThenChunked,
            (Absent | Empty | Other, false) => Other,
            (Chunked | OtherThenChunked | NonFinalChunked, true) => RepeatedChunked,
            (Chunked | OtherThenChunked | NonFinalChunked, false) => NonFinalChunked,
        }
    }
}

impl HostField {
    pub(crate) fn checked(&self, bytes: &[u8]) -> Result<Option<Span>, HttpRule> {
        match self {
            Self::One(span) if is_host_value(span.of(bytes)) => Ok(Some(*span)),
            Self::Duplicate | Self::One(_) => Err(HttpRule::InvalidHost),
            Self::Absent => Ok(None),
        }
    }
}

impl FieldFacts {
    pub(crate) fn check_content(&self, method: Kind, open: bool) -> Result<(), HttpRule> {
        if let Some(error) = method.content_refusal()
            && (open || self.transfer != Transfer::Absent || self.content_length.unwrap_or(0) != 0)
        {
            return Err(error);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Message {
    Request,
    Response { kind: ResponseKind, proxy: bool },
}

impl Message {
    pub(crate) fn response(self) -> Option<ResponseKind> {
        match self {
            Self::Request => None,
            Self::Response { kind, .. } => Some(kind),
        }
    }
    fn proxy(self) -> bool {
        match self {
            Self::Request => false,
            Self::Response { proxy, .. } => proxy,
        }
    }
}

pub(crate) fn scan_fields(
    head: &[u8],
    fields: &[FieldSpan],
    message: Message,
) -> Result<FieldFacts, HttpRule> {
    let mut facts = FieldFacts::default();
    let mut empty_codings = match message {
        Message::Request => None,
        Message::Response { .. } => Some(EMPTY_CODINGS),
    };
    let tunnel = message.response() == Some(ResponseKind::HandOff(HandOff::Tunnel));
    for field in fields {
        let name = field.name.of(head);
        let value = field.value.of(head);
        match Role::of(name) {
            Role::Length if !tunnel => {
                add_content_length(&mut facts.content_length, value)?;
            }
            Role::Transfer if !tunnel => {
                if facts.transfer == Transfer::Absent {
                    facts.transfer = Transfer::Empty;
                }
                let mut chunked_params = false;
                transfer_codings(value, &mut empty_codings, |coding, params| {
                    let chunked = coding.eq_ignore_ascii_case(b"chunked");
                    facts.transfer = facts.transfer.observe(chunked);
                    chunked_params |= chunked && params;
                })?;
                if chunked_params {
                    return Err(HttpRule::InvalidTransferEncoding);
                }
            }
            role @ (Role::Connection | Role::ProxyConnection) => {
                let proxy = role == Role::ProxyConnection;
                if proxy && !message.proxy() {
                    continue;
                }
                for token in connection_options(value) {
                    // A bad member spoils strict negotiation but must never hide close.
                    facts.malformed_connection |= !proxy && !crate::grammar::is_token(token);
                    if token.eq_ignore_ascii_case(b"close") {
                        facts.close |= !proxy;
                        facts.proxy_close |= proxy;
                    } else if token.eq_ignore_ascii_case(b"keep-alive") {
                        facts.keep_alive = true;
                    } else if !proxy && token.eq_ignore_ascii_case(b"upgrade") {
                        facts.upgrade_token = true;
                    }
                }
            }
            Role::Upgrade => {
                for product in list_elements(value) {
                    facts.malformed_upgrade |= !crate::grammar::is_protocol(product);
                    facts.upgrade_offer |= is_upgrade_protocol(product);
                }
            }
            Role::Host => {
                facts.host = match facts.host {
                    HostField::Absent => HostField::One(field.value),
                    _ => HostField::Duplicate,
                };
            }
            Role::Expect => facts.expectations.observe(value),
            Role::Te | Role::Date | Role::Other | Role::Length | Role::Transfer => {}
        }
    }
    Ok(facts)
}
