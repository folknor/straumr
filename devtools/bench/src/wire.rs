//! Independent framing for benchmark peers. The production engines and
//! their test drivers must not decide whether their own output passes.
/// How a reply says where its body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Length(usize),
    Chunked,
}

#[derive(Default)]
pub struct Fields(Option<Framing>);
impl Fields {
    pub fn get(&self) -> Option<Framing> {
        self.0
    }
    pub fn add(&mut self, line: &[u8]) -> Result<bool, String> {
        let (name, value) = line.split_at(
            line.iter()
                .position(|&b| b == b':')
                .ok_or("missing field colon")?,
        );
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(b) || *b == 96)
        {
            return Err("invalid field name".into());
        }
        if value.iter().any(|&b| (b < 32 && b != b'\t') || b == 127) {
            return Err("invalid field value".into());
        }
        let value = value[1..].trim_ascii();
        let found = if name.eq_ignore_ascii_case(b"content-length") {
            if !value.iter().all(u8::is_ascii_digit) {
                return Err("invalid length".into());
            }
            Framing::Length(
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid length")?,
            )
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if value != b"chunked" {
                return Err("unexpected transfer coding".into());
            }
            Framing::Chunked
        } else {
            return Ok(false);
        };
        if self.0.replace(found).is_some() {
            return Err("duplicate framing".into());
        }
        Ok(true)
    }
}
pub fn status(line: &[u8]) -> Result<u16, String> {
    let code = line
        .strip_prefix(b"HTTP/1.1 ")
        .and_then(|s| s.split_at_checked(3))
        .filter(|(code, rest)| code.iter().all(u8::is_ascii_digit) && rest.starts_with(b" "))
        .ok_or("invalid reply status")?
        .0;
    std::str::from_utf8(code)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid status".into())
}
#[test]
fn one_framing_only() {
    for invalid in [
        b"Content-Length : 2".as_slice(),
        b"Content-Length: 2\r",
        b"Content-Length: +2",
        b"Transfer-Encoding: gzip",
    ] {
        assert!(Fields::default().add(invalid).is_err());
    }
    for extra in [
        b"Content-Length: 2".as_slice(),
        b"transfer-encoding: chunked",
        b"content-length : 2",
        b"content-length: +2",
    ] {
        let mut fields = Fields::default();
        assert!(fields.add(b"content-length: 2").unwrap());
        assert!(fields.add(extra).is_err());
    }
    assert_eq!(status(b"HTTP/1.1 200 OK").unwrap(), 200);
    assert!(status(b"HTTP/1.1 2000").is_err());
}
pub mod h2 {
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;
    pub const ACK: u8 = 1;
    pub const END_STREAM: u8 = 1;
    pub const END_HEADERS: u8 = 4;
    pub const PADDED: u8 = 8;
    pub const PRIORITY: u8 = 0x20;
    pub fn header(out: &mut Vec<u8>, len: usize, kind: u8, flags: u8, stream: u32) {
        let len = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        out.extend_from_slice(len.get(1..).unwrap_or_default());
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
    }
}

/// The public protocol name and the two settings it selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    H1,
    H2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Clear,
    Tls,
}
impl Version {
    pub fn parse(args: &mut crate::command::Args) -> Result<Self, crate::common::Failure> {
        match args.string("protocol")?.as_str() {
            "h1" => Ok(Self::H1),
            "h2" => Ok(Self::H2),
            other => Err(args.reject(format!("unknown protocol {other}"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
        }
    }
    pub fn protocol(self) -> straumr_http_core::HttpProtocol {
        match self {
            Self::H1 => straumr_http_core::HttpProtocol::Http1,
            Self::H2 => straumr_http_core::HttpProtocol::Http2,
        }
    }
    pub fn policy(self, transport: Transport) -> straumr_http::ProtocolPolicy {
        use straumr_http::ProtocolPolicy as P;
        match (self, transport) {
            (Self::H1, _) => P::Http1,
            (Self::H2, Transport::Clear) => P::Http2PriorKnowledgeOnHttp,
            (Self::H2, Transport::Tls) => P::NegotiateHttp2OverTls,
        }
    }
}
impl Transport {
    pub fn parse(args: &mut crate::command::Args) -> Result<Self, crate::common::Failure> {
        match args.string("tls")?.as_str() {
            "no" => Ok(Self::Clear),
            "yes" => Ok(Self::Tls),
            other => Err(args.reject(format!("unknown tls {other}"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Clear => "no",
            Self::Tls => "yes",
        }
    }
    pub fn encrypted(self) -> bool {
        self == Self::Tls
    }
}
