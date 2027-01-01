//! Heads of HTTP/1.1 that no connection reads: those built from parts, those that are changed
//! after they were read, and those that [`UpgradeHeadScan`] reads out of a buffer that comes
//! back longer, shorter or with something else in it.
//!
//! What a built or a changed head has to be is written out here as text. The stateless parser
//! has to read the same from it, and the reference has to say the same of it. What the
//! scanner has to answer is worked out line by line, with the reference's field lines.

use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit};
use straumr_http_core::{
    FieldSpan, HandOff, HttpRule, LimitKind, Limits, Method, OwnedRequestHead, Status, UsageError,
    h1::{
        BodyFraming, OwnedResponseHead, ParseError, Parsed, Persistence, ResponseHead,
        UpgradeHeadScan, Version, parse_request_head, parse_response_head,
    },
};
use straumr_test_http1::reference_input;
use straumr_test_support::http1::{
    Framing, ResponseBody, ResponseVerdict, Section, Seen, Then, field_section, request_head,
    response_verdict, target_ok,
};

/// Between a name and its value. A name without one has no value.
const UNIT: u8 = 0x1f;
/// Between two fields of a list.
const RECORD: u8 = 0x1e;
/// Between two lists, or two buffers.
const GROUP: u8 = 0x1d;
/// Before a path that goes into the place of another, where a list could be.
const PATH: u8 = 0x1c;

type NameValue<'a> = (&'a str, &'a [u8]);

/// What is before the first `at`, and what is behind it if there is one.
fn cut(data: &[u8], at: u8) -> (&[u8], Option<&[u8]>) {
    match data.iter().position(|&b| b == at) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    }
}

fn text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// A list of names, each with a value or without. A name can be empty, which none may be.
fn list(data: &[u8]) -> Vec<(String, Option<&[u8]>)> {
    if data.is_empty() {
        return Vec::new();
    }
    data.split(|&b| b == RECORD)
        .map(|record| {
            let (name, value) = cut(record, UNIT);
            (text(name), value)
        })
        .collect()
}

fn slots(wire: &[u8]) -> Vec<FieldSpan> {
    vec![FieldSpan::default(); wire.len() / 4 + 2]
}

fn fault(error: ParseError) -> HttpRule {
    match error {
        ParseError::Peer(error) => error,
        _ => panic!("a slot for each field"),
    }
}

/// The request that `wire` is, no more and no less.
fn read_request(wire: &[u8], limits: &Limits) -> Result<OwnedRequestHead, HttpRule> {
    let mut slots = slots(wire);
    match parse_request_head(wire, limits, &mut slots).map_err(fault)? {
        Parsed::Complete { head, len } => {
            assert_eq!(len, wire.len(), "a head ends at its empty line");
            Ok(head.view().to_owned())
        }
        _ => panic!("a head without an end"),
    }
}

/// What the reference says of a request is what was made of it: refused, or read as this.
fn assert_request(wire: &[u8], made: Option<&OwnedRequestHead>, max_body: u64) {
    let made = made.map(|head| {
        let view = head.http1().unwrap();
        Seen::Head {
            start: 0,
            method: view.method_str().into(),
            target: view.target().into(),
            http11: view.version() == Version::Http11,
            fields: view
                .headers()
                .map(|(name, value)| (name.into(), value.to_vec()))
                .collect(),
            framing: match view.framing() {
                BodyFraming::None => Framing::Length(0),
                BodyFraming::Length(n) => Framing::Length(n.get()),
                BodyFraming::Chunked => Framing::Chunked,
                framing @ BodyFraming::UntilClose => panic!("a request with {framing:?}"),
            },
            keep_alive: view.persistence().is_keep_alive(),
            upgrade: view.is_upgrade(),
            end: view.raw().bytes().len(),
        }
    });
    assert_eq!(made, request_head(wire, max_body));
}

/// All that a response head says.
#[derive(Clone, Debug, PartialEq)]
struct Response {
    status: Status,
    version: Version,
    reason: Vec<u8>,
    framing: BodyFraming,
    content_length: Option<u64>,
    persistence: Persistence,
    bytes: Vec<u8>,
    fields: Vec<FieldSpan>,
}

impl Response {
    fn of(head: &ResponseHead<'_>) -> Self {
        Self {
            status: head.status(),
            version: head.version(),
            reason: head.reason().to_owned(),
            framing: head.framing(),
            content_length: head.content_length(),
            persistence: head.persistence(),
            bytes: head.raw().bytes().to_vec(),
            fields: head.raw().fields().to_vec(),
        }
    }

    fn verdict(&self) -> ResponseVerdict {
        ResponseVerdict::Read {
            body: match self.framing {
                BodyFraming::None => ResponseBody::None,
                BodyFraming::Length(n) => ResponseBody::Length(n.get()),
                BodyFraming::Chunked => ResponseBody::Chunked,
                BodyFraming::UntilClose => ResponseBody::UntilClose,
            },
            then: match self.persistence {
                Persistence::KeepAlive => Then::KeepAlive,
                Persistence::HandOff(HandOff::Tunnel) => Then::Tunnel,
                Persistence::HandOff(HandOff::Upgrade) => Then::Upgrade,
                Persistence::CloseAfter(_) => Then::Close,
            },
        }
    }
}

/// The response that `wire` is, no more and no less.
fn read_response(wire: &[u8], limits: &Limits, method: Method) -> Result<Response, HttpRule> {
    let mut slots = slots(wire);
    match parse_response_head(
        wire,
        limits,
        straumr_http_core::h1::ResponseContext::origin(method),
        &mut slots,
    )
    .map_err(fault)?
    {
        Parsed::Complete { head, len } => {
            assert_eq!(len, wire.len(), "a head ends at its empty line");
            Ok(Response::of(&head.view()))
        }
        _ => panic!("a head without an end"),
    }
}

/// Why nobody may give this as a field: the reference does not read it back as it was given.
fn field_fault(name: &str, value: &[u8]) -> Option<straumr_http_core::FieldRule> {
    let read_back = |name: &[u8], value: &[u8]| {
        let line = [name, b":", value, b"\r\n\r\n"].concat();
        let at = name.len() + 1;
        let whole = Section::Complete {
            fields: vec![(0..name.len(), at..at + value.len())],
            len: line.len(),
        };
        field_section(&line) == whole
    };
    if !read_back(name.as_bytes(), b"") {
        return Some(straumr_http_core::FieldRule::InvalidHeaderName);
    }
    if read_back(b"a", value) {
        return None;
    }
    let padded = |b: Option<&u8>| matches!(b, Some(b' ' | b'\t'));
    let bad = value
        .iter()
        .find(|&&b| b != b'\t' && (b < b' ' || b == 0x7f));
    Some(
        if bad == Some(&b'\r') && !padded(value.first()) && !padded(value.last()) {
            straumr_http_core::FieldRule::BareCr
        } else {
            straumr_http_core::FieldRule::InvalidHeaderValue
        },
    )
}

fn as_peer(error: straumr_http_core::FieldRule) -> HttpRule {
    match error {
        straumr_http_core::FieldRule::InvalidHeaderName => HttpRule::InvalidHeaderName,
        straumr_http_core::FieldRule::BareCr => HttpRule::BareCr,
        straumr_http_core::FieldRule::InvalidHeaderValue => HttpRule::InvalidHeaderValue,
        error => panic!("{error:?} is not of a field"),
    }
}

/// How long the line of a field is that is written out.
fn line_len((name, value): &NameValue<'_>) -> usize {
    name.len() + 2 + value.len() + 2
}

/// The limits that a head of these parts is over, with their numbers. `start` is the length
/// of the start line with its end.
fn exceeded(start: usize, fields: &[NameValue<'_>], limits: &Limits) -> Vec<(LimitKind, u64)> {
    let section = fields.iter().map(line_len).sum::<usize>() + 2;
    let longest = fields.iter().map(line_len).max().unwrap_or(0);
    [
        (LimitKind::StartLine, start, limits.max_start_line().0),
        (LimitKind::HeaderBytes, section, limits.max_header_bytes().0),
        (LimitKind::Headers, fields.len(), limits.max_headers().0),
        (LimitKind::FieldLine, longest, limits.max_field_line().0),
        (
            LimitKind::HeadBytes,
            start + section,
            limits.max_head_bytes().0,
        ),
    ]
    .into_iter()
    .filter(|&(_, is, max)| is > max)
    .map(|(kind, _, max)| (kind, max as u64))
    .collect()
}

/// What a head is built from, and the limits for it.
struct Parts<'a> {
    /// The start line, without its end.
    start: String,
    /// Whether the start line is one that no reader refuses.
    start_ok: bool,
    fields: &'a [NameValue<'a>],
    limits: &'a Limits,
}

impl Parts<'_> {
    /// The head as text.
    fn text(&self) -> Vec<u8> {
        let mut wire = format!("{}\r\n", self.start).into_bytes();
        for (name, value) in self.fields {
            wire.extend([name.as_bytes(), b": ", value, b"\r\n"].concat());
        }
        wire.extend(b"\r\n");
        wire
    }

    /// `build` makes a head of the fields that it is given, and `read` one of the same parts
    /// as text. Both have to come out the same. A head of parts that are none, or that is over
    /// a limit, must not come out at all. Returns nothing if the lines alone rule it out.
    fn check<T: PartialEq + std::fmt::Debug>(
        &self,
        build: impl FnOnce(&mut dyn Iterator<Item = NameValue<'_>>) -> Result<T, HttpRule>,
        read: impl FnOnce(&[u8]) -> Result<T, HttpRule>,
        marks: &mut Marks,
    ) -> Option<Result<T, HttpRule>> {
        let mut asked = 0;
        let mut fields = self.fields.iter().copied();
        let built = build(&mut std::iter::from_fn(|| {
            asked += 1;
            fields.next()
        }));

        // It asks for a field only while what is written fits.
        let start = self.start.len() + 2;
        let written =
            |fields: usize| start + self.fields[..fields].iter().map(line_len).sum::<usize>();
        let most = self.limits.max_head_bytes().0;
        assert!(asked == 0 || written(asked - 1) <= most, "{asked} fields");
        let faults: Vec<_> = (self.fields.iter())
            .filter_map(|(name, value)| field_fault(name, value).map(as_peer))
            .collect();
        let sound = self.start_ok && faults.is_empty();
        let over = exceeded(start, self.fields, self.limits);
        match &built {
            Err(HttpRule::OverLimit(limit)) if limit.limit() != LimitKind::Body => {
                let limit = (limit.limit(), limit.max());
                assert!(over.contains(&limit), "{limit:?}, and it is over {over:?}");
            }
            // The lines are read before anything is made of what they say.
            _ if sound => assert_eq!(over, [], "{built:?}"),
            Err(HttpRule::InvalidTarget) if !self.start_ok => {}
            Err(error) => assert!(faults.contains(error), "{error:?}, and it has {faults:?}"),
            Ok(_) => panic!("{built:?} of {faults:?}, start line {}", self.start_ok),
        }
        if !sound {
            marks.reached("bad part");
            return None;
        }
        // Something was left, and it would have gone over the budget with what it had.
        if asked < self.fields.len() && written(asked) > most {
            marks.reached("asked for no more");
        }
        assert_eq!(built, read(&self.text()));
        over.is_empty().then_some(built)
    }
}

/// The spans of a head have in them what it was made from.
fn assert_fields(bytes: &[u8], spans: &[FieldSpan], fields: &[NameValue<'_>]) {
    let read = spans
        .iter()
        .map(|f| (f.name.get(bytes).unwrap(), f.value.get(bytes).unwrap()));
    let given = fields.iter().map(|&(name, value)| (name.as_bytes(), value));
    assert!(read.eq(given), "other fields than were given");
}

/// The parts of an owned head are ones that make a head.
fn assert_whole(head: &OwnedRequestHead) {
    let view = head.http1().unwrap();
    let again = view.copy_into(head.clone().recycle());
    assert_eq!(&again, head);
}

prefix!(Build {
    flags,
    line,
    head,
    count,
    field,
    total,
    high,
    low
});

/// A request and a response with the same fields, under limits that the first bytes set.
fn built_head(data: &[u8], marks: &mut Marks) {
    let Some((setup, data)) = Build::read(reference_input(data)) else {
        return;
    };
    let Build {
        flags,
        line,
        head,
        count,
        field,
        total,
        high,
        low,
    } = setup;
    let limits = if flags & 1 == 0 {
        Limits::new()
    } else {
        Limits::new()
            .try_with_max_start_line(straumr_http_core::ByteCount(16 + usize::from(line)))
            .and_then(|l| {
                l.try_with_max_header_bytes(straumr_http_core::ByteCount(2 + usize::from(head)))
            })
            .and_then(|l| l.try_with_max_headers(straumr_http_core::FieldCount(usize::from(count))))
            .and_then(|l| {
                l.try_with_max_field_line(straumr_http_core::ByteCount(4 + usize::from(field)))
            })
            .and_then(|l| {
                l.try_with_max_head_bytes(straumr_http_core::ByteCount(16 + usize::from(total)))
            })
            .expect("budgets in range")
    };
    let (line, rest) = cut(data, RECORD);
    let (method, target) = cut(line, UNIT);
    // Without a method there is no request, and still a response.
    let method = Method::from_bytes(method).ok();
    let target = text(target.unwrap_or_default());
    let given = list(rest.unwrap_or_default());
    let fields: Vec<NameValue<'_>> = given
        .iter()
        .map(|(name, value)| (name.as_str(), value.unwrap_or_default()))
        .collect();

    if let Some(method) = &method {
        let parts = Parts {
            start: format!("{method} {target} HTTP/1.1"),
            start_ok: target_ok(method.as_str().as_bytes(), target.as_bytes()),
            fields: &fields,
            limits: &limits,
        };
        let built = parts.check(
            |fields| OwnedRequestHead::build(method, &target, fields, &limits),
            |wire| read_request(wire, &limits),
            marks,
        );
        if let Some(built) = built {
            let built = built.as_ref().ok();
            assert_request(&parts.text(), built, limits.max_body().0);
            if let Some(built) = built {
                let raw = built.http1().unwrap().raw();
                assert_fields(raw.bytes(), raw.fields(), &fields);
                assert_whole(built);
                marks.reached("request");
            }
        }
    }

    let method = method.unwrap_or(Method::GET);
    let code = 100 + u16::from_be_bytes([high, low]) % 500;
    let status = Status::new(code).expect("from 100 to 599");
    let parts = Parts {
        start: format!("HTTP/1.1 {code} "),
        start_ok: true,
        fields: &fields,
        limits: &limits,
    };
    let built = parts.check(
        |fields| {
            OwnedResponseHead::build(
                straumr_http_core::h1::ResponseContext::origin(method.clone()),
                status,
                fields,
                &limits,
            )
            .map(|head| Response::of(&head.view()))
        },
        |wire| read_response(wire, &limits, method.clone()),
        marks,
    );
    if let Some(built) = built {
        let given: Vec<_> = fields
            .iter()
            .map(|&(name, value)| (name.into(), value.to_vec()))
            .collect();
        let max_body = limits.max_body().0;
        let verdict = response_verdict(method.as_str().as_bytes(), code, &given, max_body);
        let made = match &built {
            Ok(built) => built.verdict(),
            Err(_) => ResponseVerdict::Refused,
        };
        assert!(
            verdict == made || verdict == ResponseVerdict::Unknown,
            "{built:?} where {verdict:?} is right"
        );
        if let Ok(built) = built {
            assert_eq!((built.status, &built.reason[..]), (status, b"".as_slice()));
            assert_fields(&built.bytes, &built.fields, &fields);
            marks.reached("response");
        }
    }
}

/// Changes the limits and whole fields, since few changes to single bytes leave a list of them
/// that a head can be built of.
fn mutate_parts(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    if input.len() < Build::LEN {
        input.resize(Build::LEN, 0);
    }
    let mut setup = input[..Build::LEN].to_vec();
    let mut records: Vec<Vec<u8>> = (input[Build::LEN..].split(|&b| b == RECORD))
        .map(<[u8]>::to_vec)
        .collect();
    let others: Vec<&[u8]> = (other
        .get(Build::LEN..)
        .unwrap_or_default()
        .split(|&b| b == RECORD))
    .skip(1)
    .collect();
    let words: Vec<&[u8]> = (PART_WORDS.iter())
        .filter_map(|word| word.strip_prefix(&[RECORD]))
        .filter(|word| !word.is_empty())
        .collect();
    for _ in 0..1 + rng.below(3) {
        // The first one is the method and the target.
        let new = 1 + rng.below(records.len());
        let old = rng.below(records.len());
        match rng.below(6) {
            0 => setup[rng.below(Build::LEN)] = rng.byte(),
            1 => {
                let at = rng.below(Build::LEN);
                setup[at] = setup[at].wrapping_add(1).wrapping_sub(2 * (rng.byte() & 1));
            }
            2 if old > 0 => drop(records.remove(old)),
            3 if !others.is_empty() => {
                records.insert(new, others[rng.below(others.len())].to_vec());
            }
            4 => records[old].extend(std::iter::repeat_n(b'v', 1 + rng.below(40))),
            _ => records.insert(new, words[rng.below(words.len())].to_vec()),
        }
    }
    *input = [setup, records.join(&RECORD)].concat();
}

/// The text of a head without the fields that `changes` name, and with those they give
/// behind the others.
fn changed_text(head: &[u8], changes: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
    let line = head.iter().position(|&b| b == b'\n').expect("a start line") + 1;
    let (start, section) = head.split_at(line);
    let Section::Complete { fields, len } = field_section(section) else {
        panic!("the reference refuses a head that was read");
    };
    assert_eq!(len, section.len());
    let mut wire = start.to_vec();
    for (at, (name, _)) in fields.iter().enumerate() {
        let end = fields.get(at + 1).map_or(len - 2, |next| next.0.start);
        let line = &section[name.start..end];
        let name = &section[name.clone()];
        if !(changes.iter()).any(|(change, _)| name.eq_ignore_ascii_case(change.as_bytes())) {
            wire.extend(line);
        }
    }
    for (name, value) in changes {
        if let Some(value) = value {
            wire.extend([name.as_bytes(), b": ", value, b"\r\n"].concat());
        }
    }
    wire.extend(b"\r\n");
    wire
}

/// The text of a head with another path, or `None` for a path that it cannot have.
fn moved_text(head: &[u8], path: &str) -> Option<Vec<u8>> {
    if !path.starts_with('/') || path.contains('?') || !target_ok(b"GET", path.as_bytes()) {
        return None;
    }
    let parts: Vec<&[u8]> = head.splitn(3, |&b| b == b' ').collect();
    let [method, target, rest] = parts[..] else {
        panic!("a request line has three parts");
    };
    let slash = |&b: &u8| b == b'/' || b == b'?';
    let authority = match target {
        [b'/', ..] => 0,
        b"*" => return None,
        _ if method == b"CONNECT" => return None,
        _ => {
            let Some(scheme) = target.windows(3).position(|w| w == b"://") else {
                panic!("a target without a slash has a scheme");
            };
            let from = scheme + 3;
            let length = target[from..].iter().position(slash);
            length.map_or(target.len(), |length| from + length)
        }
    };
    let (authority, old) = target.split_at(authority);
    let (old, query) = old.split_at(old.iter().position(|&b| b == b'?').unwrap_or(old.len()));
    // No path is the same as a slash, and stays.
    let path = if old.is_empty() && path == "/" {
        b""
    } else {
        path.as_bytes()
    };
    Some([method, b" ", authority, path, query, b" ", rest].concat())
}

/// A head from the wire that is changed again and again, and its text beside it. The head is
/// always the one that the parser makes of the text. A change that it refuses is refused,
/// and then the head is as it was.
fn changed_head(data: &[u8], marks: &mut Marks) {
    let limits = Limits::ceilings();
    let (wire, changes) = cut(reference_input(data), GROUP);
    let mut slots = slots(wire);
    let Ok(Parsed::Complete { head, len }) = parse_request_head(wire, &limits, &mut slots) else {
        return;
    };
    let mut head = head.view().to_owned();
    let mut wire = &wire[..len];
    while let Some(rest) = wire.strip_prefix(b"\r\n") {
        straumr_fuzz_engine::turn();
        wire = rest;
    }
    let mut wire = wire.to_vec();
    assert_eq!(head.http1().unwrap().raw().bytes(), wire);
    for group in changes.into_iter().flat_map(|c| c.split(|&b| b == GROUP)) {
        let before = head.clone();
        let (new, mark) = if let Some(path) = group.strip_prefix(&[PATH]) {
            let path = text(path);
            let result = head.set_path(&path);
            let Some(new) = moved_text(&wire, &path) else {
                assert_eq!(result, Err(UsageError::InvalidTarget), "{path:?}");
                assert_eq!(head, before);
                marks.reached("bad path");
                continue;
            };
            assert_eq!(result, Ok(()), "{path:?}");
            assert_eq!(head.view().path(), path);
            (new, "path")
        } else {
            let given = list(group);
            let changes: Vec<_> = given.iter().map(|(n, v)| (n.as_str(), *v)).collect();
            let result = head.set_headers(&changes);
            let faults: Vec<_> = (changes.iter())
                .enumerate()
                .filter_map(|(index, (name, value))| {
                    field_fault(name, value.unwrap_or_default())
                        .map(|e| e.at(straumr_http_core::FieldSection::Request.field(index)))
                })
                .collect();
            if !faults.is_empty() {
                assert!(result.is_err_and(|error| faults.contains(&error)));
                assert_eq!(head, before);
                marks.reached("bad field");
                continue;
            }
            let new = changed_text(&wire, &changes);
            if let Err(error) = read_request(&new, &limits) {
                assert_request(&new, None, u64::MAX);
                assert_eq!(result, Err(UsageError::InvalidRequest(error)));
                assert_eq!(head, before);
                marks.reached("refused");
                continue;
            }
            assert_eq!(result, Ok(()));
            (new, "fields")
        };
        assert_eq!(Ok(&head), read_request(&new, &limits).as_ref());
        assert_request(&new, Some(&head), u64::MAX);
        assert_whole(&head);
        if new != wire {
            marks.reached(mark);
            if head.http1().unwrap().framing() != before.http1().unwrap().framing() {
                marks.reached("framing");
            }
        }
        wire = new;
    }
}

/// Why a buffer has no head.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refusal {
    /// It is longer than there is room for, which is this much.
    Long(usize),
    Peer(HttpRule),
}

impl From<straumr_http_core::h1::UpgradeScanError> for Refusal {
    fn from(error: straumr_http_core::h1::UpgradeScanError) -> Self {
        let straumr_http_core::h1::UpgradeScanError::Peer(rule) = error else {
            panic!("allocation failed")
        };
        rule.into()
    }
}

impl From<HttpRule> for Refusal {
    fn from(error: HttpRule) -> Self {
        match error {
            HttpRule::OverLimit(over) if over.limit() == LimitKind::HeadBytes => {
                Self::Long(usize::try_from(over.max()).expect("a number of bytes"))
            }
            error => Self::Peer(error),
        }
    }
}

impl Refusal {
    fn long(room: usize) -> Self {
        Self::Long(room.min(Limits::ceilings().max_head_bytes().0))
    }
}

/// Where the head at the start of `bytes` ends, if it does, with `room` for so many bytes of
/// it. This is about lines alone and not about what they say.
fn head_end(bytes: &[u8], room: usize) -> Result<Option<usize>, Refusal> {
    let mut at = 0;
    let mut started = false;
    loop {
        straumr_fuzz_engine::turn();
        let rest = &bytes[at..];
        let line = match rest.iter().position(|&b| b == b'\n') {
            Some(lf) if at + lf < room => &rest[..=lf],
            _ if bytes.len() >= room => return Err(Refusal::long(room)),
            _ => return Ok(None),
        };
        at += line.len();
        let Some(content) = line.strip_suffix(b"\r\n") else {
            return Err(Refusal::Peer(HttpRule::BareLf));
        };
        if started {
            match field_section(line) {
                Section::Refused { error, .. } => {
                    return Err(Refusal::Peer(straumr_test_http1::field_rule(error)));
                }
                Section::Complete { .. } => return Ok(Some(at)),
                // One field line, and no empty one yet.
                Section::Incomplete { .. } => {}
            }
        } else if content.contains(&b'\r') {
            return Err(Refusal::Peer(HttpRule::BareCr));
        } else {
            // Before the start line there can be empty ones.
            started = !content.is_empty();
        }
    }
}

/// What a scanner knows, by its documentation.
#[derive(Clone, Copy, Default)]
struct Known {
    /// How long the last buffer was.
    seen: usize,
    /// How much of it has been scanned: all of it, or the head if it is complete.
    scanned: usize,
    complete: bool,
    /// The head is refused, and stays so.
    refused: Option<Refusal>,
}

impl Known {
    /// Where the head in `bytes` ends, if a call with them gets as far as what it says.
    fn next(
        &mut self,
        bytes: &[u8],
        room: usize,
        response: bool,
    ) -> Result<Option<usize>, Refusal> {
        if let Some(refusal) = self.refused {
            return Err(refusal);
        }
        if bytes.len() < self.seen {
            (self.scanned, self.complete) = (0, false);
        }
        self.seen = bytes.len();
        // These two are about the call, and the next one can be another. Which comes first if
        // it is both is nowhere promised, only how it is.
        if response && room >= 2 && bytes.starts_with(b"\r\n") {
            return Err(Refusal::Peer(HttpRule::InvalidStartLine));
        }
        if room < self.scanned {
            return Err(Refusal::long(room));
        }
        if self.complete {
            return Ok(Some(self.scanned));
        }
        let end = head_end(bytes, room);
        match end {
            Ok(end) => {
                self.scanned = end.unwrap_or(bytes.len());
                self.complete = end.is_some();
            }
            Err(refusal) => self.refused = Some(refusal),
        }
        end
    }
}

/// The place in `length` bytes that one byte of a script can say: any, if they are few.
fn place(byte: u8, length: usize) -> usize {
    usize::from(byte) * length.div_ceil(254).max(1)
}

/// What a scanner is asked for in one call.
#[derive(Clone)]
struct Call<'a> {
    bytes: &'a [u8],
    room: usize,
    /// The method of the request that is answered, if it is a response.
    answers: Option<Method>,
}

#[derive(Debug, PartialEq)]
enum Message {
    Request(OwnedRequestHead),
    Response(Response),
}

impl Call<'_> {
    fn ask(&self, scan: &mut UpgradeHeadScan) -> Result<Option<(Message, usize)>, Refusal> {
        Ok(match &self.answers {
            Some(method) => match scan.response(
                self.bytes,
                self.room,
                straumr_http_core::h1::ResponseContext::origin(method.clone()),
            )? {
                Parsed::Complete { head, len } => {
                    Some((Message::Response(Response::of(&head.view())), len))
                }
                _ => None,
            },
            None => match scan.request(self.bytes, self.room)? {
                Parsed::Complete { head, len } => {
                    Some((Message::Request(head.view().to_owned()), len))
                }
                _ => None,
            },
        })
    }

    /// What a head that ends at `end` says, by the stateless parser.
    fn read(&self, end: usize) -> Result<Message, HttpRule> {
        let bytes = &self.bytes[..end];
        let limits = Limits::ceilings();
        Ok(match &self.answers {
            Some(method) => Message::Response(read_response(bytes, &limits, method.clone())?),
            None => Message::Request(read_request(bytes, &limits)?),
        })
    }
}

/// One scanner over a buffer that grows, shrinks and is replaced by another, with room for
/// any number of bytes, as a request and as a response. Each answer is the one that the
/// parsers give for the bytes that are there, and once it has read them the scanner is no
/// other than a new one that was given the same.
fn upgrade_scan(data: &[u8], marks: &mut Marks) {
    let (script, buffers) = scan_parts(reference_input(data));
    let buffers: Vec<&[u8]> = buffers.split(|&b| b == GROUP).collect();

    let mut scan = UpgradeHeadScan::default();
    let mut known = Known::default();
    let mut which = 0;
    let mut last: &[u8] = b"";
    // Whether the scanner has had a longer buffer, a call without room, and one that refused
    // what a complete head says, since it was new.
    let (mut shorter, mut narrow, mut misread) = (false, false, false);
    for &[action, end, room] in script {
        if action & 0x10 != 0 {
            (scan, known, last) = (UpgradeHeadScan::default(), Known::default(), b"");
            (shorter, narrow, misread) = (false, false, false);
        }
        which += usize::from(action & 8 != 0);
        let buffer = buffers[which % buffers.len()];
        let mut bytes = &buffer[..place(end, buffer.len()).min(buffer.len())];
        // Another buffer has to be shorter, or the scanner could not know.
        if bytes.len() >= last.len() && !bytes.starts_with(last) {
            bytes = &bytes[..last.len() - 1];
        }
        if bytes.len() < last.len() {
            (shorter, narrow, misread) = (true, false, false);
        }
        last = bytes;
        let room = match room {
            255 => usize::MAX,
            room => place(room, buffer.len()),
        };
        let method = match action >> 1 & 3 {
            0 => Method::GET,
            1 => Method::HEAD,
            _ => Method::CONNECT,
        };
        let call = Call {
            bytes,
            room,
            answers: (action & 1 != 0).then_some(method),
        };

        let settled = known.refused.is_some();
        let end = known.next(bytes, room, call.answers.is_some());
        narrow |= matches!(end, Err(Refusal::Long(_))) && known.refused.is_none();
        let expected = match end {
            Ok(Some(end)) => call
                .read(end)
                .map(|read| Some((read, end)))
                .map_err(Refusal::from),
            Ok(None) => Ok(None),
            Err(refusal) => Err(refusal),
        };
        assert_eq!(call.ask(&mut scan), expected);
        if settled {
            marks.reached("refused for good");
        }
        if end.is_ok() {
            let mut fresh = UpgradeHeadScan::default();
            assert_eq!(call.ask(&mut fresh), expected, "by a new scanner");
            // Then they answer all that follows alike.
            assert_eq!(scan, fresh, "something is left of what came before");
        }
        // The lines are good, and what they say is not.
        misread |= matches!((end, &expected), (Ok(_), Err(_)));
        if let Ok(Some((message, _))) = expected {
            marks.reached(match message {
                Message::Request(_) => "request",
                Message::Response(_) => "response",
            });
            if shorter {
                marks.reached("after a longer buffer");
            }
            if narrow {
                marks.reached("after a call without room");
            }
            if misread {
                marks.reached("after another reading of it");
            }
        }
    }
}

/// Changes a script call by call and a buffer byte by byte, so that neither becomes a part of
/// the other. Many of the places are at the end of a line, or a byte beside it.
fn mutate_scan(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    /// Near the end of a line of the buffer that the last of `calls` is about.
    fn near(calls: &[[u8; 3]], buffers: &[u8], rng: &mut Rng) -> u8 {
        let which = calls.iter().filter(|call| call[0] & 8 != 0).count();
        let list: Vec<&[u8]> = buffers.split(|&b| b == GROUP).collect();
        let buffer = list[which % list.len()];
        let ends: Vec<_> = (1..=buffer.len())
            .filter(|&end| buffer[end - 1] == b'\n' || end == buffer.len())
            .collect();
        let end = ends.get(rng.below(ends.len())).copied().unwrap_or(0) + rng.below(3);
        let place = end.saturating_sub(1).div_ceil(place(1, buffer.len()));
        u8::try_from(place).unwrap_or(254).min(254)
    }
    let (steps, buffers) = scan_parts(input);
    let mut steps = steps.to_vec();
    let mut buffers = buffers.to_vec();
    let (other_steps, other_buffers) = scan_parts(other);
    for _ in 0..1 + rng.below(4) {
        let new = rng.below(steps.len() + 1);
        let old = rng.below(steps.len());
        match rng.below(8) {
            0 if !steps.is_empty() => {
                let _call = steps.remove(old);
            }
            1 => {
                steps.insert(new, [rng.byte() & 0x1f, 0, 255]);
                steps[new][1] = near(&steps[..=new], &buffers, rng);
            }
            2 if !other_steps.is_empty() => {
                steps.insert(new, other_steps[rng.below(other_steps.len())]);
            }
            3 if !steps.is_empty() => steps[old][0] ^= 1 << rng.below(5),
            4 if !steps.is_empty() => steps[old][1] = near(&steps[..=old], &buffers, rng),
            5 if !steps.is_empty() => steps[old][2] = near(&steps[..=old], &buffers, rng),
            6 if !steps.is_empty() => steps[old][2] = 255,
            _ => edit(&mut buffers, other_buffers, SCAN_WORDS, rng),
        }
    }
    steps.truncate(SCAN_LIMIT - 1);
    *input = scan_bytes(&steps, &buffers);
}

const PART_WORDS: &[&[u8]] = &[
    b"\x1e",
    b"\x1f",
    b"\x1ehost\x1fa",
    b"\x1eHost\x1f",
    b"\x1econtent-length\x1f3",
    b"\x1eContent-Length\x1f",
    b"\x1etransfer-encoding\x1fchunked",
    b"\x1econnection\x1fupgrade, close",
    b"\x1eupgrade\x1fx/2",
    b"\x1eexpect\x1f100-continue",
    b"\x1ex-a\x1fb",
    b"OPTIONS\x1f*",
    b"CONNECT\x1fa:443",
    b"http://a.example/",
    b"?q",
    b"%20",
    b" HTTP/1.1\r\n",
    b"\r\n",
    b"\r",
    b"\n",
    b" ",
    b"\t",
    b": ",
    b"\xc3\xa9",
];

const CHANGE_WORDS: &[&[u8]] = &[
    b"\x1d",
    b"\x1e",
    b"\x1f",
    b"\x1d\x1c/",
    b"\x1d\x1c/a/b",
    b"?q",
    b"%2f",
    b"\x1dhost",
    b"\x1dHost\x1fb",
    b"\x1dcontent-length\x1econtent-length\x1f9",
    b"\x1dtransfer-encoding\x1fchunked",
    b"\x1dtransfer-encoding\x1econtent-length\x1f0",
    b"\x1dconnection\x1fclose",
    b"\x1ex-a\x1f1\x1eX-A\x1f2",
    b"X-A: b\r\n",
    b"x-a:\t b \r\n",
    b"Host: a\r\n",
    b"Content-Length: 3\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Connection: upgrade\r\nUpgrade: x\r\n",
    b"GET http://a.example?q HTTP/1.1\r\n",
    b"HTTP/1.0",
    b"\r\n",
    b"\r",
    b"\n",
    b" ",
];

const SCAN_WORDS: &[&[u8]] = &[
    b"\x1d",
    b"\r\n",
    b"\r\n\r\n",
    b"\r",
    b"\n",
    b"GET / HTTP/1.1\r\nHost: a\r\n",
    b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
    b"X-A: b\r\n",
    b"a:\r\n",
    b"Content-Length: 3\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b" ",
    b":",
];

fn built_heads() -> Vec<Seed> {
    let parts = b"POST\x1f/up?q\x1eHost\x1fa.example\x1eX-A\x1f\x1ex-a\x1ftwo \xc3\xa9words\x1eContent-Length\x1f3";
    let long = [&parts[..], b"\x1ex-b\x1f4"].concat();
    // A first line of 21 bytes and 63 behind it, with four fields of up to 19.
    let default = Build {
        low: 100,
        ..Build::default()
    };
    let exact = Build {
        flags: 1,
        line: 5,
        head: 61,
        count: 4,
        field: 15,
        total: 68,
        ..default
    };
    let one_less = Build { total: 67, ..exact };
    let no_more = Build {
        head: 255,
        count: 9,
        field: 255,
        total: 59,
        ..exact
    };
    let seed =
        |name, setup: &Build, parts: &[u8], reaches| Seed::new(name, setup.with(parts), reaches);
    let both = &["request", "response"];
    vec![
        seed("default limits", &default, parts, both),
        seed("no byte to spare", &exact, parts, both),
        seed("a byte too long", &one_less, parts, &["response"]),
        seed(
            "a field that is not asked for",
            &no_more,
            &long,
            &["asked for no more"],
        ),
        seed(
            "two lines in a value",
            &default,
            b"GET\x1f/\x1ehost\x1fa\x1ex\x1f1\r\ny: 2",
            &["bad part"],
        ),
        seed(
            "a bad target",
            &default,
            b"GET\x1f/ HTTP/1.1\r\nx: \x1ehost\x1fa",
            &["bad part", "response"],
        ),
        seed(
            "a tunnel",
            &default,
            b"CONNECT\x1fa:443\x1ehost\x1fa:443\x1econtent-length\x1f0\x1econtent-length\x1f0",
            &["response"],
        ),
        seed(
            "an answer to HEAD",
            &default,
            b"HEAD\x1f/\x1ehost\x1fa\x1econtent-length\x1f7",
            both,
        ),
        seed(
            "a 304",
            &Build {
                low: 204,
                ..default
            },
            b"GET\x1f/\x1ehost\x1fa\x1etransfer-encoding\x1fchunked",
            both,
        ),
        seed(
            "a response of 17 bytes",
            &Build {
                flags: 1,
                total: 1,
                ..default
            },
            b"",
            &["response"],
        ),
    ]
}

fn changed_heads() -> Vec<Seed> {
    let upload = b"POST /up?q HTTP/1.1\r\nHost: a\r\nX-A:1\r\nTransfer-Encoding: chunked\r\nx-a: \t2 \r\nX-B: 3\r\n\r\n";
    let seed = |name, head: &[u8], changes: &[u8], reaches| {
        Seed::new(name, [head, changes].concat(), reaches)
    };
    vec![
        seed(
            "a decoded body",
            upload,
            b"\x1dx-A\x1etransfer-encoding\x1econtent-length\x1f9\x1ex-c\x1f1\x1eX-C\x1f2",
            &["fields", "framing"],
        ),
        seed(
            "no host, then a path and a field",
            upload,
            b"\x1dhost\x1d\x1c/a/longer/one\x1dx-b\x1f4\x1d\x1c/",
            &["refused", "path", "fields"],
        ),
        seed(
            "bad behind good",
            upload,
            b"\x1dx-b\x1f4\x1ex a\x1dx-b\x1ex-c\x1f1\r\ny: 2\x1dx-z",
            &["bad field"],
        ),
        seed(
            "a target without a path",
            b"\r\nGET http://a.example?q HTTP/1.0\r\nHost: b\r\n\r\n",
            b"\x1d\x1c/\x1d\x1c/a/b\x1dhost\x1d\x1c/c?\x1d\x1c/c",
            &["path", "bad path", "fields"],
        ),
        seed(
            "a target that has none",
            b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"\x1d\x1c/a",
            &["bad path"],
        ),
    ]
}

const SCAN_LIMIT: usize = 32;
fn scan_parts(input: &[u8]) -> (&[[u8; 3]], &[u8]) {
    let Some((&count, data)) = input.split_first() else {
        return (&[], &[]);
    };
    let (steps, rest) = data.split_at(data.len().min(usize::from(count) % SCAN_LIMIT * 3));
    (steps.as_chunks().0, rest)
}
fn scan_bytes(steps: &[[u8; 3]], buffers: &[u8]) -> Vec<u8> {
    assert!(steps.len() < SCAN_LIMIT);
    let count = u8::try_from(steps.len()).unwrap();
    [&[count][..], steps.as_flattened(), buffers].concat()
}
fn script(steps: &[[u8; 3]], buffers: &[&[u8]]) -> Vec<u8> {
    scan_bytes(steps, &buffers.join(&GROUP))
}

#[test]
fn head_prefixes() {
    let h = Build {
        flags: 1,
        line: 2,
        head: 3,
        count: 4,
        field: 5,
        total: 6,
        high: 7,
        low: 8,
    };
    assert_eq!(h.with(&[]), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(Build::read(&[0; 7]).is_none());
    assert_eq!(scan_parts(&[33, 2, 3, 4, 5]), (&[[2, 3, 4]][..], &[5][..]));
    assert_eq!(scan_parts(&[2, 2, 3, 4, 5]), (&[[2, 3, 4]][..], &[][..]));
}

fn upgrade_scans() -> Vec<Seed> {
    let request = b"\r\nGET /a HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n\r\nrest";
    let response = b"HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\nrest";
    let other = b"\r\nGET /b HTTP/1.1\r\nHost: b\r\nX-B: 2\r\n\r\nrest";
    let bad = b"GET / HTTP/1.1\r\nHost: a\r\n : b\r\nand so on, for longer than the other one";
    // More fields than a scanner has room for without allocating.
    let many = [b"GET / HTTP/1.0\r\n", &b"a: b\r\n".repeat(20)[..], b"\r\n"].concat();
    vec![
        Seed::new(
            "grown and shrunk",
            script(
                &[
                    [0, 1, 255],
                    [0, 25, 255],
                    [0, 40, 40],
                    [0, 20, 255],
                    [0, 44, 254],
                ],
                &[request],
            ),
            &["request", "after a longer buffer"],
        ),
        Seed::new(
            "a request, then a shorter response",
            script(&[[0, 200, 255], [9, 60, 255]], &[&many, response]),
            &["request", "response", "after a longer buffer"],
        ),
        Seed::new(
            "many fields, in part and again",
            script(&[[0, 130, 255], [0, 90, 255], [0, 200, 255]], &[&many]),
            &["request", "after a longer buffer"],
        ),
        Seed::new(
            "no room for a while",
            script(&[[0, 30, 255], [0, 35, 29], [0, 44, 255]], &[request]),
            &["request", "after a call without room"],
        ),
        // The third buffer is longer than what was scanned, and shorter than the second call's.
        Seed::new(
            "another buffer after a call without room",
            script(
                &[[0, 22, 255], [0, 60, 20], [8, 42, 255]],
                &[&many, request],
            ),
            &["request", "after a longer buffer"],
        ),
        Seed::new(
            "another head after one with a body",
            script(
                &[[1, 59, 255], [8, 55, 255]],
                &[
                    &[response, &b"rest"[..]].concat(),
                    &[request, &b"of the first"[..]].concat(),
                ],
            ),
            &["request", "response", "after a longer buffer"],
        ),
        Seed::new(
            "a CR at the end, then another buffer",
            script(
                &[[0, 27, 255], [8, 26, 255], [0, 42, 255]],
                &[request, other],
            ),
            &["request", "after a longer buffer"],
        ),
        Seed::new(
            "refused, and still with a good buffer",
            script(&[[0, 50, 255], [8, 42, 255]], &[bad, request]),
            &["refused for good"],
        ),
        Seed::new(
            "no room, for good",
            script(&[[0, 30, 30], [0, 42, 255]], &[request]),
            &["refused for good"],
        ),
        Seed::new(
            "an empty line before a response",
            script(&[[1, 42, 255], [0, 42, 255]], &[request]),
            &["request"],
        ),
        Seed::new(
            "a length that only a tunnel ignores",
            script(
                &[[1, 99, 255], [5, 99, 255], [1, 99, 255], [3, 99, 255]],
                &[b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n"],
            ),
            &["response", "after another reading of it"],
        ),
        Seed::new(
            "one response to three methods",
            script(
                &[[1, 99, 255], [3, 99, 255], [5, 99, 255]],
                &[b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"],
            ),
            &["response"],
        ),
    ]
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "built_head",
        run: built_head,
        words: PART_WORDS,
        seeds: built_heads,
        mutate: Some(mutate_parts),
    },
    Target {
        name: "changed_head",
        run: changed_head,
        words: CHANGE_WORDS,
        seeds: changed_heads,
        mutate: None,
    },
    Target {
        name: "upgrade_scan",
        run: upgrade_scan,
        words: SCAN_WORDS,
        seeds: upgrade_scans,
        mutate: Some(mutate_scan),
    },
];
