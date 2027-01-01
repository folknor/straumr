//! What a proxy asks for in `Proxy-Authenticate`, and how a CONNECT answers it.
//!
//! The handshake is driven through its public API with a login provider and random bytes that are
//! the same in every run. What it does is written down: each request and its login, each call to the provider with
//! the token that it gets, and the end. All of that has to be what a second reading
//! expects. Its grammar ([`challenges`]) is a cursor over RFC 9110 section 11. What follows from
//! the challenges ([`expected`]) is the policy of straumr-proxy, stated once more.
//!
//! An input is a byte of [`Settings`] and up to four replies with an empty line between them. A
//! line is the value of one field.
use crate::fields::{self, bare};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, Ordering::Relaxed},
};
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::hash::{Digest, Sha256, legacy::Md5};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_proxy::{
    Exchange, Handshake, HandshakeError as Error, HandshakeInput, HttpViolation, Limits,
    LoginError, LoginProvider, LoginScheme, Proof, Proxy, ProxyViolation, Step,
};

const AUTHORITY: &str = "t.example:443";

/// A login with a colon in the name of the user cannot be sent as Basic, so nothing is sent
/// before the proxy has asked.
#[derive(Clone, Copy, PartialEq)]
enum Login {
    None,
    Plain,
    Colon,
}
impl Login {
    fn user(self) -> &'static str {
        if self == Self::Colon { "a:b" } else { "u" }
    }
}

#[derive(Clone, Copy)]
struct Settings {
    /// The last reply is a 200. All others are a 407.
    opens: bool,
    provider: bool,
    schemes: &'static [LoginScheme],
    login: Login,
    /// What the provider says after its first token.
    proof: Proof,
    /// The provider logs in with the login of the proxy.
    configured: bool,
}
const OPENS: u8 = 1;
const PROVIDER: u8 = 2;
const NTLM_FIRST: u8 = 4;
const LOGIN: u8 = 3;
const PROOF: u8 = 5;
const CONFIGURED: u8 = 128;
const PLAIN: u8 = 1 << LOGIN;
const COLON: u8 = 2 << LOGIN;
const PARTIAL: u8 = 1 << PROOF;
const COMPLETE: u8 = 2 << PROOF;

#[test]
fn packed_settings() {
    for byte in 0..=u8::MAX {
        let s = Settings::new(byte);
        assert_eq!(s.opens, byte & 1 != 0);
        assert_eq!(s.provider, byte & 2 != 0);
        assert_eq!(s.schemes[0] == LoginScheme::Ntlm, byte & 4 != 0);
        assert!(
            s.login
                == [Login::None, Login::Plain, Login::Colon, Login::None]
                    [usize::from(byte >> 3 & 3)]
        );
        assert_eq!(
            s.proof,
            [Proof::None, Proof::Partial, Proof::Complete, Proof::Partial]
                [usize::from(byte >> 5 & 3)]
        );
        assert_eq!(s.configured, byte >= 128);
    }
}
impl Settings {
    fn new(byte: u8) -> Self {
        Self {
            opens: byte & OPENS != 0,
            provider: byte & PROVIDER != 0,
            schemes: if byte & NTLM_FIRST == 0 {
                &[LoginScheme::Negotiate, LoginScheme::Ntlm]
            } else {
                &[LoginScheme::Ntlm, LoginScheme::Negotiate]
            },
            login: match byte & (3 << LOGIN) {
                PLAIN => Login::Plain,
                COLON => Login::Colon,
                _ => Login::None,
            },
            proof: match byte & (3 << PROOF) {
                0 => Proof::None,
                COMPLETE => Proof::Complete,
                _ => Proof::Partial,
            },
            configured: byte & CONFIGURED != 0,
        }
    }
}

#[derive(Debug, PartialEq)]
enum End {
    /// It waits for another reply.
    Waiting,
    Open {
        accepted: bool,
    },
    Required,
    Rejected,
    ExchangeRejected,
    Exhausted,
    /// Basic cannot say this login.
    Unsendable,
    BadToken,
}

#[derive(Debug, PartialEq)]
enum Event {
    /// Of `Proxy-Authorization`.
    Request(Option<String>),
    Start(LoginScheme),
    Step(Option<Vec<u8>>),
    End(End),
}

type Log = Arc<Mutex<Vec<Event>>>;

fn note(log: &Log, event: Event) {
    log.lock().expect("nothing panics with it").push(event);
}

/// Another one for each step.
fn provided(step: u8) -> Vec<u8> {
    vec![0xf0 + step; usize::from(step)]
}

struct Provider {
    settings: Settings,
    log: Log,
}
impl LoginProvider for Provider {
    fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
        Some(if self.settings.configured {
            straumr_proxy::LoginIdentity::configured(proxy)
                .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT)
        } else {
            straumr_proxy::LoginIdentity::INDEPENDENT
        })
    }
    fn schemes(&self) -> &[LoginScheme] {
        self.settings.schemes
    }

    fn start(&self, scheme: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
        note(&self.log, Event::Start(scheme));
        Ok(Box::new(Steps {
            proof: self.settings.proof,
            log: Arc::clone(&self.log),
            taken: 0,
        }))
    }
}

struct Steps {
    proof: Proof,
    log: Log,
    taken: u8,
}
impl Exchange for Steps {
    fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        note(&self.log, Event::Step(None));
        self.taken += 1;
        Ok(straumr_proxy::LoginOutput {
            token: provided(self.taken).into(),
            proof: self.proof,
        })
    }
    fn respond(
        &mut self,
        token: &[u8],
    ) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        note(&self.log, Event::Step(Some(token.to_vec())));
        self.taken += 1;
        Ok(straumr_proxy::LoginOutput {
            token: provided(self.taken).into(),
            proof: self.proof,
        })
    }
    fn finish(self: Box<Self>, token: &[u8]) -> std::result::Result<(), LoginError> {
        note(&self.log, Event::Step(Some(token.to_vec())));
        Ok(())
    }
}

/// Other bytes for each draw.
#[derive(Default)]
struct Draws(AtomicU8);
impl EntropySource for Draws {
    fn try_fill(&self, out: &mut [u8]) -> Result<(), EntropyError> {
        out.fill(self.0.fetch_add(1, Relaxed));
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The login of a request, which has to be the one for the tunnel.
fn authorization(request: &[u8]) -> Option<String> {
    let request = std::str::from_utf8(request).expect("a request of ASCII");
    let mut lines = request.split("\r\n");
    assert_eq!(
        lines.next(),
        Some(&*format!("CONNECT {AUTHORITY} HTTP/1.1"))
    );
    let mut found = lines.filter_map(|line| line.strip_prefix("Proxy-Authorization: "));
    let first = found.next().map(str::to_owned);
    assert_eq!(found.next(), None);
    first
}

fn ended(error: Error) -> End {
    match error {
        Error::ExchangeRejected => End::ExchangeRejected,
        Error::AuthenticationRequired => End::Required,
        Error::AuthenticationRejected { remembered: false } => End::Rejected,
        Error::DigestRenewalExhausted { remembered: false } => End::Exhausted,
        Error::Invalid(HandshakeInput::BasicCredentials) => End::Unsendable,
        Error::Protocol(ProxyViolation::Http(HttpViolation::LoginToken)) => End::BadToken,
        other => panic!("{other:?}"),
    }
}

fn reply(settings: Settings, last: bool, fields: &[&[u8]]) -> Vec<u8> {
    let mut wire = if last && settings.opens {
        b"HTTP/1.1 200 OK\r\n".to_vec()
    } else {
        b"HTTP/1.1 407 Login\r\nContent-Length: 0\r\n".to_vec()
    };
    for field in fields {
        wire.extend([b"Proxy-Authenticate: ", *field, b"\r\n"].concat());
    }
    wire.extend(b"\r\n");
    wire
}

/// What the handshake does with these replies.
fn observed(settings: Settings, replies: &[Vec<&[u8]>]) -> Vec<Event> {
    let log = Log::default();
    let proxy = match settings.login {
        Login::None => "http://p.example:3128",
        Login::Plain => "http://u:p@p.example:3128",
        Login::Colon => "http://a%3Ab:p@p.example:3128",
    };
    let proxy = Proxy::parse(proxy).expect("a proxy");
    let target = straumr_proxy::Target::parse("https://t.example/").expect("a target");
    let provider = settings.provider.then(|| -> Arc<dyn LoginProvider> {
        Arc::new(Provider {
            settings,
            log: Arc::clone(&log),
        })
    });
    let mut handshake = Handshake::with(&proxy, &target, Limits::default(), provider)
        .expect("a handshake")
        .with_entropy(straumr_base::entropy::SharedEntropy::new(Draws::default()));
    let mut replies = replies.iter().enumerate().map(|(i, fields)| {
        let last = i + 1 == replies.len();
        reply(settings, last, fields)
    });
    let (mut incoming, mut request) = (Vec::new(), Vec::new());
    let end = loop {
        straumr_fuzz_engine::turn();
        let result = match handshake.step().unwrap() {
            Step::Send { bytes, .. } => {
                request.extend_from_slice(bytes);
                let n = bytes.len();
                handshake.sent(n).unwrap();
                Ok(())
            }
            Step::Flush => {
                note(&log, Event::Request(authorization(&request)));
                request.clear();
                handshake.flushed().unwrap();
                Ok(())
            }
            Step::Receive(max) => {
                if incoming.is_empty() {
                    let Some(next) = replies.next() else {
                        break End::Waiting;
                    };
                    incoming = next;
                }
                let now: Vec<u8> = incoming.drain(..max.min(incoming.len())).collect();
                handshake.received(&now)
            }
            Step::Login { .. } => handshake.log_in(),
            Step::Open => {
                assert!(incoming.is_empty(), "the tunnel begins after the reply");
                break End::Open {
                    accepted: handshake.accepted(),
                };
            }
            step @ (Step::Reconnect | Step::Failed) => panic!("{step:?}"),
        };
        if let Err(error) = result {
            assert_eq!(handshake.step().unwrap(), Step::Failed);
            break ended(error);
        }
    };
    note(&log, Event::End(end));
    std::mem::take(&mut *log.lock().expect("nothing panics with it"))
}

struct Challenge {
    /// Names in lower case.
    scheme: String,
    token: Option<Vec<u8>>,
    params: Vec<(String, String)>,
}
impl Challenge {
    fn param(&self, name: &str) -> Option<&str> {
        let mut of = self.params.iter().filter(|(own, _)| own == name);
        of.next().map(|(_, value)| &value[..])
    }
    /// RFC 9110 section 11.2: a name is there once.
    fn add(&mut self, name: &[u8], value: String) -> Option<()> {
        let name = lower(name);
        let new = self.param(&name).is_none();
        self.params.push((name, value));
        new.then_some(())
    }
}

fn lower(name: &[u8]) -> String {
    name.iter()
        .map(|&b| char::from(b.to_ascii_lowercase()))
        .collect()
}

#[derive(Clone, Copy)]
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn run(&mut self, of: impl Fn(u8) -> bool) -> &'a [u8] {
        let end = self.0.iter().position(|&b| !of(b)).unwrap_or(self.0.len());
        let (run, rest) = self.0.split_at(end);
        self.0 = rest;
        run
    }
    fn blank(&mut self) {
        self.run(|b| matches!(b, b' ' | b'\t'));
    }
    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }
    fn is_over(&self) -> bool {
        matches!(self.0.first(), None | Some(b','))
    }
    fn name(&mut self) -> Option<&'a [u8]> {
        Some(self.run(straumr_test_support::http1::is_tchar)).filter(|name| !name.is_empty())
    }
    /// What follows the name of a parameter.
    fn value(&mut self) -> Option<String> {
        self.blank();
        if self.next()? != b'=' {
            return None;
        }
        self.blank();
        if self.0.first() != Some(&b'"') {
            return self
                .name()
                .map(|value| String::from_utf8_lossy(value).into());
        }
        self.next();
        let mut value = Vec::new();
        loop {
            straumr_fuzz_engine::turn();
            match self.next()? {
                b'"' => return String::from_utf8(value).ok(),
                b'\\' => value.push(self.next()?),
                b => value.push(b),
            }
        }
    }
    fn token(&mut self) -> Option<Vec<u8>> {
        let text = self.run(fields::in_token68);
        let padding = self.run(|b| b == b'=');
        self.blank();
        (!text.is_empty() && self.is_over()).then(|| [text, padding].concat())
    }
}

/// The challenges of one field. It is read on its own, so a parameter belongs to a challenge of
/// the same field, and to one that has a parameter already.
fn challenges(field: &[u8]) -> Option<Vec<Challenge>> {
    let mut at = Cursor(field);
    let mut list: Vec<Challenge> = Vec::new();
    loop {
        straumr_fuzz_engine::turn();
        at.run(|b| matches!(b, b',' | b' ' | b'\t'));
        if at.0.is_empty() {
            return Some(list);
        }
        let name = at.name()?;
        let spaced = at.0.first() == Some(&b' ');
        let after = at;
        at.blank();
        if at.0.first() == Some(&b'=') {
            at = after;
            let value = at.value()?;
            let last = list.last_mut().filter(|last| !last.params.is_empty())?;
            last.add(name, value)?;
        } else {
            let mut challenge = Challenge {
                scheme: lower(name),
                token: None,
                params: Vec::new(),
            };
            if !at.is_over() {
                let start = at;
                challenge.token = at.token();
                if challenge.token.is_none() {
                    at = start;
                    let name = at.name()?;
                    let value = at.value()?;
                    challenge.add(name, value)?;
                }
                if !spaced {
                    return None;
                }
            }
            list.push(challenge);
        }
        at.blank();
        if !at.is_over() {
            return None;
        }
    }
}

/// A Digest challenge that can be answered.
struct Offer<'a> {
    realm: &'a str,
    nonce: &'a str,
    opaque: Option<&'a str>,
    /// As it is sent.
    algorithm: &'static str,
    userhash: bool,
    stale: bool,
}
impl<'a> Offer<'a> {
    fn new(challenge: &'a Challenge) -> Option<Self> {
        // What goes into a field of ours: RFC 9110 section 5.6.4, with obs-text.
        let echo = |name| {
            let value = challenge.param(name)?;
            let fits = |b| matches!(b, b'\t' | b' '..=b'~' | 0x80..);
            let fits = value.bytes().all(fits);
            Some((value, fits))
        };
        let fitting = |name| echo(name).filter(|&(_, fits)| fits).map(|(value, _)| value);
        let says = |name, what: &str| {
            let value = challenge.param(name);
            value.map(|value| value.eq_ignore_ascii_case(what))
        };
        let algorithm = ["SHA-256", "SHA-256-sess", "MD5", "MD5-sess"]
            .into_iter()
            .find(|name| says("algorithm", name).unwrap_or(*name == "MD5"))?;
        let mut qop = challenge.param("qop")?.as_bytes().split(|&b| b == b',');
        let usable = challenge.scheme == "digest"
            && qop.any(|item| bare(item).eq_ignore_ascii_case(b"auth"))
            && says("charset", "utf-8").unwrap_or(true)
            && echo("opaque").is_none_or(|(_, fits)| fits);
        usable.then_some(Self {
            realm: fitting("realm")?,
            nonce: fitting("nonce")?,
            opaque: fitting("opaque"),
            algorithm,
            userhash: says("userhash", "true").unwrap_or(false),
            stale: says("stale", "true").unwrap_or(false),
        })
    }

    /// RFC 7616 section 3.4.
    fn answer(&self, login: Login, count: u32, cnonce: &str) -> String {
        let hash = |text: String| match self.algorithm.starts_with("SHA") {
            true => hex(&Sha256::digest(text.as_bytes())),
            false => hex(&Md5::digest(text.as_bytes())),
        };
        let quoted = |text: &str| {
            let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"")
        };
        let (user, realm, nonce) = (login.user(), self.realm, self.nonce);
        let mut key = hash(format!("{user}:{realm}:p"));
        if self.algorithm.ends_with("-sess") {
            key = hash(format!("{key}:{nonce}:{cnonce}"));
        }
        let what = hash(format!("CONNECT:{AUTHORITY}"));
        let proof = hash(format!("{key}:{nonce}:{count:08x}:{cnonce}:auth:{what}"));
        let user = if self.userhash {
            hash(format!("{user}:{realm}"))
        } else {
            user.to_owned()
        };
        let mut answer = format!(
            "Digest username=\"{user}\", realm={}, uri=\"{AUTHORITY}\", algorithm={}, nonce={}, \
             nc={count:08x}, cnonce=\"{cnonce}\", qop=auth, response=\"{proof}\"",
            quoted(realm),
            self.algorithm,
            quoted(nonce),
        );
        if let Some(opaque) = self.opaque {
            answer += &format!(", opaque={}", quoted(opaque));
        }
        if self.userhash {
            answer += ", userhash=true";
        }
        answer
    }
}

/// The login that the last request had.
enum Sent {
    Nothing,
    Basic,
    Digest {
        nonce: String,
        /// The requests with this nonce.
        count: u32,
        /// Of a session, which keeps the one it began with.
        cnonce: Option<String>,
        renewed: bool,
    },
    Exchange {
        scheme: LoginScheme,
        steps: u8,
    },
}

/// What the challenges say to an exchange that goes on.
fn continued(
    all: &[&Challenge],
    broken: bool,
    scheme: LoginScheme,
) -> Result<Option<Vec<u8>>, End> {
    let name = lower(scheme.name().as_bytes());
    let of: Vec<_> = all.iter().filter(|c| c.scheme == name).collect();
    let is_bare = |c: &&&Challenge| c.token.is_none() && c.params.is_empty();
    match of[..] {
        _ if broken => Err(End::BadToken),
        _ if of.iter().all(is_bare) => Ok(None),
        [
            Challenge {
                token: Some(token),
                params,
                ..
            },
        ] if params.is_empty() => STANDARD.decode(token).map(Some).map_err(|_| End::BadToken),
        _ => Err(End::BadToken),
    }
}

/// What the handshake has to do with these replies.
fn expected(settings: Settings, replies: &[Vec<&[u8]>], marks: &mut Marks) -> Vec<Event> {
    let Settings { login, .. } = settings;
    let basic = || Some(format!("Basic {}", STANDARD.encode("u:p")));
    let mut log = Vec::new();
    let mut sent = Sent::Nothing;
    let mut first = None;
    if !settings.provider && login == Login::Plain {
        sent = Sent::Basic;
        first = basic();
    }
    log.push(Event::Request(first));
    let mut draws = 0u8;

    for (i, fields) in replies.iter().enumerate() {
        let read: Vec<_> = fields.iter().map(|field| challenges(field)).collect();
        let broken = read.iter().any(Option::is_none);
        let all: Vec<_> = read.iter().flatten().flatten().collect();

        if i + 1 == replies.len() && settings.opens {
            let mut accepted = matches!(sent, Sent::Basic | Sent::Digest { .. });
            if let Sent::Exchange { scheme, .. } = sent {
                accepted =
                    login != Login::None && settings.configured && settings.proof != Proof::None;
                match continued(&all, broken, scheme) {
                    Err(end) => {
                        log.push(Event::End(end));
                        return log;
                    }
                    Ok(None) => {}
                    Ok(token) => {
                        log.push(Event::Step(token));
                        marks.reached("last token");
                    }
                }
            }
            log.push(Event::End(End::Open { accepted }));
            return log;
        }

        if let Sent::Exchange { scheme, steps } = &mut sent {
            let token = match settings.proof {
                Proof::Complete => Ok(None),
                _ => continued(&all, broken, *scheme),
            };
            let token = match token {
                Ok(Some(token)) => token,
                Ok(None) => {
                    log.push(Event::End(
                        if login != Login::None
                            && settings.configured
                            && settings.proof != Proof::None
                        {
                            End::Rejected
                        } else {
                            End::ExchangeRejected
                        },
                    ));
                    return log;
                }
                Err(end) => {
                    log.push(Event::End(end));
                    return log;
                }
            };
            *steps += 1;
            log.push(Event::Step(Some(token)));
            log.push(Event::Request(Some(shown(*scheme, *steps))));
            marks.reached("token");
            continue;
        }

        if settings.provider && matches!(sent, Sent::Nothing) {
            let usable = |scheme: &&LoginScheme| {
                let name = lower(scheme.name().as_bytes());
                all.iter().find(|c| c.scheme == name).is_some_and(|c| {
                    let token = c.token.as_deref().unwrap_or_default();
                    c.params.is_empty() && STANDARD.decode(token).is_ok()
                })
            };
            if let Some(&scheme) = settings.schemes.iter().find(usable) {
                sent = Sent::Exchange { scheme, steps: 1 };
                log.push(Event::Start(scheme));
                log.push(Event::Step(None));
                log.push(Event::Request(Some(shown(scheme, 1))));
                marks.reached("exchange");
                continue;
            }
        }

        let offers: Vec<_> = all.iter().filter_map(|c| Offer::new(c)).collect();
        let strong = offers.iter().find(|o| o.algorithm.starts_with("SHA"));
        let offer = strong.or(offers.first());
        let has_basic = all.iter().any(|c| c.scheme == "basic");
        let (offer, known, renewed) = match (&sent, offer) {
            _ if login == Login::None => {
                log.push(Event::End(End::Required));
                return log;
            }
            (Sent::Nothing, Some(offer)) => (offer, None, false),
            (Sent::Basic, Some(offer)) if !has_basic => (offer, None, false),
            (
                Sent::Digest {
                    nonce,
                    count,
                    cnonce,
                    renewed: false,
                },
                Some(offer),
            ) if offer.stale => {
                marks.reached("renewal");
                let known = (offer.nonce == nonce).then(|| (*count, cnonce.clone()));
                (offer, known, true)
            }
            (Sent::Digest { renewed: true, .. }, Some(offer)) if offer.stale => {
                log.push(Event::End(End::Exhausted));
                return log;
            }
            (Sent::Nothing, None) if has_basic && login == Login::Plain => {
                sent = Sent::Basic;
                log.push(Event::Request(basic()));
                continue;
            }
            (Sent::Nothing, None) => {
                let end = if has_basic {
                    End::Unsendable
                } else {
                    End::Required
                };
                log.push(Event::End(end));
                return log;
            }
            _ => {
                log.push(Event::End(End::Rejected));
                return log;
            }
        };
        let (count, kept) = known.unwrap_or((0, None));
        let count = count + 1;
        // Only a session goes on with the one it began with (RFC 7616 section 3.4.2).
        let session = offer.algorithm.ends_with("-sess");
        let cnonce = kept.filter(|_| session).unwrap_or_else(|| {
            draws += 1;
            hex(&[draws - 1; 16])
        });
        log.push(Event::Request(Some(offer.answer(login, count, &cnonce))));
        marks.reached("digest");
        sent = Sent::Digest {
            nonce: offer.nonce.to_owned(),
            count,
            cnonce: session.then_some(cnonce),
            renewed,
        };
    }
    log.push(Event::End(End::Waiting));
    log
}

fn shown(scheme: LoginScheme, step: u8) -> String {
    let name = match scheme {
        LoginScheme::Ntlm => "NTLM",
        _ => "Negotiate",
    };
    format!("{name} {}", STANDARD.encode(provided(step)))
}

fn proxy_challenge(data: &[u8], marks: &mut Marks) {
    let Some((&settings, data)) = data.split_first() else {
        return;
    };
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let settings = Settings::new(settings);
    let replies: Vec<Vec<&[u8]>> = lines
        .split(|line| line.is_empty())
        .take(4)
        .map(<[&[u8]]>::to_vec)
        .collect();
    let expected = expected(settings, &replies, marks);
    let observed = observed(settings, &replies);
    assert_eq!(observed, expected);
    match observed.last() {
        Some(Event::End(End::Open { accepted: true })) => marks.reached("accepted"),
        Some(Event::End(End::BadToken)) => marks.reached("bad token"),
        Some(Event::End(End::Rejected | End::ExchangeRejected)) => marks.reached("rejected"),
        Some(Event::End(End::Exhausted)) => marks.reached("exhausted"),
        Some(Event::End(End::Unsendable)) => marks.reached("unsendable"),
        _ => {}
    }
}

const WORDS: &[&[u8]] = &[
    b"NTLM",
    b"NTLM TlRMTVNTUAAC",
    b"Negotiate YQ==",
    b"Negotiate",
    b"Basic realm=\"a\"",
    b"Digest realm=\"r\", nonce=\"n\", qop=\"auth\"",
    b"Digest realm=r, nonce=n, qop=auth, algorithm=SHA-256, stale=true",
    b", algorithm=MD5-sess",
    b", algorithm=\"SHA-256-sess\"",
    b", algorithm=SHA-512-256",
    b", userhash=true",
    b", charset=UTF-8",
    b", opaque=\"o\"",
    b", stale=TRUE",
    b", nonce=m",
    b"qop=\"auth-int, auth\"",
    b"\"",
    b"\\\"",
    b"\\",
    b"=",
    b" = ",
    b",",
    b", ",
    b"\n",
    b"\n\n",
    b"\t",
    b" ",
    b"\xc2\xa0",
];

pub const TARGETS: &[Target] = &[Target {
    name: "proxy_challenge",
    run: proxy_challenge,
    words: WORDS,
    seeds: || {
        let input = |flags: u8, body: &[u8]| [&[flags][..], body].concat();
        vec![
            Seed::new(
                "NTLM, with a last token but no configured login",
                input(OPENS | PROVIDER | NTLM_FIRST | PARTIAL | CONFIGURED, b"Basic realm=x\nNTLM\n\nNTLM TlRMTVNTUAAC\n\nntlm YQ=="),
                &["exchange", "token", "last token"],
            ),
            Seed::new(
                "NTLM, with a last token",
                input(OPENS | PROVIDER | NTLM_FIRST | PLAIN | PARTIAL | CONFIGURED, b"Basic realm=x\nNTLM\n\nNTLM TlRMTVNTUAAC\n\nntlm YQ=="),
                &["exchange", "token", "last token", "accepted"],
            ),
            Seed::new(
                "Negotiate, since the token for NTLM is none",
                input(PROVIDER | NTLM_FIRST, b"NTLM YQ=, Negotiate YWI=\n\nNegotiate YQ==, Negotiate"),
                &["exchange", "bad token"],
            ),
            Seed::new(
                "a field that is broken in an exchange",
                input(PROVIDER, b"NTLM\n\nNTLM YQ==\nBasic realm=\"x"),
                &["exchange", "bad token"],
            ),
            Seed::new(
                "a refused configured proof",
                input(PROVIDER | PLAIN | COMPLETE | CONFIGURED, b"NTLM\n\nNTLM YQ=="),
                &["exchange","rejected"],
            ),
            Seed::new(
                "a refused exchange",
                input(PROVIDER | COMPLETE, b"NTLM\n\nNTLM YQ=="),
                &["exchange", "rejected"],
            ),
            Seed::new(
                "Digest instead of Basic",
                input(OPENS | PLAIN, b"Digest realm=\"a, \\\"b\\\"\", nonce = \"x\\\\y\", qop=\"auth-int, auth\", opaque=\"\"\n\n "),
                &["digest", "accepted"],
            ),
            Seed::new(
                "the better Digest, and its renewal",
                input(COLON, b"Digest realm=r, nonce=n, qop=auth, Digest realm=r, nonce=n, qop=auth, algorithm=SHA-256-sess, userhash=true\n\n\
                  Digest realm=r, nonce=n, qop=auth, algorithm=SHA-256-sess, stale=TRUE\n\n\
                  Digest realm=r, nonce=m, qop=auth, stale=true"),
                &["digest", "renewal", "exhausted"],
            ),
            Seed::new("a login that Basic cannot say", input(COLON, b"Basic"), &["unsendable"]),
            // HTTP has no other white space than a space and a tab.
            Seed::new(
                "a qop with a space of Unicode",
                input(COLON, b"Digest realm=r, nonce=n, qop=\"auth\xc2\xa0\""),
                &[],
            ),
        ]
    },
    mutate: None,
}];
