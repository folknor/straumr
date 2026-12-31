//! The corpus as `limbo/models.py` of x509-limbo describes it, and the revision of it that the
//! comparison is made with. Whatever a case asks for is read without leeway. What it only says
//! about itself, such as its features, can be any text.
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, MapAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::value::RawValue;
use std::{collections::BTreeSet, fmt, marker::PhantomData, net::IpAddr};
use straumr_crypto::hash::sha256;
use straumr_tls::x509::Time;

/// What a comparison has to be made with to count as evidence.
pub struct Pin {
    pub revision: &'static str,
    /// Of `limbo.json`.
    pub sha256: &'static str,
    /// The instant for the cases that leave it to the clock: when the revision was committed.
    pub instant: &'static str,
    /// Over the JSON text of every case that a ledger names, as the file has it and in its order.
    /// A ledger row is an opinion on the case that had this text.
    pub excepted: &'static str,
}

pub const PIN: Pin = Pin {
    revision: "5a527272010712a5f27ba70eaacb3cc3e72f30cd",
    sha256: "5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540",
    instant: "2026-12-18T20:49:19+00:00",
    excepted: "5f796264c94a066e3a108a9aa8709bddd0ddc0389fb8db0f168fb0c52ada6c69",
};

impl Pin {
    pub fn url(&self) -> String {
        format!(
            "https://raw.githubusercontent.com/C2SP/x509-limbo/{}/limbo.json",
            self.revision
        )
    }

    /// The digest of `bytes`, if they are those of the pinned file.
    pub fn check(&self, bytes: &[u8]) -> Result<String, String> {
        let digest = hex(&sha256(bytes));
        if digest == self.sha256 {
            return Ok(digest);
        }
        Err(format!(
            "this is not the pinned corpus: its SHA-256 is {digest}, and that of {} is {}",
            self.url(),
            self.sha256
        ))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One case, with its text in the file.
pub struct Entry<'a> {
    pub case: Case,
    pub text: &'a str,
}

/// A case whose every request is one that this comparison can put to the verifier, but for
/// [`depth`](Self::depth).
pub struct Case {
    pub id: String,
    pub roots: Vec<String>,
    pub crls: Vec<String>,
    pub peer: String,
    pub intermediates: Vec<String>,
    /// `None` leaves it to the clock.
    pub time: Option<Time>,
    pub question: Question,
    pub expected: Expected,
    /// How long a chain may be. The verifier has no such option.
    pub depth: Option<u64>,
    /// What the corpus says about the case, for whoever has to look into it.
    pub about: String,
}

pub enum Question {
    /// Whether the certificate is that of this server, or of any if there is no name.
    Server(Option<String>),
    /// Whether the certificate is that of a client with these mail addresses.
    Client(Vec<String>),
}

/// A vocabulary of the corpus. Serde's own enums would also take `{"FAILURE": null}`.
macro_rules! vocabulary {
    ($(#[$attr:meta])* $name:ident { $($variant:ident = $text:literal,)* }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
        #[serde(try_from = "String")]
        pub enum $name { $($variant,)* }

        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(text: String) -> Result<Self, String> {
                match text.as_str() {
                    $($text => Ok(Self::$variant),)*
                    _ => Err(format!("{text:?} is no {}", stringify!($name))),
                }
            }
        }
    };
}

vocabulary!(Expected {
    Success = "SUCCESS",
    Failure = "FAILURE",
});
vocabulary!(Kind {
    Server = "SERVER",
    Client = "CLIENT",
});
vocabulary!(NameKind {
    Mail = "RFC822",
    Dns = "DNS",
    Ip = "IP",
});

/// Only an object, with each member once. A derived struct would also take an array of its
/// members' values.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Members<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(Members(PhantomData))
    }
}

/// `null` or a value. Without this serde takes a member that is missing for `null`.
fn nullable<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// A private key that nothing here needs: it is not kept.
fn unread_key<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
    nullable::<D, String>(d).map(drop)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    version: u64,
    #[serde(borrow)]
    testcases: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerName {
    kind: NameKind,
    value: String,
}

/// All that a case has. Every member has to be there.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    id: String,
    conflicts_with: Vec<String>,
    features: Vec<String>,
    importance: String,
    description: String,
    validation_kind: Kind,
    trusted_certs: Vec<String>,
    untrusted_intermediates: Vec<String>,
    peer_certificate: String,
    #[serde(rename = "peer_certificate_key", deserialize_with = "unread_key")]
    _key: (),
    #[serde(deserialize_with = "nullable")]
    validation_time: Option<String>,
    signature_algorithms: Vec<String>,
    key_usage: Vec<String>,
    extended_key_usage: Vec<String>,
    expected_result: Expected,
    #[serde(deserialize_with = "nullable")]
    expected_peer_name: Option<Object<PeerName>>,
    expected_peer_names: Vec<Object<PeerName>>,
    #[serde(deserialize_with = "nullable")]
    max_chain_depth: Option<u64>,
    crls: Vec<String>,
}

impl Written {
    fn question(&self) -> Result<Question, String> {
        let of_kind = |name: &Object<PeerName>| {
            let is_address = name.0.value.parse::<IpAddr>().is_ok();
            if is_address == (name.0.kind == NameKind::Ip) {
                Ok(name.0.value.clone())
            } else {
                Err(format!("{:?} is no {:?}", name.0.value, name.0.kind))
            }
        };
        match self.validation_kind {
            Kind::Server if !self.expected_peer_names.is_empty() => {
                Err("the names of a client are asked of a server".into())
            }
            Kind::Server => match &self.expected_peer_name {
                Some(name) if name.0.kind == NameKind::Mail => {
                    Err("a mail address is asked of a server".into())
                }
                name => Ok(Question::Server(name.as_ref().map(of_kind).transpose()?)),
            },
            Kind::Client if self.expected_peer_name.is_some() => {
                Err("the name of a server is asked of a client".into())
            }
            Kind::Client => {
                // They are compared as they are written.
                let mail = |name: &Object<PeerName>| match name.0.kind {
                    NameKind::Mail => Ok(name.0.value.clone()),
                    _ => Err("something else than a mail address is asked of a client"),
                };
                let mails = self.expected_peer_names.iter().map(mail);
                Ok(Question::Client(mails.collect::<Result<_, _>>()?))
            }
        }
    }

    /// Refuses what the comparison would otherwise pass over in silence. The verifier always
    /// asks for `digitalSignature` and for the purpose of the peer, and has no way to ask for
    /// more or for less.
    fn accept(self) -> Result<Case, String> {
        if !is_id(&self.id) {
            return Err("this is no ID".into());
        }
        let question = self.question()?;
        let purpose = match question {
            Question::Server(_) => "serverAuth",
            Question::Client(_) => "clientAuth",
        };
        for (what, asked, always) in [
            ("signature_algorithms", &self.signature_algorithms, None),
            ("key_usage", &self.key_usage, Some("digitalSignature")),
            (
                "extended_key_usage",
                &self.extended_key_usage,
                Some(purpose),
            ),
        ] {
            let supported = match asked.as_slice() {
                [] => true,
                [one] => Some(one.as_str()) == always,
                _ => false,
            };
            if !supported {
                return Err(format!("{what} {asked:?} is not supported here"));
            }
        }
        let time = self.validation_time.as_deref().map(instant).transpose()?;
        Ok(Case {
            about: format!(
                "features {:?}, importance {}, conflicts with {:?}, {}",
                self.features,
                self.importance,
                self.conflicts_with,
                self.description.lines().next().unwrap_or_default()
            ),
            id: self.id,
            roots: self.trusted_certs,
            crls: self.crls,
            peer: self.peer_certificate,
            intermediates: self.untrusted_intermediates,
            time,
            question,
            expected: self.expected_result,
            depth: self.max_chain_depth,
        })
    }
}

/// `webpki::san::exact-dns-san`, by the grammar of the corpus.
fn is_id(text: &str) -> bool {
    text.split("::").all(|part| {
        let mark = |byte: u8| byte.is_ascii_alphanumeric() || b"-.".contains(&byte);
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && bytes.len() > 0
            && bytes.all(mark)
    })
}

/// `2024-03-01T00:00:00+00:00`, also with three decimals of a second. Those are cut off, as from
/// the clock of a connection: certificates know whole seconds.
pub fn instant(text: &str) -> Result<Time, String> {
    let read = || {
        let bytes = text.strip_suffix("+00:00")?.as_bytes();
        let (whole, fraction) = bytes.split_at_checked(19)?;
        let sound = match fraction {
            [] => true,
            [b'.', digits @ ..] => digits.len() == 3 && digits.iter().all(u8::is_ascii_digit),
            _ => false,
        };
        let shape = whole.iter().zip(b"0000-00-00T00:00:00");
        let mut shape = shape.map(|(byte, shape)| match shape {
            b'0' => byte.is_ascii_digit(),
            mark => byte == mark,
        });
        if !sound || !shape.all(|fits| fits) {
            return None;
        }
        let number = |from: usize, to: usize| {
            let digits = whole[from..to].iter();
            digits.fold(0_u16, |sum, digit| sum * 10 + u16::from(digit - b'0'))
        };
        let pair = |from: usize| u8::try_from(number(from, from + 2)).ok();
        Time::utc_checked(
            number(0, 4).into(),
            pair(5)?,
            pair(8)?,
            pair(11)?,
            pair(14)?,
            pair(17)?,
        )
        .ok()
    };
    read().ok_or_else(|| format!("{text:?} is no UTC time of the corpus"))
}

/// Every case, or all that is wrong with the file. A case is called by its number as well, since
/// one that cannot be read may have no ID, or two.
pub fn read(bytes: &[u8]) -> Result<Vec<Entry<'_>>, Vec<String>> {
    let text = std::str::from_utf8(bytes).map_err(|error| vec![error.to_string()])?;
    let Object(document): Object<Document<'_>> =
        serde_json::from_str(text).map_err(|error| vec![error.to_string()])?;
    if document.version != 1 {
        return Err(vec![format!("version {} is not 1", document.version)]);
    }
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    let mut ids = BTreeSet::new();
    for (number, raw) in document.testcases.iter().enumerate() {
        let text = raw.get();
        let case = serde_json::from_str(text)
            .map_err(|error| error.to_string())
            .and_then(|Object(written): Object<Written>| written.accept());
        match case {
            Ok(case) if !ids.insert(case.id.clone()) => {
                problems.push(format!("case {number}, {}: the ID is taken", case.id));
            }
            Ok(case) => entries.push(Entry { case, text }),
            Err(problem) => problems.push(format!("case {number}, {}: {problem}", id(text))),
        }
    }
    if problems.is_empty() {
        Ok(entries)
    } else {
        Err(problems)
    }
}

/// The ID of a case that cannot be read otherwise.
fn id(text: &str) -> String {
    #[derive(Deserialize)]
    struct Named {
        id: String,
    }
    serde_json::from_str(text).map_or_else(
        |_| "without a readable ID".into(),
        |Object(named): Object<Named>| named.id.escape_debug().to_string(),
    )
}
