//! The credentials that a server reads from `Authorization`, against a second reading that has
//! its Base64 from the crate `base64`. The lines of an input are fields of one request.
use crate::fields;
use base64::{Engine, engine::general_purpose::STANDARD};
use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit};
use straumr_server::web::headers;

/// What follows the scheme and its spaces, if there is one field and it has this scheme.
fn after<'a>(values: &[&'a [u8]], scheme: &[u8]) -> Option<&'a [u8]> {
    let [value] = values else {
        return None;
    };
    let value = fields::bare(value);
    let (name, rest) = value.split_at_checked(scheme.len())?;
    let start = rest.iter().position(|&b| b != b' ')?;
    (name.eq_ignore_ascii_case(scheme) && start > 0).then_some(&rest[start..])
}

/// RFC 7617, with UTF-8, and nothing that is a control character there.
fn pair(values: &[&[u8]]) -> Option<(String, String)> {
    let plain = STANDARD.decode(after(values, b"basic")?).ok()?;
    let plain = String::from_utf8(plain).ok()?;
    let colon = plain.find(':')?;
    let printable = !plain.contains(char::is_control);
    printable.then(|| (plain[..colon].to_owned(), plain[colon + 1..].to_owned()))
}

/// RFC 6750. The token is given out as it was sent.
fn token(values: &[&[u8]]) -> Option<Vec<u8>> {
    let token = after(values, b"bearer")?;
    let text = token.iter().take_while(|&&b| fields::in_token68(b)).count();
    let padded = token[text..].iter().all(|&b| b == b'=');
    (text > 0 && padded).then(|| token.to_vec())
}

fn basic(data: &[u8], marks: &mut Marks) {
    if let Some(values) = fields::lines(data) {
        let (basic, bearer) = fields::request("Authorization", &values, |head| {
            let bearer = headers::bearer(head)
                .ok()
                .flatten()
                .map(|token| token.expose().as_bytes().to_vec());
            (
                headers::basic(head).ok().flatten().map(|login| {
                    let (user, password) = login.expose();
                    assert!(login.password_matches(password.as_bytes()));
                    assert_eq!(login.user(), user);
                    (user.to_owned(), password.to_owned())
                }),
                bearer,
            )
        });
        assert_eq!(basic, pair(&values));
        assert_eq!(bearer, token(&values));
        if basic.is_some() {
            marks.reached("basic");
        }
        if bearer.is_some() {
            marks.reached("bearer");
        }
    }
    // The other way round: the input is the login, and what has to come out is known.
    let login = crate::text::text(data);
    if let Some((user, password)) = login.split_once(':')
        && data.len() <= straumr_fuzz_engine::MAX_INPUT
        && !login.contains(char::is_control)
    {
        let value = format!("Basic {}", STANDARD.encode(login));
        let read = fields::request("Authorization", &[value.as_bytes()], |head| {
            headers::basic(head)
        });
        assert_eq!(read.unwrap().unwrap().expose(), (user, password));
        marks.reached("written");
    }
}

/// Changes the login behind the Base64, which a change to the text nearly always breaks. Now and
/// then the text is changed after that.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let words: &[&[u8]] = &[b":", b"\xc3\xa5", b"\xc2\x85", b"\x7f", b" "];
    let of = |input: &[u8]| STANDARD.decode(after(&[input], b"basic")?).ok();
    let mut login = of(input).unwrap_or(b"u:p".to_vec());
    edit(&mut login, &of(other).unwrap_or_default(), words, rng);
    let scheme = ["Basic ", "bASIC  ", "Bearer "][rng.below(3)];
    *input = format!("{scheme}{}", STANDARD.encode(login)).into_bytes();
    if rng.below(4) == 0 {
        edit(input, other, &[b"=", b" ", b"\t", b"-", b"\n"], rng);
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "basic",
    run: basic,
    words: &[
        b"Basic ",
        b"bASIC  ",
        b"Bearer ",
        b"Basic dTpw",
        b"Basic dTpwOng=",
        b"Basic Og==",
        b"Basic w6U6w7g=",
        b"dTpw",
        b"OnA=",
        b"Og==",
        b"=",
        b"-_",
        b"\n",
        b" ",
        b"\t",
        b":",
    ],
    seeds: || {
        vec![
            Seed::new("a login", b"Basic dTpw", &["basic"]),
            Seed::new("a colon in the password", b"bASIC  dTpwOng=", &["basic"]),
            Seed::new("nothing on either side", b"Basic Og==", &["basic"]),
            Seed::new("outside of ASCII", b"Basic w6U6w7g=", &["basic"]),
            Seed::new("a token", b"bearer  a-._~+/9==", &["bearer"]),
            Seed::new("a login to write", "\u{e5}: b:\u{f8}", &["written"]),
            Seed::new("two fields", b"Basic dTpw\nBasic dTpw", &[]),
            Seed::new("spare bits", b"Basic dTpwOnh=", &[]),
            Seed::new("no padding", b"Basic dTpwOng", &[]),
            Seed::new("a line feed", b"Basic dToK", &[]),
            Seed::new("a control character of C1", b"Basic dTrChQ==", &[]),
        ]
    },
    mutate: Some(mutate),
}];
