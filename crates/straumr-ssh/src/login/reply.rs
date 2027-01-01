use super::*;

/// Only a fully written request can have a method-specific response.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    BannerOnly,
    Response(Method),
    SuccessOnly,
}

/// Borrowed untrusted text. Escape control characters before display.
pub struct Banner<'a> {
    pub message: &'a str,
    pub language: &'a str,
}

pub enum Reply<'a> {
    Banner(Banner<'a>),
    Extensions(Option<&'a str>),
    Failure { methods: &'a str, partial: bool },
    Success,
    PasswordChangeRequired,
}

fn text<'a>(r: &mut wire::Reader<'a>) -> wire::Result<Banner<'a>> {
    let message = str::from_utf8(r.string()?).map_err(|_| wire::Error::Invalid)?;
    let language = r.string()?;
    if !language
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(wire::Error::Invalid);
    }
    Ok(Banner {
        message,
        language: str::from_utf8(language).map_err(|_| wire::Error::Invalid)?,
    })
}

/// Decode one complete authentication payload in its receive state.
pub fn decode(payload: &[u8], expect: Expect) -> wire::Result<Reply<'_>> {
    if payload.len() > MAX_PAYLOAD {
        return Err(wire::Error::Length);
    }
    wire::decode(payload, |r| match (r.byte()?, expect) {
        (53, Expect::BannerOnly | Expect::Response(_)) => Ok(Reply::Banner(text(r)?)),
        (7, Expect::Response(_)) => Ok(Reply::Extensions(r.extensions()?)),
        (51, Expect::Response(method)) => {
            let methods = r.names()?;
            let partial = r.boolean()?;
            // RFC 4252 §§4, 5.2. "none" can grant access outright,
            // but cannot be an offered method or one completed factor.
            if methods.split(',').any(|m| m == "none")
                || (partial && method == Method::NoCredentials)
            {
                return Err(wire::Error::Invalid);
            }
            Ok(Reply::Failure { methods, partial })
        }
        (52, Expect::Response(_) | Expect::SuccessOnly) => Ok(Reply::Success),
        (60, Expect::Response(Method::Password)) => {
            text(r)?;
            Ok(Reply::PasswordChangeRequired)
        }
        _ => Err(wire::Error::Invalid),
    })
}
