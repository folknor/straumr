//! Declaration and coding checks precede both ways to collect a body.
use super::{Body, Request, media};
use crate::{BodyError, BodyFormat, ContentError};
use serde::de::DeserializeOwned;

#[cfg(feature = "form")]
pub(super) fn query<T: serde::de::DeserializeOwned>(
    head: &crate::OwnedRequestHead,
) -> Result<T, crate::ContentError> {
    serde_urlencoded::from_str(head.view().query().unwrap_or(""))
        .map_err(|_| crate::ContentError::Query)
}

pub(super) enum Declaration {
    Declared,
    Any,
}
pub(super) trait Decoder: Sized + Send {
    const FORMAT: BodyFormat;
    fn parse<T: DeserializeOwned>(data: &[u8]) -> Result<T, ContentError>;
    fn take(req: &mut Request, declaration: Declaration) -> Result<Body, BodyError> {
        match declaration {
            Declaration::Declared => {
                media::declared(req.content(), Self::FORMAT)?;
            }
            Declaration::Any => media::uncoded(req.content())?,
        }
        Ok(req.take_body())
    }
    async fn read<T: DeserializeOwned>(
        self,
        req: &mut Request,
        cap: crate::BodyLimit,
        declaration: Declaration,
    ) -> Result<T, BodyError> {
        let body = Self::take(req, declaration)?;
        Ok(Self::parse(&body.collect(cap).await?)?)
    }
    fn blocking<T: DeserializeOwned>(
        self,
        req: &mut Request,
        cap: crate::BodyLimit,
        declaration: Declaration,
    ) -> Result<T, BodyError> {
        let body = Self::take(req, declaration)?.blocking();
        Ok(Self::parse(&body.collect(cap)?)?)
    }
}
#[cfg(feature = "json")]
pub(super) struct Json;
#[cfg(feature = "json")]
impl Decoder for Json {
    const FORMAT: BodyFormat = BodyFormat::Json;
    fn parse<T: DeserializeOwned>(data: &[u8]) -> Result<T, ContentError> {
        let refused = |problem, line, column| ContentError::Json {
            problem,
            position: crate::JsonPosition {
                line,
                column: std::num::NonZeroUsize::new(column),
            },
        };
        let text = std::str::from_utf8(data).map_err(|error| {
            let before = &data[..error.valid_up_to()];
            let lines = before.split(|&b| b == b'\n');
            let last = lines.clone().next_back().unwrap_or_default();
            refused(
                crate::ContentProblem::Malformed,
                lines.count(),
                last.len() + 1,
            )
        })?;
        serde_json::from_str(text).map_err(|error| {
            // The parser stops at the first thing that does not fit, and has seen
            // nothing of the rest by then. Nor does the category of its error tell: it
            // calls a number that is too large a mistake in the syntax.
            match serde_json::from_str::<serde::de::IgnoredAny>(text) {
                Ok(_) => refused(
                    crate::ContentProblem::Mismatch,
                    error.line(),
                    error.column(),
                ),
                Err(error) => refused(
                    crate::ContentProblem::Malformed,
                    error.line(),
                    error.column(),
                ),
            }
        })
    }
}
#[cfg(feature = "form")]
pub(super) struct Form;
#[cfg(feature = "form")]
impl Decoder for Form {
    const FORMAT: BodyFormat = BodyFormat::Form;
    fn parse<T: DeserializeOwned>(data: &[u8]) -> Result<T, ContentError> {
        serde_urlencoded::from_bytes(data).map_err(|_| ContentError::Form)
    }
}
