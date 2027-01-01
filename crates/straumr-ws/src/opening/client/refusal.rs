use crate::memory::{self, Allowance, WipedText, WipedVec, no_more};
use crate::opening::client::ResponseRejected;
/// The server's answer when it did not switch protocols: its status and
/// header fields. The body is not read.
///
/// # Examples
///
/// ```no_run
/// fn status(refusal: &straumr_ws::Refusal) -> u16 {
///     refusal.status().as_u16()
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    status: straumr_http_core::Status,
    // Error is also carried by established connections. Only a refusal
    // should pay for the header index.
    headers: Box<[RefusalHeaders; 1]>,
}

#[derive(Clone, PartialEq, Eq)]
struct RefusalHeaders {
    names: WipedText,
    /// Wiped, since one can be a cookie.
    values: WipedVec,
    fields: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
}

impl Refusal {
    pub(crate) fn new<'a>(
        status: straumr_http_core::Status,
        headers: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
    ) -> Result<Self, ResponseRejected> {
        // The final head only, or fields that HTTP core has held to its ceilings. No
        // part grows past what was reserved for it.
        let failed = |_| ResponseRejected::AllocationFailed;
        let bytes = headers.clone().map(|(name, _)| name.len()).sum();
        let mut names = WipedText::default();
        let mut name_room = names
            .grant(Allowance::exactly(bytes), no_more)
            .map_err(failed)?;
        let bytes = headers.clone().map(|(_, value)| value.len()).sum();
        let mut values = WipedVec::default();
        let mut value_room = values
            .grant(Allowance::exactly(bytes), no_more)
            .map_err(failed)?;
        let (mut name_end, mut value_end) = (0, 0);
        let count = headers.clone().count();
        let index = headers.map(|(name, value)| {
            name_room.add(name);
            value_room.add(value);
            let starts = (name_end, value_end);
            name_end += name.len();
            value_end += value.len();
            (starts.0..name_end, starts.1..value_end)
        });
        let fields = memory::list(count, index).map_err(failed)?;
        let headers = RefusalHeaders {
            names,
            values,
            fields,
        };
        let stored = memory::list(1, std::iter::once(headers)).map_err(failed)?;
        Ok(Self {
            status,
            headers: stored
                .into_boxed_slice()
                .try_into()
                .map_err(|_| ResponseRejected::AllocationFailed)?,
        })
    }

    /// The HTTP status.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn status(&self) -> straumr_http_core::Status {
        self.status
    }

    /// The header fields in order, names as the server wrote them.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let headers = &self.headers[0];
        headers
            .fields
            .iter()
            .map(|(name, value)| (&headers.names[name.clone()], &headers.values[value.clone()]))
    }

    /// The first field called `name`, in any case.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the server answered {} instead of {}",
            self.status(),
            straumr_http_core::status::SWITCHING_PROTOCOLS
        )
    }
}

/// Both names and values are peer text. Leave them to explicit access.
impl core::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Refusal")
            .field("status", &self.status)
            .field("headers", &self.headers[0].fields.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use crate::opening::client::{ClientHandshake, NotOpened, OpeningResponse};

    #[test]
    fn refusal_debug_omits_peer_field_names_and_values() {
        let client = ClientHandshake::with_nonce([0; 16]);
        let wire = b"HTTP/1.1 403 Forbidden\r\nx-private-name: private-value\r\n\r\n";
        let (answer, _) = client.verify_head(wire).unwrap().unwrap();
        let shown = format!("{answer:?}");
        let OpeningResponse::Refused(reply) = answer else {
            panic!("expected refusal");
        };
        assert_eq!(reply.header("X-Private-Name"), Some(&b"private-value"[..]));
        for text in [shown, format!("{:#?}", NotOpened::Refused(reply))] {
            assert!(!text.contains("private-name"));
            assert!(!text.contains("private-value"));
        }
    }
}
