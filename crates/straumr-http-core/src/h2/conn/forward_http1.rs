//! The translation of a received request to HTTP/1.1. Nothing else in HTTP/2 knows of
//! [`h1`](crate::h1).

use super::{ReceivedRequest, RequestForm};
use crate::{FieldRule, FieldSection, InvalidState, Method, UsageError, h1::Request};

impl ReceivedRequest<'_> {
    /// Translate to an HTTP/1 request for a different hop. Only the writer
    /// generates Host and body framing. RFC 9113 section 8.2.3 requires
    /// cookie crumbs to travel as one field on that hop.
    ///
    /// # Errors
    /// An extended CONNECT needs a protocol-specific handshake. A TRACE
    /// cannot expose any field marked sensitive by the sender.
    pub fn forward_http1(&self) -> Result<Request, UsageError> {
        let head = self.head().view();
        if matches!(self.form, RequestForm::ExtendedConnect { .. }) {
            return Err(UsageError::InvalidState(
                InvalidState::UpgradeNotForwardable,
            ));
        }
        if head.method() == Method::TRACE
            && let Some(index) = self.fields.regular().position(|f| f.sensitive)
        {
            return Err(FieldRule::TraceCredential.at(FieldSection::Request.field(index)));
        }
        let mut values = head.header_all("cookie");
        let cookies = values.next().map(|first| {
            let mut joined = first.to_vec();
            for value in values {
                joined.extend_from_slice(b"; ");
                joined.extend_from_slice(value);
            }
            joined
        });
        let request = Request::new(head.method(), head.target()).forward_message(&head, cookies);
        request.validate()?;
        Ok(request)
    }
}
