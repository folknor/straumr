//! What applications make of a reply.
use super::Reply;

// FieldError needs its operation: a preflight answers 400, authentication
// can demand 401 and an unsupported declaration gets 415. Nor does a cookie
// encoding mistake or a forwarding policy failure specify a client response.
// Leave those choices to the handler that knows the operation.

/// As a [`BodyError::Content`](crate::BodyError::Content), also for a query or a path.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl From<crate::ContentError> for Reply {
    fn from(error: crate::ContentError) -> Self {
        crate::BodyError::from(error).into()
    }
}
impl Reply {
    #[cfg(feature = "compression")]
    pub(super) fn vary(self) -> Self {
        self.map_head(super::coding::Negotiated::vary)
    }
    #[cfg(feature = "json")]
    pub fn json(
        status: crate::FinalStatus,
        value: &impl serde::Serialize,
    ) -> serde_json::Result<Self> {
        Ok(crate::Response::new(status)
            .header("content-type", super::MediaType::JSON.as_str())
            .body(serde_json::to_vec(value)?)
            .into())
    }
}

#[cfg(test)]
mod tests;
