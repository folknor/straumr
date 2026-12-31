//! What applications make of a reply.
use super::Reply;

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
    pub(super) fn cors(self) -> Self {
        self.map_head(super::cors::permissive_origin)
    }
    #[cfg(feature = "compression")]
    pub(super) fn vary(self) -> Self {
        self.map_head(super::coding::vary)
    }
    #[cfg(feature = "json")]
    pub fn json(
        status: crate::FinalStatus,
        value: &impl serde::Serialize,
    ) -> serde_json::Result<Self> {
        Ok(crate::Response::new(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?)
            .into())
    }
}
