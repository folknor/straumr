/// Limits on automatic buffering, independent of the streaming body limit.
/// The tighter limit wins when handing a body to another app. Manual readers
/// specify their own collection cap.
#[derive(Clone, Copy)]
pub struct CollectionLimits {
    /// Remaining bytes for a collected route or the JSON and form extractors.
    /// Defaults to the callback server's collection limit (1 MiB).
    pub bytes: crate::BodyLimit,
    /// The streaming multipart extractor has its own per-part and total bounds.
    #[cfg(feature = "multipart")]
    pub multipart: super::multipart::Limits,
}
impl Default for CollectionLimits {
    fn default() -> Self {
        Self {
            bytes: crate::tuning::DEFAULT_COLLECTION,
            #[cfg(feature = "multipart")]
            multipart: Default::default(),
        }
    }
}
impl CollectionLimits {
    pub(super) fn tighten(&mut self, other: &Self) {
        self.bytes.0 = self.bytes.0.min(other.bytes.0);
        #[cfg(feature = "multipart")]
        self.multipart.tighten(&other.multipart);
    }
}
