//! The answer to a request that the server had no room for.
use super::{Refusal, Reply, Whose};

/// A 503 that keeps the reason for the layers and the listener.
impl From<Refusal> for Reply {
    fn from(reason: Refusal) -> Self {
        let mut reply = Self::from(crate::failure::NO_CAPACITY);
        reply.trouble().refusal = Some(reason);
        reply
    }
}
impl Reply {
    /// Keep the close flag, layer values and any earlier error when the
    /// response has to give way to a refusal.
    pub(crate) fn replace_refused(&mut self, mut reply: Self) {
        self.trouble().refusal = reply.trouble().refusal.take();
        self.substitute(reply);
    }

    /// Report before a layer can replace the reply, including when an
    /// encoder or body worker is the first to find no room after dispatch.
    pub(crate) fn report_refusal(&self, whose: &Whose) {
        if let Some(reason) = self.refusal() {
            whose.refused(reason);
        }
    }
}
