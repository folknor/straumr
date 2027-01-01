//! What the connections ask of an application.
use super::{App, Reply};
use crate::{
    InvalidSetting,
    streaming::{Entry, Service, request::Delivery, sync::Leave},
};
impl Service for App {
    fn check(&self, entry: Entry) -> Result<(), InvalidSetting> {
        #[cfg(feature = "tokio")]
        if self.routes.has_deadline && matches!(entry, Entry::Threads | Entry::BlockingStream) {
            return Err(InvalidSetting::RequestTimeoutWithoutTokio);
        }
        for &group in &self.routes.upgrades {
            if !entry.supports(group) {
                return Err(InvalidSetting::UnsupportedUpgrade(group));
            }
        }
        Ok(())
    }

    fn dispatch(
        &self,
        request: Delivery,
        leave: Leave,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reply> + Send + '_>> {
        Box::pin(self.serve(super::Request::delivered(request), leave))
    }
    fn decorate(&self, reply: Reply) -> Reply {
        self.decorate(reply)
    }
}

#[cfg(test)]
mod tests;
