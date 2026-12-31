//! What the connections ask of an application.
use super::{App, Reply};
use crate::{
    InvalidSetting,
    streaming::{Service, request::Delivery, sync::Leave},
};
impl Service for App {
    fn check_blocking(&self) -> Result<(), InvalidSetting> {
        #[cfg(feature = "tokio")]
        if self.has_deadline {
            return Err(InvalidSetting::RequestTimeoutWithoutTokio);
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
