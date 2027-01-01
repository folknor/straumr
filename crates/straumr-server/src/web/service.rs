//! What the connections ask of an application.
use super::{App, Reply};
use crate::{
    InvalidSetting,
    streaming::{Service, request::Delivery, sync::Leave},
};
impl Service for App {
    fn check_blocking(&self) -> Result<(), InvalidSetting> {
        #[cfg(feature = "tokio")]
        if self.routes.has_deadline {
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

#[cfg(feature = "tokio")]
#[test]
fn deadlines_follow_only_layers_that_mount() {
    use crate::{BodyLimit, FinalStatus, Method, Timeout};
    for (has_route, collision) in [(false, false), (true, true), (true, false)] {
        let mut source = App::default();
        source.request_timeout(Timeout::Off);
        let mut dest = App::default();
        let add = |app: &mut App| {
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                crate::web::Handler::blocking(|_| FinalStatus::OK),
            );
        };
        if has_route {
            add(&mut source);
        }
        if collision {
            add(&mut dest);
        }
        assert_eq!(
            dest.routes
                .try_mount("/", std::mem::take(&mut source.routes))
                .is_err(),
            collision
        );
        source.check_blocking().unwrap();
        let result = dest.check_blocking();
        if has_route && !collision {
            assert!(matches!(
                result,
                Err(InvalidSetting::RequestTimeoutWithoutTokio)
            ));
        } else {
            result.unwrap();
        }
    }
}
