use super::*;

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
        source.check(Entry::Threads).unwrap();
        let result = dest.check(Entry::Threads);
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

#[test]
fn upgrade_groups_follow_only_installed_routes() {
    use crate::{BodyLimit, FinalStatus, Method, UpgradeKind::*};
    for (route, collision) in [(false, false), (true, true), (true, false)] {
        let mut dest = App::default();
        let mut source = App::default();
        source.routes.require_upgrade(Session, &[Takeover]);
        assert!(
            matches!(source.check(Entry::BlockingStream), Err(InvalidSetting::UnsupportedUpgrade(group)) if group.session && group.takeover)
        );
        let add = |app: &mut App| {
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                crate::web::Handler::blocking(|_| FinalStatus::OK),
            );
        };
        if route {
            add(&mut source);
        }
        if collision {
            add(&mut dest);
        }
        assert_eq!(
            dest.routes.try_mount("/", source.routes).is_err(),
            collision
        );
        dest.check(Entry::Threads).unwrap();
        assert_eq!(
            dest.check(Entry::BlockingStream).is_err(),
            route && !collision
        );
        dest.routes.require_upgrade(State, &[Session]);
        dest.check(Entry::Threads).unwrap();
        #[cfg(feature = "tokio")]
        {
            assert!(dest.check(Entry::TokioServer).is_err());
            assert_eq!(dest.check(Entry::TokioStream).is_err(), route && !collision);
        }
    }
}
