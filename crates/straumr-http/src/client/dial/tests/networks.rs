//! Dials from before a change of network, and the callers that come after it. Permits go to the
//! dials in the order in which these began.
use super::*;

impl Scene {
    fn changed(&self) {
        self.steps.changes.advance();
    }
    /// With room for any number of connections, and for many requests on each.
    fn roomy(ends: &[Ends]) -> Self {
        Self::with(ends, |cfg| {
            cfg.max_connections_per_host = crate::ConnectionsPerHost::new(9).unwrap();
            cfg.limits.h2_streams(crate::StreamCount(9)).unwrap();
        })
    }
}

/// It dials at once, and the failure is for the one whose dial it was. Who waited for that before the
/// change goes on with the newer one.
#[tokio::test(start_paused = true)]
async fn who_comes_after_a_change_shares_no_dial_from_before_it() {
    let scene = Scene::roomy(&[Ends::Fails, Ends::Connects]);
    let first = scene.parked().await;
    let before = scene.parked().await;
    assert_eq!(scene.dials(), 1);
    scene.changed();
    let after = scene.parked().await;
    assert_eq!(scene.dials(), 2);
    let later = scene.parked().await;
    assert_eq!(scene.dials(), 2, "these two share one");
    scene.go();
    assert_eq!(kind(within(0, first).await), ErrorKind::Connect);
    scene.go();
    let (_held, pooled) = within(0, after).await.unwrap();
    assert!(!pooled);
    for caller in [before, later] {
        assert!(within(0, caller).await.unwrap().1);
    }
    assert_eq!(scene.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_connection_from_before_a_change_is_for_everybody() {
    // Whether its caller is there at the end, or the others have to take it over.
    for parked in [false, true] {
        let scene = Scene::roomy(&[Ends::Connects]);
        let mut first = Some(scene.parked().await);
        scene.changed();
        let second = scene.parked().await;
        let third = scene.parked().await;
        assert_eq!(scene.dials(), 2);
        scene.go();
        let held = match parked {
            false => Some(within(0, first.take().unwrap()).await.unwrap()),
            true => None,
        };
        // The dial that it goes by is still under way.
        let (_place, pooled) = within(1, third).await.unwrap();
        assert!(pooled);
        assert_eq!(scene.dials(), 2);
        drop((held, second));
    }
}

/// It waits for the room, and has nothing of the failure that gives it back.
#[tokio::test(start_paused = true)]
async fn without_room_beside_an_old_dial_one_waits_for_its_end_alone() {
    for client_wide in [false, true] {
        let scene = Scene::with(&[Ends::Fails, Ends::Connects], |cfg| {
            if client_wide {
                cfg.max_connections_per_host = crate::ConnectionsPerHost::new(9).unwrap();
                cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
            }
        });
        let first = scene.parked().await;
        scene.changed();
        let mut second = scene.parked().await;
        assert!(poll_once(&mut second).await.is_none());
        assert_eq!(scene.dials(), 1);
        scene.steps.go.add_permits(2);
        assert_eq!(kind(within(0, first).await), ErrorKind::Connect);
        let (_held, pooled) = within(0, second).await.unwrap();
        assert!(!pooled);
        assert_eq!(scene.dials(), 2);
        // What is in the way now ends by nothing that it could wait for.
        scene.changed();
        let limit = match client_wide {
            true => crate::PoolLimit::Connections,
            false => crate::PoolLimit::ConnectionsPerHost,
        };
        assert_eq!(kind(scene.caller().await), ErrorKind::PoolFull(limit));
    }
}

/// Nobody polls that dial but the attendant, for the one that waits for the room.
#[tokio::test(start_paused = true)]
async fn an_old_dial_in_the_way_goes_on_without_its_caller() {
    for ends in [Ends::Connects, Ends::Fails] {
        let scene = Scene::new(&[ends, Ends::Connects]);
        let first = scene.parked().await;
        scene.changed();
        let second = scene.parked().await;
        scene.steps.go.add_permits(2);
        let (_held, pooled) = within(1, second).await.unwrap();
        let connects = matches!(ends, Ends::Connects);
        assert_eq!(
            (pooled, scene.dials()),
            (connects, 2 - usize::from(connects))
        );
        drop(first);
    }
}

/// Nobody polls either dial but the attendant, and the first one panics when it does.
#[tokio::test(start_paused = true)]
async fn the_attendant_looks_after_each_of_several_dials() {
    let scene = Scene::roomy(&[Ends::Panics, Ends::Connects]);
    let first = scene.parked().await;
    scene.changed();
    let _second = scene.parked().await;
    let third = scene.parked().await;
    scene.steps.go.add_permits(2);
    let (_held, pooled) = within(1, third).await.unwrap();
    assert!(pooled);
    assert_eq!(scene.dials(), 2);
    let first = tokio::spawn(first).await;
    straumr_base::panics::discard(first.err().unwrap().into_panic());
}

/// The one that has the place lets go of it while an old dial hangs.
#[tokio::test(start_paused = true)]
async fn a_place_that_comes_free_is_for_who_waits_for_room() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.max_connections_per_host = crate::ConnectionsPerHost::new(2).unwrap();
    });
    scene.go();
    let (held, _) = scene.caller().await.unwrap();
    let _old = scene.parked().await;
    scene.changed();
    let second = scene.parked().await;
    assert_eq!(scene.dials(), 2);
    tokio::spawn(async move { drop(held) });
    let (_held, pooled) = within(0, second).await.unwrap();
    assert!(pooled);
}

#[tokio::test(start_paused = true)]
async fn each_change_has_its_own_dial() {
    let scene = Scene::roomy(&[Ends::Connects]);
    let mut callers = Vec::new();
    for dials in 1..=3 {
        for _ in 0..2 {
            callers.push(scene.parked().await);
            assert_eq!(scene.dials(), dials);
        }
        scene.changed();
    }
    // The oldest goes, and whoever waited for that has a newer one to go by.
    drop(callers.remove(0));
    let mut next = callers.remove(0);
    assert!(poll_once(&mut next).await.is_none());
    assert_eq!(scene.dials(), 3);
    scene.steps.go.add_permits(3);
    for caller in callers.into_iter().chain([next]) {
        within(1, caller).await.unwrap();
    }
}
