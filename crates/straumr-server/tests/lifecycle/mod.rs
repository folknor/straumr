//! What a server tells of its own start and end, apart from everything else.
#![allow(dead_code, reason = "each test takes what it needs")]
use std::{sync::mpsc::Receiver, time::Duration};
use straumr_server::ListenerEvent;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Stopping,
    Forced,
    Drained,
}

/// The next event that is not that the server listens.
pub fn next(events: &Receiver<ListenerEvent>, within: Duration) -> ListenerEvent {
    loop {
        match events.recv_timeout(within).expect("nothing was reported") {
            ListenerEvent::Listening { .. } => {}
            other => return other,
        }
    }
}

/// The events without that of its start, which comes before all others, and without those of the
/// end of the server, and these in their order. Anything else that a server says of itself, such as a wait that has failed, stays with the others.
pub fn split(events: impl IntoIterator<Item = ListenerEvent>) -> (Vec<ListenerEvent>, Vec<End>) {
    let (mut rest, mut end) = (Vec::new(), Vec::new());
    for event in events {
        match event {
            ListenerEvent::Listening { .. } => {
                assert!(rest.is_empty() && end.is_empty(), "{end:?} {rest:?}");
            }
            ListenerEvent::Stopping { forced: false } => end.push(End::Stopping),
            ListenerEvent::Stopping { forced: true } => end.push(End::Forced),
            ListenerEvent::Drained { .. } => end.push(End::Drained),
            other => rest.push(other),
        }
    }
    (rest, end)
}

/// The same for a server that has run to its end, which has to say so.
pub fn without_the_end(events: impl IntoIterator<Item = ListenerEvent>) -> Vec<ListenerEvent> {
    let (rest, end) = split(events);
    let orders: [&[End]; 3] = [
        &[End::Stopping, End::Drained],
        &[End::Stopping, End::Forced, End::Drained],
        &[End::Forced, End::Drained],
    ];
    assert!(orders.contains(&&end[..]), "{end:?} {rest:?}");
    rest
}
