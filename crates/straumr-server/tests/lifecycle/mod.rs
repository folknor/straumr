//! What a server tells of its own end, apart from everything else.
use straumr_server::ListenerEvent;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Stopping,
    Forced,
    Drained,
}

/// The events without those of the end of the server, and these in their order. Anything else
/// that a server says of itself, such as a wait that has failed, stays with the others.
pub fn split(events: impl IntoIterator<Item = ListenerEvent>) -> (Vec<ListenerEvent>, Vec<End>) {
    let (mut rest, mut end) = (Vec::new(), Vec::new());
    for event in events {
        match event {
            ListenerEvent::Stopping { forced: false } => end.push(End::Stopping),
            ListenerEvent::Stopping { forced: true } => end.push(End::Forced),
            ListenerEvent::Drained { .. } => end.push(End::Drained),
            other => rest.push(other),
        }
    }
    (rest, end)
}

/// The same for a server that has run to its end, which has to say so.
#[allow(dead_code, reason = "not every test ends its server in this way")]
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
