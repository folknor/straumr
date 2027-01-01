//! HTTP/1 connection behaviour, grouped by what the peer and driver do.
use straumr_base::time::UnixSecond;
use straumr_http_core::{
    DateCache, HandOff, HttpDate, HttpRule, LimitKind, Limits, OutgoingBody, Response, TargetForm,
    UsageError,
    h1::{
        BodyFraming, BodyPlan, ClientConn, ClientEvent, CloseReason, Persistence, Progress,
        Request, ResponseHeadRef, ServerConn, ServerEvent, Version,
    },
};
use straumr_test_http1::{Ev, drive_client, drive_server, server_error};

/// Runs `input` whole and split at every byte; all runs must agree.
fn whole_and_split(input: &[u8]) -> Vec<Ev> {
    let whole = drive_server(&[input], Limits::new());
    for cut in 1..input.len() {
        let split = drive_server(&[&input[..cut], &input[cut..]], Limits::new());
        assert_eq!(
            whole,
            split,
            "split at {cut} changed the result for {:?}",
            String::from_utf8_lossy(input)
        );
    }
    whole
}

fn targets(events: &[Ev]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|e| match e {
            Ev::Head { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect()
}
fn at_request_end(conn: &mut ServerConn) {
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
}

fn closes(out: &[u8]) -> bool {
    out.windows(17).any(|w| w == b"connection: close")
}

#[path = "body/mod.rs"]
mod body;

#[path = "expect/mod.rs"]
mod expect;

#[path = "head/mod.rs"]
mod head;

#[path = "persistence/mod.rs"]
mod persistence;

#[path = "upgrade/mod.rs"]
mod upgrade;
