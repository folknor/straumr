//! What `pair` says of ends that do not behave.
use super::*;
use crate::tls::config::compile::ServerEngine;
use crate::tls::conn::ServerConnection;
use crate::tls::connection::ConfigRng;
use crate::tls::pair::{Outcome, Stall, attempt};
use alloc::collections::VecDeque;

type Said = Result<Option<Vec<u8>>, Error>;

/// An end that says what it was told to, one thing in each round.
struct Scripted {
    says: VecDeque<Said>,
    /// What it says for ever after that.
    then: &'static [u8],
    /// What is left to say when it fails.
    left: &'static [u8],
    answers: Result<(), Error>,
    complete: bool,
    heard: Vec<Vec<u8>>,
}

fn scripted(says: impl IntoIterator<Item = Said>) -> Scripted {
    Scripted {
        says: says.into_iter().collect(),
        then: b"",
        left: b"",
        answers: Ok(()),
        complete: true,
        heard: Vec::new(),
    }
}

fn silent() -> Scripted {
    scripted([])
}

fn flight(bytes: &[u8]) -> Said {
    Ok(Some(bytes.to_vec()))
}

impl Endpoint for Scripted {
    fn outgoing(&mut self) -> Said {
        let next = self.says.pop_front();
        next.unwrap_or_else(|| flight(self.then))
    }
    fn drain(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.left).to_vec()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.heard.push(wire.to_vec());
        self.answers.clone()
    }
    fn complete(&self) -> bool {
        self.complete
    }
}

const FAULT: Error = Error::BadRecordMac;
const ALERT: AlertDescription = AlertDescription::BadRecordMac;

fn exchange(client: &mut Scripted, server: &mut Scripted) -> Result<Outcome, Stall> {
    attempt(client, server, |_, _| {})
}

#[test]
fn silence_is_a_stall_unless_both_ends_are_complete() {
    for (ours, theirs) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut client, mut server) = (silent(), silent());
        (client.complete, server.complete) = (ours, theirs);
        match exchange(&mut client, &mut server) {
            Ok(out) => {
                assert!(ours && theirs);
                out.completed();
            }
            Err(Stall::Silent(out)) => assert!(!(ours && theirs) && out.first.is_none()),
            Err(stall) => panic!("{stall:?}"),
        }
    }
}

/// Whoever goes on, also behind its completion, and with the error that there was by then.
#[test]
fn an_exchange_without_an_end_is_a_stall() {
    for complete in [true, false] {
        for by_client in [true, false] {
            let (mut client, mut server) = (silent(), silent());
            (client.complete, server.complete) = (complete, complete);
            let (talks, hears) = if by_client {
                (&mut client, &mut server)
            } else {
                (&mut server, &mut client)
            };
            (talks.then, hears.answers) = (b"more", Err(FAULT));
            let end = exchange(&mut client, &mut server);
            let Err(Stall::Endless(out)) = end else {
                panic!("{end:?}");
            };
            let hearer = if by_client { End::Server } else { End::Client };
            assert_eq!(out.first, Some(hearer));
        }
    }
    // A signer that never comes to an end is no silence either.
    let (mut client, mut server) = (silent(), scripted((0..1000).map(|_| Ok(None))));
    let end = exchange(&mut client, &mut server);
    assert!(matches!(end, Err(Stall::Endless(_))), "{end:?}");
}

/// Nobody has anything to say in the round in which it fails, and the alert is heard.
#[test]
fn a_failure_behind_a_wait_is_heard() {
    let (mut client, mut server) = (silent(), scripted([Ok(None), Ok(None), Err(FAULT)]));
    (client.complete, server.complete) = (false, false);
    (client.answers, server.left) = (Err(Error::AlertReceived(ALERT)), b"alert");
    let out = exchange(&mut client, &mut server).unwrap();
    assert_eq!(out.refused_by(End::Server, ALERT), FAULT);
    assert_eq!(out.last_words, b"alert");
    // The same while the other end, of which nothing is heard, still waits for a signer that
    // then fails as well.
    let (mut client, mut server) = (scripted([Err(FAULT)]), scripted([Ok(None), Err(FAULT)]));
    let out = exchange(&mut client, &mut server).unwrap();
    assert_eq!((out.client, out.server), (Err(FAULT), Err(FAULT)));
}

#[test]
fn a_refusal_has_an_end_an_error_and_an_alert() {
    let heard = |alert| Err(Error::AlertReceived(alert));
    for (own, other, is_one) in [
        (FAULT, heard(ALERT), true),
        (FAULT, heard(AlertDescription::InternalError), false),
        (FAULT, Err(FAULT), false),
        (FAULT, Ok(()), false),
        // It refused nothing, but was refused.
        (Error::AlertReceived(ALERT), heard(ALERT), false),
    ] {
        let (mut client, mut server) = (scripted([Err(own.clone())]), silent());
        (client.left, server.answers) = (b"alert", other.clone());
        let out = exchange(&mut client, &mut server).unwrap();
        let refusal = out.refusal_by(End::Client, ALERT);
        assert_eq!(refusal, is_one.then_some(&own), "{other:?}");
        assert_eq!(out.refusal_by(End::Server, ALERT), None, "{other:?}");
        // Both had been complete before, which is another matter.
        assert!(client.complete() && server.complete());
    }
}

/// The last words are what was said, whatever the hook makes of it, and all of it.
#[test]
fn a_hook_changes_what_is_heard_and_not_what_was_said() {
    let mut client = scripted([flight(b"hello"), flight(b"gone"), Err(FAULT)]);
    client.left = b"queued, alert";
    let mut server = silent();
    let mut seen = Vec::new();
    let out = attempt(&mut client, &mut server, |from, flight| {
        seen.push((from, flight.clone()));
        if flight == b"gone" {
            flight.clear();
        } else {
            flight.push(b'!');
        }
    })
    .unwrap();
    let said = [&b"hello"[..], b"gone", b"queued, alert"];
    assert_eq!(seen, said.map(|flight| (End::Client, flight.to_vec())));
    // The second was no silence, but nothing to hear.
    assert_eq!(server.heard, [&b"hello!"[..], b"queued, alert!"]);
    assert_eq!(out.last_words, b"queued, alert");
}

#[test]
#[should_panic(expected = "one end does not know that the other failed")]
fn a_failure_that_the_peer_never_hears_of_fails_the_test() {
    pair::run(&mut scripted([Err(FAULT)]), &mut silent());
}

#[test]
#[should_panic(expected = "output waits")]
fn a_connection_that_waits_with_output_queued_fails_the_test() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut client = Driven {
        conn: &mut client,
        drive: |_: &mut Connection| Ok(Step::WantRead),
    };
    pair::run(&mut client, &mut silent());
}

/// An engine and a connection, whichever of them is the client.
#[test]
fn an_engine_and_a_connection_meet_in_both_roles() {
    let (client, server) = (tls13_client_cfg(), tls13_server_cfg());
    let ServerEngine::Tls13(engine) = &server.engines.engine else {
        panic!("expected TLS 1.3");
    };
    let rng = ConfigRng::new(&server.engines.common.rng);
    let mut engine = ServerConnection::new(Arc::clone(engine), rng);
    drive_pair(&mut Connection::client(&client).unwrap(), &mut engine);
    assert!(engine.is_handshake_complete());

    let mut engine = client.engines.tls13(client.server_name.clone()).unwrap();
    drive_pair(&mut engine, &mut Connection::server(&server));
    assert!(engine.is_handshake_complete());
}
