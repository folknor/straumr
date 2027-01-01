use super::*;
#[test]
fn guide_opening_cap_respects_the_remaining_budget() {
    let clock = straumr_test_support::HandClock::new();
    let whole = Deadline::after(clock.time(), Duration::from_secs(5));
    clock.advance(Duration::from_secs(2));
    for limit in [1, 8] {
        let mut server = Server::new(ServerOpening::new(), &AcceptPolicy::new());
        server.drain.timeout = Duration::from_secs(limit);
        server.refuse(RequestRefusal::AllocationFailed);
        assert!(
            server
                .complete(clock.time(), whole, Completion::Flushed)
                .is_none()
        );
        let Request::Shutdown(_, end) = server.request(whole) else {
            panic!()
        };
        assert_eq!(
            end.left(clock.time()).expect("one driver clock"),
            straumr_base::time::Remaining::For(Duration::from_secs(limit.min(3)))
        );
    }
}

mod refusals {
    // Allocation failure must still have a response without growing a buffer.
    const UNAVAILABLE: &[u8] =
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

    use super::*;

    #[test]
    fn allocation_failure_has_the_same_response_without_allocating() {
        let response = RequestRefusal::AllocationFailed.head();
        assert_eq!(UNAVAILABLE, response.as_slice());
    }

    #[test]
    fn settings_refusal_stops_at_the_injected_allowance() {
        let clock = straumr_test_support::HandClock::new();
        let now = clock.time();
        for eof in [false, true] {
            let mut server = Server::new(ServerOpening::new(), &AcceptPolicy::new());
            server.drain = DrainBudget {
                timeout: Duration::from_millis(31),
                bytes: 7,
            };
            let id = server.id;
            let refused = RequestRefusal::AllocationFailed;
            server.refuse(refused);
            let whole = Deadline::Never;
            let (result, events) = straumr_test_events::observed(|| {
                assert!(matches!(
                    server.request(whole),
                    Request::Output(OutputOp::Write, Deadline::Never)
                ));
                assert_eq!(server.bytes(), UNAVAILABLE);
                assert!(
                    server
                        .complete(now, whole, Completion::Sent(UNAVAILABLE.len()))
                        .is_none()
                );
                assert!(matches!(
                    server.request(whole),
                    Request::Output(OutputOp::Flush, Deadline::Never)
                ));
                assert!(server.complete(now, whole, Completion::Flushed).is_none());
                let end = Deadline::after(now, server.drain.timeout);
                assert!(matches!(server.request(whole),Request::Shutdown(_,at) if at==end));
                assert!(server.complete(now, whole, Completion::Ended).is_none());
                let mut read = 0;
                loop {
                    let Request::Read((Input::Discard, room), at) = server.request(whole) else {
                        panic!()
                    };
                    assert_eq!(at, end);
                    assert_eq!(room, 7 - read);
                    let n = if eof { 0 } else { room.min(3) };
                    read += n;
                    if let Some(done) =
                        server.complete(now, whole, Completion::Read(&[0; 3][..n], None))
                    {
                        assert_eq!(read, if eof { 0 } else { 7 });
                        break done;
                    }
                }
            });
            assert!(matches!(result,Err(Error::Request(error)) if error==refused));
            if eof {
                assert!(events.is_empty());
            } else {
                assert_eq!(
                    events,
                    [crate::telemetry::Event::WsCleanupIncomplete {
                        connection: id,
                        outcome: WsCleanup::DrainLimit
                    }]
                );
            }
        }
    }
}

/// What an opening comes to whose request did not get out, wherever its answer is cut.
mod losses {
    use super::*;
    use crate::opening::client::ClientHandshake;
    use straumr_test_support::HandClock;

    const INTERIM: &[u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\0";
    const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 17\r\n\r\n";
    const WRONG: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";

    type Done = <Client as OpeningPhase>::Done;

    /// How the loss is found out.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Found {
        Write,
        Flush,
        /// By the first read, which has bytes too.
        Read,
    }

    struct Case {
        clock: std::sync::Arc<HandClock>,
        whole: Deadline,
        client: Client,
        /// To be said with the next read.
        loss: Option<straumr_base::IoCause>,
    }
    impl Case {
        fn new(found: Found) -> Self {
            let opening = ClientOpening::new(
                ClientHandshake::with_nonce(*b"the sample nonce"),
                Destination::new("a", "/").unwrap(),
            )
            .unwrap();
            let clock = HandClock::new();
            let whole = Deadline::after(clock.time(), 10 * LAST_ANSWER_TIME);
            let mut case = Self {
                client: Client::new(opening),
                whole,
                clock,
                loss: None,
            };
            let loss = straumr_base::IoCause::from(io::ErrorKind::BrokenPipe);
            if found == Found::Write {
                // A part is out.
                assert!(case.comes(Completion::Sent(10)).is_none());
                assert!(
                    case.comes(Completion::Failed(IoOperation::Write, loss))
                        .is_none()
                );
                return case;
            }
            let all = case.client.bytes().len();
            assert!(case.comes(Completion::Sent(all)).is_none());
            if found == Found::Flush {
                assert!(
                    case.comes(Completion::Failed(IoOperation::Flush, loss))
                        .is_none()
                );
            } else {
                assert!(case.comes(Completion::Flushed).is_none());
                case.loss = Some(loss);
            }
            case
        }

        fn comes(&mut self, done: Completion<'_>) -> Option<Done> {
            self.client.complete(self.clock.time(), self.whole, done)
        }

        fn reads(&mut self, bytes: &[u8]) -> Option<Done> {
            let loss = self.loss.take();
            self.comes(Completion::Read(bytes, loss))
        }

        /// Both pieces, if they are any.
        fn pieces(&mut self, [first, second]: [&[u8]; 2]) -> Option<Done> {
            for piece in [first, second] {
                if !piece.is_empty()
                    && let Some(done) = self.reads(piece)
                {
                    return Some(done);
                }
            }
            None
        }
    }

    #[track_caller]
    fn broken(done: Option<Done>, found: Found) {
        let Some(Err(AnswerError::Io(op, error))) = done else {
            panic!("the failure of the write is to be told")
        };
        let flushed = found == Found::Flush;
        assert_eq!(op == IoOperation::Flush, flushed);
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    fn each_cut(answer: &[u8], mut check: impl FnMut(Found, [&[u8]; 2])) {
        for wire in [answer.to_vec(), [INTERIM, answer].concat()] {
            for found in [Found::Write, Found::Flush, Found::Read] {
                for cut in 0..=wire.len() {
                    let (first, second) = wire.split_at(cut);
                    check(found, [first, second]);
                }
            }
        }
    }

    #[test]
    fn a_refusal_explains_the_loss_however_it_is_cut() {
        each_cut(REFUSAL, |found, pieces| {
            let Some(Err(AnswerError::Refused(refusal))) = Case::new(found).pieces(pieces) else {
                panic!("{found:?} {}", pieces[0].len())
            };
            assert_eq!(refusal.status(), 503);
            assert_eq!(refusal.header("retry-after"), Some(&b"17"[..]));
            assert_eq!(refusal.header("link"), None);
        });
    }

    #[test]
    fn nothing_else_that_is_read_does() {
        for answer in [SWITCH, WRONG, b"HTTP/1.1 999\r\n\r\n"] {
            each_cut(answer, |found, pieces| {
                broken(Case::new(found).pieces(pieces), found);
            });
        }
        // The input ends wherever the refusal is not whole yet.
        each_cut(REFUSAL, |found, [first, second]| {
            if !second.is_empty() {
                let mut case = Case::new(found);
                assert!(case.pieces([first, b""]).is_none());
                broken(case.reads(b""), found);
            }
        });
    }

    #[test]
    fn what_the_peer_says_in_place_of_bytes_does_too() {
        #[derive(Debug)]
        struct Alert(&'static straumr_base::SaidByPeer);
        impl std::fmt::Display for Alert {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an alert")
            }
        }
        impl std::error::Error for Alert {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0)
            }
        }
        for cut in [0, 1, INTERIM.len()] {
            for explained in [true, false] {
                let mut case = Case::new(Found::Write);
                assert!(case.pieces([&INTERIM[..cut], b""]).is_none());
                let said = Alert(straumr_base::SaidByPeer::by::<Alert>());
                let error = if explained {
                    io::Error::new(io::ErrorKind::InvalidData, said)
                } else {
                    io::ErrorKind::ConnectionReset.into()
                };
                let done = case.comes(Completion::Failed(IoOperation::Read, error.into()));
                if explained {
                    let Some(Err(AnswerError::Io(IoOperation::Read, error))) = done else {
                        panic!("the alert is to be told")
                    };
                    assert_eq!(error.to_string(), "an alert");
                } else {
                    broken(done, Found::Write);
                }
            }
        }
    }

    /// The time for an answer runs from the loss. What comes does not start it over, and a later loss
    /// does not either. Behind the time for the whole opening that is what is told.
    #[test]
    fn an_answer_has_its_time_once() {
        for found in [Found::Write, Found::Flush, Found::Read] {
            let mut case = Case::new(found);
            assert!(case.reads(&INTERIM[..9]).is_none());
            let end = Deadline::after(case.clock.time(), LAST_ANSWER_TIME);
            case.clock.advance(LAST_ANSWER_TIME / 2);
            assert!(case.reads(&INTERIM[9..]).is_none());
            let again = io::ErrorKind::ConnectionReset.into();
            assert!(case.comes(Completion::Lost(again)).is_none());
            let Request::Read((Input::Past, _), until) = case.client.request(case.whole) else {
                panic!("it is to look for an answer")
            };
            assert_eq!(until, end);
            case.clock.advance(LAST_ANSWER_TIME / 2);
            // Too late by now, though it is there.
            broken(case.reads(REFUSAL), found);

            let mut case = Case::new(found);
            assert!(case.reads(&INTERIM[..9]).is_none());
            case.clock.advance(10 * LAST_ANSWER_TIME);
            let done = case.comes(Completion::Expired);
            assert!(matches!(done, Some(Err(AnswerError::Expired))));
        }
    }
}
