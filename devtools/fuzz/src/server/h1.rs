//! What a connection of HTTP/1.1 may have come to, by the reference parser of
//! straumr-http-core's tests.

use super::{Entry, Fields, Got, Outcome, SETUP, UPGRADE};
use straumr_fuzz_engine::Seed;
pub use straumr_test_support::http1::MAX_BODY;
use straumr_test_support::http1::{self as plain, ResponseBody};
use straumr_test_support::http1::{Seen, Stop, reference};

/// A request in the input.
struct Asked {
    method: Vec<u8>,
    target: Vec<u8>,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    /// Where its head begins to be known, and where it ends if all of it is there.
    head: usize,
    end: Option<usize>,
}

/// Every request in the input. The reference takes every offer to change the protocol, where
/// the application need not, so it begins anew behind those.
fn asked(input: &[u8]) -> Vec<Asked> {
    let mut all: Vec<Asked> = Vec::new();
    let mut from = 0;
    loop {
        straumr_fuzz_engine::turn();
        let mut handed_over = false;
        for seen in reference(&input[from..]) {
            match seen {
                Seen::Head {
                    method,
                    target,
                    fields,
                    end,
                    ..
                } => all.push(Asked {
                    method,
                    target,
                    fields,
                    body: Vec::new(),
                    head: from + end,
                    end: None,
                }),
                Seen::Body(body) => all.last_mut().expect("a head").body = body,
                Seen::End(end) => all.last_mut().expect("a head").end = Some(from + end),
                Seen::Stop(stop) => {
                    handed_over = matches!(stop, Stop::Upgraded(_) | Stop::Tunnel);
                }
                Seen::Trailers(_) => {}
            }
        }
        match all.last().and_then(|last| last.end) {
            Some(end) if handed_over => from = end,
            _ => return all,
        }
    }
}

/// The answers in the output, each read as that to the request in its place.
pub fn answers(output: &[u8], log: &[Entry]) -> Vec<Got> {
    let all = framed(output, log).into_iter();
    all.map(|(got, _)| got).collect()
}

/// Whether the three pieces of an answer came in one chunk.
pub fn joined(output: &[u8], log: &[Entry]) -> bool {
    const CHUNK: &[u8] = b"\r\nb\r\nonetwothree\r\n";
    framed(output, log)
        .iter()
        .zip(log)
        .any(|((_, bytes), entry)| {
            entry.letter == b'd' && bytes.windows(CHUNK.len()).any(|part| part == CHUNK)
        })
}

/// Each answer, and its bytes.
fn framed<'a>(output: &'a [u8], log: &[Entry]) -> Vec<(Got, &'a [u8])> {
    let mut all = Vec::new();
    let mut rest = output;
    while !rest.is_empty() {
        straumr_fuzz_engine::turn();
        let (got, len) = answer(rest, log.get(all.len()));
        let (bytes, behind) = rest.split_at(len);
        rest = behind;
        let whole = got.complete;
        // Without a final head there is no answer yet.
        if got.status != 0 {
            all.push((got, bytes));
        }
        if !whole {
            break;
        }
    }
    all
}

fn answer(output: &[u8], entry: Option<&Entry>) -> (Got, usize) {
    let method = entry.map_or(&b"GET"[..], |entry| entry.method.as_bytes());
    let offered = entry
        .and_then(|entry| entry.protocol.as_deref())
        .map(str::as_bytes);
    let answer = match plain::answer(output, method, offered) {
        Ok(answer) => answer,
        Err(Stop::Incomplete) => return (Got::default(), output.len()),
        Err(error) => panic!("the answer is malformed: {error:?}"),
    };
    let mut got = Got {
        status: answer.status,
        chunked: answer.framing == ResponseBody::Chunked,
        closes: answer.closes,
        until_close: answer.framing == ResponseBody::UntilClose,
        body: answer.data,
        complete: answer.complete,
        trailers: answer
            .trailers
            .into_iter()
            .map(|(name, value)| (String::from_utf8(name).expect("a token"), value))
            .collect::<Fields>(),
        ..Got::default()
    };
    for (name, value) in answer.fields {
        got.field(std::str::from_utf8(&name).expect("a token"), &value);
    }
    (got, answer.consumed)
}

/// What must hold however the connection has ended.
pub fn check(run: &Outcome) -> Vec<Got> {
    let asked = asked(&run.input);
    let log = &run.log;
    assert!(log.len() <= asked.len(), "a request that nobody sent");
    for (entry, asked) in log.iter().zip(&asked) {
        assert_eq!(entry.method.as_bytes(), asked.method);
        assert_eq!(entry.target.as_bytes(), asked.target);
        let fields = entry.fields.iter();
        let fields = fields.map(|(name, value)| (name.as_bytes(), &value[..]));
        assert!(
            fields.eq(asked
                .fields
                .iter()
                .map(|(name, value)| (&name[..], &value[..])))
        );
        if let Some(protocol) = &entry.protocol {
            let name = protocol.as_bytes();
            let mut tokens = name.split(|&b| b == b'/');
            assert!(
                plain::is_token(tokens.next().unwrap())
                    && tokens.next().is_none_or(plain::is_token)
                    && tokens.next().is_none()
            );
            assert!(
                asked
                    .fields
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case(b"upgrade"))
                    .flat_map(|(_, value)| value.split(|&b| b == b','))
                    .any(|value| value.trim_ascii() == name)
            );
        }
        assert!(asked.head <= entry.at, "before its head was there");
        assert!(!entry.stopped, "a request after the stop");
        assert!(asked.body.starts_with(&entry.read), "another body");
        if entry.ended {
            assert_eq!(asked.body, entry.read, "a body cut short");
            assert!(asked.end.is_some_and(|end| end <= entry.read_at));
        }
    }
    let mut answers = answers(&run.output, log);
    if let Some(last) = answers.last_mut() {
        // The client cannot tell, so the server has to know.
        last.complete &= !last.until_close || run.result.is_ok();
    }
    for (i, got) in answers.iter().enumerate() {
        match (log.get(i), got.mark) {
            (Some(entry), Some(mark)) => {
                assert_eq!(mark.0, i, "the answer to another request");
                got.check(entry, &asked[i].body);
            }
            // The server cannot hand over what it was asked to.
            (Some(entry), None) => {
                assert_eq!((got.status, entry.letter), (500, UPGRADE), "{entry:?}");
            }
            (None, mark) => {
                assert!(mark.is_none() && got.status >= 400, "{got:?}");
                assert_eq!((i, answers.len()), (log.len(), log.len() + 1));
                assert!(got.closes);
            }
        }
    }
    if let Ok(Some((number, leftover))) = &run.result {
        assert_eq!(number.0 + 1, log.len());
        let end = asked[number.0].end.expect("all of it was read");
        assert_eq!(leftover, &run.input[end..], "the bytes behind the request");
        assert!(answers[number.0].complete);
    }
    answers
}

/// What must have come of it where nothing went wrong but what the client sent.
pub fn check_clean(run: &Outcome, answers: &[Got]) {
    for (i, entry) in run.log.iter().enumerate() {
        let got = answers.get(i);
        let whole = got.is_some_and(|got| got.complete);
        // An upload can only fail where there is one.
        let upload = entry.fields.iter().any(|(name, value)| {
            let length = name.eq_ignore_ascii_case("content-length");
            let some = value.iter().any(|byte| (b'1'..=b'9').contains(byte));
            (length && some) || name.eq_ignore_ascii_case("transfer-encoding")
        });
        let broken = (entry.fails || (entry.echo && upload)) && !entry.bare();
        assert!(whole || broken, "no answer to {entry:?}");
        if entry.fails && !entry.bare() {
            assert!(run.result.is_err(), "nobody hears that the source failed");
        }
    }
    // What follows a change of the protocol belongs to the new one, whatever it looks like. That it
    // was all handed on was checked with the outcome.
    let handed_over = matches!(run.result, Ok(Some(_)));
    if !handed_over && run.log.len() < asked(&run.input).len() {
        let last = answers.last().expect("somebody asked");
        assert!(last.closes || !last.complete, "a request got lost");
    }
}

fn seed(setup: [u8; SETUP], bytes: &[u8]) -> Vec<u8> {
    [&setup[..], bytes].concat()
}

pub fn seeds() -> Vec<Seed> {
    use super::Slot;
    let with = |changes: &[(Slot, u8)]| super::prefix(0, super::SHORT, changes);
    let cut = with(&[]);
    let bodies = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc\
        POST /c HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nabcde\
        POST /d HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n\
        3\r\nabc\r\n0\r\n\r\nHEAD /e HTTP/1.1\r\nHost: a\r\n\r\nGET /f HTTP/1.1\r\nHost: a\r\n\r\n";
    let switch = b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: y\r\n\r\n\
        GET /h HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: y\r\n\r\nwhat follows";
    let last = b"GET /d HTTP/1.0\r\n\r\n";
    let pieces = b"GET /d HTTP/1.1\r\nHost: a\r\n\r\nGET /e HTTP/1.1\r\nHost: a\r\n\r\n\
        GET /j HTTP/1.1\r\nHost: a\r\n\r\n";
    let malformed = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /a HTTP/1.1\r\nHost : a\r\n\r\n";
    let short = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc";
    let long = b"GET /e HTTP/1.1\r\nHost: a\r\n\r\nGET /j HTTP/1.1\r\nHost: a\r\n\r\n";
    // The stream puts everything off twice, and then takes one byte.
    use straumr_fuzz_engine::wire::{Cue, code};
    let slow = [
        (Slot::EndReady, 2),
        (Slot::First, code(0, Cue::Yielded)),
        (Slot::Second, code(0, Cue::Yielded)),
        (Slot::Third, code(64, Cue::Take(1))),
        (Slot::Fourth, code(0, Cue::Yielded)),
        (Slot::Fifth, code(0, Cue::Yielded)),
        (Slot::Sixth, code(64, Cue::Take(1))),
    ];
    let many = b"GET /e HTTP/1.1\r\nHost: a\r\n\r\n".repeat(4);
    vec![
        Seed::new(
            "HTTP/1.1: long answers a byte at a time",
            seed(with(&slow), &many),
            &["HTTP/1.1"],
        ),
        Seed::new(
            "HTTP/1.1: bodies",
            seed(with(&[(Slot::EndReady, 2)]), bodies),
            &["HTTP/1.1"],
        ),
        Seed::new(
            "HTTP/1.1: a protocol that is taken and one that is not",
            seed(cut, switch),
            &["HTTP/1.1", "handoff"],
        ),
        Seed::new(
            "HTTP/1.0: the end of the connection is that of the answer",
            seed(with(&[(Slot::FaultTime, 3), (Slot::After, 200)]), last),
            &["HTTP/1.1"],
        ),
        Seed::new(
            "HTTP/1.1: malformed",
            seed(with(&[(Slot::Stop, 1)]), malformed),
            &["HTTP/1.1", "refused"],
        ),
        Seed::new(
            "HTTP/1.1: an upload cut short",
            seed(cut, short),
            &["HTTP/1.1", "failed upload"],
        ),
        Seed::new(
            "HTTP/1.1: no room for a long answer, and a source that fails",
            seed(
                with(&[
                    (Slot::EndReady, 2),
                    (Slot::FaultTime, 6),
                    (Slot::After, 100),
                    (Slot::ScaleWindow, 1),
                ]),
                long,
            ),
            &["HTTP/1.1"],
        ),
        Seed::new(
            "HTTP/1.1: pieces that are ready",
            seed(
                with(&[(Slot::EndReady, super::end_ready(2, 0b11_1111))]),
                pieces,
            ),
            &["HTTP/1.1", "joined pieces"],
        ),
        Seed::new(
            "HTTP/1.1: pieces of which some are ready",
            seed(
                with(&[(Slot::EndReady, super::end_ready(2, 0b110))]),
                pieces,
            ),
            &["HTTP/1.1", "joined pieces"],
        ),
        Seed::new(
            "HTTP/1.1: a source that fails behind a piece",
            seed(
                with(&[(Slot::EndReady, super::end_ready(2, 0b11_1111))]),
                b"GET /l HTTP/1.1\r\nHost: a\r\n\r\n",
            ),
            &[],
        ),
        Seed::new(
            "HTTP/1.1: a handler that takes longer than the connection may",
            seed(
                with(&[
                    (Slot::EndReady, 2),
                    (Slot::FaultTime, super::fault_time(0, 4)),
                ]),
                b"GET /f HTTP/1.1\r\nHost: a\r\n\r\n",
            ),
            &["HTTP/1.1", "out of time"],
        ),
    ]
}
