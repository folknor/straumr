use super::super::limits;
use super::super::{Allowance, Runner, Target, testing::*};
use super::*;
use crate::error::{FileFailure, PacFailureCause as Cause, PacFetchFailure as Fetch, Says};
use futures_lite::future::block_on;
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_test_support::HandClock;
#[test]
fn file_size_is_checked_before_latin1_decoding() {
    let scratch = straumr_test_base::Scratch::new("pac-latin1");
    let path = scratch.path().join("proxy.pac");
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().as_str().into());
    let timeout = SCRIPT_TIME;
    let runtime = Runtime::default();
    let target = Target::parse("http://a.x/").unwrap();
    let mut bytes = b"function FindProxyForURL(u, h) { return 'DIRECT'; } //".to_vec();
    bytes.resize(limits::SCRIPT_BYTES, 0xe9);
    std::fs::write(&path, &bytes).unwrap();
    let Loaded::Script(script) = load_from(
        &source,
        &Cutoff::after(runtime.clock.clone(), timeout),
        &runtime,
    ) else {
        panic!("a Latin-1 PAC file at the byte limit should load");
    };
    let mut allowance = Allowance::new(runtime.clock.clone(), timeout);
    assert_eq!(
        block_on(script.find_on(&target, &Runner::Caller, &mut allowance)).unwrap(),
        "DIRECT"
    );

    bytes.push(0xe9);
    std::fs::write(&path, &bytes).unwrap();
    let loaded = load_from(
        &source,
        &Cutoff::after(runtime.clock.clone(), timeout),
        &runtime,
    );
    assert_eq!(verdict(&loaded), "Fetch(File(TooLong))");
    // What the system says of a file is there, and the path is not.
    std::fs::remove_file(&path).unwrap();
    let loaded = load_from(
        &source,
        &Cutoff::after(runtime.clock.clone(), timeout),
        &runtime,
    );
    let Loaded::Failed(why) = loaded else {
        panic!("a script without a file");
    };
    assert!(matches!(
        &*why,
        Cause::Fetch(Fetch::File(FileFailure::Open(error)))
            if error.kind() == std::io::ErrorKind::NotFound
    ));
    assert!(!format!("{why:?} {why}").contains("proxy.pac"));
}

/// Nothing interrupts the opening of a pipe that nobody writes to.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_in_time_is_left_behind() {
    let scratch = straumr_test_base::Scratch::new("pac-pipe");
    let path = scratch.path().join("proxy.pac");
    assert!(
        straumr_test_base::HostTool::Mkfifo
            .command()
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().as_str().into());
    let time = Duration::from_secs(2);
    let loaded = straumr_test_support::expire_fifo(&path, time, |clock| {
        let runtime = Runtime::configured(clock.handle(), Default::default());
        load_from(&source, &Cutoff::after(clock.handle(), time), &runtime)
    });
    assert_eq!(verdict(&loaded), "Fetch(File(Deadline))");
}

/// The time runs out behind each of the first readings of the clock in turn,
/// as when the thread is held up there. The request begins among them. What
/// a server does after that is no answer: one taken for unreachable would
/// send everyone past the proxy for a while.
#[test]
fn a_fetch_held_up_past_its_end_is_out_of_time() {
    use std::io::{BufRead, BufReader, Write};
    let server = crate::testing::serve(|peer| {
        let mut peer = BufReader::new(peer);
        let body = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        // Empty if the client gave up before it asked.
        let head: Vec<_> = (&mut peer)
            .lines()
            .map_while(std::result::Result::ok)
            .take_while(|line| !line.is_empty())
            .collect();
        if !head
            .first()
            .is_some_and(|l| l.starts_with("GET /proxy.pac "))
        {
            return;
        }
        let _sent = write!(
            peer.get_mut(),
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
    });
    let address = server.address();
    let load = |path: &str, at| {
        let runtime = Runtime {
            clock: straumr_base::Shared::new(crate::testing::Late::after(at)),
            ..Runtime::default()
        };
        let budget = Cutoff::after(runtime.clock.clone(), Duration::from_secs(5));
        load_from(
            &Source::Location(crate::ScriptLocation::from(
                format!("http://{address}/{path}").as_str(),
            )),
            &budget,
            &runtime,
        )
    };
    assert!(matches!(load("proxy.pac", usize::MAX), Loaded::Script(_)));
    assert!(matches!(load("closes", usize::MAX), Loaded::Unreachable(_)));
    for path in ["proxy.pac", "closes"] {
        for at in 1..=8 {
            // Never as something that is remembered beyond a lookup in a hurry.
            let Loaded::Failed(why) = load(path, at) else {
                panic!("{path} held at {at}");
            };
            assert!(matches!(*why, Cause::Fetch(_)), "{path} held at {at}");
            assert_eq!(why.says(), Says::Time, "{path} held at {at}: {why:?}");
        }
    }
}

/// The client has judged that it was the time. What it found out of TLS by then is evidence.
#[test]
fn a_timeout_with_the_failure_of_a_worker_behind_it_is_one() {
    use straumr_dial::{Connect, ConnectError as Connection, Connector, TlsPeer};
    use straumr_tls::{model::TlsWorkerFailure as TlsWorker, tls::Error as Tls};
    struct Late(Arc<HandClock>, TlsWorker);
    impl Connector for Late {
        fn connect(&self, _: straumr_dial::Target) -> Connect<'_> {
            Box::pin(async {
                self.0.advance(SCRIPT_TIME);
                let error = std::io::Error::other(Tls::Worker(self.1));
                Err(Connection::from_tls(TlsPeer::Origin, error))
            })
        }
    }
    for worker in [TlsWorker::Lost, TlsWorker::SignerWaits] {
        let clock = HandClock::new();
        let client = straumr_http::BlockingClient::try_new(straumr_http::Config {
            connector: straumr_base::Shared::new(Arc::new(Late(Arc::clone(&clock), worker))),
            clock: Some(clock.handle()),
            total_timeout: Timeout::After(SCRIPT_TIME),
            ..straumr_http::Config::default()
        })
        .unwrap();
        let request = straumr_http::Request::get("https://pac.test/")
            .build()
            .unwrap();
        let error = client.send(request).err().unwrap();
        assert_eq!(error.kind(), straumr_http::ErrorKind::TotalTimeout);
        assert!(matches!(error.tls(), Some((_, Tls::Worker(_)))));
        assert_eq!(Cause::Fetch(Fetch::Http(error)).says(), Says::Time);
    }
}
