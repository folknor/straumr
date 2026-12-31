use super::*;

#[test]
fn retention_limit_preserves_rule_matching() {
    let stub = Stub::start_with_retention(
        vec![Rule::new(
            2,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        )],
        Default::default(),
        1,
    )
    .unwrap();
    for path in ["/first", "/second"] {
        let mut client = connect(stub.addr);
        write!(client, "GET {path} HTTP/1.1\r\nHost: stub\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 204"));
    }
    let calls = stub.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].head.view().path(), "/first");
    assert!(stub.verified());
}

#[test]
fn failed_fixture_is_not_a_completed_expectation() {
    for matcher in [false, true] {
        let stub = Stub::start(vec![Rule::new(
            1,
            move |_| {
                assert!(!matcher, "fixture matcher failed");
                true
            },
            |_| panic!("fixture reply failed"),
        )])
        .unwrap();
        let mut s = connect(stub.addr);
        s.write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        drop(support::until_over(&mut s));
        let snapshot = stub.verification();
        assert_eq!((snapshot.running, snapshot.incomplete), (0, 1));
        assert!(matches!(
            snapshot.incomplete_cause,
            Some(straumr_server::stub::IncompleteCause::Panicked)
        ));
        assert!(!stub.verified());
        assert_eq!(stub.calls().len(), 1);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(stub))).is_err());
    }
}

#[test]
fn disconnect_before_reply() {
    let stub = Stub::start(vec![Rule::scripted(1, |_| true, |_| Reply::disconnect())]).unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    eventually("scripted close accounted for", || {
        stub.verification().deliveries.scripted_close == 1
    });
    assert_eq!(stub.calls().len(), 1);
    assert!(stub.verified());
}

#[test]
fn stub_verification_bounds_the_report_and_omits_extension_tokens() {
    let rules = (0..1024)
        .map(|_| Rule::new(1, |_| false, |_| unreachable!()))
        .collect();
    let stub = Stub::start_with_retention(rules, Default::default(), 0).unwrap();
    let mut client = connect(stub.addr);
    let method = "PRIVATE".repeat(128);
    write!(client, "{method} / HTTP/1.1\r\nHost: stub\r\n\r\n").unwrap();
    drop(support::until_over(&mut client));
    let report = stub.verification();
    assert_eq!(report.outstanding_rules, 1024);
    assert_eq!(
        report
            .sample
            .iter()
            .map(|(rule, count)| (rule.get(), *count))
            .collect::<Vec<_>>(),
        (1..=8).map(|i| (i, 1)).collect::<Vec<_>>()
    );
    let first = report.first_unmatched.unwrap();
    assert_eq!(first.method, "extension");
    assert!(!first.retained);
    assert_eq!(stub.remaining(), vec![1; 1024]);
    let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(stub))).unwrap_err();
    let text = error.downcast_ref::<String>().unwrap();
    assert!(!text.contains("PRIVATE"));
    assert!(text.len() < 512);
}

#[test]
fn stub_captures_before_matching_and_reserves_afterwards() {
    use std::sync::{Mutex, mpsc};
    use straumr_server::stub::Selection;
    let (entered, first) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let stub = Stub::start(vec![
        Rule::new(
            1,
            move |call| {
                if call.sequence.get() == 1 {
                    entered.send(()).unwrap();
                    gate.lock().unwrap().recv_timeout(patience()).unwrap();
                }
                true
            },
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        ),
        Rule::new(
            1,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NOT_FOUND),
        ),
    ])
    .unwrap();
    let request = || {
        let mut client = connect(stub.addr);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        client
    };
    let mut earlier = request();
    first.recv_timeout(patience()).unwrap();
    assert_eq!(stub.verification().running, 1);
    let snapshot = stub.calls();
    assert_eq!(snapshot[0].selection(), None);
    drop(support::until_over(&mut request()));
    release.send(()).unwrap();
    drop(support::until_over(&mut earlier));
    assert!(matches!(snapshot[0].selection(), Some(Selection::Rule(rule)) if rule.get()==2));
    assert!(matches!(stub.calls()[1].selection(), Some(Selection::Rule(rule)) if rule.get()==1));
}

#[test]
fn stub_finish_returns_ownership_of_a_held_callback() {
    use std::{
        sync::{Mutex, mpsc},
        time::Duration,
    };
    let (entered, ready) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let mut config = straumr_server::blocking::Config::default();
    config.transport.clocks.monotonic = Some(HandClock::new().handle());
    config.admission.drain_timeout = straumr_base::time::Timeout::Off;
    let rule = Rule::new(
        1,
        |_| true,
        move |_| {
            entered.send(()).unwrap();
            gate.lock().unwrap().recv_timeout(patience()).unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    let stub = Stub::start_with_config(vec![rule], config).unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    ready.recv_timeout(patience()).unwrap();
    assert_eq!(stub.verification().running, 1);
    let pending = stub
        .finish(straumr_base::time::Timeout::After(Duration::ZERO))
        .unwrap_err();
    assert_eq!(pending.active, 1);
    assert!(pending.start_error.is_none());
    release.send(()).unwrap();
    drop(support::until_over(&mut client));
    let result = pending.wait();
    result.listener.unwrap();
    assert_eq!(result.verification.running, 0);
    assert_eq!(result.verification.incomplete, 0);
    assert_eq!(result.verification.deliveries.sent, 1);
}

#[test]
fn stub_finish_reports_a_bad_stream_length_without_a_drop_panic() {
    let stub = Stub::start(vec![Rule::scripted(
        1,
        |_| true,
        |_| Reply::stream(straumr_server::FinalStatus::OK, Some(5), [b"abc".to_vec()]),
    )])
    .unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    drop(support::until_over(&mut client));
    let result = stub
        .finish(straumr_base::time::Timeout::After(patience()))
        .unwrap_or_else(|_| panic!("fixture failed to finish"));
    result.listener.unwrap();
    assert_eq!(result.verification.outstanding_rules, 0);
    assert_eq!(result.verification.deliveries.failed, 1);
    assert_eq!(
        result.verification.deliveries.first_failure.unwrap().cause,
        straumr_server::FailureCause::Application
    );
}
