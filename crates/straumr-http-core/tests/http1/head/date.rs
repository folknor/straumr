use super::super::*;

/// `commit` adds the date, a caller-set `date`
/// wins, and the cache returns the formatted value.
#[test]
fn test_server_respond_with_date_and_caller_date_wins() {
    let mut cache = DateCache::new();
    let now = UnixSecond::new(1_000_000_000);
    let date = *cache.update(now);
    assert_eq!(date, HttpDate::clamped(now));
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    let mut out = Vec::new();
    conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT))
        .map(|prepared| prepared.commit(Some(&date), &mut out))
        .unwrap();
    let line = format!("date: {date}\r\n");
    assert!(String::from_utf8_lossy(&out).contains(&line));
    at_request_end(&mut conn);
    let mut out = Vec::new();
    let own = Response::new(straumr_http_core::FinalStatus::NO_CONTENT)
        .header("date", "Tue, 15 Nov 1994 08:12:31 GMT");
    conn.prepare_response(&own)
        .map(|prepared| prepared.commit(Some(&date), &mut out))
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches("date: ").count(), 1, "{text}");
    assert!(text.contains("date: Tue, 15 Nov 1994 08:12:31 GMT"));
}
