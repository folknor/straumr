//! Deterministic boundaries and randomized payloads. No native fuzz runtime.
use proptest::prelude::*;
use straumr_http_core::h1;
#[cfg(feature = "h2")]
use straumr_http_core::h2::{conn, frame, hpack};

#[cfg(feature = "h2")]
fn engines(bytes: &[u8], split: usize) -> (usize, bool) {
    let mut client = conn::ClientConn::new(conn::Config::new());
    let mut events = 0;
    for chunk in bytes.chunks(split) {
        assert_eq!(client.feed(chunk), chunk.len());
        loop {
            match client.poll() {
                Ok(Some(_)) => events += 1,
                Ok(None) => break,
                Err(_) => return (events, true),
            }
        }
    }
    (events, false)
}

proptest! {
    #[test]
    #[cfg(feature = "h2")]
    fn frames_fields_and_fragmentation(payload in prop::collection::vec(any::<u8>(),0..1024), kind in 0u8..20, flags in any::<u8>(), stream in 0u32..4, split in 1usize..32) {
        let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
        bytes.extend([kind,flags]);
        bytes.extend(stream.to_be_bytes());
        bytes.extend(&payload);
        let _decode_result = frame::decode(&payload,16384);
        if let Ok(frame::Decoded::Frame{len,..}) = frame::decode(&bytes,16384) {
            prop_assert_eq!(len,bytes.len());
        }
        let mut wire = vec![];
        frame::settings_frame(&[],16384,&mut wire).unwrap();
        wire.extend(bytes);
        prop_assert_eq!(engines(&wire,split),engines(&wire,wire.len()));
        let _try_parse_result = conn::PriorityParams::try_parse(&payload);
        let _from_payload_result = frame::Settings::from_payload(&payload);
        let mut coded = Vec::new();
        let mut decoded = Vec::new();
        let _decode_result = hpack::huffman::decode(&payload,&mut decoded);
        decoded.clear();
        hpack::huffman::encode(&payload,&mut coded);
        hpack::huffman::decode(&coded,&mut decoded).unwrap();
        prop_assert_eq!(&payload,&decoded);
        let mut decoder = hpack::Decoder::new(straumr_http_core::h2::hpack::TableSize::new(256).expect("valid HPACK table size"));
        let mut fields = hpack::HeaderList::new(512);
        let _decode_result = decoder.decode(&payload,&mut fields);
        prop_assert!(decoder.table_size() <= 256);
        prop_assert!(fields.stored_prefix().map(|f|f.size()).sum::<usize>() <= 512);
    }
    #[test]
    fn http1_fragments(payload in prop::collection::vec(any::<u8>(),0..1024)) {
        let mut chunks = h1::ChunkedDecoder::new(&straumr_http_core::Limits::new());
        let _decode_result = chunks.decode(&payload,true);
        let mut scratch = [straumr_http_core::FieldSpan::default();64];
        let limits = straumr_http_core::Limits::new();
        drop(h1::parse_request_head(&payload,&limits,&mut scratch));
        drop(h1::parse_response_head(&payload,&limits,straumr_http_core::h1::ResponseContext::origin(straumr_http_core::Method::GET),&mut scratch));
    }
    #[cfg(any(feature = "blocking", feature = "tokio"))]
    #[test]
    fn application_headers(text in "[ -~]{0,128}", n in any::<u64>()) {
        use straumr_http::{Request,HeaderMap,retry_after,resume};
        drop(Request::get(&text).build());
        let mut headers = HeaderMap::new();
        headers.insert("range",text.parse().unwrap());
        headers.insert("retry-after",text.parse().unwrap());
        let _result = retry_after(&headers,std::time::UNIX_EPOCH);
        if let Ok(offset) = resume::drive::parse_acknowledgement(straumr_http::StatusCode::PERMANENT_REDIRECT,&headers,resume::CompleteLength(n)) { prop_assert!(offset.next_offset().0<=n); }
        let value = serde_json::json!({"nextExpectedRanges":[text]});
        if let Ok(offset) = resume::graph::next_expected(&value,resume::CompleteLength(n)) { prop_assert!(offset.start.0<n); }
    }
}
