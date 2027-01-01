use super::*;

#[test]
fn window_credit_is_bounded_even_after_useful_work() {
    for stream in [
        FlowTarget::Connection,
        FlowTarget::Stream(sid(1)),
        FlowTarget::Stream(sid(3)),
    ] {
        let mut c = client_with_stream("GET");
        let other = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        c.reset(other, ErrorCode::CANCEL);
        for _ in 0..2000 {
            let _paid = c.ledger.work();
        }
        let mut wire = vec![];
        frame::encode(
            &Frame::WindowUpdate {
                stream,
                increment: Increment::new(1).unwrap(),
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
        feed_all(&mut c, &wire.repeat(1001));
        assert!(
            drain_client(&mut c).contains(&C::Error(ConnErrorKind::Budget(
                ConnectionBudget::Control(ClientConfig::new().get_control_budget())
            )))
        );
    }
}
