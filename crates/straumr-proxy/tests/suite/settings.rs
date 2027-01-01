#[test]
fn default_quarantine_is_whole_seconds() {
    let script = straumr_proxy::PacTuning::default().script;
    assert_eq!(
        script
            .quarantine
            .expect("finite test budget")
            .subsec_nanos(),
        0
    );
}
