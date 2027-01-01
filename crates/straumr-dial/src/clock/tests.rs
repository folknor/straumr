use super::*;

#[test]
fn pausable_runtime_clocks_keep_distinct_identities() {
    assert!(matches!(
        Driver::Tokio.try_clock(),
        Err(ClockError::Tokio(
            straumr_host::TokioUnavailable::NoRuntime(_)
        ))
    ));
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    };
    let (one, two) = (runtime(), runtime());
    let first = one.block_on(async { Driver::Tokio.try_clock().unwrap() });
    let second = two.block_on(async { Driver::Tokio.try_clock().unwrap() });
    assert!(!straumr_base::time::same_time(&first, &second));
    assert!(straumr_base::time::same_time(
        &first,
        &one.block_on(async { Driver::Tokio.try_clock().unwrap() })
    ));
}
