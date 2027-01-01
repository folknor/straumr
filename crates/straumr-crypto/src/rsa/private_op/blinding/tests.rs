use super::*;

#[test]
fn blinder_search_stops_after_repeated_rejection() {
    let mut calls = 0;
    let result = find_blinder(|_| {
        calls += 1;
        None::<()>
    });
    assert_eq!(calls, BLINDER_ATTEMPTS);
    let last = BLINDER_ATTEMPTS - 1;
    assert_eq!(find_blinder(|i| (i == last).then_some(i)).unwrap(), last);
    assert_eq!(result.err(), Some(crate::rsa::SignError::BlindingExhausted));
}
