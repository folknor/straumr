use super::*;

#[test]
fn last_attempt() {
    for l in [4u16, 5, 7] {
        for accept in [true, false] {
            let mut calls = 0;
            let result = retry(usize::from(l), |nonce| {
                assert_eq!(nonce, calls * l);
                calls += 1;
                Ok((accept && calls == 821).then_some(nonce))
            });
            assert_eq!(calls, 821);
            assert_eq!(
                result,
                if accept {
                    Ok(820 * l)
                } else {
                    Err(SignError::Search(Search::Candidate))
                }
            );
        }
    }
}
