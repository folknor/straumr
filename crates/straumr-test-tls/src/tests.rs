use super::*;

#[test]
fn the_dates_are_what_they_are_called() {
    let begins = Time::utc_checked(2024, 1, 1, 0, 0, 0).expect("valid fixture date");
    let ends = Time::utc_checked(2049, 12, 31, 0, 0, 0).expect("valid fixture date");
    assert_eq!(
        (validity().not_before(), validity().not_after()),
        (begins, ends)
    );
}

#[test]
fn certificate_builders_propagate_entropy_failure() {
    use straumr_crypto::rng::RngError;
    struct NoneAvailable;
    impl CryptoRng for NoneAvailable {}
    impl straumr_crypto::rng::RngCore for NoneAvailable {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))
        }
    }
    for result in [
        ServerCertificate::localhost_with(&validity(), &mut NoneAvailable),
        ServerCertificate::loopback_with(&[], &validity(), &mut NoneAvailable),
    ] {
        assert!(matches!(
            result,
            Err(straumr_pki::issue::IssueError::Invalid(Error::Entropy(
                RngError::Entropy(straumr_base::entropy::EntropyError::Unavailable)
            )))
        ));
    }
}
