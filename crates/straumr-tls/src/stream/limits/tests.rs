use super::*;

#[test]
fn signer_pauses_grow_to_the_cap() {
    let mut signer = crate::SignerPause::default();
    let longest = SIGNER_LONGEST_PAUSE;
    let mut expected = SIGNER_FIRST_PAUSE;
    while expected < longest {
        assert_eq!(signer.pause(), expected);
        expected += expected / SIGNER_PAUSE_PART.get();
    }
    assert_eq!(signer.pause(), longest);
    assert_eq!(signer.pause(), longest);
}
