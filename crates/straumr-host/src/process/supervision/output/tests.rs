use super::*;

#[test]
fn an_interrupted_read_rechecks_the_budget() {
    struct Interrupted;
    impl io::Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    let mut checks = 0;
    let result = bounded(Interrupted, &mut [0; 2], || {
        checks += 1;
        checks > 1
    });
    assert!(matches!(result, Err(Unread::Expired)));
    assert_eq!(checks, 2);
}
