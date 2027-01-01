use super::*;

#[test]
fn vector_guards_cover_unwinding() {
    let count = count_wiped(|| {
        let result = std::panic::catch_unwind(|| {
            let _guard = Wiped([[42u8; 16]; 3]);
            panic!("leave the kernel");
        });
        assert!(result.is_err());
    });
    assert_eq!(count, 3);
}
