use super::*;

#[test]
fn releases_belong_to_one_operation() {
    let mut byte = 1u8;
    let (_, count, _) = released(|| {
        reveal(&mut byte);
        reveal(&mut byte);
    });
    assert_eq!(count, 2);
    assert_eq!(released(|| ()), ((), 0, [0, 0]));
    assert_eq!(released(|| reveal(&mut byte)).1, 1);
}
