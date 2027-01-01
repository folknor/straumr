use super::*;

#[test]
fn only_the_last_holder_returns_a_place() {
    static ONE: Capacity = Capacity::new(1);
    let first = ONE.reserve().unwrap();
    let other = Arc::clone(&first);
    drop(first);
    assert_eq!(ONE.take().unwrap_err(), Full { limit: 1 });
    drop(other);
    drop(ONE.take().unwrap());
    let pool = Arc::new(Capacity::new(2));
    let held = pool.take_owned().unwrap();
    pool.set_limit(1);
    assert_eq!(pool.take().unwrap_err(), Full { limit: 1 });
    drop(held);
    drop(pool.take().unwrap());
}
