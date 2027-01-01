use super::*;

#[test]
#[should_panic(expected = "install Counting as global allocator")]
fn an_unobserved_allocation_is_not_a_zero_count() {
    // The test-base unit test binary uses the system allocator directly.
    allocation_requests(|| {});
}

#[test]
#[cfg(target_pointer_width = "64")]
fn large_allocations_have_distinct_buckets() {
    let mut measured = Measured::default();
    measured.sizes[rank(1 << 31)] = 1;
    assert_eq!(measured.at_least(1 << 31), 1);
    assert_eq!(measured.at_least(1 << 32), 0);
}

#[test]
fn net_change_includes_frees_from_setup() {
    ACTIVE.set(Some(Measured::default()));
    record(64, 0);
    record(0, 128);
    record(96, 0);
    let measured = ACTIVE.take().unwrap();
    assert_eq!(measured.net_bytes, 32);
    assert_eq!(measured.peak_bytes, 64);
    assert_eq!(measured.allocations, 2);
}

#[test]
fn failed_reallocation_leaves_the_balance_on_the_allocating_thread() {
    ACTIVE.set(Some(Measured::default()));
    record(64, 0);
    assert!(allocated(std::ptr::null_mut(), 128, 64).is_null());
    let freeing = std::thread::spawn(|| {
        ACTIVE.set(Some(Measured::default()));
        record(0, 64);
        ACTIVE.take().unwrap()
    })
    .join()
    .unwrap();
    let allocating = ACTIVE.take().unwrap();
    assert_eq!((allocating.allocations, allocating.net_bytes), (1, 64));
    assert_eq!((freeing.allocations, freeing.net_bytes), (0, -64));
}

#[test]
fn resizing_counts_as_a_request_but_only_the_first_call_makes_a_block() {
    let heap = Heap::new();
    ACTIVE.set(Some(Measured::default()));
    for (size, old) in [(64, 0), (128, 64), (32, 128)] {
        record(size, old);
        heap.added(std::ptr::dangling_mut(), size, old);
    }
    heap.added(std::ptr::null_mut(), 256, 32);
    let measured = ACTIVE.take().unwrap();
    assert_eq!(
        (
            measured.allocations,
            measured.reallocations,
            measured.requests()
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (heap.allocations(), heap.reallocations(), heap.requests()),
        (1, 2, 3)
    );
    assert_eq!(measured.at_least(64), 2);
    assert_eq!((heap.current(), measured.net_bytes), (32, 32));
}
