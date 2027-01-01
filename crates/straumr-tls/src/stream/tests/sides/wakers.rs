use super::*;
/// The transport wakes both sides at once, and will not do so again. It has no part in the panic
/// of a task that is long gone.
#[test]
fn a_waker_that_panics_does_not_keep_the_other_side_asleep() {
    let (broken, seen) = hostile::waker();
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    // The transport remembers the writer last, who is called second.
    let mut cx = Context::from_waker(&broken);
    assert!(s.poll_plain::<Lone>(&mut cx, <[u8]>::len).is_pending());
    assert!(tasks.flush(&mut s).is_pending());
    tasks.woken();
    room(&mut s, 1);
    assert_eq!(seen.counts(), (1, 0));
    assert_eq!(tasks.woken(), (false, true));
    discard(broken);
}

/// The transport can be the last that has both, and drops them as it wakes them.
#[test]
fn both_wakers_can_panic_in_every_way() {
    for wakes in [false, true] {
        let ((first, one), (second, other)) = (hostile::waker(), hostile::waker());
        let both = Both::of(&first, &second);
        drop((first, second));
        assert_eq!((one.counts(), other.counts()), ((0, 0), (0, 0)));
        if wakes {
            both.wake();
        } else {
            drop(both);
        }
        let seen = (usize::from(wakes), 1);
        assert_eq!((one.counts(), other.counts()), (seen, seen));
    }
}

/// Only the stream still has them. One side wakes the other and lets go of its waker, or the
/// stream is dropped while both wait, or the transport panics.
#[test]
fn the_wakers_that_a_stream_keeps_can_panic_in_every_way() {
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Dropped,
        Flushed,
        Broken,
    }
    for then in [Then::Dropped, Then::Flushed, Then::Broken] {
        let ((reader, read), (writer, written)) = (hostile::waker(), hostile::waker());
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        let mut cx = Context::from_waker(&reader);
        assert!(s.poll_plain::<Lone>(&mut cx, <[u8]>::len).is_pending());
        let mut cx = Context::from_waker(&writer);
        assert!(s.poll_flush_all::<Lone>(&mut cx).is_pending());
        s.get_mut().wakers = [None, None];
        drop((reader, writer));
        assert_eq!((read.counts(), written.counts()), ((0, 0), (0, 0)));
        match then {
            Then::Dropped => {
                drop(s);
                assert_eq!((read.counts(), written.counts()), ((0, 1), (0, 1)));
            }
            Then::Flushed => {
                s.get_mut().room = usize::MAX;
                assert!(tasks.flush(&mut s).is_ready());
                assert_eq!((read.counts(), written.counts()), ((1, 1), (0, 1)));
            }
            Then::Broken => {
                s.get_mut().broken = true;
                panics(|| tasks.flush(&mut s));
                assert_eq!((read.counts(), written.counts()), ((1, 1), (0, 1)));
            }
        }
    }
}

std::thread_local! {
    /// How many clones of the [`fragile`] waker succeed, and how many handles of it were dropped.
    static CLONES: Cell<usize> = const { Cell::new(0) };
    static DROPS: Cell<usize> = const { Cell::new(0) };
}

/// A waker that panics when it is dropped, and when it is cloned once too often. One made of an
/// `Arc` cannot do the latter.
#[expect(unsafe_code, reason = "nothing else makes a waker whose clone panics")]
fn fragile() -> Waker {
    static TABLE: RawWakerVTable = RawWakerVTable::new(
        |_| {
            let left = CLONES.get().checked_sub(1).expect("the clone");
            CLONES.set(left);
            RawWaker::new(core::ptr::null(), &TABLE)
        },
        |_| {},
        |_| {},
        |_| {
            DROPS.set(DROPS.get() + 1);
            panic!("dropped");
        },
    );
    // SAFETY: the functions of the table use neither the pointer nor any memory, only cells of
    // the thread that runs them.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &TABLE)) }
}

/// The first is dropped as the clone of the second panics.
#[test]
fn a_clone_that_panics_takes_no_other_waker_along() {
    let waker = fragile();
    CLONES.set(1);
    let both = catch_unwind(AssertUnwindSafe(|| Both::of(&waker, &waker)));
    discard(both.map(drop).expect_err("the clone panics"));
    assert_eq!(DROPS.get(), 1);
    discard(waker);
}

/// The reader makes the writer's output go out, and cannot be told of anything itself.
#[test]
fn a_registration_that_panics_does_not_keep_the_other_side_asleep() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    tasks.woken();
    s.get_mut().room = usize::MAX;
    let waker = fragile();
    // One for the transport to wake both sides, and one that it keeps for the input.
    CLONES.set(2);
    let mut cx = Context::from_waker(&waker);
    let read = AssertUnwindSafe(|| s.poll_plain::<Lone>(&mut cx, <[u8]>::len));
    discard(catch_unwind(read).expect_err("the clone panics"));
    assert_eq!(CLONES.get(), 0);
    assert_eq!(tasks.woken(), (false, true));
    // The transport's is a plain one.
    discard(s.get_mut().wakers[0].take());
    discard(waker);
    assert!(tasks.read(&mut s).is_pending(), "the stream goes on");
}

#[test]
fn both_hear_of_room_and_of_each_others_progress() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 3);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    // The transport remembers the reader now.
    assert!(tasks.read(&mut s).is_pending());
    room(&mut s, usize::MAX);
    assert_eq!(tasks.woken(), (true, true));
    // Here the writer is first.
    assert!(tasks.flush(&mut s).is_ready());
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"y").is_ready());
    assert!(tasks.write(&mut s, b"z").is_pending());
    s.get_mut().room = usize::MAX;
    tasks.woken();
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert!(tasks.write(&mut s, b"z").is_ready());
}
