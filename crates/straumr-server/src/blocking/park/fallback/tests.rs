use super::*;

/// Over TCP nothing else shows it for sure: room can turn up while a test looks.
#[test]
fn whoever_waits_for_room_alone_is_not_told_of_the_end_of_the_input() {
    assert_eq!(NAME, "poll");
    let both = |input, room| Interest::Duplex { input, room };
    let end = PollFlags::HUP;
    // Elsewhere that is the end of both sides.
    let alone = if cfg!(windows) {
        Told::OtherEnd
    } else {
        Told::Ready
    };
    for interest in [Interest::Room, Interest::Later, both(false, true)] {
        assert_eq!(told(interest, end), alone, "{interest:?}");
    }
    for interest in [Interest::Input, both(true, true), both(true, false)] {
        assert_eq!(told(interest, end), Told::Ready, "{interest:?}");
    }
    for interest in [Interest::Room, Interest::Input, both(true, true)] {
        assert_eq!(told(interest, PollFlags::empty()), Told::Nothing);
        for events in [PollFlags::OUT, PollFlags::OUT | end, PollFlags::ERR | end] {
            assert_eq!(
                told(interest, events),
                Told::Ready,
                "{interest:?} {events:?}"
            );
        }
    }
}
