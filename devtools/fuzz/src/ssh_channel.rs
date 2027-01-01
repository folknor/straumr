use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    channel::{Channel, Event},
    limits,
};

const CONFIRM: &[u8] = b"\x5b\0\0\0\0\0\0\0\x07\0\0\0\0\0\0\x80\0";
const SUCCESS: &[u8] = b"\x63\0\0\0\0";

fn run(payload: &[u8], marks: &mut Marks) {
    for stage in 0..=4 {
        let mut c = Channel::default();
        for step in 0..stage {
            match step {
                0 | 2 => {
                    assert!(c.control().unwrap().is_some());
                    c.written().unwrap();
                }
                1 => assert_eq!(c.input(CONFIRM, 0), Ok(Event::None)),
                _ => assert_eq!(c.input(SUCCESS, 0), Ok(Event::Ready)),
            }
        }
        match c.input(payload, 1) {
            Ok(Event::Ready) => {
                assert_eq!(stage, 3);
                assert_eq!(payload, SUCCESS);
                marks.reached("ready");
            }
            Ok(Event::Data) => {
                assert_eq!(stage, 4);
                let d = c.data().unwrap();
                assert_eq!(d.bytes(), &payload[9..]);
                assert_eq!(*d.mark(), 1);
                let n = d.bytes().len();
                assert!(n <= limits::CHANNEL_DATA);
                c.consume_data(n / 2).unwrap();
                assert_eq!(c.data().unwrap().bytes(), &payload[9 + n / 2..]);
                c.consume_data(n - n / 2).unwrap();
                assert!(c.data().is_none());
                marks.reached("data");
            }
            Ok(Event::Reply(bytes)) => {
                assert!(matches!(bytes[0], 82 | 92 | 100));
                marks.reached("reply");
            }
            Ok(Event::Exit) => {
                assert!(c.exit().is_some());
                marks.reached("exit");
            }
            Err(_) => assert!(c.control().is_err()),
            _ => {}
        }
        let (a, b) = c.stderr();
        assert!(a.len() + b.len() <= limits::STDERR_TAIL);
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "ssh_channel",
    run,
    words: &[
        CONFIRM,
        SUCCESS,
        b"exit-status",
        b"exit-signal",
        b"session",
        b"\0\0\0\0",
    ],
    seeds: || {
        vec![
            Seed::new("success", SUCCESS, &["ready"]),
            Seed::new("stream", b"\x5e\0\0\0\0\0\0\0\x02ab", &["data"]),
            Seed::new("unknown", b"\x50\0\0\0\x01x\x01", &["reply"]),
            Seed::new(
                "status",
                b"\x62\0\0\0\0\0\0\0\x0bexit-status\0\0\0\0\0",
                &["exit"],
            ),
        ]
    },
    mutate: None,
}];
