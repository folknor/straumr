use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::wire::clear::Length;

fn run(data: &[u8], marks: &mut Marks) {
    let Some((head, body)) = data.split_first_chunk() else {
        return;
    };
    let Ok(length) = Length::parse(*head) else {
        return;
    };
    marks.reached("length");
    if let Ok(payload) = length.payload(body) {
        marks.reached("payload");
        assert!(data.len() >= 16 && data.len().is_multiple_of(8));
        assert!(!payload.is_empty() && data[4] >= 4);
        assert_eq!(payload.len() + 5 + usize::from(data[4]), data.len());
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_clear",
    run,
    words: &[b"\0\0\0\x0c", b"\xff\xff\xff\xff"],
    seeds: || {
        vec![
            Seed::new(
                "minimum",
                b"\0\0\0\x0c\x0aX0123456789",
                &["length", "payload"],
            ),
            Seed::new("no message", b"\0\0\0\x0c\x0bX0123456789", &["length"]),
        ]
    },
    mutate: None,
}];
