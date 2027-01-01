use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::identification::{Error, Identification};

fn parse(data: &[u8], step: usize) -> Result<(usize, Vec<u8>), Error> {
    let mut id = Identification::default();
    let mut used = 0;
    for part in data.chunks(step) {
        used += id.feed(part)?;
        if id.server().is_some() {
            break;
        }
    }
    Ok((used, id.finish()?))
}
fn run(data: &[u8], marks: &mut Marks) {
    let result = parse(data, usize::MAX);
    assert_eq!(result, parse(data, 1));
    if let Ok((used, line)) = result {
        marks.reached("identified");
        assert!(data[..used].ends_with(b"\n"));
        let end = used - 1;
        assert!(
            data[..end]
                .strip_suffix(b"\r")
                .unwrap_or(&data[..end])
                .ends_with(&line)
        );
        if used < data.len() {
            marks.reached("suffix");
        }
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_identification",
    run,
    words: &[b"SSH-", b"SSH-2.0-", b"SSH-1.99-", b"\r\n"],
    seeds: || {
        vec![
            Seed::new(
                "split",
                b"\xff\nSSH-2.0-peer comment\r\n\0",
                &["identified", "suffix"],
            ),
            Seed::new("dual", b"SSH-1.99-peer\n", &["identified"]),
            Seed::new("first", b"SSH-1.3-x\nSSH-2.0-x\r\n", &[]),
        ]
    },
    mutate: None,
}];
