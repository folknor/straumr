use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    limits,
    wire::{Reader, Writer, decode},
};

fn run(data: &[u8], marks: &mut Marks) {
    if data.len() > limits::PACKET {
        return;
    }
    if let Ok(n) = decode(data, Reader::string) {
        marks.reached("string");
        assert_eq!(n, &data[4..]);
        assert_eq!(&u32::try_from(n.len()).unwrap().to_be_bytes(), &data[..4]);
    }
    if let Ok(n) = decode(data, Reader::mpint) {
        marks.reached("integer");
        let mut w = Writer::new(data.len()).unwrap();
        w.mpint(n).unwrap();
        assert_eq!(&**w.finish(), data);
    }
    if let Ok(n) = decode(data, Reader::positive) {
        let mut w = Writer::new(data.len()).unwrap();
        w.positive(n).unwrap();
        assert_eq!(&**w.finish(), data);
    }
    if let Ok(list) = decode(data, Reader::names) {
        marks.reached("names");
        let mut w = Writer::new(data.len()).unwrap();
        w.names(list).unwrap();
        assert_eq!(&**w.finish(), data);
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_wire",
    run,
    words: &[b"\0\0\0\0", b"\0\0\0\x02", b"\xff\xff\xff\xff", b","],
    seeds: || {
        vec![
            Seed::new("names", b"\0\0\0\x03a,b", &["string", "integer", "names"]),
            Seed::new("sign", b"\0\0\0\x02\0\x80", &["integer", "string"]),
            Seed::new("redundant", b"\0\0\0\x02\xff\x80", &["string"]),
        ]
    },
    mutate: None,
}];
