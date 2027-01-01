use super::*;
use std::io::ErrorKind;

const INPUTS: Inputs<'static> = Inputs {
    case: "exchange",
    entropy: "counter from 7",
    clock: "unix 100",
    signer: "fixture A",
};

fn recording() -> io::Result<Vec<u8>> {
    let mut recorder = Recorder::new(
        INPUTS,
        "test 1",
        Command::new("fixture").args(["two words", ""]),
    )?;
    let mut out = [0; 2];
    assert_eq!(recorder.tap(&mut out[..]).write(b"abc")?, 2);
    recorder.sent(b"c")?;
    let mut input = Vec::new();
    recorder.tap(&b"reply"[..]).read_to_end(&mut input)?;
    recorder.sent(b"d")?;
    recorder.finish()
}

#[test]
fn both_directions_survive_different_chunking_and_half_close() -> io::Result<()> {
    let bytes = recording()?;
    let mut replay = Replay::open(&bytes, INPUTS)?;
    assert_eq!(replay.peer.argv, ["fixture", "two words", ""]);
    assert_eq!(replay.peer.version, "test 1");
    assert!(matches!(replay.read(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock));
    replay.write_all(b"a")?;
    replay.write_all(b"bc")?;
    let mut buf = [0; 2];
    replay.read_exact(&mut buf)?;
    assert_eq!(&buf, b"re");
    let mut rest = Vec::new();
    replay.read_to_end(&mut rest)?;
    assert_eq!(rest, b"ply");
    replay.write_all(b"d")?;
    replay.finish()
}

#[test]
fn changed_input_corruption_truncation_and_trailing_bytes_fail() -> io::Result<()> {
    let mut bytes = recording()?;
    assert!(
        Replay::open(
            &bytes,
            Inputs {
                signer: "other",
                ..INPUTS
            }
        )
        .is_err()
    );
    for i in 0..bytes.len() {
        assert!(Replay::open(&bytes[..i], INPUTS).is_err());
        bytes[i] ^= 1;
        assert!(Replay::open(&bytes, INPUTS).is_err());
        bytes[i] ^= 1;
    }
    bytes.push(0);
    assert!(Replay::open(&bytes, INPUTS).is_err());
    bytes.truncate(bytes.len() - 5);
    bytes.push(b'.');
    bytes.extend(crc32fast::hash(&bytes).to_be_bytes());
    assert!(Replay::open(&bytes, INPUTS).is_err());
    Ok(())
}

#[test]
fn first_difference_is_terminal_even_if_driver_swallows_error() -> io::Result<()> {
    let bytes = recording()?;
    let mut replay = Replay::open(&bytes, INPUTS)?;
    let Err(error) = replay.write_all(b"axc") else {
        panic!("accepted changed output");
    };
    assert!(error.to_string().contains("byte 1"));
    assert!(replay.write_all(b"abc").is_err());
    assert!(replay.finish().is_err());
    let mut replay = Replay::open(&bytes, INPUTS)?;
    replay.write_all(b"abc")?;
    assert!(replay.finish().is_err());
    let mut replay = Replay::open(&bytes, INPUTS)?;
    replay.write_all(b"abc")?;
    replay.read_to_end(&mut Vec::new())?;
    assert!(replay.write_all(b"de").is_err());
    assert!(replay.finish().is_err());
    Ok(())
}

#[test]
fn no_invented_eof_or_traffic_after_eof() -> io::Result<()> {
    let mut recorder = Recorder::new(INPUTS, "v1", &Command::new("fixture"))?;
    recorder.received(b"hello")?;
    let bytes = recorder.finish()?;
    let mut replay = Replay::open(&bytes, INPUTS)?;
    replay.read_exact(&mut [0; 5])?;
    assert!(replay.read(&mut [0]).is_err());
    assert!(replay.finish().is_err());
    let mut recorder = Recorder::new(INPUTS, "v1", &Command::new("fixture"))?;
    recorder.eof();
    recorder.received(b"late")?;
    assert!(recorder.finish().is_err());
    Ok(())
}
