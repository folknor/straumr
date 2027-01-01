use super::*;

#[test]
fn empty_partial_and_ended_pipe() {
    use std::io::Write;
    let (mut reader, mut writer) = ProcessStderr::pair().unwrap();
    let mut buffer = [0; 2];
    assert_eq!(
        reader.read(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    writer.write_all(b"abc").unwrap();
    assert_eq!(reader.read(&mut buffer).unwrap(), 2);
    assert_eq!(&buffer, b"ab");
    drop(writer);
    assert_eq!(reader.read(&mut buffer).unwrap(), 1);
    assert_eq!(buffer[0], b'c');
    assert_eq!(reader.read(&mut buffer).unwrap(), 0);
}
