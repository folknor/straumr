use super::*;

#[test]
fn it_gives_out_each_byte_once_and_then_its_buffer() {
    let mut held = Held::new(b"abcde".to_vec());
    let mut out = [0; 3];
    assert_eq!(held.take(&mut []), 0);
    assert_eq!((held.take(&mut out), &out), (3, b"abc"));
    assert_eq!((held.take(&mut out), &out[..2]), (2, &b"de"[..]));
    assert_eq!(held.take(&mut out), 0);
    let spent = held.recycle();
    assert!(spent.is_empty() && spent.capacity() >= 5);
    assert_eq!(Held::default().take(&mut out), 0);
}
