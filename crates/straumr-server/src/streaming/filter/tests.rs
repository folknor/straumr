use super::*;

#[test]
fn elapsed_and_counted_yields_preserve_flushes() {
    struct Count(u8);
    impl BodyFilter for Count {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
            Ok(())
        }
        fn flush(&mut self, _: &mut Vec<u8>) -> io::Result<()> {
            self.0 += 1;
            Ok(())
        }
        fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
            out.push(self.0);
            Ok(())
        }
    }
    for early in [true, false] {
        let calls = std::sync::Arc::new(super::super::sse::Calls::default());
        let wake = std::sync::Arc::clone(&calls).into();
        let mut cx = Context::from_waker(&wake);
        let mut now = Instant::now();
        let mut reader = Filtered::new(
            Reader::plain(Cursor::new(vec![0; BLOCK * JOINED_READS])),
            Box::new(Chain::new(None, Box::new(Count(0)))),
        );
        let mut source = reader.source.take();
        let mut out = [0];
        assert!(
            reader
                .poll(
                    &mut source,
                    || {
                        if early {
                            now += JOINING;
                        }
                        now
                    },
                    &mut cx,
                    &mut out
                )
                .is_pending()
        );
        assert_eq!(reader.absorbed, if early { 2 } else { 0 });
        assert_eq!(calls.count(), 1);
        if early {
            assert!(
                reader
                    .poll(&mut source, || now, &mut cx, &mut out)
                    .is_pending()
            );
            assert_eq!(calls.count(), 2);
        }
        assert!(matches!(
            reader.poll(&mut source, || now, &mut cx, &mut out),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(out, [1]);
    }
}
