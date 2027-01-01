use super::*;
#[::tokio::test]
async fn test_opening_shares_one_turn_across_write_flush_and_read() {
    use std::task::Waker;
    struct Counts(usize);
    impl AsyncWrite for Counts {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0 += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    impl AsyncRead for Counts {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0 += 1;
            Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
        }
    }
    let mut stream = Counts(0);
    {
        let mut opening = pin!(connect(&mut stream, Destination::new("a", "/").unwrap()));
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(stream.0, straumr_host::stream::Budget::LIMIT);
}
