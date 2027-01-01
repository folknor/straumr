use super::*;

#[test]
fn a_write_behind_the_end_of_the_output_is_a_broken_pipe() {
    use std::{
        io::Write,
        net::{Shutdown, TcpListener, TcpStream},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _far = listener.accept().unwrap();
    near.shutdown(Shutdown::Write).unwrap();
    let error = write_failed(near.write(b"x").unwrap_err());
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    // One that has the right kind, or is about anything else, stays what it is.
    #[cfg(unix)]
    assert_eq!(error.raw_os_error(), Some(Errno::PIPE.raw_os_error()));
    for code in [Errno::CONNRESET, Errno::CONNABORTED] {
        let error = write_failed(code.into());
        assert_eq!(error.raw_os_error(), Some(code.raw_os_error()));
    }
}

#[test]
fn an_attempt_that_is_always_cut_short_ends() {
    let after = |cuts: usize| {
        let mut calls = 0;
        at_once(|| {
            calls += 1;
            if calls > cuts {
                Ok(calls)
            } else {
                Err(io::ErrorKind::Interrupted.into())
            }
        })
    };
    assert_eq!(after(0).unwrap(), 1);
    assert_eq!(after(Budget::LIMIT - 1).unwrap(), Budget::LIMIT);
    assert!(matches!(
        crate::stream::after_read(&after(usize::MAX).unwrap_err()),
        crate::stream::AfterRead::Deferred
    ));
}
