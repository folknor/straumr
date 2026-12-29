//! Poll the process stderr pipe before reading so shutdown can cancel the reader.

use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::System::Pipes::PeekNamedPipe;

pub(crate) struct ProcessStderr(File);

impl ProcessStderr {
    pub(crate) fn from_child(stderr: std::process::ChildStderr) -> Self {
        Self(File::from(std::os::windows::io::OwnedHandle::from(stderr)))
    }

    #[cfg(any(feature = "tokio", test))]
    pub(crate) fn pair() -> io::Result<(Self, io::PipeWriter)> {
        let (reader, writer) = io::pipe()?;
        let file = File::from(std::os::windows::io::OwnedHandle::from(reader));
        Ok((Self(file), writer))
    }
}

impl Read for ProcessStderr {
    #[allow(
        unsafe_code,
        reason = "PeekNamedPipe has no safe standard library equivalent"
    )]
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut available = 0u32;
        // SAFETY: the live file owns the pipe handle, and the only non-null
        // out-pointer is valid for one u32 for the duration of the call.
        let ok = unsafe {
            PeekNamedPipe(
                self.0.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::BrokenPipe {
                Ok(0)
            } else {
                Err(error)
            };
        }
        if available == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // This is the only reader. No other read can consume the available
        // bytes between the peek and the synchronous read.
        let count = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        self.0.read(&mut buffer[..count])
    }
}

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
