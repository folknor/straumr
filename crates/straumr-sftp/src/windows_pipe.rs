//! Poll the process stderr pipe before reading so shutdown can cancel the reader.

use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::System::Pipes::PeekNamedPipe;

pub(crate) struct ProcessStderr(pub(crate) File);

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

#[cfg(feature = "tokio")]
impl ProcessStderr {
    pub(crate) async fn read_async(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut pause = crate::limits::REAP_BACKOFF_INITIAL;
        loop {
            match crate::transport::retry(|| self.read(buffer)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ::tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(crate::limits::REAP_BACKOFF_MAX);
                }
                result => return result,
            }
        }
    }
}
