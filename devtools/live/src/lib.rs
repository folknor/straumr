//! Capture at the stream boundary. Supply only public test material.
#![forbid(unsafe_code)]

use std::io::{self, Error, Read, Write};
use std::process::Command;
use straumr_test_wire::replay::{Inputs, MAGIC, Replay};

fn number(dst: &mut Vec<u8>, n: usize) -> io::Result<()> {
    dst.extend(u32::try_from(n).map_err(Error::other)?.to_be_bytes());
    Ok(())
}

fn field(dst: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    number(dst, bytes.len())?;
    dst.extend_from_slice(bytes);
    Ok(())
}

/// Use sent/received for sans-IO drivers, or wrap the transport with tap.
/// Record only bytes actually transferred, in order.
pub struct Recorder<'a> {
    inputs: Inputs<'a>,
    data: Vec<u8>,
    eof: bool,
}

impl<'a> Recorder<'a> {
    /// Capture the exact argument vector of the command before spawning it.
    pub fn new(inputs: Inputs<'a>, version: &str, command: &Command) -> io::Result<Self> {
        let mut data = MAGIC.to_vec();
        for value in inputs.fields().into_iter().chain([version]) {
            field(&mut data, value.as_bytes())?;
        }
        number(&mut data, command.get_args().len() + 1)?;
        for arg in std::iter::once(command.get_program()).chain(command.get_args()) {
            field(
                &mut data,
                arg.to_str()
                    .ok_or_else(|| Error::other("non-UTF8 peer argument"))?
                    .as_bytes(),
            )?;
        }
        Ok(Self {
            inputs,
            data,
            eof: false,
        })
    }

    pub fn sent(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !bytes.is_empty() {
            self.data.push(b'>');
            field(&mut self.data, bytes)?;
        }
        Ok(())
    }

    pub fn received(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !bytes.is_empty() {
            self.data.push(b'<');
            field(&mut self.data, bytes)?;
        }
        Ok(())
    }

    pub fn eof(&mut self) {
        if !self.eof {
            self.data.push(b'!');
            self.eof = true;
        }
    }

    pub fn tap<T>(&mut self, stream: T) -> Tap<'_, 'a, T> {
        Tap {
            stream,
            recorder: self,
        }
    }

    pub fn finish(mut self) -> io::Result<Vec<u8>> {
        self.data.push(b'.');
        self.data.extend(crc32fast::hash(&self.data).to_be_bytes());
        // Never emit a recording that fails structural validation.
        drop(Replay::open(&self.data, self.inputs)?);
        Ok(self.data)
    }
}

pub struct Tap<'r, 'a, T> {
    stream: T,
    recorder: &'r mut Recorder<'a>,
}

impl<T: Read> Read for Tap<'_, '_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.recorder.eof();
        }
        self.recorder.received(&buf[..n])?;
        Ok(n)
    }
}

impl<T: Write> Write for Tap<'_, '_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.stream.write(buf)?;
        self.recorder.sent(&buf[..n])?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests;

pub mod ssh;
