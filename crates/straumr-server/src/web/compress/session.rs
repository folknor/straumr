use super::{BodyFilter, ContentCoding, EncoderPool, ZstdLevel, deflate};
use std::io;
const ZSTD_OUTPUT: usize = 16 * 1024;
use super::spares::{Idle, Lease};

/// An encoder at work on one body.
enum Codec {
    Gzip(Box<deflate::Deflater>, crc32fast::Hasher),
    Zstd(mzstd::Level, Box<mzstd::EncoderSessionOwned>),
}
impl Codec {
    /// For another body.
    fn rest(self) -> Idle {
        match self {
            Self::Gzip(enc, _) => Idle::Gzip(enc),
            Self::Zstd(level, enc) => Idle::Zstd(level, Box::new(enc.into_compressor())),
        }
    }
    fn run(&mut self, data: &[u8], then: EncoderOperation, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Gzip(enc, crc) => {
                crc.update(data);
                enc.push(data, out);
                match then {
                    EncoderOperation::More => {}
                    EncoderOperation::Flush => enc.flush(out),
                    EncoderOperation::End => {
                        enc.finish(out);
                        out.extend_from_slice(&crc.clone().finalize().to_le_bytes());
                        out.extend_from_slice(&enc.len().to_le_bytes());
                    }
                }
                Ok(())
            }
            Self::Zstd(_, enc) => zstd(enc, data, then, out),
        }
    }
}
/// The Zstandard encoder neither consumed input nor produced output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdStalled(pub EncoderOperation);
impl std::fmt::Display for ZstdStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Zstandard encoder stalled during {:?}", self.0)
    }
}
impl std::error::Error for ZstdStalled where Self: Send + Sync + 'static {}

/// What comes behind the bytes that an encoder is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncoderOperation {
    More,
    /// Nothing for now, so all that there was has to come out.
    Flush,
    End,
}

/// What a reply is encoded with. The encoder itself is taken where the body
/// starts, which may be another thread, or never.
#[derive(Clone, Copy)]
pub(super) enum Setup {
    Gzip { mtime: u32, os: u8 },
    Zstd(ZstdLevel),
}
impl Setup {
    pub(super) fn coding(self) -> ContentCoding {
        match self {
            Self::Gzip { .. } => ContentCoding::Gzip,
            Self::Zstd(_) => ContentCoding::Zstd,
        }
    }
    fn start(self, pool: &EncoderPool) -> io::Result<Codec> {
        match self {
            Self::Gzip { .. } => Ok(Codec::Gzip(pool.gzip(), crc32fast::Hasher::new())),
            Self::Zstd(ZstdLevel(level)) => {
                let enc = pool
                    .zstd(level)?
                    .into_session(mzstd::StreamConfig::default());
                Ok(Codec::Zstd(level, Box::new(enc)))
            }
        }
    }
    /// What goes out ahead of all that the encoder gives.
    fn head(self, out: &mut Vec<u8>) {
        match self {
            Self::Zstd(_) => {}
            Self::Gzip { mtime, os } => {
                out.extend_from_slice(&[31, 139, 8, 0]);
                out.extend_from_slice(&mtime.to_le_bytes());
                // XFL=4 stands for the fastest algorithm.
                out.extend_from_slice(&[4, os]);
            }
        }
    }
    /// All of a body at once.
    pub(super) fn whole(self, data: &[u8], lease: Lease) -> io::Result<Vec<u8>> {
        match self {
            Self::Gzip { .. } => {
                let mut out = Vec::new();
                Encoder::new(self, lease).run(data, EncoderOperation::End, &mut out)?;
                Ok(out)
            }
            // It goes by the size, and needs none of the buffers of a stream.
            Self::Zstd(ZstdLevel(level)) => {
                let mut enc = lease.pool.zstd(level)?;
                let out = enc.compress(data).map_err(io::Error::other)?;
                lease.pool.keep(Idle::Zstd(level, enc));
                Ok(out)
            }
        }
    }
}
pub(super) struct Encoder {
    setup: Setup,
    lease: Option<Lease>,
    /// None before the first bytes and after the last. It is not in here while it runs, so
    /// one that has failed or panicked is freed, and nobody gets it again.
    codec: Option<Codec>,
    /// Something has come out, and the head before it.
    begun: bool,
}
impl Encoder {
    pub(super) fn new(setup: Setup, lease: Lease) -> Self {
        Self {
            lease: Some(lease),
            setup,
            codec: None,
            begun: false,
        }
    }
    fn run(&mut self, data: &[u8], then: EncoderOperation, out: &mut Vec<u8>) -> io::Result<()> {
        let Some(lease) = self.lease.take() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let mut codec = match self.codec.take() {
            Some(codec) => codec,
            None => self.setup.start(&lease.pool)?,
        };
        // The head alone is of no use to anybody, and would be a write of its own.
        let before = out.len();
        if !self.begun {
            self.setup.head(out);
        }
        let from = out.len();
        codec.run(data, then, out)?;
        if out.len() == from {
            out.truncate(before);
        } else {
            self.begun = true;
        }
        if then == EncoderOperation::End {
            // The last output may take long to send, and the reply may be kept.
            lease.pool.keep(codec.rest());
        } else {
            self.lease = Some(lease);
            self.codec = Some(codec);
        }
        Ok(())
    }
}
impl Drop for Encoder {
    fn drop(&mut self) {
        if let (Some(lease), Some(codec)) = (self.lease.take(), self.codec.take()) {
            lease.pool.keep(codec.rest());
        }
    }
}
pub(super) fn zstd(
    enc: &mut mzstd::EncoderSessionOwned,
    mut data: &[u8],
    then: EncoderOperation,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let op = match then {
        EncoderOperation::More => mzstd::Operation::Continue,
        EncoderOperation::Flush => mzstd::Operation::Flush,
        EncoderOperation::End => mzstd::Operation::End,
    };
    let mut block = [0; ZSTD_OUTPUT];
    loop {
        let p = enc
            .process(data, &mut block, op)
            .map_err(io::Error::other)?;
        out.extend_from_slice(&block[..p.produced]);
        data = &data[p.consumed..];
        let done = match p.status {
            mzstd::EncoderStatus::Finished => true,
            mzstd::EncoderStatus::NeedsInput => then != EncoderOperation::End,
            mzstd::EncoderStatus::NeedsOutput => false,
        };
        if done && data.is_empty() {
            return Ok(());
        }
        if p.produced == 0 && p.consumed == 0 {
            return Err(io::Error::other(ZstdStalled(then)));
        }
    }
}
impl BodyFilter for Encoder {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.run(data, EncoderOperation::More, out)
    }
    fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.run(&[], EncoderOperation::Flush, out)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.run(&[], EncoderOperation::End, out)
    }
}
