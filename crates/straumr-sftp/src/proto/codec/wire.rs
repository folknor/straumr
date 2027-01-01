//! Checked field reads and request writes.
use super::*;
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Violation> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(Violation::Truncated)?;
        self.0 = tail;
        Ok(*head)
    }

    pub(super) fn u8(&mut self) -> Result<u8, Violation> {
        self.array::<1>().map(|[byte]| byte)
    }

    pub(super) fn u32(&mut self) -> Result<u32, Violation> {
        self.array().map(u32::from_be_bytes)
    }

    pub(super) fn u64(&mut self) -> Result<u64, Violation> {
        self.array().map(u64::from_be_bytes)
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8], Violation> {
        let length = self.u32()? as usize;
        let (head, tail) = self
            .0
            .split_at_checked(length)
            .ok_or(Violation::Truncated)?;
        self.0 = tail;
        Ok(head)
    }

    pub(super) fn finish(&self) -> Result<(), Violation> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Violation::TrailingBytes)
        }
    }
}

pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(super) struct RequestBody<'a> {
    pub(super) out: &'a mut Vec<u8>,
    pub(super) remaining: usize,
    pub(super) operation: Op,
    pub(super) limit: usize,
}

impl RequestBody<'_> {
    fn too_long(&self) -> RequestTooLong {
        RequestTooLong {
            operation: self.operation,
            limit: self.limit,
        }
    }

    fn reserve_bytes(&mut self, len: usize) -> Result<(), RequestTooLong> {
        self.remaining = self.remaining.checked_sub(len).ok_or(self.too_long())?;
        Ok(())
    }

    pub(super) fn head(
        &mut self,
        kind: u8,
        id: crate::model::RequestId,
    ) -> Result<(), RequestTooLong> {
        self.reserve_bytes(HEADER)?;
        self.out.push(kind);
        put_u32(self.out, id.get());
        Ok(())
    }

    pub(super) fn u32(&mut self, value: u32) -> Result<(), RequestTooLong> {
        self.reserve_bytes(4)?;
        put_u32(self.out, value);
        Ok(())
    }

    pub(super) fn u64(&mut self, value: u64) -> Result<(), RequestTooLong> {
        self.reserve_bytes(8)?;
        self.out.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(super) fn length(&mut self, len: usize) -> Result<(), RequestTooLong> {
        self.u32(u32::try_from(len).map_err(|_| self.too_long())?)
    }

    pub(super) fn bytes(&mut self, bytes: &[u8]) -> Result<(), RequestTooLong> {
        self.reserve_bytes(bytes.len())?;
        self.length(bytes.len())?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }
}
