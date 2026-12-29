//! Attribute and extension payloads.
use super::*;
impl AttrPatch {
    pub(super) fn encode(&self, out: &mut RequestBody<'_>) -> Result<()> {
        let mut flags = 0;
        for (present, flag) in [
            (self.size.is_some(), ATTR_SIZE),
            (self.owner.is_some(), ATTR_UIDGID),
            (self.permissions.is_some(), ATTR_PERMISSIONS),
            (self.times.is_some(), ATTR_ACMODTIME),
            (self.extended.iter().len() != 0, ATTR_EXTENDED),
        ] {
            if present {
                flags |= flag;
            }
        }
        out.u32(flags)?;
        if let Some(size) = self.size {
            out.u64(size)?;
        }
        if let Some(Owner { uid, gid }) = self.owner {
            out.u32(uid.get())?;
            out.u32(gid.get())?;
        }
        if let Some(mode) = self.permissions {
            out.u32(mode.bits())?;
        }
        if let Some(Times { accessed, modified }) = self.times {
            out.u32(accessed.get())?;
            out.u32(modified.get())?;
        }
        if self.extended.iter().len() != 0 {
            out.length(self.extended.iter().len())?;
            for record in self.extended.iter() {
                out.bytes(&record.name)?;
                out.bytes(&record.data)?;
            }
        }
        Ok(())
    }
}
impl Attrs {
    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u32()?;
        if flags & !ATTR_KNOWN != 0 {
            return Err(protocol(Violation::AttributeFlags(flags)));
        }
        let mut attrs = Self::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(r.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.owner = Some(Owner {
                uid: r.u32()?.into(),
                gid: r.u32()?.into(),
            });
        }
        if flags & ATTR_PERMISSIONS != 0 {
            let mode = r.u32()?;
            attrs.permissions = Some(Mode::new(mode));
            attrs.file_type = match FileType::from_mode(mode) {
                FileType::Other(0) => None,
                kind => Some(kind),
            };
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.times = Some(Times {
                accessed: r.u32()?.into(),
                modified: r.u32()?.into(),
            });
        }
        if flags & ATTR_EXTENDED != 0 {
            // Each pair takes at least eight bytes, so a false count runs out
            // of message before it costs anything.
            for _ in 0..r.u32()? {
                attrs.extended.push(ExtensionRecord {
                    name: r.bytes()?.to_vec(),
                    data: r.bytes()?.to_vec(),
                });
            }
        }
        Ok(attrs)
    }
}

impl Limits {
    /// Parse the payload of the reply to [`Request::Limits`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let mut next = || r.u64().map(std::num::NonZeroU64::new);
        let limits = Self {
            packet: next()?.map(Into::into),
            read: next()?.map(Into::into),
            write: next()?.map(Into::into),
            handles: next()?.map(Into::into),
        };
        r.finish()?;
        Ok(limits)
    }
}

impl StatVfs {
    /// Parse the payload of the reply to [`Request::StatVfs`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let vfs = Self {
            block_size: r.u64()?.into(),
            fragment_size: r.u64()?.into(),
            blocks: r.u64()?.into(),
            blocks_free: r.u64()?.into(),
            blocks_available: r.u64()?.into(),
            files: r.u64()?.into(),
            files_free: r.u64()?.into(),
            files_available: r.u64()?.into(),
            filesystem_id: r.u64()?,
            flags: r.u64()?,
            max_name_length: r.u64()?.into(),
        };
        r.finish()?;
        Ok(vfs)
    }
}
