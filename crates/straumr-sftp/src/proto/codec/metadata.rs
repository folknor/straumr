//! Attribute and extension payloads.
use super::*;
impl AttrPatch {
    pub(super) fn encode(&self, out: &mut RequestBody<'_>) -> Result<(), RequestTooLong> {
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
            out.u64(size.get())?;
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
            for record in &self.extended {
                out.bytes(&record.name)?;
                out.bytes(&record.data)?;
            }
        }
        Ok(())
    }
}
impl Attrs {
    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self, Violation> {
        let flags = r.u32()?;
        if flags & !ATTR_KNOWN != 0 {
            return Err(Violation::AttributeFlags(
                crate::model::AttributeFlags::new(flags),
            ));
        }
        let mut attrs = Self::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(crate::model::ByteCount::new(r.u64()?));
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.owner = Some(Owner {
                uid: crate::model::UserId::new(r.u32()?),
                gid: crate::model::GroupId::new(r.u32()?),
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
                accessed: crate::model::UnixSeconds::new(r.u32()?),
                modified: crate::model::UnixSeconds::new(r.u32()?),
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
    pub fn decode(payload: &[u8]) -> Result<Self, Violation> {
        let mut r = Reader(payload);
        let mut next = || r.u64().map(std::num::NonZeroU64::new);
        let limits = Self {
            packet: next()?.map(crate::model::PacketLimit::new),
            read: next()?.map(crate::model::ReadLimit::new),
            write: next()?.map(crate::model::WriteLimit::new),
            handles: next()?.map(crate::model::HandleLimit::new),
        };
        r.finish()?;
        Ok(limits)
    }
}

impl StatVfs {
    /// Parse the payload of the reply to [`Request::StatVfs`].
    pub fn decode(payload: &[u8]) -> Result<Self, Violation> {
        let mut r = Reader(payload);
        let vfs = Self {
            block_size: crate::model::ByteCount::new(r.u64()?),
            fragment_size: crate::model::ByteCount::new(r.u64()?),
            blocks: crate::model::BlockCount::new(r.u64()?),
            blocks_free: crate::model::BlockCount::new(r.u64()?),
            blocks_available: crate::model::BlockCount::new(r.u64()?),
            files: crate::model::FileCount::new(r.u64()?),
            files_free: crate::model::FileCount::new(r.u64()?),
            files_available: crate::model::FileCount::new(r.u64()?),
            filesystem_id: crate::model::FilesystemId::new(r.u64()?),
            flags: crate::model::MountFlags::new(r.u64()?),
            max_name_length: crate::model::ByteCount::new(r.u64()?),
        };
        r.finish()?;
        Ok(vfs)
    }
}
