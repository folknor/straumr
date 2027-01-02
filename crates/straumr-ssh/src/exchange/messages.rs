use super::*;
// Never quote unauthenticated or untrusted text in a terminal error.
pub(super) fn disconnect(body: &[u8]) -> wire::Result<Error> {
    wire::decode(body, |r| {
        let code = r.uint32()?;
        r.string()?;
        r.string()?;
        Ok(Error::Disconnected(code))
    })
}
// Both EXT_INFO slots use Reader::extensions. Only the initial result
// needs ownership here, since it outlives this transport packet.
pub(super) fn extensions(body: &[u8]) -> wire::Result<Option<String>> {
    wire::decode(body, wire::Reader::extensions).map(|names| names.map(str::to_owned))
}
