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
pub(super) fn extensions(body: &[u8]) -> wire::Result<Option<String>> {
    wire::decode(body, |r| {
        let mut algorithms = None;
        for _ in 0..r.uint32()? {
            if r.name()? == "server-sig-algs" {
                if algorithms.is_some() {
                    return Err(wire::Error::Invalid);
                }
                let value = r.string()?;
                algorithms = Some(wire::names(value)?.to_owned());
            } else {
                r.string()?;
            }
        }
        Ok(algorithms)
    })
}
