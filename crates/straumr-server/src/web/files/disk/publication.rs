use super::{Attempt, FileOperation, Read, SystemTime, io};

#[derive(Clone, Copy)]
pub(super) struct Revision(u64);
#[derive(Clone, Copy)]
pub(super) enum Publication {
    Local,
    Release(Revision),
}
impl Publication {
    pub(super) fn release(id: u64) -> Self {
        Self::Release(Revision(id))
    }
    pub(super) fn modified(
        self,
        read: impl FnOnce() -> io::Result<SystemTime>,
        attempt: Attempt,
    ) -> io::Result<Option<SystemTime>> {
        match self {
            Self::Local => read()
                .map(Some)
                .map_err(|e| attempt.error(FileOperation::Modified, e)),
            Self::Release(_) => Ok(None),
        }
    }
    pub(super) fn fresh(self, original: Option<SystemTime>, candidate: Option<SystemTime>) -> bool {
        match self {
            Self::Local => original.zip(candidate).is_some_and(|(a, b)| a < b),
            Self::Release(_) => true,
        }
    }
    pub(super) fn tag(self, mut source: impl Read, coding: &str) -> io::Result<String> {
        use straumr_crypto::hash::{Digest, Sha256};
        match self {
            Self::Release(Revision(id)) => Ok(format!("W/\"{coding}-{id:016x}\"")),
            Self::Local => {
                let mut digest = Sha256::new();
                let mut block = [0; crate::tuning::BLOCK];
                loop {
                    match source.read(&mut block) {
                        Ok(0) => break,
                        Ok(n) => digest.update(&block[..n]),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                let bytes = digest.finalize();
                let mut tag = format!("W/\"{coding}-local-");
                const HEX: &[u8] = b"0123456789abcdef";
                for b in bytes {
                    tag.push(char::from(HEX[usize::from(b >> 4)]));
                    tag.push(char::from(HEX[usize::from(b & 15)]));
                }
                tag.push('"');
                Ok(tag)
            }
        }
    }
}
#[test]
fn equal_timestamps_and_sizes_do_not_identify_a_publication() {
    let t = Some(SystemTime::UNIX_EPOCH);
    let local = Publication::Local;
    assert!(!local.fresh(t, t));
    let tag = |policy: Publication, data: &[u8]| policy.tag(data, "identity").unwrap();
    assert_ne!(tag(local, b"app-1.js"), tag(local, b"app-2.js"));
    assert_eq!(tag(local, b"page"), tag(local, b"page"));
    assert_ne!(
        tag(Publication::release(1), b"page"),
        tag(Publication::release(2), b"page")
    );
}
#[test]
fn only_local_publication_requires_modification_time() {
    let attempt = Attempt {
        tail_bytes: 1,
        representation: straumr_http_core::ContentCoding::Br,
        component: 1,
    };
    for kind in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
        let e = Publication::Local
            .modified(|| Err(kind.into()), attempt)
            .unwrap_err();
        assert_eq!(e.kind(), kind);
    }
    assert_eq!(
        Publication::release(1)
            .modified(|| panic!(), attempt)
            .unwrap(),
        None
    );
}
