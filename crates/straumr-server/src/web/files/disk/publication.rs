use super::{Attempt, ContentCoding, FileOperation, Read, StrongTag, SystemTime, io};

#[derive(Clone, Copy)]
pub struct Revision(pub u64);
#[derive(Clone, Copy)]
pub(super) enum Publication {
    Local,
    Release(Revision),
}
impl Publication {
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
    /// A revision has 16 digits and a digest 64, so neither can be taken for the other when
    /// a directory goes from one kind of publication to the other.
    pub(super) fn tag(
        self,
        mut source: impl Read,
        coding: ContentCoding,
    ) -> io::Result<StrongTag<'static>> {
        use straumr_crypto::hash::{Digest, Sha256};
        match self {
            Self::Release(Revision(id)) => Ok(StrongTag::for_coding(coding, &id.to_be_bytes())),
            // Even dev + inode can recur within one timestamp tick. A cache
            // would have to pin open files across requests to prevent reuse,
            // consuming descriptors and retaining unlinked files. Immutable
            // publications have the revision path above for constant-time tags.
            Self::Local => {
                let mut digest = Sha256::new();
                let mut block = [0; crate::tuning::streaming::HASH_READ];
                loop {
                    match source.read(&mut block) {
                        Ok(0) => break,
                        Ok(n) => digest.update(&block[..n]),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(StrongTag::for_coding(coding, &digest.finalize()))
            }
        }
    }
}
#[test]
fn equal_timestamps_and_sizes_do_not_identify_a_publication() {
    let t = Some(SystemTime::UNIX_EPOCH);
    let local = Publication::Local;
    assert!(!local.fresh(t, t));
    let tag = |policy: Publication, data: &[u8]| policy.tag(data, ContentCoding::Identity).unwrap();
    assert_ne!(tag(local, b"app-1.js"), tag(local, b"app-2.js"));
    assert_eq!(tag(local, b"page"), tag(local, b"page"));
    assert_ne!(
        tag(Publication::Release(Revision(1)), b"page"),
        tag(Publication::Release(Revision(2)), b"page")
    );
}
#[test]
fn tags_tell_codings_and_kinds_of_publication_apart() {
    let release = Publication::Release(Revision(0x2a));
    let mut tags = Vec::new();
    for coding in ContentCoding::ALL {
        let tag = release.tag(&b"page"[..], coding).unwrap();
        let expected = format!("\"{}-000000000000002a\"", coding.token());
        assert_eq!(tag.as_bytes(), expected.as_bytes());
        tags.push(tag);
        let tag = Publication::Local.tag(&b"page"[..], coding).unwrap();
        let digits = tag.as_bytes().len() - coding.token().len() - "\"-\"".len();
        assert_eq!(digits, 64);
        tags.push(tag);
    }
    for (n, tag) in tags.iter().enumerate() {
        assert!(!tags[..n].iter().any(|other| other.weak_eq(tag)));
    }
}
#[test]
fn only_local_publication_requires_modification_time() {
    let attempt = Attempt {
        tail_bytes: 1,
        representation: ContentCoding::Br,
        component: std::num::NonZeroUsize::MIN,
    };
    for kind in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
        let e = Publication::Local
            .modified(|| Err(kind.into()), attempt)
            .unwrap_err();
        assert_eq!(e.kind(), kind);
        assert_eq!(
            e.get_ref()
                .unwrap()
                .downcast_ref::<super::FileError>()
                .unwrap()
                .step,
            super::FileStep::Component {
                index: attempt.component,
                representation: attempt.representation,
                operation: FileOperation::Modified
            }
        );
    }
    assert_eq!(
        Publication::Release(Revision(1))
            .modified(|| panic!(), attempt)
            .unwrap(),
        None
    );
}
