use super::*;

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
                .downcast_ref::<super::super::FileError>()
                .unwrap()
                .step,
            super::super::FileStep::Component {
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
