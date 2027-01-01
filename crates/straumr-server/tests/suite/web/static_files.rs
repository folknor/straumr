use super::head;
use futures_lite::{AsyncReadExt, future::block_on};
use straumr_server::web::*;
fn at(
    h: straumr_server::RequestMessage<'_>,
    now: Option<straumr_base::time::UnixTime>,
) -> conditional::Conditions<'_> {
    let wall = straumr_test_support::HandClock::undated();
    wall.date(now);
    conditional::Conditions::new(
        h,
        &straumr_server::Clocks {
            wall: straumr_base::Shared::new(wall),
            ..Default::default()
        },
    )
}

#[cfg(feature = "files")]
#[test]
fn embedded_rejects_invalid_or_ambiguous_metadata() {
    use files::{Asset, AssetError::*, Embedded};
    use straumr_http_core::{
        ContentCoding::{Gzip, Identity},
        StrongTag,
    };
    let plain = Asset {
        data: b"plain",
        encoding: Identity,
        etag: StrongTag::parse(b"\"plain\"").unwrap(),
    };
    for mime in ["", "  ", "text", "text/plain\r\nx: y"] {
        assert_eq!(
            MediaType::new(mime).err(),
            Some(straumr_server::FieldError::Malformed)
        );
    }
    let duplicate = |other| {
        Embedded::new(
            straumr_server::web::MediaType::new("text/plain").unwrap(),
            [plain.clone(), other],
        )
        .err()
    };
    assert_eq!(
        duplicate(Asset {
            etag: StrongTag::parse(b"\"other\"").unwrap(),
            ..plain.clone()
        }),
        Some(DuplicateCoding)
    );
    assert_eq!(
        duplicate(Asset {
            encoding: Gzip,
            // The same tag, whoever has its bytes.
            etag: plain.etag.clone().into_owned(),
            ..plain
        }),
        Some(DuplicateTag)
    );
}

#[cfg(feature = "files")]
#[test]
fn validators_before_ranges() {
    use files::*;
    let get = |fields: &str| {
        Embedded::new(
            straumr_server::web::MediaType::new("text/plain").unwrap(),
            [Asset {
                data: b"abcdef",
                encoding: straumr_http_core::ContentCoding::Identity,
                etag: straumr_http_core::StrongTag::parse(b"\"v1\"").unwrap(),
            }],
        )
        .unwrap()
        .serve(at(head(fields).view(), NOW))
    };
    for (span, status, data) in [
        ("bytes=1-3", 206, "bcd"),
        ("bytes=, \t1-3, ,", 206, "bcd"),
        ("bytes=6-,", 416, ""),
        ("bytes=, ,", 200, "abcdef"),
        ("bytes=0-1,,2-3,", 200, "abcdef"),
        ("bytes=-2", 206, "ef"),
        ("bytes=4-", 206, "ef"),
        ("bytes=-0", 416, ""),
        ("bytes=999999999999999999999999-", 416, ""),
        ("bytes=5-999999999999999999999", 206, "f"),
        ("bytes=2-1", 200, "abcdef"),
        ("bytes=0-1,2-3", 200, "abcdef"),
    ] {
        let r = get(&format!("Range: {span}\r\n"));
        assert_eq!(r.response().status(), status);
        assert_eq!(r.body_bytes().unwrap(), data.as_bytes());
    }
    for (cond, status) in [
        ("If-Match: W/\"v1\"", 412),
        ("If-None-Match: W/\"v1\"", 304),
        ("If-Range: \"v1\"", 206),
        ("If-Range: W/\"v1\"", 200),
        ("Range: bytes=0-1", 200),
    ] {
        assert_eq!(
            get(&format!("Range: bytes=2-3\r\n{cond}\r\n"))
                .response()
                .status(),
            status
        );
    }
    assert_eq!(get("Accept-Encoding: *;q=0\r\n").response().status(), 406);
}

/// What is there only compressed goes to a client that does not say what it accepts, and to none
/// that says something else.
#[cfg(feature = "files")]
#[test]
fn a_compressed_asset_is_sent_to_a_client_without_accept_encoding() {
    use files::*;
    use straumr_http_core::{
        ContentCoding::{self, *},
        StrongTag,
    };
    let asset = |encoding: ContentCoding| {
        let (data, etag): (&[u8], &[u8]) = match encoding {
            Zstd => (b"zstd", b"\"z\""),
            Br => (b"br", b"\"b\""),
            Gzip => (b"gzip", b"\"g\""),
            Identity => (b"plain", b"\"i\""),
        };
        Asset {
            data,
            encoding,
            etag: StrongTag::parse(etag).unwrap(),
        }
    };
    let get = |fields: &str, stored: &[ContentCoding]| {
        let variants: Vec<_> = stored.iter().copied().map(asset).collect();
        Embedded::new(
            straumr_server::web::MediaType::new("text/plain").unwrap(),
            variants,
        )
        .unwrap()
        .serve(at(head(fields).view(), NOW))
    };
    for (stored, sent) in [
        (&[Zstd, Br, Gzip][..], "gzip"),
        (&[Gzip, Br, Zstd], "gzip"),
        (&[Zstd, Br], "br"),
        (&[Zstd], "zstd"),
        (&[Zstd, Br, Gzip, Identity], ""),
    ] {
        let r = get("", stored);
        assert_eq!(r.response().status(), 200);
        let coding = r
            .response()
            .header_value("content-encoding")
            .unwrap_or_default();
        assert_eq!(coding, sent.as_bytes());
        assert_eq!(
            r.response().header_value("vary"),
            Some(&b"Accept-Encoding"[..])
        );
    }
    for (offer, status) in [
        ("", 406),
        (",", 406),
        ("br", 406),
        ("identity", 406),
        ("gzip;q=0", 406),
        ("*", 200),
        ("*;q=0, gzip", 200),
    ] {
        let r = get(&format!("Accept-Encoding: {offer}\r\n"), &[Gzip]);
        assert_eq!(r.response().status(), status, "{offer}");
    }

    // The length and the tag are those of what is sent.
    let part = get("Range: bytes=1-9\r\n", &[Gzip]);
    assert_eq!(part.response().status(), 206);
    assert_eq!(part.body_bytes(), Some(&b"zip"[..]));
    assert_eq!(
        part.response().header_value("content-range"),
        Some(&b"bytes 1-3/4"[..])
    );
    assert_eq!(part.response().header_value("etag"), Some(&b"\"g\""[..]));
    assert_eq!(
        get("If-None-Match: \"g\"\r\n", &[Gzip]).response().status(),
        304
    );
}

/// A driver clock behind the filesystem.
#[cfg(all(feature = "files", any(unix, windows)))]
const NOW: Option<straumr_base::time::UnixTime> =
    straumr_base::time::UnixTime::new(straumr_base::time::UnixSecond::EPOCH, 0);

#[cfg(all(feature = "files", any(unix, windows)))]
fn text() -> MediaType<'static> {
    MediaType::new("text/plain").unwrap()
}

#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn disk_variants_and_traversal() {
    use files::*;
    let scratch = straumr_test_base::Scratch::new("web");
    let root = scratch.path().join("public");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(scratch.path().join("Cargo.toml"), b"private").unwrap();
    std::fs::write(root.join("a"), b"original").unwrap();
    std::fs::write(root.join("a.br"), b"brotli").unwrap();
    let sibling = std::fs::File::options()
        .write(true)
        .open(root.join("a.br"))
        .unwrap();
    sibling
        .set_modified(
            std::fs::metadata(root.join("a"))
                .unwrap()
                .modified()
                .unwrap()
                + std::time::Duration::from_secs(4),
        )
        .unwrap();
    #[cfg(unix)]
    let links = {
        std::os::unix::fs::symlink("..", root.join("link")).unwrap();
        std::os::unix::fs::symlink("../Cargo.toml", root.join("a.gz")).unwrap();
        [true, true]
    };
    #[cfg(windows)]
    let links = [
        std::os::windows::fs::symlink_dir(scratch.path(), root.join("link")),
        std::os::windows::fs::symlink_file(scratch.path().join("Cargo.toml"), root.join("a.gz")),
    ]
    .map(|result| match result {
        Ok(()) => true,
        // The Windows workflow requires both links. Local accounts may lack
        // Developer Mode and SeCreateSymbolicLinkPrivilege.
        Err(error)
            if error.raw_os_error() == Some(1314)
                && std::env::var_os("GITHUB_ACTIONS").is_none() =>
        {
            false
        }
        Err(error) => panic!("creating traversal fixture: {error}"),
    });
    let linked_paths = links
        .into_iter()
        .zip(["link/Cargo.toml", "a.gz"])
        .filter_map(|(made, path)| {
            if !made {
                straumr_test_base::skipped(format!("no privilege to create symlink for {path}"));
                return None;
            }
            assert_eq!(std::fs::read(root.join(path)).unwrap(), b"private");
            Some(path)
        });
    let dir = Directory::open(&root).unwrap();
    let expected = if root.join("A").exists() { 200 } else { 404 };
    assert_eq!(
        dir.serve(at(head("").view(), NOW), RawPath::new("A"), text())
            .response()
            .status(),
        expected
    );
    for path in [
        "..",
        "../Cargo.toml",
        "%2e%2e/Cargo.toml",
        "%00",
        "%2f",
        "a%5cb",
        "NUL",
        "/a",
        "a/",
        "%ff",
    ]
    .into_iter()
    .chain(linked_paths)
    {
        assert_eq!(
            dir.serve(at(head("").view(), NOW), RawPath::new(path), text())
                .response()
                .status(),
            404
        );
    }
    let release = Directory::open_release(&root, straumr_server::web::files::Revision(42)).unwrap();
    let published = release.serve(
        at(head("Accept-Encoding: br\r\n").view(), NOW),
        RawPath::new("a"),
        text(),
    );
    assert_eq!(
        published.response().header_value("etag"),
        Some(&b"\"br-000000000000002a\""[..])
    );
    assert!(published.response().header_value("last-modified").is_none());

    let now = Some(
        std::fs::metadata(root.join("a"))
            .unwrap()
            .modified()
            .unwrap()
            .into(),
    );
    let serve = |s: &str| dir.serve(at(head(s).view(), now), RawPath::new("a"), text());
    let reply = serve("Accept-Encoding: br, gzip;q=0\r\nRange: bytes=1-2\r\n");
    assert_eq!(reply.response().status(), 206);
    assert_eq!(
        reply.response().header_value("content-encoding").unwrap(),
        b"br"
    );
    let mut out = vec![];
    block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
    assert_eq!(out, b"ro");
    let original = serve("");
    assert_eq!(original.response().header_value("content-encoding"), None);
    let date =
        std::str::from_utf8(original.response().header_value("last-modified").unwrap()).unwrap();
    assert_eq!(
        serve(&format!("If-Modified-Since: {date}\r\n"))
            .response()
            .status(),
        304
    );
    assert_eq!(
        serve("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n")
            .response()
            .status(),
        412
    );
}

#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn disk_ranges_resume_only_the_selected_representation() {
    use files::Directory;
    let root = straumr_test_base::Scratch::new("disk-resume");
    std::fs::write(root.path().join("a"), b"original").unwrap();
    std::fs::write(root.path().join("a.br"), b"brotli").unwrap();
    let serve = |dir: &Directory, fields: &str| {
        dir.serve(at(head(fields).view(), NOW), RawPath::new("a"), text())
    };
    let tag = |reply: &Reply| {
        let value = reply.response().header_value("etag").unwrap();
        assert!(straumr_http_core::StrongTag::parse(value).is_some());
        std::str::from_utf8(value).unwrap().to_owned()
    };
    let local = Directory::open(root.path()).unwrap();
    let release =
        Directory::open_release(root.path(), straumr_server::web::files::Revision(42)).unwrap();
    for dir in [&local, &release] {
        let full = serve(dir, "Accept-Encoding: identity\r\n");
        assert_eq!(
            full.response().header_value("accept-ranges").unwrap(),
            b"bytes"
        );
        let current = tag(&full);
        let resume = |validator: &str| {
            let fields = format!(
                "Accept-Encoding: identity\r\nRange: bytes=3-\r\nIf-Range: {validator}\r\n"
            );
            serve(dir, &fields)
        };
        let part = resume(&current);
        assert_eq!(part.response().status(), 206);
        assert_eq!(tag(&part), current);
        assert_eq!(
            part.response().header_value("content-range").unwrap(),
            b"bytes 3-7/8"
        );
        let mut bytes = Vec::new();
        block_on(part.into_reader().unwrap().read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, b"ginal");
        let matched = |validator: &str| {
            let fields = format!("Accept-Encoding: identity\r\nIf-Match: {validator}\r\n");
            serve(dir, &fields)
        };
        assert_eq!(matched(&current).response().status(), 200);
        for stale in [format!("W/{current}"), String::from("\"other\"")] {
            assert_eq!(resume(&stale).response().status(), 200);
            assert_eq!(matched(&stale).response().status(), 412);
        }
    }
    let br = tag(&serve(&release, "Accept-Encoding: br\r\n"));
    let other = serve(
        &release,
        &format!("Accept-Encoding: identity\r\nRange: bytes=1-\r\nIf-Range: {br}\r\n"),
    );
    assert_eq!(other.response().status(), 200);
    assert_ne!(tag(&other), br);
}

#[cfg(all(feature = "files", unix))]
#[test]
fn replacement_leaves_an_open_range_on_the_bytes_that_were_hashed() {
    let root = straumr_test_base::Scratch::new("disk-replace");
    let path = root.path().join("a");
    let next = root.path().join("next");
    std::fs::write(&path, b"old bytes").unwrap();
    std::fs::write(&next, b"new bytes").unwrap();
    let dir = files::Directory::open(root.path()).unwrap();
    let serve = |fields: &str| dir.serve(at(head(fields).view(), NOW), RawPath::new("a"), text());
    let first = serve("");
    let tag = std::str::from_utf8(first.response().header_value("etag").unwrap()).unwrap();
    let fields = format!("Range: bytes=1-\r\nIf-Range: {tag}\r\n");
    let pending = serve(&fields);
    assert_eq!(pending.response().status(), 206);
    std::fs::rename(next, path).unwrap();
    for (reply, status, expected) in [
        (pending, 206, &b"ld bytes"[..]),
        (serve(&fields), 200, &b"new bytes"[..]),
    ] {
        assert_eq!(reply.response().status(), status);
        let mut bytes = Vec::new();
        block_on(reply.into_reader().unwrap().read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, expected);
    }
}

#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn file_date_and_preconditions_follow_the_driver_clock() {
    let root = straumr_test_base::Scratch::new("file-date");
    std::fs::write(root.path().join("a"), b"original").unwrap();
    let dir = files::Directory::open(root.path()).unwrap();
    let serve = |s: &str| dir.serve(at(head(s).view(), NOW), RawPath::new("a"), text());
    let date = "Thu, 01 Jan 1970 00:00:00 GMT";
    for (fields, status) in [
        (String::new(), 200),
        (format!("If-Modified-Since: {date}\r\n"), 304),
        (format!("If-Unmodified-Since: {date}\r\n"), 200),
    ] {
        let reply = serve(&fields);
        let response = reply.response();
        assert_eq!(response.status(), status);
        assert_eq!(
            response.header_value("last-modified"),
            Some(date.as_bytes())
        );
    }
}

#[cfg(feature = "files")]
#[test]
fn web_contract_file_method_precedes_negotiation() {
    let req = Request::build(straumr_server::Method::POST, "/")
        .header("host", "a")
        .header("accept-encoding", "*;q=0")
        .body("")
        .unwrap();
    let check = |reply: Reply| {
        assert_eq!(reply.response().status(), 405);
        assert_eq!(
            reply.response().header_value("allow"),
            Some(&b"GET, HEAD"[..])
        );
    };
    check(
        files::Embedded::new(
            straumr_server::web::MediaType::new("text/plain").unwrap(),
            [files::Asset {
                data: b"file",
                encoding: straumr_http_core::ContentCoding::Identity,
                etag: straumr_http_core::StrongTag::parse(b"\"file\"").unwrap(),
            }],
        )
        .unwrap()
        .serve(req.conditions()),
    );
    #[cfg(any(unix, windows))]
    {
        let root = straumr_test_base::Scratch::new("file-method");
        std::fs::write(root.path().join("item"), b"file").unwrap();
        let dir = files::Directory::open(root.path()).unwrap();
        check(dir.serve(req.conditions(), RawPath::new("item"), text()));
    }
}

/// Windows opens `.git` as `GIT~1` too, and that says nothing of the dot.
#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn short_names_and_what_is_no_file_are_not_found() {
    let root = straumr_test_base::Scratch::new("short");
    let dir = files::Directory::open(root.path()).unwrap();
    let status = |name: &str| {
        let reply = dir.serve(at(head("").view(), NOW), RawPath::new(name), text());
        assert!(
            reply.outcome().failure().is_none(),
            "{name}: {:?}",
            reply.outcome().failure()
        );
        reply.response().status().as_u16()
    };
    for (name, expected) in [
        ("GIT~1", 404),
        ("web~12.con", 404),
        ("a~b.txt", 200),
        ("a~.txt", 200),
        ("a~1b.txt", 200),
        ("a~1.html", 200),
        ("a~1.b.c", 200),
        ("longer-name~1.txt", 200),
    ] {
        std::fs::write(root.path().join(name), b"x").unwrap();
        assert_eq!(status(name), expected, "{name}");
    }
    std::fs::create_dir(root.path().join("SUB~1")).unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    for parent in ["SUB~1", "sub"] {
        std::fs::write(root.path().join(parent).join("item"), b"x").unwrap();
    }
    assert_eq!(status("SUB%7E1/item"), 404);
    assert_eq!(status("sub/item"), 200);
    // Neither is a file, nor is a file a directory.
    assert_eq!(status("sub"), 404);
    assert_eq!(status("a~b.txt/item"), 404);
    #[cfg(unix)]
    {
        let _listener = std::os::unix::net::UnixListener::bind(root.path().join("s")).unwrap();
        assert_eq!(status("s"), 404);
    }
}

/// Some file systems open `.git` by these names. Here each is a file of its own, which has to be
/// refused all the same, and such a character elsewhere is part of a name.
#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn no_other_spelling_opens_a_hidden_name() {
    let root = straumr_test_base::Scratch::new("ignorable");
    let dir = files::Directory::open(root.path()).unwrap();
    for (name, encoded, expected) in [
        ("\u{200C}.git", "%E2%80%8C.git", 404),
        ("\u{200C}.git", "%E2%80%8C%2Egit", 404),
        ("\u{FEFF}\u{202E}.git", "%EF%BB%BF%E2%80%AE.git", 404),
        ("\u{206A}.git", "%E2%81%AA.git", 404),
        ("\u{AD}.git", "%C2%AD.git", 404),
        ("\u{E0100}.git", "%F3%A0%84%80.git", 404),
        ("\u{2024}git", "%E2%80%A4git", 404),
        ("\u{200D}\u{FF0E}git", "%E2%80%8D%EF%BC%8Egit", 404),
        ("GIT\u{200B}~1", "GIT%E2%80%8B~1", 404),
        ("a.\u{200B}", "a.%E2%80%8B", 404),
        ("\u{200D}", "%E2%80%8D", 404),
        ("a\u{200D}.txt", "a%E2%80%8D.txt", 200),
        ("\u{2764}\u{FE0F}.txt", "%E2%9D%A4%EF%B8%8F.txt", 200),
        ("wait\u{2026}.txt", "wait%E2%80%A6.txt", 200),
    ] {
        std::fs::write(root.path().join(name), b"x").unwrap();
        let reply = dir.serve(at(head("").view(), NOW), RawPath::new(encoded), text());
        assert_eq!(reply.response().status(), expected, "{encoded}");
    }
    std::fs::create_dir(root.path().join("\u{200C}.dir")).unwrap();
    std::fs::write(root.path().join("\u{200C}.dir/item"), b"x").unwrap();
    let path = RawPath::new("%E2%80%8C.dir/item");
    let reply = dir.serve(at(head("").view(), NOW), path, text());
    assert_eq!(reply.response().status(), 404);
}

#[cfg(all(feature = "files", unix))]
#[test]
fn web_contract_file_names_at_the_filesystem_limit() {
    let root = straumr_test_base::Scratch::new("file-name");
    // Probe a single component relative to the directory, as Directory does.
    // A full path could run into a different limit first.
    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;
    let parent = std::fs::File::open(root.path()).unwrap();
    let fits = |length| {
        let name = "x".repeat(length);
        match openat(&parent, name.as_str(), OFlags::RDONLY, Mode::empty()) {
            Err(Errno::NOENT) => true,
            Err(Errno::NAMETOOLONG) => false,
            other => panic!("unexpected lookup for {length} bytes: {other:?}"),
        }
    };
    let (mut low, mut high) = (0, 1);
    while fits(high) {
        low = high;
        high *= 2;
    }
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    let name = "x".repeat(low);
    let sibling = format!("{name}.gz");
    let too_long = openat(&parent, sibling.as_str(), OFlags::RDONLY, Mode::empty()).unwrap_err();
    assert_eq!(too_long, Errno::NAMETOOLONG);
    let path = root.path().join(&name);
    std::fs::write(&path, b"file").unwrap();
    let error = files::Directory::open(&path).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory);
    assert!(!error.to_string().contains(&name));

    let dir = files::Directory::open(root.path()).unwrap();
    for (offer, expected) in [("gzip", 200), ("gzip, identity;q=0", 406)] {
        let h = head(&format!("Accept-Encoding: {offer}\r\n"));
        let reply = dir.serve(at(h.view(), NOW), RawPath::new(&name), text());
        assert_eq!(
            reply.response().status(),
            expected,
            "{:?}",
            reply.outcome().failure()
        );
    }
}

#[test]
fn representation_selection_ignores_storage_order() {
    use files::{Asset, Embedded};
    use straumr_http_core::{ContentCoding::*, StrongTag};
    let mut assets = [
        Asset {
            data: b"plain",
            encoding: Identity,
            etag: StrongTag::parse(br#""p""#).unwrap(),
        },
        Asset {
            data: b"br",
            encoding: Br,
            etag: StrongTag::parse(br#""b""#).unwrap(),
        },
        Asset {
            data: b"gzip",
            encoding: Gzip,
            etag: StrongTag::parse(br#""g""#).unwrap(),
        },
        Asset {
            data: b"zstd",
            encoding: Zstd,
            etag: StrongTag::parse(br#""z""#).unwrap(),
        },
    ];
    for _ in 0..assets.len() {
        assets.rotate_left(1);
        let files = Embedded::new(
            straumr_server::web::MediaType::new("text/plain").unwrap(),
            assets.clone(),
        )
        .unwrap();
        for (offers, bytes, tag) in [
            ("", "plain", "p"),
            ("*", "zstd", "z"),
            ("gzip, br;q=0.1", "gzip", "g"),
            ("br, gzip;q=0.1", "br", "b"),
        ] {
            let request = head(&format!("Accept-Encoding: {offers}\r\n"));
            let reply = files.serve(at(request.view(), NOW));
            assert_eq!(reply.body_bytes(), Some(bytes.as_bytes()));
            assert_eq!(
                reply.response().header_value("etag"),
                Some(format!("\"{tag}\"").as_bytes())
            );
        }
    }
}
