//! The same input delivered whole, at a selected cut and in small pieces.
//! The first two bytes choose the cut. The rest is interpreted independently
//! as SFTP packets and an extension payload.
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_sftp::{
    AttrPatch, Extension, Extensions, LimitNegotiation, Limits, Offset, ReadLength, RemotePath,
    StatVfs, Status, Violation,
    proto::{DecodeError, Decoder, Message},
    session::{Answer, Session, SessionError, SessionLimit, calls},
};

fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = u32::try_from(1 + body.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.push(tag);
    packet.extend(body);
    packet
}

fn reply(tag: u8, id: straumr_sftp::RequestId, body: &[u8]) -> Vec<u8> {
    frame(tag, &[id.get().to_be_bytes().as_slice(), body].concat())
}

fn version() -> Vec<u8> {
    let mut body = 3_u32.to_be_bytes().to_vec();
    for ext in [Extension::LIMITS, Extension::STATVFS] {
        for field in [ext.name.as_bytes(), ext.version] {
            body.extend(u32::try_from(field.len()).unwrap().to_be_bytes());
            body.extend(field);
        }
    }
    frame(2, &body)
}

// The diagnostic preview of a banner includes only the bytes already in hand.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Banner,
    ReplyBudget(usize),
    Protocol(Violation),
}

fn violated(violation: Violation) -> End {
    match violation {
        Violation::NotSftp(_) => End::Banner,
        other => End::Protocol(other),
    }
}

fn end(error: SessionError) -> End {
    match error {
        SessionError::Protocol { violation, .. } => violated(violation),
        SessionError::Limit(SessionLimit::ReplyBytes(limit)) => End::ReplyBudget(limit),
        other => panic!("unexpected receive error {other:?}"),
    }
}

fn packets<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> (Vec<Message>, Option<End>) {
    let mut decoder = Decoder::default();
    let mut messages = Vec::new();
    for mut piece in pieces {
        while !piece.is_empty() {
            straumr_fuzz_engine::turn();
            match decoder.next_message(&mut piece) {
                Ok(Some(message)) => messages.push(message),
                Ok(None) => assert!(piece.is_empty()),
                Err(DecodeError::Violation(violation)) => {
                    assert_eq!(decoder.next_message(&mut &[][..]), Err(DecodeError::Failed));
                    return (messages, Some(violated(violation)));
                }
                Err(DecodeError::Failed) => panic!("a decoder that never failed says it did"),
            }
        }
    }
    (messages, None)
}

#[derive(Debug, PartialEq, Eq)]
struct Received {
    /// Whether the version has come.
    begun: bool,
    limits: Option<LimitNegotiation>,
    extensions: Extensions,
    replies: Vec<Option<Result<Answer, Status>>>,
    error: Option<End>,
}

fn receive<'a>(opening: bool, mut pieces: impl Iterator<Item = &'a [u8]>) -> Received {
    let mut session = Session::new();
    session.take_output();
    let mut tickets = Vec::new();
    if !opening {
        session.receive(&version()).unwrap();
        // The session asks for the limits by itself, with the first number.
        session.take_output();
        session
            .receive(&reply(201, straumr_sftp::RequestId::new(0), &[0; 32]))
            .unwrap();
        let path = RemotePath::new("p").unwrap();
        let file = session
            .request(calls::open_read(&path, &AttrPatch::default()))
            .unwrap();
        let dir = session.request(calls::open_dir(&path)).unwrap();
        session.take_output();
        for id in [1, 2] {
            session
                .receive(&reply(
                    102,
                    straumr_sftp::RequestId::new(id),
                    b"\0\0\0\x01h",
                ))
                .unwrap();
        }
        let file = session.take_reply(file).unwrap().unwrap().unwrap();
        let dir = session.take_reply(dir).unwrap().unwrap().unwrap();
        for call in [
            calls::read(&file, Offset::new(0), ReadLength::new(64)).erase(),
            calls::read_dir(&dir).erase(),
            calls::stat(&path).erase(),
            calls::real_path(&path).erase(),
            calls::read_link(&path).erase(),
            calls::limits().erase(),
            calls::stat_vfs(&path).erase(),
        ] {
            tickets.push(session.request(call).unwrap());
        }
        session.take_output();
    }
    let error = pieces
        .try_for_each(|bytes| session.receive(bytes))
        .err()
        .map(end);
    assert_eq!(session.is_usable(), error.is_none());
    let replies = tickets
        .into_iter()
        .map(|ticket| {
            let answer = session.take_reply(ticket).unwrap();
            assert!(session.take_reply(ticket).unwrap().is_none());
            answer
        })
        .collect();
    Received {
        begun: session.has_version(),
        limits: session.limit_negotiation().cloned(),
        extensions: session.extensions().clone(),
        replies,
        error,
    }
}

fn payload(data: &[u8], marks: &mut Marks) {
    let limits = Limits::decode(data);
    let stat = StatVfs::decode(data);
    assert_eq!(limits.is_ok(), data.len() == 32);
    assert_eq!(stat.is_ok(), data.len() == 88);
    if let Ok(v) = limits {
        let fields = [
            v.packet.map(straumr_sftp::PacketLimit::get),
            v.read.map(straumr_sftp::ReadLimit::get),
            v.write.map(straumr_sftp::WriteLimit::get),
            v.handles.map(straumr_sftp::HandleLimit::get),
        ];
        for (value, bytes) in fields
            .into_iter()
            .zip(data.as_chunks::<8>().0.iter().copied())
        {
            assert_eq!(
                value.map_or(0, std::num::NonZeroU64::get).to_be_bytes(),
                bytes
            );
        }
        marks.reached("payload");
    }
    if let Ok(v) = stat {
        let fields = [
            v.block_size.get(),
            v.fragment_size.get(),
            v.blocks.get(),
            v.blocks_free.get(),
            v.blocks_available.get(),
            v.files.get(),
            v.files_free.get(),
            v.files_available.get(),
            v.filesystem_id.get(),
            v.flags.get(),
            v.max_name_length.get(),
        ];
        for (value, bytes) in fields
            .into_iter()
            .zip(data.as_chunks::<8>().0.iter().copied())
        {
            assert_eq!(value.to_be_bytes(), bytes);
        }
        marks.reached("payload");
    }
}

fn sftp(input: &[u8], marks: &mut Marks) {
    let Some((choice, data)) = input.split_first_chunk::<2>() else {
        return;
    };
    let cut = usize::from(u16::from_be_bytes(*choice)) % (data.len() + 1);
    let (a, b) = data.split_at(cut);
    let whole = std::iter::once(data);
    let split = [a, b].into_iter();
    let small = data.chunks(1 + cut % 13);
    let messages = packets(whole.clone());
    assert_eq!(messages, packets(split.clone()));
    assert_eq!(messages, packets(small.clone()));
    if !messages.0.is_empty() {
        marks.reached("packet");
    }
    let opening = data.get(4) == Some(&2);
    let session = receive(opening, whole.clone());
    assert_eq!(session, receive(opening, split.clone()));
    assert_eq!(session, receive(opening, small.clone()));
    if opening && session.begun {
        marks.reached("version");
    }
    if session.replies.iter().any(Option::is_some) {
        marks.reached("reply");
    }
    if session.error.is_some() {
        marks.reached("refusal");
    }
    payload(data, marks);
}

fn seeds() -> Vec<Seed> {
    let seed =
        |name: &str, body: &[u8], reaches| Seed::new(name, [&[0, 7], body].concat(), reaches);
    let replies = [
        reply(103, straumr_sftp::RequestId::new(3), b"\0\0\0\x01x"),
        reply(105, straumr_sftp::RequestId::new(5), &[0; 4]),
        reply(
            104,
            straumr_sftp::RequestId::new(4),
            b"\0\0\0\x01\0\0\0\x01x\0\0\0\0\0\0\0\0",
        ),
        reply(201, straumr_sftp::RequestId::new(8), &[0; 32]),
        reply(201, straumr_sftp::RequestId::new(9), &[0; 88]),
        reply(101, straumr_sftp::RequestId::new(6), &4_u32.to_be_bytes()),
    ]
    .concat();
    vec![
        seed("advertisement", &version(), &["packet", "version"]),
        seed("out of order", &replies, &["packet", "reply"]),
        seed("partial", &replies[..8], &[]),
        seed("limits", &[0; 32], &["payload", "refusal"]),
        seed("filesystem", &[0; 88], &["payload", "refusal"]),
    ]
}

pub const TARGETS: &[Target] = &[Target {
    name: "sftp",
    run: sftp,
    seeds,
    words: &[
        b"\0\0\0\x05",
        b"\0\0\0\x01",
        b"limits@openssh.com",
        b"statvfs@openssh.com",
    ],
    mutate: None,
}];
