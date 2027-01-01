use super::*;

/// Pieces of a body, with a wait before each one and before the end, but for those that are
/// `ready` right behind the one before.
struct Pieces {
    parts: VecDeque<io::Result<Vec<u8>>>,
    ready: u8,
    waited: bool,
}
impl Pieces {
    fn of(parts: impl IntoIterator<Item = io::Result<Vec<u8>>>, ready: u8) -> Self {
        Self {
            parts: parts.into_iter().collect(),
            ready,
            waited: false,
        }
    }
}
impl Stream for Pieces {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ready & 1 == 0 && !self.waited {
            self.waited = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.waited = false;
        self.ready = self.ready.rotate_right(1);
        Poll::Ready(self.parts.pop_front())
    }
}

/// The application reads up to `most` bytes.
async fn take(body: &mut Body, most: usize, own: &Own) -> io::Result<()> {
    let mut buf = vec![0; 2048];
    let mut left = most;
    while left > 0 {
        straumr_fuzz_engine::turn();
        let size = left.min(buf.len());
        let read = body.read(&mut buf[..size]).await;
        let at = own.delivered.load(Ordering::Relaxed);
        let mut log = locked(&own.log);
        let entry = &mut log[own.number.0];
        entry.read_at = at;
        match read {
            Ok(0) => {
                entry.ended = true;
                return Ok(());
            }
            Ok(n) => {
                entry.read.extend_from_slice(&buf[..n]);
                left -= n;
            }
            Err(error) => {
                entry.failed = true;
                return Err(error);
            }
        }
    }
    Ok(())
}

/// The place of a request in the log.
struct Own {
    log: Log,
    delivered: Arc<AtomicUsize>,
    number: RequestNumber,
    ready: u8,
}
impl Own {
    fn intend(&self, change: impl FnOnce(&mut Entry)) {
        change(&mut locked(&self.log)[self.number.0]);
    }
}

pub(super) fn long() -> Vec<u8> {
    (0..LONG)
        .map(|i| u8::try_from(i % 251).expect("a byte"))
        .collect()
}

pub(super) const UPGRADE: u8 = b'h';

/// What the handler does with a request is in the first letter of its path.
async fn handle(req: Request, own: Own) -> io::Result<Reply> {
    let ok = || Response::new(FinalStatus::OK);
    let letter = locked(&own.log)[own.number.0].letter;
    let clock = Arc::clone(req.info().clocks.clock());
    let protocol = upgrade(&req);
    let mut body = req.body();
    if matches!(letter, b'a' | b'd' | b'e' | b'f' | b'j' | b'l' | b'm') {
        take(&mut body, usize::MAX, &own).await?;
    }
    Ok(match letter {
        b'a' => {
            let read = locked(&own.log)[own.number.0].read.clone();
            ok().body(read).into()
        }
        b'b' => ok().body("early").into(),
        b'c' => {
            take(&mut body, 5, &own).await?;
            drop(body);
            let read = locked(&own.log)[own.number.0].read.clone();
            ok().body(read).into()
        }
        b'd' => {
            own.intend(|entry| {
                entry.body = b"onetwothree".to_vec();
                entry.trailers = true;
            });
            let parts = ["one", "two", "three"].map(|part| Ok(part.as_bytes().to_vec()));
            Reply::chunks(FinalStatus::OK, None, Pieces::of(parts, own.ready))
                .trailers(async { Ok(Trailers::new().field("x-t", "1")) })
        }
        b'e' => {
            let long = long();
            own.intend(|entry| entry.body.clone_from(&long));
            let parts: Vec<_> = long.chunks(9000).map(|part| Ok(part.to_vec())).collect();
            Reply::chunks(
                FinalStatus::OK,
                Some(LONG as u64),
                Pieces::of(parts, own.ready),
            )
        }
        b'f' => {
            let end = clock.now() + SECOND;
            clock.sleep_until(end).await;
            ok().body("slept").into()
        }
        b'g' => ok().body("last").close().into(),
        UPGRADE => {
            // Also where nobody has offered it, which the server has to refuse.
            let head = Response::switching_protocols(protocol.as_deref().unwrap_or("y"));
            own.intend(|entry| entry.protocol = protocol);
            Reply::upgrade(head, own.number)
        }
        b'i' => FinalStatus::NO_CONTENT.into(),
        // In the middle, and where the end should be.
        b'j' | b'l' => {
            own.intend(|entry| {
                entry.body = b"half".to_vec();
                entry.fails = true;
            });
            let parts = [Ok(b"half".to_vec()), Err(io::Error::other("the source"))];
            let length = (letter == b'l').then_some(4);
            Reply::chunks(FinalStatus::OK, length, Pieces::of(parts, own.ready))
        }
        b'k' => {
            own.intend(|entry| entry.echo = true);
            Reply::stream(FinalStatus::OK, None, body)
        }
        _ => ok().body("hello").into(),
    })
}

/// The first protocol that a 101 can name.
fn upgrade(req: &Request) -> Option<String> {
    let head = req.http1()?;
    if !head.is_upgrade() {
        return None;
    }
    let mut offered = head.upgrade_protocols();
    let protocol = offered.find(|name| is_protocol(name))?;
    Some(String::from_utf8(protocol.to_vec()).expect("a token"))
}

pub(super) fn app(log: &Log, delivered: &Arc<AtomicUsize>, stop: &StopSource, ready: u8) -> App {
    let mut app = App::default();
    let (records, seen, token) = (Arc::clone(log), Arc::clone(delivered), stop.token());
    app.routes.layer(move |mut req: Request, next| {
        let head = req.head();
        let connect = head.method_str() == "CONNECT";
        let entry = Entry {
            authority: head.host().map(str::to_owned),
            method: head.method_str().to_owned(),
            target: head.target().to_owned(),
            fields: head
                .headers()
                .map(|(name, value)| (name.to_owned(), value.to_vec()))
                .collect(),
            at: seen.load(Ordering::Relaxed),
            stopped: token.stopping(),
            letter: if connect {
                UPGRADE
            } else {
                head.path().as_bytes().get(1).copied().unwrap_or(0)
            },
            ..Entry::default()
        };
        let log = Arc::clone(&records);
        let number = {
            let mut log = locked(&log);
            log.push(entry);
            RequestNumber(log.len() - 1)
        };
        let _none = req.values.insert(number);
        async move {
            let reply = if connect {
                drop(req);
                Reply::upgrade(Response::tunnel(), number)
            } else {
                next.run(req).await
            };
            let mut log = locked(&log);
            let entry = &mut log[number.0];
            entry.status = reply.response().status().as_u16();
            if let Some(body) = reply.body_bytes() {
                // Of the handler, or in the place of what it has made.
                entry.body = body.to_vec();
                (entry.trailers, entry.fails, entry.echo) = (false, false, false);
            }
            reply.header("x-n", number.0.to_string())
        }
    });
    for method in [Method::GET, Method::POST] {
        for path in ["/", "/*rest"] {
            let (log, delivered) = (Arc::clone(log), Arc::clone(delivered));
            let _route = app.routes.add(
                method.clone(),
                path,
                BodyLimit(MAX_BODY),
                straumr_server::web::Handler::future(move |req| {
                    let own = Own {
                        log: Arc::clone(&log),
                        delivered: Arc::clone(&delivered),
                        number: *req.values.get().expect("the layer has numbered it"),
                        ready,
                    };
                    handle(req, own)
                }),
            );
        }
    }
    app
}
