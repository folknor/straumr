//! Handlers with typed arguments: what they are given, and who answers if there is no
//! such thing.
#![cfg(all(
    feature = "extract",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
use crate::support;
use futures_lite::future::{block_on, yield_now};
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeOwned, IgnoredAny, SeqAccess, Unexpected, Visitor},
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use straumr_server::{
    BodyError, BodyLimit, ContentError, FinalStatus, Format, Method, OwnedRequestHead, Peer,
    web::{
        App, Body, Concurrency, Config, ContextInfo, NoValue, Reply, Request, Routes, extract::*,
        multipart::Multipart,
    },
};

const LIMIT: BodyLimit = BodyLimit(64);

fn request(method: Method, path: &str, kind: &str, body: impl Into<Vec<u8>>) -> Request {
    let request = Request::build(method, path).header("host", "a");
    request
        .header("content-type", kind)
        .body(body.into())
        .unwrap()
}
fn get(path: &str) -> Request {
    let request = Request::build(Method::GET, path).header("host", "a");
    request.body("").unwrap()
}
fn text(reply: &Reply) -> &str {
    std::str::from_utf8(reply.body_bytes().unwrap()).unwrap()
}

/// What `T` is made of the captures of `pattern`, in an app of its own and through both kinds
/// of handlers.
fn path<T: DeserializeOwned + fmt::Debug + Send + 'static>(
    pattern: &str,
    path: &str,
) -> Result<String, PathError> {
    let show = |made: Result<Path<T>, PathError>| match made {
        Ok(Path(value)) => {
            Reply::from(FinalStatus::OK).with_value(Ok::<_, PathError>(format!("{value:?}")))
        }
        Err(error) => Reply::from(error).with_value(Err::<String, _>(error)),
    };
    let mut app = App::default();
    let sync = Method::POST;
    app.routes.add(
        Method::GET,
        pattern,
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            move |made: Result<Path<T>, PathError>| async move { show(made) },
        )),
    );
    app.routes.add(
        sync.clone(),
        pattern,
        LIMIT,
        straumr_server::web::Handler::blocking(typed_blocking(&(), show)),
    );
    let replies = [Method::GET, sync].map(|method| {
        let reply = app.call_blocking(request(method, path, "a/b", ""));
        let made = reply.value::<Result<String, PathError>>().unwrap().clone();
        let status = match made {
            Ok(_) => 200,
            Err(PathError::Content(_)) => 400,
            Err(_) => 500,
        };
        assert_eq!(reply.response().status(), status, "{pattern} {path}");
        made
    });
    assert_eq!(replies[0], replies[1]);
    let [made, _] = replies;
    made
}
fn content<T>(made: &Result<T, PathError>) -> bool {
    matches!(made, Err(PathError::Content(error))
        if error.format() == Format::Path && !error.is_malformed())
}
fn route<T>(made: &Result<T, PathError>) -> bool {
    matches!(made, Err(PathError::Route(_)))
}

#[derive(Debug, Deserialize)]
#[expect(dead_code, reason = "shown by Debug")]
struct Id(u64);
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(dead_code, reason = "no path makes a Mixed")]
enum Kind {
    Red,
    Mixed(u32),
}
#[derive(Debug, Deserialize)]
#[expect(dead_code, reason = "shown by Debug")]
struct Fields {
    number: u32,
    tenant: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "shown by Debug")]
struct Strict {
    number: u32,
}
#[derive(Debug, Deserialize)]
#[expect(dead_code, reason = "shown by Debug")]
struct Flat {
    tenant: String,
    #[serde(flatten)]
    rest: BTreeMap<String, String>,
}
#[derive(Debug, Deserialize)]
#[serde(untagged)]
#[expect(dead_code, reason = "shown by Debug")]
enum Target {
    Named { number: String },
    Raw(String),
}
/// A check over more than one capture.
#[derive(Debug, Deserialize)]
#[serde(try_from = "(u32, u32)")]
#[expect(dead_code, reason = "shown by Debug")]
struct Range(u32, u32);
impl TryFrom<(u32, u32)> for Range {
    type Error = &'static str;
    fn try_from((from, to): (u32, u32)) -> Result<Self, &'static str> {
        if from <= to {
            Ok(Self(from, to))
        } else {
            Err("not in order")
        }
    }
}
/// It names a reason that is about the captures for one of its own.
#[derive(Debug)]
struct Pair;
impl<'de> Deserialize<'de> for Pair {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let (code, _) = <(String, String)>::deserialize(from)?;
        if code.len() != 2 {
            return Err(de::Error::invalid_length(code.len(), &"two letters"));
        }
        Ok(Self)
    }
}
/// It takes a string, and names any reason to refuse one.
#[derive(Debug)]
struct Named;
impl<'de> Deserialize<'de> for Named {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Text;
        impl Visitor<'_> for Text {
            type Value = Named;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a name")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Named, E> {
                match text {
                    "type" => Err(E::invalid_type(Unexpected::Str(text), &self)),
                    "value" => Err(E::invalid_value(Unexpected::Str(text), &self)),
                    "length" => Err(E::invalid_length(text.len(), &self)),
                    "field" => Err(E::missing_field("name")),
                    _ => Ok(Named),
                }
            }
        }
        from.deserialize_str(Text)
    }
}
/// The first of a list, whatever comes behind it.
#[derive(Debug)]
struct First;
impl<'de> Deserialize<'de> for First {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> Visitor<'de> for List {
            type Value = First;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<First, A::Error> {
                list.next_element::<String>()?;
                Ok(First)
            }
        }
        from.deserialize_seq(List)
    }
}

#[test]
fn a_path_is_what_the_handler_says() {
    const ONE: &str = "/:number";
    const TWO: &str = "/:tenant/:number";
    let big = i128::MAX.to_string();
    for (made, shown) in [
        (path::<String>(ONE, "/a%20b+c"), r#""a b+c""#),
        // Once, and not what comes out of that again.
        (path::<String>(ONE, "/a%252Fb%2Fc"), r#""a%2Fb/c""#),
        (path::<u8>(ONE, "/%37"), "7"),
        (path::<i64>(ONE, "/-7"), "-7"),
        (path::<i128>(ONE, &format!("/{big}")), &*big),
        (path::<f64>(ONE, "/0.5"), "0.5"),
        (path::<bool>(ONE, "/true"), "true"),
        (path::<char>(ONE, "/%C3%A5"), "'\u{e5}'"),
        (path::<Ipv4Addr>(ONE, "/10.0.0.1"), "10.0.0.1"),
        (path::<Id>(ONE, "/7"), "Id(7)"),
        (path::<Kind>(ONE, "/red"), "Red"),
        (path::<Named>(ONE, "/x"), "Named"),
        (path::<Option<u8>>(ONE, "/7"), "Some(7)"),
        (path::<(u8,)>(ONE, "/7"), "(7,)"),
        (
            path::<Fields>(ONE, "/7"),
            "Fields { number: 7, tenant: None }",
        ),
        (path::<Target>(ONE, "/7"), r#"Raw("7")"#),
        // The same type under a prefix with a capture.
        (path::<Target>(TWO, "/a/7"), r#"Named { number: "7" }"#),
        (path::<(String, Id)>(TWO, "/a/7"), r#"("a", Id(7))"#),
        (path::<Vec<String>>(TWO, "/z/7"), r#"["z", "7"]"#),
        (
            path::<Fields>(TWO, "/a/7"),
            r#"Fields { number: 7, tenant: Some("a") }"#,
        ),
        (
            path::<Flat>(TWO, "/a/7"),
            r#"Flat { tenant: "a", rest: {"number": "7"} }"#,
        ),
        (
            path::<BTreeMap<String, String>>(TWO, "/a/7"),
            r#"{"number": "7", "tenant": "a"}"#,
        ),
        (path::<Range>(TWO, "/1/7"), "Range(1, 7)"),
        (path::<IgnoredAny>(TWO, "/1/7"), "IgnoredAny"),
        (path::<()>("/", "/"), "()"),
        (path::<Option<u8>>("/", "/"), "None"),
        (
            path::<String>("/files/*rest", "/files/a/b%2Fc"),
            r#""a/b/c""#,
        ),
    ] {
        assert_eq!(made.as_deref(), Ok(shown));
    }
}

/// A client can get no 500 out of it, and is not blamed for the route.
#[test]
fn a_path_that_does_not_fit_says_whose_fault_that_is() {
    const ONE: &str = "/:number";
    const TWO: &str = "/:tenant/:number";
    for made in [
        path::<u8>(ONE, "/256"),
        path::<u8>(ONE, "/abc"),
        path::<Id>(ONE, "/abc"),
        path::<Option<u8>>(ONE, "/abc"),
        path::<char>(ONE, "/ab"),
        path::<Ipv4Addr>(ONE, "/10.0.0"),
        path::<Kind>(ONE, "/blue"),
        // It is there, but for more than a name.
        path::<Kind>(ONE, "/mixed"),
        path::<(Kind, u8)>(TWO, "/mixed/1"),
        path::<Pair>(TWO, "/a/7"),
        path::<Named>(ONE, "/type"),
        path::<Named>(ONE, "/value"),
        path::<Named>(ONE, "/length"),
        path::<Named>(ONE, "/field"),
        path::<Fields>(ONE, "/abc"),
        path::<(String, u8)>(TWO, "/a/b"),
        path::<(String, Named)>(TWO, "/a/length"),
        path::<BTreeMap<String, u8>>(TWO, "/1/b"),
        path::<BTreeMap<String, Named>>(TWO, "/1/field"),
        path::<Range>(TWO, "/7/1"),
    ] {
        assert!(content(&made), "{made:?}");
    }
    for made in [
        path::<u8>(TWO, "/1/2"),
        path::<u8>("/", "/"),
        path::<()>(ONE, "/1"),
        path::<(u8,)>(TWO, "/1/2"),
        path::<(u8, u8, u8)>(TWO, "/1/2"),
        path::<((u8, u8),)>(ONE, "/1"),
        path::<[u8; 2]>(ONE, "/1"),
        path::<First>(TWO, "/1/2"),
        path::<Vec<Vec<u8>>>(ONE, "/1"),
        path::<HashMap<u32, String>>(ONE, "/1"),
        path::<Strict>(TWO, "/1/2"),
        path::<Fields>("/:other", "/1"),
        path::<(Fields, u8)>(TWO, "/1/2"),
    ] {
        assert!(route(&made), "{made:?}");
    }
    // Before anybody looks at the route.
    for target in ["/%FF/1", "/1/%C3"] {
        for made in [
            path::<(u8, u8)>(TWO, target),
            path::<Strict>(TWO, target),
            path::<String>(TWO, target),
        ] {
            let Err(PathError::Content(error)) = made else {
                panic!("{target} {made:?}");
            };
            assert!(error.is_malformed());
        }
    }
    let Err(error) = path::<Fields>("/:other", "/1") else {
        panic!("no such capture");
    };
    assert!(error.to_string().contains("Fields"));
    let PathError::Route(name) = error else {
        panic!("{error:?}");
    };
    assert_eq!(name.as_str(), std::any::type_name::<Fields>());
    assert_eq!(
        format!("{name} {name:?}"),
        format!("{0} {0}", name.as_str())
    );
    let reply = Reply::from(error);
    let kept = reply.outcome().failure().unwrap().get_ref().unwrap();
    assert_eq!(kept.downcast_ref(), Some(&error));
}

/// Those of a prefix come first, whatever their names.
#[test]
fn captures_keep_the_order_of_the_path() {
    let mut inner = Routes::default();
    inner.add(
        Method::GET,
        "/:a/:m",
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            |Path(all): Path<(String, u8, u8)>| async move { Json(all) },
        )),
    );
    let mut app = App::default();
    app.routes.mount("/:z", inner);
    let reply = app.call_blocking(get("/acme/23/4"));
    assert_eq!(text(&reply), r#"["acme",23,4]"#);
}

/// An argument that waits, and one that must not be made after another has failed.
struct Slow(u8);
impl<S: AsRef<AtomicUsize> + Sync> FromRequestParts<S> for Slow {
    type Rejection = FinalStatus;
    async fn from_request_parts(parts: &mut Parts<'_>, state: &S) -> Result<Self, FinalStatus> {
        yield_now().await;
        state.as_ref().fetch_add(1, Ordering::Relaxed);
        parts.values.insert("attached");
        match parts.head.view().header("x-slow") {
            Some([digit @ b'0'..=b'9']) => Ok(Self(digit - b'0')),
            Some(_) => Err(FinalStatus::CONFLICT),
            None => Err(FinalStatus::UNAUTHORIZED),
        }
    }
}
#[derive(Clone)]
struct Shared(Arc<AtomicUsize>);
impl AsRef<AtomicUsize> for Shared {
    fn as_ref(&self) -> &AtomicUsize {
        &self.0
    }
}

/// From left to right, and the first failure is the answer.
#[test]
fn arguments_are_made_in_order_until_one_fails() {
    let ran = Arc::new(AtomicUsize::new(0));
    let mut app = App::default();
    {
        // The state need not outlive this.
        let state = Shared(Arc::clone(&ran));
        app.routes.add(
            Method::POST,
            "/:n",
            LIMIT,
            straumr_server::web::Handler::future(typed(
                &state,
                |Path(n): Path<u8>,
                 slow: Slow,
                 Extension(attached): Extension<&'static str>,
                 State(shared): State<Shared>,
                 Json(more): Json<u8>| async move {
                    yield_now().await;
                    assert_eq!(attached, "attached");
                    Json(
                        n + slow.0 + more + u8::try_from(shared.0.load(Ordering::Relaxed)).unwrap(),
                    )
                },
            )),
        );
        app.routes.add(
            Method::PUT,
            "/:n",
            LIMIT,
            straumr_server::web::Handler::blocking(typed_blocking(
                &state,
                |Path(n): Path<u8>, slow: Slow, Json(more): Json<u8>| Json(n + slow.0 + more + 1),
            )),
        );
    }
    for method in [Method::POST, Method::PUT] {
        let ask = |path: &str, slow: Option<&str>, kind: &str, body: &str| {
            let mut request = Request::build(method.clone(), path).header("host", "a");
            if let Some(slow) = slow {
                request = request.header("x-slow", slow);
            }
            let request = request.header("content-type", kind).body(body).unwrap();
            ran.store(0, Ordering::Relaxed);
            let reply = app.call_blocking(request);
            (
                reply.response().status().as_u16(),
                ran.load(Ordering::Relaxed),
                text(&reply).to_owned(),
            )
        };
        const JSON: &str = "application/json";
        assert_eq!(ask("/1", Some("2"), JSON, "3"), (200, 1, "7".into()));
        assert_eq!(ask("/x", None, "", "x"), (400, 0, String::new()));
        // Whoever is not let in finds out nothing of the content.
        assert_eq!(ask("/1", None, "", "x").0, 401);
        assert_eq!(ask("/1", Some("x"), JSON, "x").0, 409);
        assert_eq!(ask("/1", Some("2"), "", "3").0, 415);
        assert_eq!(ask("/1", Some("2"), JSON, "x").0, 400);
    }
}

#[test]
fn parts_and_whole_requests_are_arguments() {
    let mut app = App::default();
    let info = |peer: Peer, info: ContextInfo, head: OwnedRequestHead| async move {
        let Peer::Tcp(peer) = peer else {
            return Err(FinalStatus::FORBIDDEN);
        };
        Ok(Json((
            peer.port(),
            info.connection.id.map(straumr_server::ConnectionId::get),
            head.view().path().to_owned(),
        )))
    };
    app.routes.add(
        Method::GET,
        "/info",
        LIMIT,
        straumr_server::web::Handler::future(typed(&(), info)),
    );
    app.routes.add(
        Method::GET,
        "/none",
        LIMIT,
        straumr_server::web::Handler::future(typed(&(), || async { FinalStatus::NO_CONTENT })),
    );
    app.routes.add(
        Method::GET,
        "/sync-none",
        LIMIT,
        straumr_server::web::Handler::blocking(typed_blocking(&(), || FinalStatus::NO_CONTENT)),
    );
    app.routes.add(
        Method::GET,
        "/query",
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            |Query(q): Query<HashMap<String, u8>>| async move { Json(q["a"]) },
        )),
    );
    app.routes.add(
        Method::POST,
        "/body",
        LIMIT,
        straumr_server::web::Handler::future(typed(&(), |body: Body| async move {
            let data = body.collect(LIMIT).await?;
            Ok::<_, BodyError>(Json(data.len()))
        })),
    );
    app.routes.add(
        Method::POST,
        "/all/:n",
        LIMIT,
        straumr_server::web::Handler::blocking(typed_blocking(
            &(),
            |Path(n): Path<u8>, mut req: Request| {
                // What is made of it before takes nothing away.
                assert_eq!(req.param("n").unwrap().as_str(), n.to_string());
                req.form_blocking::<HashMap<String, u8>>(LIMIT).map(Json)
            },
        )),
    );
    app.routes.add(
        Method::POST,
        "/form",
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            |Form(form): Form<HashMap<String, u8>>| async move { Json(form) },
        )),
    );
    app.routes.add(
        Method::POST,
        "/multipart",
        BodyLimit(200),
        straumr_server::web::Handler::future(typed(&(), |mut form: Multipart| async move {
            let part = form.next().await?.unwrap();
            Ok::<_, BodyError>(Json(part.text(LIMIT).await?))
        })),
    );
    app.routes.add(
        Method::GET,
        "/value",
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            |Extension(n): Extension<u8>| async move { Json(n) },
        )),
    );
    // A layer can make one as well.
    app.routes
        .add(
            Method::GET,
            "/layer/:n",
            LIMIT,
            straumr_server::web::Handler::future(typed(
                &(),
                |Extension(n): Extension<u8>| async move { Json(n) },
            )),
        )
        .layer(|mut req, next| async move {
            let Path(n) = Path::<u8>::from_request_parts(&mut req.parts(), &()).await?;
            req.values.insert(n);
            Ok::<_, PathError>(next.run(req).await)
        });

    let from_tcp = Request::build(Method::GET, "/info")
        .header("host", "a")
        .info(straumr_server::web::ContextInfo {
            connection: straumr_server::ConnectionInfo {
                peer: Peer::Tcp(SocketAddr::from(([127, 0, 0, 1], 9))),
                ..Default::default()
            },
            ..Default::default()
        })
        .body("")
        .unwrap();
    assert_eq!(text(&app.call_blocking(from_tcp)), r#"[9,null,"/info"]"#);
    let form = "application/x-www-form-urlencoded";
    let multipart = "--b\r\nContent-Disposition: form-data; name=a\r\n\r\nhi\r\n--b--";
    for (request, status, body) in [
        (get("/info"), 403, ""),
        (get("/none"), 204, ""),
        (get("/sync-none"), 204, ""),
        (get("/query?a=7"), 200, "7"),
        (get("/query?a=x"), 400, ""),
        (request(Method::POST, "/body", "a/b", "four"), 200, "4"),
        (
            request(Method::POST, "/all/7", form, "a=1"),
            200,
            r#"{"a":1}"#,
        ),
        (
            request(Method::POST, "/form", form, "a=1"),
            200,
            r#"{"a":1}"#,
        ),
        (request(Method::POST, "/form", form, "a=x"), 400, ""),
        (request(Method::POST, "/form", "a/b", "a=1"), 415, ""),
        (
            request(
                Method::POST,
                "/multipart",
                "multipart/form-data; boundary=b",
                multipart,
            ),
            200,
            r#""hi""#,
        ),
        (
            request(Method::POST, "/multipart", form, multipart),
            415,
            "",
        ),
        (get("/value"), 500, ""),
        (get("/layer/7"), 200, "7"),
        (get("/layer/x"), 400, ""),
    ] {
        let at = request.head().path().to_owned();
        let reply = app.call_blocking(request);
        assert_eq!(reply.response().status(), status, "{at}");
        if status == 200 {
            assert_eq!(text(&reply), body, "{at}");
        }
    }
    let reply = app.call_blocking(get("/value"));
    assert!(
        reply
            .outcome()
            .failure()
            .unwrap()
            .get_ref()
            .unwrap()
            .is::<NoValue>()
    );
}

/// All four kinds, with the handler's own answer to each.
#[test]
fn a_handler_can_take_the_failure_itself() {
    type Read = Result<Json<Vec<u8>>, BodyError>;
    fn name(read: Read) -> Reply {
        let name = match read {
            Ok(Json(list)) => return Json(list.len()).into(),
            Err(BodyError::UnsupportedType(_)) => "type",
            Err(BodyError::Receive(straumr_server::ReceiveError::TooLarge)) => "large",
            Err(BodyError::Content(error)) if error.is_malformed() => "malformed",
            Err(BodyError::Content(_)) => "other",
            Err(_) => "?",
        };
        Reply::json(FinalStatus::CONFLICT, &name).unwrap()
    }
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        LIMIT,
        straumr_server::web::Handler::future(typed(&(), |read: Read| async move { name(read) })),
    );
    app.routes.add(
        Method::PUT,
        "/",
        LIMIT,
        straumr_server::web::Handler::blocking(typed_blocking(&(), name)),
    );
    // The first failure goes to the handler and does not keep the body from being read.
    app.routes.add(
        Method::PATCH,
        "/",
        LIMIT,
        straumr_server::web::Handler::future(typed(
            &(),
            |claims: Result<Extension<u8>, NoValue>, read: Read| async move {
                assert!(claims.is_err());
                name(read)
            },
        )),
    );
    let long = format!("[{}1]", "1,".repeat(40));
    for method in ["POST", "PUT", "PATCH"] {
        for (kind, body, status, answer) in [
            ("application/json", "[1,2]", 200, "2"),
            ("text/plain", "[1,2]", 409, "\"type\""),
            ("application/json", "[1,2", 409, "\"malformed\""),
            ("application/json", "[1,\"2\"]", 409, "\"other\""),
            // Known only as it is read, since it comes in chunks.
            ("application/json", long.as_str(), 409, "\"large\""),
        ] {
            let wire = format!(
                "{method} / HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\n\
                 Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            );
            let out = block_on(app.exchange(wire.as_bytes(), Config::default())).unwrap();
            let out = String::from_utf8(out).unwrap();
            assert!(out.starts_with(&format!("HTTP/1.1 {status}")), "{out}");
            assert!(out.ends_with(&format!("\r\n\r\n{answer}")), "{out}");
        }
    }
    // Declared to be too long, it never gets that far.
    let reply = app.call_blocking(request(Method::POST, "/", "application/json", long));
    assert_eq!(reply.response().status(), 413);
    assert_eq!(text(&reply), "");
}

/// By the grammar for all of the text, and not by where the parser has stopped.
#[test]
fn json_that_is_none_differs_from_json_that_does_not_fit() {
    #[derive(Debug, Deserialize)]
    #[expect(dead_code, reason = "shown by Debug")]
    struct Fields {
        n: u32,
    }
    fn read<T: DeserializeOwned + fmt::Debug>(text: &[u8]) -> ContentError {
        let both = [false, true].map(|sync| {
            let mut req = request(Method::POST, "/", "application/json", text);
            let read = if sync {
                req.json_blocking::<T>(LIMIT)
            } else {
                block_on(req.json(LIMIT))
            };
            match read {
                Err(BodyError::Content(error)) => error,
                other => panic!("{}: {other:?}", String::from_utf8_lossy(text)),
            }
        });
        assert_eq!(both[0], both[1]);
        both[0]
    }
    assert_eq!(read::<Fields>(b"").position().unwrap().column, None);
    let place = |error: ContentError| {
        (
            error.line().unwrap(),
            error
                .position()
                .unwrap()
                .column
                .map_or(0, std::num::NonZeroUsize::get),
        )
    };

    for text in [
        "",
        "{",
        "01",
        "1.",
        "1e+",
        "[1,]",
        "{\"a\":0,}",
        r#""\q""#,
        r#""\u12xz""#,
        "\"\t\"",
        "true false",
        "\u{feff}1",
        "nul",
        "[1 2]",
        "{1:2}",
        "'a'",
        "NaN",
    ] {
        // One that stops at the first byte, and one that goes through all of it.
        for error in [
            read::<Fields>(text.as_bytes()),
            read::<Vec<Fields>>(text.as_bytes()),
        ] {
            assert!(error.is_malformed(), "{text}");
        }
        let any = serde_json_value(text);
        assert!(any.is_malformed(), "{text}");
    }
    fn serde_json_value(text: &str) -> ContentError {
        read::<HashMap<String, IgnoredAny>>(text.as_bytes())
    }
    let deep = "[".repeat(30) + &"]".repeat(30);
    for text in [
        "1",
        "[]",
        "{}",
        r#"{"n":"x"}"#,
        r#"{"n":-1}"#,
        r#"{"n":1e400}"#,
        r#"{"n":4294967296}"#,
        r#"{"n":"\ud800"}"#,
        r#"{"n":1,"n":2}"#,
        &deep,
    ] {
        assert!(!read::<Fields>(text.as_bytes()).is_malformed(), "{text}");
    }
    // The second mistake is the one that counts, and has the place.
    let error = read::<Fields>(b"{\"n\":\"x\",\n\"m\":]}");
    assert!(error.is_malformed());
    assert_eq!(place(error), (2, 5));
    assert_eq!(
        error.to_string(),
        "the content is not valid JSON, at line 2, column 5"
    );
    let error = read::<Fields>(b"{\n\"n\":\"x\"}");
    assert_eq!((error.is_malformed(), place(error).0), (false, 2));
    // Also in what nobody asked for.
    let error = read::<Fields>(b"{\"n\":1,\n\"m\":\"\xff\"}");
    assert_eq!((error.is_malformed(), place(error)), (true, (2, 6)));
}

/// The arguments of a synchronous handler may block, and wait for one that awaits.
#[test]
fn synchronous_arguments_are_made_where_the_handler_runs() {
    struct Thread(std::thread::ThreadId);
    impl FromRequestParts<()> for Thread {
        type Rejection = FinalStatus;
        async fn from_request_parts(_: &mut Parts<'_>, (): &()) -> Result<Self, FinalStatus> {
            Ok(Self(std::thread::current().id()))
        }
    }
    let handler = |thread: Thread, Json(n): Json<u8>| {
        assert_eq!(thread.0, std::thread::current().id());
        Json(n)
    };
    let few = Concurrency::new(1).queue(
        1,
        straumr_base::time::Timeout::After(Duration::from_secs(5)),
    );
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/blocking",
        LIMIT,
        straumr_server::web::Handler::blocking(typed_blocking(&(), handler)),
    );
    app.routes.add(
        Method::POST,
        "/sync",
        LIMIT,
        straumr_server::web::Handler::limited(&few, typed_blocking(&(), handler)),
    );
    let collected = typed_blocking(&(), handler);
    app.routes.add(
        Method::POST,
        "/collected",
        LIMIT,
        straumr_server::web::Handler::collected(&few, collected),
    );
    for path in ["/blocking", "/sync", "/collected"] {
        let post = || request(Method::POST, path, "application/json", "7");
        for reply in [app.call_blocking(post()), block_on(app.call(post()))] {
            assert_eq!(reply.response().status(), 200, "{path}");
            assert_eq!(text(&reply), "7", "{path}");
        }
    }
}

/// The bodies of both kinds of handlers over real connections, that of an argument that
/// awaits a body in a synchronous handler among them, and the rest of an upload that no
/// argument has asked for.
#[test]
fn typed_handlers_on_both_servers() {
    use std::io::{Read as _, Write as _};
    use straumr_test_host::read_head;
    /// It has no way of its own for synchronous handlers.
    struct Awaits(u8);
    impl FromRequest<()> for Awaits {
        type Rejection = BodyError;
        async fn from_request(req: Request, state: &()) -> Result<Self, BodyError> {
            Json::from_request(req, state).await.map(|Json(n)| Self(n))
        }
    }
    let app = || {
        let mut app = App::default();
        let post = Method::POST;
        app.routes.add(
            post.clone(),
            "/async",
            LIMIT,
            straumr_server::web::Handler::future(typed(
                &(),
                |Json(n): Json<u8>| async move { Json(n) },
            )),
        );
        app.routes.add(
            post.clone(),
            "/sync",
            LIMIT,
            straumr_server::web::Handler::blocking(typed_blocking(&(), |Json(n): Json<u8>| {
                Json(n)
            })),
        );
        app.routes.add(
            post.clone(),
            "/awaits",
            LIMIT,
            straumr_server::web::Handler::blocking(typed_blocking(&(), |Awaits(n): Awaits| {
                Json(n)
            })),
        );
        app.routes.add(
            post,
            "/unread",
            LIMIT,
            straumr_server::web::Handler::future(typed(&(), || async { Json(7u8) })),
        );
        app
    };
    let ask = |address: SocketAddr, path: &str| {
        let mut peer = support::connect(address);
        // Whoever reads the body says so, and has to wait for it then.
        let waits = path != "/unread";
        let expect = if waits {
            "Expect: 100-continue\r\n"
        } else {
            ""
        };
        let head = "Host: a\r\nConnection: close\r\nContent-Type: application/json";
        write!(
            peer,
            "POST {path} HTTP/1.1\r\n{head}\r\n{expect}Content-Length: 1\r\n\r\n"
        )
        .unwrap();
        if waits {
            assert!(read_head(&mut peer).starts_with("HTTP/1.1 100"));
            peer.write_all(b"7").unwrap();
        }
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        assert!(
            out.starts_with("HTTP/1.1 200") && out.ends_with("\r\n\r\n7"),
            "{path}: {out}"
        );
    };
    let paths = ["/async", "/sync", "/awaits", "/unread"];

    let running = support::Running::start(straumr_server::web::blocking::Server::new(app()));
    for path in paths {
        ask(running.addr, path);
    }
    running.finish();

    #[cfg(feature = "tokio")]
    {
        let (listener, addr) = support::loopback();
        let running = support::Running::on_runtime(addr, move |stopped| async move {
            straumr_server::web::runtime::Server::new(app())
                .tcp(support::on_tokio(listener), stopped)
                .await
        });
        for path in paths {
            ask(running.addr, path);
        }
        running.finish();
    }
}

/// What the application's own code says stays with whoever looks for it.
#[test]
fn a_reply_that_cannot_be_written_is_a_500() {
    struct Broken;
    impl serde::Serialize for Broken {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("secret"))
        }
    }
    let reply = Reply::from(Json(Broken));
    assert_eq!(reply.response().status(), 500);
    assert_eq!(text(&reply), "");
    assert!(
        reply
            .outcome()
            .failure()
            .unwrap()
            .to_string()
            .contains("secret")
    );
}

/// With `?`, in a handler of whole requests.
#[test]
fn a_query_that_does_not_fit_is_a_reply() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        LIMIT,
        straumr_server::web::Handler::future(|req| async move {
            let query: HashMap<String, u8> = req.query()?;
            Ok::<_, Reply>(Json(query.len()))
        }),
    );
    let reply = app.call_blocking(get("/?a=x"));
    assert_eq!(reply.response().status(), 400);
    let error = BodyError::of(reply.outcome().failure().unwrap()).unwrap();
    assert!(matches!(error, BodyError::Content(of) if of.format() == Format::Query));
}

#[test]
fn automatic_collection_obeys_the_tighter_route_even_across_apps() {
    use straumr_server::web::CollectionLimits;
    let limits = CollectionLimits {
        bytes: BodyLimit(2),
        ..Default::default()
    };
    let mut inner = App::default();
    inner.routes.add(
        Method::POST,
        "/json",
        LIMIT,
        straumr_server::web::Handler::future(typed(&(), |Json(_): Json<u64>| async {
            FinalStatus::OK
        })),
    );
    let mut app = App::default();
    app.routes
        .add(
            Method::POST,
            "/json",
            LIMIT,
            straumr_server::web::Handler::blocking(move |req| inner.call_blocking(req)),
        )
        .collection_limits(limits);
    app.routes
        .add(
            Method::POST,
            "/form",
            LIMIT,
            straumr_server::web::Handler::blocking(typed_blocking(
                &(),
                |Form(_): Form<HashMap<String, String>>| FinalStatus::OK,
            )),
        )
        .collection_limits(limits);
    let few = Concurrency::new(1).queue(
        1,
        straumr_base::time::Timeout::After(Duration::from_secs(5)),
    );
    app.routes
        .add(
            Method::POST,
            "/collect",
            LIMIT,
            straumr_server::web::Handler::collected_bytes(&few, |_, _| FinalStatus::OK),
        )
        .collection_limits(limits);
    let mut multipart = limits;
    multipart.multipart.part = BodyLimit(1);
    app.routes
        .add(
            Method::POST,
            "/multipart",
            LIMIT,
            straumr_server::web::Handler::future(typed(&(), |mut form: Multipart| async move {
                let part = form.next().await?.unwrap();
                Ok::<_, BodyError>(Json(part.text(LIMIT).await?))
            })),
        )
        .collection_limits(multipart);
    for (path, kind, body, status) in [
        ("/json", "application/json", "12", 200),
        ("/json", "application/json", "123", 413),
        ("/form", "application/x-www-form-urlencoded", "a=", 200),
        ("/form", "application/x-www-form-urlencoded", "a=b", 413),
        ("/collect", "text/plain", "ab", 200),
        ("/collect", "text/plain", "abc", 413),
        (
            "/multipart",
            "multipart/form-data; boundary=b",
            "--b\r\nContent-Disposition: form-data; name=a\r\n\r\nhi\r\n--b--",
            413,
        ),
    ] {
        let reply = app.call_blocking(request(Method::POST, path, kind, body));
        assert_eq!(reply.response().status(), status, "{path} {body}");
    }
}
