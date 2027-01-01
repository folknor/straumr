//! A request head that owns its bytes, from HTTP/1.1 text or from a structured section.
//! It stands above [`h1`](crate::h1): text is read and written by the rules there, and
//! HTTP/2 hands its requests over in this type.

use crate::{
    FieldSpan, HttpRule, Limits, Span, UsageError,
    field_line::{field_line_len, write_field},
    fields::validate_field,
    forward::cmp_ignore_case,
    h1::{
        RequestHead,
        interpret::{RequestInfo, interpret_request},
        lines::request_line,
        parts,
    },
    headers::IndexedHead,
    memchr::find_byte,
    method::Kind,
    request::{Controls, RequestData},
    target::check_target,
};
use std::fmt;

/// Empty reusable storage. A copy consumes it until the owned head is recycled.
///
/// With it a server that keeps the head of each request, such as one that hands it to another
/// task, allocates for the first ones alone.
///
/// ```compile_fail
/// use straumr_http_core::{HeadStorage, h1::RequestHead};
/// fn replace(head:RequestHead<'_>,storage:HeadStorage){
///     let owned=head.copy_into(storage);
///     storage.0.bytes.clear();
/// }
/// ```
#[derive(Default, Debug)]
pub struct HeadStorage(Option<IndexedHead>);

impl RequestHead<'_> {
    /// Copy bytes and offsets together, reusing both allocations.
    /// Call [`OwnedRequestHead::recycle`] to reclaim them.
    #[must_use]
    pub fn copy_into(&self, storage: HeadStorage) -> OwnedRequestHead {
        let raw = self.raw();
        let mut block = storage.0.unwrap_or_default();
        block.clear();
        std::sync::Arc::make_mut(&mut block.bytes).extend_from_slice(raw.bytes);
        block.fields.extend_from_slice(raw.fields);
        OwnedRequestHead {
            block,
            info: Source::Http1(*self.parts().2),
        }
    }

    /// An owned copy of the head, for keeping it across body events or
    /// sending it to another thread.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /keep HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let owned = req.to_owned();
    /// drop(conn);
    /// assert_eq!(owned.view().path(), "/keep");
    /// ```
    #[must_use]
    #[allow(clippy::wrong_self_convention)]
    pub fn to_owned(&self) -> OwnedRequestHead {
        self.copy_into(HeadStorage::default())
    }
}

/// A request head that owns its bytes and spans: from
/// [`RequestHead::to_owned`], made from a method, a target and fields with
/// [`build`](Self::build). `Debug` shows the head the way
/// [`RequestHead`] does, without its values.
///
/// # Examples
///
/// See [`RequestHead::to_owned`] and [`HeadStorage`].
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedRequestHead {
    block: IndexedHead,
    info: Source,
}
#[derive(Clone, PartialEq, Eq)]
enum Source {
    Http1(RequestInfo),
    Section(RequestData),
}

fn changed_names<'a>(changes: &[(&'a str, Option<&[u8]>)]) -> Vec<&'a [u8]> {
    let mut names: Vec<_> = changes.iter().map(|(name, _)| name.as_bytes()).collect();
    names.sort_unstable_by(|a, b| cmp_ignore_case(a, b));
    names
}

impl OwnedRequestHead {
    /// The head of an HTTP/1.1 request that did not come over a connection,
    /// from its parts. They are written out as a client would write them, one
    /// `name: value` line for each field in the order given, and the result is
    /// scanned and interpreted by the code that reads a head from the wire, so
    /// `limits` and every other rule apply as they do there. A part that would
    /// end its line early or start another one is refused before that.
    /// A value is given without whitespace around it, which on the wire is no part
    /// of it, and is refused with any.
    ///
    /// Nothing is added: without a `host` field the head is refused, and a
    /// body is what `content-length` or `transfer-encoding` says. Writing stops
    /// with the first byte over [`Limits::max_head_bytes`], and `fields` is
    /// asked for no more then.
    ///
    /// # Errors
    ///
    /// That of [`parse_request_head`](crate::h1::parse_request_head) for the same head as text, if the target and
    /// every field are ones that can be written out. Otherwise one that says what is
    /// wrong with a part, or that the head is over a limit. Which one is not specified
    /// then if there is more than one thing wrong with it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, OwnedRequestHead, HttpRule};
    ///
    /// let build = |target, value: &[u8]| {
    ///     let fields = [("host", &b"a"[..]), ("x-id", value)];
    ///     OwnedRequestHead::build(&Method::GET, target, fields, &Limits::new())
    /// };
    /// assert_eq!(build("/a?b", b"1")?.view().path(), "/a");
    /// assert_eq!(build("/a b", b"1"), Err(HttpRule::InvalidTarget));
    /// assert_eq!(build("/", b"1\r\nx: 2"), Err(HttpRule::BareCr));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build<'f>(
        method: &crate::Method,
        target: &str,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        limits: &Limits,
    ) -> Result<Self, HttpRule> {
        check_target(Kind::from(method), target.as_bytes())?;
        let line = request_line(method.as_str().as_bytes(), target.as_bytes());
        let scanned = parts::build(&line, fields, limits)?;
        Self::indexed(scanned, limits)
    }

    /// The head of a structured section, with its control values apart from its fields.
    pub(crate) fn structured(
        controls: &Controls,
        block: IndexedHead,
        limits: &Limits,
    ) -> Result<Self, HttpRule> {
        let data = RequestData::structured(controls, &block, limits)?;
        Ok(Self {
            block,
            info: Source::Section(data),
        })
    }

    fn indexed(scanned: parts::ScannedBlock, limits: &Limits) -> Result<Self, HttpRule> {
        let info = interpret_request(scanned.view(), limits)?;
        let block = scanned.block;
        Ok(Self {
            block,
            info: Source::Http1(info),
        })
    }

    /// The message, whichever version of HTTP it came with. [`http1`](Self::http1) has what
    /// only HTTP/1.1 knows of it.
    ///
    /// # Examples
    ///
    /// See [`RequestHead::to_owned`].
    #[must_use]
    pub fn view(&self) -> crate::RequestMessage<'_> {
        let info = match &self.info {
            Source::Http1(i) => &i.message,
            Source::Section(i) => i,
        };
        crate::RequestMessage::new(&self.block.bytes, &self.block.fields, info)
    }
    /// Original text and connection semantics, only for HTTP/1.
    #[must_use]
    pub fn http1(&self) -> Option<RequestHead<'_>> {
        let Source::Http1(info) = &self.info else {
            return None;
        };
        Some(RequestHead::new(
            &self.block.bytes,
            &self.block.fields,
            info,
        ))
    }
    /// Carry an existing upload across a routing change. A stream with no
    /// declared size needs no transfer coding in a structured section.
    pub fn copy_body_from(&mut self, source: &crate::RequestMessage<'_>) -> Result<(), UsageError> {
        let mut changes = Vec::new();
        let unmeasured = source.body_size() == crate::BodySize::Unmeasured;
        let structured =
            self.http1().is_none() || (unmeasured && source.header("transfer-encoding").is_none());
        for name in [
            "content-encoding",
            "content-type",
            "transfer-encoding",
            "content-length",
        ] {
            changes.push((name, None));
            if !structured || name != "transfer-encoding" {
                changes.extend(source.header_all(name).map(|v| (name, Some(v))));
            }
        }
        if structured {
            self.edit_section(None, unmeasured, &changes)
        } else {
            self.set_headers(&changes)
        }
    }

    fn edit_section(
        &mut self,
        path: Option<&str>,
        unmeasured: bool,
        changes: &[(&str, Option<&[u8]>)],
    ) -> Result<(), UsageError> {
        use crate::limits::section::{SectionBudget, request_cost};
        let view = self.view();
        let limits = Limits::ceilings();
        // One head names one host. A new field takes the place of the authority too, or
        // what reads the field and what reads the authority would go to different places.
        let host = changes
            .iter()
            .rev()
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
            .find_map(|&(_, value)| value);
        let authority = host.or(view.host().map(str::as_bytes));
        let mut bytes = Vec::new();
        let mut put = |v: &[u8]| {
            let at = bytes.len();
            bytes.extend_from_slice(v);
            Span::new(at, at + v.len())
        };
        let target = path.map(|p| {
            view.query()
                .map_or_else(|| p.to_owned(), |q| format!("{p}?{q}"))
        });
        let target = target.as_deref().unwrap_or(view.target());
        let fail = |over: crate::OverLimit| UsageError::InvalidRequest(over.into());
        let start =
            Some(request_cost(&limits, view.method_str().len(), target.len()).map_err(fail)?);
        let controls = Controls {
            method: put(view.method_str().as_bytes()),
            target: put(target.as_bytes()),
            authority: authority.map(&mut put),
            extended: view.method_str() == "CONNECT"
                && view.target_form() == crate::TargetForm::Origin,
            unmeasured,
        };
        let mut fields = Vec::new();
        let mut budget = SectionBudget::EMPTY;
        let names = changed_names(changes);
        let kept = view.headers().filter(|(name, _)| {
            names
                .binary_search_by(|n| cmp_ignore_case(n, name.as_bytes()))
                .is_err()
        });
        for (name, value) in kept.chain(changes.iter().filter_map(|&(name, v)| Some((name, v?)))) {
            budget
                .field(&limits, start, name.len(), value.len())
                .map_err(fail)?;
            fields.push(FieldSpan {
                name: put(name.as_bytes()),
                value: put(value),
            });
        }
        budget.end(&limits, start).map_err(fail)?;
        let block = IndexedHead {
            bytes: bytes.into(),
            fields,
        };
        *self = Self::structured(&controls, block, &limits).map_err(UsageError::InvalidRequest)?;
        Ok(())
    }

    /// Puts another path in the place of [`crate::RequestMessage::path`], for a server that
    /// takes one path for another. It is percent-encoded as in a target, and
    /// everything else stays: the query, the authority of an absolute-form
    /// target, the version and the fields. The [`Limits`] that the head was read
    /// under do not count here, only [`Limits::ceilings`]. The path that the head has
    /// already changes nothing, also where a target has none and it is read as a slash.
    ///
    /// # Errors
    ///
    /// [`UsageError::InvalidTarget`] for a path that does not start with a slash,
    /// or has a `?` or a byte that no target may have, and for a target that has
    /// no path: `*` and ordinary `CONNECT`. [`UsageError::InvalidRequest`] for a
    /// request line over the ceiling. The head stays as it was then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, OwnedRequestHead, UsageError};
    ///
    /// let fields = [("host", &b"a"[..])];
    /// let mut head = OwnedRequestHead::build(&Method::GET, "/news/?page=2", fields, &Limits::new())?;
    /// head.set_path("/news")?;
    /// assert_eq!(head.view().target(), "/news?page=2");
    /// assert_eq!(head.set_path("/a?b"), Err(UsageError::InvalidTarget));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_path(&mut self, path: &str) -> Result<(), UsageError> {
        let view = self.view();
        if !view.target_form().has_path() || crate::grammar::RequestPath::parse(path).is_none() {
            return Err(UsageError::InvalidTarget);
        }
        if view.path() == path {
            return Ok(());
        }
        let bytes = &self.block.bytes;
        let Source::Http1(info) = &self.info else {
            return self.edit_section(
                Some(path),
                self.view().body_size() == crate::BodySize::Unmeasured,
                &[],
            );
        };
        // Not the length of the view's path: that is a slash where an
        // absolute-form target has none.
        let origin = info.origin().of(bytes);
        let old = find_byte(b'?', origin).unwrap_or(origin.len());
        let start = info.origin().start as usize;
        let end = start + old;
        let ceilings = Limits::ceilings();
        let line = info.wire.start_line as usize - old + path.len() + b"\r\n".len();
        if line > ceilings.max_start_line().0 {
            return Err(UsageError::InvalidRequest(
                ceilings.over_start_line().into(),
            ));
        }
        if u32::try_from(bytes.len() - old + path.len()).is_err() {
            return Err(UsageError::OutputTooLarge);
        }
        let mut edited = Vec::with_capacity(bytes.len() - old + path.len());
        edited.extend_from_slice(&bytes[..start]);
        edited.extend_from_slice(path.as_bytes());
        edited.extend_from_slice(&bytes[end..]);
        self.replace_head(edited, &ceilings)
    }

    /// Takes fields away and puts others in their place, all at once or not at all.
    /// First every field goes that has a name in `changes`, in any case. Then each
    /// value that is given is added behind the fields that are left, in the order of
    /// `changes`. So `None` takes a field away, `Some` replaces it, and a name with
    /// two values leaves two fields. The request line and the lines of all other
    /// fields stay as they were received.
    ///
    /// The result is the head that a client would have sent with these fields, read by
    /// the code that reads one from the wire. What the head says of the body, the
    /// connection and the host follows from them. In a structured section a new
    /// `host` replaces the authority. Taking the field away leaves the authority, and an
    /// open stream without a length stays one. Whoever
    /// replaces a body changes both in the same call. The [`Limits`] that the head was
    /// read under do not count here, only [`Limits::ceilings`].
    ///
    /// # Errors
    ///
    /// [`crate::FieldRule::InvalidHeaderName`], [`crate::FieldRule::InvalidHeaderValue`] or
    /// [`crate::FieldRule::BareCr`] for a name or a value that no field can have.
    /// [`UsageError::InvalidRequest`] if the parser refuses the result, such as
    /// one of HTTP/1.1 without `host`, one of HTTP/1.0 with `transfer-encoding`, or one with
    /// that and a `content-length`. The head stays as it was then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, OwnedRequestHead, UsageError, h1::BodyFraming};
    ///
    /// let fields = [
    ///     ("host", &b"a"[..]),
    ///     ("content-encoding", b"gzip"),
    ///     ("transfer-encoding", b"chunked"),
    /// ];
    /// let mut head = OwnedRequestHead::build(&Method::POST, "/", fields, &Limits::new())?;
    /// head.set_headers(&[
    ///     ("content-encoding", None),
    ///     ("transfer-encoding", None),
    ///     ("content-length", Some(b"9")),
    /// ])?;
    /// assert_eq!(head.view().header("content-encoding"), None);
    /// assert_eq!(head.http1().unwrap().framing(), BodyFraming::Length(std::num::NonZeroU64::new(9).unwrap()));
    /// assert!(matches!(
    ///     head.set_headers(&[("host", None)]),
    ///     Err(UsageError::InvalidRequest(_))
    /// ));
    /// assert_eq!(head.view().host(), Some("a"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_headers(&mut self, changes: &[(&str, Option<&[u8]>)]) -> Result<(), UsageError> {
        for (index, &(name, value)) in changes.iter().enumerate() {
            validate_field(name, value.unwrap_or_default())
                .map_err(|rule| rule.at(crate::FieldSection::Request.field(index)))?;
        }
        // Both lists can be long, and a client can have a say in both.
        let Source::Http1(info) = &self.info else {
            return self.edit_section(
                None,
                self.view().body_size() == crate::BodySize::Unmeasured,
                changes,
            );
        };
        let names = changed_names(changes);
        let old = &self.block.bytes;
        let fields = &self.block.fields;
        // The lines are back to back, up to the empty one.
        let end = old.len() - b"\r\n".len();
        let kept: Vec<&[u8]> = (fields.iter().enumerate())
            .filter(|(_, field)| {
                let name = field.name.of(old);
                names
                    .binary_search_by(|n| cmp_ignore_case(n, name))
                    .is_err()
            })
            .map(|(at, field)| {
                let next = fields.get(at + 1);
                &old[field.name.start as usize..next.map_or(end, |next| next.name.start as usize)]
            })
            .collect();
        let added = || {
            changes
                .iter()
                .filter_map(|&(name, value)| Some((name, value?)))
        };
        if kept.len() == fields.len() && added().next().is_none() {
            return Ok(());
        }

        let limits = Limits::ceilings();
        let lines = kept.iter().map(|line| line.len());
        let section = lines
            .chain(added().map(|(name, value)| field_line_len(name.as_bytes(), value)))
            .fold(b"\r\n".len(), usize::saturating_add);
        if section > limits.max_header_bytes().0 {
            return Err(UsageError::InvalidRequest(
                limits.over_header_bytes().into(),
            ));
        }
        let start = &old[..info.wire.start_line as usize + b"\r\n".len()];
        let mut bytes = Vec::with_capacity(start.len() + section);
        bytes.extend_from_slice(start);
        for line in kept {
            bytes.extend_from_slice(line);
        }
        for (name, value) in added() {
            write_field(&mut bytes, name, value);
        }
        bytes.extend_from_slice(b"\r\n");
        self.replace_head(bytes, &limits)
    }

    fn replace_head(&mut self, bytes: Vec<u8>, limits: &Limits) -> Result<(), UsageError> {
        let scanned = parts::scan(bytes, limits).map_err(UsageError::InvalidRequest)?;
        *self = Self::indexed(scanned, limits).map_err(UsageError::InvalidRequest)?;
        Ok(())
    }

    /// Clear the head and return its allocations to the caller.
    #[must_use]
    pub fn recycle(mut self) -> HeadStorage {
        self.block.clear();
        HeadStorage(Some(self.block))
    }
}

impl fmt::Debug for OwnedRequestHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.http1() {
            Some(wire) => fmt::Debug::fmt(&wire, f),
            None => fmt::Debug::fmt(&self.view(), f),
        }
    }
}

#[cfg(test)]
mod tests;
