use super::*;
pub(crate) struct RedirectPolicy {
    mode: Redirect,
    pub(super) followed: usize,
    pub(super) left_origin: bool,
}

#[expect(
    clippy::large_enum_variant,
    reason = "the driver consumes this step immediately, before any await, without boxing each redirected request"
)]
pub(crate) enum RedirectStep {
    Final,
    Refused(RedirectRefusal),
    Follow {
        next: Admitted,
        origin: url::Origin,
        cross_origin: bool,
    },
}

impl RedirectPolicy {
    pub fn new(mode: Redirect) -> Self {
        Self {
            mode,
            followed: 0,
            left_origin: false,
        }
    }

    pub fn enabled(&self) -> bool {
        !matches!(self.mode, Redirect::Manual)
    }

    /// What cannot be followed is found here, while the caller can still be given
    /// the response as it is.
    pub fn next(
        &mut self,
        sent: &mut Sent,
        from: &url::Origin,
        head: &mut session::Head,
        cfg: &Settings,
    ) -> RedirectStep {
        let cap = match self.mode {
            Redirect::Manual => return RedirectStep::Final,
            Redirect::SameOrigin(n) | Redirect::Follow(n) => n.get(),
        };
        let Some(kind) = head.status.redirect() else {
            return RedirectStep::Final;
        };
        let location = match singleton(&head.headers, LOCATION) {
            Singleton::Missing => return RedirectStep::Final,
            Singleton::Repeated => return RedirectStep::Refused(RedirectRefusal::InvalidLocation),
            Singleton::One(value) => value,
        };
        let url = location
            .to_str()
            .ok()
            .and_then(|text| sent.head.host.url().join(text).ok());
        let Some(url) = url else {
            return RedirectStep::Refused(RedirectRefusal::InvalidLocation);
        };
        let origin = url.origin();
        let https = url.scheme() == "https";
        let url = OriginHost::from_url(url);
        if matches!(url, Err(InvalidOrigin::Target)) {
            return RedirectStep::Refused(RedirectRefusal::InvalidLocation);
        }
        let cross_origin = origin != *from;
        if cross_origin && matches!(self.mode, Redirect::SameOrigin(_)) {
            return RedirectStep::Refused(RedirectRefusal::CrossOrigin);
        }
        let transition = match repeat::redirect(kind, cross_origin, &sent.head, &mut sent.retry) {
            Ok(transition) => transition,
            Err(reason) => return RedirectStep::Refused(reason),
        };
        if self.followed >= cap {
            return RedirectStep::Refused(RedirectRefusal::TooManyRedirects);
        }
        if sent.head.host.scheme() == Scheme::Https && !https {
            return RedirectStep::Refused(RedirectRefusal::Downgrade);
        }
        let url = match url {
            Ok(url) => url,
            Err(reason) => {
                return RedirectStep::Refused(RedirectRefusal::Inadmissible(origin_failure(
                    reason,
                )));
            }
        };
        let (method, body, expect_continue, mut headers) =
            transition.apply(&sent.head, cross_origin);
        sent.decode.redirect(&mut headers);
        let request = HopRequest {
            url,
            method,
            headers,
            body,
            expect_continue,
            head_timeout: sent.head.head_timeout,
            decoded_limit: Some(sent.decoded_limit),
            // The new URL can hold what was protected in the old one, or in
            // the field it came in.
            never_index_target: sent.head.never_index_target || location.is_sensitive(),
        };
        let left_origin = self.left_origin || cross_origin;
        let next = match RequestPolicy::check(
            request,
            cfg,
            if left_origin {
                Chain::LeftOrigin
            } else {
                Chain::SameOrigin
            },
        ) {
            Ok(next) => next,
            Err(reason) => return RedirectStep::Refused(RedirectRefusal::Inadmissible(reason)),
        };
        self.followed += 1;
        self.left_origin = left_origin;
        RedirectStep::Follow {
            next,
            origin,
            cross_origin,
        }
    }
}
