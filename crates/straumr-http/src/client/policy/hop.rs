use super::*;
pub(crate) struct Hop {
    pub head: Arc<session::Prepared>,
    content: crate::body::Content,
    pub route: Route,
    decoded_limit: DecodedBytes,
    decode: Plan,
}

pub(crate) struct Sent {
    pub head: Arc<session::Prepared>,
    pub decoded_limit: DecodedBytes,
    pub(super) retry: Option<Body>,
    pub decode: Plan,
}

impl Admitted {
    pub async fn prepare_in_time(self, total: &Cutoff) -> Result<Hop> {
        // A zero declaration requires a caller-side EOF probe. Never start
        // that read after expiry, including on a redirect.
        if total.expired() {
            return Err(Error::new(crate::Reason::TotalTimeout { waiting: None }));
        }
        self.prepare().await
    }
    pub(super) async fn prepare(self) -> Result<Hop> {
        let (head, content) = session::Prepared::prepare(self.request).await?;
        Ok(Hop {
            head,
            content,
            route: self.route,
            decoded_limit: self.decoded_limit,
            decode: self.decode,
        })
    }

    #[cfg(test)]
    pub(super) fn sent(self) -> Sent {
        futures_lite::future::block_on(self.prepare())
            .unwrap()
            .submit(true)
            .1
    }
}
impl Hop {
    pub fn again(&self) -> Option<Self> {
        Some(Self {
            content: self.content.again()?,
            head: Arc::clone(&self.head),
            route: self.route,
            decoded_limit: self.decoded_limit,
            decode: self.decode.clone(),
        })
    }
    pub fn submit(self, redirects: bool) -> (session::Submission, Sent) {
        let retry = if redirects {
            self.content.redirect()
        } else {
            None
        };
        let submission = session::Submission::new(Arc::clone(&self.head), self.content);
        (
            submission,
            Sent {
                head: self.head,
                retry,
                decoded_limit: self.decoded_limit,
                decode: self.decode,
            },
        )
    }
}
