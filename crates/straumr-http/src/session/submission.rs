//! Wire facts fixed after admission and before the first pool checkout.
use super::*;
use crate::body::Content;

#[derive(Clone, Copy)]
pub(crate) struct UploadPlan {
    pub length: Option<u64>,
    pub expect: ContinueState,
}
impl UploadPlan {
    fn new(length: Option<u64>, expect_continue: bool) -> Option<Self> {
        (length != Some(0)).then_some(Self {
            length,
            expect: ContinueState::new(expect_continue),
        })
    }
}

pub(crate) struct Prepared {
    pub method: Method,
    pub host: OriginHost,
    pub headers: HeaderMap,
    pub upload: Option<UploadPlan>,
    pub head_timeout: Option<straumr_time::Timeout>,
    pub never_index_target: bool,
}
impl Prepared {
    pub(crate) async fn prepare(request: Request<OriginHost>) -> Result<(Arc<Self>, Content)> {
        let content = request.body.prepare().await?;
        let upload = UploadPlan::new(content.length(), request.expect_continue);
        Ok((
            Arc::new(Self {
                method: request.method,
                host: request.url,
                headers: request.headers,
                upload,
                head_timeout: request.head_timeout,
                never_index_target: request.never_index_target,
            }),
            content,
        ))
    }
    #[cfg(test)]
    pub(super) fn for_engine(r: &Request, host: &OriginHost) -> Self {
        assert!(r.body.length() != Some(0) || r.body.is_empty());
        Self {
            method: r.method.clone(),
            host: host.clone(),
            headers: r.headers.clone(),
            upload: UploadPlan::new(r.body.length(), r.expect_continue),
            head_timeout: r.head_timeout,
            never_index_target: r.never_index_target,
        }
    }
}
pub(crate) struct Submission {
    pub(super) head: Arc<Prepared>,
    pub(super) body: Option<crate::body::Producer>,
}
impl Submission {
    pub(crate) fn new(head: Arc<Prepared>, content: Content) -> Self {
        Self {
            head,
            body: content.open(),
        }
    }
}

#[cfg(test)]
impl Reservation {
    pub(crate) async fn start(
        self,
        request: Request,
        host: OriginHost,
        times: Deadlines,
    ) -> Result<(Head, Reader)> {
        let (head, content) = Prepared::prepare(request.map_url(|_| Ok::<_, Error>(host))?).await?;
        self.submit(Submission::new(head, content), times).await
    }
}
