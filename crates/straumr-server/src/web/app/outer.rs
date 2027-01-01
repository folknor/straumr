//! Only CORS can decorate driver answers, which may have no usable request
//! head. Application replies also have a method and negotiation preferences.
//! Keep their order fixed: compression can replace a settled reply and its
//! refusal must be reported before the final method and CORS adjustments.
use crate::web::{Reply, Request, cors::Cors};
#[cfg(feature = "compression")]
use crate::{
    events::Whose,
    web::{Compression, coding::Preferences},
};

#[derive(Default)]
pub(in crate::web) struct Outer {
    pub(in crate::web) cors: Option<Cors>,
    #[cfg(feature = "compression")]
    pub(in crate::web) compression: Option<Compression>,
}
pub(super) struct Pass<'a> {
    outer: &'a Outer,
    method: crate::Method,
    #[cfg(feature = "compression")]
    compression: Option<(Preferences, &'a Compression, Whose)>,
}
impl Outer {
    pub(super) fn begin(&self, req: &Request, allow_preflight: bool) -> Result<Pass<'_>, Reply> {
        let head = req.head();
        if allow_preflight
            && let Some(cors) = self.cors
            && let Some(reply) = cors.preflight(&head)
        {
            return Err(reply);
        }
        Ok(Pass {
            outer: self,
            method: head.method(),
            #[cfg(feature = "compression")]
            compression: self
                .compression
                .as_ref()
                .map(|options| (Preferences::of(&head), options, req.whose())),
        })
    }
    pub(super) fn decorate(&self, reply: Reply) -> Reply {
        match self.cors {
            Some(cors) => reply.map_head(|head| cors.actual(head)),
            None => reply,
        }
    }
}
impl Pass<'_> {
    pub(super) fn finish(self, mut reply: Reply) -> Reply {
        #[cfg(feature = "compression")]
        if let Some((accepts, options, whose)) = self.compression {
            reply = reply.compress_for(accepts, options);
            reply.report_refusal(&whose);
        }
        reply.for_method(&self.method);
        self.outer.decorate(reply)
    }
}
