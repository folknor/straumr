//! Lookups and dials of an attempt, which tell it what they wait on.
use super::RouteAttempt;
use crate::error::{DialStep, DialTarget, RouteError as Error, RouteResult as Result, RouteStep};
use crate::network::{
    Addresses, Dial, Found, Lookup, LookupPurpose, Means, Network, NetworkStream, Term,
};
use std::{io, sync::Arc};
use straumr_dial::socket::DialError;
use straumr_dial::socket::known_host;

impl RouteAttempt {
    /// A failed lookup or dial. One that ran out of time did so at the end of this
    /// attempt. It cannot have if there is time left: then a [`Network`] has given up for
    /// a reason that it does not tell.
    pub(super) fn undialled(
        &self,
        target: DialTarget,
        step: DialStep,
    ) -> impl Fn(DialError) -> Error {
        move |source| {
            if matches!(source, DialError::Expired(_)) && self.expired() {
                return self.timeout();
            }
            Error::Dial {
                target,
                step,
                source: crate::error::DialFailure::new(source),
            }
        }
    }

    /// Has a lookup or a dial say what it waits on while it runs.
    fn term(self: &Arc<Self>) -> Term {
        Term::new(Arc::<Self>::clone(self))
    }
    /// The addresses of a host. None, unless one is needed, if the network connects by name.
    async fn lookup(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        (host, port): (&str, u16),
        purpose: LookupPurpose,
        means: &Means,
    ) -> Result<Option<Addresses>> {
        let step = DialStep::Lookup;
        self.start(RouteStep::Dial(target, step))?;
        let found = if let Some(list) = known_host(host, port) {
            return Addresses::new(list, None)
                .map(Some)
                .map_err(self.undialled(target, step));
        } else {
            let term = self.term();
            let end = self.plan.end.clone();
            let context = means.context.clone();
            let peer = (host, port);
            let ask = Lookup::new(target, peer, purpose, context, end, term.report());
            network.lookup(ask).await.map_err(DialError::from)
        };
        let list = match found {
            Ok(Found::Addresses(list)) => {
                Addresses::new(list.into_iter().map(|ip| (ip, port).into()).collect(), None)
                    .map(Some)
            }
            Ok(Found::Endpoints(list)) => {
                if purpose == LookupPurpose::SocksDestination {
                    Addresses::new(list.into_vec(), Some(port)).map(Some)
                } else {
                    Ok(Some(list.into()))
                }
            }
            Ok(Found::ByName) => Ok(None),
            Err(error) => Err(error),
        };
        list.map_err(self.undialled(target, step))
    }
    pub async fn socks_destination(
        self: &Arc<Self>,
        network: &dyn Network,
        peer: (&str, u16),
        means: &Means,
    ) -> Result<Addresses> {
        self.lookup(
            network,
            DialTarget::Origin,
            peer,
            LookupPurpose::SocksDestination,
            means,
        )
        .await?
        .ok_or_else(|| {
            self.undialled(DialTarget::Origin, DialStep::Lookup)(DialError::Local(
                io::ErrorKind::InvalidData.into(),
            ))
        })
    }
    /// Look the host up and connect to it.
    pub async fn dial(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        peer: (&str, u16),
        means: &Means,
    ) -> Result<NetworkStream> {
        let list = self
            .lookup(network, target, peer, LookupPurpose::Dial, means)
            .await?;
        let step = DialStep::Connect;
        self.start(RouteStep::Dial(target, step))?;
        let term = self.term();
        let end = self.plan.end.clone();
        let ask = Dial::new(target, peer, list, means.clone(), end, term.report());
        let stream = network.connect(ask).await;
        drop(term);
        let stream = stream.map_err(self.undialled(target, step))?;
        if means.stream_kind == crate::network::StreamKind::BlockingSocket && !stream.is_socket() {
            // Now, and not once a proxy has heard the login.
            return Err(Error::BlockingStream);
        }
        Ok(stream)
    }
}
