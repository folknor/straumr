//! A renewal keeps ownership of the live service. The two gates depend on
//! different packets, so neither one is inferred from the other.
use super::*;
use std::collections::VecDeque;

pub(super) enum Client<M = ()> {
    Identification(Identification),
    Initial(Kex<(Box<Verified>, Deadline)>),
    Running(Running<M>),
    Rekey(Running<M>, Kex<Box<Direction>>, Deadline),
    Closed,
}

pub(super) struct Running<M> {
    pub(super) keys: Box<Verified>,
    pub(super) service: Service<M>,
    pub(super) replies: Replies,
    pub(super) renew: Deadline,
}

pub(super) enum Service<M> {
    AwaitAccept {
        extensions: bool,
    },
    Accepted,
    Login(Box<login::Machine>),
    Channel(Box<channel::Channel<M>>),
    #[cfg(test)]
    Echo {
        received: usize,
    },
}

#[derive(Default)]
pub(super) struct Replies {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl Replies {
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub(super) fn push(&mut self, payload: Vec<u8>) -> Result<()> {
        if self.queue.len() >= limits::CONTROL_REPLIES
            || payload.len() > limits::CONTROL_BYTES - self.bytes
        {
            return Err(Error::ReplyLimit);
        }
        self.bytes += payload.len();
        self.queue.push_back(payload);
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<Vec<u8>> {
        let payload = self.queue.pop_front()?;
        self.bytes -= payload.len();
        Some(payload)
    }
}

pub(super) enum Kex<T> {
    // A previously sealed service packet may still own the write slot.
    Start(Vec<u8>, Option<Box<Reply>>),
    AwaitOffer(Vec<u8>),
    Init(Box<Reply>),
    DiscardGuess(Box<Reply>),
    AwaitReply(Box<Reply>),
    WriteNewKeys(Box<Verified>),
    AwaitNewKeys(T),
}

impl<T> Kex<T> {
    pub(super) fn initiated(reply: Box<Reply>) -> Self {
        if reply.choice.discard {
            Self::DiscardGuess(reply)
        } else {
            Self::AwaitReply(reply)
        }
    }

    fn action(&self, n: u8) -> Result<Action> {
        match (self, n) {
            (Self::DiscardGuess(_), _) => Ok(Action::Discard),
            (_, 1) => Ok(Action::Disconnect),
            (Self::Start(_, None) | Self::AwaitOffer(_), 20) => Ok(Action::Offer),
            (Self::AwaitReply(_), 31) => Ok(Action::Reply),
            (Self::AwaitNewKeys(_), 21) => Ok(Action::NewKeys),
            _ => Err(Error::Unexpected),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Disconnect,
    Offer,
    Discard,
    Reply,
    NewKeys,
    Extensions,
    Accept,
    Ignore,
    Debug,
    Unimplemented,
    Unknown,
    Login,
    Channel,
    #[cfg(test)]
    Echo,
}

impl<M> Client<M> {
    pub(super) fn running(&self) -> Option<&Running<M>> {
        match self {
            Self::Running(r) | Self::Rekey(r, ..) => Some(r),
            _ => None,
        }
    }

    pub(super) fn running_mut(&mut self) -> Option<&mut Running<M>> {
        match self {
            Self::Running(r) | Self::Rekey(r, ..) => Some(r),
            _ => None,
        }
    }

    pub(super) fn sender(&mut self) -> Option<&mut Running<M>> {
        match self {
            Self::Running(r) | Self::Rekey(r, Kex::AwaitNewKeys(_), _) => Some(r),
            _ => None,
        }
    }

    pub(super) fn action(&self, n: u8) -> Result<Action> {
        if let Some(Service::Login(machine)) = self.running().map(|r| &r.service)
            && machine.requires_success()
            && n != 52
        {
            return Err(Error::Unexpected);
        }
        match self {
            Self::Initial(k) => return k.action(n),
            Self::Rekey(_, k, _) => {
                if let Ok(action) = k.action(n) {
                    return Ok(action);
                }
            }
            Self::Running(_) if n == 20 => return Ok(Action::Offer),
            Self::Identification(_) | Self::Closed => return Err(Error::Unexpected),
            _ => {}
        }
        let service = match self {
            Self::Running(r) | Self::Rekey(r, Kex::Start(_, None) | Kex::AwaitOffer(_), _) => {
                Some(&r.service)
            }
            _ => None,
        };
        match n {
            7 | 51..=53 | 60..=79 if matches!(service, Some(Service::Login(_))) => {
                Ok(Action::Login)
            }
            80..=82 | 90..=100 if matches!(service, Some(Service::Channel(_))) => {
                Ok(Action::Channel)
            }
            1 => Ok(Action::Disconnect),
            2 => Ok(Action::Ignore),
            3 => Ok(Action::Unimplemented),
            4 => Ok(Action::Debug),
            6 if matches!(service, Some(Service::AwaitAccept { .. })) => Ok(Action::Accept),
            7 if matches!(service, Some(Service::AwaitAccept { extensions: true })) => {
                Ok(Action::Extensions)
            }
            #[cfg(test)]
            80 | 94 if matches!(service, Some(Service::Echo { .. })) => Ok(Action::Echo),
            5..=8 | 20 | 21 | 30..=53 | 60..=82 | 90..=100 | 192 | 193 => Err(Error::Unexpected),
            _ => Ok(Action::Unknown),
        }
    }
}
