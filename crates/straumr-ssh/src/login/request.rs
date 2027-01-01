use super::*;

pub(super) struct Pending {
    op: SignOp,
    message: Zeroizing<Vec<u8>>,
    scheme: Scheme,
    key: PublicKey,
    max_answer: usize,
}

const SERVICE: &str = "ssh-connection";
const SESSION_STRING: usize = 4 + 32;

fn header(user: &str, method: Method, fields: usize) -> Result<Writer> {
    // One message number and three length-prefixed strings. Check the
    // combined size before reserving storage for application-supplied text.
    let length = (1 + 12 + SERVICE.len() + method.name().len() + user.len()).saturating_add(fields);
    if length > MAX_PAYLOAD {
        return Err(Error::TooLong);
    }
    let mut w = Writer::new(length)?;
    w.byte(50)?;
    w.string(user.as_bytes())?;
    w.name(SERVICE)?;
    w.name(method.name())?;
    Ok(w)
}

pub(super) fn prepare(
    user: &str,
    credential: Credential<Identity>,
    attempt: Attempt,
    dest: &Destination,
) -> Result<State> {
    let fields = match (&credential, attempt.method) {
        (Credential::NoCredentials, Method::NoCredentials) => 0,
        (Credential::Password(p), Method::Password) => 1 + 4 + p.0.len(),
        (Credential::PublicKey(i), Method::PublicKey(s)) => {
            1 + 8 + s.name().len() + i.key.blob().len()
        }
        _ => return Err(Error::Unexpected),
    };
    let mut w = header(user, attempt.method, fields)?;
    match credential {
        Credential::NoCredentials => (),
        Credential::Password(password) => {
            w.boolean(false)?;
            w.string(password.0.as_bytes())?;
        }
        Credential::PublicKey(identity) => {
            let Method::PublicKey(scheme) = attempt.method else {
                return Err(Error::Unexpected);
            };
            w.boolean(true)?;
            w.name(scheme.name())?;
            w.string(identity.key.blob())?;
            let request = w.finish();
            // Outer signature string, algorithm string and signature value.
            let capacity = 12 + scheme.name().len() + identity.max_answer;
            if request.len() + capacity > MAX_PAYLOAD {
                return Err(Error::TooLong);
            }
            let mut input = Writer::new(SESSION_STRING + request.len())?;
            input.string(&dest.session)?;
            input.raw(&request)?;
            let message = input.finish();
            let op = identity.start(SignRequest {
                server: &dest.server,
                host_key: dest.host.blob(),
                identity: identity.key.blob(),
                scheme,
                message: &message,
            })?;
            return Ok(State::Signing(
                attempt,
                Pending {
                    op,
                    message,
                    scheme,
                    key: identity.key,
                    max_answer: identity.max_answer,
                },
            ));
        }
    }
    Ok(State::Ready(attempt, w.finish()))
}

impl Pending {
    pub(super) fn resume(self, attempt: Attempt, cx: &mut Context<'_>) -> Result<State> {
        let answer = match self.op.resume(cx) {
            SignProgress::Pending(op) => return Ok(State::Signing(attempt, Self { op, ..self })),
            SignProgress::Ready(result) => result.map_err(Error::Signer)?,
        };
        if answer.len() > self.max_answer {
            return Err(Error::InvalidSignature);
        }
        let mut signature = Writer::new(8 + self.scheme.name().len() + answer.len())?;
        signature.name(self.scheme.name())?;
        signature.string(&answer)?;
        let signature = signature.finish();
        self.key
            .verify(self.scheme, &self.message, &signature)
            .map_err(|_| Error::InvalidSignature)?;
        // Strip only the encoded first session ID. Send exactly what was signed.
        let prefix = &self.message[SESSION_STRING..];
        let mut request = Writer::new(prefix.len() + 4 + signature.len())?;
        request.raw(prefix)?;
        request.string(&signature)?;
        Ok(State::Ready(attempt, request.finish()))
    }
}
