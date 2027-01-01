use super::*;
const METHOD: &str = "mlkem768x25519-sha256";
const STRICT: &str = "kex-strict-s-v00@openssh.com";
const MAC: &str = "hmac-sha2-256";
const AES128: &str = "aes128-gcm@openssh.com";
const AES256: &str = "aes256-gcm@openssh.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Aes128,
    Aes256,
}
impl Cipher {
    fn choose(list: &str) -> Result<Self> {
        if contains(list, AES128) {
            Ok(Self::Aes128)
        } else if contains(list, AES256) {
            Ok(Self::Aes256)
        } else {
            Err(Error::NoCipher)
        }
    }
}
fn contains(list: &str, name: &str) -> bool {
    list.split(',').any(|s| s == name)
}

fn schemes<'a>(
    hosts: &'a Candidates<'_>,
    prior: Option<&'a Verified>,
) -> impl Iterator<Item = Scheme> + 'a {
    hosts.schemes().filter(move |&scheme| {
        prior.is_none_or(|v| hosts.source(scheme, v.evidence().host).is_ok())
    })
}
pub(super) fn encode(
    hosts: &Candidates<'_>,
    prior: Option<&Verified>,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>> {
    let mut cookie = [0; 16];
    rng.try_fill_bytes(&mut cookie)
        .map_err(|_| Error::Entropy)?;
    let mut w = Writer::new(512)?;
    w.byte(20)?;
    w.raw(&cookie)?;
    if prior.is_none() {
        w.names(&format!("{METHOD},ext-info-c,kex-strict-c-v00@openssh.com"))?;
    } else {
        w.names(METHOD)?;
    }
    w.names(
        &schemes(hosts, prior)
            .map(Scheme::name)
            .collect::<Vec<_>>()
            .join(","),
    )?;
    let ciphers = format!("{AES128},{AES256}");
    for list in [&ciphers[..], MAC, "none", ""] {
        w.names(list)?;
        w.names(list)?;
    }
    w.boolean(false)?;
    w.uint32(0)?;
    Ok(w.finish().to_vec())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Choice {
    pub scheme: Scheme,
    pub send: Cipher,
    pub receive: Cipher,
    pub discard: bool,
}

pub(super) fn negotiate(
    hosts: &Candidates<'_>,
    prior: Option<&Verified>,
    bytes: &[u8],
) -> Result<Choice> {
    select(schemes(hosts, prior), bytes, prior.is_none())
}
pub(super) fn select(
    mut schemes: impl Iterator<Item = Scheme>,
    bytes: &[u8],
    initial: bool,
) -> Result<Choice> {
    let (lists, guess) = wire::decode(bytes, |r| {
        if r.byte()? != 20 {
            return Err(wire::Error::Invalid);
        }
        r.take(16)?;
        let mut lists = [""; 10];
        for list in &mut lists {
            *list = r.names()?;
        }
        if lists[..8].contains(&"") {
            return Err(wire::Error::Name);
        }
        let guess = r.boolean()?;
        r.uint32()?;
        Ok((lists, guess))
    })?;
    let [methods, hosts, outgoing, incoming, _, _, c1, c2, _, _] = lists;
    if initial && !contains(methods, STRICT) {
        return Err(Error::MissingStrict);
    }
    if !contains(methods, METHOD) {
        return Err(Error::NoMethod);
    }
    let scheme = schemes
        .find(|s| contains(hosts, s.name()))
        .ok_or(Error::NoHostScheme)?;
    if !contains(c1, "none") || !contains(c2, "none") {
        return Err(Error::Compression);
    }
    Ok(Choice {
        scheme,
        send: Cipher::choose(outgoing)?,
        receive: Cipher::choose(incoming)?,
        discard: guess
            && (methods.split(',').next() != Some(METHOD)
                || hosts.split(',').next() != Some(scheme.name())),
    })
}
