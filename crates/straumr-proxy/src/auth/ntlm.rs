//! NTLMv2 in Rust, for every platform, from the proxy's credentials. Never
//! NTLMv1 or LM: a challenge that cannot be answered with v2 is refused.
use crate::auth::{Exchange, LoginError as Error, LoginPolicy, LoginProvider, LoginScheme, Proof};
use crate::credentials::Credentials;
use crate::proxy::Proxy;
use crate::secret::LoginToken;
use straumr_base::calendar::FileTime;
use straumr_base::time::{UnixSecond, UnixTime, WallClock};
use straumr_base::wipe::Zeroizing;
use straumr_crypto::hash::{
    Digest, Hmac, HmacKey,
    legacy::{Md4, Md5},
};
use straumr_host::SystemClock;

type Result<T> = std::result::Result<T, Error>;

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut mac = Hmac::<Md5>::new(HmacKey::new(key));
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_secret()
}

/// Logs in with NTLMv2 to the proxies its policy names, as the user in the
/// proxy's credentials: `DOMAIN\user` or `user@domain`. Negotiate is left to
/// `Sspi` on Windows.
#[derive(Clone)]
pub struct Ntlm {
    entropy: straumr_base::entropy::SharedEntropy,
    clock: straumr_base::Shared<dyn WallClock>,
    policy: LoginPolicy,
}
impl Ntlm {
    /// The random numbers of the client challenge, and the time that the answer bears if the
    /// proxy has sent none. A clock that has no time makes that 1970, which a proxy may refuse.
    pub fn with_sources(
        mut self,
        entropy: straumr_base::entropy::SharedEntropy,
        clock: impl Into<straumr_base::Shared<dyn WallClock>>,
    ) -> Self {
        let clock = clock.into();
        self.entropy = entropy;
        self.clock = clock;
        self
    }

    pub fn new(policy: LoginPolicy) -> Self {
        Self {
            policy,
            entropy: straumr_base::entropy::SharedEntropy::default(),
            clock: std::sync::Arc::new(SystemClock).into(),
        }
    }
}
impl std::fmt::Debug for Ntlm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ntlm")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
impl LoginProvider for Ntlm {
    fn select(&self, proxy: &Proxy) -> Option<crate::credentials::LoginIdentity> {
        crate::credentials::LoginIdentity::configured(proxy).filter(|_| self.policy.allows(proxy))
    }

    fn schemes(&self) -> &[LoginScheme] {
        &[LoginScheme::Ntlm]
    }
    fn start(&self, scheme: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>> {
        match (scheme, proxy.http_password()) {
            (LoginScheme::Ntlm, _) if !self.policy.allows(proxy) => {
                Err(Error::AuthenticationRequired)
            }
            (LoginScheme::Ntlm, Some(login)) => Ok(Box::new(Client::with_sources(
                login,
                self.entropy.clone(),
                self.clock.clone(),
            )?)),
            (LoginScheme::Ntlm, None) => Err(Error::AuthenticationRequired),
            // Direct LoginProvider callers can request an unsupported scheme.
            _ => Err(Error::Unsupported(
                crate::error::Incompatibility::ProviderScheme,
            )),
        }
    }
}

const UNICODE: u32 = 0x0000_0001;
const REQUEST_TARGET: u32 = 0x0000_0004;
const NTLM: u32 = 0x0000_0200;
const ALWAYS_SIGN: u32 = 0x0000_8000;
const EXTENDED_SESSION_SECURITY: u32 = 0x0008_0000;
const TARGET_INFO: u32 = 0x0080_0000;
const VERSION: u32 = 0x0200_0000;
const KEY_128: u32 = 0x2000_0000;
const KEY_56: u32 = 0x8000_0000;
const FLAGS: u32 = UNICODE
    | REQUEST_TARGET
    | NTLM
    | ALWAYS_SIGN
    | EXTENDED_SESSION_SECURITY
    | TARGET_INFO
    | VERSION
    | KEY_128
    | KEY_56;
const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
/// Windows 10, NTLM revision 15.
const OS_VERSION: [u8; 8] = [10, 0, 0, 0, 0, 0, 0, 15];
const AV_EOL: u16 = 0;
const AV_FLAGS: u16 = 6;
const AV_TIMESTAMP: u16 = 7;

fn utf16(text: &str) -> Zeroizing<Vec<u8>> {
    utf16_of(text.len(), text.chars())
}

/// `len`: at least as many bytes as these take in UTF-8. No character takes more units
/// than bytes, so the buffer never grows, which would leave a copy behind.
fn utf16_of(len: usize, chars: impl Iterator<Item = char>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len * 2));
    for c in chars {
        for unit in c.encode_utf16(&mut [0; 2]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

/// What the client keeps between its two messages.
struct Client {
    entropy: straumr_base::entropy::SharedEntropy,
    clock: straumr_base::Shared<dyn WallClock>,
    user: Zeroizing<Vec<u8>>,
    domain: Zeroizing<Vec<u8>>,
    /// NTOWFv2, the only thing kept that is derived from the password.
    key: Zeroizing<[u8; 16]>,
    negotiate: Vec<u8>,
    state: State,
}
enum State {
    Negotiating,
    Failed,
    ProofIssued,
}
impl Client {
    #[cfg(test)]
    fn new(login: &Credentials) -> Result<Self> {
        Self::with_sources(
            login,
            straumr_base::entropy::SharedEntropy::default(),
            std::sync::Arc::new(SystemClock).into(),
        )
    }

    fn with_sources(
        login: &Credentials,
        entropy: straumr_base::entropy::SharedEntropy,
        clock: straumr_base::Shared<dyn WallClock>,
    ) -> Result<Self> {
        fn text(b: &[u8]) -> Result<&str> {
            std::str::from_utf8(b)
                .map_err(|_| Error::Invalid(crate::error::HandshakeInput::NtlmCredentials))
        }
        let user = text(&login.user)?;
        let (domain, user) = crate::auth::windows_account(user);
        let password = text(&login.password)?;
        Ok(Self {
            entropy,
            clock,
            key: ntowf_v2(user, domain, password),
            user: utf16(user),
            domain: utf16(domain),
            negotiate: negotiate(),
            state: State::Negotiating,
        })
    }
}
impl Exchange for Client {
    fn initial(&mut self) -> Result<crate::auth::LoginOutput> {
        if !matches!(self.state, State::Negotiating) {
            return Err(Error::AuthenticationRequired);
        }
        Ok(crate::auth::LoginOutput {
            token: self.negotiate.clone().into(),
            proof: Proof::None,
        })
    }
    fn finish(&mut self, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn respond(&mut self, challenge: &[u8]) -> Result<crate::auth::LoginOutput> {
        if !matches!(self.state, State::Negotiating) {
            return Err(Error::AuthenticationRejected);
        }
        let mut client = [0u8; 8];
        super::draw(self.entropy.as_ref(), &mut client).map_err(Error::Entropy)?;
        self.state = State::Failed;
        let token = authenticate(
            self,
            challenge,
            client,
            straumr_base::time::unix(self.clock.as_ref()).map(filetime),
        )?;
        self.state = State::ProofIssued;
        Ok(crate::auth::LoginOutput {
            token,
            proof: Proof::Complete,
        })
    }
}

/// Windows maps one UTF-16 unit to one. A letter whose uppercase is longer, such as
/// the German sharp s, stays as it is, or the proxy would compute another key.
fn uppercase(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) if c.len_utf16() == 1 && u.len_utf16() == 1 => u,
        _ => c,
    }
}

/// NTOWFv2, MS-NLMP section 3.3.2.
fn ntowf_v2(user: &str, domain: &str, password: &str) -> Zeroizing<[u8; 16]> {
    let nt = Md4::digest_secret(&utf16(password));
    // One unit stays one, so the length of the user holds for the uppercase as well.
    let account = user.chars().map(uppercase).chain(domain.chars());
    let who = utf16_of(user.len() + domain.len(), account);
    hmac_md5(&*nt, &[&who])
}

pub(super) fn first_message() -> [u8; 12] {
    let mut prefix = [0; 12];
    prefix[..8].copy_from_slice(SIGNATURE);
    prefix[8..].copy_from_slice(&1u32.to_le_bytes());
    prefix
}

fn negotiate() -> Vec<u8> {
    let mut m = first_message().to_vec();
    m.extend_from_slice(&FLAGS.to_le_bytes());
    // No domain or workstation is announced.
    m.extend_from_slice(&[0; 16]);
    m.extend_from_slice(&OS_VERSION);
    m
}

fn filetime(time: UnixTime) -> u64 {
    FileTime::at(time).unwrap_or(FileTime::MAX).ticks()
}

struct Parsed<'a> {
    flags: u32,
    server: [u8; 8],
    info: &'a [u8],
}
fn parse_challenge(m: &[u8]) -> Result<Parsed<'_>> {
    let bad = Error::Protocol(crate::error::ProxyViolation::Ntlm(
        crate::error::NtlmViolation::Challenge,
    ));
    if m.len() < 48 || &m[..8] != SIGNATURE || m[8..12] != 2u32.to_le_bytes() {
        return Err(bad);
    }
    let u16_at = |i: usize| u16::from_le_bytes([m[i], m[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]]);
    let flags = u32_at(20);
    // OEM strings would need the client's code page.
    if flags & UNICODE == 0 {
        return Err(Error::Unsupported(
            crate::error::Incompatibility::NtlmWithoutUnicode,
        ));
    }
    let mut server = [0; 8];
    server.copy_from_slice(&m[24..32]);
    // The two security buffers refer to the payload, never the header.
    // Some peers omit the version slot when it was not negotiated.
    let header = if flags & VERSION == 0 { 48 } else { 56 };
    let payload = |at| {
        let len = usize::from(u16_at(at));
        let offset = u32_at(at + 4) as usize;
        let invalid = || {
            Error::Protocol(crate::error::ProxyViolation::Ntlm(
                crate::error::NtlmViolation::Challenge,
            ))
        };
        if offset < header {
            return Err(invalid());
        }
        let bytes = m
            .get(offset..)
            .and_then(|rest| rest.get(..len))
            .ok_or_else(invalid)?;
        Ok((offset, bytes))
    };
    if flags & TARGET_INFO == 0 || u16_at(40) == 0 {
        return Err(Error::Protocol(crate::error::ProxyViolation::Ntlm(
            crate::error::NtlmViolation::TargetInfo,
        )));
    }
    let (offset, info) = payload(40)?;
    if flags & REQUEST_TARGET != 0 && u16_at(12) != 0 {
        let (start, name) = payload(12)?;
        if !start.is_multiple_of(2)
            || !unicode_name(name)
            || (start < offset + info.len() && offset < start + name.len())
        {
            return Err(bad);
        }
    }
    Ok(Parsed {
        flags,
        server,
        info,
    })
}

fn unicode_name(bytes: &[u8]) -> bool {
    let (words, rest) = bytes.as_chunks::<2>();
    rest.is_empty()
        && char::decode_utf16(words.iter().copied().map(u16::from_le_bytes))
            .all(|ch| matches!(ch, Ok(c) if c != '\0'))
}

/// MS-NLMP 2.2.2.1. Validate the whole list before using or echoing a pair. A server
/// has to give its NetBIOS names, but a client fails without them only if it wants
/// integrity or confidentiality (section 3.1.5.1.2), of which HTTP uses neither.
fn pairs(info: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    use crate::error::NtlmViolation::{AvPairLength, TargetInfo, Timestamp};
    let invalid = |why| Error::Protocol(crate::error::ProxyViolation::Ntlm(why));
    let mut out = Vec::new();
    let mut rest = info;
    loop {
        let [a, b, c, d, tail @ ..] = rest else {
            return Err(invalid(TargetInfo));
        };
        let id = u16::from_le_bytes([*a, *b]);
        let len = usize::from(u16::from_le_bytes([*c, *d]));
        let (value, next) = tail
            .split_at_checked(len)
            .ok_or_else(|| invalid(TargetInfo))?;
        match id {
            AV_EOL => {
                if len != 0 || !next.is_empty() {
                    return Err(invalid(TargetInfo));
                }
                return Ok(out);
            }
            1..=5 | 9 if !unicode_name(value) => return Err(invalid(TargetInfo)),
            AV_FLAGS if len != 4 => return Err(invalid(AvPairLength)),
            AV_TIMESTAMP if len != 8 => return Err(invalid(Timestamp)),
            10 if len != 16 => return Err(invalid(AvPairLength)),
            _ => {}
        }
        out.push((id, value));
        rest = next;
    }
}

/// The AUTHENTICATE message, MS-NLMP sections 2.2.1.3 and 3.1.5.1.2.
fn authenticate(
    c: &Client,
    challenge: &[u8],
    client: [u8; 8],
    now: Option<u64>,
) -> Result<LoginToken> {
    let p = parse_challenge(challenge)?;
    let mut pairs = pairs(p.info)?;
    let stamp = pairs
        .iter()
        .find(|(id, _)| *id == AV_TIMESTAMP)
        .map(|(_, v)| *v);
    let time = match stamp {
        Some(v) => v.try_into().map_err(|_| {
            Error::Protocol(crate::error::ProxyViolation::Ntlm(
                crate::error::NtlmViolation::Timestamp,
            ))
        })?,
        None => now
            .unwrap_or_else(|| {
                straumr_diagnostics::report!(crate::telemetry::Event::ProxyClockUnavailable);
                filetime(UnixSecond::EPOCH.into())
            })
            .to_le_bytes(),
    };
    // With the server's time the client proves the whole exchange with a MIC.
    let mic = stamp.is_some();
    let flag_value;
    if mic {
        let old = pairs
            .iter()
            .position(|(id, _)| *id == AV_FLAGS)
            .map(|i| pairs.remove(i).1);
        let old = old
            .and_then(|v| v.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        flag_value = (old | 2).to_le_bytes();
        pairs.push((AV_FLAGS, &flag_value[..]));
    }
    let mut info = Vec::new();
    for (id, value) in &pairs {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(
            &u16::try_from(value.len())
                .map_err(|_| {
                    Error::Protocol(crate::error::ProxyViolation::Ntlm(
                        crate::error::NtlmViolation::AvPairLength,
                    ))
                })?
                .to_le_bytes(),
        );
        info.extend_from_slice(value);
    }
    info.extend_from_slice(&[0; 4]);

    let mut blob = vec![1, 1, 0, 0, 0, 0, 0, 0];
    blob.extend_from_slice(&time);
    blob.extend_from_slice(&client);
    blob.extend_from_slice(&[0; 4]);
    blob.extend_from_slice(&info);
    blob.extend_from_slice(&[0; 4]);
    let proof = hmac_md5(&*c.key, &[&p.server, &blob]);
    let mut lm = Zeroizing::new([0; 24]);
    if !mic {
        // LMv2, which is NTLMv2's own. Never the LM hash.
        let code = hmac_md5(&*c.key, &[&p.server, &client]);
        lm[..16].copy_from_slice(&*code);
        lm[16..].copy_from_slice(&client);
    }
    let session = hmac_md5(&*c.key, &[&*proof]);

    let flags = p.flags & FLAGS;
    // Each in the pieces that it is made of, so that the message is the only copy.
    let payload: [[&[u8]; 2]; 5] = [
        [&c.domain, &[]],
        [&c.user, &[]],
        [&[]; 2],
        [&*lm, &[]],
        [&*proof, &blob],
    ];
    let lengths = payload.map(|parts| parts.map(<[u8]>::len).iter().sum::<usize>());
    let header = 88;
    let total = header + lengths.iter().sum::<usize>();
    if total > usize::from(u16::MAX) {
        return Err(Error::Protocol(crate::error::ProxyViolation::Ntlm(
            crate::error::NtlmViolation::Challenge,
        )));
    }
    let mut m = Zeroizing::new(Vec::with_capacity(total));
    m.extend_from_slice(SIGNATURE);
    m.extend_from_slice(&3u32.to_le_bytes());
    let mut offsets = [0usize; 5];
    let mut at = header;
    for (o, len) in offsets.iter_mut().zip(lengths) {
        *o = at;
        at += len;
    }
    let field = |m: &mut Vec<u8>, i: usize| {
        let len = u16::try_from(lengths[i]).expect("NTLM payload is bounded by the checked total");
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(
            &(u32::try_from(offsets[i]).expect("NTLM offsets are bounded by the checked total"))
                .to_le_bytes(),
        );
    };
    // LM, NT, domain, user, workstation, then no encrypted session key.
    for i in [3, 4, 0, 1, 2] {
        field(&mut m, i);
    }
    m.extend_from_slice(&[0, 0, 0, 0]);
    m.extend_from_slice(
        &u32::try_from(total)
            .map_err(|_| {
                Error::Protocol(crate::error::ProxyViolation::Ntlm(
                    crate::error::NtlmViolation::Challenge,
                ))
            })?
            .to_le_bytes(),
    );
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(if flags & VERSION == 0 {
        &[0; 8]
    } else {
        &OS_VERSION
    });
    m.extend_from_slice(&[0; 16]);
    for part in payload.as_flattened() {
        m.extend_from_slice(part);
    }
    debug_assert_eq!(m.len(), total);
    if mic {
        let code = hmac_md5(&*session, &[&c.negotiate, challenge, &m]);
        m[72..88].copy_from_slice(&*code);
    }
    Ok(m.into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn replacement_and_abandonment_contain_the_last_clock_drop() {
        let (payload, drops) = straumr_test_wait::hostile::Payload::counted();
        let clock = |payload| {
            straumr_test_support::HandClock::asked(move |_| {
                let _keep = &payload;
            })
        };
        let login = Ntlm::new(LoginPolicy::new(["listed"]).unwrap())
            .with_sources(Default::default(), clock(payload.another()));
        let login = login.with_sources(Default::default(), clock(payload));
        assert_eq!(drops.count(), 1);
        drop(login);
        assert_eq!(drops.count(), 2);
    }

    #[test]
    fn recognize_generated_negotiate() {
        let message = negotiate();
        assert!(crate::auth::begins_ntlm(&message));
        assert!(crate::auth::begins_ntlm(
            &[b"wrapped".as_slice(), &message].concat()
        ));
    }

    use super::*;
    use crate::util::hex;
    use straumr_test_base::{from_hex, from_hex_vec};

    /// MS-NLMP section 4.2.4's CHALLENGE_MESSAGE.
    fn spec_challenge() -> Vec<u8> {
        from_hex_vec(
            "4e544c4d53535000 02000000 0c000c00 38000000 33828ae2 0123456789abcdef
             0000000000000000 24002400 44000000 06007017 0000000f
             530065007200760065007200
             02000c0044006f006d00610069006e00 01000c0053006500720076006500720000000000",
        )
    }
    fn spec_client() -> Client {
        Client::new(&Credentials::new("Domain\\User", "Password")).unwrap()
    }

    #[test]
    fn ms_nlmp_4_2_4_ntlmv2() {
        let c = spec_client();
        assert_eq!(hex(&*c.key), "0c868a403bfd7a93a3001ef22ef02e3f");
        let m = authenticate(&c, &spec_challenge(), [0xaa; 8], Some(0)).unwrap();
        let field = |at: usize| {
            let len = usize::from(u16::from_le_bytes([m[at], m[at + 1]]));
            let off = u32::from_le_bytes(m[at + 4..at + 8].try_into().unwrap()) as usize;
            &m[off..off + len]
        };
        // LMv2 and NTProofStr, as section 4.2.4.2 gives them.
        assert_eq!(
            hex(field(12)),
            "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
        );
        assert_eq!(hex(&field(20)[..16]), "68cd0ab851e51c96aabc927bebef6a1c");
        assert_eq!(field(28), &utf16("Domain")[..]);
        assert_eq!(field(36), &utf16("User")[..]);
        let proof = &field(20)[..16];
        assert_eq!(
            hex(&*hmac_md5(&*c.key, &[proof])),
            "8de40ccadbc14a82f15cb0ad0de95ca3",
            "session base key"
        );
        assert_eq!(&m[72..88], &[0; 16], "no MIC without the server's time");
        assert!(
            !m.windows(16)
                .any(|w| w == &Md4::digest(&utf16("Password"))[..])
        );
    }
    #[test]
    fn server_time_brings_a_mic_and_no_lm() {
        let c = spec_client();
        // The spec's challenge with MsvAvTimestamp added.
        let mut ch = spec_challenge();
        ch.truncate(ch.len() - 4);
        ch.extend_from_slice(&from_hex_vec("0700 0800 0102030405060708 00000000"));
        ch[40] += 12;
        ch[42] += 12;
        let (m, events) =
            straumr_diagnostics::gather(|| authenticate(&c, &ch, [0xaa; 8], None).unwrap());
        assert!(events.is_empty());
        let (_, events) = straumr_diagnostics::gather(|| {
            authenticate(&c, &spec_challenge(), [0xaa; 8], None).unwrap()
        });
        assert_eq!(events, [crate::telemetry::Event::ProxyClockUnavailable]);
        assert_eq!(filetime(UnixSecond::MAX.into()), u64::MAX);
        let lm_off = u32::from_le_bytes(m[16..20].try_into().unwrap()) as usize;
        assert_eq!(&m[lm_off..lm_off + 24], &[0; 24]);
        assert_ne!(&m[72..88], &[0; 16]);
        // The MIC covers all three messages with its own place zeroed.
        let mut zeroed = m.to_vec();
        zeroed[72..88].fill(0);
        let nt_off = u32::from_le_bytes(m[24..28].try_into().unwrap()) as usize;
        let proof = &m[nt_off..nt_off + 16];
        let key = hmac_md5(&*c.key, &[proof]);
        assert_eq!(*hmac_md5(&*key, &[&c.negotiate, &ch, &zeroed]), m[72..88]);
        // The blob carries the server's time and MsvAvFlags with the MIC bit.
        let blob = &m[nt_off + 16..];
        assert_eq!(blob[8..16], from_hex::<8>("0102030405060708"));
        let flags = from_hex_vec("0600 0400 02000000");
        assert!(blob.windows(8).any(|w| w == flags));
    }
    #[test]
    fn broken_challenges_are_refused() {
        let c = spec_client();
        let ch = spec_challenge();
        assert!(authenticate(&c, &ch[..47], [0; 8], Some(0)).is_err());
        let mut oem = ch.clone();
        oem[20] &= !1;
        assert!(matches!(
            authenticate(&c, &oem, [0; 8], Some(0)),
            Err(Error::Unsupported(
                crate::Incompatibility::NtlmWithoutUnicode
            ))
        ));
        let mut long = ch.clone();
        long[40] = 0xff;
        assert!(authenticate(&c, &long, [0; 8], Some(0)).is_err());
        let mut no_eol = ch.clone();
        no_eol.truncate(no_eol.len() - 4);
        no_eol[40] -= 4;
        no_eol[42] -= 4;
        assert!(authenticate(&c, &no_eol, [0; 8], Some(0)).is_err());
    }
    #[test]
    fn a_failed_challenge_gives_out_no_proof() {
        let mut c = spec_client();
        assert_eq!(c.initial().unwrap().proof, Proof::None);
        assert!(c.respond(&[]).is_err());
        assert!(matches!(c.state, State::Failed));
        assert!(c.respond(&spec_challenge()).is_err());
        assert!(matches!(c.state, State::Failed));
    }

    #[test]
    fn negotiate_then_authenticate_once() {
        let mut c = spec_client();
        let first = c.initial().unwrap().token;
        assert_eq!(&first[..12], b"NTLMSSP\0\x01\0\0\0");
        assert_eq!(u32::from_le_bytes(first[12..16].try_into().unwrap()), FLAGS);
        assert_eq!(c.respond(&spec_challenge()).unwrap().proof, Proof::Complete);
        assert!(c.respond(&spec_challenge()).is_err());
    }

    #[test]
    fn target_info_has_one_exact_terminator_and_fixed_width_flags() {
        let names = "0100 0200 6100 0200 0200 6200";
        assert!(pairs(&from_hex_vec(&format!("{names} 00000000"))).is_ok());
        for bytes in [
            "0000 0100 00",
            "0000 0000 0000 0000",
            "0600 0100 01 0000 0000",
            "0300 0100 01 00000000",
            "0700 0400 00000000 00000000",
            "0a00 0100 00 00000000",
        ] {
            assert!(
                pairs(&from_hex_vec(&format!("{names} {bytes}"))).is_err(),
                "{bytes}"
            );
        }
        assert!(pairs(&[]).is_err());
    }

    /// Nothing is signed or sealed here, so a name that is missing is no reason to
    /// fail. What came is echoed.
    #[test]
    fn a_challenge_without_both_names_is_answered() {
        let list = from_hex_vec("0200 0200 6200 00000000");
        assert_eq!(pairs(&list).unwrap(), [(2, &b"b\0"[..])]);
        assert!(pairs(&from_hex_vec("0100 0200 6100 00000000")).is_ok());
        let mut ch = spec_challenge();
        ch.truncate(68);
        ch.extend_from_slice(&list);
        (ch[40], ch[42]) = (10, 10);
        let message = authenticate(&spec_client(), &ch, [0; 8], Some(0)).unwrap();
        assert!(message.windows(list.len()).any(|w| w == list));
    }

    #[test]
    fn the_user_is_uppercased_unit_by_unit() {
        for (user, upper) in [
            ("J\u{f8}rgen", "J\u{d8}RGEN"),
            ("wei\u{df}", "WEI\u{df}"),
            ("\u{10428}x", "\u{10428}X"),
        ] {
            assert_eq!(user.chars().map(uppercase).collect::<String>(), upper);
        }
        let key = ntowf_v2("wei\u{df}", "Domain", "Password");
        let nt = Md4::digest(&utf16("Password"));
        assert_eq!(*key, *hmac_md5(&nt[..], &[&utf16("WEI\u{df}Domain")]));
    }

    #[test]
    fn security_buffers_must_fit_in_the_payload() {
        let mut ch = spec_challenge();
        ch[20] |= u8::try_from(REQUEST_TARGET).unwrap();
        assert!(parse_challenge(&ch).is_ok());
        for (field, value) in [(16, 0), (16, 57), (12, 11), (16, 68), (44, 32), (16, 255)] {
            let mut changed = ch.clone();
            changed[field] = value;
            assert!(parse_challenge(&changed).is_err(), "{field} {value}");
        }
    }

    #[test]
    fn authenticate_omits_the_version_when_not_negotiated() {
        let mut ch = spec_challenge();
        ch[23] &= !2;
        ch[48..56].fill(0);
        let message = authenticate(&spec_client(), &ch, [0; 8], Some(0)).unwrap();
        assert_eq!(&message[64..72], &[0; 8]);
    }

    #[test]
    fn direct_start_enforces_login_policy() {
        let client = Ntlm::new(LoginPolicy::new(["listed"]).unwrap());
        for url in ["https://u:p@other", "http://u:p@listed"] {
            let proxy = Proxy::parse(url).unwrap();
            assert!(client.start(LoginScheme::Ntlm, &proxy).is_err());
        }
    }
}
