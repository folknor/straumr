//! RFC 10042. K is a string even when its first bit is set.
use super::*;
use straumr_crypto::{
    ec::{X25519PrivateKey, X25519PublicKey},
    mlkem::{KeySeeds, MlKem768Ciphertext, MlKem768DecapsKey, SeedMaterial},
};

pub(super) struct Hybrid {
    kem: MlKem768DecapsKey,
    curve: X25519PrivateKey,
    public: Vec<u8>,
}
impl Hybrid {
    pub(super) fn start(rng: &mut impl CryptoRng) -> Result<Self> {
        let mut coins = Zeroizing::new([0; 96]);
        rng.try_fill_bytes(&mut *coins)
            .map_err(|_| Error::Entropy)?;
        Self::from_coins(&coins)
    }
    fn from_coins(coins: &[u8; 96]) -> Result<Self> {
        let (d, rest) = coins.split_first_chunk::<32>().ok_or(Error::Length)?;
        let (z, x) = rest.split_first_chunk::<32>().ok_or(Error::Length)?;
        let (kem, pk) = MlKem768DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial { d, z }));
        let curve = X25519PrivateKey::from_bytes(x.try_into().map_err(|_| Error::Length)?);
        let mut public = pk.to_bytes().to_vec();
        public.extend(curve.public_key().to_bytes());
        Ok(Self { kem, curve, public })
    }
    pub(super) fn init(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new(1221)?;
        w.byte(30)?;
        w.string(&self.public)?;
        Ok(w.finish().to_vec())
    }
    pub(super) fn finish(
        self,
        mut transcript: Sha256,
        host: &[u8],
        reply: &[u8],
    ) -> Result<Agreement> {
        let (ct, point) = reply.split_first_chunk::<1088>().ok_or(Error::Length)?;
        let point = X25519PublicKey::from_bytes(point.try_into().map_err(|_| Error::Length)?);
        let x = self
            .curve
            .diffie_hellman(&point)
            .map_err(|_| Error::Agreement)?;
        let mut hash = Sha256::new();
        hash.update(&self.kem.decapsulate(&MlKem768Ciphertext::from_bytes(*ct)));
        hash.update(&x);
        let secret = hash.finalize_secret();
        for field in [host, &self.public, reply, &secret[..]] {
            string(&mut transcript, field)?;
        }
        Ok(Agreement {
            secret,
            h: transcript.finalize(),
        })
    }
}

fn string(hash: &mut Sha256, field: &[u8]) -> Result<()> {
    hash.update(
        &u32::try_from(field.len())
            .map_err(|_| Error::Length)?
            .to_be_bytes(),
    );
    hash.update(field);
    Ok(())
}
pub(super) fn transcript(fields: [&[u8]; 4]) -> Result<Sha256> {
    let mut hash = Sha256::new();
    for field in fields {
        string(&mut hash, field)?;
    }
    Ok(hash)
}
pub(super) struct Agreement {
    secret: Zeroizing<[u8; 32]>,
    pub(super) h: [u8; 32],
}
impl Agreement {
    // RFC 4253 §7.2. All supported IVs and keys fit one digest.
    pub(super) fn derive(&self, label: u8, session: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let mut hash = Sha256::new();
        string(&mut hash, &self.secret[..])?;
        hash.update(&self.h);
        hash.update(&[label]);
        hash.update(session);
        Ok(hash.finalize_secret())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn foreign_exchanges() {
        for (bytes, coins) in [
            (
                &include_bytes!("../../testdata/go.bin")[..],
                include_bytes!("../../testdata/go.coins"),
            ),
            (
                &include_bytes!("../../testdata/openssh.bin")[..],
                include_bytes!("../../testdata/openssh.coins"),
            ),
        ] {
            let [vc, vs, ic, is, host, qc, qs, k, h] = wire::decode(bytes, |r| {
                let mut fields = [&[][..]; 9];
                for field in &mut fields {
                    *field = r.string()?;
                }
                Ok(fields)
            })
            .unwrap();
            let start = || Hybrid::from_coins(coins).unwrap();
            let prefix = || transcript([vc, vs, ic, is]).unwrap();
            assert_eq!(start().public, qc);
            let agreement = start().finish(prefix(), host, qs).unwrap();
            assert_eq!(&agreement.secret[..], k);
            assert_eq!(agreement.h, h);
            for invalid in [&qs[..1119], &[0; 1121], &[0; 1120]] {
                assert!(start().finish(prefix(), host, invalid).is_err());
            }
        }
    }
}

#[cfg(straumr_sftp_peer)]
pub(super) fn respond(mut transcript: Sha256, host: &[u8], init: &[u8]) -> (Agreement, Vec<u8>) {
    use straumr_crypto::mlkem::MlKem768EncapsKey;
    let (public, point) = init.split_first_chunk::<1184>().unwrap();
    let (ct, shared) = MlKem768EncapsKey::from_bytes_validated(*public)
        .unwrap()
        .try_encapsulate(&mut straumr_base::entropy::OsRng)
        .unwrap();
    let curve = X25519PrivateKey::from_bytes(&[7; 32]);
    let x = curve
        .diffie_hellman(&X25519PublicKey::from_bytes(point.try_into().unwrap()))
        .unwrap();
    let mut reply = ct.to_bytes().to_vec();
    reply.extend(curve.public_key().to_bytes());
    let mut hash = Sha256::new();
    hash.update(&shared);
    hash.update(&x);
    let secret = hash.finalize_secret();
    for field in [host, init, &reply, &secret[..]] {
        string(&mut transcript, field).unwrap();
    }
    (
        Agreement {
            secret,
            h: transcript.finalize(),
        },
        reply,
    )
}
