//! Uncompressed NIST ECDHE point validation for TLS.
use crate::ec::{BoxedEcdsaPublicKey, CurveId};
use crate::tls::Error;
/// Length of an uncompressed SEC1 point on `curve`: `0x04 ‖ X ‖ Y`.
fn point_len(curve: CurveId) -> usize {
    1 + 2 * curve.field_len()
}

/// Parses a peer's ECDHE share as an uncompressed point on `curve`
/// (RFC 8446 §4.2.8.2), validating it as described in the module docs.
pub(crate) fn peer_point(curve: CurveId, bytes: &[u8]) -> Result<BoxedEcdsaPublicKey, Error> {
    // `from_sec1` also decodes the compressed forms (`0x02`/`0x03`), which
    // TLS 1.3 does not allow: pin the form and the length first.
    if bytes.len() != point_len(curve) || bytes[0] != 0x04 {
        return Err(Error::IllegalParameter);
    }
    BoxedEcdsaPublicKey::from_sec1(curve, bytes).map_err(|_| Error::IllegalParameter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::{
        ec::BoxedEcdhPrivateKey,
        rng::RngCore,
        tls::{conn::wipe, crypto::Secret},
    };
    use alloc::vec::Vec;

    fn rng(tag: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(tag, b"kex-tests", &[])
    }

    fn assert_illegal<T>(r: Result<T, Error>) {
        match r {
            Err(Error::IllegalParameter) => {}
            Err(e) => panic!("expected IllegalParameter, got {e:?}"),
            Ok(_) => panic!("expected IllegalParameter, got Ok"),
        }
    }

    /// `sk · peer`: the x-coordinate of the shared point, `field_len` bytes
    /// (RFC 8446 §7.4.2). The caller owns - and wipes - the returned buffer.
    fn ecdh(sk: &BoxedEcdhPrivateKey, peer: &BoxedEcdsaPublicKey) -> Result<Vec<u8>, Error> {
        // Only the identity fails here, which a validated point on a
        // prime-order curve and a scalar in `[1, n-1]` cannot produce.
        sk.diffie_hellman(peer).map_err(|_| Error::IllegalParameter)
    }

    /// Client side of a plain ECDHE group served by the boxed curves
    /// (secp521r1): the shared secret with the server's share.
    pub(crate) fn ecdhe_client(
        sk: &BoxedEcdhPrivateKey,
        server_share: &[u8],
    ) -> Result<Secret, Error> {
        let peer = peer_point(sk.curve(), server_share)?;
        let mut shared = ecdh(sk, &peer)?;
        let secret = Secret::new(&shared);
        wipe(&mut shared);
        Ok(secret)
    }

    /// Server side of a plain ECDHE group served by the boxed curves
    /// (secp521r1): validates the client's share, draws an ephemeral key and
    /// returns `(server share, shared secret)`.
    pub(crate) fn ecdhe_server<R: RngCore>(
        curve: CurveId,
        rng: &mut R,
        client_share: &[u8],
    ) -> Result<(Vec<u8>, Secret), Error> {
        // Validate before generating anything: a hostile share costs a curve
        // check, not a key generation.
        let peer = peer_point(curve, client_share)?;
        let sk = BoxedEcdhPrivateKey::try_generate(curve, rng).map_err(Error::Entropy)?;
        let mut shared = ecdh(&sk, &peer)?;
        let secret = Secret::new(&shared);
        wipe(&mut shared);
        Ok((sk.public_key().to_sec1(), secret))
    }

    #[test]
    fn p521_ecdhe_agrees() {
        let mut r = rng(b"p521");
        let ec = BoxedEcdhPrivateKey::try_generate(CurveId::P521, &mut r).unwrap();
        let cshare = ec.public_key().to_sec1();
        assert_eq!(cshare.len(), 133);
        let (sshare, s_secret) = ecdhe_server(CurveId::P521, &mut r, &cshare).unwrap();
        assert_eq!(sshare.len(), 133);
        let c_secret = ecdhe_client(&ec, &sshare).unwrap();
        assert_eq!(c_secret.as_slice(), s_secret.as_slice());
        // RFC 8446 §7.4.2: the x-coordinate at the full field width.
        assert_eq!(c_secret.as_slice().len(), 66);
    }

    /// Hostile EC shares: wrong length, all-zero, the compressed form, a
    /// coordinate that is not a field element, a point off the curve.
    #[test]
    fn rejects_bad_points() {
        let mut r = rng(b"bad-points");
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let ec = BoxedEcdhPrivateKey::try_generate(curve, &mut r).unwrap();
            let good = ec.public_key().to_sec1();
            let flen = curve.field_len();

            let mut cases: Vec<Vec<u8>> = Vec::new();
            cases.push(Vec::new());
            cases.push(good[..good.len() - 1].to_vec());
            let mut long = good.clone();
            long.push(0);
            cases.push(long);
            // All-zero: no SEC1 tag at all (the identity's one-byte
            // encoding padded out, as a confused peer might send).
            cases.push(alloc::vec![0u8; good.len()]);
            // (0, 0) under the right tag is not on the curve (b != 0).
            let mut zero_xy = alloc::vec![0u8; good.len()];
            zero_xy[0] = 0x04;
            cases.push(zero_xy);
            // Compressed form of a valid point.
            let mut compressed = good[..1 + flen].to_vec();
            compressed[0] = 0x02 | (good[good.len() - 1] & 1);
            cases.push(compressed);
            // Compressed tag at the uncompressed length.
            let mut tagged = good.clone();
            tagged[0] = 0x02;
            cases.push(tagged);
            // x = 2^(8·flen) − 1 ≥ p.
            let mut big_x = good.clone();
            big_x[1..1 + flen].fill(0xff);
            cases.push(big_x);
            // Off the curve: y + 1 (mod 256 in the last byte).
            let mut off = good.clone();
            let last = off.len() - 1;
            off[last] ^= 1;
            cases.push(off);

            for case in &cases {
                assert_illegal(ecdhe_client(&ec, case));
                assert_illegal(ecdhe_server(curve, &mut r, case));
            }
        }
    }
}
