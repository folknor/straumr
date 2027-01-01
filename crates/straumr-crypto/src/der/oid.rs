//! OBJECT IDENTIFIER, held as its DER contents.

use super::Error;
use alloc::borrow::Cow;
use alloc::vec::Vec;

/// An object identifier: the contents of its DER encoding, borrowed.
///
/// Whatever its arcs are, DER has one encoding of them, and there is no value of this type
/// that is not one. So two identifiers are the same exactly if they are equal here, however
/// large their arcs are. The order is that of the bytes and says nothing about the numbers.
///
/// [`oid!`](crate::oid!) writes a constant, which can be a pattern in a `match`,
/// [`Reader::read_oid`](super::Reader::read_oid) reads one, and [`OidBuf`] owns one.
/// It is shown as numbers with dots, or as `0x` and its contents if an arc is beyond [`u128`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid<'a>(&'a [u8]);

impl<'a> Oid<'a> {
    /// The identifier with these contents, without tag and length.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if they are empty, end within an arc, or have an arc with a
    /// leading zero (X.690 §8.19).
    pub const fn from_body(body: &'a [u8]) -> Result<Self, Error> {
        let mut within = false;
        let mut at = 0;
        while at < body.len() {
            if !within && body[at] == 0x80 {
                return Err(Error::Malformed);
            }
            within = body[at] & 0x80 != 0;
            at += 1;
        }
        if within || body.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self(body))
    }

    /// The contents of its encoding, without tag and length.
    pub const fn body(self) -> &'a [u8] {
        self.0
    }

    /// Its arcs as numbers, or `None` if one of them is beyond [`u128`]. A UUID under 2.25 is
    /// not. To compare identifiers, compare them as they are.
    pub fn arcs(self) -> Option<Vec<u128>> {
        let mut arcs = Vec::new();
        // A value apart from its last seven bits, since the first one can take 129.
        let mut high: u128 = 0;
        for &octet in self.0 {
            let low = octet & 0x7f;
            if octet & 0x80 != 0 {
                if high >> 121 != 0 {
                    return None;
                }
                high = high << 7 | u128::from(low);
                continue;
            }
            // The first two arcs share one value (§8.19.4).
            let low = match (arcs.is_empty(), high, low) {
                (false, ..) => low,
                (true, 0, 0..80) => {
                    arcs.push(u128::from(low / 40));
                    low % 40
                }
                (true, _, 80..) => {
                    arcs.push(2);
                    low - 80
                }
                (true, ..) => {
                    arcs.push(2);
                    high -= 1;
                    low + 128 - 80
                }
            };
            if high >> 121 != 0 {
                return None;
            }
            arcs.push(high << 7 | u128::from(low));
            high = 0;
        }
        Some(arcs)
    }

    /// The encoding of the arcs that come after those of `ancestor`, or `None` if this is
    /// not below it. It is empty for `ancestor` itself. An arc below 128 is one octet of that
    /// value, and of the octets of a larger one all but the last have the top bit set.
    pub fn below(self, ancestor: Oid<'_>) -> Option<&'a [u8]> {
        // Both end where an arc does, so what is left begins with one.
        self.0.strip_prefix(ancestor.0)
    }

    /// How long the contents for these arcs are, or `None` if no identifier has them.
    /// It is for [`oid!`](crate::oid!).
    #[doc(hidden)]
    pub const fn body_len(arcs: &[u128]) -> Option<usize> {
        if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
            return None;
        }
        let mut len = 0;
        let mut index = 0;
        while index + 1 < arcs.len() {
            len += octets_before_last(encoded_value(arcs, index).0) + 1;
            index += 1;
        }
        Some(len)
    }

    /// The contents for arcs that have the [length](Self::body_len) `N`.
    /// It is for [`oid!`](crate::oid!).
    #[doc(hidden)]
    pub const fn body_of<const N: usize>(arcs: &[u128]) -> [u8; N] {
        let mut out = [0; N];
        write_body(arcs, &mut out);
        out
    }
}

/// The value at `index` that is encoded for `arcs`, as its last seven bits and what is before
/// them. The first value is `40 * arcs[0] + arcs[1]` and the others are the arcs after that.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the first arc is at most 2, and the other casts are of seven bits"
)]
const fn encoded_value(arcs: &[u128], index: usize) -> (u128, u8) {
    let arc = arcs[index + 1];
    let first = if index == 0 { 40 * arcs[0] as u8 } else { 0 };
    let low = (arc & 0x7f) as u8 + first;
    ((arc >> 7) + (low >> 7) as u128, low & 0x7f)
}

/// How many groups of seven bits `high` takes, none for zero.
const fn octets_before_last(high: u128) -> usize {
    (u128::BITS - high.leading_zeros()).div_ceil(7) as usize
}

/// Writes the contents for `arcs`, which have the length of `out`.
const fn write_body(arcs: &[u128], out: &mut [u8]) {
    let (mut index, mut at) = (0, 0);
    while index + 1 < arcs.len() {
        let (high, low) = encoded_value(arcs, index);
        let mut left = octets_before_last(high);
        while left > 0 {
            left -= 1;
            out[at] = 0x80 | (high >> (7 * left) & 0x7f) as u8;
            at += 1;
        }
        out[at] = low;
        at += 1;
        index += 1;
    }
}

impl core::fmt::Display for Oid<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(arcs) = self.arcs() else {
            f.write_str("0x")?;
            return self.0.iter().try_for_each(|octet| write!(f, "{octet:02x}"));
        };
        for (index, arc) in arcs.iter().enumerate() {
            write!(f, "{}{arc}", if index == 0 { "" } else { "." })?;
        }
        Ok(())
    }
}

/// Short identifiers use dotted notation. Longer ones show only the size.
impl core::fmt::Debug for Oid<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.len() > 32 {
            return write!(f, "Oid({} bytes)", self.0.len());
        }
        core::fmt::Display::fmt(self, f)
    }
}

/// An [`Oid`] that is owned, or borrowed for good.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OidBuf(Cow<'static, [u8]>);

impl OidBuf {
    /// A constant, without a copy.
    pub const fn from_static(oid: Oid<'static>) -> Self {
        Self(Cow::Borrowed(oid.0))
    }

    /// The identifier with these arcs, such as from a configuration file. For arcs that are
    /// known when the program is compiled there is [`oid!`](crate::oid!).
    ///
    /// # Errors
    ///
    /// [`InvalidOidArcs`] if there is none: with fewer than two arcs, a first one above 2, or
    /// a second one of 40 or more under 0 or 1 (X.690 §8.19.4).
    pub fn from_arcs(arcs: &[u128]) -> Result<Self, InvalidOidArcs> {
        let mut body = alloc::vec![0; Oid::body_len(arcs).ok_or(InvalidOidArcs)?];
        write_body(arcs, &mut body);
        Ok(Self(Cow::Owned(body)))
    }

    /// The identifier.
    pub fn as_oid(&self) -> Oid<'_> {
        Oid(&self.0)
    }
}

impl From<Oid<'_>> for OidBuf {
    fn from(oid: Oid<'_>) -> Self {
        Self(Cow::Owned(oid.0.to_vec()))
    }
}

impl PartialEq<Oid<'_>> for OidBuf {
    fn eq(&self, other: &Oid<'_>) -> bool {
        self.as_oid() == *other
    }
}

impl PartialEq<OidBuf> for Oid<'_> {
    fn eq(&self, other: &OidBuf) -> bool {
        *self == other.as_oid()
    }
}

/// As the [`Oid`] is.
impl core::fmt::Display for OidBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.as_oid(), f)
    }
}

/// As the [`Oid`] is.
impl core::fmt::Debug for OidBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&self.as_oid(), f)
    }
}

/// No object identifier has the arcs that were given ([`OidBuf::from_arcs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidOidArcs;

impl core::fmt::Display for InvalidOidArcs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no object identifier has these arcs")
    }
}

impl core::error::Error for InvalidOidArcs
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidOidArcs {}

/// The [`Oid`](crate::der::Oid) with these arcs, as a constant.
///
/// ```
/// use straumr_crypto::{der::Oid, oid};
///
/// const COMMON_NAME: Oid<'static> = oid!(2, 5, 4, 3);
///
/// fn is_common_name(oid: Oid<'_>) -> bool {
///     matches!(oid, COMMON_NAME)
/// }
/// assert!(is_common_name(Oid::from_body(&[0x55, 4, 3]).unwrap()));
/// assert_eq!(COMMON_NAME.to_string(), "2.5.4.3");
/// ```
///
/// Arcs that no identifier has do not compile, nor do numbers that are known only at run
/// time:
///
/// ```compile_fail
/// straumr_crypto::oid!(1);
/// ```
/// ```compile_fail
/// straumr_crypto::oid!(3, 1);
/// ```
/// ```compile_fail
/// straumr_crypto::oid!(1, 40);
/// ```
/// ```compile_fail
/// straumr_crypto::oid!(1, 2, -3);
/// ```
/// ```compile_fail
/// let arc = 3;
/// straumr_crypto::oid!(1, 2, arc);
/// ```
#[macro_export]
macro_rules! oid {
    ($($arc:expr),* $(,)?) => {{
        // Named const items here would shadow names in the caller's arc expressions.
        const {
            let body = const {
                &$crate::der::Oid::body_of::<{
                    $crate::der::Oid::body_len(&[$($arc),*])
                        .expect("no object identifier has these arcs")
                }>(&[$($arc),*])
            };
            match $crate::der::Oid::from_body(body) {
                ::core::result::Result::Ok(oid) => oid,
                ::core::result::Result::Err(_) => {
                    ::core::panic!("no object identifier has these arcs")
                }
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::super::encode_oid;
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn arc_expressions_use_the_callers_constants() {
        const ARCS: [u128; 2] = [1, 2];
        const LEN: u128 = 3;
        const BODY: u128 = 4;
        const OID: u128 = 5;
        const ID: Oid<'static> = crate::oid!(ARCS[0], ARCS[1], LEN, BODY, OID);
        assert_eq!(ID.body(), &[42, 3, 4, 5]);
    }

    /// The numbers, the encoding and the text say the same, whichever one begins with.
    #[test]
    fn arcs_and_contents_are_one_identifier() {
        const MAX: u128 = u128::MAX;
        let all_ones = |first: &[u8], last: u8| [first, &[0xff; 17], &[last]].concat();
        for (arcs, body) in [
            (
                &[1, 2, 840, 113549, 1, 1, 1][..],
                alloc::vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1],
            ),
            (&[2, 5, 4, 3], alloc::vec![0x55, 4, 3]),
            (&[0, 0], alloc::vec![0]),
            (&[1, 39], alloc::vec![79]),
            (&[2, 0], alloc::vec![80]),
            (&[2, 47], alloc::vec![127]),
            // Not 3.0, as by a division by 40.
            (&[2, 40, 5], alloc::vec![120, 5]),
            (&[2, 48], alloc::vec![0x81, 0]),
            (&[2, 175], alloc::vec![0x81, 0x7f]),
            (&[2, 176], alloc::vec![0x82, 0]),
            (&[2, 999, 3], alloc::vec![0x88, 0x37, 3]),
            (
                &[1, 2, u64::MAX as u128],
                [&[0x2a, 0x81][..], &[0xff; 8], &[0x7f]].concat(),
            ),
            (
                &[1, 2, u64::MAX as u128 + 1],
                [&[0x2a, 0x82][..], &[0x80; 8], &[0]].concat(),
            ),
            (&[2, 25, MAX], all_ones(&[0x69, 0x83], 0x7f)),
            // The first value has 129 bits from here on.
            (&[2, MAX - 80], all_ones(&[0x83], 0x7f)),
            (&[2, MAX - 79], [&[0x84][..], &[0x80; 17], &[0]].concat()),
            (&[2, MAX], [&[0x84][..], &[0x80; 17], &[0x4f]].concat()),
        ] {
            let owned = OidBuf::from_arcs(arcs).unwrap();
            let read = Oid::from_body(&body).unwrap();
            assert_eq!(owned, read, "{arcs:?}");
            assert_eq!(read.body(), body);
            assert_eq!(read.arcs().as_deref(), Some(arcs));
            let text: Vec<_> = arcs.iter().map(ToString::to_string).collect();
            assert_eq!(read.to_string(), text.join("."));
            assert_eq!(alloc::format!("{owned:?}"), text.join("."));
        }
        assert_eq!(
            crate::oid!(2, 25, MAX),
            OidBuf::from_arcs(&[2, 25, MAX]).unwrap()
        );
    }

    /// Every first value of one and two octets and some of three.
    #[test]
    fn every_first_value_is_two_arcs() {
        for value in 0..20_000u128 {
            let arcs = match value {
                0..80 => [value / 40, value % 40, 7],
                _ => [2, value - 80, 7],
            };
            let oid = OidBuf::from_arcs(&arcs).unwrap();
            assert_eq!(oid.as_oid().arcs().as_deref(), Some(&arcs[..]));
        }
    }

    #[test]
    fn arcs_without_an_identifier_are_refused() {
        for arcs in [
            &[][..],
            &[1],
            &[2],
            &[3, 1],
            &[u128::MAX, 1],
            &[0, 40],
            &[1, 40],
            &[1, u128::MAX, 1],
        ] {
            assert_eq!(OidBuf::from_arcs(arcs), Err(InvalidOidArcs), "{arcs:?}");
        }
    }

    /// One encoding is taken of each, whatever the size of an arc.
    #[test]
    fn other_encodings_are_refused() {
        for body in [
            &[][..],
            &[0x80],
            &[0x80, 1],
            &[0x2a, 0x86],
            &[0x2a, 0x80, 1],
            &[0x2a, 1, 0x80],
            &[0xff; 40],
        ] {
            assert_eq!(Oid::from_body(body), Err(Error::Malformed), "{body:02x?}");
        }
        assert!(Oid::from_body(&[0x2a, 0x81, 0x80, 1]).is_ok());
    }

    /// An arc beyond what numbers can say is still an identifier like any other.
    #[test]
    fn an_arc_can_be_of_any_size() {
        let two_to_the_128 = [&[0x2a, 0x84][..], &[0x80; 17], &[0]].concat();
        // The first one that is too large in the place of two arcs.
        let joint = [&[0x84][..], &[0x80; 17], &[0x50]].concat();
        let long = [&[0x69, 0x81][..], &[0xff; 300], &[0x7f]].concat();
        for body in [&two_to_the_128, &joint, &long] {
            let oid = Oid::from_body(body).unwrap();
            assert_eq!(oid.arcs(), None);
            let hex: Vec<_> = body.iter().map(|b| alloc::format!("{b:02x}")).collect();
            assert_eq!(oid.to_string(), alloc::format!("0x{}", hex.concat()));
            assert_eq!(encode_oid(oid)[0], super::super::tag::OID);
            let mut other = body.clone();
            *other.last_mut().unwrap() ^= 1;
            assert_ne!(oid, Oid::from_body(&other).unwrap());
        }
    }

    #[test]
    fn what_is_below_an_identifier() {
        let parent = crate::oid!(1, 3, 14, 3, 2);
        assert_eq!(parent.below(parent), Some(&[][..]));
        assert_eq!(
            crate::oid!(1, 3, 14, 3, 2, 26).below(parent),
            Some(&[26][..])
        );
        let far = crate::oid!(1, 3, 14, 3, 2, 300, 1);
        assert_eq!(far.below(parent), Some(&[0x82, 0x2c, 1][..]));
        for other in [
            crate::oid!(1, 3, 14, 3),
            crate::oid!(1, 3, 14, 3, 300),
            crate::oid!(1, 3, 14, 4, 2),
        ] {
            assert_eq!(other.below(parent), None, "{other}");
        }
    }
}
