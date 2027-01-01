use super::*;

#[test]
fn inventory() {
    for codec in Codec::NAMED.iter().copied().chain(
        ParameterSet::ALL
            .iter()
            .copied()
            .map(|set| Codec::Fixed(Fixed::MlDsa(set))),
    ) {
        assert_eq!(Codec::of(codec.oid()), Some(codec));
        assert_eq!(codec.private().is_none(), codec == Codec::RsaPss);
    }
    assert_eq!(Codec::of(id::ID_ED25519), None);
}
