use super::*;

#[test]
fn peer_debug_omits_addresses() {
    for address in ["192.0.2.34:51723", "[2001:db8::ad]:51723"] {
        let socket = address.parse().unwrap();
        let peer = Peer::Tcp(socket);
        assert_eq!(format!("{peer:?} {peer:#?}"), "Tcp(..) Tcp(..)");
        assert!(matches!(peer,Peer::Tcp(actual) if actual==socket));
    }
}
