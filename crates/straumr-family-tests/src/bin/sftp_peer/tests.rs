use super::*;

#[test]
fn sftp_peer_requires_complete_frames() {
    use straumr_sftp::proto::MAX_PACKET;
    let max = u32::try_from(MAX_PACKET).unwrap();
    let init = [0u8, 0, 0, 5, 1, 0, 0, 0, 3];
    for end in 1..init.len() {
        assert!(refuse_everything(&init[..end], io::sink()).is_err());
    }
    for size in [0u32, 4, max + 1, u32::MAX] {
        let error = refuse_everything(&size.to_be_bytes()[..], io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    let mut largest = max.to_be_bytes().to_vec();
    largest.push(kinds::STAT);
    largest.extend_from_slice(&[0; 4]);
    largest.extend_from_slice(&(max - 9).to_be_bytes());
    largest.resize(4 + MAX_PACKET, b'p');
    refuse_everything(&largest[..], io::sink()).unwrap();

    let mut out = Vec::new();
    refuse_everything(&init[..], &mut out).unwrap();
    assert_eq!(out, [0, 0, 0, 5, 2, 0, 0, 0, 3]);
    out.clear();
    refuse_everything(
        &[0, 0, 0, 10, 17, 1, 2, 3, 4, 0, 0, 0, 1, b'p'][..],
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out,
        [
            0, 0, 0, 17, 101, 1, 2, 3, 4, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
}
