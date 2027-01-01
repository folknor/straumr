/// Finds the records in a stream of ciphertext that comes in any pieces.
#[derive(Default)]
pub struct Walker {
    header: [u8; 5],
    have: usize,
    /// Of the body of the record the header is of.
    body: usize,
}

impl Walker {
    /// How many records begin in `wire`.
    pub fn walk(&mut self, mut wire: &[u8]) -> u64 {
        let mut begun = 0;
        while !wire.is_empty() {
            if self.body > 0 {
                let n = self.body.min(wire.len());
                self.body -= n;
                wire = &wire[n..];
                continue;
            }
            begun += u64::from(self.have == 0);
            let n = (5 - self.have).min(wire.len());
            self.header[self.have..self.have + n].copy_from_slice(&wire[..n]);
            self.have += n;
            wire = &wire[n..];
            if self.have == 5 {
                self.have = 0;
                self.body = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
        }
        begun
    }
}

pub fn count(wire: &[u8]) -> Result<u64, String> {
    let mut walker = Walker::default();
    let n = walker.walk(wire);
    if walker.have != 0 || walker.body != 0 {
        return Err("partial TLS record".into());
    }
    Ok(n)
}
#[test]
fn whole_flights_must_end_on_record_boundaries() {
    let wire = [23, 3, 3, 0, 2, 0, 1];
    for n in 1..wire.len() {
        assert!(count(&wire[..n]).is_err());
    }
    assert_eq!(count(&wire).unwrap(), 1);
}
