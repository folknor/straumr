// Adapted from compress-lib under MIT. See NOTICE.
//! CRC-32 (ISO-HDLC, the gzip and zip checksum), slicing-by-16.

const POLY: u32 = 0xEDB8_8320;

static TABLES: [[u32; 256]; 16] = build_tables();

const fn build_tables() -> [[u32; 256]; 16] {
    let mut tables = [[0u32; 256]; 16];
    let mut i = 0_u16;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i as usize] = crc;
        i += 1;
    }
    let mut k = 1;
    while k < 16 {
        let mut i = 0;
        while i < 256 {
            let prev = tables[k - 1][i];
            tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    tables
}

fn update(mut crc: u32, data: &[u8]) -> u32 {
    let t = &TABLES;
    let (chunks, tail) = data.as_chunks::<16>();
    for c in chunks {
        let a = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        crc = t[15][(a & 0xFF) as usize]
            ^ t[14][((a >> 8) & 0xFF) as usize]
            ^ t[13][((a >> 16) & 0xFF) as usize]
            ^ t[12][(a >> 24) as usize]
            ^ t[11][c[4] as usize]
            ^ t[10][c[5] as usize]
            ^ t[9][c[6] as usize]
            ^ t[8][c[7] as usize]
            ^ t[7][c[8] as usize]
            ^ t[6][c[9] as usize]
            ^ t[5][c[10] as usize]
            ^ t[4][c[11] as usize]
            ^ t[3][c[12] as usize]
            ^ t[2][c[13] as usize]
            ^ t[1][c[14] as usize]
            ^ t[0][c[15] as usize];
    }
    for &b in tail {
        crc = (crc >> 8) ^ t[0][((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Crc32 {
    state: u32,

    len: u64,
}

impl Crc32 {
    #[must_use]
    pub const fn new() -> Self {
        Self { state: !0, len: 0 }
    }
    pub fn update(&mut self, data: &[u8]) {
        self.state = update(self.state, data);
        self.len = self.len.wrapping_add(data.len() as u64);
    }

    #[must_use]
    pub const fn finish(&self) -> u32 {
        !self.state
    }

    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }
}
