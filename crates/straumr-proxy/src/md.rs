//! MD4 and MD5, which straumr-tls does not carry. NTLM needs both, Digest
//! MD5. Neither protects anything here beyond what those protocols give.
use straumr_tls::hash::{Digest, Hmac};

/// The block loop shared by both: little-endian words, 64-byte blocks.
#[derive(Clone)]
struct Engine {
    state: [u32; 4],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}
impl Engine {
    const fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
            fill: 0,
            len: 0,
        }
    }
    fn update(&mut self, mut data: &[u8], block: fn(&mut [u32; 4], &[u8; 64])) {
        self.len = self.len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            data = &data[take..];
            if self.fill == 64 {
                block(&mut self.state, &self.buf);
                self.fill = 0;
            }
        }
    }
    fn finalize(mut self, block: fn(&mut [u32; 4], &[u8; 64])) -> [u8; 16] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let n = if self.fill < 56 {
            56 - self.fill
        } else {
            120 - self.fill
        };
        pad[n..n + 8].copy_from_slice(&bits.to_le_bytes());
        self.update(&pad[..n + 8], block);
        let mut out = [0; 16];
        for (o, w) in out.chunks_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        self.state = [0; 4];
        self.buf = [0; 64];
        out
    }
    fn wipe(&mut self) {
        self.state = [0; 4];
        self.buf = [0; 64];
    }
}
fn words(block: &[u8; 64]) -> [u32; 16] {
    let mut x = [0u32; 16];
    for (w, c) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*c);
    }
    x
}

fn md4_block(s: &mut [u32; 4], block: &[u8; 64]) {
    let x = words(block);
    let [mut a, mut b, mut c, mut d] = *s;
    let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
    let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
    for i in [0, 4, 8, 12] {
        a = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left(3);
        d = d
            .wrapping_add(f(a, b, c))
            .wrapping_add(x[i + 1])
            .rotate_left(7);
        c = c
            .wrapping_add(f(d, a, b))
            .wrapping_add(x[i + 2])
            .rotate_left(11);
        b = b
            .wrapping_add(f(c, d, a))
            .wrapping_add(x[i + 3])
            .rotate_left(19);
    }
    const K2: u32 = 0x5a827999;
    for i in [0, 1, 2, 3] {
        a = a
            .wrapping_add(g(b, c, d))
            .wrapping_add(x[i])
            .wrapping_add(K2)
            .rotate_left(3);
        d = d
            .wrapping_add(g(a, b, c))
            .wrapping_add(x[i + 4])
            .wrapping_add(K2)
            .rotate_left(5);
        c = c
            .wrapping_add(g(d, a, b))
            .wrapping_add(x[i + 8])
            .wrapping_add(K2)
            .rotate_left(9);
        b = b
            .wrapping_add(g(c, d, a))
            .wrapping_add(x[i + 12])
            .wrapping_add(K2)
            .rotate_left(13);
    }
    const K3: u32 = 0x6ed9eba1;
    for i in [0, 2, 1, 3] {
        a = a
            .wrapping_add(h(b, c, d))
            .wrapping_add(x[i])
            .wrapping_add(K3)
            .rotate_left(3);
        d = d
            .wrapping_add(h(a, b, c))
            .wrapping_add(x[i + 8])
            .wrapping_add(K3)
            .rotate_left(9);
        c = c
            .wrapping_add(h(d, a, b))
            .wrapping_add(x[i + 4])
            .wrapping_add(K3)
            .rotate_left(11);
        b = b
            .wrapping_add(h(c, d, a))
            .wrapping_add(x[i + 12])
            .wrapping_add(K3)
            .rotate_left(15);
    }
    for (s, v) in s.iter_mut().zip([a, b, c, d]) {
        *s = s.wrapping_add(v);
    }
}

const MD5_K: [u32; 64] = {
    // floor(abs(sin(i + 1)) * 2^32), as RFC 1321 lists them.
    [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ]
};
const MD5_R: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

fn md5_block(s: &mut [u32; 4], block: &[u8; 64]) {
    let x = words(block);
    let [mut a, mut b, mut c, mut d] = *s;
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let rotated = a
            .wrapping_add(f)
            .wrapping_add(MD5_K[i])
            .wrapping_add(x[g])
            .rotate_left(MD5_R[(i / 16) * 4 + i % 4]);
        (a, d, c) = (d, c, b);
        b = b.wrapping_add(rotated);
    }
    for (s, v) in s.iter_mut().zip([a, b, c, d]) {
        *s = s.wrapping_add(v);
    }
}

macro_rules! digest {
    ($name:ident, $block:ident) => {
        #[derive(Clone)]
        pub(crate) struct $name(Engine);
        impl Digest for $name {
            type Output = [u8; 16];
            type Block = [u8; 64];
            const OUTPUT_LEN: usize = 16;
            const BLOCK_LEN: usize = 64;
            fn new() -> Self {
                Self(Engine::new())
            }
            fn zeroed_block() -> [u8; 64] {
                [0; 64]
            }
            fn zeroed_output() -> [u8; 16] {
                [0; 16]
            }
            fn update(&mut self, data: &[u8]) {
                self.0.update(data, $block)
            }
            fn finalize(self) -> [u8; 16] {
                self.0.finalize($block)
            }
            fn zeroize(&mut self) {
                self.0.wipe()
            }
        }
    };
}
digest!(Md4, md4_block);
digest!(Md5, md5_block);

pub(crate) fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = Hmac::<Md5>::new(key);
    for part in parts {
        mac.update(part);
    }
    mac.finalize()
}

#[cfg(test)]
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_1320_and_1321_vectors() {
        let alphabet = b"abcdefghijklmnopqrstuvwxyz";
        let numbers =
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
        for (input, md4, md5) in [
            (
                &b""[..],
                "31d6cfe0d16ae931b73c59d7e0c089c0",
                "d41d8cd98f00b204e9800998ecf8427e",
            ),
            (
                b"a",
                "bde52cb31de33e46245e05fbdbd6fb24",
                "0cc175b9c0f1b6a831c399e269772661",
            ),
            (
                b"abc",
                "a448017aaf21d8525fc10ae87aa6729d",
                "900150983cd24fb0d6963f7d28e17f72",
            ),
            (
                b"message digest",
                "d9130a8164549fe818874806e1c7014b",
                "f96b697d7cb7938d525a2f31aaf161d0",
            ),
            (
                alphabet,
                "d79e1c308aa5bbcdeea8ed63df412da9",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                numbers,
                "e33b4ddc9c38f2199c3e7b164fcc0536",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(hex(&Md4::digest(input)), md4);
            assert_eq!(hex(&Md5::digest(input)), md5);
            // Split across blocks the same way.
            let mut split = Md5::new();
            for piece in input.chunks(7) {
                split.update(piece);
            }
            assert_eq!(hex(&split.finalize()), md5);
        }
    }
    #[test]
    fn rfc_2202_hmac_md5() {
        assert_eq!(
            hex(&hmac_md5(&[0x0b; 16], &[b"Hi There"])),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex(&hmac_md5(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        assert_eq!(
            hex(&hmac_md5(
                &[0xaa; 80],
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }
}
