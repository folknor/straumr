//! Whole HPACK blocks with a 4096-byte peer limit. Discard the reader after an error.
//! Static entries and code lengths from [RFC 7541 Appendix A](https://www.rfc-editor.org/rfc/rfc7541#appendix-A)
//! and Appendix B. The canonical codes are reconstructed from their lengths.
use std::collections::VecDeque;
use std::sync::LazyLock;
const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];
const WIDTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

// For each bit length, the first code and the symbols in code order.
struct Row {
    first: u32,
    symbols: Vec<usize>,
}
static ROWS: LazyLock<Vec<Row>> = LazyLock::new(|| {
    let mut next = 0;
    (0..=30)
        .map(|width| {
            let first = next * 2;
            let symbols: Vec<_> = (0..WIDTHS.len()).filter(|&i| WIDTHS[i] == width).collect();
            next = first + u32::try_from(symbols.len()).expect("at most 257");
            Row { first, symbols }
        })
        .collect()
});

pub fn huffman(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut code, mut width) = (0u32, 0usize);
    for byte in bytes {
        for bit in (0..8).rev() {
            width += 1;
            code = code * 2 + u32::from((byte >> bit) & 1);
            let row = ROWS.get(width)?;
            let offset = code.checked_sub(row.first)?;
            if let Some(&symbol) = row.symbols.get(offset as usize) {
                out.push(u8::try_from(symbol).ok()?); // EOS is 256.
                (code, width) = (0, 0);
            }
        }
    }
    (width <= 7 && code == (1 << width) - 1).then_some(out)
}

fn integer(bytes: &mut &[u8], bits: u8) -> Option<usize> {
    let mask = (1u8 << bits) - 1;
    let first = bytes.split_off_first().copied()? & mask;
    let mut n = usize::from(first);
    if first != mask {
        return Some(n);
    }
    for shift in [0, 7, 14, 21] {
        let b = *bytes.split_off_first()?;
        n += usize::from(b & 127) << shift;
        if b < 128 {
            return Some(n);
        }
    }
    None
}

fn string(bytes: &mut &[u8]) -> Option<Vec<u8>> {
    let coded = *bytes.first()? >= 128;
    let len = integer(bytes, 7)?;
    let text = bytes.split_off(..len)?;
    if coded {
        huffman(text)
    } else {
        Some(text.to_vec())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub sensitive: bool,
}
impl Field {
    fn size(&self) -> usize {
        32 + self.name.len() + self.value.len()
    }
}

pub struct Reader {
    entries: VecDeque<Field>,
    limit: usize,
}
impl Default for Reader {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            limit: 4096,
        }
    }
}

impl Reader {
    pub fn size(&self) -> usize {
        self.entries.iter().map(Field::size).sum()
    }
    fn trim(&mut self) {
        while self.size() > self.limit {
            self.entries.pop_back();
        }
    }
    fn at(&self, index: usize) -> Option<Field> {
        let n = index.checked_sub(1)?;
        if let Some(&(name, value)) = STATIC.get(n) {
            Some(Field {
                name: name.to_vec(),
                value: value.to_vec(),
                sensitive: false,
            })
        } else {
            self.entries.get(n - STATIC.len()).cloned()
        }
    }

    /// Read a complete block within the supplied list budget. Integers have
    /// at most four continuation bytes in this profile.
    pub fn read(&mut self, mut bytes: &[u8], mut budget: usize) -> Option<Vec<Field>> {
        let mut fields = Vec::new();
        while let Some(&tag) = bytes.first() {
            let field = match tag {
                128.. => self.at(integer(&mut bytes, 7)?)?,
                32..=63 => {
                    let limit = integer(&mut bytes, 5)?;
                    if !fields.is_empty() || limit > 4096 {
                        return None;
                    }
                    self.limit = limit;
                    self.trim();
                    continue;
                }
                _ => {
                    let insert = tag >= 64;
                    let index = integer(&mut bytes, if insert { 6 } else { 4 })?;
                    let name = if index == 0 {
                        string(&mut bytes)?
                    } else {
                        self.at(index)?.name
                    };
                    let field = Field {
                        name,
                        value: string(&mut bytes)?,
                        sensitive: (16..32).contains(&tag),
                    };
                    if insert {
                        self.entries.push_front(field.clone());
                        self.trim();
                    }
                    field
                }
            };
            budget = budget.checked_sub(field.size())?;
            fields.push(field);
        }
        Some(fields)
    }
}
