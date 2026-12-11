//! Protobuf wire format: a tiny encoder and a zero-copy field iterator.

/// Appends protobuf fields to a byte buffer. Nested messages are written in
/// place behind a 4-byte length that is patched afterwards (a redundant but
/// valid varint, as protozero does), so encoding never allocates.
#[derive(Default)]
pub struct Encoder {
    pub buf: Vec<u8>,
}

const VARINT: u32 = 0;
const LEN: u32 = 2;

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    fn tag(&mut self, field: u32, wire: u32) {
        self.varint(((field << 3) | wire) as u64);
    }

    pub fn uint(&mut self, field: u32, v: u64) -> &mut Self {
        self.tag(field, VARINT);
        self.varint(v);
        self
    }

    pub fn int(&mut self, field: u32, v: i64) -> &mut Self {
        self.uint(field, v as u64)
    }

    pub fn bytes(&mut self, field: u32, v: &[u8]) -> &mut Self {
        self.tag(field, LEN);
        self.varint(v.len() as u64);
        self.buf.extend_from_slice(v);
        self
    }

    pub fn str(&mut self, field: u32, v: &str) -> &mut Self {
        self.bytes(field, v.as_bytes())
    }

    pub fn packed(&mut self, field: u32, vs: &[u64]) -> &mut Self {
        let mut inner = Encoder::new();
        for &v in vs {
            inner.varint(v);
        }
        self.bytes(field, &inner.buf)
    }

    pub fn message(&mut self, field: u32, f: impl FnOnce(&mut Encoder)) -> &mut Self {
        self.tag(field, LEN);
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        f(self);
        let len = self.buf.len() - at - 4;
        assert!(len < 1 << 28, "message too large");
        let b = |shift: usize, more: u8| ((len >> shift) & 0x7f) as u8 | more;
        self.buf[at..at + 4].copy_from_slice(&[b(0, 0x80), b(7, 0x80), b(14, 0x80), b(21, 0)]);
        self
    }
}

/// A protobuf reader, for tests that check what was written.
#[cfg(test)]
pub mod read {
    #[allow(unused_imports)]
    use super::*;
    /// One decoded field. Length-delimited payloads borrow from the input.
    #[derive(Clone, Copy, Debug)]
    pub enum Value<'a> {
        Int(u64),
        Fixed64(u64),
        Fixed32(u32),
        Bytes(&'a [u8]),
    }

    impl<'a> Value<'a> {
        pub fn as_u64(self) -> u64 {
            match self {
                Value::Int(v) | Value::Fixed64(v) => v,
                Value::Fixed32(v) => v as u64,
                Value::Bytes(_) => 0,
            }
        }
        pub fn as_bytes(self) -> &'a [u8] {
            match self {
                Value::Bytes(b) => b,
                _ => &[],
            }
        }
        pub fn as_str(self) -> &'a str {
            std::str::from_utf8(self.as_bytes()).unwrap_or("")
        }
    }

    /// Iterates `(field_number, value)` over one message. Stops at the first
    /// malformed field (truncated input is not an error worth crashing over).
    pub struct Fields<'a> {
        data: &'a [u8],
        pos: usize,
    }

    pub fn fields(data: &[u8]) -> Fields<'_> {
        Fields { data, pos: 0 }
    }

    impl<'a> Fields<'a> {
        fn varint(&mut self) -> Option<u64> {
            let mut v = 0u64;
            for shift in (0..64).step_by(7) {
                let b = *self.data.get(self.pos)?;
                self.pos += 1;
                v |= ((b & 0x7f) as u64) << shift;
                if b < 0x80 {
                    return Some(v);
                }
            }
            None
        }

        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let s = self.data.get(self.pos..self.pos.checked_add(n)?)?;
            self.pos += n;
            Some(s)
        }

        /// Byte offset of the next field; used to copy packets verbatim.
        pub fn pos(&self) -> usize {
            self.pos
        }
    }

    impl<'a> Iterator for Fields<'a> {
        type Item = (u32, Value<'a>);

        fn next(&mut self) -> Option<Self::Item> {
            let key = self.varint()?;
            let field = (key >> 3) as u32;
            let value = match key & 7 {
                0 => Value::Int(self.varint()?),
                1 => Value::Fixed64(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
                2 => {
                    let n = self.varint()? as usize;
                    Value::Bytes(self.take(n)?)
                }
                5 => Value::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().ok()?)),
                _ => return None,
            };
            Some((field, value))
        }
    }

    /// Decodes a packed repeated varint field.
    pub fn packed_varints(data: &[u8]) -> impl Iterator<Item = u64> + '_ {
        let mut f = Fields { data, pos: 0 };
        std::iter::from_fn(move || f.varint())
    }
}

#[cfg(test)]
mod tests {
    use super::read::*;
    use super::*;

    #[test]
    fn roundtrip() {
        let mut e = Encoder::new();
        e.uint(1, 300).str(2, "hi").message(3, |m| {
            m.int(1, -1);
        });
        e.packed(4, &[1, 128, 3]);
        let got: Vec<_> = fields(&e.buf).collect();
        assert_eq!(got[0].0, 1);
        assert_eq!(got[0].1.as_u64(), 300);
        assert_eq!(got[1].1.as_str(), "hi");
        let inner: Vec<_> = fields(got[2].1.as_bytes()).collect();
        assert_eq!(inner[0].1.as_u64() as i64, -1);
        assert_eq!(
            packed_varints(got[3].1.as_bytes()).collect::<Vec<_>>(),
            vec![1, 128, 3]
        );
    }

    #[test]
    fn known_bytes() {
        // Field 1 = 150 is the canonical protobuf example: 08 96 01.
        let mut e = Encoder::new();
        e.uint(1, 150);
        assert_eq!(e.buf, [0x08, 0x96, 0x01]);
    }

    #[test]
    fn truncated_input_stops() {
        assert_eq!(fields(&[0x0a, 0x05, 0x01]).count(), 0);
    }
}
