use bombyx_primitives::{HASH_LEN, Hash32, Hash48, ID_LEN};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("unexpected end of input")]
    Eof,
    #[error("{what}: length {got} exceeds limit {max}")]
    TooLong { what: &'static str, got: usize, max: usize },
    #[error("trailing bytes: {0}")]
    Trailing(usize),
    #[error("invalid value: {0}")]
    Invalid(&'static str),
}

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn hash(&mut self, h: &Hash48) -> &mut Self {
        self.0.extend_from_slice(h.as_bytes());
        self
    }
    pub fn id(&mut self, h: &Hash32) -> &mut Self {
        self.raw(&h.0)
    }

    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        let len = u32::try_from(b.len()).expect("encoded byte string exceeds u32");
        self.u32(len).raw(b)
    }
    pub fn count(&mut self, n: usize) -> &mut Self {
        self.u16(u16::try_from(n).expect("list longer than u16::MAX"))
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.buf.len() < n {
            return Err(DecodeError::Eof);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.arr()
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.arr::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    pub fn hash(&mut self) -> Result<Hash48, DecodeError> {
        Ok(Hash48(self.arr::<HASH_LEN>()?))
    }

    pub fn id(&mut self) -> Result<Hash32, DecodeError> {
        Ok(Hash32(self.arr::<ID_LEN>()?))
    }

    pub fn bytes(&mut self, what: &'static str, max: usize) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| DecodeError::Invalid(what))?;
        if len > max {
            return Err(DecodeError::TooLong { what, got: len, max });
        }
        self.take(len)
    }

    pub fn count(&mut self, what: &'static str, max: usize) -> Result<usize, DecodeError> {
        let n = usize::from(self.u16()?);
        if n > max {
            return Err(DecodeError::TooLong { what, got: n, max });
        }
        Ok(n)
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing(self.buf.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_limits() {
        let mut w = Writer::new();
        w.u8(7).u16(300).u32(70_000).u64(u64::MAX).bytes(b"abc").count(2);
        let buf = w.into_bytes();
        let mut r = Reader::new(&buf);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 300);
        assert_eq!(r.u32().unwrap(), 70_000);
        assert_eq!(r.u64().unwrap(), u64::MAX);
        assert_eq!(r.bytes("s", 3).unwrap(), b"abc");
        assert_eq!(r.count("l", 2).unwrap(), 2);
        r.finish().unwrap();

        let mut r = Reader::new(&buf[15..]);
        assert!(matches!(r.bytes("s", 2), Err(DecodeError::TooLong { .. })));
    }

    #[test]
    fn huge_declared_length_does_not_allocate_or_panic() {
        let mut buf = u32::MAX.to_le_bytes().to_vec();
        buf.extend_from_slice(b"xy");
        assert!(matches!(Reader::new(&buf).bytes("s", 1024), Err(DecodeError::TooLong { .. })));
        assert_eq!(Reader::new(&buf).bytes("s", usize::MAX), Err(DecodeError::Eof));
    }

    #[test]
    fn trailing_rejected() {
        let r = Reader::new(&[1, 2]);
        assert_eq!(r.finish(), Err(DecodeError::Trailing(2)));
    }
}
