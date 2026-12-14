use bombyx_primitives::{Hash32, ID_LEN};

use crate::Address;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetClass {
    Main = 0,
    Test = 1,
    Dev = 2,
}

impl NetClass {
    pub fn of(network: &str) -> Result<Self, String> {
        if network == "bombyx-devnet" || network.starts_with("bombyx-devnet-") {
            Ok(Self::Dev)
        } else if network == "bombyx-testnet" || network.starts_with("bombyx-testnet-") {
            Ok(Self::Test)
        } else if network == "bombyx-mainnet" {
            Ok(Self::Main)
        } else {
            Err(format!("unknown network class for {network:?}"))
        }
    }

    pub fn code(self) -> u32 {
        self as u32
    }

    pub fn from_code(c: u32) -> Result<Self, String> {
        match c {
            0 => Ok(Self::Main),
            1 => Ok(Self::Test),
            2 => Ok(Self::Dev),
            _ => Err(format!("unknown network class {c}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Test => "test",
            Self::Dev => "dev",
        }
    }

    pub fn hrp(self) -> &'static str {
        match self {
            Self::Main => "bx",
            Self::Test => "tbx",
            Self::Dev => "dbx",
        }
    }

    fn from_hrp(h: &str) -> Option<Self> {
        [Self::Main, Self::Test, Self::Dev].into_iter().find(|n| n.hrp() == h)
    }
}

pub const ADDRESS_TEXT_VERSION: u8 = 0;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const MAX_LEN: usize = 90;
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const DATA5: usize = 52;

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter().map(|c| c >> 5).chain(std::iter::once(0)).chain(hrp.iter().map(|c| c & 31))
}

fn bech32m_decode(s: &str) -> Result<(String, Vec<u8>), String> {
    if s.len() > MAX_LEN {
        return Err("address text too long".into());
    }
    if !s.bytes().all(|c| (33..=126).contains(&c)) {
        return Err("address text has invalid characters".into());
    }
    let (lower, upper) = (s.bytes().any(|c| c.is_ascii_lowercase()), s.bytes().any(|c| c.is_ascii_uppercase()));
    if lower && upper {
        return Err("address text mixes upper and lower case".into());
    }
    let s = s.to_ascii_lowercase();
    let pos = s.rfind('1').ok_or("address text has no separator")?;
    if pos == 0 || pos + 7 > s.len() {
        return Err("address text has an empty prefix or short checksum".into());
    }
    let (hrp, rest) = (&s[..pos], &s.as_bytes()[pos + 1..]);
    let mut data = Vec::with_capacity(rest.len());
    for c in rest {
        let v = CHARSET.iter().position(|x| x == c).ok_or("address text has an invalid data character")?;
        data.push(u8::try_from(v).map_err(|_| "unreachable")?);
    }
    if polymod(hrp_expand(hrp.as_bytes()).chain(data.iter().copied())) != BECH32M_CONST {
        return Err("address checksum mismatch (typo?)".into());
    }
    data.truncate(data.len() - 6);
    Ok((hrp.to_string(), data))
}

impl Address {
    #[allow(clippy::cast_possible_truncation)]
    pub fn to_text(&self, net: NetClass) -> String {
        let hrp = net.hrp().as_bytes();
        let mut data = Vec::with_capacity(1 + DATA5 + 6);
        data.push(ADDRESS_TEXT_VERSION);
        let (mut acc, mut bits) = (0u32, 0u32);
        for b in self.0.as_bytes() {
            acc = (acc << 8) | u32::from(*b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                data.push(((acc >> bits) & 31) as u8);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            data.push(((acc << (5 - bits)) & 31) as u8);
        }
        let pm = polymod(hrp_expand(hrp).chain(data.iter().copied()).chain([0u8; 6])) ^ BECH32M_CONST;
        data.extend((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8));
        let mut out = String::with_capacity(hrp.len() + 1 + data.len());
        out.push_str(net.hrp());
        out.push('1');
        out.extend(data.iter().map(|d| char::from(CHARSET[usize::from(*d)])));
        out
    }

    #[allow(clippy::cast_possible_truncation)]
    pub fn from_text(s: &str) -> Result<(NetClass, Self), String> {
        let (hrp, data) = bech32m_decode(s)?;
        let net = NetClass::from_hrp(&hrp).ok_or_else(|| format!("unknown address prefix {hrp:?}"))?;
        let (&ver, rest) = data.split_first().ok_or("address text has no data")?;
        if ver != ADDRESS_TEXT_VERSION {
            return Err(format!("unknown address text version {ver}"));
        }
        if rest.len() != DATA5 {
            return Err("address text has the wrong length".into());
        }
        let mut out = [0u8; ID_LEN];
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        for v in rest {
            acc = (acc << 5) | u32::from(*v);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                *out.get_mut(n).ok_or("address text has the wrong length")? = ((acc >> bits) & 0xff) as u8;
                n += 1;
            }
            acc &= (1 << bits) - 1;
        }
        if n != ID_LEN || bits >= 5 || acc != 0 {
            return Err("address text has non-zero padding".into());
        }
        Ok((net, Self(Hash32(out))))
    }

    pub fn from_text_for(s: &str, net: NetClass) -> Result<Self, String> {
        let (got, a) = Self::from_text(s.trim())?;
        if got != net {
            return Err(format!("address is for the {} network, expected {} ({}1…)", got.name(), net.name(), net.hrp()));
        }
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: [&str; 7] = [
        "A1LQFN3A",
        "a1lqfn3a",
        "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
        "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        "?1v759aa",
    ];
    const INVALID: [&str; 11] = [
        "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
        "qyrz8wqd2c9m",
        "1qyrz8wqd2c9m",
        "y1b0jsk6g",
        "lt1igcx5c0",
        "in1muywd",
        "mm1crxm3i",
        "au1s5cgom",
        "M1VUXWEZ",
        "16plkw9",
        "1p2gdwpf",
    ];

    #[test]
    fn bip350_official_vectors() {
        for v in VALID {
            assert!(bech32m_decode(v).is_ok(), "{v}");
        }
        for v in INVALID {
            assert!(bech32m_decode(v).is_err(), "{v}");
        }
        assert!(bech32m_decode("a12uel5l").is_err());
    }

    #[test]
    fn bombyx_address_vectors() {
        let seq: [u8; 32] = std::array::from_fn(|i| i as u8);
        let cases: [([u8; 32], NetClass, &str); 9] = [
            ([0; 32], NetClass::Main, "bx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq943whx"),
            ([0; 32], NetClass::Test, "tbx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqyvrfxf"),
            ([0; 32], NetClass::Dev, "dbx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqquzmsq6"),
            ([0xff; 32], NetClass::Main, "bx1qllllllllllllllllllllllllllllllllllllllllllllllllllls8tjl73"),
            ([0xff; 32], NetClass::Test, "tbx1qlllllllllllllllllllllllllllllllllllllllllllllllllllsxjqc07"),
            ([0xff; 32], NetClass::Dev, "dbx1qllllllllllllllllllllllllllllllllllllllllllllllllllls7ucpfd"),
            (seq, NetClass::Main, "bx1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0svp6vhl"),
            (seq, NetClass::Test, "tbx1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sdcgtxs"),
            (seq, NetClass::Dev, "dbx1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s4ksjqr"),
        ];
        for (bytes, net, text) in cases {
            let a = Address(Hash32(bytes));
            assert_eq!(a.to_text(net), text);
            assert_eq!(Address::from_text(text).unwrap(), (net, a));
            assert_eq!(Address::from_text(&text.to_ascii_uppercase()).unwrap(), (net, a));
            assert_eq!(Address::from_text_for(text, net).unwrap(), a);
        }
    }

    #[test]
    fn strict_decoding() {
        let a = Address(Hash32(std::array::from_fn(|i| (i * 7) as u8)));
        let t = a.to_text(NetClass::Main);
        assert_eq!(t.len(), 62);
        assert_eq!(a.to_text(NetClass::Test).len(), 63);
        assert!(Address::from_text_for(&t, NetClass::Test).unwrap_err().contains("main"));
        for i in t.find('1').unwrap() + 1..t.len() {
            let mut b = t.clone().into_bytes();
            b[i] = if b[i] == b'q' { b'p' } else { b'q' };
            assert!(Address::from_text(std::str::from_utf8(&b).unwrap()).is_err(), "pos {i}");
        }
        let mut mixed = t.clone();
        mixed.replace_range(0..1, "B");
        assert!(Address::from_text(&mixed).is_err());
        assert!(Address::from_text("a1lqfn3a").is_err());
        assert!(Address::from_text(&a.0.to_string()).is_err());
        assert!(Address::from_text("").is_err());
        let enc = |hrp: &str, data: &[u8]| {
            let pm = polymod(hrp_expand(hrp.as_bytes()).chain(data.iter().copied()).chain([0u8; 6])) ^ BECH32M_CONST;
            let mut s = format!("{hrp}1");
            s.extend(data.iter().copied().chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8)).map(|d| char::from(CHARSET[usize::from(d)])));
            s
        };
        let (_, good) = bech32m_decode(&t).unwrap();
        assert_eq!(Address::from_text(&enc("bx", &good)).unwrap().1, a);
        let mut v1 = good.clone();
        v1[0] = 1;
        assert!(Address::from_text(&enc("bx", &v1)).unwrap_err().contains("version"));
        assert!(Address::from_text(&enc("bx", &good[..good.len() - 1])).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(Address::from_text(&enc("bx", &longer)).is_err());
        let mut pad = good.clone();
        *pad.last_mut().unwrap() |= 1;
        assert!(Address::from_text(&enc("bx", &pad)).unwrap_err().contains("padding"));
    }
}
