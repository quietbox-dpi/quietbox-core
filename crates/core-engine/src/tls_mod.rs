//! Generates the decoy requests that `fake` sends, including the `fake-tls-mod` options.

pub const FAKE_HTTP: &[u8] =
    b"GET / HTTP/1.1\r\nHost: www.w3.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n";
const DEFAULT_SNI: &str = "www.w3.org";
/// Size browsers pad a ClientHello record to.
const HELLO_SIZE: usize = 517;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsMods {
    /// new random and session id for every request
    pub rnd: bool,
    /// random host name, chosen once
    pub rndsni: bool,
    /// copy the session id of the real ClientHello
    pub dupsid: bool,
    /// claim that the padding extension contains the real ClientHello
    pub padencap: bool,
    pub sni: Option<String>,
}

impl Default for TlsMods {
    fn default() -> Self {
        TlsMods { rnd: true, rndsni: true, dupsid: true, padencap: false, sni: None }
    }
}

impl std::str::FromStr for TlsMods {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let mut m = TlsMods { rnd: false, rndsni: false, dupsid: false, padencap: false, sni: None };
        for item in s.split(',') {
            match item.split_once('=') {
                None if item == "rnd" => m.rnd = true,
                None if item == "rndsni" => m.rndsni = true,
                None if item == "dupsid" => m.dupsid = true,
                None if item == "padencap" => m.padencap = true,
                None if item == "none" => {}
                Some(("sni", v)) if (1..=126).contains(&v.len()) && v.is_ascii() => m.sni = Some(v.into()),
                _ => return Err(format!("invalid fake-tls-mod '{item}'")),
            }
        }
        Ok(m)
    }
}

/// Random host name of a fixed length; 7+ characters end in a real TLD.
pub fn random_host(len: usize) -> String {
    let mut s: String = std::iter::once(fastrand::lowercase())
        .chain(std::iter::repeat_with(|| fastrand::alphanumeric().to_ascii_lowercase()))
        .take(len)
        .collect();
    if len >= 7 {
        s.replace_range(len - 4.., fastrand::choice([".com", ".net", ".org"]).unwrap());
    }
    s
}

#[derive(Clone, Debug)]
pub struct FakeTls {
    mods: TlsMods,
    host: String,
    random: [u8; 32],
    session: [u8; 32],
}

fn random32() -> [u8; 32] {
    std::array::from_fn(|_| fastrand::u8(..))
}

impl FakeTls {
    pub fn new(mods: TlsMods) -> Self {
        let mut host = mods.sni.clone().unwrap_or_else(|| DEFAULT_SNI.into());
        if mods.rndsni {
            host = random_host(host.len());
        }
        FakeTls { mods, host, random: random32(), session: random32() }
    }

    /// `real` is the complete ClientHello being hidden.
    pub fn render(&self, real: &[u8]) -> Vec<u8> {
        let (random, mut session) =
            if self.mods.rnd { (random32(), random32().to_vec()) } else { (self.random, self.session.to_vec()) };
        if self.mods.dupsid
            && let Some(id) = real.get(43).and_then(|&n| real.get(44..44 + n as usize))
        {
            session = id.to_vec();
        }
        client_hello(&self.host, &random, &session, if self.mods.padencap { real.len() } else { 0 })
    }
}

/// Appends `body` with a big-endian length prefix of `width` bytes that claims `extra` more bytes.
fn prefixed(out: &mut Vec<u8>, width: usize, body: &[u8], extra: usize) {
    out.extend(&((body.len() + extra) as u32).to_be_bytes()[4 - width..]);
    out.extend(body);
}

/// A TLS 1.3 ClientHello record (RFC 8446 section 4.1.2) whose last extension is padding.
/// `encapsulate` is added to the padding length and every length around it.
fn client_hello(host: &str, random: &[u8; 32], session: &[u8], encapsulate: usize) -> Vec<u8> {
    let extra = if encapsulate + HELLO_SIZE * 2 > 0xFFFF { 0 } else { encapsulate };
    let mut exts = Vec::new();
    let mut ext = |kind: u16, body: &[u8]| {
        exts.extend(kind.to_be_bytes());
        prefixed(&mut exts, 2, body, 0);
    };
    let mut name = vec![0];
    prefixed(&mut name, 2, host.as_bytes(), 0);
    let mut sni = Vec::new();
    prefixed(&mut sni, 2, &name, 0);
    ext(0, &sni);
    ext(23, &[]); // extended master secret
    ext(10, &[0, 6, 0, 29, 0, 23, 0, 24]); // x25519, secp256r1, secp384r1
    ext(11, &[1, 0]); // uncompressed points
    ext(16, b"\x00\x0c\x02h2\x08http/1.1");
    ext(13, &[0, 14, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6]); // signature algorithms
    ext(51, &[&[0, 36, 0, 29, 0, 32][..], &random32()].concat()); // x25519 key share
    ext(45, &[1, 1]); // PSK with (EC)DHE
    ext(43, &[4, 3, 4, 3, 3]); // TLS 1.3, 1.2

    let mut hello = vec![3, 3];
    hello.extend(random);
    prefixed(&mut hello, 1, session, 0);
    prefixed(&mut hello, 2, &[0x13, 1, 0x13, 2, 0x13, 3, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30], 0);
    prefixed(&mut hello, 1, &[0], 0);
    // record header 5, handshake header 4, extensions length 2, padding header 4
    let padding = HELLO_SIZE.saturating_sub(15 + hello.len() + exts.len());
    exts.extend([0, 21]);
    prefixed(&mut exts, 2, &vec![0; padding], extra);
    prefixed(&mut hello, 2, &exts, extra);
    let mut handshake = vec![1];
    prefixed(&mut handshake, 3, &hello, extra);
    let mut record = vec![0x16, 3, 1];
    prefixed(&mut record, 2, &handshake, extra);
    record
}

/// A valid ClientHello for tests, followed by `more` bytes inside the same record.
#[cfg(test)]
pub fn sample_hello(host: &str, more: usize) -> Vec<u8> {
    let mut d = client_hello(host, &[1; 32], &[7; 32], more);
    d.extend((0..more).map(|i| i as u8));
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{self, L7};

    #[test]
    fn hello_is_well_formed() {
        for name in ["a.io", "a-much-longer-name.example.com"] {
            let f = FakeTls::new(format!("sni={name}").parse().unwrap()).render(&[]);
            assert_eq!(proto::hostname(&f, L7::Tls).unwrap(), name);
            assert_eq!((f.len(), proto::tls_record_len(&f)), (HELLO_SIZE, HELLO_SIZE));
            let (at, len) = proto::tls_ext(&f, 21).unwrap();
            assert_eq!(at + len, f.len());
        }
    }

    #[test]
    fn mods() {
        let real = sample_hello("discord.com", 1200);
        let f = FakeTls::new(TlsMods::default());
        let (a, b) = (f.render(&real), f.render(&real));
        assert_eq!(a[44..76], [7; 32]);
        assert_ne!(a[11..43], b[11..43]);
        assert_eq!(proto::hostname(&a, L7::Tls), proto::hostname(&b, L7::Tls));
        assert_ne!(proto::hostname(&a, L7::Tls).unwrap(), DEFAULT_SNI);

        let p = FakeTls::new("padencap".parse().unwrap()).render(&real);
        assert_eq!(proto::tls_record_len(&p), p.len() + real.len());
        assert_eq!(proto::hostname(&p, L7::Tls).unwrap(), DEFAULT_SNI);
        for m in ["sni=", "sni", "foo", "rnd=1", ""] {
            assert!(m.parse::<TlsMods>().is_err(), "{m}");
        }
    }
}
