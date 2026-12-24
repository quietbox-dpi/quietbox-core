//! Split markers and just enough HTTP/TLS parsing to place them.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L7 {
    Http,
    Tls,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    Abs,
    Method,
    Host,
    EndHost,
    Sld,
    MidSld,
    EndSld,
    SniExt,
}

/// A split position: a marker plus a signed offset, e.g. `midsld-1` or `-5`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pos {
    pub marker: Marker,
    pub offset: i16,
}

impl std::str::FromStr for Pos {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid split position '{s}'");
        if s.starts_with(|c: char| c == '+' || c == '-' || c.is_ascii_digit()) {
            return match s.parse() {
                Ok(0) | Err(_) => Err(bad()),
                Ok(offset) => Ok(Pos { marker: Marker::Abs, offset }),
            };
        }
        let (name, offset) = s.split_at(s.find(['+', '-']).unwrap_or(s.len()));
        let marker = match name {
            "method" => Marker::Method,
            "host" => Marker::Host,
            "endhost" => Marker::EndHost,
            "sld" => Marker::Sld,
            "midsld" => Marker::MidSld,
            "endsld" => Marker::EndSld,
            "sniext" => Marker::SniExt,
            _ => return Err(bad()),
        };
        let offset = if offset.is_empty() { 0 } else { offset.parse().map_err(|_| bad())? };
        Ok(Pos { marker, offset })
    }
}

fn be16(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]) as usize)
}

/// Byte range of the second level domain inside `host`.
fn sld(host: &[u8]) -> Option<(usize, usize)> {
    let end = host.iter().rposition(|&c| c == b'.').filter(|&p| p > 0)?;
    let start = host[..end].iter().rposition(|&c| c == b'.').map_or(0, |p| p + 1);
    Some((start, end))
}

/// Resolves a position inside `data`. `None` means it is absent or not strictly inside.
pub fn resolve(pos: &Pos, data: &[u8], l7: L7) -> Option<usize> {
    let base = match (pos.marker, l7) {
        (Marker::Abs, _) if pos.offset < 0 => data.len(),
        (Marker::Abs, _) => 0,
        (Marker::Method, L7::Http) => 0,
        (Marker::SniExt, L7::Tls) => tls_ext(data, 0)?.0,
        (Marker::Method | Marker::SniExt, _) | (_, L7::Unknown) => return None,
        (marker, _) => {
            let (start, len) = if l7 == L7::Http { http_host_range(data)? } else { tls_sni_range(data)? };
            let sld = || sld(&data[start..start + len]).map(|(a, b)| (start + a, b - a));
            match marker {
                Marker::Host => start,
                Marker::EndHost => start + len,
                Marker::Sld => sld()?.0,
                Marker::EndSld => sld().map(|(p, l)| p + l)?,
                // a one-letter SLD is split after the letter
                _ => sld().map(|(p, l)| if l == 1 { p + 1 } else { p + l / 2 })?,
            }
        }
    };
    let at = base.checked_add_signed(pos.offset as isize)?;
    (at > 0 && at < data.len()).then_some(at)
}

/// Resolves many positions, sorted and without duplicates.
pub fn resolve_all(list: &[Pos], data: &[u8], l7: L7) -> Vec<usize> {
    let mut v: Vec<usize> = list.iter().filter_map(|p| resolve(p, data, l7)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub fn detect(data: &[u8]) -> L7 {
    const METHODS: [&str; 9] = ["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"];
    let word = data.split(|&c| c == b' ').next().unwrap_or_default();
    if word.len() < data.len() && METHODS.iter().any(|m| m.as_bytes() == word) {
        L7::Http
    } else if is_client_hello(data) {
        L7::Tls
    } else {
        L7::Unknown
    }
}

/// Lower-case hostname of an HTTP request or a (possibly partial) ClientHello, without a port.
pub fn hostname(data: &[u8], l7: L7) -> Option<String> {
    let (start, len) = match l7 {
        L7::Http => http_host_range(data)?,
        L7::Tls => tls_sni_range(data)?,
        L7::Unknown => return None,
    };
    let host = std::str::from_utf8(&data[start..start + len]).ok()?.trim();
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None if l7 == L7::Http => host.split(':').next()?,
        None => host,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn http_host_range(data: &[u8]) -> Option<(usize, usize)> {
    let header = data.windows(6).position(|w| w.eq_ignore_ascii_case(b"\nhost:"))? + 1;
    if header + 7 >= data.len() {
        return None;
    }
    let start = header + 5 + matches!(data[header + 5], b' ' | b'\t') as usize;
    let len = data[start..].iter().take_while(|c| !matches!(c, b'\r' | b'\n')).count();
    Some((start, len))
}

/// True for a ClientHello record, complete or not.
pub fn is_client_hello(d: &[u8]) -> bool {
    d.len() >= 6 && d[0] == 0x16 && d[1] == 3 && d[2] <= 3 && d[5] == 1
}

/// Length of the first TLS record including its header. The caller checked `is_client_hello`.
pub fn tls_record_len(d: &[u8]) -> usize {
    be16(d, 3).unwrap_or(0) + 5
}

/// Offset of the u16 "extensions length" field from the record start.
pub fn tls_ext_len_offset(d: &[u8]) -> Option<usize> {
    let mut l = 5 + 1 + 3 + 2 + 32;
    l += *d.get(l)? as usize + 1; // session id
    l += be16(d, l)? + 2; // cipher suites
    l += *d.get(l)? as usize + 1; // compression methods
    be16(d, l).map(|_| l)
}

/// Offset and length of an extension body.
pub fn tls_ext(d: &[u8], kind: u16) -> Option<(usize, usize)> {
    if !is_client_hello(d) {
        return None;
    }
    let d = &d[..d.len().min(tls_record_len(d))];
    let lenpos = tls_ext_len_offset(d)?;
    let mut at = lenpos + 2;
    let end = d.len().min(at + be16(d, lenpos)?);
    while at + 4 <= end {
        let (etype, elen) = (be16(d, at)?, be16(d, at + 2)?);
        at += 4;
        if at + elen > end {
            return None;
        }
        if etype == kind as usize {
            return Some((at, elen));
        }
        at += elen;
    }
    None
}

/// Offset and length of the host name inside the SNI extension.
pub fn tls_sni_range(d: &[u8]) -> Option<(usize, usize)> {
    let (ext, elen) = tls_ext(d, 0)?;
    if elen < 5 || d[ext + 2] != 0 {
        return None;
    }
    let slen = be16(d, ext + 3)?;
    (slen <= elen - 5).then_some((ext + 5, slen))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_mod::sample_hello;

    fn at(p: &str, d: &[u8]) -> Option<usize> {
        resolve(&p.parse().unwrap(), d, detect(d))
    }

    #[test]
    fn tls_markers() {
        let d = &sample_hello("www.microsoft.com", 0)[..];
        let host = d.windows(17).position(|w| w == b"www.microsoft.com").unwrap();
        assert_eq!(hostname(d, detect(d)).unwrap(), "www.microsoft.com");
        assert_eq!(at("host", d), Some(host));
        assert_eq!(at("endhost-1", d), Some(host + 16));
        assert_eq!(at("sld", d), Some(host + 4));
        assert_eq!(at("midsld", d), Some(host + 4 + 4));
        assert_eq!(at("endsld", d), Some(host + 13));
        assert_eq!(at("sniext+1", d), Some(host - 5 + 1));
        assert_eq!(at("method", d), None);
        assert_eq!(at("-1", d), Some(d.len() - 1));
        assert_eq!(at(&d.len().to_string(), d), None);
        // the SNI is still found when only the first TCP segment is available
        assert_eq!(at("host", &d[..host + 30]), Some(host));
        assert_eq!(at("host", &d[..host - 3]), None);
    }

    #[test]
    fn http_markers() {
        let d = b"GET / HTTP/1.1\r\nHost: a.x.org:80\r\n\r\n";
        assert_eq!(hostname(d, L7::Http).unwrap(), "a.x.org");
        assert_eq!(at("method+2", d), Some(2));
        assert_eq!(at("method", d), None); // position 0 is not a split
        assert_eq!(at("host", d), Some(22));
        assert_eq!(at("midsld", d), Some(25));
        assert_eq!(at("sniext", d), None);
    }

    #[test]
    fn garbage_never_panics() {
        fastrand::seed(1);
        let hello = sample_hello("www.example.com", 0);
        for _ in 0..20_000 {
            let mut d = hello[..fastrand::usize(..hello.len())].to_vec();
            for _ in 0..4 {
                if !d.is_empty() {
                    let i = fastrand::usize(..d.len());
                    d[i] = fastrand::u8(..);
                }
            }
            for l7 in [L7::Tls, L7::Http, L7::Unknown] {
                hostname(&d, l7);
                for p in ["method+1", "endhost", "midsld", "endsld-3", "sniext+4", "-1"] {
                    resolve(&p.parse().unwrap(), &d, l7);
                }
            }
        }
    }

    #[test]
    fn bad_positions() {
        for p in ["", "0", "foo", "host+", "host+x", "99999", "midsld1"] {
            assert!(p.parse::<Pos>().is_err(), "{p}");
        }
    }
}
