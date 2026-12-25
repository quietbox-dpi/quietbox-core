//! TCP and UDP packet parsing and building.
use std::net::IpAddr;

pub const FIN: u16 = 0x01;
pub const SYN: u16 = 0x02;
pub const RST: u16 = 0x04;
pub const ACK: u16 = 0x10;

const TCP: u8 = 6;
const UDP: u8 = 17;

/// Ways to make the server ignore a fake that the DPI accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fooling {
    pub md5sig: bool,
    pub badsum: bool,
    pub badseq: bool,
    pub ts: bool,
    pub datanoack: bool,
    pub badseq_increment: i32,
    pub badseq_ack_increment: i32,
}

impl Default for Fooling {
    fn default() -> Self {
        Fooling {
            md5sig: false,
            badsum: false,
            badseq: false,
            ts: false,
            datanoack: false,
            badseq_increment: -10_000,
            badseq_ack_increment: -66_000,
        }
    }
}

impl Fooling {
    /// Whether the server ignores a fake built from `p`. `ts` changes nothing on a connection without
    /// timestamps, the default on Windows, and the server would take the fake for real data.
    pub fn protects(&self, p: &TcpPacket) -> bool {
        let badseq = self.badseq && (self.badseq_increment != 0 || self.badseq_ack_increment != 0);
        self.md5sig || self.badsum || badseq || self.datanoack || (self.ts && p.timestamps().is_some())
    }
}

const TS_INCREMENT: i32 = -600_000;

/// A parsed TCP/IP packet. Offsets were validated by `parse`.
#[derive(Clone, Copy)]
pub struct TcpPacket<'a> {
    raw: &'a [u8],
    l4: usize,
    data: usize,
}

/// A parsed UDP/IP packet. Offsets were validated by `parse`.
#[derive(Clone, Copy)]
pub struct UdpPacket<'a> {
    raw: &'a [u8],
    l4: usize,
}

/// One segment to build on top of an existing packet's addressing.
pub struct Segment<'a> {
    pub seq: u32,
    pub ttl: u8,
    pub ip_id: u16,
    pub fooling: Option<&'a Fooling>,
    /// Ends where the original ends. Only then a FIN is kept: the server closes at the first one.
    pub last: bool,
    pub data: &'a [u8],
}

/// The packet without trailing link padding, and where its `proto` header starts.
fn find_l4(raw: &[u8], proto: u8) -> Option<(&[u8], usize)> {
    let (raw, l4) = match raw.first()? >> 4 {
        4 if raw.len() >= 20 => {
            let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
            let fragment = u16::from_be_bytes([raw[6], raw[7]]) & 0x3FFF != 0; // MF or offset
            if raw[9] != proto || fragment {
                return None;
            }
            (raw.get(..total)?, (raw[0] & 15) as usize * 4)
        }
        6 if raw.len() >= 40 => {
            let raw = raw.get(..40 + u16::from_be_bytes([raw[4], raw[5]]) as usize)?;
            let (mut next, mut at) = (raw[6], 40);
            // hop-by-hop, routing and destination options; anything else is not plain TCP or UDP
            while matches!(next, 0 | 43 | 60) {
                next = *raw.get(at)?;
                at += 8 + *raw.get(at + 1)? as usize * 8;
            }
            if next != proto {
                return None;
            }
            (raw, at)
        }
        _ => return None,
    };
    (l4 >= 20).then_some((raw, l4))
}

/// Source and destination of any IP packet, fragments included. Backends need it to send an
/// `OutPacket`.
pub fn addrs(raw: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match raw.first()? >> 4 {
        4 => {
            let a = |at: usize| Some(IpAddr::from(<[u8; 4]>::try_from(raw.get(at..at + 4)?).unwrap()));
            Some((a(12)?, a(16)?))
        }
        6 => {
            let a = |at: usize| Some(IpAddr::from(<[u8; 16]>::try_from(raw.get(at..at + 16)?).unwrap()));
            Some((a(8)?, a(24)?))
        }
        _ => None,
    }
}

/// IPv4 identification, 0 for IPv6.
fn ip_id(raw: &[u8]) -> u16 {
    if raw[0] >> 4 == 6 { 0 } else { u16::from_be_bytes([raw[4], raw[5]]) }
}

fn ttl(raw: &[u8]) -> u8 {
    raw[if raw[0] >> 4 == 6 { 7 } else { 8 }]
}

/// An IP header between the endpoints of `raw`, without its IP options or extension headers.
fn ip_header(raw: &[u8], proto: u8, ttl: u8, ip_id: u16, l4_len: usize) -> Option<Vec<u8>> {
    let mut p;
    if raw[0] >> 4 == 6 {
        p = Vec::with_capacity(40 + l4_len);
        p.extend(&raw[..4]); // version, traffic class, flow label
        p.extend(u16::try_from(l4_len).ok()?.to_be_bytes());
        p.extend([proto, ttl]);
        p.extend(&raw[8..40]);
    } else {
        p = Vec::with_capacity(20 + l4_len);
        p.extend([0x45, raw[1]]);
        p.extend(u16::try_from(20 + l4_len).ok()?.to_be_bytes());
        p.extend(ip_id.to_be_bytes());
        p.extend([raw[6] & 0x40, 0, ttl, proto, 0, 0]); // keep DF only
        p.extend(&raw[12..20]);
        fix_ip_checksum(&mut p);
    }
    Some(p)
}

impl<'a> TcpPacket<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        let (raw, l4) = find_l4(raw, TCP)?;
        let hlen = (raw.get(l4 + 12)? >> 4) as usize * 4;
        let data = l4 + hlen;
        (hlen >= 20 && data <= raw.len()).then_some(TcpPacket { raw, l4, data })
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.raw[at..at + 4].try_into().unwrap())
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[self.data..]
    }
    pub fn addrs(&self) -> (IpAddr, IpAddr) {
        addrs(self.raw).expect("validated by parse")
    }
    pub fn ports(&self) -> (u16, u16) {
        let v = self.u32_at(self.l4);
        ((v >> 16) as u16, v as u16)
    }
    pub fn seq(&self) -> u32 {
        self.u32_at(self.l4 + 4)
    }
    pub fn ack(&self) -> u32 {
        self.u32_at(self.l4 + 8)
    }
    pub fn flags(&self) -> u16 {
        u16::from_be_bytes([self.raw[self.l4 + 12] & 15, self.raw[self.l4 + 13]])
    }
    pub fn ttl(&self) -> u8 {
        ttl(self.raw)
    }
    /// IPv4 identification, 0 for IPv6.
    pub fn ip_id(&self) -> u16 {
        ip_id(self.raw)
    }
    pub fn option(&self, kind: u8) -> Option<&'a [u8]> {
        let mut o = &self.raw[self.l4 + 20..self.data];
        loop {
            match *o.first()? {
                0 => return None,
                1 => o = &o[1..],
                k => {
                    let len = *o.get(1)? as usize;
                    let body = o.get(2..len)?;
                    if k == kind {
                        return Some(body);
                    }
                    o = &o[len..];
                }
            }
        }
    }

    fn timestamps(&self) -> Option<&'a [u8]> {
        self.option(8).filter(|t| t.len() == 8)
    }

    /// Builds a new packet with the same endpoints. TCP options other than timestamps are not
    /// kept. `None` if the result does not fit an IP packet.
    pub fn build(&self, s: &Segment) -> Option<Vec<u8>> {
        let mut opts = Vec::with_capacity(32);
        let (mut seq, mut ack, mut flags) = (s.seq, self.ack(), self.flags());
        let none = Fooling::default();
        let f = s.fooling.unwrap_or(&none);
        if f.badseq {
            seq = seq.wrapping_add_signed(f.badseq_increment);
            ack = ack.wrapping_add_signed(f.badseq_ack_increment);
        }
        if !s.last {
            flags &= !FIN;
        }
        if f.datanoack && flags & (SYN | RST) == 0 && !s.data.is_empty() {
            flags &= !ACK;
        }
        if f.md5sig {
            opts.extend([19, 18]);
            opts.extend(std::iter::repeat_with(|| fastrand::u8(..)).take(16));
        }
        if let Some(ts) = self.timestamps() {
            let mut val = u32::from_be_bytes(ts[..4].try_into().unwrap());
            if f.ts {
                val = val.wrapping_add_signed(TS_INCREMENT);
            }
            opts.extend([8, 10]);
            opts.extend(val.to_be_bytes());
            opts.extend(&ts[4..]);
        }
        opts.resize(opts.len().next_multiple_of(4), 1);

        let l4_len = 20 + opts.len() + s.data.len();
        let mut p = ip_header(self.raw, TCP, s.ttl, s.ip_id, l4_len)?;
        let l4 = p.len();
        p.extend(&self.raw[self.l4..self.l4 + 4]); // ports
        p.extend(seq.to_be_bytes());
        p.extend(ack.to_be_bytes());
        p.extend((((5 + opts.len() as u16 / 4) << 12) | flags).to_be_bytes());
        p.extend(&self.raw[self.l4 + 14..self.l4 + 16]); // window
        p.extend([0; 4]);
        p.extend(opts);
        p.extend(s.data);
        let mut sum = l4_checksum(&p, l4, TCP);
        if f.badsum {
            sum ^= fastrand::u16(1..);
        }
        p[l4 + 16..l4 + 18].copy_from_slice(&sum.to_be_bytes());
        Some(p)
    }

    /// Copy of the packet with its checksums completed, which offloading may have left unfinished.
    pub fn with_checksums(&self) -> Vec<u8> {
        let mut p = self.raw.to_vec();
        if p[0] >> 4 == 4 {
            fix_ip_checksum(&mut p);
        }
        p[self.l4 + 16..self.l4 + 18].fill(0);
        let sum = l4_checksum(&p, self.l4, TCP);
        p[self.l4 + 16..self.l4 + 18].copy_from_slice(&sum.to_be_bytes());
        p
    }

    /// Copy of the packet with another IPv4 identification.
    pub fn with_ip_id(&self, id: u16) -> Vec<u8> {
        let mut p = self.raw.to_vec();
        set_ip_id(&mut p, id);
        p
    }
}

impl<'a> UdpPacket<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        let (raw, l4) = find_l4(raw, UDP)?;
        // a datagram shorter than the IP payload has UDP options behind it, which `build` would lose
        let len = u16::from_be_bytes([*raw.get(l4 + 4)?, *raw.get(l4 + 5)?]) as usize;
        (len >= 8 && l4 + len == raw.len()).then_some(UdpPacket { raw, l4 })
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.raw[self.l4 + 8..]
    }
    pub fn addrs(&self) -> (IpAddr, IpAddr) {
        addrs(self.raw).expect("validated by parse")
    }
    pub fn ports(&self) -> (u16, u16) {
        let port = |at: usize| u16::from_be_bytes([self.raw[at], self.raw[at + 1]]);
        (port(self.l4), port(self.l4 + 2))
    }
    pub fn ttl(&self) -> u8 {
        ttl(self.raw)
    }
    /// IPv4 identification, 0 for IPv6.
    pub fn ip_id(&self) -> u16 {
        ip_id(self.raw)
    }

    /// Builds a new packet with the same endpoints. `None` if it does not fit an IP packet.
    pub fn build(&self, ttl: u8, ip_id: u16, badsum: bool, data: &[u8]) -> Option<Vec<u8>> {
        let l4_len = 8 + data.len();
        let mut p = ip_header(self.raw, UDP, ttl, ip_id, l4_len)?;
        let l4 = p.len();
        p.extend(&self.raw[self.l4..self.l4 + 4]); // ports
        p.extend(u16::try_from(l4_len).ok()?.to_be_bytes());
        p.extend([0; 2]);
        p.extend(data);
        // RFC 768: 0 means "no checksum", so a computed 0 is sent as 0xFFFF
        let mut sum = match l4_checksum(&p, l4, UDP) {
            0 => 0xFFFF,
            sum => sum,
        };
        if badsum {
            // never 0 either: over IPv4 the server would accept that fake
            sum = std::iter::repeat_with(|| fastrand::u16(1..)).find(|&s| s != sum)?;
        }
        p[l4 + 6..l4 + 8].copy_from_slice(&sum.to_be_bytes());
        Some(p)
    }
}

/// Splits a packet made by `build` into two IP fragments, `pos` bytes after the IP header.
/// `None` if `pos` is not a multiple of 8 inside the IP payload.
pub(crate) fn fragment(p: &[u8], pos: usize, id: u16) -> Option<[Vec<u8>; 2]> {
    let v6 = p[0] >> 4 == 6;
    let (header, body) = p.split_at(if v6 { 40 } else { 20 });
    if pos == 0 || !pos.is_multiple_of(8) || pos >= body.len() {
        return None;
    }
    let id32 = fastrand::u32(1..); // IPv6 has its own, wider id
    Some([(0, &body[..pos], true), (pos as u16, &body[pos..], false)].map(|(offset, part, more)| {
        let mut f = header.to_vec();
        if v6 {
            f[4..6].copy_from_slice(&(8 + part.len() as u16).to_be_bytes());
            f[6] = 44; // fragment header
            f.extend([p[6], 0]);
            // the offset is in units of 8 bytes above 3 flag bits, which equals the byte offset
            f.extend((offset | more as u16).to_be_bytes());
            f.extend(id32.to_be_bytes());
        } else {
            f[2..4].copy_from_slice(&(20 + part.len() as u16).to_be_bytes());
            f[4..6].copy_from_slice(&id.to_be_bytes());
            // also clears DF
            f[6..8].copy_from_slice(&((offset / 8) | ((more as u16) << 13)).to_be_bytes());
            fix_ip_checksum(&mut f);
        }
        f.extend(part);
        f
    }))
}

/// Changes the IPv4 identification in place; no-op for IPv6.
pub fn set_ip_id(p: &mut [u8], id: u16) {
    if p[0] >> 4 == 4 {
        p[4..6].copy_from_slice(&id.to_be_bytes());
        fix_ip_checksum(p);
    }
}

fn fix_ip_checksum(p: &mut [u8]) {
    let hlen = (p[0] & 15) as usize * 4;
    p[10..12].fill(0);
    let sum = !fold(sum_words(&p[..hlen]));
    p[10..12].copy_from_slice(&sum.to_be_bytes());
}

fn sum_words(d: &[u8]) -> u64 {
    d.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u64).sum()
}

fn fold(mut s: u64) -> u16 {
    while s > 0xFFFF {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// TCP or UDP checksum over the pseudo header; the stored checksum field counts as data.
fn l4_checksum(p: &[u8], l4: usize, proto: u8) -> u16 {
    let addrs = if p[0] >> 4 == 6 { &p[8..40] } else { &p[12..20] };
    !fold(sum_words(addrs) + sum_words(&p[l4..]) + proto as u64 + (p.len() - l4) as u64)
}

/// Checks the IPv4 header checksum too.
pub fn checksums_ok(p: &[u8]) -> bool {
    let tcp = TcpPacket::parse(p).map(|t| (t.raw, t.l4, TCP));
    tcp.or_else(|| UdpPacket::parse(p).map(|u| (u.raw, u.l4, UDP))).is_some_and(|(raw, l4, proto)| {
        l4_checksum(raw, l4, proto) == 0 && (raw[0] >> 4 == 6 || fold(sum_words(&raw[..(raw[0] & 15) as usize * 4])) == 0xFFFF)
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A client packet with a timestamp option.
    pub fn sample(v6: bool, seq: u32, data: &[u8]) -> Vec<u8> {
        let l4 = 32 + data.len();
        let mut p = if v6 {
            let mut p = vec![0x60, 0, 0x12, 0x34];
            p.extend((l4 as u16).to_be_bytes());
            p.extend([6, 64]);
            p.extend([0x20; 32]);
            p
        } else {
            let mut p = vec![0x45, 0];
            p.extend((20 + l4 as u16).to_be_bytes());
            p.extend([0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 1, 2, 3, 4]);
            fix_ip_checksum(&mut p);
            p
        };
        let at = p.len();
        p.extend([0xC0, 0x00, 0x01, 0xBB]);
        p.extend(seq.to_be_bytes());
        p.extend(1_000_000u32.to_be_bytes());
        p.extend([0x80, 0x18, 1, 0xF6, 0, 0, 0, 0, 1, 1, 8, 10, 0, 0x20, 0, 0, 0, 0, 0, 9]);
        p.extend(data);
        let s = l4_checksum(&p, at, TCP);
        p[at + 16..at + 18].copy_from_slice(&s.to_be_bytes());
        p
    }

    /// A client packet to port 443.
    pub fn sample_udp(v6: bool, data: &[u8]) -> Vec<u8> {
        let len = (8 + data.len()) as u16;
        let mut p = ip_header(&sample(v6, 0, b""), UDP, 64, 0x1234, len as usize).unwrap();
        let at = p.len();
        p.extend([0xC0, 0x00, 0x01, 0xBB]);
        p.extend(len.to_be_bytes());
        p.extend([0, 0]);
        p.extend(data);
        let s = l4_checksum(&p, at, UDP);
        p[at + 6..at + 8].copy_from_slice(&s.to_be_bytes());
        p
    }

    #[test]
    fn udp_parse_and_rebuild() {
        // the checksum written by hand: 0a00+0001+0102+0304 +11+0a +c000+01bb+000a+6869, inverted
        assert_eq!(sample_udp(false, b"hi")[26..28], [0xC7, 0xAE]);
        for v6 in [false, true] {
            for data in [&b"hello"[..], b"", b"even"] {
                let mut raw = sample_udp(v6, data);
                let good = raw.clone();
                let l4 = raw.len() - data.len() - 8;
                // offloading leaves an unfinished checksum, rebuilding must complete it
                raw[l4 + 6] ^= 0x55;
                assert!(checksums_ok(&good) && !checksums_ok(&raw));
                raw.extend([0; 3]); // link padding
                let p = UdpPacket::parse(&raw).unwrap();
                assert_eq!((p.payload(), p.ttl(), p.ip_id()), (data, 64, if v6 { 0 } else { 0x1234 }));
                assert_eq!(p.build(64, p.ip_id(), false, data).unwrap(), good);
                assert!(!checksums_ok(&p.build(64, 1, true, data).unwrap()));
                assert!(p.build(64, 1, false, &[0; 65535]).is_none());
                assert!(TcpPacket::parse(&good).is_none());

                raw[l4 + 5] -= 1; // UDP length no longer fills the packet
                assert!(UdpPacket::parse(&raw).is_none());
            }
        }
        assert!(UdpPacket::parse(&sample(false, 1, b"x")).is_none());
    }

    #[test]
    fn udp_checksum_is_never_zero() {
        for v6 in [false, true] {
            let raw = sample_udp(v6, &[0, 0]);
            let at = raw.len() - 4;
            // adding the checksum to the data makes the new one 0
            let data = [raw[at], raw[at + 1]];
            let p = UdpPacket::parse(&raw).unwrap();
            let b = p.build(64, 1, false, &data).unwrap();
            assert_eq!(b[at..at + 2], [0xFF, 0xFF]);
            assert!(checksums_ok(&b));
        }
    }

    #[test]
    fn fragments() {
        let raw = sample_udp(false, &[7; 100]);
        let [a, b] = fragment(&raw, 16, 0x4321).unwrap();
        assert_eq!((&a[2..8], &b[2..8]), (&[0, 36, 0x43, 0x21, 0x20, 0][..], &[0, 112, 0x43, 0x21, 0, 2][..]));
        assert!([&a, &b].iter().all(|f| fold(sum_words(&f[..20])) == 0xFFFF));
        assert_eq!([&a[20..], &b[20..]].concat(), raw[20..]);

        let raw = sample_udp(true, &[7; 100]);
        let [a, b] = fragment(&raw, 16, 0).unwrap();
        assert_eq!((&a[4..7], &b[4..7]), (&[0, 24, 44][..], &[0, 100, 44][..]));
        assert_eq!((&a[40..44], &b[40..44]), (&[UDP, 0, 0, 1][..], &[UDP, 0, 0, 16][..]));
        assert!(a[44..48] == b[44..48] && a[44..48] != [0; 4]);
        assert_eq!([&a[48..], &b[48..]].concat(), raw[40..]);

        assert_eq!(addrs(&b), addrs(&raw));
        assert!([0, 12, 108, 112].iter().all(|&pos| fragment(&raw, pos, 1).is_none()));
    }

    #[test]
    fn rebuild_matches_original() {
        for v6 in [false, true] {
            let raw = sample(v6, 5000, b"hello");
            assert!(checksums_ok(&raw));
            let p = TcpPacket::parse(&raw).unwrap();
            assert_eq!((p.ports(), p.seq(), p.ack(), p.ttl(), p.payload()), ((49152, 443), 5000, 1_000_000, 64, &b"hello"[..]));
            let b = p.build(&Segment { seq: 5000, ttl: 64, ip_id: p.ip_id(), fooling: None, last: true, data: b"hello" }).unwrap();
            assert!(checksums_ok(&b));
            let q = TcpPacket::parse(&b).unwrap();
            assert_eq!((q.addrs(), q.ports(), q.flags(), q.option(8), q.payload()), (p.addrs(), p.ports(), p.flags(), p.option(8), p.payload()));
        }
    }

    #[test]
    fn fooling() {
        let raw = sample(false, 5000, b"x");
        let p = TcpPacket::parse(&raw).unwrap();
        let mk = |f: Fooling| p.build(&Segment { seq: 5000, ttl: 3, ip_id: 1, fooling: Some(&f), last: false, data: b"fake" }).unwrap();
        let b = mk(Fooling { badsum: true, ..Default::default() });
        assert!(!checksums_ok(&b));
        let b = mk(Fooling { md5sig: true, badseq: true, ts: true, datanoack: true, ..Default::default() });
        assert!(checksums_ok(&b));
        let q = TcpPacket::parse(&b).unwrap();
        assert_eq!(q.seq(), 5000u32.wrapping_sub(10_000));
        assert_eq!(q.ack(), 1_000_000 - 66_000);
        assert_eq!(q.option(19).unwrap().len(), 16);
        assert_eq!(q.option(8).unwrap()[..4], (0x200000u32 - 600_000).to_be_bytes());
        assert_eq!((q.flags() & ACK, q.ttl(), q.payload()), (0, 3, &b"fake"[..]));
    }

    #[test]
    fn malformed_input() {
        fastrand::seed(2);
        for v6 in [false, true] {
            let good = [sample(v6, 1, b"data"), sample_udp(v6, b"data")];
            for i in 0..100_000 {
                let good = &good[i % 2];
                let mut b = good[..fastrand::usize(..=good.len())].to_vec();
                for _ in 0..3 {
                    if !b.is_empty() {
                        let i = fastrand::usize(..b.len());
                        b[i] = fastrand::u8(..);
                    }
                }
                if let Some(p) = TcpPacket::parse(&b) {
                    p.option(8);
                    p.payload();
                }
                if let Some(p) = UdpPacket::parse(&b) {
                    p.build(p.ttl(), p.ip_id(), false, p.payload()).unwrap();
                }
                addrs(&b);
            }
        }
    }
}
