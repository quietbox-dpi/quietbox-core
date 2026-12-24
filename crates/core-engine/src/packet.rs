//! TCP packet parsing and building.
use std::net::IpAddr;

pub const SYN: u16 = 0x02;
pub const RST: u16 = 0x04;
pub const ACK: u16 = 0x10;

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
const TS_INCREMENT: i32 = -600_000;

/// A parsed TCP/IP packet. Offsets were validated by `parse`.
#[derive(Clone, Copy)]
pub struct TcpPacket<'a> {
    raw: &'a [u8],
    l4: usize,
    data: usize,
}

/// One segment to build on top of an existing packet's addressing.
pub struct Segment<'a> {
    pub seq: u32,
    pub ttl: u8,
    pub ip_id: u16,
    pub fooling: Option<&'a Fooling>,
    pub data: &'a [u8],
}

impl<'a> TcpPacket<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        let (raw, l4) = match raw.first()? >> 4 {
            4 if raw.len() >= 20 => {
                let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                let fragment = u16::from_be_bytes([raw[6], raw[7]]) & 0x3FFF != 0; // MF or offset
                if raw[9] != 6 || fragment {
                    return None;
                }
                (raw.get(..total)?, (raw[0] & 15) as usize * 4)
            }
            6 if raw.len() >= 40 => {
                let raw = raw.get(..40 + u16::from_be_bytes([raw[4], raw[5]]) as usize)?;
                let (mut next, mut at) = (raw[6], 40);
                // hop-by-hop, routing and destination options; anything else is not plain TCP
                while matches!(next, 0 | 43 | 60) {
                    next = *raw.get(at)?;
                    at += 8 + *raw.get(at + 1)? as usize * 8;
                }
                if next != 6 {
                    return None;
                }
                (raw, at)
            }
            _ => return None,
        };
        let hlen = (raw.get(l4 + 12)? >> 4) as usize * 4;
        let data = l4 + hlen;
        (l4 >= 20 && hlen >= 20 && data <= raw.len()).then_some(TcpPacket { raw, l4, data })
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.raw[at..at + 4].try_into().unwrap())
    }
    fn is_v6(&self) -> bool {
        self.raw[0] >> 4 == 6
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn payload(&self) -> &'a [u8] {
        &self.raw[self.data..]
    }
    pub fn addrs(&self) -> (IpAddr, IpAddr) {
        if self.is_v6() {
            let a = |at: usize| IpAddr::from(<[u8; 16]>::try_from(&self.raw[at..at + 16]).unwrap());
            (a(8), a(24))
        } else {
            let a = |at: usize| IpAddr::from(<[u8; 4]>::try_from(&self.raw[at..at + 4]).unwrap());
            (a(12), a(16))
        }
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
        self.raw[if self.is_v6() { 7 } else { 8 }]
    }
    /// IPv4 identification, 0 for IPv6.
    pub fn ip_id(&self) -> u16 {
        if self.is_v6() { 0 } else { u16::from_be_bytes([self.raw[4], self.raw[5]]) }
    }
    /// Body of a TCP option.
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
        if f.datanoack && flags & (SYN | RST) == 0 && !s.data.is_empty() {
            flags &= !ACK;
        }
        if f.md5sig {
            opts.extend([19, 18]);
            opts.extend(std::iter::repeat_with(|| fastrand::u8(..)).take(16));
        }
        if let Some(ts) = self.option(8).filter(|t| t.len() == 8) {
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
        let mut p;
        if self.is_v6() {
            p = Vec::with_capacity(40 + l4_len);
            p.extend(&self.raw[..4]); // version, traffic class, flow label
            p.extend(u16::try_from(l4_len).ok()?.to_be_bytes());
            p.extend([6, s.ttl]);
            p.extend(&self.raw[8..40]);
        } else {
            p = Vec::with_capacity(20 + l4_len);
            p.extend([0x45, self.raw[1]]);
            p.extend(u16::try_from(20 + l4_len).ok()?.to_be_bytes());
            p.extend(s.ip_id.to_be_bytes());
            p.extend([self.raw[6] & 0x40, 0, s.ttl, 6, 0, 0]); // keep DF only
            p.extend(&self.raw[12..20]);
            fix_ip_checksum(&mut p);
        }
        let l4 = p.len();
        p.extend(&self.raw[self.l4..self.l4 + 4]); // ports
        p.extend(seq.to_be_bytes());
        p.extend(ack.to_be_bytes());
        p.extend((((5 + opts.len() as u16 / 4) << 12) | flags).to_be_bytes());
        p.extend(&self.raw[self.l4 + 14..self.l4 + 16]); // window
        p.extend([0; 4]);
        p.extend(opts);
        p.extend(s.data);
        let mut sum = tcp_checksum(&p, l4);
        if f.badsum {
            sum ^= fastrand::u16(1..);
        }
        p[l4 + 16..l4 + 18].copy_from_slice(&sum.to_be_bytes());
        Some(p)
    }

    /// Copy of the packet with another IPv4 identification.
    pub fn with_ip_id(&self, id: u16) -> Vec<u8> {
        let mut p = self.raw.to_vec();
        set_ip_id(&mut p, id);
        p
    }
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

/// TCP checksum over the pseudo header; the stored checksum field counts as data.
fn tcp_checksum(p: &[u8], l4: usize) -> u16 {
    let addrs = if p[0] >> 4 == 6 { &p[8..40] } else { &p[12..20] };
    !fold(sum_words(addrs) + sum_words(&p[l4..]) + 6 + (p.len() - l4) as u64)
}

/// True if both checksums of a packet are right.
pub fn checksums_ok(p: &[u8]) -> bool {
    TcpPacket::parse(p).is_some_and(|t| {
        tcp_checksum(t.raw, t.l4) == 0 && (t.is_v6() || fold(sum_words(&t.raw[..(t.raw[0] & 15) as usize * 4])) == 0xFFFF)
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
        let s = tcp_checksum(&p, at);
        p[at + 16..at + 18].copy_from_slice(&s.to_be_bytes());
        p
    }

    #[test]
    fn rebuild_matches_original() {
        for v6 in [false, true] {
            let raw = sample(v6, 5000, b"hello");
            assert!(checksums_ok(&raw));
            let p = TcpPacket::parse(&raw).unwrap();
            assert_eq!((p.ports(), p.seq(), p.ack(), p.ttl(), p.payload()), ((49152, 443), 5000, 1_000_000, 64, &b"hello"[..]));
            let b = p.build(&Segment { seq: 5000, ttl: 64, ip_id: p.ip_id(), fooling: None, data: b"hello" }).unwrap();
            assert!(checksums_ok(&b));
            let q = TcpPacket::parse(&b).unwrap();
            assert_eq!((q.addrs(), q.ports(), q.flags(), q.option(8), q.payload()), (p.addrs(), p.ports(), p.flags(), p.option(8), p.payload()));
        }
    }

    #[test]
    fn fooling() {
        let raw = sample(false, 5000, b"x");
        let p = TcpPacket::parse(&raw).unwrap();
        let mk = |f: Fooling| p.build(&Segment { seq: 5000, ttl: 3, ip_id: 1, fooling: Some(&f), data: b"fake" }).unwrap();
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
            let good = sample(v6, 1, b"data");
            for _ in 0..50_000 {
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
            }
        }
    }
}
