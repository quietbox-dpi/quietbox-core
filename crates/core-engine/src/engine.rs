//! Packet-level desync. Feed it outgoing TCP and UDP packets; it says whether to let each one through and
//! which packets to inject. It does no I/O.
//!
//! A strategy is turned into a list of `Step`s (what to send, at which stream offset, real or
//! fake), and a single emitter builds the packets.
use crate::{
    config::Profile,
    net,
    packet::{self, Segment, TcpPacket, UdpPacket},
    proto::{self, L7, Marker, Pos},
    strategy::{IpIdMode, Kind, PacketStrategy, Split, UdpMode},
    tls_mod::{self, FakeTls},
};
use std::{collections::HashMap, net::IpAddr, ops::Range, time::{Duration, Instant}};

/// Largest ClientHello we wait for; post-quantum ones are about 1800 bytes.
const MAX_REQUEST: usize = 16 * 1024;
const MAX_PAYLOAD: usize = 9216;
const FLOW_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// The injected packets replace this one.
    Drop,
}

#[derive(Debug)]
pub struct OutPacket {
    pub data: Vec<u8>,
    /// Send this instead if `data` exceeds the MTU.
    pub fallback: Option<Vec<u8>>,
}

type FlowKey = (IpAddr, IpAddr, u16, u16);

/// A TLS request spread over several packets.
struct Flow {
    seen: Instant,
    start: u32,
    size: usize,
    /// Reassembled so far; empty once the request was handled.
    data: Vec<u8>,
    held: Vec<Vec<u8>>,
}

pub struct Engine {
    profile: Profile,
    strategy: PacketStrategy,
    fake_tls: FakeTls,
    flows: HashMap<FlowKey, Flow>,
    /// UDP flows that carried a QUIC Initial, and when they were last used.
    quic: HashMap<FlowKey, Instant>,
    /// See `with_udp_ttl`.
    udp_ttl: Option<u8>,
    decoyed: HashMap<FlowKey, Instant>,
    purged: Option<Instant>,
}

struct Step {
    /// Offset in the packet payload.
    at: usize,
    data: Vec<u8>,
    /// Bytes of `data` that lie before `at`.
    overlap: usize,
    fake: bool,
    /// Index of the segment in stream order.
    part: u16,
}

impl Engine {
    /// `None` if the profile uses a stream strategy.
    pub fn new(profile: Profile) -> Option<Self> {
        let Kind::Packet(strategy) = profile.strategy.kind.clone() else { return None };
        let fake_tls = FakeTls::new(strategy.tls_mods.clone());
        Some(Engine { profile, strategy, fake_tls, flows: HashMap::new(), quic: HashMap::new(), udp_ttl: None, decoyed: HashMap::new(), purged: None })
    }

    /// Sends decoys with this TTL before every UDP flow it is fed, whatever the profile's domains: games and calls
    /// have no hostname. QUIC on port 443 and strategies made for all UDP are left to the strategy.
    pub fn with_udp_ttl(mut self, ttl: u8) -> Self {
        self.udp_ttl = Some(ttl.max(1));
        self
    }

    pub fn process(&mut self, raw: &[u8], now: Instant, out: &mut Vec<OutPacket>) -> Verdict {
        if self.purged.is_none_or(|t| now - t > FLOW_IDLE) {
            self.flows.retain(|_, f| now - f.seen < FLOW_IDLE);
            self.quic.retain(|_, seen| now - *seen < FLOW_IDLE);
            self.decoyed.retain(|_, seen| now - *seen < FLOW_IDLE);
            self.purged = Some(now);
        }
        let Some(p) = TcpPacket::parse(raw) else {
            let handled = UdpPacket::parse(raw).is_some_and(|p| match self.udp_ttl {
                Some(ttl) if self.wants_decoys(&p) => self.decoy_udp(&p, ttl, now, out).is_some(),
                _ => !self.is_established_quic(&p, now) && self.desync_udp(&p, out).is_some(),
            });
            return if handled { Verdict::Drop } else { Verdict::Pass };
        };
        let ((src, dst), (sport, dport)) = (p.addrs(), p.ports());
        let key = (src, dst, sport, dport);
        if p.flags() & (packet::SYN | packet::RST) != 0 {
            self.flows.remove(&key);
            return Verdict::Pass;
        }
        let data = p.payload();
        if data.is_empty() {
            return Verdict::Pass;
        }

        if let Some(flow) = self.flows.get_mut(&key).filter(|f| !f.held.is_empty()) {
            flow.seen = now;
            if p.seq() == flow.start.wrapping_add(flow.data.len() as u32) {
                flow.data.extend(data);
                flow.held.push(p.with_checksums());
                if flow.data.len() >= flow.size {
                    let (request, held) = (std::mem::take(&mut flow.data), std::mem::take(&mut flow.held));
                    self.release(&request, held, out);
                }
                return Verdict::Drop;
            }
            // retransmission or reordering: give up and let everything through
            flow.data.clear();
            out.extend(flow.held.drain(..).map(|data| OutPacket { data, fallback: None }));
        }

        let l7 = proto::detect(data);
        let size = proto::tls_record_len(data);
        if l7 == L7::Tls && size > data.len() && size <= MAX_REQUEST {
            let retransmitted =
                self.flows.get(&key).is_some_and(|f| (p.seq().wrapping_sub(f.start) as usize) < f.size);
            if !retransmitted {
                let flow = Flow { seen: now, start: p.seq(), size, data: data.to_vec(), held: vec![p.with_checksums()] };
                self.flows.insert(key, flow);
                return Verdict::Drop;
            }
        }
        if self.wants(data, l7) && self.desync(&p, data, 0, l7, &mut None, out) { Verdict::Drop } else { Verdict::Pass }
    }

    fn wants_decoys(&self, p: &UdpPacket) -> bool {
        let s = &self.strategy;
        p.ports().1 != 443 && !s.any_protocol && s.udp.is_none() && !p.payload().is_empty() && net::is_remote(p.addrs().1)
    }

    /// `None` leaves the packet alone: only the first one of a flow gets decoys.
    fn decoy_udp(&mut self, p: &UdpPacket, ttl: u8, now: Instant, out: &mut Vec<OutPacket>) -> Option<()> {
        let ((src, dst), (sport, dport)) = (p.addrs(), p.ports());
        if self.decoyed.insert((src, dst, sport, dport), now).is_some() {
            return None;
        }
        let base = first_id(p.ip_id());
        let decoy = p.build(ttl, self.ip_id(base, 0), false, &net::decoy(p.payload()))?;
        let real = p.build(p.ttl(), self.ip_id(base, 1), false, p.payload())?;
        out.extend(std::iter::repeat_n(decoy, net::DECOYS).chain([real]).map(|data| OutPacket { data, fallback: None }));
        Some(())
    }

    /// A QUIC packet after the Initials, which `any_protocol` would take for an unknown protocol.
    /// Those are encrypted, so there is nothing to hide, and fragmenting them defeats path MTU
    /// discovery: a probe that is too large arrives in pieces, and later packets of its size get lost.
    fn is_established_quic(&mut self, p: &UdpPacket, now: Instant) -> bool {
        if !self.strategy.any_protocol {
            return false; // not recognized, so left alone anyway
        }
        let ((src, dst), (sport, dport)) = (p.addrs(), p.ports());
        let key = (src, dst, sport, dport);
        if proto::is_quic_initial(p.payload()) {
            self.quic.insert(key, now);
            return false;
        }
        self.quic.get_mut(&key).map(|seen| *seen = now).is_some()
    }

    /// `None` leaves the packet alone, otherwise `out` contains its replacement.
    ///
    /// Of the fooling options only `badsum` exists for UDP. As in zapret, a fake without it or a TTL
    /// reaches the server: harmless for QUIC, which drops invalid packets, but other protocols may not.
    fn desync_udp(&self, p: &UdpPacket, out: &mut Vec<OutPacket>) -> Option<()> {
        let (s, payload) = (&self.strategy, p.payload());
        // shortcut: the SNI is encrypted and not read, so as in zapret without a hostname a domain
        // list matches nothing; decrypt the Initial once such profiles need UDP
        if payload.is_empty() || !self.profile.domains.is_empty() {
            return None;
        }
        let quic = proto::is_quic_initial(payload);
        if !(quic || proto::is_known_udp(payload) || s.any_protocol) {
            return None;
        }
        let tamper = s.udp == Some(UdpMode::Tamper) && proto::is_dht(payload);
        if !(s.fake || tamper || s.udp == Some(UdpMode::IpFrag)) {
            return None;
        }

        let base = first_id(p.ip_id());
        let mut packets = Vec::new();
        if s.fake {
            let fake = p.build(s.ttl.unwrap_or(p.ttl()), self.ip_id(base, 0), s.fooling.badsum, &net::decoy(payload))?;
            packets.resize(s.repeats, fake);
        }
        // a new first key, "00" with the value "x", keeps the message valid but hides the "d1:" start
        let tampered = tamper.then(|| [b"d2:001:x", &payload[1..]].concat());
        let id = self.ip_id(base, s.fake as u16);
        // rebuilt even if unchanged: checksum offloading may have left the original's unfinished
        let real = p.build(p.ttl(), id, false, tampered.as_deref().unwrap_or(payload))?;
        if s.udp == Some(UdpMode::IpFrag) {
            // like zapret, fall back to the end of the UDP header if the packet is too short
            let pos = if s.udp_frag_pos < 8 + payload.len() { s.udp_frag_pos } else { 8 };
            // the fragments are matched by id, so it cannot be 0
            packets.extend(packet::fragment(&real, pos, first_id(id))?);
        } else {
            packets.push(real);
        }
        out.extend(packets.into_iter().map(|data| OutPacket { data, fallback: None }));
        Some(())
    }

    fn ip_id(&self, base: u16, slot: u16) -> u16 {
        match self.strategy.ip_id {
            IpIdMode::Zero => 0,
            IpIdMode::Rnd => fastrand::u16(1..),
            _ => nonzero_add(base, slot),
        }
    }

    fn wants(&self, request: &[u8], l7: L7) -> bool {
        proto::hostname(request, l7).is_some_and(|h| self.profile.matches(&h))
    }

    /// Sends the held packets of a complete request, desynced if the host matches.
    fn release(&self, request: &[u8], held: Vec<Vec<u8>>, out: &mut Vec<OutPacket>) {
        let wanted = self.wants(request, L7::Tls);
        let (mut offset, mut next_id) = (0, None);
        for raw in held {
            let p = TcpPacket::parse(&raw).expect("parsed before it was held");
            if !(wanted && self.desync(&p, request, offset, L7::Tls, &mut next_id, out)) {
                // untouched packets continue the id sequence we started
                let data = match next_id.as_mut().filter(|_| self.strategy.ip_id != IpIdMode::Zero) {
                    Some(id) => {
                        *id = nonzero_add(*id, 1);
                        p.with_ip_id(nonzero_add(*id, u16::MAX))
                    }
                    None => p.raw().to_vec(),
                };
                out.push(OutPacket { data, fallback: None });
            }
            offset += p.payload().len();
        }
    }

    /// `request` is the whole request and `offset` where this packet starts in it. Returns true if
    /// `out` now contains a replacement for the packet.
    fn desync(&self, p: &TcpPacket, request: &[u8], offset: usize, l7: L7, next_id: &mut Option<u16>, out: &mut Vec<OutPacket>) -> bool {
        let (s, payload) = (&self.strategy, p.payload());
        if payload.len() > MAX_PAYLOAD {
            return false;
        }
        let mut steps = Vec::new();
        if s.fake && offset == 0 {
            let data = if l7 == L7::Tls { self.fake_tls.render(request) } else { tls_mod::FAKE_HTTP.to_vec() };
            steps.push(Step { at: 0, data, overlap: 0, fake: true, part: 0 });
        }
        // position in the request -> position in this packet
        let local = |pos: usize| pos.checked_sub(offset).filter(|p| (1..payload.len()).contains(p));
        match s.split {
            Some(Split::Multi | Split::MultiDisorder) => self.plan_multi(payload, request, offset, l7, local, &mut steps),
            Some(Split::Faked | Split::FakedDisorder) => self.plan_faked(payload, request, offset, l7, local, &mut steps),
            Some(Split::HostFake) => self.plan_host_fake(payload, request, l7, local, &mut steps),
            None => {}
        }
        if s.ttl.is_none() && !s.fooling.protects(p) {
            steps.retain(|s| !s.fake); // splitting alone still helps
        }
        if steps.is_empty() {
            return false;
        }
        if steps.iter().all(|s| s.fake) {
            steps.push(Step { at: 0, data: payload.to_vec(), overlap: 0, fake: false, part: 0 });
        }
        self.emit(p, steps, next_id, out)
    }

    fn overlap(&self, request: &[u8], l7: L7) -> usize {
        self.strategy.overlap.and_then(|o| proto::resolve(&o, request, l7)).unwrap_or(0)
    }

    /// A real segment, optionally preceded by junk at lower sequence numbers.
    fn real(&self, payload: &[u8], r: Range<usize>, overlap: usize, part: usize) -> Step {
        let junk = self.strategy.overlap_pattern.iter().copied().cycle().take(overlap);
        Step { at: r.start, data: junk.chain(payload[r].iter().copied()).collect(), overlap, fake: false, part: part as u16 }
    }

    fn plan_multi(&self, payload: &[u8], request: &[u8], offset: usize, l7: L7, local: impl Fn(usize) -> Option<usize>, steps: &mut Vec<Step>) {
        let cuts: Vec<usize> = proto::resolve_all(&self.strategy.cuts, request, l7).into_iter().filter_map(&local).collect();
        if cuts.is_empty() {
            return;
        }
        let disorder = self.strategy.split == Some(Split::MultiDisorder);
        let overlap = self.overlap(request, l7);
        // Split: junk before the first segment only, a later one could reach the application first.
        // Disorder: junk on the second segment, it must stay behind the cut.
        let (junk_part, junk) = match disorder {
            false if offset == 0 => (0, overlap),
            true => (1, local(overlap).filter(|&o| o < cuts[0]).unwrap_or(0)),
            false => (0, 0),
        };
        let bounds: Vec<usize> = [0].into_iter().chain(cuts).chain([payload.len()]).collect();
        let parts = bounds.windows(2).enumerate().map(|(i, w)| self.real(payload, w[0]..w[1], if i == junk_part { junk } else { 0 }, i));
        if disorder { steps.extend(parts.rev()) } else { steps.extend(parts) }
    }

    fn plan_faked(&self, payload: &[u8], request: &[u8], offset: usize, l7: L7, local: impl Fn(usize) -> Option<usize>, steps: &mut Vec<Step>) {
        let s = &self.strategy;
        // markers that fit the protocol win over plain numbers
        let (abs, relative): (Vec<&Pos>, Vec<&Pos>) = s.cuts.iter().partition(|c| c.marker == Marker::Abs);
        let cut = relative.into_iter().chain(abs).find_map(|c| proto::resolve(c, request, l7)).unwrap_or(1);
        let cut = local(cut);
        let disorder = s.split == Some(Split::FakedDisorder);
        let fake = |r: Range<usize>, part: usize| {
            let data = s.fake_pattern.iter().copied().cycle().skip((offset + r.start) % s.fake_pattern.len()).take(r.len()).collect();
            Step { at: r.start, data, overlap: 0, fake: true, part: part as u16 }
        };
        let Some(cut) = cut else {
            let order = s.faked_order >> 3;
            let whole = 0..payload.len();
            steps.extend((order == 0).then(|| fake(whole.clone(), 0)));
            steps.push(self.real(payload, whole.clone(), 0, 0));
            steps.extend((order <= 1).then(|| fake(whole, 0)));
            return;
        };
        let order = s.faked_order & 3;
        let overlap = self.overlap(request, l7);
        let mut segs = [(0, 0..cut), (1, cut..payload.len())];
        let junk = if disorder {
            segs.reverse();
            local(overlap).filter(|&o| o < cut).unwrap_or(0)
        } else if offset == 0 {
            overlap
        } else {
            0
        };
        // altorder drops fakes from the front: before 1st, after 1st, after 2nd
        for (sent, (part, r)) in segs.into_iter().enumerate() {
            let (before, after) = if sent == 0 { (order == 0, order <= 1) } else { (true, order <= 2) };
            steps.extend(before.then(|| fake(r.clone(), part)));
            steps.push(self.real(payload, r.clone(), if sent == 0 { junk } else { 0 }, part));
            steps.extend(after.then(|| fake(r, part)));
        }
    }

    fn plan_host_fake(&self, payload: &[u8], request: &[u8], l7: L7, local: impl Fn(usize) -> Option<usize>, steps: &mut Vec<Step>) {
        let s = &self.strategy;
        let find = |marker| proto::resolve(&Pos { marker, offset: 0 }, request, l7).and_then(&local);
        let (Some(host), Some(end)) = (find(Marker::Host), find(Marker::EndHost)) else { return };
        let decoy = self.decoy_host(end - host);
        let fake = || Step { at: host, data: decoy.clone(), overlap: 0, fake: true, part: 1 };
        let mid = s.mid_host.and_then(|m| proto::resolve(&m, request, l7)).and_then(&local).filter(|m| (host + 1..end).contains(m));
        let mut real = match mid {
            Some(m) => vec![self.real(payload, host..m, 0, 1), self.real(payload, m..end, 0, 2)],
            None => vec![self.real(payload, host..end, 0, 1)],
        };
        let tail = self.real(payload, end..payload.len(), 0, 1 + real.len());
        steps.push(self.real(payload, 0..host, 0, 0));
        steps.push(fake());
        if s.tail_first {
            steps.push(tail);
            steps.append(&mut real);
        } else {
            steps.append(&mut real);
            steps.push(fake());
            steps.push(tail);
        }
    }

    /// Exactly `len` bytes: the end of the configured host, or that host as `random.host`.
    fn decoy_host(&self, len: usize) -> Vec<u8> {
        let Some(h) = &self.strategy.fake_host else { return tls_mod::random_host(len).into_bytes() };
        match len.checked_sub(h.len() + 1) {
            Some(sub) => format!("{}.{h}", tls_mod::random_host(sub).replace('.', "x")).into_bytes(),
            None => h.as_bytes()[h.len() - len.min(h.len())..].to_vec(),
        }
    }

    fn emit(&self, p: &TcpPacket, steps: Vec<Step>, next_id: &mut Option<u16>, out: &mut Vec<OutPacket>) -> bool {
        let s = &self.strategy;
        let base = next_id.unwrap_or_else(|| first_id(p.ip_id()));
        // Without fakes ids follow stream order even when sent reversed, as if reordered in transit.
        let by_part = s.ip_id == IpIdMode::SeqGroup || !steps.iter().any(|s| s.fake);
        let mut used = 0;
        let mut packets = Vec::new();
        for (i, step) in steps.iter().enumerate() {
            let slot = if by_part { step.part } else { i as u16 };
            used = used.max(slot + 1);
            let ip_id = self.ip_id(base, slot);
            let build = |skip: usize, end: usize| {
                p.build(&Segment {
                    seq: p.seq().wrapping_add(step.at as u32).wrapping_sub((step.overlap - skip) as u32),
                    ttl: s.ttl.filter(|_| step.fake).unwrap_or(p.ttl()),
                    ip_id,
                    fooling: step.fake.then_some(&s.fooling),
                    last: !step.fake && step.at + step.data.len() - step.overlap == p.payload().len(),
                    data: &step.data[skip..end],
                })
            };
            let len = step.data.len();
            let Some(data) = build(0, len) else { return false };
            let fallback = if step.overlap > 0 {
                build(step.overlap, len)
            } else if step.fake && s.fooling.md5sig {
                // the option takes up to 20 bytes more, too many if the original filled the MTU
                build(0, len.saturating_sub(20).max(1))
            } else {
                None
            };
            let copies = if step.fake { s.repeats } else { 1 };
            packets.extend((0..copies).map(|_| OutPacket { data: data.clone(), fallback: fallback.clone() }));
        }
        *next_id = Some(nonzero_add(base, used));
        out.append(&mut packets);
        true
    }
}

fn first_id(id: u16) -> u16 {
    if id == 0 { fastrand::u16(1..) } else { id }
}

fn nonzero_add(id: u16, n: u16) -> u16 {
    match id.wrapping_add(n) {
        0 => 1,
        v => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{packet::{checksums_ok, tests::{sample, sample_udp}}, proto::tests::sample_quic, tls_mod::sample_hello};

    const SEQ: u32 = u32::MAX - 100; // sequence numbers wrap inside the request

    fn engine(s: &str) -> Engine {
        Engine::new(Profile { name: String::new(), strategy: s.parse().unwrap(), domains: vec!["discord.com".into()] }).unwrap()
    }

    /// Fakes in these tests carry md5sig, which a server drops.
    fn is_fake(p: &TcpPacket) -> bool {
        p.option(19).is_some()
    }

    /// What the server application reads. Data at or after `SEQ` must never conflict.
    fn server_view(out: &[OutPacket], len: usize) -> Vec<u8> {
        let mut buf = vec![None; len];
        for o in out {
            assert!(checksums_ok(&o.data));
            let p = TcpPacket::parse(&o.data).unwrap();
            if is_fake(&p) {
                continue;
            }
            for (i, &b) in p.payload().iter().enumerate() {
                let at = p.seq().wrapping_add(i as u32).wrapping_sub(SEQ) as i32;
                if at >= 0 {
                    // later data wins, as on Linux before it is read
                    buf[at as usize] = Some(b);
                }
            }
        }
        buf.into_iter().map(|b| b.expect("gap in stream")).collect()
    }

    /// Returns the injected packets.
    fn run(e: &mut Engine, req: &[u8], mss: usize, v6: bool) -> Vec<OutPacket> {
        let mut out = vec![];
        for (i, c) in req.chunks(mss).enumerate() {
            let raw = sample(v6, SEQ.wrapping_add((i * mss) as u32), c);
            if e.process(&raw, Instant::now(), &mut out) == Verdict::Pass {
                out.push(OutPacket { data: raw, fallback: None });
            }
        }
        out
    }

    /// Segments as (fake, stream offset, length).
    fn shape(out: &[OutPacket]) -> Vec<(bool, i32, usize)> {
        out.iter()
            .map(|o| {
                let p = TcpPacket::parse(&o.data).unwrap();
                (is_fake(&p), p.seq().wrapping_sub(SEQ) as i32, p.payload().len())
            })
            .collect()
    }

    #[test]
    fn every_strategy_delivers_the_request() {
        let f = "--dpi-desync-fooling=md5sig --dpi-desync-ttl=4";
        let http = b"GET / HTTP/1.1\r\nHost: cdn.discord.com\r\nAccept: */*\r\n\r\n".to_vec();
        let mut n = 0;
        for mode in ["multisplit", "multidisorder", "fakedsplit", "fakeddisorder", "hostfakesplit"] {
            for prefix in ["", "fake,"] {
                for pos in ["2", "1,midsld", "sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "method+2,midsld", "-1"] {
                    for extra in ["", "--dpi-desync-split-seqovl=1", "--dpi-desync-fakedsplit-mod=altorder=1", "--dpi-desync-fakedsplit-mod=altorder=19",
                        "--dpi-desync-hostfakesplit-mod=altorder=1,host=google.com", "--dpi-desync-hostfakesplit-midhost=midsld",
                        "--ip-id=seqgroup", "--ip-id=rnd", "--ip-id=zero", "--dpi-desync-repeats=3"] {
                        let s = format!("--dpi-desync={prefix}{mode} --dpi-desync-split-pos={pos} {f} {extra}");
                        for req in [http.clone(), sample_hello("discord.com", 0), sample_hello("discord.com", 1300)] {
                            // 60 and 170 put cuts and the host into later packets
                            for mss in [1400, 170, 60] {
                                if req == http && mss < http.len() {
                                    continue; // HTTP is not reassembled
                                }
                                for v6 in [false, true] {
                                    let out = run(&mut engine(&s), &req, mss, v6);
                                    assert!(server_view(&out, req.len()) == req, "{s} mss={mss}");
                                    n += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(n > 5000);
    }

    #[test]
    fn segment_order() {
        let req = sample_hello("discord.com", 0);
        let n = req.len();
        let go = |s: &str| shape(&run(&mut engine(&format!("{s} --dpi-desync-fooling=md5sig")), &req, 1400, false));
        let (r, f) = (false, true);
        assert_eq!(go("--dpi-desync=multisplit --dpi-desync-split-pos=2,9"), [(r, 0, 2), (r, 2, 7), (r, 9, n - 9)]);
        assert_eq!(go("--dpi-desync=multidisorder --dpi-desync-split-pos=2,9"), [(r, 9, n - 9), (r, 2, 7), (r, 0, 2)]);
        assert_eq!(go("--dpi-desync=multisplit --dpi-desync-split-pos=2 --dpi-desync-split-seqovl=5"), [(r, -5, 7), (r, 2, n - 2)]);
        assert_eq!(go("--dpi-desync=multidisorder --dpi-desync-split-pos=4,9 --dpi-desync-split-seqovl=3"), [(r, 9, n - 9), (r, 1, 8), (r, 0, 4)]);
        assert_eq!(go("--dpi-desync=multidisorder --dpi-desync-split-pos=4 --dpi-desync-split-seqovl=4"), [(r, 4, n - 4), (r, 0, 4)]);
        let (a, b) = ((0, 2), (2, n - 2));
        let seq = |v: &[(bool, (i32, usize))]| v.iter().map(|&(f, (o, l))| (f, o, l)).collect::<Vec<_>>();
        let faked = |mode: &str, o: u8| go(&format!("--dpi-desync={mode} --dpi-desync-split-pos=2 --dpi-desync-fakedsplit-mod=altorder={o}"));
        assert_eq!(faked("fakedsplit", 0), seq(&[(f, a), (r, a), (f, a), (f, b), (r, b), (f, b)]));
        assert_eq!(faked("fakedsplit", 1), seq(&[(r, a), (f, a), (f, b), (r, b), (f, b)]));
        assert_eq!(faked("fakedsplit", 2), seq(&[(r, a), (f, b), (r, b), (f, b)]));
        assert_eq!(faked("fakedsplit", 3), seq(&[(r, a), (f, b), (r, b)]));
        assert_eq!(faked("fakeddisorder", 1), seq(&[(r, b), (f, b), (f, a), (r, a), (f, a)]));
        let h = proto::tls_sni_range(&req).unwrap().0;
        let (pre, host, tail) = ((0, h), (h as i32, 11), (h as i32 + 11, n - h - 11));
        assert_eq!(go("--dpi-desync=hostfakesplit"), seq(&[(r, pre), (f, host), (r, host), (f, host), (r, tail)]));
        assert_eq!(go("--dpi-desync=hostfakesplit --dpi-desync-hostfakesplit-mod=altorder=1"), seq(&[(r, pre), (f, host), (r, tail), (r, host)]));
        assert_eq!(go("--dpi-desync=fake --dpi-desync-repeats=2"), [(f, 0, 517), (f, 0, 517), (r, 0, n)]);
    }

    #[test]
    fn fakes_never_contain_the_host() {
        let req = sample_hello("discord.com", 0);
        for s in ["fake,hostfakesplit", "fakedsplit", "fakeddisorder"] {
            let out = run(&mut engine(&format!("--dpi-desync={s} --dpi-desync-fooling=md5sig")), &req, 1400, false);
            for o in out.iter().filter(|o| is_fake(&TcpPacket::parse(&o.data).unwrap())) {
                assert!(!o.data.windows(7).any(|w| w == b"discord"));
            }
        }
        let e = engine("--dpi-desync=hostfakesplit --dpi-desync-ttl=3 --dpi-desync-hostfakesplit-mod=host=google.com");
        for len in 1..40 {
            let h = String::from_utf8(e.decoy_host(len)).unwrap();
            assert!(h.len() == len && (h.ends_with("google.com") || "google.com".ends_with(&h) || h.len() == 11), "{h}");
        }
    }

    #[test]
    fn ip_ids() {
        let ids = |s: &str| -> Vec<u16> {
            run(&mut engine(s), &sample_hello("discord.com", 0), 1400, false).iter().map(|o| TcpPacket::parse(&o.data).unwrap().ip_id().wrapping_sub(0x1234)).collect()
        };
        assert_eq!(ids("--dpi-desync=multisplit --dpi-desync-split-pos=2,9"), [0, 1, 2]);
        assert_eq!(ids("--dpi-desync=multidisorder --dpi-desync-split-pos=2,9"), [2, 1, 0]);
        assert_eq!(ids("--dpi-desync=fakedsplit --dpi-desync-ttl=3"), [0, 1, 2, 3, 4, 5]);
        assert_eq!(ids("--dpi-desync=fakedsplit --dpi-desync-ttl=3 --ip-id=seqgroup"), [0, 0, 0, 1, 1, 1]);
    }

    #[test]
    fn leaves_other_traffic_alone() {
        let mut e = engine("--dpi-desync=fake,multisplit --dpi-desync-ttl=3");
        for req in [sample_hello("example.com", 0), b"\x17\x03\x03 application data".to_vec()] {
            assert!(run(&mut e, &req, 1400, false).iter().all(|o| o.data == sample(false, SEQ, &req)));
        }
        let req = sample_hello("example.com", 1500);
        let out = run(&mut e, &req, 1400, false);
        assert_eq!((out.len(), server_view(&out, req.len())), (2, req.clone()));
    }

    /// The replacement for a UDP packet, empty if it was passed.
    fn run_udp(s: &str, v6: bool, data: &[u8]) -> Vec<Vec<u8>> {
        let mut e = Engine::new(Profile { name: String::new(), strategy: s.parse().unwrap(), domains: vec![] }).unwrap();
        let mut out = vec![];
        let verdict = e.process(&sample_udp(v6, data), Instant::now(), &mut out);
        assert_eq!(verdict == Verdict::Drop, !out.is_empty());
        out.into_iter().map(|o| o.data).collect()
    }

    #[test]
    fn udp_fake() {
        let quic = sample_quic(1);
        for v6 in [false, true] {
            let out = run_udp("--dpi-desync=fake,multisplit --dpi-desync-ttl=3 --dpi-desync-repeats=2", v6, &quic);
            assert!(out.len() == 3 && out[0] == out[1] && out.iter().all(|p| checksums_ok(p)));
            let (fake, real) = (UdpPacket::parse(&out[0]).unwrap(), UdpPacket::parse(&out[2]).unwrap());
            assert_eq!((fake.ttl(), fake.payload().len(), fake.payload()[0]), (3, 620, 0x40));
            assert_eq!((real.ttl(), real.payload()), (64, &quic[..]));
            if !v6 {
                assert_eq!((fake.ip_id(), real.ip_id()), (0x1234, 0x1235));
            }
            let out = run_udp("--dpi-desync=fake --dpi-desync-fooling=badsum", v6, &quic);
            assert_eq!(out.iter().map(|p| checksums_ok(p)).collect::<Vec<_>>(), [false, true]);
        }
        let any = "--dpi-desync=fake --dpi-desync-ttl=3 --dpi-desync-any-protocol";
        assert_eq!(UdpPacket::parse(&run_udp(any, false, b"game")[0]).unwrap().payload(), [0; 64]);
    }

    #[test]
    fn decoys_before_each_udp_flow() {
        // to an address on the internet; the profile's domains do not matter
        let packet = |data: &[u8]| {
            let mut raw = sample_udp(false, data);
            raw[16..20].copy_from_slice(&[128, 116, 1, 1]);
            raw[22..24].copy_from_slice(&50000u16.to_be_bytes()); // not 443
            UdpPacket::parse(&raw).unwrap().build(64, 7, false, data).unwrap()
        };
        let mut e = engine("--dpi-desync=fake --dpi-desync-fooling=badseq").with_udp_ttl(4);
        let (now, mut out) = (Instant::now(), vec![]);
        assert_eq!(e.process(&packet(b"game"), now, &mut out), Verdict::Drop);
        assert!(out.len() == net::DECOYS + 1 && out.iter().all(|p| checksums_ok(&p.data)));
        let ttls: Vec<u8> = out.iter().map(|p| UdpPacket::parse(&p.data).unwrap().ttl()).collect();
        assert_eq!((&ttls[..net::DECOYS], ttls[net::DECOYS]), (&[4; net::DECOYS][..], 64));
        assert_eq!(UdpPacket::parse(&out[net::DECOYS].data).unwrap().payload(), b"game");
        out.clear();
        assert_eq!(e.process(&packet(b"more"), now, &mut out), Verdict::Pass);
        assert_eq!(e.process(&packet(b"later"), now + FLOW_IDLE * 2, &mut out), Verdict::Drop);
        // not to this network, and not where the strategy covers all UDP
        out.clear();
        let mut near = packet(b"game");
        near[16..20].copy_from_slice(&[192, 168, 1, 1]);
        assert_eq!(e.process(&near, now, &mut out), Verdict::Pass);
        let mut any = engine("--dpi-desync=ipfrag2 --dpi-desync-any-protocol").with_udp_ttl(4);
        assert_eq!(any.process(&packet(b"game"), now, &mut out), Verdict::Pass);
        assert!(out.is_empty());
    }

    #[test]
    fn udp_fragments() {
        let quic = sample_quic(1);
        for (v6, header) in [(false, 20), (true, 48)] {
            for (pos, first) in [(8, 8), (24, 24), (4096, 8)] {
                let out = run_udp(&format!("--dpi-desync=fake,ipfrag2 --dpi-desync-ttl=3 --ip-id=zero --dpi-desync-ipfrag-pos-udp={pos}"), v6, &quic);
                assert_eq!((out.len(), out[1].len()), (3, header + first));
                assert_eq!([&out[1][header..], &out[2][header..]].concat(), sample_udp(v6, &quic)[if v6 { 40 } else { 20 }..]);
                assert!(v6 || (out[1][4..6] == out[2][4..6] && out[1][4..6] != [0, 0]));
            }
        }
    }

    #[test]
    fn udp_tamper() {
        let out = run_udp("--dpi-desync=tamper", false, b"d1:ad2:id4:abcde");
        assert!(out.len() == 1 && checksums_ok(&out[0]));
        assert_eq!(UdpPacket::parse(&out[0]).unwrap().payload(), b"d2:001:x1:ad2:id4:abcde");
    }

    #[test]
    fn leaves_other_udp_alone() {
        let quic = sample_quic(1);
        let fake = "--dpi-desync=fake,ipfrag2 --dpi-desync-ttl=3";
        assert!(run_udp(fake, false, b"unknown").is_empty());
        assert!(run_udp(&format!("{fake} --dpi-desync-any-protocol"), false, b"").is_empty());
        assert!(run_udp("--dpi-desync=tamper", false, &quic).is_empty());
        assert!(run_udp("--dpi-desync=multisplit", false, &quic).is_empty());
        // the host is unknown, so a profile with domains does not apply
        let mut out = vec![];
        assert_eq!(engine(fake).process(&sample_udp(false, &quic), Instant::now(), &mut out), Verdict::Pass);
        assert!(out.is_empty());
        // and UDP modes do nothing to TCP
        let req = sample_hello("discord.com", 0);
        assert!(run(&mut engine("--dpi-desync=ipfrag2"), &req, 1400, false)[0].data == sample(false, SEQ, &req));
    }

    /// `sample` as Windows sends it by default, without timestamps.
    fn without_timestamps(mut raw: Vec<u8>) -> Vec<u8> {
        let l4 = if raw[0] >> 4 == 6 { 40 } else { 20 };
        raw[l4 + 20..l4 + 32].fill(1);
        TcpPacket::parse(&raw).unwrap().with_checksums()
    }

    #[test]
    fn no_fakes_the_server_would_accept() {
        let req = sample_hello("discord.com", 0);
        for mode in ["fake", "fake,multisplit", "fake,multidisorder", "fakedsplit", "fakeddisorder", "hostfakesplit"] {
            for (fooling, fakes) in [
                ("fooling=ts", false),
                ("fooling=badseq --dpi-desync-badseq-increment=0 --dpi-desync-badack-increment=0", false),
                ("fooling=ts --dpi-desync-ttl=3", true),
                ("fooling=ts,badseq", true),
                ("fooling=badseq --dpi-desync-badseq-increment=0", true),
            ] {
                for v6 in [false, true] {
                    let raw = without_timestamps(sample(v6, SEQ, &req));
                    let mut out = vec![];
                    let verdict = engine(&format!("--dpi-desync={mode} --dpi-desync-{fooling}")).process(&raw, Instant::now(), &mut out);
                    if fakes {
                        let sent: usize = out.iter().map(|o| TcpPacket::parse(&o.data).unwrap().payload().len()).sum();
                        assert!(sent > req.len(), "{mode} {fooling}");
                    } else if mode == "fake" {
                        assert!(verdict == Verdict::Pass && out.is_empty());
                    } else {
                        // nothing but the request, once
                        assert_eq!(server_view(&out, req.len()), req);
                        assert_eq!(shape(&out).iter().map(|s| s.2).sum::<usize>(), req.len(), "{mode} {fooling}");
                    }
                }
            }
        }
        // with timestamps the same strategy keeps its fakes
        assert_eq!(run(&mut engine("--dpi-desync=fake --dpi-desync-fooling=ts"), &req, 1400, false).len(), 2);
    }

    #[test]
    fn only_the_end_of_the_request_carries_fin() {
        let req = sample_hello("discord.com", 0);
        let mut raw = sample(false, SEQ, &req);
        raw[33] |= packet::FIN as u8;
        let raw = TcpPacket::parse(&raw).unwrap().with_checksums();
        for mode in ["fake", "multisplit", "multidisorder", "multidisorder --dpi-desync-split-seqovl=1", "fake,multisplit --dpi-desync-split-seqovl=5",
            "fakedsplit", "fakeddisorder", "hostfakesplit", "hostfakesplit --dpi-desync-hostfakesplit-mod=altorder=1"] {
            let mut out = vec![];
            engine(&format!("--dpi-desync={mode} --dpi-desync-fooling=md5sig")).process(&raw, Instant::now(), &mut out);
            assert_eq!(server_view(&out, req.len()), req);
            for (o, (fake, at, len)) in out.iter().zip(shape(&out)) {
                let fin = TcpPacket::parse(&o.data).unwrap().flags() & packet::FIN != 0;
                assert_eq!(fin, !fake && at + len as i32 == req.len() as i32, "{mode}");
            }
        }
    }

    #[test]
    fn full_size_md5sig_fakes_have_a_fallback() {
        let req = sample_hello("discord.com", 1500);
        for v6 in [false, true] {
            let out = run(&mut engine("--dpi-desync=fakedsplit --dpi-desync-split-pos=1 --dpi-desync-fooling=md5sig"), &req, 1400, v6);
            let mtu = sample(v6, SEQ, &req[..1400]).len();
            assert!(out.iter().any(|o| o.data.len() > mtu));
            for o in &out {
                let sent = if o.data.len() > mtu { o.fallback.as_ref().unwrap() } else { &o.data };
                assert!(sent.len() <= mtu && checksums_ok(sent));
                assert_eq!(is_fake(&TcpPacket::parse(sent).unwrap()), is_fake(&TcpPacket::parse(&o.data).unwrap()));
            }
        }
    }

    #[test]
    fn held_packets_get_complete_checksums() {
        let unfinished = |v6: bool, at: usize, data: &[u8]| {
            let mut raw = sample(v6, SEQ.wrapping_add(at as u32), data);
            let l4 = if v6 { 40 } else { 20 };
            raw[l4 + 16] ^= 0x55;
            raw
        };
        for v6 in [false, true] {
            for host in ["discord.com", "example.com"] {
                let req = sample_hello(host, 1500);
                let (a, b) = (unfinished(v6, 0, &req[..1400]), unfinished(v6, 1400, &req[1400..]));
                assert!(!checksums_ok(&a));
                let mut e = engine("--dpi-desync=multisplit --dpi-desync-split-pos=2");
                let (now, mut out) = (Instant::now(), vec![]);
                e.process(&a, now, &mut out);
                e.process(&b, now, &mut out);
                assert_eq!(server_view(&out, req.len()), req); // checks them too

                // and when the engine gives up waiting
                let mut e = engine("--dpi-desync=multisplit --dpi-desync-split-pos=2");
                out.clear();
                e.process(&a, now, &mut out);
                e.process(&a, now, &mut out);
                assert!(!out.is_empty() && out.iter().all(|o| checksums_ok(&o.data)));
            }
        }
    }

    #[test]
    fn established_quic_is_left_alone() {
        for mode in ["fake", "ipfrag2", "fake,ipfrag2"] {
            let s = format!("--dpi-desync={mode} --dpi-desync-ttl=3 --dpi-desync-any-protocol");
            let mut e = Engine::new(Profile { name: String::new(), strategy: s.parse().unwrap(), domains: vec![] }).unwrap();
            let (start, mut out) = (Instant::now(), vec![]);
            let short = [&[0x40][..], &[7; 1400]].concat();
            let mut go = |data: &[u8], secs: u64| e.process(&sample_udp(false, data), start + Duration::from_secs(secs), &mut out);
            assert_eq!(go(&short, 0), Verdict::Drop); // not known to be QUIC
            // both Initials of a large ClientHello, and any retransmission
            assert_eq!([go(&sample_quic(1), 0), go(&sample_quic(1), 0)], [Verdict::Drop; 2]);
            assert_eq!([go(&short, 1), go(&short, 50), go(&short, 100)], [Verdict::Pass; 3]);
            assert_eq!(go(&sample_quic(1), 101), Verdict::Drop); // a new connection on the same ports
            assert_eq!(go(&short, 300), Verdict::Drop); // forgotten
        }
    }

    #[test]
    fn retransmission_is_not_held_again() {
        let mut e = engine("--dpi-desync=multisplit --dpi-desync-split-pos=2");
        let req = sample_hello("discord.com", 1500);
        let first = sample(false, SEQ, &req[..1400]);
        let (now, mut out) = (Instant::now(), vec![]);
        // the second packet got lost before us: the retransmitted first one flushes the held copy
        assert_eq!(e.process(&first, now, &mut out), Verdict::Drop);
        assert!(out.is_empty());
        assert_eq!(e.process(&first, now, &mut out), Verdict::Drop);
        assert_eq!(out.len(), 3); // held original, then the two halves
        // after a complete request a retransmission is desynced on its own
        let mut e = engine("--dpi-desync=multisplit --dpi-desync-split-pos=2");
        run(&mut e, &req, 1400, false);
        out.clear();
        assert_eq!(e.process(&first, now, &mut out), Verdict::Drop);
        assert_eq!(out.len(), 2);
    }
}
