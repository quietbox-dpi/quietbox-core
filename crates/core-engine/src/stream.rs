//! Desync for ordinary sockets: how to cut and send the first message of a connection.
use crate::{
    config::Profile,
    proto::{self, L7},
    strategy::{Kind, StreamStrategy},
};
use socket2::SockRef;
use std::io;
use tokio::{io::Interest, net::TcpStream};

pub struct Plan {
    pub data: Vec<u8>,
    /// Sorted offsets in `data` where a new write starts.
    pub cuts: Vec<usize>,
}

pub fn plan(s: &StreamStrategy, mut data: Vec<u8>) -> Plan {
    let l7 = proto::detect(&data);
    // Some DPI boxes reassemble HTTP, which defeats every cut, but only know the usual spellings of the header.
    if l7 == L7::Http && let Some(at) = data.windows(6).position(|w| w.eq_ignore_ascii_case(b"\nhost:")) {
        data[at + 1..at + 5].copy_from_slice(b"hoSt");
    }
    let mut cuts = proto::resolve_all(&s.cuts, &data, l7);
    let record = proto::tls_record_len(&data);
    if l7 == L7::Tls && record <= data.len() {
        // split the record in two; both parts must be non-empty
        if let Some(at) = s.tlsrec.and_then(|p| proto::resolve(&p, &data, l7)).filter(|a| (6..record).contains(a)) {
            let header = [data[0], data[1], data[2]];
            let (a, b) = ((at - 5) as u16, (record - at) as u16);
            data[3..5].copy_from_slice(&a.to_be_bytes());
            data.splice(at..at, header.into_iter().chain(b.to_be_bytes()));
            cuts.iter_mut().filter(|c| **c > at).for_each(|c| *c += 5);
        }
    }
    Plan { data, cuts }
}

/// Sends the first client message on `remote`, applying `profile`'s stream desync if it matches.
pub async fn send_first(remote: &TcpStream, data: Vec<u8>, profile: &Profile) -> io::Result<()> {
    let wanted = proto::hostname(&data, proto::detect(&data)).is_some_and(|h| profile.matches(&h));
    let Kind::Stream(s) = &profile.strategy.kind else { return write_all(remote, &data).await };
    if !wanted {
        return write_all(remote, &data).await;
    }
    let plan = plan(s, data);
    let mut from = 0;
    for (i, &to) in plan.cuts.iter().chain([&plan.data.len()]).enumerate() {
        let part = &plan.data[from..to];
        let last = to == plan.data.len();
        // Every other part expires at the first router. The kernel resends it with the normal TTL,
        // so the network sees it after its successor.
        let low_ttl = s.disorder && !last && i % 2 == 0;
        let sent = send_part(remote, part, low_ttl, s.oob && !last && i == 0).await?;
        write_all(remote, &part[sent..]).await?;
        from = to;
    }
    Ok(())
}

async fn write_all(s: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        s.writable().await?;
        match s.try_write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One send call, so one TCP segment. Returns how much of `data` was sent.
async fn send_part(s: &TcpStream, data: &[u8], low_ttl: bool, oob: bool) -> io::Result<usize> {
    let sock = SockRef::from(s);
    let v6 = s.peer_addr()?.is_ipv6();
    let set_ttl = |ttl| if v6 { sock.set_unicast_hops_v6(ttl) } else { s.set_ttl(ttl) };
    let normal = if v6 { sock.unicast_hops_v6()? } else { s.ttl()? };
    s.async_io(Interest::WRITABLE, || {
        if low_ttl {
            set_ttl(1)?;
        }
        let sent = if oob {
            // the receiver drops the urgent byte, a DPI may keep it in the stream
            sock.send_out_of_band(&[data, &[0]].concat()).map(|n| n.min(data.len()))
        } else {
            s.try_write(data)
        };
        if low_ttl {
            set_ttl(normal)?;
        }
        sent
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{strategy::Kind, tls_mod::sample_hello};

    fn go(s: &str, d: &[u8]) -> Plan {
        let Kind::Stream(s) = s.parse::<crate::strategy::Strategy>().unwrap().kind else { panic!() };
        plan(&s, d.to_vec())
    }

    #[test]
    fn http_host_header_is_respelled() {
        for s in ["--split-pos=sniext+1 --oob", "--tlsrec=midsld"] {
            let p = go(s, b"GET /Host: HTTP/1.1\r\nA: b\r\nHost: a.com\r\n\r\nHost: x");
            assert_eq!(p.data, b"GET /Host: HTTP/1.1\r\nA: b\r\nhoSt: a.com\r\n\r\nHost: x");
            assert!(p.cuts.is_empty());
        }
    }

    #[test]
    fn tls_record_split() {
        let d = sample_hello("discord.com", 0);
        let mid = proto::tls_sni_range(&d).unwrap().0 + 3;
        let p = go("--tlsrec=midsld --split-pos=1,midsld,endhost", &d);
        assert_eq!(p.cuts, [1, mid, mid + 8 + 5]);
        let first = proto::tls_record_len(&p.data);
        assert_eq!(first, mid);
        assert_eq!(first + proto::tls_record_len(&p.data[first..]), p.data.len());
        assert_eq!([&p.data[5..first], &p.data[first + 5..]].concat(), d[5..]);
        // the hello stays whole when the position is inside the record header
        assert_eq!(go("--tlsrec=3", &d).data, d);
    }
}
