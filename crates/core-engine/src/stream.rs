//! Desync for ordinary sockets: how to cut and send the first message of a connection.
use crate::{
    config::Profile,
    net,
    proto::{self, L7},
    strategy::{Kind, Strategy, StreamStrategy},
};
use socket2::SockRef;
use std::{collections::HashMap, io, sync::{LazyLock, Mutex}, time::Duration};
use tokio::{io::Interest, net::TcpStream, time::timeout};

/// How long a server gets to answer a ClientHello before the next strategy is tried.
const ANSWER: Duration = Duration::from_secs(4);
/// Tried in this order when the user's strategy fails. The first one changes nothing: many banks refuse split records.
static FALLBACKS: LazyLock<Vec<Option<StreamStrategy>>> = LazyLock::new(|| {
    let parse = |s: &str| match s.parse::<Strategy>().expect("valid").kind {
        Kind::Stream(s) => Some(s),
        _ => None,
    };
    [None].into_iter().chain(["--split-pos=host+1", "--split-pos=1,midsld --disorder", "--tlsrec=midsld"].map(parse)).collect()
});
/// Which fallback opened a host. Kept in memory only.
static LEARNED: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);
const MAX_LEARNED: usize = 4096;
const TLS_ALERT: u8 = 0x15;

pub struct Plan {
    pub data: Vec<u8>,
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

/// Like `send_first`, but when a server or DPI refuses the ClientHello, sends it again on a new connection with another
/// strategy. The client notices nothing, as it got no answer yet. Returns the connection that was answered.
pub async fn send_until_answered(mut remote: TcpStream, data: Vec<u8>, profile: &Profile) -> io::Result<TcpStream> {
    let host = proto::hostname(&data, proto::detect(&data)).filter(|h| proto::is_client_hello(&data) && profile.matches(h));
    let (Some(host), Kind::Stream(own)) = (host, &profile.strategy.kind) else {
        return send_first(&remote, data, profile).await.map(|_| remote);
    };
    let to = remote.peer_addr()?;
    let learned = LEARNED.lock().unwrap().as_ref().and_then(|l| l.get(&host).copied());
    let others = (0..FALLBACKS.len()).filter(|i| Some(*i) != learned).map(Some);
    let order: Vec<Option<usize>> = learned.map(Some).into_iter().chain([None]).chain(others).collect();
    for (n, choice) in order.iter().enumerate() {
        if n > 0 {
            remote = net::connect(to).await?;
            remote.set_nodelay(true)?;
        }
        let strategy = choice.map_or(Some(own), |i| FALLBACKS[i].as_ref());
        let sent = match strategy {
            Some(s) => send_desynced(&remote, data.clone(), s).await,
            None => write_all(&remote, &data).await,
        };
        let mut byte = [0];
        let answered = sent.is_ok() && matches!(timeout(ANSWER, remote.peek(&mut byte)).await, Ok(Ok(1..))) && byte[0] != TLS_ALERT;
        if answered {
            let mut l = LEARNED.lock().unwrap();
            let l = l.get_or_insert_default();
            if l.len() >= MAX_LEARNED {
                l.clear();
            }
            match choice {
                Some(i) => l.insert(host, *i),
                None => l.remove(&host),
            };
            break;
        }
    }
    Ok(remote)
}

/// Sends the first client message on `remote`, applying `profile`'s stream desync if it matches.
pub async fn send_first(remote: &TcpStream, data: Vec<u8>, profile: &Profile) -> io::Result<()> {
    let wanted = proto::hostname(&data, proto::detect(&data)).is_some_and(|h| profile.matches(&h));
    let Kind::Stream(s) = &profile.strategy.kind else { return write_all(remote, &data).await };
    if !wanted {
        return write_all(remote, &data).await;
    }
    send_desynced(remote, data, s).await
}

async fn send_desynced(remote: &TcpStream, data: Vec<u8>, s: &StreamStrategy) -> io::Result<()> {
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

    /// A server that refuses split records, like those of many banks.
    #[tokio::test]
    async fn retries_what_the_server_refuses_and_remembers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hello = sample_hello("bank.example", 0);
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (to, whole) = (server.local_addr().unwrap(), hello.clone());
        let connections = tokio::spawn(async move {
            let mut kept = vec![];
            for n in 1.. {
                let (mut c, _) = server.accept().await.unwrap();
                let mut got = vec![0; whole.len()];
                c.read_exact(&mut got).await.unwrap();
                if got == whole {
                    c.write_all(&[0x16]).await.unwrap();
                    kept.push(c);
                }
                if kept.len() == 2 {
                    return n;
                }
            }
            0
        });
        let profile = Profile { name: String::new(), strategy: "--tlsrec=midsld".parse().unwrap(), domains: vec![] };
        for _ in 0..2 {
            let s = send_until_answered(TcpStream::connect(to).await.unwrap(), hello.clone(), &profile).await.unwrap();
            assert_eq!(s.peek(&mut [0]).await.unwrap(), 1);
        }
        assert_eq!(connections.await.unwrap(), 3); // refused, answered, answered at once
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
