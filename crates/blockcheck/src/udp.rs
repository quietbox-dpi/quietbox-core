//! Whether servers can be reached over UDP, which games and voice calls need.
use core_engine::{net, sites::{UdpCheck, UdpProtocol}};
use std::{io, net::Ipv4Addr, time::Duration};
use tokio::{net::UdpSocket, task::JoinSet, time::{Instant, timeout_at}};

const ROUNDS: usize = 3;
const WAIT: Duration = Duration::from_secs(1);

/// The TTL for `net::send_decoys` with which most of `checks` pass, `current` if possible, and the sites that fail
/// even so. No other bypass may be active meanwhile.
pub async fn find_udp_ttl(current: u8, checks: Vec<UdpCheck>) -> (u8, Vec<String>) {
    best(current, |ttl| {
        let mut tasks = JoinSet::new();
        for c in checks.clone() {
            // an error means that nothing could be tested
            tasks.spawn(async move { matches!(probe(&c, ttl).await, Ok(false)).then_some(c.site) });
        }
        async {
            let mut blocked: Vec<_> = tasks.join_all().await.into_iter().flatten().collect();
            blocked.sort();
            blocked
        }
    })
    .await
}

/// Only low ones: zapret's scripts let the fakes arrive, after which most of Roblox's servers stop answering.
async fn best<F: Future<Output = Vec<String>>>(current: u8, blocked: impl Fn(u8) -> F) -> (u8, Vec<String>) {
    let mut best = (current, blocked(current).await);
    if best.1.is_empty() {
        return best;
    }
    // `blocked` starts its probes right away, so these all run at the same time
    let others: Vec<_> = [5, 3, 4, 6, 7, 8, 9, 10, 2].into_iter().filter(|t| *t != current).map(|t| (t, blocked(t))).collect();
    for (ttl, b) in others {
        let b = b.await;
        if b.len() < best.1.len() {
            best = (ttl, b);
        }
    }
    best
}

/// A question that needs no login, and what the answer starts with.
fn question(protocol: UdpProtocol) -> (Vec<u8>, &'static [u8]) {
    match protocol {
        // IP discovery, with which a call starts and which DPI looks for
        UdpProtocol::Discord => ([&[0, 1, 0, 70, 0, 0, 0, 1][..], &[0; 66]].concat(), &[0, 2, 0, 70]),
        UdpProtocol::Stun => (b"\x00\x01\x00\x00\x21\x12\xA4\x42quietbox-dpi".to_vec(), &[1, 1]),
    }
}

async fn probe(c: &UdpCheck, ttl: u8) -> io::Result<bool> {
    let (servers, (request, answer)) = (&c.servers, question(c.protocol));
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    if let Some(remote) = servers.iter().find(|a| !a.ip().is_loopback()) {
        net::bind(&s, *remote)?;
    }
    for to in servers {
        net::send_decoys(&s, *to, &request, ttl).await?;
    }
    let mut buf = [0; 1500];
    for _ in 0..ROUNDS {
        for to in servers {
            let _ = s.send_to(&request, to).await; // another one may still work
        }
        let end = Instant::now() + WAIT;
        while let Ok(r) = timeout_at(end, s.recv_from(&mut buf)).await {
            // an error is about one server, e.g. port unreachable
            if let Ok((n, from)) = r && servers.contains(&from) && buf[..n].starts_with(answer) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_the_ttl_that_opens_most() {
        let find = |current, opens: fn(u8) -> usize| best(current, move |t| std::future::ready(vec![String::new(); 2 - opens(t)]));
        assert_eq!(find(7, |_| 2).await.0, 7);
        assert_eq!(find(5, |_| 0).await, (5, vec![String::new(); 2]));
        assert_eq!(find(5, |t| if t == 8 { 2 } else { (t == 4) as usize }).await, (8, vec![]));
        assert_eq!(find(5, |t| (t == 4) as usize).await.0, 4);
    }
}
