//! Whether servers can be reached over UDP, which games and voice calls need.
use core_engine::net::{self, UdpCheck};
use std::{io, net::{Ipv4Addr, SocketAddr}, time::Duration};
use tokio::{net::UdpSocket, task::JoinSet, time::{Instant, timeout_at}};

const ROUNDS: usize = 3;
const WAIT: Duration = Duration::from_secs(1);

/// The TTL for `net::send_decoys` with which most of `checks` pass, `current` if possible, and the sites that fail
/// even so. No other bypass may be active meanwhile.
pub async fn find_udp_ttl(current: u8, checks: Vec<&'static UdpCheck>) -> (u8, Vec<String>) {
    best(current, |ttl| {
        let mut tasks = JoinSet::new();
        for c in checks.clone() {
            // an error means that nothing could be tested
            tasks.spawn(async move { matches!(probe(c, ttl).await, Ok(false)).then_some(c.site) });
        }
        async {
            let mut blocked: Vec<_> = tasks.join_all().await.into_iter().flatten().map(String::from).collect();
            blocked.sort();
            blocked
        }
    })
    .await
}

/// Only low ones: zapret's scripts let the fakes arrive, after which most of Roblox's servers stop answering.
async fn best<F: Future<Output = Vec<String>>>(current: u8, blocked: impl Fn(u8) -> F) -> (u8, Vec<String>) {
    let mut best = (current, blocked(current).await);
    for ttl in [5, 3, 4, 6, 7, 8, 9, 10, 2] {
        if best.1.is_empty() {
            break;
        }
        if ttl != current {
            let b = blocked(ttl).await;
            if b.len() < best.1.len() {
                best = (ttl, b);
            }
        }
    }
    best
}

/// Whether one of the servers gives the right answer.
async fn probe(c: &UdpCheck, ttl: u8) -> io::Result<bool> {
    let servers: Vec<SocketAddr> = c.servers.iter().map(|&a| a.into()).collect();
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    if let Some(remote) = servers.iter().find(|a| !a.ip().is_loopback()) {
        net::bind(&s, *remote)?;
    }
    for to in &servers {
        net::send_decoys(&s, *to, c.request, ttl).await?;
    }
    let mut buf = [0; 1500];
    for _ in 0..ROUNDS {
        for to in &servers {
            let _ = s.send_to(c.request, to).await; // another one may still work
        }
        let end = Instant::now() + WAIT;
        while let Ok(r) = timeout_at(end, s.recv_from(&mut buf)).await {
            // an error is about one server, e.g. port unreachable
            if let Ok((n, from)) = r && servers.contains(&from) && buf[..n].starts_with(c.answer) {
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
    async fn needs_the_right_answer_from_the_right_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = |s: &UdpSocket| ([127, 0, 0, 1], s.local_addr().unwrap().port());
        let (to, quiet) = (at(&server), at(&silent));
        tokio::spawn(async move {
            let mut buf = [0; 100];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                if &buf[..n] == b"ping" {
                    server.send_to(b"pong!", from).await.unwrap();
                }
            }
        });
        let check = |servers: Vec<_>, answer| UdpCheck { site: "", servers: servers.leak(), request: b"ping", answer };
        assert!(probe(&check(vec![quiet, to], b"pong"), 5).await.unwrap());
        assert!(!probe(&check(vec![to], b"other"), 5).await.unwrap());
        assert!(!probe(&check(vec![quiet], b"pong"), 5).await.unwrap());
    }

    #[tokio::test]
    async fn keeps_the_ttl_that_opens_most() {
        let find = |current, opens: fn(u8) -> usize| best(current, move |t| std::future::ready(vec![String::new(); 2 - opens(t)]));
        assert_eq!(find(7, |_| 2).await.0, 7);
        assert_eq!(find(5, |_| 0).await, (5, vec![String::new(); 2]));
        assert_eq!(find(5, |t| if t == 8 { 2 } else { (t == 4) as usize }).await, (8, vec![]));
        assert_eq!(find(5, |t| (t == 4) as usize).await.0, 4);
    }
}
