//! First-time setup: find out which sites are blocked and which strategy opens them fastest.
#![forbid(unsafe_code)]

mod candidates;
mod udp;
pub use candidates::{packet_candidates, stream_candidates};
pub use udp::find_udp_ttl;

use core_engine::{config::Profile, proxy::{self, Resolve}, strategy::Strategy};
use dns_resolver::{Server, TLS};
use std::{future::Future, io, net::{IpAddr, SocketAddr}, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

const TIMEOUT: Duration = Duration::from_secs(4);
/// A strategy has to work this many times in a row; DPI boxes miss a connection now and then.
const ATTEMPTS: usize = 2;
/// How long to look for a faster strategy after the first one with which everything works.
const COMPARE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    DnsFailed,
    /// No TCP connection: blocked by address, which desync cannot fix.
    ConnectFailed,
    Reset,
    Timeout,
    /// Somebody else answered, e.g. a block page.
    BadCertificate,
    TlsFailed,
}

impl Status {
    /// Interference after the connection was made is what desync works against.
    pub fn is_dpi(self) -> bool {
        matches!(self, Status::Reset | Status::Timeout | Status::BadCertificate | Status::TlsFailed)
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Status::Ok => "Reachable",
            Status::DnsFailed => "DNS lookup failed",
            Status::ConnectFailed => "Address blocked",
            Status::Reset => "Connection reset",
            Status::Timeout => "Timed out",
            Status::BadCertificate => "Fake certificate",
            Status::TlsFailed => "TLS failed",
        })
    }
}

/// How probes reach the network while a strategy is active.
#[derive(Clone, Copy, Debug)]
pub enum Route {
    Direct,
    Socks(SocketAddr),
}

/// Activates one strategy at a time for all hosts.
pub trait Runner: Send {
    fn start(&mut self, s: &Strategy) -> impl Future<Output = io::Result<Route>> + Send;
}

/// Runs stream strategies in the local proxy.
#[derive(Default)]
pub struct ProxyRunner(Option<AbortHandle>);

impl Runner for ProxyRunner {
    async fn start(&mut self, s: &Strategy) -> io::Result<Route> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let route = Route::Socks(listener.local_addr()?);
        let profile = Profile { name: String::new(), strategy: s.clone(), domains: vec![] };
        // probes connect by address
        let resolve: Resolve = Arc::new(|_| Box::pin(async { Err(io::ErrorKind::Unsupported.into()) }));
        let task = tokio::spawn(proxy::serve(listener, Arc::new(profile), resolve));
        if let Some(old) = self.0.replace(task.abort_handle()) {
            old.abort();
        }
        Ok(route)
    }
}

impl Drop for ProxyRunner {
    fn drop(&mut self) {
        if let Some(h) = &self.0 {
            h.abort();
        }
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    /// Result without any bypass.
    Baseline(String, Status),
    Trying { index: usize, total: usize, strategy: String },
    /// Result with the current strategy, for a blocked domain.
    Probe(String, Status),
}

#[derive(Debug)]
pub struct Report {
    pub baseline: Vec<(String, Status)>,
    /// The strategy with which most domains work, the fastest one of those, and the blocked domains it opens.
    pub winner: Option<(Strategy, Vec<String>)>,
}

impl Report {
    pub fn blocked(&self) -> usize {
        self.baseline.iter().filter(|b| b.1.is_dpi()).count()
    }
}

/// Whether a strategy with which `new.0` domains work in `new.1` beats `best`. Smaller differences than a tenth are noise,
/// and earlier candidates are less intrusive.
fn beats(new: (usize, Duration), best: (usize, Duration)) -> bool {
    new.0 > best.0 || (new.0 == best.0 && new.1 * 10 < best.1 * 9)
}

/// Probes every domain, then tries `candidates` and picks the fastest of those with which most domains work. The ones that
/// work anyway count too: the strategy will be used for them as well, and may break them.
/// `resolver` should be an encrypted server that passed the DNS benchmark.
pub async fn scan(
    domains: &[String],
    resolver: Arc<Server>,
    candidates: &[Strategy],
    runner: &mut impl Runner,
    mut on_event: impl FnMut(Event),
) -> io::Result<Report> {
    let mut tasks = JoinSet::new();
    for (i, d) in domains.iter().cloned().enumerate() {
        let resolver = resolver.clone();
        tasks.spawn(async move {
            let Ok(ips) = resolver.lookup(&d).await else { return (i, d, vec![], Status::DnsFailed) };
            let mut status = probe(&d, &ips, Route::Direct).await;
            if status != Status::Ok {
                status = probe(&d, &ips, Route::Direct).await; // not a one-off failure
            }
            (i, d, ips, status)
        });
    }
    let mut all = vec![];
    while let Some(Ok(r)) = tasks.join_next().await {
        on_event(Event::Baseline(r.1.clone(), r.3));
        all.push(r);
    }
    all.sort_by_key(|r| r.0);
    let baseline = all.iter().map(|r| (r.1.clone(), r.3)).collect();
    let blocked: Vec<String> = all.iter().filter(|r| r.3.is_dpi()).map(|r| r.1.clone()).collect();
    let tested: Vec<(String, Vec<IpAddr>)> = all.into_iter().filter(|r| r.3.is_dpi() || r.3 == Status::Ok).map(|r| (r.1, r.2)).collect();

    let mut winner: Option<(Strategy, Vec<String>)> = None;
    // what works without a strategy
    let mut best = (tested.len() - blocked.len(), Duration::ZERO);
    // when everything first worked, and how long testing the best one took
    let mut complete: Option<(Instant, Duration)> = None;
    for (index, s) in candidates.iter().enumerate() {
        if blocked.is_empty() || complete.is_some_and(|c| c.0.elapsed() > COMPARE) {
            break;
        }
        if complete.is_some() && candidates::is_risky(s) {
            continue;
        }
        on_event(Event::Trying { index, total: candidates.len(), strategy: s.to_string() });
        let route = match runner.start(s).await {
            Ok(r) => r,
            Err(_) if complete.is_some() => break, // keep what was found
            Err(e) => return Err(e),
        };
        let started = Instant::now();
        // one that takes far longer than the best is not faster
        let deadline = started + complete.map_or(Duration::from_secs(3600), |c| c.1 * 2);
        let mut tasks = JoinSet::new();
        for (d, ips) in tested.clone() {
            tasks.spawn(async move {
                let mut fastest = Duration::MAX;
                for _ in 0..ATTEMPTS {
                    let start = Instant::now();
                    let status = probe(&d, &ips, route).await;
                    if status != Status::Ok {
                        return (d, status, fastest);
                    }
                    fastest = fastest.min(start.elapsed());
                }
                (d, Status::Ok, fastest)
            });
        }
        let (mut opened, mut works, mut time) = (vec![], 0, Duration::ZERO);
        while let Ok(Some(Ok((d, status, fastest)))) = timeout_at(deadline, tasks.join_next()).await {
            let was_blocked = blocked.contains(&d);
            if was_blocked {
                on_event(Event::Probe(d.clone(), status));
            }
            if status == Status::Ok {
                works += 1;
                time += fastest;
                if was_blocked {
                    opened.push(d);
                }
            } else if complete.is_some() {
                break; // the best one opens this too
            }
        }
        let new = (works, time);
        if beats(new, best) {
            if new.0 == tested.len() {
                complete = Some((complete.map_or_else(Instant::now, |c| c.0), started.elapsed()));
            }
            opened.sort_by_key(|d| blocked.iter().position(|b| b == d));
            best = new;
            winner = Some((s.clone(), opened));
        }
    }
    Ok(Report { baseline, winner })
}

/// One HTTPS request with a verified certificate.
pub async fn probe(host: &str, ips: &[IpAddr], route: Route) -> Status {
    let mut tcp = None;
    for ip in ips.iter().take(3) {
        if let Ok(Ok(s)) = timeout(TIMEOUT, connect(SocketAddr::new(*ip, 443), route)).await {
            tcp = Some(s);
            break;
        }
    }
    let Some(tcp) = tcp else { return Status::ConnectFailed };
    match timeout(TIMEOUT, request(host, tcp)).await {
        Err(_) => Status::Timeout,
        Ok(Ok(())) => Status::Ok,
        Ok(Err(e)) => match e.kind() {
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof => Status::Reset,
            _ if e.to_string().contains("certificate") => Status::BadCertificate,
            _ => Status::TlsFailed,
        },
    }
}

async fn connect(addr: SocketAddr, route: Route) -> io::Result<TcpStream> {
    let Route::Socks(proxy) = route else {
        let s = core_engine::net::connect(addr).await?;
        return s.set_nodelay(true).map(|_| s);
    };
    let mut s = TcpStream::connect(proxy).await?;
    let ip = match addr.ip() {
        IpAddr::V4(v) => [&[1][..], &v.octets()].concat(),
        IpAddr::V6(v) => [&[4][..], &v.octets()].concat(),
    };
    s.write_all(&[&[5, 1, 0, 5, 1, 0], &ip[..], &addr.port().to_be_bytes()].concat()).await?;
    let mut reply = [0; 12];
    s.read_exact(&mut reply).await?;
    if reply[3] == 0 { Ok(s) } else { Err(io::ErrorKind::HostUnreachable.into()) }
}

async fn request(host: &str, tcp: TcpStream) -> io::Result<()> {
    let name = ServerName::try_from(host.to_string()).map_err(io::Error::other)?;
    let mut s = TlsConnector::from(Arc::new(TLS.clone())).connect(name, tcp).await?;
    s.write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    let mut head = [0; 5];
    s.read_exact(&mut head).await?;
    if &head == b"HTTP/" { Ok(()) } else { Err(io::Error::other("not HTTP")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_more_domains_then_clearly_less_time() {
        let ms = Duration::from_millis;
        assert!(!beats((0, ms(0)), (0, ms(0))));
        assert!(beats((1, ms(900)), (0, ms(0))));
        assert!(beats((2, ms(900)), (1, ms(100))));
        assert!(!beats((1, ms(10)), (2, ms(900))));
        assert!(beats((2, ms(800)), (2, ms(900))));
        assert!(!beats((2, ms(850)), (2, ms(900))));
    }

    #[test]
    fn counts_only_inspection_as_blocked() {
        let r = Report { baseline: vec![("discord.com".into(), Status::Reset), ("a.com".into(), Status::ConnectFailed), ("b.com".into(), Status::Ok)], winner: None };
        assert_eq!(r.blocked(), 1);
    }
}
