//! First-time setup: find out which sites are blocked and which strategy opens them fastest.
#![forbid(unsafe_code)]

mod candidates;
mod udp;
pub use candidates::{packet_candidates, stream_candidates};
pub use udp::find_udp_ttl;

use core_engine::{config::Profile, proxy::{self, Resolve}, sites, strategy::Strategy};
use dns_resolver::Server;
use std::{future::Future, io, net::{IpAddr, SocketAddr}, sync::{Arc, LazyLock}, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, client::Resumption, crypto::{CryptoProvider, aws_lc_rs}, pki_types::ServerName},
};

const TIMEOUT: Duration = Duration::from_secs(4);
/// This many sites may fail once because of the network, not the strategy.
const HICCUPS: usize = 2;
/// How long to look for a faster strategy after the first one with which everything works.
const COMPARE: Duration = Duration::from_secs(120);

/// The ClientHello of browsers, with a post-quantum key that makes it span two packets, and the small one of games and
/// older apps. A strategy may get only one of them past the DPI. Every connection is a new session, as resuming one
/// changes the ClientHello.
static HELLOS: LazyLock<[Arc<ClientConfig>; 2]> = LazyLock::new(|| {
    let small = CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1], ..aws_lc_rs::default_provider() };
    [aws_lc_rs::default_provider(), small].map(|provider| {
        let mut c = dns_resolver::tls_config(provider);
        c.resumption = Resumption::disabled();
        Arc::new(c)
    })
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    DnsFailed,
    /// No TCP connection: blocked by address, which desync cannot fix.
    ConnectFailed,
    Reset,
    Timeout,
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

#[derive(Clone, Copy, Debug)]
pub enum Route {
    Direct,
    Socks(SocketAddr),
}

pub trait Runner: Send {
    fn start(&mut self, s: &Strategy) -> impl Future<Output = io::Result<Route>> + Send;
}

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
    Baseline(String, Status),
    Trying { index: usize, total: usize, strategy: String },
    Probe(String, Status),
}

#[derive(Debug)]
pub struct Report {
    pub baseline: Vec<(String, Status)>,
    /// The strategy with which most domains work, the fastest one of those, and the blocked domains it opens.
    pub winner: Option<(Strategy, Vec<String>)>,
}

/// A `Report` about sites instead of all their hosts.
pub struct Summary {
    pub sites: Vec<(String, Status)>,
    pub blocked: usize,
    pub opened: Vec<String>,
    /// Blocked by DNS or address, which no strategy solves.
    pub unfixable: usize,
}

impl Report {
    /// A site is as good as its worst host.
    pub fn summary(&self, sites: &[String]) -> Summary {
        let opened = self.winner.as_ref().map_or(&[][..], |w| &w.1);
        let rank = |s: &Status| if s.is_dpi() { 2 } else { (*s != Status::Ok) as u8 };
        let mut summary = Summary { sites: vec![], blocked: 0, opened: vec![], unfixable: 0 };
        for site in sites {
            let hosts = || sites::hosts_of(site).filter_map(|h| self.baseline.iter().find(|b| b.0 == h));
            let Some(before) = hosts().map(|b| b.1).max_by_key(rank) else { continue };
            let after = hosts().map(|b| if opened.contains(&b.0) { Status::Ok } else { b.1 }).max_by_key(rank).unwrap_or(before);
            summary.blocked += before.is_dpi() as usize;
            summary.unfixable += (after != Status::Ok && !after.is_dpi()) as usize;
            if before.is_dpi() && after == Status::Ok {
                summary.opened.push(site.clone());
            }
            summary.sites.push((site.clone(), after));
        }
        summary
    }
}

/// Whether a strategy with which `new.0` domains work in `new.1` beats `best`. Smaller differences than a tenth are noise,
/// and earlier candidates are less intrusive.
fn beats(new: (usize, Duration), best: (usize, Duration)) -> bool {
    new.0 > best.0 || (new.0 == best.0 && new.1 * 10 < best.1 * 9)
}

type Target = (String, Vec<IpAddr>);

/// The hosts that work, and how long their connections took in total. With `deadline`, stops there or at the first failure.
async fn test_all(targets: &[Target], blocked: &[String], route: Route, deadline: Option<Instant>, on_event: &mut impl FnMut(Event)) -> (Vec<String>, Duration) {
    let mut tasks = JoinSet::new();
    for (host, ips) in targets.iter().cloned() {
        tasks.spawn(async move {
            let (status, time) = check(&host, &ips, route).await;
            (host, status, time)
        });
    }
    let (mut working, mut total) = (vec![], Duration::ZERO);
    let end = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
    while let Ok(Some(Ok((host, status, time)))) = timeout_at(end, tasks.join_next()).await {
        if blocked.contains(&host) {
            on_event(Event::Probe(host.clone(), status));
        }
        if status == Status::Ok {
            working.push(host);
            total += time;
        } else if deadline.is_some() {
            break;
        }
    }
    (working, total)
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
            let mut ips = resolver.lookup(&d).await;
            if ips.is_err() {
                ips = resolver.lookup(&d).await;
            }
            let Ok(ips) = ips else { return (i, d, vec![], Status::DnsFailed) };
            let mut status = check(&d, &ips, Route::Direct).await.0;
            if status != Status::Ok {
                status = check(&d, &ips, Route::Direct).await.0; // not a one-off failure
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
    let tested: Vec<Target> = all.into_iter().filter(|r| r.3.is_dpi() || r.3 == Status::Ok).map(|r| (r.1, r.2)).collect();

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
        let deadline = complete.map(|c| started + c.1 * 2);
        let (first, time) = test_all(&tested, &blocked, route, deadline, &mut on_event).await;
        let took = started.elapsed();
        let promising = match complete {
            Some(_) => beats((first.len(), time), best),
            None => first.len() + HICCUPS >= best.0 && first.iter().any(|h| blocked.contains(h)),
        };
        if !promising {
            continue;
        }
        // DPI boxes miss a connection now and then, and networks lose one: two results out of three count
        let (second, _) = test_all(&tested, &blocked, route, None, &mut on_event).await;
        let unsure: Vec<Target> = tested.iter().filter(|t| first.contains(&t.0) != second.contains(&t.0)).cloned().collect();
        let (third, _) = test_all(&unsure, &blocked, route, None, &mut on_event).await;
        let works = |h: &String| third.contains(h) || (first.contains(h) && second.contains(h));
        let new = (tested.iter().filter(|t| works(&t.0)).count(), time);
        if beats(new, best) {
            if new.0 == tested.len() {
                complete = Some((complete.map_or_else(Instant::now, |c| c.0), took));
            }
            best = new;
            winner = Some((s.clone(), blocked.iter().filter(|h| works(h)).cloned().collect()));
        }
    }
    Ok(Report { baseline, winner })
}

async fn check(host: &str, ips: &[IpAddr], route: Route) -> (Status, Duration) {
    let start = Instant::now();
    for hello in HELLOS.iter() {
        let status = probe_with(hello, host, ips, route).await;
        if status != Status::Ok {
            return (status, start.elapsed());
        }
    }
    (Status::Ok, start.elapsed())
}

pub async fn probe(host: &str, ips: &[IpAddr], route: Route) -> Status {
    probe_with(&HELLOS[0], host, ips, route).await
}

async fn probe_with(hello: &Arc<ClientConfig>, host: &str, ips: &[IpAddr], route: Route) -> Status {
    let mut tcp = None;
    for ip in ips.iter().take(3) {
        if let Ok(Ok(s)) = timeout(TIMEOUT, connect(SocketAddr::new(*ip, 443), route)).await {
            tcp = Some(s);
            break;
        }
    }
    let Some(tcp) = tcp else { return Status::ConnectFailed };
    match timeout(TIMEOUT, request(hello, host, tcp)).await {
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

async fn request(hello: &Arc<ClientConfig>, host: &str, tcp: TcpStream) -> io::Result<()> {
    let name = ServerName::try_from(host.to_string()).map_err(io::Error::other)?;
    let mut s = TlsConnector::from(hello.clone()).connect(name, tcp).await?;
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
    fn a_site_is_open_only_with_all_its_hosts() {
        let sites = ["discord.com", "roblox.com", "saily.com"].map(String::from);
        let baseline = [("discord.com", Status::Reset), ("cdn.discordapp.com", Status::Timeout), ("roblox.com", Status::Reset), ("c0.rbxcdn.com", Status::Reset), ("saily.com", Status::ConnectFailed)];
        let opened = ["discord.com", "cdn.discordapp.com", "roblox.com"].map(String::from).to_vec();
        let report = Report { baseline: baseline.map(|(h, s)| (h.to_string(), s)).to_vec(), winner: Some(("--split-pos=2".parse().unwrap(), opened)) };
        let s = report.summary(&sites);
        assert_eq!((s.blocked, s.unfixable, s.opened), (2, 1, vec!["discord.com".to_string()]));
        assert_eq!(s.sites.iter().map(|s| s.1).collect::<Vec<_>>(), [Status::Ok, Status::Reset, Status::ConnectFailed]);
    }
}
