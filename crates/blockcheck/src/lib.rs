//! First-time setup: find out which sites are blocked and which strategy opens them fastest.
#![forbid(unsafe_code)]

mod candidates;
mod udp;
pub use candidates::{packet_candidates, stream_candidates};
pub use udp::find_udp_ttl;

use core_engine::{config::Profile, proxy::{self, Resolve}, sites, strategy::Strategy};
use dns_resolver::Server;
use std::{collections::VecDeque, future::Future, io, net::{IpAddr, SocketAddr}, sync::{Arc, LazyLock}, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, client::Resumption, crypto::{CryptoProvider, aws_lc_rs}, pki_types::ServerName},
};

const TIMEOUT: Duration = Duration::from_secs(4);
/// The least that a strategy gets to answer, like zapret's.
const MIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Sockets at a time; iOS allows an app 256 files.
static SOCKETS: Semaphore = Semaphore::const_new(144);
/// What a connection through our proxy takes of them.
const PROXIED: u32 = 3;
/// Blocked sites on which a strategy must open something before it is tried on all.
// shortcut: a strategy that opens only other sites is missed; raise this if providers treat sites differently
const SAMPLE: usize = 6;
/// This many sites may fail once because of the network, not the strategy.
const HICCUPS: usize = 2;
/// How long to look for a faster strategy once one opens everything, and for a better one once one is `good_enough`.
const COMPARE: Duration = Duration::from_secs(10);
const IMPROVE: Duration = Duration::from_secs(30);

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
    /// How many of the latest strategies stay active at the same time.
    const LANES: usize = 1;
    fn start(&mut self, s: &Strategy) -> impl Future<Output = io::Result<Route>> + Send;
}

#[derive(Default)]
pub struct ProxyRunner(VecDeque<AbortHandle>);

impl Runner for ProxyRunner {
    const LANES: usize = 8;

    async fn start(&mut self, s: &Strategy) -> io::Result<Route> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let route = Route::Socks(listener.local_addr()?);
        let profile = Profile { name: String::new(), strategy: s.clone(), domains: vec![] };
        // probes connect by address
        let resolve: Resolve = Arc::new(|_| Box::pin(async { Err(io::ErrorKind::Unsupported.into()) }));
        let task = tokio::spawn(proxy::serve(listener, Arc::new(profile), resolve, false));
        self.0.push_back(task.abort_handle());
        if self.0.len() > Self::LANES {
            self.0.pop_front().inspect(AbortHandle::abort);
        }
        Ok(route)
    }
}

impl Drop for ProxyRunner {
    fn drop(&mut self) {
        self.0.iter().for_each(AbortHandle::abort);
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
    /// Those of them whose own address is blocked. Empty if nothing could be reached, which is a network problem.
    pub ip_blocked: Vec<String>,
}

impl Report {
    /// A site is as good as its worst host.
    pub fn summary(&self, sites: &[String]) -> Summary {
        let opened = self.winner.as_ref().map_or(&[][..], |w| &w.1);
        let rank = |s: &Status| if s.is_dpi() { 2 } else { (*s != Status::Ok) as u8 };
        let mut summary = Summary { sites: vec![], blocked: 0, opened: vec![], unfixable: 0, ip_blocked: vec![] };
        let online = self.baseline.iter().any(|b| b.1 == Status::Ok || b.1.is_dpi());
        for site in sites {
            let hosts = || sites::hosts_of(site).filter_map(|h| self.baseline.iter().find(|b| b.0 == h));
            let Some(before) = hosts().map(|b| b.1).max_by_key(rank) else { continue };
            let after = hosts().map(|b| if opened.contains(&b.0) { Status::Ok } else { b.1 }).max_by_key(rank).unwrap_or(before);
            summary.blocked += before.is_dpi() as usize;
            if online && self.baseline.contains(&(site.clone(), Status::ConnectFailed)) {
                summary.ip_blocked.push(site.clone());
            }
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

/// Some sites never open, so waiting for all of them would mean trying every strategy.
fn good_enough(failing: usize, blocked: usize) -> bool {
    failing <= blocked / 10
}

type Target = (String, Vec<IpAddr>);

/// Result for each host, and how long the connections of the working ones took in total. Ends early once `hopeless`
/// says so after a failure.
async fn test_all(targets: &[Target], route: Route, limit: Duration, mut hopeless: impl FnMut() -> bool) -> (Vec<(String, Status)>, Duration) {
    let mut tasks = JoinSet::new();
    for (host, ips) in targets.iter().cloned() {
        tasks.spawn(async move {
            let result = check(&host, &ips, route, limit).await;
            (host, result)
        });
    }
    let (mut results, mut total) = (vec![], Duration::ZERO);
    while let Some(Ok((host, result))) = tasks.join_next().await {
        let stop = result.is_err() && hopeless();
        total += result.unwrap_or_default();
        results.push((host, result.err().unwrap_or(Status::Ok)));
        if stop {
            break;
        }
    }
    (results, total)
}

fn works(results: &[(String, Status)], host: &str) -> bool {
    results.iter().any(|r| r.0 == host && r.1 == Status::Ok)
}

/// Probes every domain, then tries `candidates` and picks the fastest of those with which most domains work. The ones that
/// work anyway count too: the strategy will be used for them as well, and may break them.
/// `resolver` should be an encrypted server that passed the DNS benchmark.
pub async fn scan<R: Runner>(
    domains: &[String],
    resolver: Arc<Server>,
    candidates: &[Strategy],
    runner: &mut R,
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
            let Ok(ips) = ips else { return (i, d, vec![], Err(Status::DnsFailed)) };
            let mut result = check(&d, &ips, Route::Direct, TIMEOUT).await;
            if result.is_err() {
                result = check(&d, &ips, Route::Direct, TIMEOUT).await; // not a one-off failure
            }
            (i, d, ips, result)
        });
    }
    let mut all = vec![];
    let mut slowest = None;
    while let Some(Ok((i, d, ips, result))) = tasks.join_next().await {
        slowest = slowest.max(result.ok());
        let status = result.err().unwrap_or(Status::Ok);
        on_event(Event::Baseline(d.clone(), status));
        all.push((i, d, ips, status));
    }
    let limit = slowest.map_or(TIMEOUT, |t| (t * 4).clamp(MIN_TIMEOUT, TIMEOUT));
    all.sort_by_key(|r| r.0);
    let baseline = all.iter().map(|r| (r.1.clone(), r.3)).collect();
    let blocked: Vec<String> = all.iter().filter(|r| r.3.is_dpi()).map(|r| r.1.clone()).collect();
    let tested: Vec<Target> = all.into_iter().filter(|r| r.3.is_dpi() || r.3 == Status::Ok).map(|r| (r.1, r.2)).collect();

    let hidden: Vec<&Target> = tested.iter().filter(|t| blocked.contains(&t.0)).collect();
    let sample: Vec<Target> = hidden.iter().step_by(hidden.len().div_ceil(SAMPLE).max(1)).map(|t| (*t).clone()).collect();

    let mut winner: Option<(Strategy, Vec<String>)> = None;
    // what works without a strategy
    let mut best = (tested.len() - blocked.len(), Duration::ZERO);
    // when a strategy was first good enough
    let mut good: Option<Instant> = None;
    let mut tried = 0;
    let mut trying = |s: &Strategy, on_event: &mut dyn FnMut(Event)| {
        on_event(Event::Trying { index: tried, total: candidates.len(), strategy: s.to_string() });
        tried += 1;
    };
    'search: for group in candidates.chunks(R::LANES) {
        let mut lanes = vec![];
        for s in group {
            if blocked.is_empty() || good.is_some_and(|c| c.elapsed() > if best.0 == tested.len() { COMPARE } else { IMPROVE }) {
                break 'search;
            }
            if good.is_some() && candidates::is_risky(s) {
                continue;
            }
            match runner.start(s).await {
                Ok(route) => lanes.push((s, route)),
                Err(_) if good.is_some() => break 'search, // keep what was found
                Err(e) => return Err(e),
            }
        }
        let complete = best.0 == tested.len();
        if complete {
            lanes.iter().for_each(|(s, _)| trying(s, &mut on_event));
        } else {
            let mut screens = JoinSet::new();
            for (lane, (_, route)) in lanes.iter().enumerate() {
                let (sample, route) = (sample.clone(), *route);
                screens.spawn(async move { (lane, opens_any(sample, route, limit).await) });
            }
            let mut passed = vec![];
            while let Some(Ok((lane, opens))) = screens.join_next().await {
                trying(lanes[lane].0, &mut on_event);
                passed.extend(opens.then_some(lane));
            }
            let mut lane = 0..;
            lanes.retain(|_| lane.next().is_some_and(|l| passed.contains(&l)));
        }
        for (s, route) in lanes {
            // give up once it cannot beat the best one
            let complete = best.0 == tested.len();
            let allowed = if complete { 0 } else { tested.len() + HICCUPS - best.0 };
            let mut failed = 0;
            let (first, time) = test_all(&tested, route, limit, || { failed += 1; failed > allowed }).await;
            first.iter().filter(|r| blocked.contains(&r.0)).for_each(|r| on_event(Event::Probe(r.0.clone(), r.1)));
            if failed > allowed || (complete && !beats((tested.len(), time), best)) {
                continue;
            }
            // DPI boxes miss a connection now and then, and networks lose one: two results out of three count
            let (second, _) = test_all(&tested, route, limit, || false).await;
            let unsure: Vec<Target> = tested.iter().filter(|t| works(&first, &t.0) != works(&second, &t.0)).cloned().collect();
            let (third, _) = test_all(&unsure, route, limit, || false).await;
            let open = |h: &str| works(&third, h) || (works(&first, h) && works(&second, h));
            let new = (tested.iter().filter(|t| open(&t.0)).count(), time);
            if beats(new, best) {
                if good_enough(tested.len() - new.0, blocked.len()) {
                    good.get_or_insert_with(Instant::now);
                }
                best = new;
                winner = Some((s.clone(), blocked.iter().filter(|h| open(h)).cloned().collect()));
            }
        }
    }
    Ok(Report { baseline, winner })
}

/// Only with the ClientHello of browsers: this rules strategies out, and what passes is tested with both.
async fn opens_any(sample: Vec<Target>, route: Route, limit: Duration) -> bool {
    let mut tasks = JoinSet::new();
    for (host, ips) in sample {
        tasks.spawn(async move {
            let _permit = SOCKETS.acquire_many(PROXIED).await;
            probe_with(&HELLOS[0], &host, &ips, route, limit).await == Status::Ok
        });
    }
    while let Some(r) = tasks.join_next().await {
        if r.unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Tries both kinds of ClientHello at once. How long the slower one took, or what went wrong with the first to fail.
async fn check(host: &str, ips: &[IpAddr], route: Route, limit: Duration) -> Result<Duration, Status> {
    let sockets = if matches!(route, Route::Direct) { 1 } else { PROXIED };
    let [large, small] = HELLOS.each_ref().map(|hello| async move {
        let _permit = SOCKETS.acquire_many(sockets).await;
        let start = Instant::now();
        match probe_with(hello, host, ips, route, limit).await {
            Status::Ok => Ok(start.elapsed()),
            status => Err(status),
        }
    });
    tokio::try_join!(large, small).map(|(a, b)| a.max(b))
}

pub async fn probe(host: &str, ips: &[IpAddr], route: Route) -> Status {
    probe_with(&HELLOS[0], host, ips, route, TIMEOUT).await
}

async fn probe_with(hello: &Arc<ClientConfig>, host: &str, ips: &[IpAddr], route: Route, limit: Duration) -> Status {
    let mut tcp = None;
    for ip in ips.iter().take(3) {
        if let Ok(Ok(s)) = timeout(limit, connect(SocketAddr::new(*ip, 443), route)).await {
            tcp = Some(s);
            break;
        }
    }
    let Some(tcp) = tcp else { return Status::ConnectFailed };
    match timeout(limit, request(hello, host, tcp)).await {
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
    fn a_dead_site_does_not_keep_the_search_going() {
        assert!(good_enough(0, 3) && good_enough(6, 69));
        assert!(!good_enough(1, 3) && !good_enough(7, 69));
    }

    #[test]
    fn a_site_is_open_only_with_all_its_hosts() {
        let sites = ["discord.com", "roblox.com", "saily.com"].map(String::from);
        let baseline = [("discord.com", Status::Reset), ("cdn.discordapp.com", Status::Timeout), ("roblox.com", Status::Reset), ("c0.rbxcdn.com", Status::Reset), ("saily.com", Status::ConnectFailed)];
        let opened = ["discord.com", "cdn.discordapp.com", "roblox.com"].map(String::from).to_vec();
        let report = Report { baseline: baseline.map(|(h, s)| (h.to_string(), s)).to_vec(), winner: Some(("--split-pos=2".parse().unwrap(), opened)) };
        let s = report.summary(&sites);
        assert_eq!((s.blocked, s.unfixable, s.opened, s.ip_blocked), (2, 1, vec!["discord.com".to_string()], vec!["saily.com".to_string()]));
        assert_eq!(s.sites.iter().map(|s| s.1).collect::<Vec<_>>(), [Status::Ok, Status::Reset, Status::ConnectFailed]);
        let offline = Report { baseline: vec![("saily.com".into(), Status::ConnectFailed)], winner: None };
        assert!(offline.summary(&sites).ip_blocked.is_empty());
    }
}
