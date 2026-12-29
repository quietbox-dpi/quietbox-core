//! DNS over HTTPS, TLS and plain UDP/TCP, a benchmark that spots poisoned answers, and a local stub.
#![forbid(unsafe_code)]

mod bench;
mod stub;
pub use bench::{BenchResult, benchmark, recommend};
pub use stub::Stub;

use core_engine::net;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::{io, net::{IpAddr, SocketAddr}, pin::Pin, str::FromStr, sync::{Arc, LazyLock, Mutex}, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::{self, pki_types::ServerName}};

const TIMEOUT: Duration = Duration::from_secs(4);
const MAX_IDLE: usize = 16;
/// How long IPv4 addresses wait for the IPv6 ones (RFC 8305).
const IPV6_DELAY: Duration = Duration::from_millis(50);

/// Addressed by IP so neither a bootstrap lookup nor a server name can be blocked.
pub const PRESETS: [(&str, &str); 4] =
    [("Cloudflare", "1.1.1.1"), ("Quad9", "9.9.9.9"), ("AdGuard", "94.140.14.14"), ("Google", "8.8.8.8")];

pub fn preset_specs() -> Vec<String> {
    PRESETS.iter().flat_map(|(_, ip)| [format!("https://{ip}/dns-query"), format!("tls://{ip}"), ip.to_string()]).collect()
}

/// Trusts only the bundled Mozilla roots, not certificates installed locally.
pub fn tls_config(provider: rustls::crypto::CryptoProvider) -> rustls::ClientConfig {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

static TLS: LazyLock<rustls::ClientConfig> = LazyLock::new(|| tls_config(rustls::crypto::aws_lc_rs::default_provider()));

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    DoH,
    DoT,
    Plain,
}

enum Transport {
    Https { url: String, client: reqwest::Client },
    /// `idle` holds open connections, each used by one query at a time: queueing on a single one
    /// adds a round trip per waiting query.
    Tls { host: String, port: u16, idle: Mutex<Vec<TlsStream<TcpStream>>> },
    Plain(SocketAddr),
}

pub struct Server {
    spec: String,
    transport: Transport,
}

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn parse_addr(s: &str, port: u16) -> Option<SocketAddr> {
    s.parse().ok().or_else(|| s.trim_matches(['[', ']']).parse().ok().map(|ip: IpAddr| SocketAddr::new(ip, port)))
}

impl FromStr for Server {
    type Err = String;
    /// `https://host/path`, `tls://host[:port]` or `ip[:port]`.
    fn from_str(s: &str) -> Result<Self, String> {
        let spec = s.trim().to_string();
        let transport = if spec.starts_with("https://") {
            reqwest::Url::parse(&spec).map_err(|e| format!("invalid DoH address: {e}"))?;
            let mut tls = TLS.clone();
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let client = reqwest::Client::builder();
            #[cfg(any(target_os = "ios", target_os = "macos", target_os = "linux", target_os = "android"))]
            let client = match net::interface() {
                Some((name, _)) => client.interface(&name),
                None => client,
            };
            let client = client
                .tls_backend_preconfigured(tls)
                .no_proxy()
                .dns_resolver(Bootstrap)
                .timeout(TIMEOUT)
                .build()
                .map_err(|e| e.to_string())?;
            Transport::Https { url: spec.clone(), client }
        } else if let Some(rest) = spec.strip_prefix("tls://") {
            let (host, port) = match parse_addr(rest, 853) {
                Some(a) => (a.ip().to_string(), a.port()),
                None => match rest.rsplit_once(':') {
                    Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "invalid DoT port")?),
                    None => (rest.to_string(), 853),
                },
            };
            ServerName::try_from(host.clone()).map_err(|_| "invalid DoT host")?;
            Transport::Tls { host, port, idle: Mutex::default() }
        } else {
            Transport::Plain(parse_addr(&spec, 53).ok_or("expected https://…, tls://… or an IP address")?)
        };
        Ok(Server { spec, transport })
    }
}

impl Server {
    pub fn spec(&self) -> &str {
        &self.spec
    }

    pub fn protocol(&self) -> Protocol {
        match self.transport {
            Transport::Https { .. } => Protocol::DoH,
            Transport::Tls { .. } => Protocol::DoT,
            Transport::Plain(_) => Protocol::Plain,
        }
    }

    pub fn plain_addr(&self) -> Option<IpAddr> {
        match self.transport {
            Transport::Plain(a) => Some(a.ip()),
            _ => None,
        }
    }

    pub fn name(&self) -> &str {
        let host = self.spec.split_once("://").map_or(&*self.spec, |x| x.1).split('/').next().unwrap_or_default();
        PRESETS.iter().find(|p| p.1 == host).map_or(host, |p| p.0)
    }

    pub async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        if query.len() < 12 || query.len() > 0xFFFF {
            return Err(invalid("bad DNS query"));
        }
        let answer = timeout(TIMEOUT, async {
            match &self.transport {
                Transport::Https { url, client } => https(client, url, query).await,
                Transport::Tls { host, port, idle } => {
                    let keep = |c| {
                        let mut idle = idle.lock().unwrap();
                        if idle.len() < MAX_IDLE {
                            idle.push(c);
                        }
                    };
                    let kept = idle.lock().unwrap().pop();
                    // taken out: a cancelled or failed exchange must not leave a desynchronised stream
                    if let Some(mut c) = kept
                        && let Ok(r) = framed(&mut c, query).await
                    {
                        keep(c);
                        return Ok(r);
                    }
                    let ips = bootstrap(host.clone()).await?;
                    let mut tcp = Err(io::ErrorKind::NotFound.into());
                    for ip in ips {
                        tcp = net::connect(SocketAddr::new(ip, *port)).await;
                        if tcp.is_ok() {
                            break;
                        }
                    }
                    let tcp = tcp?;
                    tcp.set_nodelay(true)?;
                    let name = ServerName::try_from(host.clone()).map_err(invalid)?;
                    let mut c = TlsConnector::from(Arc::new(TLS.clone())).connect(name, tcp).await?;
                    let r = framed(&mut c, query).await?;
                    keep(c);
                    Ok(r)
                }
                Transport::Plain(addr) => plain(*addr, query).await,
            }
        })
        .await??;
        if answer.len() < 12 || answer[..2] != query[..2] { Err(invalid("bad DNS answer")) } else { Ok(answer) }
    }

    async fn query(&self, host: &str, kind: RecordType) -> io::Result<Vec<IpAddr>> {
        let mut name = Name::from_utf8(host).map_err(invalid)?;
        name.set_fqdn(true);
        let mut m = Message::query();
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(name, kind));
        let r = Message::from_vec(&self.exchange(&m.to_vec().map_err(invalid)?).await?).map_err(invalid)?;
        match r.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => Ok(r.answers.iter().filter_map(|a| a.data.ip_addr()).collect()),
            code => Err(invalid(code)),
        }
    }

    /// IPv4 addresses first. A name without addresses is a `NotFound` error.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let (mut a, mut aaaa) = (Box::pin(self.query(host, RecordType::A)), Box::pin(self.query(host, RecordType::AAAA)));
        let (v4, v6) = tokio::select! {
            v4 = &mut a => {
                let usable = v4.as_ref().is_ok_and(|ips| !ips.is_empty());
                let v6 = if usable { timeout(IPV6_DELAY, aaaa).await.unwrap_or(Ok(vec![])) } else { aaaa.await };
                (v4, v6)
            }
            v6 = &mut aaaa => (a.await, v6),
        };
        let ips = match (v4, v6) {
            (Err(e), Err(_)) => return Err(e),
            (a, b) => [a.unwrap_or_default(), b.unwrap_or_default()].concat(),
        };
        if ips.is_empty() { Err(io::Error::new(io::ErrorKind::NotFound, format!("{host} has no address"))) } else { Ok(ips) }
    }
}

/// Finds a DNS server given by name through the presets. The system resolver may be poisoned, or
/// may itself be using that server.
fn bootstrap(host: String) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>> {
    Box::pin(async move {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let mut last = io::ErrorKind::NotFound.into();
        for (_, ip) in PRESETS {
            // not kept: the interface may change
            let s: Server = format!("https://{ip}/dns-query").parse().expect("valid preset");
            match s.lookup(&host).await {
                Ok(ips) => return Ok(ips),
                Err(e) => last = e,
            }
        }
        Err(last)
    })
}

struct Bootstrap;

impl reqwest::dns::Resolve for Bootstrap {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let ips = bootstrap(name.as_str().into()).await?;
            Ok(Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0))) as reqwest::dns::Addrs)
        })
    }
}

/// RFC 8484. The id is sent as 0 so responses are cacheable, then restored.
async fn https(client: &reqwest::Client, url: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut body = query.to_vec();
    body[..2].fill(0);
    let r = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(body)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(io::Error::other)?;
    if r.content_length().is_some_and(|n| n > 0xFFFF) {
        return Err(invalid("answer too long"));
    }
    let mut answer = r.bytes().await.map_err(io::Error::other)?.to_vec();
    if answer.len() >= 2 {
        answer[..2].copy_from_slice(&query[..2]);
    }
    Ok(answer)
}

async fn framed(s: &mut (impl AsyncRead + AsyncWrite + Unpin), query: &[u8]) -> io::Result<Vec<u8>> {
    s.write_all(&[&(query.len() as u16).to_be_bytes(), query].concat()).await?;
    s.flush().await?;
    let mut answer = vec![0; s.read_u16().await? as usize];
    s.read_exact(&mut answer).await?;
    Ok(answer)
}

async fn plain(addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let local: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
    let s = UdpSocket::bind(local).await?;
    net::bind(&s, addr)?;
    s.connect(addr).await?;
    s.send(query).await?;
    let mut buf = vec![0; 0xFFFF];
    loop {
        let n = s.recv(&mut buf).await?;
        if n >= 12 && buf[..2] == query[..2] {
            if buf[2] & 2 != 0 {
                return framed(&mut net::connect(addr).await?, query).await; // truncated
            }
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs() {
        for (s, proto, name) in [
            ("https://1.1.1.1/dns-query", Protocol::DoH, "Cloudflare"),
            ("tls://9.9.9.9", Protocol::DoT, "Quad9"),
            ("8.8.8.8", Protocol::Plain, "Google"),
            ("https://dns.example.org/q", Protocol::DoH, "dns.example.org"),
            ("tls://dns.example.org:8853", Protocol::DoT, "dns.example.org:8853"),
            ("2606:4700:4700::1111", Protocol::Plain, "2606:4700:4700::1111"),
        ] {
            let v: Server = s.parse().unwrap();
            assert_eq!((v.protocol(), v.name()), (proto, name), "{s}");
        }
        for s in ["", "example.org", "http://1.1.1.1", "tls://", "https://"] {
            assert!(s.parse::<Server>().is_err(), "{s}");
        }
    }
}
