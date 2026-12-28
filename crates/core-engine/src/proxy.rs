//! Local SOCKS5/HTTP proxy that desyncs the first client message of every connection.
//! Needs no privileges.
use crate::{config::Profile, net, proto, stream};
use std::{collections::{HashMap, VecDeque}, future::Future, io, net::{IpAddr, SocketAddr}, pin::Pin, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant}};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp::OwnedReadHalf},
    task::JoinSet,
    time::timeout,
};

pub type Resolve = Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>> + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Answers come without their TTL, so this is as short as the TTLs CDNs use.
const DNS_CACHE: Duration = Duration::from_secs(60);
const MAX_HEAD: usize = 16 * 1024;

const MAX_LOG: usize = 12;
static LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// What became of the latest connections, newest first. Kept in memory only.
pub fn recent() -> Vec<String> {
    LOG.lock().unwrap().iter().cloned().collect()
}

fn log(line: String) {
    let mut log = LOG.lock().unwrap();
    log.push_front(line);
    log.truncate(MAX_LOG);
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Remembers answers, so that not every connection of a page waits for its own lookup.
fn cached(resolve: Resolve) -> Resolve {
    let cache = Arc::new(Mutex::new(HashMap::<String, (Instant, Vec<IpAddr>)>::new()));
    Arc::new(move |host| {
        let (resolve, cache) = (resolve.clone(), cache.clone());
        Box::pin(async move {
            let known = cache.lock().unwrap().get(&host).filter(|(t, _)| t.elapsed() < DNS_CACHE).map(|(_, ips)| ips.clone());
            if let Some(ips) = known {
                return Ok(ips);
            }
            let ips = resolve(host.clone()).await?;
            let mut cache = cache.lock().unwrap();
            cache.retain(|_, (t, _)| t.elapsed() < DNS_CACHE);
            cache.insert(host, (Instant::now(), ips.clone()));
            Ok(ips)
        })
    })
}

/// Serves until the returned future is dropped, which also closes open connections.
pub async fn serve(listener: TcpListener, profile: Arc<Profile>, resolve: Resolve) -> io::Result<()> {
    let resolve = cached(resolve);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            conn = listener.accept() => match conn {
                Ok((c, _)) => {
                    let (profile, resolve) = (profile.clone(), resolve.clone());
                    // a failed connection only concerns its client
                    tasks.spawn(async move { let _ = handle(c, &profile, &resolve).await; });
                }
                // e.g. out of file descriptors: wait for connections to finish
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            Some(_) = tasks.join_next() => {}
        }
    }
}

async fn handle(mut client: TcpStream, profile: &Profile, resolve: &Resolve) -> io::Result<()> {
    client.set_nodelay(true)?;
    let mut first = [0];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first)).await??;
    let (target, remote, early) = if first[0] == 5 {
        let (host, port) = timeout(HANDSHAKE_TIMEOUT, socks_request(&mut client)).await??;
        let remote = dial(&host, port, resolve).await;
        let code = match &remote {
            Ok(_) => 0,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => 5,
            Err(_) => 4,
        };
        client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        (format!("{host}:{port}"), remote?, vec![])
    } else {
        let req = timeout(HANDSHAKE_TIMEOUT, http_request(&mut client, first[0])).await??;
        match dial(&req.host, req.port, resolve).await {
            Ok(r) => {
                if req.connect {
                    client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
                }
                (format!("{}:{}", req.host, req.port), r, req.early)
            }
            Err(e) => {
                client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
                return Err(e);
            }
        }
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut rr, mut rw) = remote.into_split();
    let up = async {
        let data = first_message(&mut cr, early).await?;
        stream::send_first(rw.as_ref(), data, profile).await?;
        tokio::io::copy(&mut cr, &mut rw).await?;
        rw.shutdown().await
    };
    let answered = AtomicBool::new(false);
    let down = async {
        let mut byte = [0];
        if rr.peek(&mut byte).await? > 0 {
            answered.store(true, Ordering::Relaxed);
            // 0x16 is a TLS handshake, 0x15 a TLS alert, 0x48 plain HTTP
            log(format!("{target}: answered {:#04x}", byte[0]));
        }
        tokio::io::copy(&mut rr, &mut cw).await?;
        cw.shutdown().await
    };
    let result = tokio::try_join!(up, down).map(|_| ());
    if !answered.load(Ordering::Relaxed) {
        log(format!("{target}: no answer{}", result.as_ref().err().map(|e| format!(", {e}")).unwrap_or_default()));
    }
    result
}

async fn dial(host: &str, port: u16, resolve: &Resolve) -> io::Result<TcpStream> {
    let result = try_dial(host, port, resolve).await;
    if let Err(e) = &result {
        log(format!("{host}:{port}: {e}"));
    }
    result
}

async fn try_dial(host: &str, port: u16, resolve: &Resolve) -> io::Result<TcpStream> {
    let ips = match host.parse() {
        Ok(ip) => vec![ip],
        Err(_) => resolve(host.to_string()).await.map_err(|e| io::Error::new(e.kind(), format!("DNS: {e}")))?,
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "host has no address");
    for ip in ips {
        match timeout(CONNECT_TIMEOUT, net::connect(SocketAddr::new(ip, port))).await {
            Ok(Ok(s)) => return s.set_nodelay(true).map(|_| s),
            Ok(Err(e)) => last = e,
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

/// RFC 1928, CONNECT without authentication. The version byte was already read.
async fn socks_request(c: &mut TcpStream) -> io::Result<(String, u16)> {
    let mut methods = vec![0; c.read_u8().await? as usize];
    c.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        c.write_all(&[5, 0xFF]).await?;
        return Err(bad("client requires authentication"));
    }
    c.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    c.read_exact(&mut head).await?;
    let host = match head[3] {
        1 => IpAddr::from(c.read_u32().await?.to_be_bytes()).to_string(),
        4 => IpAddr::from(c.read_u128().await?.to_be_bytes()).to_string(),
        3 => {
            let mut name = vec![0; c.read_u8().await? as usize];
            c.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| bad("host is not text"))?
        }
        _ => return Err(bad("unknown address type")),
    };
    let port = c.read_u16().await?;
    if head[0] != 5 || head[1] != 1 {
        c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(bad("only CONNECT is supported"));
    }
    Ok((host, port))
}

struct HttpRequest {
    connect: bool,
    host: String,
    port: u16,
    /// Bytes that already belong to the tunnel.
    early: Vec<u8>,
}

async fn http_request(c: &mut TcpStream, first: u8) -> io::Result<HttpRequest> {
    let mut buf = vec![first];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(bad("request head too long"));
        }
        if c.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    };
    let body = buf.split_off(end);
    let head = String::from_utf8(buf).map_err(|_| bad("request head is not text"))?;
    let (line, headers) = head.split_once("\r\n").ok_or_else(|| bad("no request line"))?;
    let mut words = line.split(' ');
    let (Some(method), Some(target), Some(version)) = (words.next(), words.next(), words.next()) else {
        return Err(bad("bad request line"));
    };
    let connect = method == "CONNECT";
    let (authority, path) = if connect {
        (target, "")
    } else {
        let rest = target.strip_prefix("http://").ok_or_else(|| bad("not a proxy request"))?;
        rest.split_at(rest.find('/').unwrap_or(rest.len()))
    };
    let default = if connect { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.ends_with(']') => (h, p.parse().map_err(|_| bad("bad port"))?),
        _ => (authority, default),
    };
    let host = host.trim_matches(['[', ']']).to_string();
    let mut early = vec![];
    if !connect {
        // One request per connection: the next one may be for another host.
        let kept = headers.split("\r\n").filter(|h| {
            let name = h.split(':').next().unwrap_or_default();
            !name.is_empty() && !["connection", "proxy-connection", "proxy-authorization"].iter().any(|n| name.eq_ignore_ascii_case(n))
        });
        let path = if path.is_empty() { "/" } else { path };
        let mut out = format!("{method} {path} {version}\r\n");
        kept.for_each(|h| out.extend([h, "\r\n"]));
        out.push_str("Connection: close\r\n\r\n");
        early = out.into_bytes();
    }
    early.extend(body);
    Ok(HttpRequest { connect, host, port, early })
}

/// The first client message, complete if it is a ClientHello.
async fn first_message(c: &mut OwnedReadHalf, mut buf: Vec<u8>) -> io::Result<Vec<u8>> {
    if buf.is_empty() {
        c.read_buf(&mut buf).await?;
    }
    while proto::is_client_hello(&buf) && buf.len() < proto::tls_record_len(&buf) && buf.len() < MAX_HEAD {
        // send what there is if the client stalls
        match timeout(Duration::from_secs(1), c.read_buf(&mut buf)).await {
            Ok(Ok(1..)) => {}
            _ => break,
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_mod::sample_hello;

    /// Runs a proxy, sends `greeting`+`payload` and returns (proxy replies, what the server read).
    async fn through(strategy: &str, greeting: impl Fn(u16) -> Vec<u8>, reply_len: usize, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let profile = Profile { name: String::new(), strategy: strategy.parse().unwrap(), domains: vec!["discord.com".into()] };
        let resolve: Resolve = Arc::new(|h| {
            Box::pin(async move { if h == "discord.com" { Ok(vec!["127.0.0.1".parse().unwrap()]) } else { Err(bad("unknown")) } })
        });
        let proxy = tokio::spawn(serve(listener, Arc::new(profile), resolve));
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&greeting(port)).await.unwrap();
        let mut reply = vec![0; reply_len];
        c.read_exact(&mut reply).await.unwrap();
        c.write_all(payload).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got = vec![];
        server.accept().await.unwrap().0.read_to_end(&mut got).await.unwrap();
        proxy.abort();
        (reply, got)
    }

    fn socks(port: u16) -> Vec<u8> {
        [&[5, 1, 0, 5, 1, 0, 3, 11][..], b"discord.com", &port.to_be_bytes()].concat()
    }

    #[tokio::test]
    async fn socks5_delivers_the_request() {
        let hello = sample_hello("discord.com", 1500);
        for s in ["--split-pos=1,midsld", "--split-pos=1,midsld --disorder", "--split-pos=2 --oob", "--split-pos=2 --oob --disorder"] {
            let (reply, got) = through(s, socks, 12, &hello).await;
            assert_eq!(reply[..4], [5, 0, 5, 0]);
            assert!(got == hello, "{s}");
        }
        let (_, got) = through("--tlsrec=midsld", socks, 12, &hello).await;
        assert_eq!(got.len(), hello.len() + 5);
    }

    #[tokio::test]
    async fn only_answers_are_cached() {
        let asked = Arc::new(Mutex::new(0));
        let count = asked.clone();
        let resolve = cached(Arc::new(move |_| {
            *count.lock().unwrap() += 1;
            let fail = *count.lock().unwrap() == 1;
            Box::pin(async move { if fail { Err(bad("unknown")) } else { Ok(vec!["127.0.0.1".parse().unwrap()]) } })
        }));
        assert!(resolve("a".into()).await.is_err());
        assert_eq!(resolve("a".into()).await.unwrap(), resolve("a".into()).await.unwrap());
        assert_eq!(*asked.lock().unwrap(), 2);
        resolve("b".into()).await.unwrap();
        assert_eq!(*asked.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn failures_are_logged() {
        let resolve: Resolve = Arc::new(|_| Box::pin(async { Err(bad("unknown")) }));
        assert!(dial("nowhere.test", 443, &resolve).await.is_err());
        assert!(recent().iter().any(|l| l == "nowhere.test:443: DNS: unknown"));
    }

    #[tokio::test]
    async fn http_proxy() {
        let connect = |p: u16| format!("CONNECT discord.com:{p} HTTP/1.1\r\nHost: discord.com\r\n\r\n").into_bytes();
        let (reply, got) = through("--split-pos=2", connect, 39, b"hello").await;
        assert!(reply.starts_with(b"HTTP/1.1 200 ") && reply.ends_with(b"\r\n\r\n"));
        assert_eq!(got, b"hello");
        let get = |p: u16| format!("GET http://discord.com:{p}/a?b HTTP/1.1\r\nHost: discord.com\r\nProxy-Connection: keep-alive\r\n\r\n").into_bytes();
        let (_, got) = through("--split-pos=method+2,midsld", get, 0, b"").await;
        assert_eq!(String::from_utf8(got).unwrap(), "GET /a?b HTTP/1.1\r\nHost: discord.com\r\nConnection: close\r\n\r\n");
    }
}
