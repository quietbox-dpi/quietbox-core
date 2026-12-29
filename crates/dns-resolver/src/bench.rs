use crate::{MAX_IDLE, Protocol, Server};
use hickory_proto::rr::RecordType;
use std::{collections::{HashMap, HashSet}, net::IpAddr, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::Semaphore, task::JoinSet};

#[derive(Clone, Debug)]
pub struct BenchResult {
    pub spec: String,
    pub name: String,
    pub protocol: Protocol,
    /// Median over the test domains, `None` if the server never answered.
    pub latency: Option<Duration>,
    pub poisoned: bool,
}

/// Answers per domain; `None` where the lookup failed.
type Answers = Vec<Option<Vec<IpAddr>>>;

pub async fn benchmark(servers: Vec<Arc<Server>>, domains: &[String]) -> Vec<BenchResult> {
    let mut tasks = JoinSet::new();
    for (i, server) in servers.iter().cloned().enumerate() {
        let domains = domains.to_vec();
        tasks.spawn(async move {
            let hello = || server.query("example.com", RecordType::A);
            if let (Err(_), Err(_)) = tokio::join!(hello(), hello()) {
                return (i, None, vec![None; domains.len()]); // unreachable: do not wait for every domain
            }
            let limit = Arc::new(Semaphore::new(MAX_IDLE));
            let mut queries = JoinSet::new();
            for (n, d) in domains.iter().cloned().enumerate() {
                let (server, limit) = (server.clone(), limit.clone());
                queries.spawn(async move {
                    let _permit = limit.acquire().await;
                    let (mut answer, mut time) = (None, None);
                    // the first one may have to open a connection, which is not part of the latency
                    for _ in 0..2 {
                        let t = Instant::now();
                        if let Ok(ips) = server.query(&d, RecordType::A).await {
                            time = Some(t.elapsed());
                            answer = Some(ips);
                        }
                    }
                    (n, answer, time)
                });
            }
            let mut results = queries.join_all().await;
            results.sort_by_key(|r| r.0);
            let mut times: Vec<_> = results.iter().filter_map(|r| r.2).collect();
            let answers = results.into_iter().map(|r| r.1).collect();
            times.sort();
            (i, times.get(times.len() / 2).copied(), answers)
        });
    }
    let mut all: Vec<(usize, Option<Duration>, Answers)> = vec![];
    while let Some(r) = tasks.join_next().await {
        all.extend(r);
    }
    all.sort_by_key(|r| r.0);
    let encrypted: Vec<&Answers> = all.iter().filter(|r| servers[r.0].protocol() != Protocol::Plain).map(|r| &r.2).collect();
    let trusted: Vec<HashSet<IpAddr>> =
        (0..domains.len()).map(|d| encrypted.iter().filter_map(|a| a[d].as_ref()).flatten().copied().collect()).collect();
    all.iter()
        .map(|(i, latency, answers)| BenchResult {
            spec: servers[*i].spec().into(),
            name: servers[*i].name().into(),
            protocol: servers[*i].protocol(),
            latency: *latency,
            poisoned: latency.is_some() && poisoned(answers, &trusted),
        })
        .collect()
}

/// `trusted` holds what encrypted servers said. A different address alone proves nothing because
/// CDNs answer by location.
fn poisoned(answers: &Answers, trusted: &[HashSet<IpAddr>]) -> bool {
    let mut uses: HashMap<IpAddr, usize> = HashMap::new();
    for ip in answers.iter().flatten().flat_map(|a| a.iter().collect::<HashSet<_>>()) {
        *uses.entry(*ip).or_default() += 1;
    }
    let forged = answers.iter().zip(trusted).filter(|(answer, trusted)| match answer {
        // blocked lookups while the domain exists
        None => !trusted.is_empty(),
        Some(ips) if ips.is_empty() => !trusted.is_empty(),
        // a sinkhole: unroutable, or shared by unrelated domains
        Some(ips) => ips.iter().any(|ip| !trusted.contains(ip) && (unroutable(ip) || uses[ip] > 1)),
    });
    // censorship hits nearly all of these sites; a lost packet or two that share a CDN address do not count
    forged.count() * 10 > answers.len()
}

fn unroutable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_documentation() || o[0] == 0 || o[0] >= 224 || (o[0] == 100 && o[1] & 0xC0 == 64)
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

pub fn recommend(results: &[BenchResult]) -> Option<&BenchResult> {
    results.iter().filter(|r| r.latency.is_some() && !r.poisoned).min_by_key(|r| (r.protocol, r.latency))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(s: &str) -> Vec<IpAddr> {
        s.split_whitespace().map(|i| i.parse().unwrap()).collect()
    }

    #[test]
    fn poisoning() {
        let trusted: Vec<HashSet<IpAddr>> = ["162.159.1.1", "104.16.1.1", ""].iter().map(|s| ips(s).into_iter().collect()).collect();
        let check = |a: [Option<&str>; 3]| poisoned(&a.iter().map(|x| x.map(ips)).collect(), &trusted);
        assert!(!check([Some("162.159.1.1"), Some("104.16.1.1"), Some("")]));
        assert!(!check([Some("162.159.9.9"), Some("104.16.8.8"), Some("")])); // other CDN edge
        assert!(!check([Some("162.159.1.1"), Some("104.16.1.1"), None])); // fails for everybody
        assert!(check([Some("9.9.9.1"), Some("9.9.9.1"), None])); // same block page
        assert!(check([Some("127.0.0.1"), Some("104.16.1.1"), None]));
        assert!(check([Some(""), Some("104.16.1.1"), None])); // forged NXDOMAIN
        assert!(check([None, Some("104.16.1.1"), None]));
        let one_lost: Answers = (0..20).map(|i| (i > 0).then(|| ips("104.16.1.1"))).collect();
        assert!(!poisoned(&one_lost, &vec![ips("104.16.1.1").into_iter().collect(); 20]));
    }
}
