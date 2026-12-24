//! Runs the DNS benchmark and the proxy blockcheck from a terminal.
use std::sync::Arc;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut domains: Vec<String> = std::env::args().skip(1).collect();
    if domains.is_empty() {
        domains = core_engine::config::Config::default().test_domains;
    }
    let servers = dns_resolver::preset_specs().iter().map(|s| Arc::new(s.parse().unwrap())).collect();
    let results = dns_resolver::benchmark(servers, &domains).await;
    for r in &results {
        println!("{:<10} {:?} {:?} poisoned={}", r.name, r.protocol, r.latency, r.poisoned);
    }
    let best = dns_resolver::recommend(&results).expect("no usable DNS server");
    println!("using {}", best.spec);
    let resolver = Arc::new(best.spec.parse().unwrap());
    let mut runner = blockcheck::ProxyRunner::default();
    let report = blockcheck::scan(&domains, resolver, &blockcheck::stream_candidates(), &mut runner, |e| println!("{e:?}")).await?;
    println!("{report:#?}");
    Ok(())
}
