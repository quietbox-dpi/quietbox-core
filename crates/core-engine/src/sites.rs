//! The blocked sites, from `sites.toml` in quietbox-common.
use serde::Deserialize;
use std::{collections::{HashMap, HashSet}, net::SocketAddr, sync::LazyLock};

#[derive(Deserialize)]
struct Sites {
    category: Vec<SiteList>,
    hosts: HashMap<String, Vec<String>>,
    udp: Vec<UdpCheck>,
}

#[derive(Deserialize)]
pub struct SiteList {
    pub name: String,
    pub sites: Vec<String>,
}

/// Servers that an app talks to over UDP.
#[derive(Clone, Deserialize)]
pub struct UdpCheck {
    pub site: String,
    pub servers: Vec<SocketAddr>,
    pub protocol: UdpProtocol,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpProtocol {
    Discord,
    Stun,
}

static SITES: LazyLock<Sites> = LazyLock::new(|| toml::from_str(quietbox_common::SITES).expect("sites.toml is valid"));

pub fn categories() -> &'static [SiteList] {
    &SITES.category
}

pub fn udp_checks(sites: &[String]) -> Vec<UdpCheck> {
    SITES.udp.iter().filter(|c| sites.contains(&c.site)).cloned().collect()
}

/// `site`, then the other hosts its app needs.
pub fn hosts_of(site: &str) -> impl Iterator<Item = &str> {
    std::iter::once(site).chain(SITES.hosts.get(site).into_iter().flatten().map(String::as_str))
}

/// The hosts to find a strategy for.
pub fn scan_hosts(sites: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    sites.iter().flat_map(|s| hosts_of(s)).filter(|h| seen.insert(*h)).map(String::from).collect()
}
