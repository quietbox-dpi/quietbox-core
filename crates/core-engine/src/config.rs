//! The configuration file that every app and the background service share.
use crate::{sites, strategy::Strategy};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, io, path::Path};

/// Holds the sites the user adds.
pub const CUSTOM: &str = "Custom sites";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub strategy: Strategy,
    /// Domains to act on, including subdomains. Empty means all.
    #[serde(default)]
    pub domains: Vec<String>,
}

impl Profile {
    pub fn matches(&self, host: &str) -> bool {
        self.domains.is_empty()
            || self.domains.iter().any(|d| host.strip_suffix(d.as_str()).is_some_and(|h| h.is_empty() || h.ends_with('.')))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub domain: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Category {
    pub name: String,
    /// Off means none of its sites is tested; they keep their own setting.
    pub enabled: bool,
    #[serde(default)]
    pub probes: Vec<Probe>,
}

impl Category {
    pub fn active(&self) -> impl Iterator<Item = &String> {
        self.probes.iter().filter(|p| self.enabled && p.enabled).map(|p| &p.domain)
    }
}

fn default_categories() -> Vec<Category> {
    let built_in = sites::categories().iter().map(|c| Category {
        name: c.name.clone(),
        enabled: true,
        probes: c.sites.iter().map(|d| Probe { domain: d.clone(), enabled: true }).collect(),
    });
    built_in.chain([Category { name: CUSTOM.into(), enabled: true, probes: vec![] }]).collect()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The background service follows this.
    pub enabled: bool,
    /// `https://host/path`, `tls://host` or a plain IP address.
    pub dns_server: String,
    pub dns_custom: Vec<String>,
    /// TTL of the decoys before UDP traffic, as found by the setup.
    pub udp_ttl: u8,
    pub accent: String,
    /// `system`, `dark` or `light`.
    pub theme: String,
    pub active: String,
    pub categories: Vec<Category>,
    pub profiles: Vec<Profile>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: false,
            dns_server: "https://1.1.1.1/dns-query".into(),
            dns_custom: vec![],
            udp_ttl: 5,
            accent: "#9BD48A".into(),
            theme: "dark".into(),
            active: String::new(),
            categories: default_categories(),
            profiles: vec![],
        }
    }
}

impl Config {
    /// A missing file gives the defaults; a broken one is an error so it is not overwritten.
    pub fn load(path: &Path) -> io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let mut config: Self = toml::from_str(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message().to_string()))?;
                config.sync_sites();
                Ok(config)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Follows what `sites.toml` gained and lost since the file was written. The user's own sites stay.
    fn sync_sites(&mut self) {
        let built_in: HashSet<&String> = sites::categories().iter().flat_map(|c| &c.sites).collect();
        self.categories.iter_mut().filter(|c| c.name != CUSTOM).for_each(|c| c.probes.retain(|p| built_in.contains(&p.domain)));
        self.categories.retain(|c| c.name == CUSTOM || !c.probes.is_empty());
        let known: HashSet<String> = self.categories.iter().flat_map(|c| &c.probes).map(|p| p.domain.clone()).collect();
        for mut new in default_categories() {
            new.probes.retain(|p| !known.contains(&p.domain));
            match self.categories.iter_mut().find(|c| c.name == new.name) {
                Some(c) => c.probes.append(&mut new.probes),
                None if new.probes.is_empty() => {}
                None => self.categories.push(new),
            }
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, toml::to_string_pretty(self).map_err(io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }

    /// Compare DNS servers with these, not with their `scan_hosts`: hosts of one site share addresses, which looks
    /// like a poisoned answer.
    pub fn probe_domains(&self) -> Vec<String> {
        self.categories.iter().flat_map(Category::active).cloned().collect()
    }

    /// False if it is listed already.
    pub fn add_probe(&mut self, domain: String) -> bool {
        if self.categories.iter().flat_map(|c| &c.probes).any(|p| p.domain == domain) {
            return false;
        }
        let i = self.categories.iter().position(|c| c.name == CUSTOM).unwrap_or_else(|| {
            self.categories.push(Category { name: CUSTOM.into(), enabled: true, probes: vec![] });
            self.categories.len() - 1
        });
        self.categories[i].probes.push(Probe { domain, enabled: true });
        true
    }

    pub fn remove_probe(&mut self, domain: &str) {
        for c in self.categories.iter_mut().filter(|c| c.name == CUSTOM) {
            c.probes.retain(|p| p.domain != domain);
        }
    }

    pub fn toggle_category(&mut self, index: usize) {
        if let Some(c) = self.categories.get_mut(index) {
            c.enabled = !c.enabled;
        }
    }

    pub fn toggle_probe(&mut self, domain: &str) {
        if let Some(p) = self.categories.iter_mut().flat_map(|c| &mut c.probes).find(|p| p.domain == domain) {
            p.enabled = !p.enabled;
        }
    }

    pub fn disable_probes(&mut self, domains: &[String]) {
        self.categories.iter_mut().flat_map(|c| &mut c.probes).filter(|p| domains.contains(&p.domain)).for_each(|p| p.enabled = false);
    }

    /// Adds the profile, or replaces the one of that name, and makes it the active one.
    pub fn activate(&mut self, profile: Profile) {
        self.active = profile.name.clone();
        match self.profiles.iter_mut().find(|p| p.name == profile.name) {
            Some(old) => *old = profile,
            None => self.profiles.push(profile),
        }
    }

    pub fn active_profile(&self) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == self.active)
    }
}

/// Accepts `Example.com`, `https://example.com/path` or `*.example.com`.
pub fn clean_domain(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let s = s.split_once("://").map_or(&*s, |x| x.1).split(['/', ':']).next()?.trim_start_matches("*.").trim_matches('.');
    let ok = s.contains('.') && s.len() <= 253 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'));
    ok.then(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        let p = Profile { name: "a".into(), strategy: "--split-pos=2".parse().unwrap(), domains: vec!["discord.com".into()] };
        assert!(p.matches("discord.com") && p.matches("cdn.discord.com"));
        assert!(!p.matches("notdiscord.com") && !p.matches("com"));
    }

    #[test]
    fn saves_and_loads() {
        let mut c = Config::default();
        c.activate(Profile { name: "a".into(), strategy: "--split-pos=2".parse().unwrap(), domains: vec![] });
        let path = std::env::temp_dir().join(format!("quietbox-test-{}/c.toml", std::process::id()));
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
        std::fs::write(&path, "enabled = 5").unwrap();
        assert!(Config::load(&path).is_err());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn site_changes_reach_old_configurations() {
        let mut c = Config::default();
        c.disable_probes(&["roblox.com".into()]);
        c.categories[0].probes.retain(|p| p.domain != "discord.com");
        c.categories.remove(1);
        c.add_probe("pastebin.com".into());
        c.categories[0].probes.push(Probe { domain: "retired.example".into(), enabled: true });
        c.add_probe("mine.example".into());
        c.sync_sites();
        let find = |d: &str| c.categories.iter().flat_map(|c| &c.probes).filter(|p| p.domain == d).map(|p| p.enabled).collect::<Vec<_>>();
        assert_eq!((find("discord.com"), find("rentry.co")), (vec![true], vec![true]));
        assert_eq!((find("retired.example"), find("mine.example")), (vec![], vec![true]));
        // what the user chose stays
        assert_eq!((find("roblox.com"), find("pastebin.com")), (vec![false], vec![true]));
    }
}
