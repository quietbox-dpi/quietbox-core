//! User configuration, stored as TOML.
use crate::strategy::Strategy;
use serde::{Deserialize, Serialize};
use std::{io, path::{Path, PathBuf}};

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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The background service follows this.
    pub enabled: bool,
    /// `https://host/path`, `tls://host` or a plain IP address.
    pub dns_server: String,
    pub dns_custom: Vec<String>,
    pub test_domains: Vec<String>,
    pub accent: String,
    pub active: String,
    pub profiles: Vec<Profile>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: false,
            dns_server: "https://1.1.1.1/dns-query".into(),
            dns_custom: vec![],
            test_domains: ["discord.com", "roblox.com", "wattpad.com", "itch.io", "newgrounds.com"].map(String::from).to_vec(),
            accent: "#80D4C8".into(),
            active: String::new(),
            profiles: vec![],
        }
    }
}

impl Config {
    pub fn default_path() -> Option<PathBuf> {
        let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let base = if cfg!(windows) {
            var("APPDATA")
        } else {
            var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
        };
        base.map(|b| b.join("quietbox/config.toml"))
    }

    /// A missing file gives the defaults; a broken one is an error so it is not overwritten.
    pub fn load(path: &Path) -> io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message().to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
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
    fn round_trip_and_matching() {
        let p = Profile { name: "a".into(), strategy: "--split-pos=2".parse().unwrap(), domains: vec!["discord.com".into()] };
        assert!(p.matches("discord.com") && p.matches("cdn.discord.com"));
        assert!(!p.matches("notdiscord.com") && !p.matches("com"));
        let c = Config { active: "a".into(), profiles: vec![p], ..Default::default() };
        let path = std::env::temp_dir().join(format!("quietbox-test-{}/c.toml", std::process::id()));
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
        std::fs::write(&path, "enabled = 5").unwrap();
        assert!(Config::load(&path).is_err());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(clean_domain(" https://*.Itch.io/x").unwrap(), "itch.io");
        assert!(clean_domain("a b.com").is_none() && clean_domain("localhost").is_none());
    }
}
