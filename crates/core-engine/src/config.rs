use crate::strategy::Strategy;
use serde::{Deserialize, Serialize};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        let p = Profile { name: "a".into(), strategy: "--split-pos=2".parse().unwrap(), domains: vec!["discord.com".into()] };
        assert!(p.matches("discord.com") && p.matches("cdn.discord.com"));
        assert!(!p.matches("notdiscord.com") && !p.matches("com"));
    }
}
