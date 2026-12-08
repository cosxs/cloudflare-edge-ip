//! The group of a /24 is the most specific announced prefix that covers it: the unit that is
//! routed as one. A /24 nobody announces is a group of its own.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use jiff::Timestamp;

use crate::params::{GROUPS_MAX_AGE, MAX_PREFIX_LEN};
use crate::ranges::Slash24;
use crate::rib::Announcements;

/// The announced prefixes of one RIB snapshot, as stored in `groups.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    /// When the snapshot was taken, which decides when the next one is due.
    pub snapshot: Timestamp,
    pub collector: String,
    /// Prefix, and how many peer ASNs saw it.
    prefixes: BTreeMap<Ipv4Net, usize>,
}

impl Groups {
    pub fn new(snapshot: Timestamp, collector: &str, announcements: &Announcements) -> Self {
        Self { snapshot, collector: collector.to_owned(), prefixes: announcements.visible().collect() }
    }

    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// Whether a newer snapshot is due.
    pub fn is_stale(&self, now: Timestamp) -> bool {
        now.duration_since(self.snapshot) >= GROUPS_MAX_AGE
    }

    pub fn of(&self, slash24: Slash24) -> Ipv4Net {
        let own = Ipv4Net::new_assert(slash24.network(), 24);
        (1..=MAX_PREFIX_LEN)
            .rev()
            .filter_map(|len| Ipv4Net::new(slash24.network(), len).ok())
            .map(|net| net.trunc())
            .find(|net| self.prefixes.contains_key(net))
            .unwrap_or(own)
    }

    pub fn render(&self) -> String {
        let mut out =
            format!("# snapshot\t{}\n# collector\t{}\nprefix\tpeers\n", self.snapshot, self.collector);
        for (prefix, peers) in &self.prefixes {
            // Writing to a String cannot fail.
            let _ = writeln!(out, "{prefix}\t{peers}");
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let (mut snapshot, mut collector, mut prefixes) = (None, None, BTreeMap::new());
        for line in text.lines().filter(|line| !line.is_empty()) {
            let (key, value) = line.split_once('\t').with_context(|| format!("no tab in {line:?}"))?;
            match key {
                "# snapshot" => {
                    snapshot = Some(value.parse().with_context(|| format!("snapshot {value:?}"))?);
                }
                "# collector" => collector = Some(value.to_owned()),
                "prefix" => {}
                _ => {
                    let prefix: Ipv4Net = key.parse().with_context(|| format!("prefix {key:?}"))?;
                    ensure!(
                        prefix.prefix_len() <= MAX_PREFIX_LEN && prefix == prefix.trunc(),
                        "{prefix} is not a prefix of a /24 or shorter"
                    );
                    prefixes.insert(prefix, value.parse().with_context(|| format!("peers {value:?}"))?);
                }
            }
        }
        Ok(Self {
            snapshot: snapshot.context("no snapshot time")?,
            collector: collector.context("no collector")?,
            prefixes,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ranges::Ranges;
    use crate::rib::tests::announcements;

    pub(crate) fn sample() -> Groups {
        let ranges = Ranges::parse("104.16.0.0/13\n103.21.244.0/22\n").unwrap();
        let seen = announcements(
            &ranges,
            &[
                ("104.16.0.0/13", 1),
                ("104.16.0.0/13", 2),
                ("104.16.0.0/20", 1),
                ("104.16.0.0/20", 2),
                ("104.16.0.0/20", 3),
                ("104.16.5.0/24", 1),
                ("104.16.5.0/24", 2),
                // A single peer's more specific prefix must not split 104.16.0.0/20.
                ("104.16.8.0/22", 42013),
            ],
        );
        Groups::new("2026-12-08T08:00:00Z".parse().unwrap(), "route-views.eqix", &seen)
    }

    fn group(groups: &Groups, slash24: &str) -> String {
        groups.of(slash24.parse().unwrap()).to_string()
    }

    #[test]
    fn the_most_specific_announcement_wins() {
        let groups = sample();
        assert_eq!(group(&groups, "104.16.5.0/24"), "104.16.5.0/24");
        assert_eq!(group(&groups, "104.16.4.0/24"), "104.16.0.0/20");
        assert_eq!(group(&groups, "104.16.9.0/24"), "104.16.0.0/20");
        assert_eq!(group(&groups, "104.17.0.0/24"), "104.16.0.0/13");
    }

    #[test]
    fn an_unannounced_slash24_is_its_own_group() {
        assert_eq!(group(&sample(), "103.21.245.0/24"), "103.21.245.0/24");
    }

    #[test]
    fn file_round_trip() {
        let groups = sample();
        let text = groups.render();
        assert_eq!(
            text,
            "# snapshot\t2026-12-08T08:00:00Z\n# collector\troute-views.eqix\nprefix\tpeers\n\
             104.16.0.0/13\t2\n104.16.0.0/20\t3\n104.16.5.0/24\t2\n"
        );
        assert_eq!(Groups::parse(&text).unwrap(), groups);
        assert!(Groups::parse("prefix\tpeers\n104.16.0.0/13\t2\n").is_err(), "no snapshot time");
        assert!(Groups::parse(&text.replace("104.16.5.0/24", "104.16.5.0/25")).is_err());
    }

    #[test]
    fn due_again_after_a_week() {
        let groups = sample();
        assert!(!groups.is_stale("2026-12-15T07:59:59Z".parse().unwrap()));
        assert!(groups.is_stale("2026-12-15T08:00:00Z".parse().unwrap()));
    }
}
