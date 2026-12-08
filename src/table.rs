//! The published table, `usable.json`: the usable /24s and the group of each.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use jiff::civil::Date;
use serde::Deserialize;

use crate::groups::Groups;
use crate::params::HISTORY;
use crate::ranges::Slash24;
use crate::record::Record;

pub const VERSION: u32 = 1;

/// The /24s of `slash24s` whose state is usable: the result that the last `HISTORY` records
/// (oldest first) show more often, or the more recent one when both are as frequent. A record
/// counts for a /24 only if it probed it, and a /24 no record probed is not usable.
pub fn usable(slash24s: &[Slash24], records: &[Record]) -> BTreeSet<Slash24> {
    let recent = &records[records.len().saturating_sub(HISTORY)..];
    let results: Vec<_> = recent.iter().map(Record::results).collect();
    slash24s
        .iter()
        .copied()
        .filter(|slash24| {
            let days: Vec<bool> = results.iter().filter_map(|day| day.get(slash24).copied()).collect();
            let good = days.iter().filter(|&&usable| usable).count();
            match (good * 2).cmp(&days.len()) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal => days.last().copied().unwrap_or(false),
            }
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub prefix: Slash24,
    pub group: Ipv4Net,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The day of the newest record the table was made from.
    pub probe_date: Date,
    /// In address order.
    pub entries: Vec<Entry>,
}

impl Table {
    pub fn new(probe_date: Date, usable: &BTreeSet<Slash24>, groups: &Groups) -> Self {
        let entries = usable.iter().map(|&prefix| Entry { prefix, group: groups.of(prefix) }).collect();
        Self { probe_date, entries }
    }

    pub fn prefixes(&self) -> BTreeSet<Slash24> {
        self.entries.iter().map(|entry| entry.prefix).collect()
    }

    /// One entry per line, so that a day's diff shows exactly the /24s that changed.
    pub fn render(&self) -> String {
        let mut out = format!(
            "{{\n  \"version\": {VERSION},\n  \"probe_date\": \"{}\",\n  \"usable\": [",
            self.probe_date
        );
        for (index, Entry { prefix, group }) in self.entries.iter().enumerate() {
            let comma = if index == 0 { "" } else { "," };
            // Writing to a String cannot fail.
            let _ = write!(out, "{comma}\n    {{ \"prefix\": \"{prefix}\", \"group\": \"{group}\" }}");
        }
        out.push_str(if self.entries.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
        out
    }

    pub fn parse(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct File {
            version: u32,
            probe_date: Date,
            usable: Vec<Line>,
        }
        #[derive(Deserialize)]
        struct Line {
            prefix: String,
            group: Ipv4Net,
        }
        let file: File = serde_json::from_str(json)?;
        ensure!(file.version == VERSION, "version {} is not {VERSION}", file.version);
        let entries = file
            .usable
            .into_iter()
            .map(|Line { prefix, group }| {
                let prefix: Slash24 = prefix.parse()?;
                ensure!(group.contains(&prefix.network()), "{prefix} is not in its group {group}");
                Ok(Entry { prefix, group })
            })
            .collect::<Result<Vec<_>>>()
            .context("usable")?;
        Ok(Self { probe_date: file.probe_date, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::tests::sample;
    use crate::record::tests::{date, record};

    fn slash24s(names: &[&str]) -> Vec<Slash24> {
        names.iter().map(|name| format!("{name}.0/24").parse().unwrap()).collect()
    }

    /// The state of one /24 after days that were usable (`+`), not usable (`-`) or without a
    /// probe of it (`.`), oldest first.
    fn state(days: &str) -> bool {
        let records: Vec<Record> = days
            .chars()
            .enumerate()
            .map(|(index, day)| {
                let lines: &[&str] = match day {
                    '+' => &["104.16.0 ok ok ok timeout"],
                    '-' => &["104.16.0 ok ok 1034 1034"],
                    _ => &["104.16.9 ok ok ok ok"],
                };
                record(&format!("2026-12-{:02}", index + 1), lines)
            })
            .collect();
        !usable(&slash24s(&["104.16.0"]), &records).is_empty()
    }

    #[test]
    fn the_more_frequent_result_of_seven_records() {
        assert!(state("++++---"));
        assert!(!state("+++----"));
        assert!(state("---++++"));
        assert!(!state("-------"));
        // Three changed days are not enough, the fourth is.
        assert!(state("+++++++---"));
        assert!(!state("+++++++----"));
        // Records older than the last seven no longer count.
        assert!(state("----+++-+-+"));
    }

    #[test]
    fn fewer_records_count_as_they_are_and_a_tie_goes_to_the_recent() {
        assert!(state("+"));
        assert!(!state("-"));
        assert!(state("-+"));
        assert!(!state("+-"));
        assert!(state("+--++-+"), "4 of 7");
        assert!(state("+-.-+"), "2 of 4, usable last");
        assert!(!state("-+.+-"), "2 of 4, not usable last");
        assert!(!state(""));
        assert!(!state("..."), "never probed");
    }

    #[test]
    fn only_the_listed_slash24s_are_published() {
        let records = [record("2026-12-09", &["104.16.0 ok ok ok ok", "104.16.1 ok ok ok ok"])];
        // 104.16.1.0/24 left the public ranges, 104.16.2.0/24 joined them and has no record yet.
        let usable = usable(&slash24s(&["104.16.0", "104.16.2"]), &records);
        assert_eq!(usable, slash24s(&["104.16.0"]).into_iter().collect());
    }

    #[test]
    fn file_format() {
        let usable = slash24s(&["104.16.5", "103.21.245", "104.16.4"]).into_iter().collect();
        let table = Table::new(date("2026-12-09"), &usable, &sample());
        let json = table.render();
        assert_eq!(
            json,
            r#"{
  "version": 1,
  "probe_date": "2026-12-09",
  "usable": [
    { "prefix": "103.21.245.0/24", "group": "103.21.245.0/24" },
    { "prefix": "104.16.4.0/24", "group": "104.16.0.0/20" },
    { "prefix": "104.16.5.0/24", "group": "104.16.5.0/24" }
  ]
}
"#
        );
        assert_eq!(Table::parse(&json).unwrap(), table);
        assert_eq!(table.prefixes(), usable);

        // Any JSON reader sees the documented fields and nothing else.
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["probe_date", "usable", "version"]);
        assert_eq!(value["version"], 1);
        assert_eq!(value["probe_date"], "2026-12-09");
        let entries = value["usable"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        for entry in entries {
            let keys: Vec<&String> = entry.as_object().unwrap().keys().collect();
            assert_eq!(keys, ["group", "prefix"]);
            let prefix: Ipv4Net = entry["prefix"].as_str().unwrap().parse().unwrap();
            let group: Ipv4Net = entry["group"].as_str().unwrap().parse().unwrap();
            assert_eq!(prefix.prefix_len(), 24);
            assert!(group.prefix_len() <= 24 && group.contains(&prefix));
        }
    }

    #[test]
    fn an_empty_table_is_still_json() {
        let table = Table { probe_date: date("2026-12-09"), entries: Vec::new() };
        assert_eq!(Table::parse(&table.render()).unwrap(), table);
    }

    #[test]
    fn broken_tables_are_rejected() {
        let good = r#"{"version":1,"probe_date":"2026-12-09","usable":[{"prefix":"104.16.4.0/24","group":"104.16.0.0/20"}]}"#;
        assert!(Table::parse(good).is_ok());
        for (from, to) in [
            ("\"version\":1", "\"version\":2"),
            ("104.16.4.0/24", "104.16.4.0/23"),
            ("104.16.0.0/20", "104.17.0.0/20"),
            ("2026-12-09", "yesterday"),
        ] {
            assert!(Table::parse(&good.replace(from, to)).is_err(), "{to}");
        }
    }
}
