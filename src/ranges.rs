//! Cloudflare's public IPv4 ranges and the /24s in them.

use std::fmt::{self, Write as _};
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use serde::Deserialize;

use crate::params::MAX_SLASH24S;

/// A /24, the unit the table is kept in. Ordered by address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Slash24(u32);

impl Slash24 {
    pub fn of(ip: Ipv4Addr) -> Self {
        Self(u32::from(ip) & !0xff)
    }

    pub fn host(self, number: u8) -> Ipv4Addr {
        Ipv4Addr::from(self.0 | u32::from(number))
    }

    pub fn network(self) -> Ipv4Addr {
        self.host(0)
    }

    /// Differs from one /24 to the next, to spread them over a rotation.
    pub fn index(self) -> u32 {
        self.0 >> 8
    }
}

impl fmt::Display for Slash24 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/24", self.network())
    }
}

impl FromStr for Slash24 {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let net: Ipv4Net = s.parse().with_context(|| format!("not an IPv4 prefix: {s:?}"))?;
        ensure!(net.prefix_len() == 24 && net.addr() == net.network(), "not a /24: {s:?}");
        Ok(Self::of(net.addr()))
    }
}

/// The public ranges, sorted and without duplicates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranges(Vec<Ipv4Net>);

impl Ranges {
    pub fn new(nets: impl IntoIterator<Item = Ipv4Net>) -> Result<Self> {
        let mut nets: Vec<Ipv4Net> = nets.into_iter().map(|net| net.trunc()).collect();
        nets.sort_unstable();
        nets.dedup();
        let ranges = Self(nets);
        ensure!(!ranges.0.is_empty(), "no IPv4 ranges");
        if let Some(net) = ranges.0.iter().find(|net| net.prefix_len() > 24) {
            bail!("{net} is smaller than a /24");
        }
        let count = ranges.slash24s().len();
        ensure!(count <= MAX_SLASH24S, "{count} /24s, more than the {MAX_SLASH24S} a real list would have");
        Ok(ranges)
    }

    /// From the answer of Cloudflare's `/client/v4/ips` endpoint.
    pub fn from_api(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Response {
            success: bool,
            result: Option<Addresses>,
        }
        #[derive(Deserialize)]
        struct Addresses {
            ipv4_cidrs: Vec<Ipv4Net>,
        }
        let response: Response = serde_json::from_str(json).context("not the expected JSON")?;
        ensure!(response.success, "the API reported a failure");
        Self::new(response.result.context("no result")?.ipv4_cidrs)
    }

    /// From `ranges.txt`: one prefix per line.
    pub fn parse(text: &str) -> Result<Self> {
        let nets = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.parse::<Ipv4Net>().with_context(|| format!("not an IPv4 prefix: {line:?}")))
            .collect::<Result<Vec<_>>>()?;
        Self::new(nets)
    }

    pub fn render(&self) -> String {
        self.0.iter().fold(String::new(), |mut out, net| {
            // Writing to a String cannot fail.
            let _ = writeln!(out, "{net}");
            out
        })
    }

    pub fn nets(&self) -> &[Ipv4Net] {
        &self.0
    }

    /// Whether `net` lies inside one of the ranges.
    pub fn contain(&self, net: &Ipv4Net) -> bool {
        self.0.iter().any(|range| range.contains(net))
    }

    /// Every /24 of the ranges, in address order.
    pub fn slash24s(&self) -> Vec<Slash24> {
        let mut all: Vec<Slash24> = self
            .0
            .iter()
            .flat_map(|net| net.subnets(24).into_iter().flatten())
            .map(|net| Slash24::of(net.addr()))
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash24_round_trip() {
        let slash24: Slash24 = "104.16.3.0/24".parse().unwrap();
        assert_eq!(slash24, Slash24::of(Ipv4Addr::new(104, 16, 3, 77)));
        assert_eq!(slash24.to_string(), "104.16.3.0/24");
        assert_eq!(slash24.host(254), Ipv4Addr::new(104, 16, 3, 254));
        assert!("104.16.3.0/23".parse::<Slash24>().is_err());
        assert!("104.16.3.1/24".parse::<Slash24>().is_err());
    }

    #[test]
    fn api_answer() {
        let json = r#"{"result":{"ipv4_cidrs":["103.21.244.0/22","173.245.48.0/20","103.21.244.0/22"],
            "ipv6_cidrs":["2400:cb00::/32"],"etag":"x"},"success":true,"errors":[],"messages":[]}"#;
        let ranges = Ranges::from_api(json).unwrap();
        assert_eq!(ranges.render(), "103.21.244.0/22\n173.245.48.0/20\n");
        assert_eq!(Ranges::parse(&ranges.render()).unwrap(), ranges);
        let slash24s = ranges.slash24s();
        assert_eq!(slash24s.len(), 4 + 16);
        assert_eq!(slash24s[0].to_string(), "103.21.244.0/24");
        assert_eq!(slash24s[19].to_string(), "173.245.63.0/24");
        assert!(ranges.contain(&"173.245.48.0/21".parse().unwrap()));
        assert!(!ranges.contain(&"173.245.32.0/19".parse().unwrap()));
    }

    #[test]
    fn broken_answers_are_rejected() {
        for json in [
            "<html>",
            r#"{"success":false,"result":null}"#,
            r#"{"success":true,"result":{"ipv4_cidrs":[]}}"#,
            r#"{"success":true,"result":{"ipv4_cidrs":["10.0.0.0/25"]}}"#,
            // 65,536 /24s.
            r#"{"success":true,"result":{"ipv4_cidrs":["10.0.0.0/8"]}}"#,
        ] {
            assert!(Ranges::from_api(json).is_err(), "{json}");
        }
    }
}
