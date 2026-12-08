//! Streams a collector's RIB snapshot into the announcements that lie inside the public ranges.

use std::collections::{BTreeSet, HashMap};
use std::io::Read;

use anyhow::Result;
use bgpkit_parser::BgpkitParser;
use bgpkit_parser::models::{BgpElem, ElemType};
use ipnet::{IpNet, Ipv4Net};

use crate::params::{MAX_PREFIX_LEN, MIN_PEER_ASNS};
use crate::ranges::Ranges;

/// Which peer ASNs saw each prefix. The origin ASN is ignored: grouping only needs the prefix
/// boundaries, and Cloudflare announces from more ASNs than any list of them knows.
#[derive(Debug, Default)]
pub struct Announcements {
    peers: HashMap<Ipv4Net, BTreeSet<u32>>,
}

impl Announcements {
    fn record(&mut self, elem: &BgpElem, ranges: &Ranges) {
        let IpNet::V4(prefix) = elem.prefix.prefix else { return };
        if elem.elem_type != ElemType::ANNOUNCE
            || prefix.prefix_len() > MAX_PREFIX_LEN
            || !ranges.contain(&prefix)
        {
            return;
        }
        self.peers.entry(prefix).or_default().insert(elem.peer_asn.to_u32());
    }

    /// The prefixes seen by at least `MIN_PEER_ASNS` peer ASNs, with how many saw them.
    pub fn visible(&self) -> impl Iterator<Item = (Ipv4Net, usize)> {
        self.peers
            .iter()
            .map(|(&prefix, peers)| (prefix, peers.len()))
            .filter(|&(_, peers)| peers >= MIN_PEER_ASNS)
    }
}

/// Reads a whole MRT RIB dump. Read errors, including a truncated download, fail the snapshot.
pub fn observe(reader: impl Read, ranges: &Ranges) -> Result<Announcements> {
    let mut announcements = Announcements::default();
    for elem in BgpkitParser::from_reader(reader).into_fallible_elem_iter() {
        announcements.record(&elem?, ranges);
    }
    Ok(announcements)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn announcements(ranges: &Ranges, seen: &[(&str, u32)]) -> Announcements {
        let mut announcements = Announcements::default();
        for &(prefix, peer) in seen {
            let elem =
                BgpElem { prefix: prefix.parse().unwrap(), peer_asn: peer.into(), ..BgpElem::default() };
            announcements.record(&elem, ranges);
        }
        announcements
    }

    #[test]
    fn keeps_what_several_peers_see_inside_the_ranges() {
        let ranges = Ranges::parse("104.16.0.0/13\n103.21.244.0/22\n").unwrap();
        let seen = announcements(
            &ranges,
            &[
                ("104.16.0.0/13", 1),
                ("104.16.0.0/13", 2),
                ("104.16.0.0/13", 2),
                ("104.16.0.0/13", 3),
                // One peer only, however many times.
                ("104.18.32.0/19", 42013),
                ("104.18.32.0/19", 42013),
                ("103.21.244.0/24", 1),
                ("103.21.244.0/24", 2),
                // More specific than a /24.
                ("104.16.0.0/25", 1),
                ("104.16.0.0/25", 2),
                // Covers a range without lying inside it, and unrelated space.
                ("103.21.240.0/20", 1),
                ("103.21.240.0/20", 2),
                ("8.8.8.0/24", 1),
                ("8.8.8.0/24", 2),
                ("2400:cb00::/32", 1),
                ("2400:cb00::/32", 2),
            ],
        );
        let mut visible: Vec<(String, usize)> = seen.visible().map(|(p, n)| (p.to_string(), n)).collect();
        visible.sort();
        assert_eq!(visible, [("103.21.244.0/24".to_owned(), 2), ("104.16.0.0/13".to_owned(), 3)]);
    }

    #[test]
    fn withdrawals_are_not_announcements() {
        let ranges = Ranges::parse("104.16.0.0/13\n").unwrap();
        let mut seen = Announcements::default();
        for peer in [1, 2] {
            let elem = BgpElem {
                elem_type: ElemType::WITHDRAW,
                prefix: "104.16.0.0/13".parse().unwrap(),
                peer_asn: peer.into(),
                ..BgpElem::default()
            };
            seen.record(&elem, &ranges);
        }
        assert_eq!(seen.visible().count(), 0);
    }
}
