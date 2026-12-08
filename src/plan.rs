//! Chooses the addresses to probe on a day.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use jiff::civil::{Date, date};

use crate::params::SEGMENTS;
use crate::ranges::Slash24;
use crate::record::Record;

/// One random address in each segment of every /24, drawn anew each day, so that a day always
/// covers the whole /24. A /24 that `history` (the valid records still kept) shows without a
/// single usable address gets one address only, in a segment that moves on every day; one usable
/// answer brings it back to all four from the next day on.
pub fn plan(slash24s: &[Slash24], history: &[Record], today: Date, rng: &mut fastrand::Rng) -> Vec<Ipv4Addr> {
    let dormant = dormant(history);
    let day = today.since(date(1970, 1, 1)).map_or(0, |span| span.get_days()).unsigned_abs();
    let mut ips = Vec::with_capacity(slash24s.len() * SEGMENTS.len());
    for &slash24 in slash24s {
        let mut pick = |(low, high): (u8, u8)| ips.push(slash24.host(rng.u8(low..=high)));
        if dormant.contains(&slash24) {
            // Offset by the /24, so that the dormant /24s are not all probed in one segment.
            pick(SEGMENTS[(day.wrapping_add(slash24.index()) % 4) as usize]);
        } else {
            SEGMENTS.into_iter().for_each(pick);
        }
    }
    ips
}

/// The /24s that were probed and had no usable address in any record.
fn dormant(history: &[Record]) -> BTreeSet<Slash24> {
    let mut probed = BTreeSet::new();
    let mut alive = BTreeSet::new();
    for record in history {
        for (slash24, (usable, _)) in record.tally() {
            probed.insert(slash24);
            if usable > 0 {
                alive.insert(slash24);
            }
        }
    }
    &probed - &alive
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::{date, record};

    fn slash24s(names: &[&str]) -> Vec<Slash24> {
        names.iter().map(|name| format!("{name}.0/24").parse().unwrap()).collect()
    }

    fn segment(ip: Ipv4Addr) -> usize {
        let host = ip.octets()[3];
        SEGMENTS.iter().position(|&(low, high)| (low..=high).contains(&host)).unwrap()
    }

    #[test]
    fn one_address_in_each_segment() {
        let all = slash24s(&["104.16.0", "104.16.1", "173.245.48"]);
        let mut hosts = BTreeSet::new();
        for seed in 0..500 {
            let ips = plan(&all, &[], date("2026-12-09"), &mut fastrand::Rng::with_seed(seed));
            assert_eq!(ips.len(), 12);
            for (index, ip) in ips.iter().enumerate() {
                assert_eq!(Slash24::of(*ip), all[index / 4]);
                assert_eq!(segment(*ip), index % 4, "{ip}");
                hosts.insert(ip.octets()[3]);
            }
        }
        // Every host number comes up, except .0 and .255.
        assert_eq!(hosts, (1..=254).collect());
    }

    #[test]
    fn the_draw_changes_from_run_to_run() {
        let all = slash24s(&["104.16.0", "104.16.1", "104.16.2", "104.16.3"]);
        let draw = |seed| plan(&all, &[], date("2026-12-09"), &mut fastrand::Rng::with_seed(seed));
        assert_ne!(draw(1), draw(2));
    }

    #[test]
    fn a_slash24_without_a_usable_address_gets_one_probe() {
        let all = slash24s(&["104.16.0", "104.16.1", "104.16.2", "104.16.3"]);
        let history = [
            record("2026-12-07", &["104.16.0 ok ok ok ok", "104.16.1 timeout timeout timeout timeout"]),
            record(
                "2026-12-08",
                &[
                    "104.16.0 ok ok ok ok",
                    "104.16.1 timeout",
                    // Not usable as a /24, but one address answered: still probed in full.
                    "104.16.2 1034 ok 1034 1034",
                ],
            ),
        ];
        let ips = plan(&all, &history, date("2026-12-09"), &mut fastrand::Rng::with_seed(7));
        let count = |index: usize| ips.iter().filter(|ip| Slash24::of(**ip) == all[index]).count();
        // 104.16.3.0/24 is new and has no record yet.
        assert_eq!([count(0), count(1), count(2), count(3)], [4, 1, 4, 4]);
    }

    #[test]
    fn one_usable_answer_restores_the_full_probe() {
        let all = slash24s(&["104.16.1"]);
        let mut history = vec![record("2026-12-07", &["104.16.1 timeout timeout timeout timeout"])];
        history.push(record("2026-12-08", &["104.16.1 timeout"]));
        let mut rng = fastrand::Rng::with_seed(7);
        assert_eq!(plan(&all, &history, date("2026-12-09"), &mut rng).len(), 1);
        history.push(record("2026-12-09", &["104.16.1 ok"]));
        assert_eq!(plan(&all, &history, date("2026-12-10"), &mut rng).len(), 4);
    }

    #[test]
    fn single_probes_take_the_segments_in_turn() {
        let all = slash24s(&["104.16.1", "104.16.2"]);
        let history = [record("2026-12-08", &["104.16.1 timeout", "104.16.2 reset"])];
        let mut rng = fastrand::Rng::with_seed(7);
        let mut segments = Vec::new();
        for day in ["2026-12-30", "2026-12-31", "2027-01-01", "2027-01-02", "2027-01-03"] {
            let ips = plan(&all, &history, date(day), &mut rng);
            assert_eq!(ips.len(), 2);
            segments.push([segment(ips[0]), segment(ips[1])]);
        }
        let first: Vec<usize> = segments.iter().map(|pair| pair[0]).collect();
        let next = |segment: usize| (segment + 1) % 4;
        assert_eq!(first[1..], first[..4].iter().copied().map(next).collect::<Vec<_>>());
        // Neighbouring /24s are one segment apart on the same day.
        assert!(segments.iter().all(|pair| pair[1] == next(pair[0])));
    }
}
