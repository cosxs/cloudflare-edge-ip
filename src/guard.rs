//! Pre-publish checks. They stop a day that went wrong on our side from reaching the table,
//! without keeping a real change at Cloudflare out for ever.
//!
//! Before probing (in `lib`): the public ranges are known and the probe domain itself works.
//! After probing: completeness and stability. After merging: the decline and the floor.
//!
//! A failed stability or decline check holds the day's record back in `pending/`. When that happens
//! `MAX_PENDING` days in a row and each day lost the same /24s, the change is taken for real and
//! those days become valid records. The other checks are never waived: they mean that something
//! on our side needs a person.

use std::collections::BTreeSet;

use crate::groups::Groups;
use crate::params::{HISTORY, Limits, MAX_PENDING};
use crate::ranges::Slash24;
use crate::record::Record;
use crate::table::{self, Table};

/// What a day's run found, and what the data directory held before it.
pub struct Day<'a> {
    pub limits: Limits,
    pub slash24s: &'a [Slash24],
    pub groups: &'a Groups,
    /// How many addresses were to be probed.
    pub planned: usize,
    pub record: Record,
    /// The valid records, oldest first.
    pub history: Vec<Record>,
    /// The records held back on the days before, oldest first.
    pub pending: Vec<Record>,
    /// `None` on the first run.
    pub previous: Option<Table>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Every check passed.
    Publish { table: Table, history: Vec<Record> },
    /// The held days lost the same /24s: published, with `problems` reported.
    Release { table: Table, history: Vec<Record>, problems: Vec<String> },
    /// Stability or the decline failed: the record joins `pending`, the table stays.
    Hold { pending: Vec<Record>, problems: Vec<String> },
    /// A check that is never waived failed: nothing is written.
    Void { problems: Vec<String> },
}

pub fn decide(day: Day<'_>) -> Decision {
    let Day { limits, slash24s, groups, planned, record, mut history, mut pending, previous } = day;
    let today = record.date;
    if let Some(problem) = completeness(limits, planned, record.rows().len()) {
        return Decision::Void { problems: vec![problem] };
    }
    let merge = |history: &[Record]| Table::new(today, &table::usable(slash24s, history), groups);
    let keep_recent = |records: &mut Vec<Record>, most: usize| {
        records.drain(..records.len().saturating_sub(most));
    };

    let before = previous.as_ref().map(Table::prefixes).unwrap_or_default();
    let mut problems = Vec::new();
    if previous.is_some() {
        problems.extend(stability(limits, before.len(), lost(&before, &record).len()));
    }
    let mut candidate = history.clone();
    candidate.push(record.clone());
    keep_recent(&mut candidate, HISTORY);
    let merged = merge(&candidate);
    if previous.is_some() {
        problems.extend(decline(limits, before.len(), merged.entries.len()));
    }
    if problems.is_empty() {
        return match floor(limits, merged.entries.len()) {
            Some(problem) => Decision::Void { problems: vec![problem] },
            None => Decision::Publish { table: merged, history: candidate },
        };
    }

    pending.push(record);
    keep_recent(&mut pending, MAX_PENDING);
    let losses: Vec<BTreeSet<Slash24>> = pending.iter().map(|held| lost(&before, held)).collect();
    if pending.len() < MAX_PENDING || !same_batch(limits, &losses) {
        problems.push(format!("the record is held back in pending/ ({} of {MAX_PENDING})", pending.len()));
        return Decision::Hold { pending, problems };
    }
    history.append(&mut pending);
    keep_recent(&mut history, HISTORY);
    let merged = merge(&history);
    if let Some(problem) = floor(limits, merged.entries.len()) {
        problems.push(problem);
        return Decision::Void { problems };
    }
    problems.push(format!(
        "{MAX_PENDING} days in a row lost the same /24s: taken for a real change and published"
    ));
    Decision::Release { table: merged, history, problems }
}

/// A run that was cut short must not pass for a day on which addresses stopped answering.
pub fn completeness(limits: Limits, planned: usize, completed: usize) -> Option<String> {
    (completed * 100 < planned * limits.min_completed).then(|| {
        format!(
            "only {completed} of {planned} planned addresses were probed, {}% are required",
            limits.min_completed
        )
    })
}

/// The previously usable /24s that `record` does not show as usable.
pub fn lost(before: &BTreeSet<Slash24>, record: &Record) -> BTreeSet<Slash24> {
    let results = record.results();
    before.iter().copied().filter(|slash24| results.get(slash24) != Some(&true)).collect()
}

pub fn stability(limits: Limits, before: usize, lost: usize) -> Option<String> {
    ((before - lost) * 100 < before * limits.min_stable).then(|| {
        format!(
            "{lost} of the {before} previously usable /24s are not usable today, {}% must stay usable",
            limits.min_stable
        )
    })
}

pub fn decline(limits: Limits, before: usize, now: usize) -> Option<String> {
    (now * 100 < before * (100 - limits.max_drop))
        .then(|| format!("usable /24s fell from {before} to {now}, by more than {}%", limits.max_drop))
}

pub fn floor(limits: Limits, now: usize) -> Option<String> {
    (now < limits.min_usable)
        .then(|| format!("only {now} usable /24s, at least {} are required", limits.min_usable))
}

/// Whether every day lost the same /24s: those lost on all days make up at least
/// `limits.same_batch` percent of each day's. Trouble on our side rarely hits the same /24s
/// day after day.
pub fn same_batch(limits: Limits, losses: &[BTreeSet<Slash24>]) -> bool {
    let Some((first, rest)) = losses.split_first() else { return false };
    let common = rest.iter().fold(first.clone(), |common, day| &common & day);
    !common.is_empty() && losses.iter().all(|day| common.len() * 100 >= day.len() * limits.same_batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::tests::sample;
    use crate::record::tests::{date, record};

    const LIMITS: Limits =
        Limits { min_completed: 99, min_stable: 95, max_drop: 20, min_usable: 500, same_batch: 90 };

    fn set(range: std::ops::Range<u32>) -> BTreeSet<Slash24> {
        range.map(slash24).collect()
    }

    fn slash24(index: u32) -> Slash24 {
        Slash24::of(std::net::Ipv4Addr::from((104 << 24) + (16 << 16) + (index << 8)))
    }

    #[test]
    fn the_published_limits() {
        let Limits { min_completed, min_stable, max_drop, min_usable, same_batch } = Limits::default();
        assert_eq!([min_completed, min_stable, max_drop, min_usable, same_batch], [99, 95, 20, 500, 90]);
    }

    #[test]
    fn completeness_needs_99_percent() {
        assert_eq!(completeness(LIMITS, 14_000, 14_000), None);
        assert_eq!(completeness(LIMITS, 14_000, 13_860), None);
        assert!(completeness(LIMITS, 14_000, 13_859).is_some());
        assert!(completeness(LIMITS, 14_000, 0).is_some());
    }

    #[test]
    fn stability_needs_95_percent() {
        assert_eq!(stability(LIMITS, 2_000, 0), None);
        assert_eq!(stability(LIMITS, 2_000, 100), None);
        assert!(stability(LIMITS, 2_000, 101).is_some());
    }

    #[test]
    fn lost_are_the_previously_usable_that_are_not_usable_today() {
        let before = set(0..4);
        let today = record(
            "2026-12-09",
            &[
                "104.16.0 ok ok ok ok",
                "104.16.1 ok ok 1034 1034",
                "104.16.2 timeout",
                // 104.16.3.0/24 was not probed, 104.16.9.0/24 was not usable before.
                "104.16.9 timeout timeout timeout timeout",
            ],
        );
        assert_eq!(lost(&before, &today), set(1..4));
    }

    #[test]
    fn the_table_may_shrink_by_20_percent() {
        assert_eq!(decline(LIMITS, 2_000, 2_100), None);
        assert_eq!(decline(LIMITS, 2_000, 1_600), None);
        assert!(decline(LIMITS, 2_000, 1_599).is_some());
    }

    #[test]
    fn the_table_needs_500_entries() {
        assert_eq!(floor(LIMITS, 500), None);
        assert!(floor(LIMITS, 499).is_some());
    }

    #[test]
    fn a_real_change_loses_the_same_slash24s_every_day() {
        // 100 lost on every day, and up to 11 more that differ.
        assert!(same_batch(LIMITS, &[set(0..100), set(0..100), set(0..100)]));
        assert!(same_batch(LIMITS, &[set(0..111), set(0..100), set(0..105)]));
        assert!(!same_batch(LIMITS, &[set(0..112), set(0..100), set(0..100)]));
        // Each day loses as many, but not the same ones.
        assert!(!same_batch(LIMITS, &[set(0..100), set(50..150), set(100..200)]));
        assert!(!same_batch(LIMITS, &[set(0..100), set(0..100), set(200..300)]));
        assert!(!same_batch(LIMITS, &[set(0..100), set(0..100), BTreeSet::new()]));
        assert!(!same_batch(LIMITS, &[BTreeSet::new(), BTreeSet::new(), BTreeSet::new()]));
        assert!(!same_batch(LIMITS, &[]));
    }

    /// Ten /24s, 104.16.0.0/24 to 104.16.9.0/24, probed on `day`: those in `down` time out.
    fn probed(day: &str, down: std::ops::Range<u32>) -> Record {
        let lines: Vec<String> = (0..10)
            .map(|index| {
                let result = if down.contains(&index) { "timeout" } else { "ok" };
                format!("104.16.{index} {result} {result} {result} {result}")
            })
            .collect();
        record(day, &lines.iter().map(String::as_str).collect::<Vec<_>>())
    }

    struct Scene {
        slash24s: Vec<Slash24>,
        groups: Groups,
        history: Vec<Record>,
        pending: Vec<Record>,
        previous: Option<Table>,
    }

    impl Scene {
        /// After seven days on which all ten /24s were usable.
        fn steady() -> Self {
            let slash24s: Vec<Slash24> = (0..10).map(slash24).collect();
            let groups = sample();
            let history: Vec<Record> = (1..=7).map(|day| probed(&format!("2026-12-0{day}"), 0..0)).collect();
            let previous = Table::new(date("2026-12-07"), &table::usable(&slash24s, &history), &groups);
            Self { slash24s, groups, history, pending: Vec::new(), previous: Some(previous) }
        }

        fn decide(&self, record: Record) -> Decision {
            self.decide_planned(record.rows().len(), record)
        }

        fn decide_planned(&self, planned: usize, record: Record) -> Decision {
            decide(Day {
                limits: Limits { min_usable: 5, ..LIMITS },
                slash24s: &self.slash24s,
                groups: &self.groups,
                planned,
                record,
                history: self.history.clone(),
                pending: self.pending.clone(),
                previous: self.previous.clone(),
            })
        }

        /// Takes the decision the way the data directory would.
        fn apply(&mut self, decision: Decision) {
            match decision {
                Decision::Publish { table, history } | Decision::Release { table, history, .. } => {
                    (self.previous, self.history, self.pending) = (Some(table), history, Vec::new());
                }
                Decision::Hold { pending, .. } => self.pending = pending,
                Decision::Void { .. } => {}
            }
        }
    }

    fn dates(records: &[Record]) -> Vec<String> {
        records.iter().map(|record| record.date.to_string()).collect()
    }

    #[test]
    fn a_good_day_is_published_and_the_oldest_record_dropped() {
        let scene = Scene::steady();
        let Decision::Publish { table, history } = scene.decide(probed("2026-12-08", 0..0)) else {
            panic!("not published")
        };
        assert_eq!(table.probe_date, date("2026-12-08"));
        assert_eq!(table.entries.len(), 10);
        assert_eq!(dates(&history).len(), 7);
        assert_eq!((dates(&history)[0].as_str(), dates(&history)[6].as_str()), ("2026-12-02", "2026-12-08"));
    }

    #[test]
    fn the_first_run_is_only_held_to_the_floor() {
        let first = Scene { history: Vec::new(), previous: None, ..Scene::steady() };
        // Half of the /24s are down, which no earlier table says is unusual.
        assert!(
            matches!(first.decide(probed("2026-12-08", 0..5)), Decision::Publish { table, .. } if table.entries.len() == 5)
        );
        let Decision::Void { problems } = first.decide(probed("2026-12-08", 0..6)) else {
            panic!("not void")
        };
        assert_eq!(problems, ["only 4 usable /24s, at least 5 are required"]);
    }

    #[test]
    fn an_incomplete_probe_voids_the_day() {
        let scene = Scene::steady();
        let Decision::Void { problems } = scene.decide_planned(41, probed("2026-12-08", 0..0)) else {
            panic!("not void")
        };
        assert_eq!(problems, ["only 40 of 41 planned addresses were probed, 99% are required"]);
    }

    #[test]
    fn a_day_that_loses_too_many_is_held_back() {
        let scene = Scene::steady();
        let Decision::Hold { pending, problems } = scene.decide(probed("2026-12-08", 0..1)) else {
            panic!("not held")
        };
        assert_eq!(dates(&pending), ["2026-12-08"]);
        assert_eq!(
            problems,
            [
                "1 of the 10 previously usable /24s are not usable today, 95% must stay usable",
                "the record is held back in pending/ (1 of 3)"
            ]
        );
    }

    #[test]
    fn a_good_day_after_held_ones_clears_them() {
        let mut scene = Scene::steady();
        scene.apply(scene.decide(probed("2026-12-08", 0..1)));
        scene.apply(scene.decide(probed("2026-12-09", 0..1)));
        assert_eq!(dates(&scene.pending), ["2026-12-08", "2026-12-09"]);
        let decision = scene.decide(probed("2026-12-10", 0..0));
        assert!(matches!(&decision, Decision::Publish { history, .. } if dates(history)[6] == "2026-12-10"));
        scene.apply(decision);
        assert!(scene.pending.is_empty());
        // The held days never became valid records.
        assert!(!dates(&scene.history).contains(&"2026-12-08".to_owned()));
    }

    #[test]
    fn three_days_that_lose_the_same_slash24s_are_released() {
        let mut scene = Scene::steady();
        scene.apply(scene.decide(probed("2026-12-08", 0..2)));
        scene.apply(scene.decide(probed("2026-12-09", 0..2)));
        let Decision::Release { table, history, problems } = scene.decide(probed("2026-12-10", 0..2)) else {
            panic!("not released")
        };
        // The three days are valid records now. Four earlier days still outvote them.
        assert_eq!(dates(&history)[3..], ["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10"]);
        assert_eq!(history.len(), 7);
        assert_eq!((table.probe_date, table.entries.len()), (date("2026-12-10"), 10));
        assert!(problems.last().unwrap().contains("taken for a real change"));

        // The change keeps failing the stability check until the fourth changed record tips the
        // majority, which takes a second release.
        scene.apply(Decision::Release { table, history, problems });
        scene.apply(scene.decide(probed("2026-12-11", 0..2)));
        scene.apply(scene.decide(probed("2026-12-12", 0..2)));
        assert_eq!(scene.pending.len(), 2);
        let decision = scene.decide(probed("2026-12-13", 0..2));
        assert!(matches!(&decision, Decision::Release { table, .. } if table.entries.len() == 8));
        scene.apply(decision);
        assert!(matches!(scene.decide(probed("2026-12-14", 0..2)), Decision::Publish { .. }));
    }

    #[test]
    fn three_days_that_lose_different_slash24s_stay_held() {
        let mut scene = Scene::steady();
        scene.apply(scene.decide(probed("2026-12-08", 0..2)));
        scene.apply(scene.decide(probed("2026-12-09", 2..4)));
        let decision = scene.decide(probed("2026-12-10", 4..6));
        let Decision::Hold { pending, problems } = &decision else { panic!("not held") };
        assert_eq!(dates(pending), ["2026-12-08", "2026-12-09", "2026-12-10"]);
        assert!(problems.last().unwrap().contains("(3 of 3)"));
        // Only the last three held days are kept and compared.
        scene.apply(decision);
        let decision = scene.decide(probed("2026-12-11", 4..6));
        assert!(matches!(&decision, Decision::Hold { pending, .. } if dates(pending)[0] == "2026-12-09"));
        scene.apply(decision);
        assert!(matches!(scene.decide(probed("2026-12-12", 4..6)), Decision::Release { .. }));
    }

    #[test]
    fn the_floor_is_not_waived_by_a_release() {
        let mut scene = Scene::steady();
        // Four changed records are needed before a release changes the table.
        scene.history.push(probed("2026-12-08", 0..6));
        scene.apply(scene.decide(probed("2026-12-09", 0..6)));
        scene.apply(scene.decide(probed("2026-12-10", 0..6)));
        let decision = scene.decide(probed("2026-12-11", 0..6));
        let Decision::Void { problems } = &decision else { panic!("not void: {decision:?}") };
        assert!(problems.contains(&"only 4 usable /24s, at least 5 are required".to_owned()));
        // Nothing moved: the next day meets the same wall until a person looks.
        scene.apply(decision);
        assert_eq!(scene.pending.len(), 2);
        assert!(matches!(scene.decide(probed("2026-12-12", 0..6)), Decision::Void { .. }));
    }

    #[test]
    fn the_floor_voids_a_day_that_passed_the_other_checks() {
        let scene = Scene::steady();
        let decision = decide(Day {
            limits: Limits { min_usable: 11, ..LIMITS },
            slash24s: &scene.slash24s,
            groups: &scene.groups,
            planned: 40,
            record: probed("2026-12-08", 0..0),
            history: scene.history.clone(),
            pending: Vec::new(),
            previous: scene.previous.clone(),
        });
        assert_eq!(
            decision,
            Decision::Void { problems: vec!["only 10 usable /24s, at least 11 are required".into()] }
        );
    }

    #[test]
    fn a_shrinking_table_is_held_back_like_an_unstable_day() {
        // The ranges lost three of the ten /24s: the day's record no longer has them.
        let mut scene = Scene::steady();
        scene.slash24s.truncate(7);
        let shrunk = |day: &str| {
            let lines: Vec<String> = (0..7).map(|index| format!("104.16.{index} ok ok ok ok")).collect();
            record(day, &lines.iter().map(String::as_str).collect::<Vec<_>>())
        };
        let decision = scene.decide(shrunk("2026-12-08"));
        let Decision::Hold { problems, .. } = &decision else { panic!("not held") };
        assert!(problems.contains(&"usable /24s fell from 10 to 7, by more than 20%".to_owned()));
        scene.apply(decision);
        scene.apply(scene.decide(shrunk("2026-12-09")));
        assert!(
            matches!(scene.decide(shrunk("2026-12-10")), Decision::Release { table, .. } if table.entries.len() == 7)
        );
    }
}
