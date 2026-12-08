//! Whole runs, day after day, against the local edge: what ends up in the data directory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write as _;
use std::net::TcpListener;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::Duration;

use bgpkit_parser::encoder::MrtRibEncoder;
use bgpkit_parser::models::BgpElem;
use cloudflare_edge_ip::fetch::{self, Fetcher};
use cloudflare_edge_ip::params::Limits;
use cloudflare_edge_ip::secret::{BoceDomain, RedactingWriter};
use cloudflare_edge_ip::table::Table;
use cloudflare_edge_ip::{Config, Net};
use common::{Behavior, DOMAIN, Edge, assert_no_domain};
use tempfile::TempDir;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

/// What the runs of this test binary log, at every level. `OWN` holds this crate's events as
/// they are: the code itself must keep the probe domain out. `ALL` holds every event, those that
/// dependencies log through the `log` crate included, behind the redactor that the program puts
/// in front of its log: the TLS library does name the server at debug level.
static OWN: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static ALL: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn logged(log: &Mutex<Vec<u8>>) -> String {
    String::from_utf8_lossy(&log.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}

struct Capture(&'static Mutex<Vec<u8>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let redactor = BoceDomain::parse(DOMAIN).unwrap().redactor();
        let own = fmt::layer()
            .with_ansi(false)
            .with_writer(|| Capture(&OWN))
            .with_filter(filter_fn(|metadata| metadata.target().starts_with("cloudflare_edge_ip")));
        let all = fmt::layer()
            .with_ansi(false)
            .with_writer(move || RedactingWriter::new(redactor.clone(), Capture(&ALL)));
        tracing_subscriber::registry().with(own).with(all).init();
    });
}

/// The public ranges of the tests: 64 /24s, 104.16.0.0/24 to 104.16.63.0/24, named below by
/// their third octet.
const RANGES: &str = "104.16.0.0/18";
const USABLE: Range<u8> = 0..40;
const RESTRICTED: Range<u8> = 40..48;
const DEAD: Range<u8> = 48..64;

const GROUPS: &str = "# snapshot\t2026-12-01T08:00:00Z\n# collector\troute-views.eqix\nprefix\tpeers\n\
                      104.16.0.0/19\t5\n104.16.0.0/21\t3\n104.16.32.0/22\t4\n";

struct World {
    edge: Edge,
    root: TempDir,
    /// How the addresses of a /24 behave, by its third octet.
    behaviors: Arc<Mutex<HashMap<u8, Behavior>>>,
    /// A local port that nothing listens on.
    closed: String,
}

impl World {
    fn new() -> Self {
        capture_logs();
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let world = Self {
            edge: Edge::start(),
            root: tempfile::tempdir().unwrap(),
            behaviors: Arc::default(),
            closed,
        };
        world.set(USABLE, Behavior::Trace);
        world.set(RESTRICTED, Behavior::Restricted);
        world.set(DEAD, Behavior::Refused);
        world.serve_ranges(&[RANGES]);
        fs::create_dir_all(world.data()).unwrap();
        fs::write(world.data().join("groups.tsv"), GROUPS).unwrap();
        world
    }

    fn data(&self) -> PathBuf {
        self.root.path().join("data")
    }

    fn cache(&self) -> PathBuf {
        self.root.path().join("cache")
    }

    fn set(&self, octets: Range<u8>, behavior: Behavior) {
        self.behaviors.lock().unwrap().extend(octets.map(|octet| (octet, behavior)));
    }

    fn ranges_url(&self) -> String {
        format!("{}/client/v4/ips", self.closed)
    }

    /// Stands in for a download: the fetcher reads a cached file instead of asking the server.
    fn cached(&self, url: &str) -> PathBuf {
        fs::create_dir_all(self.cache()).unwrap();
        self.cache().join(url.split_once("://").unwrap().1.replace('/', "_"))
    }

    fn serve_ranges(&self, ranges: &[&str]) {
        let list: Vec<String> = ranges.iter().map(|range| format!("\"{range}\"")).collect();
        let json =
            format!(r#"{{"result":{{"ipv4_cidrs":[{}],"ipv6_cidrs":[]}},"success":true}}"#, list.join(","));
        fs::write(self.cached(&self.ranges_url()), json).unwrap();
    }

    fn ranges_unreachable(&self) {
        fs::remove_file(self.cached(&self.ranges_url())).unwrap();
    }

    /// The configuration of a run on 2026-12-`day`.
    fn config(&self, day: u8) -> Config {
        let behaviors = Arc::clone(&self.behaviors);
        Config {
            data: self.data(),
            report: self.root.path().join("report"),
            domain: self.edge.domain(),
            now: "2026-12-02T03:00:00Z".parse().unwrap(),
            today: format!("2026-12-{day:02}").parse().unwrap(),
            limits: Limits { min_usable: 30, ..Limits::default() },
            net: Net {
                ranges_url: self.ranges_url(),
                archive: self.closed.clone(),
                fetcher: Fetcher::new(Some(self.cache())),
                retry_delay: Duration::ZERO,
                tls: self.edge.tls(),
                dial: self.edge.dial(move |ip| behaviors.lock().unwrap()[&ip.octets()[2]]),
                domain_addrs: Some(vec![self.edge.addr(Behavior::Trace)]),
                domain_check_delay: Duration::ZERO,
                step_timeout: Duration::from_secs(5),
                // A local listener queues far fewer connections than the real 256 addresses do.
                concurrency: 32,
            },
            seed: Some(u64::from(day)),
        }
    }

    fn run(&self, day: u8) -> anyhow::Result<Vec<String>> {
        cloudflare_edge_ip::run(&self.config(day))
    }

    /// Runs the days and expects each to publish without an alarm.
    fn good_days(&self, days: Range<u8>) {
        for day in days {
            assert_eq!(self.run(day).unwrap(), Vec::<String>::new(), "day {day}");
        }
    }

    fn table(&self) -> Table {
        Table::parse(&fs::read_to_string(self.data().join("usable.json")).unwrap()).unwrap()
    }

    /// The third octets of the published /24s.
    fn published(&self) -> Vec<u8> {
        self.table().entries.iter().map(|entry| entry.prefix.network().octets()[2]).collect()
    }

    fn files(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.data().join(dir))
            .map(|entries| entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    /// How many addresses of each /24 the record probed, by third octet.
    fn probes(&self, file: &str) -> BTreeMap<u8, usize> {
        let mut probes = BTreeMap::new();
        for line in fs::read_to_string(self.data().join(file)).unwrap().lines().skip(1) {
            let octet = line.split('.').nth(2).unwrap().parse().unwrap();
            *probes.entry(octet).or_default() += 1;
        }
        probes
    }

    /// No file of the run and no log line holds the probe domain.
    fn assert_no_domain(&self) {
        let mut pending = vec![self.root.path().to_owned()];
        let mut files = 0;
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let name = path.display().to_string();
                    assert_no_domain(&name, &name);
                    assert_no_domain(&name, &String::from_utf8_lossy(&fs::read(&path).unwrap()));
                    files += 1;
                }
            }
        }
        assert!(files > 0);
        let (own, all) = (logged(&OWN), logged(&ALL));
        assert!(own.contains("probing") && own.contains("probed"), "{own}");
        assert_no_domain("the log of the crate", &own);
        // The dependencies did try to log it, and the redactor caught them.
        assert!(all.contains("a log line was withheld"));
        assert_no_domain("the whole log", &all);
    }
}

fn days(names: &[u8]) -> Vec<String> {
    names.iter().map(|day| format!("2026-12-{day:02}.tsv")).collect()
}

#[test]
fn the_first_run_publishes_the_usable_slash24s_with_their_groups() {
    let world = World::new();
    assert_eq!(world.run(9).unwrap(), Vec::<String>::new());

    let table = world.table();
    assert_eq!(table.probe_date.to_string(), "2026-12-09");
    assert_eq!(world.published(), USABLE.collect::<Vec<_>>());
    let group = |octet: usize| table.entries[octet].group.to_string();
    assert_eq!(group(0), "104.16.0.0/21");
    assert_eq!(group(8), "104.16.0.0/19");
    assert_eq!(group(33), "104.16.32.0/22");
    // Nobody announces it: a group of its own.
    assert_eq!(group(36), "104.16.36.0/24");

    assert_eq!(fs::read_to_string(world.data().join("ranges.txt")).unwrap(), "104.16.0.0/18\n");
    assert_eq!(world.files("raw"), days(&[9]));
    assert!(world.files("pending").is_empty());
    let record = fs::read_to_string(world.data().join("raw/2026-12-09.tsv")).unwrap();
    assert_eq!(record.lines().count(), 1 + 64 * 4);
    assert!(
        record.contains("\tok\tLAX\n") && record.contains("\t1034\t-\n") && record.contains("\trefused\t-\n")
    );
    // The same record is kept as the run's report.
    assert_eq!(fs::read_to_string(world.root.path().join("report/2026-12-09.tsv")).unwrap(), record);
    world.assert_no_domain();
}

#[test]
fn seven_records_are_kept_and_dormant_slash24s_get_one_probe() {
    let world = World::new();
    world.good_days(1..10);
    assert_eq!(world.files("raw"), days(&[3, 4, 5, 6, 7, 8, 9]));
    assert_eq!(world.table().probe_date.to_string(), "2026-12-09");

    let probes = world.probes("raw/2026-12-09.tsv");
    assert!(USABLE.into_iter().all(|octet| probes[&octet] == 4));
    // Neither the restricted nor the dead ones had a usable address in the kept records.
    assert!(RESTRICTED.chain(DEAD).all(|octet| probes[&octet] == 1));

    // One of them comes to life: one usable answer, then four a day, then a usable /24.
    world.set(50..51, Behavior::Trace);
    world.good_days(10..11);
    assert_eq!(world.probes("raw/2026-12-10.tsv")[&50], 1);
    assert!(!world.published().contains(&50), "one usable day of seven");
    world.good_days(11..14);
    assert_eq!(world.probes("raw/2026-12-11.tsv")[&50], 4);
    assert!(world.published().contains(&50), "four usable days of seven");
    world.assert_no_domain();
}

#[test]
fn a_slash24_changes_state_on_the_fourth_changed_day() {
    let world = World::new();
    world.good_days(1..8);
    // One of 40 stops serving the zone: within what a day may lose.
    world.set(3..4, Behavior::Restricted);
    world.good_days(8..11);
    assert!(world.published().contains(&3), "three changed days of seven");
    world.good_days(11..12);
    assert!(!world.published().contains(&3), "four changed days of seven");
    assert_eq!(world.published().len(), 39);
    world.assert_no_domain();
}

#[test]
fn an_unstable_day_is_held_back_and_a_good_day_clears_it() {
    let world = World::new();
    world.good_days(1..8);
    let before = fs::read_to_string(world.data().join("usable.json")).unwrap();

    // 4 of 40 fail on one day, as when the prober's network acts up.
    world.set(0..4, Behavior::Silent);
    let mut config = world.config(8);
    config.net.step_timeout = Duration::from_millis(200);
    let alarms = cloudflare_edge_ip::run(&config).unwrap();
    assert_eq!(
        alarms,
        [
            "4 of the 40 previously usable /24s are not usable today, 95% must stay usable",
            "the record is held back in pending/ (1 of 3)"
        ]
    );
    assert_eq!(world.files("pending"), days(&[8]));
    assert_eq!(world.files("raw"), days(&[1, 2, 3, 4, 5, 6, 7]));
    assert_eq!(fs::read_to_string(world.data().join("usable.json")).unwrap(), before, "the table stays");

    world.set(0..4, Behavior::Trace);
    world.good_days(9..10);
    assert!(world.files("pending").is_empty());
    assert_eq!(world.files("raw"), days(&[2, 3, 4, 5, 6, 7, 9]), "the held day never became a record");
    assert_eq!(world.published().len(), 40);
    world.assert_no_domain();
}

#[test]
fn three_days_losing_the_same_slash24s_are_released() {
    let world = World::new();
    world.good_days(1..8);
    world.set(0..4, Behavior::Restricted);
    for (day, held) in [(8, 1), (9, 2)] {
        let alarms = world.run(day).unwrap();
        assert_eq!(alarms.last().unwrap(), &format!("the record is held back in pending/ ({held} of 3)"));
    }
    assert_eq!(world.files("pending"), days(&[8, 9]));

    let alarms = world.run(10).unwrap();
    assert!(alarms.last().unwrap().contains("taken for a real change and published"), "{alarms:?}");
    assert!(world.files("pending").is_empty());
    assert_eq!(world.files("raw"), days(&[4, 5, 6, 7, 8, 9, 10]));
    assert_eq!(world.table().probe_date.to_string(), "2026-12-10");
    world.assert_no_domain();
}

#[test]
fn a_probe_domain_that_does_not_work_stops_the_day() {
    let world = World::new();
    world.good_days(1..2);
    let before = fs::read_to_string(world.data().join("usable.json")).unwrap();
    for (behavior, why) in
        [(Behavior::OtherCertificate, "tls"), (Behavior::Restricted, "1034"), (Behavior::Refused, "refused")]
    {
        let mut config = world.config(2);
        config.net.domain_addrs = Some(vec![world.edge.addr(behavior)]);
        let error = cloudflare_edge_ip::run(&config).unwrap_err();
        let message = format!("{error:#} / {error:?}");
        assert!(
            message.starts_with(&format!(
                "the probe domain does not serve its trace page (the answer was `{why}`): not probing"
            )),
            "{message}"
        );
        assert_no_domain("the error", &message);
    }
    // Nothing was probed or recorded.
    assert_eq!(world.files("raw"), days(&[1]));
    assert!(world.files("pending").is_empty());
    assert!(!world.root.path().join("report/2026-12-02.tsv").exists());
    assert_eq!(fs::read_to_string(world.data().join("usable.json")).unwrap(), before);
    world.assert_no_domain();
}

#[test]
fn too_few_usable_slash24s_void_the_day() {
    let world = World::new();
    world.set(0..20, Behavior::Restricted);
    let error = world.run(1).unwrap_err();
    assert_eq!(error.to_string(), "not publishing:\n- only 20 usable /24s, at least 30 are required");
    assert!(!world.data().join("usable.json").exists());
    assert!(world.files("raw").is_empty() && world.files("pending").is_empty());
    // The record is still there to look at.
    assert!(world.root.path().join("report/2026-12-01.tsv").exists());
    world.assert_no_domain();
}

#[test]
fn changed_ranges_are_used_at_once_with_an_alarm() {
    let world = World::new();
    world.good_days(1..2);

    world.ranges_unreachable();
    world.good_days(2..3);

    world.set(64..65, Behavior::Trace);
    world.serve_ranges(&[RANGES, "104.16.64.0/24"]);
    let alarms = world.run(3).unwrap();
    assert_eq!(alarms, ["the public ranges changed: added 104.16.64.0/24, removed nothing"]);
    assert_eq!(
        fs::read_to_string(world.data().join("ranges.txt")).unwrap(),
        "104.16.0.0/18\n104.16.64.0/24\n"
    );
    assert_eq!(world.probes("raw/2026-12-03.tsv")[&64], 4);
    assert!(world.published().contains(&64));

    // The ranges shrink: what left them leaves the table and is no longer probed.
    world.serve_ranges(&["104.16.0.0/19", "104.16.32.0/21", "104.16.40.0/21", "104.16.48.0/20"]);
    let alarms = world.run(4).unwrap();
    assert_eq!(
        alarms,
        ["the public ranges changed: added 104.16.0.0/19, 104.16.32.0/21, 104.16.40.0/21, 104.16.48.0/20, \
          removed 104.16.0.0/18, 104.16.64.0/24"]
    );
    assert!(!world.published().contains(&64));
    assert!(!world.probes("raw/2026-12-04.tsv").contains_key(&64));
    world.good_days(5..6);
    world.assert_no_domain();
}

#[test]
fn stale_groups_stay_in_use_with_an_alarm_when_no_rib_can_be_had() {
    let world = World::new();
    let mut config = world.config(9);
    config.now = "2026-12-09T03:00:00Z".parse().unwrap();
    let alarms = cloudflare_edge_ip::run(&config).unwrap();
    assert_eq!(alarms.len(), 1, "{alarms:?}");
    assert!(alarms[0].starts_with("no new RIB snapshot, the groups of 2026-12-01T08:00:00Z stay in use: "));
    assert_eq!(world.table().entries[0].group.to_string(), "104.16.0.0/21");
    assert_eq!(fs::read_to_string(world.data().join("groups.tsv")).unwrap(), GROUPS);

    // Without any groups there is nothing to publish with.
    fs::remove_file(world.data().join("groups.tsv")).unwrap();
    assert!(
        cloudflare_edge_ip::run(&config)
            .unwrap_err()
            .to_string()
            .contains("no RIB snapshot and no saved groups")
    );
    world.assert_no_domain();
}

/// Writes a RIB snapshot in which each of `peers` announces the prefixes listed for it.
fn write_rib(path: &Path, peers: &[(u32, &[&str])]) {
    let mut encoder = MrtRibEncoder::new();
    for &(asn, prefixes) in peers {
        for prefix in prefixes {
            let elem = BgpElem {
                timestamp: 1_765_238_400.0,
                peer_ip: std::net::Ipv4Addr::from(0x0a00_0000 + asn).into(),
                peer_asn: asn.into(),
                prefix: prefix.parse().unwrap(),
                ..BgpElem::default()
            };
            encoder.process_elem(&elem).unwrap();
        }
    }
    let mut writer = oneio::get_writer(path.to_str().unwrap()).unwrap();
    writer.write_all(&encoder.export_bytes().unwrap()).unwrap();
}

#[test]
fn due_groups_are_rebuilt_from_the_first_collector_that_has_a_rib() {
    let world = World::new();
    world.good_days(1..2);
    assert_eq!(world.table().entries[0].group.to_string(), "104.16.0.0/21");

    // A week later only the second collector has a snapshot.
    let mut config = world.config(9);
    config.now = "2026-12-09T03:00:00Z".parse().unwrap();
    let snapshot = "2026-12-09T00:00:00Z".parse().unwrap();
    let everywhere: &[&str] = &["104.16.0.0/18", "104.16.0.0/20", "8.8.8.0/24"];
    write_rib(
        &world.cached(&fetch::rib_url(&world.closed, "decix.fra", snapshot)),
        // 104.16.0.0/22 reaches a single peer and must not split 104.16.0.0/20.
        &[(64496, everywhere), (64497, everywhere), (64498, &["104.16.0.0/22"])],
    );
    assert_eq!(cloudflare_edge_ip::run(&config).unwrap(), Vec::<String>::new());

    assert_eq!(
        fs::read_to_string(world.data().join("groups.tsv")).unwrap(),
        "# snapshot\t2026-12-09T00:00:00Z\n# collector\tdecix.fra\nprefix\tpeers\n\
         104.16.0.0/18\t2\n104.16.0.0/20\t2\n"
    );
    let table = world.table();
    assert_eq!(table.entries[0].group.to_string(), "104.16.0.0/20");
    assert_eq!(table.entries[16].group.to_string(), "104.16.0.0/18");
    world.assert_no_domain();
}
