//! Whole runs of the egress list against local copies of its three sources: what ends up in the
//! data directory, and what stays when something goes wrong.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use cloudflare_edge_ip::egress::Egress;
use cloudflare_edge_ip::fetch::Fetcher;
use cloudflare_edge_ip::params::{EgressLimits, KNOWN_EGRESS, USER_AGENT};
use cloudflare_edge_ip::{EGRESS_SUMMARY, EgressConfig};
use tempfile::TempDir;

const RANGES: &str = "/client/v4/ips";
const FEED: &str = "/local-ip-ranges.csv";
const STATUS: &str = "/api/v2/components.json";

/// The feed's lines for the confirmed egress /24s, and two cities that the status page does not
/// settle.
const LINES: &str = "\
162.158.108.0/24,SG,,Singapore,
172.70.188.0/24,SG,,Singapore,
172.70.142.0/24,SG,,Singapore,
162.159.108.0/24,JP,,Tokyo,
172.70.49.0/24,JP,,Tokyo,
104.22.193.0/24,US,US-CA,Los Angeles,
162.158.110.0/24,DE,,Frankfurt,
104.23.166.0/24,NL,,Amsterdam,
162.158.193.0/24,HK,,Hong Kong,
162.159.98.0/24,HK,,Hong Kong,
104.22.2.0/24,US,US-TX,McAllen,
2400:cb00:11::/48,SG,,Singapore,
";

const COLOS: [&str; 6] = [
    "Singapore, Singapore - (SIN)",
    "Tokyo, Japan - (NRT)",
    "Los Angeles, United States - (LAX)",
    "Frankfurt, Germany - (FRA)",
    "Amsterdam, Netherlands - (AMS)",
    "Hong Kong - (HKG)",
];

/// A status page with `extra` data centers after the ones above and enough others to pass for
/// a real one.
fn status(extra: &[&str]) -> String {
    let filler = (0..200_u8).map(|n| {
        let code: String = [n / 26, n % 26].iter().map(|&letter| char::from(b'A' + letter)).collect();
        format!("Filler {code}, Germany - (Q{code})")
    });
    let components: Vec<String> = ["Dashboard", "Europe", "Data Loss Prevention (DLP)"]
        .into_iter()
        .map(str::to_owned)
        .chain(COLOS.iter().chain(extra).map(|name| (*name).to_owned()))
        .chain(filler)
        .map(|name| format!(r#"{{"id":"x","name":"{name}","status":"operational","group":false}}"#))
        .collect();
    format!(r#"{{"page":{{"id":"p"}},"components":[{}]}}"#, components.join(","))
}

fn ranges_answer(nets: &[&str]) -> String {
    let nets: Vec<String> = nets.iter().map(|net| format!("\"{net}\"")).collect();
    format!(
        r#"{{"result":{{"ipv4_cidrs":[{}],"ipv6_cidrs":["2400:cb00::/32"],"etag":"x"}},"success":true,"errors":[],"messages":[]}}"#,
        nets.join(",")
    )
}

const NETS: [&str; 3] = ["104.16.0.0/13", "162.158.0.0/15", "172.64.0.0/13"];

/// A local web server for the three sources. A path without a body answers 503.
struct Site {
    addr: SocketAddr,
    bodies: Arc<Mutex<HashMap<&'static str, String>>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Site {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let site =
            Self { addr: listener.local_addr().unwrap(), bodies: Arc::default(), requests: Arc::default() };
        site.set(RANGES, &ranges_answer(&NETS));
        site.set(FEED, LINES);
        site.set(STATUS, &status(&[]));
        let (bodies, requests) = (Arc::clone(&site.bodies), Arc::clone(&site.requests));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut reader = BufReader::new(stream.unwrap());
                let mut request = String::new();
                while reader.read_line(&mut request).unwrap() > 2 {}
                let path = request.split_whitespace().nth(1).unwrap_or_default().to_owned();
                requests.lock().unwrap().push(request);
                let response = match bodies.lock().unwrap().get(path.as_str()) {
                    Some(body) => {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    None => {
                        "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .into()
                    }
                };
                let _ = reader.get_mut().write_all(response.as_bytes());
            }
        });
        site
    }

    fn set(&self, path: &'static str, body: &str) {
        self.bodies.lock().unwrap().insert(path, body.to_owned());
    }

    fn down(&self, path: &'static str) {
        self.bodies.lock().unwrap().remove(path);
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// The requests for `path`, headers included, in lower case.
    fn requests(&self, path: &str) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests.iter().filter(|r| r.starts_with(&format!("GET {path} "))).map(|r| r.to_lowercase()).collect()
    }
}

struct World {
    site: Site,
    dir: TempDir,
}

impl World {
    fn new() -> Self {
        Self { site: Site::start(), dir: TempDir::new().unwrap() }
    }

    fn config(&self, day: u8) -> EgressConfig {
        EgressConfig {
            data: self.dir.path().join("data"),
            report: self.dir.path().join("report"),
            today: format!("2026-12-{day:02}").parse().unwrap(),
            // One city of seven is left out by the feed above.
            limits: EgressLimits {
                min_colos: 6,
                min_slash24s: 10,
                max_unmatched: 20,
                ..EgressLimits::default()
            },
            accept_change: false,
            ranges_url: self.site.url(RANGES),
            geo_url: self.site.url(FEED),
            colos_url: self.site.url(STATUS),
            fetcher: Fetcher::default(),
            retry_delay: Duration::ZERO,
        }
    }

    fn run(&self, day: u8) -> Result<(), String> {
        cloudflare_edge_ip::egress(&self.config(day)).map_err(|e| format!("{e:#}"))
    }

    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.path().join(name)).ok()
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn list(&self) -> Egress {
        Egress::parse(&self.read("data/egress.json").expect("no egress.json")).unwrap()
    }

    fn summary(&self) -> String {
        self.read(&format!("report/{EGRESS_SUMMARY}")).expect("no summary")
    }
}

fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn the_first_run_publishes_the_list() {
    let world = World::new();
    world.run(9).unwrap();

    let list = world.list();
    assert_eq!(list.date.to_string(), "2026-12-09");
    assert_eq!(list.colos.keys().collect::<Vec<_>>(), ["AMS", "FRA", "HKG", "LAX", "NRT", "SIN"]);
    assert_eq!(list.slash24s(), 10);
    for (prefix, colo) in KNOWN_EGRESS {
        assert_eq!(list.colo_of(prefix.parse().unwrap()), Some(colo), "{prefix}");
    }
    // The file has only codes and /24s.
    let json = world.read("data/egress.json").unwrap();
    assert!(
        json.contains(
            "    { \"colo\": \"HKG\", \"prefixes\": [\"162.158.193.0/24\", \"162.159.98.0/24\"] },\n"
        )
    );
    assert!(!json.contains("Hong Kong") && !json.contains("McAllen"), "{json}");

    // A copy of the data centers is kept for the day the status page is away; the ranges are
    // the table's to save.
    assert_eq!(files(&world.dir.path().join("data")), ["colos.json", "egress.json"]);
    assert!(
        world
            .read("data/colos.json")
            .unwrap()
            .contains("{\"iata\":\"HKG\",\"city\":\"Hong Kong\",\"country\":\"\"}")
    );
    assert_eq!(files(&world.dir.path().join("report")), [EGRESS_SUMMARY]);
    let summary = world.summary();
    assert!(
        summary.starts_with("## Egress list of 2026-12-09\n\n6 data centers, 10 /24s, from 7 cities.\n"),
        "{summary}"
    );
    assert!(summary.contains("1 cities have no data center"), "{summary}");
    assert!(summary.contains("| US | McAllen | 1 |  |"), "{summary}");
    assert!(!summary.contains("Not published"), "{summary}");
}

#[test]
fn the_sources_are_asked_as_a_common_client() {
    let world = World::new();
    world.run(9).unwrap();
    let agent = format!("\r\nuser-agent: {USER_AGENT}\r\n");
    assert!(USER_AGENT.starts_with("curl/"));
    for path in [FEED, STATUS] {
        let requests = world.site.requests(path);
        assert_eq!(requests.len(), 1, "{path}");
        assert!(requests[0].contains(&agent), "{path}: {}", requests[0]);
    }
}

#[test]
fn an_alias_adds_a_city() {
    let world = World::new();
    world.write("data/colo-aliases.tsv", "country\tcity\tcolo\nUS\tMcAllen\tMFE\n");
    world.site.set(STATUS, &status(&["McAllen, United States - (MFE)"]));
    world.run(9).unwrap();
    let list = world.list();
    assert_eq!(list.colo_of("104.22.2.0/24".parse().unwrap()), Some("MFE"));
    assert_eq!((list.colos.len(), list.slash24s()), (7, 11));
    assert!(world.summary().contains("Every city has a data center."));

    // A table that cannot be read stops the list rather than being ignored.
    world.write("data/colo-aliases.tsv", "country\tcity\tcolo\nUS\tMcAllen\n");
    let error = world.run(10).unwrap_err();
    assert_eq!(error, "colo-aliases.tsv: line 2: not three tab-separated fields");
    assert_eq!(world.list(), list);
    assert!(world.summary().contains("**Not published**, the previous list stays: colo-aliases.tsv"));
}

#[test]
fn the_saved_data_centers_stand_in_for_the_status_page() {
    let world = World::new();
    world.site.down(STATUS);
    let error = world.run(9).unwrap_err();
    assert!(
        error.starts_with("the status page could not be fetched and no data centers are saved"),
        "{error}"
    );
    assert_eq!(world.read("data/egress.json"), None);
    assert!(world.summary().contains("**Not published**"));

    world.site.set(STATUS, &status(&[]));
    world.run(9).unwrap();
    let saved = world.read("data/colos.json").unwrap();

    // A page that is down or lists next to nothing is not used, and does not replace the copy.
    for broken in [None, Some(r#"{"components":[{"name":"Frankfurt, Germany - (FRA)"}]}"#)] {
        match broken {
            None => world.site.down(STATUS),
            Some(page) => world.site.set(STATUS, page),
        }
        world.run(10).unwrap();
        assert_eq!(world.list().date.to_string(), "2026-12-10");
        assert_eq!(world.list().colos.len(), 6);
        assert_eq!(world.read("data/colos.json").unwrap(), saved);
        assert!(
            world
                .summary()
                .contains("- the status page could not be fetched, the saved data centers were used")
        );
    }

    // A new data center on the page reaches the copy.
    world.site.set(STATUS, &status(&["McAllen, United States - (MFE)"]));
    world.run(11).unwrap();
    assert!(world.read("data/colos.json").unwrap().contains("\"MFE\""));
    assert_eq!(world.list().colos.len(), 7);
}

#[test]
fn the_saved_ranges_stand_in_for_the_api_and_are_left_alone() {
    let world = World::new();
    world.site.down(RANGES);
    let error = world.run(9).unwrap_err();
    assert!(error.starts_with("the public ranges could not be fetched and none are saved"), "{error}");

    // Saved ranges that leave 104.16.0.0/13 out: its prefixes are no egress then.
    world.write("data/ranges.txt", "162.158.0.0/15\n172.64.0.0/13\n");
    let small = EgressConfig {
        limits: EgressLimits { min_colos: 0, min_slash24s: 0, ..EgressLimits::default() },
        ..world.config(9)
    };
    let error = format!("{:#}", cloudflare_edge_ip::egress(&small).unwrap_err());
    assert!(error.contains("104.22.193.0/24 is known to be LAX, the list has it nowhere"), "{error}");
    assert!(error.contains("104.23.166.0/24 is known to be AMS, the list has it nowhere"), "{error}");

    // With the API back, its ranges are used, but saving them is left to the table's run,
    // which also reports the change.
    world.site.set(RANGES, &ranges_answer(&NETS));
    world.run(9).unwrap();
    assert_eq!(world.list().slash24s(), 10);
    assert_eq!(world.read("data/ranges.txt").unwrap(), "162.158.0.0/15\n172.64.0.0/13\n");
}

#[test]
fn without_the_feed_the_previous_list_stays() {
    let world = World::new();
    world.run(9).unwrap();
    let before = world.read("data/egress.json").unwrap();

    world.site.down(FEED);
    let error = world.run(10).unwrap_err();
    assert!(error.starts_with("the geolocation feed could not be fetched"), "{error}");
    assert_eq!(world.read("data/egress.json").unwrap(), before);
    assert_eq!(world.site.requests(FEED).len(), 4, "one good request and three attempts");
    let summary = world.summary();
    assert!(
        summary.starts_with("## Egress list of 2026-12-10\n\n**Not published**, the previous list stays: "),
        "{summary}"
    );
}

#[test]
fn a_list_that_fails_its_checks_is_kept_out_until_a_person_accepts_it() {
    let world = World::new();
    world.run(9).unwrap();
    let before = world.read("data/egress.json").unwrap();

    // Singapore gains a /20: 26 /24s where there were 10.
    world.site.set(FEED, &format!("{LINES}104.22.16.0/20,SG,,Singapore,\n"));
    let error = world.run(10).unwrap_err();
    assert_eq!(error, "the egress list fails its checks:\n- 26 /24s, more than 20% away from 10");
    assert_eq!(world.read("data/egress.json").unwrap(), before);
    // The list that was held back is in the report, for whoever looks into it.
    assert_eq!(files(&world.dir.path().join("report")), ["egress.json", EGRESS_SUMMARY]);
    let held = Egress::parse(&world.read("report/egress.json").unwrap()).unwrap();
    assert_eq!((held.date.to_string(), held.slash24s()), ("2026-12-10".to_owned(), 26));
    let summary = world.summary();
    assert!(summary.contains("6 data centers, 26 /24s, from 7 cities."), "{summary}");
    assert!(
        summary.contains("**Not published**, the previous list stays: the egress list fails its checks:")
    );

    // The next day is no different: nothing is accepted by itself.
    assert!(world.run(11).is_err());
    assert_eq!(world.read("data/egress.json").unwrap(), before);

    // Accepting lets the change through, but not a list that breaks another check.
    world
        .site
        .set(FEED, &LINES.replace("162.158.110.0/24,DE,,Frankfurt,", "162.158.110.0/24,NL,,Amsterdam,"));
    let accepting = |day| EgressConfig { accept_change: true, ..world.config(day) };
    let error = format!("{:#}", cloudflare_edge_ip::egress(&accepting(11)).unwrap_err());
    assert!(error.contains("162.158.110.0/24 is known to be FRA, the list has it AMS"), "{error}");
    assert_eq!(world.read("data/egress.json").unwrap(), before);

    world.site.set(FEED, &format!("{LINES}104.22.16.0/20,SG,,Singapore,\n"));
    cloudflare_edge_ip::egress(&accepting(11)).unwrap();
    let list = world.list();
    assert_eq!((list.date.to_string(), list.slash24s()), ("2026-12-11".to_owned(), 26));
    assert!(world.summary().contains("- a change from the previous list was accepted by hand"));
    // And the day after compares with the accepted list.
    world.run(12).unwrap();
    assert_eq!(world.list().date.to_string(), "2026-12-12");
}

#[test]
fn a_list_from_the_future_is_not_overwritten() {
    let world = World::new();
    world.run(9).unwrap();
    let error = world.run(8).unwrap_err();
    assert_eq!(error, "the list of 2026-12-09 is newer than today, 2026-12-08");
    assert_eq!(world.list().date.to_string(), "2026-12-09");
}

#[test]
fn the_table_and_its_records_are_not_touched() {
    let world = World::new();
    world.write("data/usable.json", "{ \"kept\": true }\n");
    world.write("data/raw/2026-12-08.tsv", "kept\n");
    world.write("data/ranges.txt", "104.16.0.0/13\n162.158.0.0/15\n172.64.0.0/13\n");
    world.run(9).unwrap();
    world.site.down(FEED);
    world.run(10).unwrap_err();
    assert_eq!(world.read("data/usable.json").unwrap(), "{ \"kept\": true }\n");
    assert_eq!(world.read("data/raw/2026-12-08.tsv").unwrap(), "kept\n");
    assert_eq!(
        files(&world.dir.path().join("data")),
        ["colos.json", "egress.json", "ranges.txt", "raw", "usable.json"]
    );
}

#[test]
fn the_program_takes_no_other_argument() {
    let output = Command::new(env!("CARGO_BIN_EXE_cloudflare-edge-ip")).arg("everything").output().unwrap();
    assert!(!output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stderr), "usage: cloudflare-edge-ip [egress]\n");
}
