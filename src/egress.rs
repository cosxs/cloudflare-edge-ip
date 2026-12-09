//! The egress list, `egress.json`: for every data center, the /24s it connects out from.
//!
//! Cloudflare's geolocation feed places prefixes in cities; the ones inside the public ranges
//! are egress addresses. The status page names the data center of each city (see `colos`).
//! Nothing here is probed.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use anyhow::{Result, bail, ensure};
use ipnet::Ipv4Net;
use jiff::civil::Date;
use serde::Deserialize;

use crate::colos::{Directory, Found, fold};
use crate::params::{EgressLimits, KNOWN_EGRESS};
use crate::ranges::{Ranges, Slash24};

pub const VERSION: u32 = 1;

/// The first line of the alias table.
const ALIAS_HEADER: &str = "country\tcity\tcolo";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Egress {
    pub date: Date,
    /// By data center code; the /24s in address order.
    pub colos: BTreeMap<String, Vec<Slash24>>,
}

impl Egress {
    pub fn slash24s(&self) -> usize {
        self.colos.values().map(Vec::len).sum()
    }

    pub fn colo_of(&self, slash24: Slash24) -> Option<&str> {
        self.colos
            .iter()
            .find(|(_, slash24s)| slash24s.binary_search(&slash24).is_ok())
            .map(|(colo, _)| colo.as_str())
    }

    /// One data center per line, so that a day's diff shows exactly the ones that changed.
    pub fn render(&self) -> String {
        let mut out =
            format!("{{\n  \"version\": {VERSION},\n  \"date\": \"{}\",\n  \"colos\": [", self.date);
        for (index, (colo, slash24s)) in self.colos.iter().enumerate() {
            let comma = if index == 0 { "" } else { "," };
            let prefixes: Vec<String> = slash24s.iter().map(|slash24| format!("\"{slash24}\"")).collect();
            // Writing to a String cannot fail.
            let _ = write!(
                out,
                "{comma}\n    {{ \"colo\": \"{colo}\", \"prefixes\": [{}] }}",
                prefixes.join(", ")
            );
        }
        out.push_str(if self.colos.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
        out
    }

    pub fn parse(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct File {
            version: u32,
            date: Date,
            colos: Vec<Line>,
        }
        #[derive(Deserialize)]
        struct Line {
            colo: String,
            prefixes: Vec<String>,
        }
        let file: File = serde_json::from_str(json)?;
        ensure!(file.version == VERSION, "version {} is not {VERSION}", file.version);
        let mut colos = BTreeMap::new();
        for Line { colo, prefixes } in file.colos {
            ensure!(is_code(&colo), "not a data center code: {colo:?}");
            let mut slash24s =
                prefixes.iter().map(|prefix| prefix.parse()).collect::<Result<Vec<Slash24>>>()?;
            slash24s.sort_unstable();
            slash24s.dedup();
            ensure!(colos.insert(colo.clone(), slash24s).is_none(), "{colo} is listed twice");
        }
        Ok(Self { date: file.date, colos })
    }
}

fn is_code(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// The hand-kept alias table: the data center of a city that the status page does not settle,
/// because it spells the city differently, does not list it, or lists several for it.
#[derive(Debug, Default)]
pub struct Aliases(HashMap<(String, String), String>);

impl Aliases {
    /// From `colo-aliases.tsv`: a header, then `country`, `city` as the geolocation feed writes
    /// it, and the data center code, separated by tabs. Lines starting with `#` are comments.
    pub fn parse(tsv: &str) -> Result<Self> {
        let mut lines =
            tsv.lines().enumerate().filter(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'));
        let header = lines.next().map(|(_, line)| line.trim_end());
        ensure!(header == Some(ALIAS_HEADER), "the first line is not {ALIAS_HEADER:?}");
        let mut aliases = HashMap::new();
        for (index, line) in lines {
            let number = index + 1;
            let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
            let &[country, city, colo] = fields.as_slice() else {
                bail!("line {number}: not three tab-separated fields");
            };
            ensure!(
                country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_alphabetic()),
                "line {number}: not a two-letter country code: {country:?}"
            );
            ensure!(!city.is_empty(), "line {number}: no city");
            ensure!(is_code(colo), "line {number}: not a data center code: {colo:?}");
            let key = (country.to_ascii_uppercase(), fold(city));
            if let Some(other) = aliases.insert(key, colo.to_owned()) {
                ensure!(other == colo, "line {number}: {country} {city} is already {other}");
            }
        }
        Ok(Self(aliases))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn find(&self, country: &str, city: &str) -> Option<&str> {
        self.0.get(&(country.to_owned(), fold(city))).map(String::as_str)
    }
}

/// A city of the feed that got no data center, and is therefore not in the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unmatched {
    pub country: String,
    pub city: String,
    pub slash24s: usize,
    /// The data centers the status page has for it, when it has several.
    pub candidates: Vec<String>,
}

/// A candidate list and what was left out of it.
#[derive(Debug)]
pub struct Built {
    pub egress: Egress,
    /// The cities of the feed that hold a /24 of the public ranges.
    pub cities: usize,
    /// Sorted by country and city.
    pub unmatched: Vec<Unmatched>,
    /// Aliases that name a data center the status page does not list. They are used all the same.
    pub unlisted: Vec<String>,
    /// IPv4 lines of the feed that could not be read.
    pub malformed: usize,
}

struct Line {
    net: Ipv4Net,
    country: String,
    city: String,
}

/// Makes the list of `date` from the geolocation feed. Only IPv4 prefixes inside `ranges` count;
/// the ones shorter than a /24 are split and the longer ones dropped. Where the feed places a
/// /24 twice, the more specific prefix decides, as in any geolocation feed.
pub fn build(date: Date, feed: &str, ranges: &Ranges, directory: &Directory, aliases: &Aliases) -> Built {
    let mut lines = Vec::new();
    let mut malformed = 0;
    for line in feed.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let fields = fields(line);
        if fields.first().is_some_and(|prefix| prefix.contains(':')) {
            continue;
        }
        let (Some(Ok(net)), Some(country), Some(city)) =
            (fields.first().map(|prefix| prefix.trim().parse::<Ipv4Net>()), fields.get(1), fields.get(3))
        else {
            malformed += 1;
            continue;
        };
        let net = net.trunc();
        if net.prefix_len() <= 24 && ranges.contain(&net) {
            lines.push(Line {
                net,
                country: country.trim().to_ascii_uppercase(),
                city: city.trim().to_owned(),
            });
        }
    }

    // Shorter prefixes first: a longer one then takes its /24 away from them.
    lines.sort_by_key(|line| line.net.prefix_len());
    let mut owners: BTreeMap<Slash24, usize> = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        for subnet in line.net.subnets(24).into_iter().flatten() {
            match owners.entry(Slash24::of(subnet.addr())) {
                Entry::Vacant(vacant) => {
                    vacant.insert(index);
                }
                Entry::Occupied(mut owner)
                    if lines[*owner.get()].net.prefix_len() < line.net.prefix_len() =>
                {
                    owner.insert(index);
                }
                Entry::Occupied(_) => {}
            }
        }
    }

    // A city is a country and a name, compared the way the directory compares them.
    let mut cities: BTreeMap<(&str, String), (&Line, Vec<Slash24>)> = BTreeMap::new();
    for (slash24, index) in owners {
        let line = &lines[index];
        cities.entry((&line.country, fold(&line.city))).or_insert((line, Vec::new())).1.push(slash24);
    }

    let mut colos: BTreeMap<String, Vec<Slash24>> = BTreeMap::new();
    let mut unmatched = Vec::new();
    let mut unlisted = Vec::new();
    for (line, slash24s) in cities.values() {
        let mut candidates = Vec::new();
        let colo = match aliases.find(&line.country, &line.city) {
            Some(colo) => {
                if !directory.lists(colo) {
                    unlisted.push(format!("{} {} → {colo}", line.country, line.city));
                }
                Some(colo)
            }
            None => match directory.find(&line.country, &line.city) {
                Found::One(colo) => Some(colo),
                Found::Many(colos) => {
                    candidates = colos.into_iter().map(str::to_owned).collect();
                    None
                }
                Found::None => None,
            },
        };
        match colo {
            Some(colo) => colos.entry(colo.to_owned()).or_default().extend(slash24s),
            None => unmatched.push(Unmatched {
                country: line.country.clone(),
                city: line.city.clone(),
                slash24s: slash24s.len(),
                candidates,
            }),
        }
    }
    for slash24s in colos.values_mut() {
        slash24s.sort_unstable();
    }
    Built { egress: Egress { date, colos }, cities: cities.len(), unmatched, unlisted, malformed }
}

/// The fields of a CSV line; a field in double quotes may hold commas.
fn fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let Some(field) = fields.last_mut() else { break };
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' if quoted || field.is_empty() => quoted = !quoted,
            ',' if !quoted => fields.push(String::new()),
            c => field.push(c),
        }
    }
    fields
}

/// What keeps `built` from being published; nothing when it may be. `previous` is the list in
/// place. With `accept_change`, a list that differs a lot from it is let through: that is how a
/// person confirms a real change. The other checks always hold.
pub fn check(
    built: &Built,
    previous: Option<&Egress>,
    limits: &EgressLimits,
    accept_change: bool,
) -> Vec<String> {
    let egress = &built.egress;
    let (colos, slash24s) = (egress.colos.len(), egress.slash24s());
    let mut problems = Vec::new();
    if colos < limits.min_colos {
        problems.push(format!("{colos} data centers, fewer than {}", limits.min_colos));
    }
    if slash24s < limits.min_slash24s {
        problems.push(format!("{slash24s} /24s, fewer than {}", limits.min_slash24s));
    }
    let unmatched = built.unmatched.len();
    if unmatched * 100 > built.cities * limits.max_unmatched {
        problems.push(format!(
            "{unmatched} of {} cities have no data center, more than {}%",
            built.cities, limits.max_unmatched
        ));
    }
    for (prefix, colo) in KNOWN_EGRESS {
        let found = prefix.parse().ok().and_then(|slash24| egress.colo_of(slash24));
        if found != Some(colo) {
            problems.push(format!(
                "{prefix} is known to be {colo}, the list has it {}",
                found.unwrap_or("nowhere")
            ));
        }
    }
    if let Some(previous) = previous.filter(|_| !accept_change) {
        let (before_colos, before_slash24s) = (previous.colos.len(), previous.slash24s());
        if before_colos.saturating_sub(colos) * 100 > before_colos * limits.max_colo_drop {
            problems.push(format!(
                "{colos} data centers, down more than {}% from {before_colos}",
                limits.max_colo_drop
            ));
        }
        if before_slash24s.abs_diff(slash24s) * 100 > before_slash24s * limits.max_slash24_change {
            problems.push(format!(
                "{slash24s} /24s, more than {}% away from {before_slash24s}",
                limits.max_slash24_change
            ));
        }
    }
    problems
}

/// What a person should read after a run, in Markdown: the cities left out, to complete the
/// alias table with, and `notes` on anything else that went differently.
pub fn summary(built: &Built, notes: &[String]) -> String {
    let egress = &built.egress;
    let mut out = format!(
        "## Egress list of {}\n\n{} data centers, {} /24s, from {} cities.\n",
        egress.date,
        egress.colos.len(),
        egress.slash24s(),
        built.cities
    );
    // Writing to a String cannot fail.
    for note in notes {
        let _ = write!(out, "\n- {}", plain(note));
    }
    if !notes.is_empty() {
        out.push('\n');
    }
    if built.malformed > 0 {
        let _ = write!(out, "\n{} IPv4 lines of the geolocation feed could not be read.\n", built.malformed);
    }
    if !built.unlisted.is_empty() {
        out.push_str("\nAliases to a data center that the status page does not list:\n\n");
        for alias in &built.unlisted {
            let _ = writeln!(out, "- {}", plain(alias));
        }
    }
    if built.unmatched.is_empty() {
        out.push_str("\nEvery city has a data center.\n");
    } else {
        let _ = write!(
            out,
            "\n{} cities have no data center and are left out. Add them to `data/colo-aliases.tsv` once their \
             code is known:\n\n| country | city | /24s | listed for it |\n| --- | --- | --- | --- |\n",
            built.unmatched.len()
        );
        for Unmatched { country, city, slash24s, candidates } in &built.unmatched {
            let _ = writeln!(
                out,
                "| {} | {} | {slash24s} | {} |",
                plain(country),
                plain(city),
                candidates.join(", ")
            );
        }
    }
    out
}

/// Text from outside, made safe to put in a Markdown table.
fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() || "|`<>[]\\".contains(c) { '?' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::colos::tests::colos;

    /// The feed's lines for the /24s of `KNOWN_EGRESS`, as they were on 2026-12-09, among lines
    /// that must not count.
    const FEED: &str = "\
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
2400:cb00:11::/48,SG,,Singapore,
8.8.8.0/24,SG,,Singapore,
104.22.0.7/32,SG,,Singapore,
";

    const STATUS: [&str; 7] = [
        "Singapore, Singapore - (SIN)",
        "Tokyo, Japan - (NRT)",
        "Los Angeles, United States - (LAX)",
        "Frankfurt, Germany - (FRA)",
        "Amsterdam, Netherlands - (AMS)",
        "Hong Kong - (HKG)",
        "Osaka, Japan - (KIX)",
    ];

    fn ranges() -> Ranges {
        Ranges::parse("104.16.0.0/13\n162.158.0.0/15\n172.64.0.0/13\n").unwrap()
    }

    fn date() -> Date {
        "2026-12-09".parse().unwrap()
    }

    fn built(feed: &str, status: &[&str], aliases: &str) -> Built {
        let aliases = Aliases::parse(&format!("{ALIAS_HEADER}\n{aliases}")).unwrap();
        build(date(), feed, &ranges(), &colos(status).directory(), &aliases)
    }

    fn listed(built: &Built) -> Vec<String> {
        built
            .egress
            .colos
            .iter()
            .map(|(colo, slash24s)| {
                let slash24s: Vec<String> = slash24s.iter().map(|s| s.network().to_string()).collect();
                format!("{colo} {}", slash24s.join(" "))
            })
            .collect()
    }

    /// The confirmed /24s and, next to them, `colos` data centers with `each` /24s each.
    fn sized(colos: u8, each: u8) -> Built {
        let colos = (0..colos)
            .map(|n| {
                let code = format!("Z{}{}", char::from(b'A' + n / 26), char::from(b'A' + n % 26));
                (code, (0..each).map(|m| Slash24::of([10, n, m, 0].into())).collect())
            })
            .chain(known().egress.colos)
            .collect();
        Built {
            egress: Egress { date: date(), colos },
            cities: 100,
            unmatched: vec![],
            unlisted: vec![],
            malformed: 0,
        }
    }

    fn known() -> Built {
        built(FEED, &STATUS, "")
    }

    const NONE: EgressLimits = EgressLimits {
        min_colos: 0,
        min_slash24s: 0,
        max_unmatched: 100,
        max_colo_drop: 100,
        max_slash24_change: 1000,
    };

    #[test]
    fn the_confirmed_egress_prefixes_land_in_their_data_centers() {
        let built = known();
        assert_eq!(
            listed(&built),
            [
                "AMS 104.23.166.0",
                "FRA 162.158.110.0",
                "HKG 162.158.193.0 162.159.98.0",
                "LAX 104.22.193.0",
                "NRT 162.159.108.0 172.70.49.0",
                "SIN 162.158.108.0 172.70.142.0 172.70.188.0",
            ]
        );
        for (prefix, colo) in KNOWN_EGRESS {
            assert_eq!(built.egress.colo_of(prefix.parse().unwrap()), Some(colo), "{prefix}");
        }
        assert_eq!((built.cities, built.unmatched.len(), built.malformed), (6, 0, 0));
        assert_eq!(check(&built, None, &NONE, false), [] as [String; 0]);
    }

    #[test]
    fn only_ipv4_prefixes_inside_the_public_ranges_count() {
        let feed = "\
# a comment
104.22.1.0/24,US,US-GA,Los Angeles,
104.22.1.128/25,JP,,Tokyo,
104.22.2.9/32,JP,,Tokyo,
8.8.8.0/24,JP,,Tokyo,
100.0.0.0/8,JP,,Tokyo,
2606:4700::/32,JP,,Tokyo,

not a prefix,JP,,Tokyo,
104.22.3.0/24,JP
";
        let built = built(feed, &STATUS, "");
        assert_eq!(listed(&built), ["LAX 104.22.1.0"]);
        assert_eq!((built.cities, built.malformed), (1, 2));
    }

    #[test]
    fn short_prefixes_are_split_and_the_more_specific_one_decides() {
        let feed = "\
172.68.252.0/24,JP,,Osaka,
172.68.248.0/21,HK,,Hong Kong,
172.68.250.0/23,JP,,Tokyo,
172.68.251.0/24,XX,,Nowhere,
172.68.248.0/21,SG,,Singapore,
172.68.252.0/24,SG,,Singapore,
";
        let built = built(feed, &STATUS, "");
        assert_eq!(
            listed(&built),
            [
                "HKG 172.68.248.0 172.68.249.0 172.68.253.0 172.68.254.0 172.68.255.0",
                "KIX 172.68.252.0",
                "NRT 172.68.250.0",
            ]
        );
        // The /24 of a city without a data center does not fall back to the wider prefix.
        assert_eq!(
            built.unmatched,
            [Unmatched { country: "XX".into(), city: "Nowhere".into(), slash24s: 1, candidates: vec![] }]
        );
        assert_eq!(built.cities, 4);
    }

    #[test]
    fn a_city_is_matched_whatever_its_accents_case_and_spaces() {
        let feed = "\
104.22.1.0/24,TR,,Istanbul,
104.22.2.0/24,TR,,İstanbul,
104.22.3.0/24,XK,,Prishtine ,
104.22.4.0/24,mk,,SKOPJE,
104.22.5.0/24,BR,,\"São José dos Campos\",
104.22.6.0/24,MO,,Macau,
";
        let status = [
            "Istanbul, Turkey - (IST)",
            "Prishtine , Kosovo - (PRN)",
            "Skopje, Macedonia - (SKP)",
            "Sao Jose Dos Campos, Brazil - (SJK)",
            "Macau - (MFM)",
        ];
        let built = built(feed, &status, "");
        assert_eq!(
            listed(&built),
            [
                "IST 104.22.1.0 104.22.2.0",
                "MFM 104.22.6.0",
                "PRN 104.22.3.0",
                "SJK 104.22.5.0",
                "SKP 104.22.4.0"
            ]
        );
        // The two spellings of Istanbul are one city.
        assert_eq!((built.cities, built.unmatched.len()), (5, 0));
    }

    #[test]
    fn the_alias_table_settles_what_the_status_page_does_not() {
        let feed = "\
104.22.1.0/24,US,,Springfield,
104.22.2.0/24,US,,McAllen,
104.22.3.0/24,DE,,Frankfurt,
104.22.4.0/24,CL,,Concepción,
104.22.5.0/24,BH,,Al Nuwaidrat,
";
        let status = [
            "Springfield, United States - (SGF)",
            "Springfield, United States - (SPI)",
            "Frankfurt, Germany - (FRA)",
            "Dusseldorf, Germany - (DUS)",
        ];
        let without = built(feed, &status, "");
        assert_eq!(listed(&without), ["FRA 104.22.3.0"]);
        let left_out: Vec<String> = without
            .unmatched
            .iter()
            .map(|city| format!("{} {} {} {:?}", city.country, city.city, city.slash24s, city.candidates))
            .collect();
        assert_eq!(
            left_out,
            [
                "BH Al Nuwaidrat 1 []",
                "CL Concepción 1 []",
                "US McAllen 1 []",
                "US Springfield 1 [\"SGF\", \"SPI\"]"
            ]
        );
        assert_eq!(without.cities, 5);

        // An alias wins over the status page, and may name a data center that it does not list.
        let aliases = "US\tSpringfield\tSPI\n# from a CF-Ray\nus\tMCALLEN\tMFE\nDE\tFrankfurt\tDUS\nCL\tConcepcion\tCCP\n";
        let with = built(feed, &status, aliases);
        assert_eq!(listed(&with), ["CCP 104.22.4.0", "DUS 104.22.3.0", "MFE 104.22.2.0", "SPI 104.22.1.0"]);
        assert_eq!(with.unmatched.len(), 1);
        assert_eq!(with.unlisted, ["CL Concepción → CCP", "US McAllen → MFE"]);
    }

    #[test]
    fn a_broken_alias_table_is_refused() {
        let error = |tsv: &str| Aliases::parse(tsv).unwrap_err().to_string();
        assert_eq!(Aliases::parse("# note\ncountry\tcity\tcolo\n\n").unwrap().len(), 0);
        assert!(Aliases::parse("country\tcity\tcolo").unwrap().is_empty());
        assert_eq!(error(""), "the first line is not \"country\\tcity\\tcolo\"");
        assert_eq!(error("HK\tHong Kong\tHKG\n"), "the first line is not \"country\\tcity\\tcolo\"");
        assert_eq!(
            error("country\tcity\tcolo\nHK Hong Kong HKG\n"),
            "line 2: not three tab-separated fields"
        );
        assert_eq!(
            error("country\tcity\tcolo\nHKG\tHong Kong\tHKG\n"),
            "line 2: not a two-letter country code: \"HKG\""
        );
        assert_eq!(
            error("country\tcity\tcolo\nHK\tHong Kong\thkg\n"),
            "line 2: not a data center code: \"hkg\""
        );
        assert_eq!(error("country\tcity\tcolo\nHK\t\tHKG\n"), "line 2: no city");
        assert_eq!(
            error("country\tcity\tcolo\nTR\tIstanbul\tIST\n\nTR\tİstanbul\tSAW\n"),
            "line 4: TR İstanbul is already IST"
        );
        assert_eq!(
            Aliases::parse("country\tcity\tcolo\nTR\tIstanbul\tIST\nTR\tİstanbul\tIST\n").unwrap().len(),
            1
        );
    }

    #[test]
    fn the_shipped_alias_table_is_valid() {
        Aliases::parse(include_str!("../data/colo-aliases.tsv")).unwrap();
    }

    #[test]
    fn csv_fields() {
        assert_eq!(
            fields("1.0.0.0/24,US,US-DC,\"Washington, D.C.\","),
            ["1.0.0.0/24", "US", "US-DC", "Washington, D.C.", ""]
        );
        assert_eq!(fields("a,\"say \"\"hi\"\"\",“Jaipur”"), ["a", "say \"hi\"", "“Jaipur”"]);
        assert_eq!(fields(""), [""]);
    }

    #[test]
    fn the_file_is_sorted_and_reads_back() {
        let feed = "\
172.70.188.0/24,SG,,Singapore,
108.162.226.0/24,SG,,Singapore,
162.158.108.0/24,SG,,Singapore,
162.158.110.0/24,DE,,Frankfurt,
";
        let ranges = Ranges::parse("108.162.192.0/18\n162.158.0.0/15\n172.64.0.0/13\n").unwrap();
        let aliases = Aliases::default();
        let egress = build(date(), feed, &ranges, &colos(&STATUS).directory(), &aliases).egress;
        let json = egress.render();
        assert_eq!(
            json,
            r#"{
  "version": 1,
  "date": "2026-12-09",
  "colos": [
    { "colo": "FRA", "prefixes": ["162.158.110.0/24"] },
    { "colo": "SIN", "prefixes": ["108.162.226.0/24", "162.158.108.0/24", "172.70.188.0/24"] }
  ]
}
"#
        );
        assert_eq!(Egress::parse(&json).unwrap(), egress);
        assert_eq!(egress.slash24s(), 4);

        let empty = Egress { date: date(), colos: BTreeMap::new() };
        assert_eq!(Egress::parse(&empty.render()).unwrap(), empty);
        let error = |json: &str| Egress::parse(json).unwrap_err().to_string();
        assert_eq!(error(&json.replace("\"version\": 1", "\"version\": 2")), "version 2 is not 1");
        assert_eq!(error(&json.replace("\"SIN\"", "\"FRA\"")), "FRA is listed twice");
        assert_eq!(error(&json.replace("\"SIN\"", "\"Singapore\"")), "not a data center code: \"Singapore\"");
        assert!(error(&json.replace("162.158.110.0/24", "162.158.110.0/23")).contains("not a /24"));
    }

    #[test]
    fn a_small_list_is_not_published() {
        let limits = EgressLimits { min_colos: 200, min_slash24s: 1000, ..NONE };
        assert_eq!(check(&sized(194, 6), None, &limits, false), [] as [String; 0]);
        assert_eq!(check(&sized(193, 6), None, &limits, true), ["199 data centers, fewer than 200"]);
        assert_eq!(check(&sized(200, 4), None, &limits, true), ["810 /24s, fewer than 1000"]);
        assert_eq!(check(&known(), None, &EgressLimits::default(), true).len(), 2);
    }

    #[test]
    fn too_many_cities_without_a_data_center_stop_the_list() {
        let limits = EgressLimits { max_unmatched: 10, ..NONE };
        let mut built = sized(10, 1);
        let city =
            Unmatched { country: "XX".into(), city: "Nowhere".into(), slash24s: 1, candidates: vec![] };
        built.unmatched = vec![city; 10];
        assert_eq!(check(&built, None, &limits, false), [] as [String; 0]);
        built.unmatched.push(built.unmatched[0].clone());
        assert_eq!(
            check(&built, None, &limits, true),
            ["11 of 100 cities have no data center, more than 10%"]
        );
    }

    #[test]
    fn a_confirmed_prefix_that_moved_or_went_stops_the_list() {
        let feed = FEED.replace("162.158.110.0/24,DE,,Frankfurt,", "162.158.110.0/24,NL,,Amsterdam,");
        let feed = feed.replace("162.159.98.0/24,HK,,Hong Kong,\n", "");
        assert_eq!(
            check(&built(&feed, &STATUS, ""), None, &NONE, true),
            [
                "162.158.110.0/24 is known to be FRA, the list has it AMS",
                "162.159.98.0/24 is known to be HKG, the list has it nowhere"
            ]
        );
    }

    #[test]
    fn a_list_far_from_the_previous_one_waits_for_a_person() {
        let limits = EgressLimits { max_colo_drop: 10, max_slash24_change: 20, ..NONE };
        let previous = sized(94, 10).egress;
        assert_eq!((previous.colos.len(), previous.slash24s()), (100, 950));
        // Up to 10% fewer data centers and 20% fewer or more /24s pass.
        for (colos, each) in [(94, 10), (84, 10), (150, 7), (84, 9)] {
            assert_eq!(
                check(&sized(colos, each), Some(&previous), &limits, false),
                [] as [String; 0],
                "{colos} {each}"
            );
        }
        assert_eq!(
            check(&sized(83, 11), Some(&previous), &limits, false),
            ["89 data centers, down more than 10% from 100"]
        );
        assert_eq!(
            check(&sized(94, 7), Some(&previous), &limits, false),
            ["668 /24s, more than 20% away from 950"]
        );
        assert_eq!(
            check(&sized(94, 13), Some(&previous), &limits, false),
            ["1232 /24s, more than 20% away from 950"]
        );
        assert_eq!(
            check(&sized(60, 5), Some(&previous), &limits, false),
            ["66 data centers, down more than 10% from 100", "310 /24s, more than 20% away from 950"]
        );
        // A person's confirmation lets the change through, and nothing else.
        assert_eq!(check(&sized(60, 5), Some(&previous), &limits, true), [] as [String; 0]);
        let floor = EgressLimits { min_colos: 70, ..limits };
        assert_eq!(check(&sized(60, 5), Some(&previous), &floor, true), ["66 data centers, fewer than 70"]);
        // The first list has nothing to be compared with.
        assert_eq!(check(&sized(60, 5), None, &limits, false), [] as [String; 0]);
    }

    #[test]
    fn the_summary_lists_the_cities_left_out() {
        let feed =
            format!("{FEED}104.22.2.0/24,US,,McAllen,\n104.22.3.0/24,US,,Spring|field`,\nbroken,US,,X,\n");
        let status =
            [&STATUS[..], &["Spring|field`, United States - (SGF)", "Spring|field`, United States - (SPI)"]]
                .concat();
        let built = built(&feed, &status, "HK\tHong Kong\tHKX\n");
        let text = summary(&built, &["the status page could not be fetched".to_owned()]);
        assert_eq!(
            text,
            "## Egress list of 2026-12-09\n\n\
             6 data centers, 10 /24s, from 8 cities.\n\n\
             - the status page could not be fetched\n\n\
             1 IPv4 lines of the geolocation feed could not be read.\n\n\
             Aliases to a data center that the status page does not list:\n\n\
             - HK Hong Kong → HKX\n\n\
             2 cities have no data center and are left out. Add them to `data/colo-aliases.tsv` once their code \
             is known:\n\n\
             | country | city | /24s | listed for it |\n| --- | --- | --- | --- |\n\
             | US | McAllen | 1 |  |\n| US | Spring?field? | 1 | SGF, SPI |\n"
        );
        assert!(summary(&known(), &[]).ends_with("from 6 cities.\n\nEvery city has a data center.\n"));
    }
}
