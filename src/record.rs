//! A day's raw record: what every probed address answered.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, bail, ensure};
use jiff::civil::Date;

use crate::params::MIN_USABLE_PROBES;
use crate::ranges::Slash24;

/// The data centre that answered, as named in the trace page. It tells where the prober was, not
/// where anyone else would land, so it stays in the raw record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Colo(String);

impl Colo {
    /// Only what a data centre code looks like is kept: the page it comes from also holds the
    /// probe domain.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        ((1..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| Self(value.to_ascii_uppercase()))
    }
}

/// Why an address is not usable. Kept for troubleshooting only: the state of a /24 does not
/// depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// Cloudflare error 1034: this address does not serve the zone.
    E1034,
    Timeout,
    Refused,
    Reset,
    /// The TLS handshake failed, for example on a certificate for another name.
    Tls,
    /// Any other HTTP status, or a 200 that is not the trace page.
    Http(u16),
    /// Whatever else the remote side did, such as an unreachable network or an answer that is
    /// not HTTP.
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Usable(Option<Colo>),
    Unusable(Reason),
}

impl Verdict {
    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Usable(_))
    }

    /// The word in the record's `result` column.
    pub fn label(&self) -> String {
        match self {
            Self::Usable(_) => "ok".to_owned(),
            Self::Unusable(reason) => reason.to_string(),
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::E1034 => f.write_str("1034"),
            Self::Timeout => f.write_str("timeout"),
            Self::Refused => f.write_str("refused"),
            Self::Reset => f.write_str("reset"),
            Self::Tls => f.write_str("tls"),
            Self::Http(status) => write!(f, "http_{status}"),
            Self::Error => f.write_str("error"),
        }
    }
}

impl FromStr for Reason {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "1034" => Self::E1034,
            "timeout" => Self::Timeout,
            "refused" => Self::Refused,
            "reset" => Self::Reset,
            "tls" => Self::Tls,
            "error" => Self::Error,
            _ => match s.strip_prefix("http_").map(str::parse) {
                Some(Ok(status)) => Self::Http(status),
                _ => bail!("unknown result {s:?}"),
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub ip: Ipv4Addr,
    pub verdict: Verdict,
}

/// One day's rows, in address order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub date: Date,
    rows: Vec<Row>,
}

const HEADER: &str = "prefix\tip\tresult\tcolo";

impl Record {
    pub fn new(date: Date, mut rows: Vec<Row>) -> Self {
        rows.sort_unstable_by_key(|row| row.ip);
        Self { date, rows }
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The file name inside `raw/` or `pending/`.
    pub fn file_name(&self) -> String {
        format!("{}.tsv", self.date)
    }

    /// The day's result for each /24 that was probed: a /24 probed at one address goes by that
    /// address, any other needs `MIN_USABLE_PROBES` usable addresses.
    pub fn results(&self) -> BTreeMap<Slash24, bool> {
        self.tally()
            .into_iter()
            .map(|(slash24, (usable, probed))| {
                (slash24, if probed == 1 { usable == 1 } else { usable >= MIN_USABLE_PROBES })
            })
            .collect()
    }

    /// For each /24, how many addresses were usable and how many were probed.
    pub fn tally(&self) -> BTreeMap<Slash24, (usize, usize)> {
        let mut tally: BTreeMap<Slash24, (usize, usize)> = BTreeMap::new();
        for row in &self.rows {
            let (usable, probed) = tally.entry(Slash24::of(row.ip)).or_default();
            *usable += usize::from(row.verdict.is_usable());
            *probed += 1;
        }
        tally
    }

    pub fn render(&self) -> String {
        let mut out = format!("{HEADER}\n");
        for Row { ip, verdict } in &self.rows {
            let colo = match verdict {
                Verdict::Usable(Some(colo)) => colo.0.as_str(),
                _ => "-",
            };
            // Writing to a String cannot fail.
            let _ = writeln!(out, "{}\t{ip}\t{}\t{colo}", Slash24::of(*ip), verdict.label());
        }
        out
    }

    pub fn parse(date: Date, text: &str) -> Result<Self> {
        let mut lines = text.lines();
        ensure!(lines.next() == Some(HEADER), "the first line is not {HEADER:?}");
        let rows = lines
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                let &[prefix, ip, result, colo] = fields.as_slice() else { bail!("not 4 fields") };
                let ip: Ipv4Addr = ip.parse()?;
                ensure!(prefix.parse::<Slash24>()? == Slash24::of(ip), "{ip} is not in {prefix}");
                let verdict = match result {
                    "ok" => Verdict::Usable(Colo::parse(colo)),
                    reason => Verdict::Unusable(reason.parse()?),
                };
                Ok(Row { ip, verdict })
            })
            .enumerate()
            .map(|(index, row)| row.with_context(|| format!("line {}", index + 2)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::new(date, rows))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn date(s: &str) -> Date {
        s.parse().unwrap()
    }

    /// A record from lines like `104.16.0 ok ok ok 1034`: a /24 and the result of each of its
    /// probed addresses, which are numbered `.10`, `.80`, `.150`, `.220`.
    pub(crate) fn record(day: &str, lines: &[&str]) -> Record {
        let rows = lines
            .iter()
            .flat_map(|line| {
                let mut words = line.split_whitespace();
                let slash24: Slash24 = format!("{}.0/24", words.next().unwrap()).parse().unwrap();
                words.zip([10, 80, 150, 220]).map(move |(word, host)| Row {
                    ip: slash24.host(host),
                    verdict: match word {
                        "ok" => Verdict::Usable(Colo::parse("LAX")),
                        reason => Verdict::Unusable(reason.parse().unwrap()),
                    },
                })
            })
            .collect();
        Record::new(date(day), rows)
    }

    #[test]
    fn three_of_four_addresses_make_the_day() {
        let record = record(
            "2026-12-09",
            &[
                "104.16.0 ok ok ok ok",
                "104.16.1 ok timeout ok ok",
                "104.16.2 ok ok 1034 1034",
                "104.16.3 timeout timeout timeout timeout",
                // Probed at one address.
                "104.16.4 ok",
                "104.16.5 reset",
            ],
        );
        let results: Vec<bool> = record.results().into_values().collect();
        assert_eq!(results, [true, true, false, false, true, false]);
        assert_eq!(record.tally()[&"104.16.2.0/24".parse().unwrap()], (2, 4));
    }

    #[test]
    fn file_round_trip() {
        let record = record("2026-12-09", &["104.16.1 ok http_403", "104.16.0 1034 tls refused error"]);
        let text = record.render();
        assert_eq!(
            text,
            "prefix\tip\tresult\tcolo\n\
             104.16.0.0/24\t104.16.0.10\t1034\t-\n\
             104.16.0.0/24\t104.16.0.80\ttls\t-\n\
             104.16.0.0/24\t104.16.0.150\trefused\t-\n\
             104.16.0.0/24\t104.16.0.220\terror\t-\n\
             104.16.1.0/24\t104.16.1.10\tok\tLAX\n\
             104.16.1.0/24\t104.16.1.80\thttp_403\t-\n"
        );
        assert_eq!(Record::parse(record.date, &text).unwrap(), record);
        assert_eq!(record.file_name(), "2026-12-09.tsv");
        for broken in [
            "",
            "prefix\tip\tresult\tcolo\n104.16.0.0/24\t104.16.9.10\tok\tLAX\n",
            "prefix\tip\tresult\tcolo\n104.16.0.0/24\t104.16.0.10\tmaybe\t-\n",
            "prefix\tip\tresult\tcolo\n104.16.0.0/24\t104.16.0.10\tok\n",
        ] {
            assert!(Record::parse(record.date, broken).is_err(), "{broken:?}");
        }
    }

    #[test]
    fn a_colo_is_a_short_code_and_nothing_else() {
        assert_eq!(Colo::parse(" lax\r"), Colo::parse("LAX"));
        assert_eq!(Colo::parse("LAX").unwrap().0, "LAX");
        for odd in ["", "-", "a.example", "LAX h=x", "TOOLONGCODE"] {
            assert_eq!(Colo::parse(odd), None, "{odd:?}");
        }
    }
}
