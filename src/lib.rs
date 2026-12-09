//! A daily table of the Cloudflare IPv4 /24s that serve a zone, grouped by BGP prefix.
//!
//! Every /24 of Cloudflare's public ranges is probed with a domain of the zone (the probe
//! domain, 拨测域名): a /24 is usable when its addresses answer for that domain. The pipeline is
//! `ranges → domain check → groups → plan → probe → guard → data directory`.
//!
//! Next to it, and independent of it, [`egress()`] lists the /24s that each data center connects
//! out from. It probes nothing and needs no domain: `ranges → geolocation feed → data centers →
//! checks → data directory`.
//!
//! Only [`fetch`] and [`probe`] touch the network, and only [`store`] writes the data directory.

pub mod colos;
pub mod egress;
pub mod fetch;
pub mod groups;
pub mod guard;
pub mod params;
pub mod plan;
pub mod probe;
pub mod ranges;
pub mod record;
pub mod rib;
pub mod secret;
pub mod store;
pub mod table;

use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use jiff::Timestamp;
use jiff::civil::Date;
use rustls::ClientConfig;
use tracing::{info, warn};

use crate::colos::Colos;
use crate::egress::{Aliases, Egress};
use crate::fetch::Fetcher;
use crate::groups::Groups;
use crate::guard::{Day, Decision};
use crate::params::{
    COLLECTORS, COLOS_URL, CONCURRENCY, DOMAIN_CHECK_DELAY, EgressLimits, GEO_URL, Limits, PROBE_DEADLINE,
    RANGES_URL, RETRY_DELAY, ROUTEVIEWS_ARCHIVE, SNAPSHOT_FALLBACKS, SNAPSHOT_INTERVAL, STEP_TIMEOUT,
};
use crate::probe::{Dial, Prober};
use crate::ranges::Ranges;
use crate::record::Record;
use crate::secret::{BoceDomain, Redactor};
use crate::store::Store;
use crate::table::Table;

pub struct Config {
    /// The data directory, see [`store`].
    pub data: PathBuf,
    /// Receives the day's record whatever the checks say, for troubleshooting.
    pub report: PathBuf,
    pub domain: BoceDomain,
    pub now: Timestamp,
    /// The day the record is filed under.
    pub today: Date,
    pub limits: Limits,
    pub net: Net,
    /// Fixes the choice of addresses, for tests.
    pub seed: Option<u64>,
}

/// How the network is reached. Everything but [`Net::public`] is for tests.
pub struct Net {
    pub ranges_url: String,
    pub archive: String,
    pub fetcher: Fetcher,
    pub retry_delay: Duration,
    pub tls: Arc<ClientConfig>,
    pub dial: Dial,
    /// Replaces the resolution of the probe domain.
    pub domain_addrs: Option<Vec<SocketAddr>>,
    pub domain_check_delay: Duration,
    pub step_timeout: Duration,
    pub concurrency: usize,
}

impl Net {
    pub fn public(fetcher: Fetcher) -> Result<Self> {
        Ok(Self {
            ranges_url: RANGES_URL.to_owned(),
            archive: ROUTEVIEWS_ARCHIVE.to_owned(),
            fetcher,
            retry_delay: RETRY_DELAY,
            tls: probe::tls_config(probe::public_roots())?,
            dial: probe::dial_direct(),
            domain_addrs: None,
            domain_check_delay: DOMAIN_CHECK_DELAY,
            step_timeout: STEP_TIMEOUT,
            concurrency: CONCURRENCY,
        })
    }
}

/// Runs one day. `Err` means that the day is void: nothing was published, and at most the public
/// ranges and the groups were refreshed. `Ok` carries the alarms, the problems that someone
/// should look at although the run went on: whatever the data directory holds afterwards is
/// meant to be committed either way.
pub fn run(config: &Config) -> Result<Vec<String>> {
    let store = Store::new(&config.data, config.domain.redactor());
    let report = Store::new(&config.report, config.domain.redactor());
    let mut alarms = Vec::new();

    // Before probing: the ranges are known and the probe domain itself works.
    let ranges = load_ranges(config, &store, &mut alarms)?;
    let slash24s = ranges.slash24s();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let net = &config.net;
    let prober =
        Arc::new(Prober::new(&config.domain, Arc::clone(&net.tls), Arc::clone(&net.dial), net.step_timeout)?);
    runtime
        .block_on(prober.check_domain(net.domain_addrs.as_deref(), net.domain_check_delay))
        .map_err(|why| anyhow!("the probe domain does not serve its trace page ({why}): not probing"))?;
    let groups = load_groups(config, &store, &ranges, &mut alarms)?;

    let today = config.today;
    let mut history = store.records(store::RAW)?;
    let mut pending = store.records(store::PENDING)?;
    // A second run on the same day replaces the first.
    history.retain(|record| record.date != today);
    pending.retain(|record| record.date != today);
    if let Some(newer) = history.iter().chain(&pending).find(|record| record.date > today) {
        bail!("the record of {} is newer than today, {today}", newer.date);
    }
    let previous =
        store.read(store::TABLE)?.map(|json| Table::parse(&json)).transpose().context(store::TABLE)?;

    let mut rng = config.seed.map_or_else(fastrand::Rng::new, fastrand::Rng::with_seed);
    let planned = plan::plan(&slash24s, &history, today, &mut rng);
    info!(slash24s = slash24s.len(), addresses = planned.len(), "probing");
    let started = Instant::now();
    let outcome = runtime.block_on(Arc::clone(&prober).probe_all(
        planned.clone(),
        net.concurrency,
        PROBE_DEADLINE,
        &mut rng,
    ));
    let record = Record::new(today, outcome.rows);
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    for row in record.rows() {
        *answers.entry(row.verdict.label()).or_default() += 1;
    }
    info!(secs = started.elapsed().as_secs(), ?answers, "probed");
    if !outcome.failures.is_empty() {
        warn!(failures = ?outcome.failures, "some addresses could not be probed");
    }
    report.write(&record.file_name(), &record.render())?;

    let day = Day {
        limits: config.limits,
        slash24s: &slash24s,
        groups: &groups,
        planned: planned.len(),
        record,
        history,
        pending,
        previous,
    };
    match guard::decide(day) {
        Decision::Publish { table, history } => publish(&store, &table, &history)?,
        Decision::Release { table, history, problems } => {
            publish(&store, &table, &history)?;
            alarms.extend(problems);
        }
        Decision::Hold { pending, problems } => {
            store.set_records(store::PENDING, &pending)?;
            alarms.extend(problems);
        }
        Decision::Void { problems } => {
            alarms.extend(problems);
            bail!("not publishing:\n- {}", alarms.join("\n- "));
        }
    }
    Ok(alarms)
}

fn publish(store: &Store, table: &Table, history: &[Record]) -> Result<()> {
    store.write(store::TABLE, &table.render())?;
    store.set_records(store::RAW, history)?;
    store.set_records(store::PENDING, &[])?;
    info!(usable = table.entries.len(), probe_date = %table.probe_date, "published");
    Ok(())
}

/// Cloudflare's public ranges, or the ones saved by an earlier run when they cannot be fetched.
/// A change is used at once, and raises an alarm.
fn load_ranges(config: &Config, store: &Store, alarms: &mut Vec<String>) -> Result<Ranges> {
    let net = &config.net;
    let (ranges, saved) = current_ranges(&net.fetcher, net.retry_delay, &net.ranges_url, store)?;
    if let Some(saved) = saved.as_ref().filter(|saved| **saved != ranges) {
        let only_in = |a: &Ranges, b: &Ranges| {
            let nets: Vec<String> =
                a.nets().iter().filter(|net| !b.nets().contains(net)).map(ToString::to_string).collect();
            if nets.is_empty() { "nothing".to_owned() } else { nets.join(", ") }
        };
        alarms.push(format!(
            "the public ranges changed: added {}, removed {}",
            only_in(&ranges, saved),
            only_in(saved, &ranges)
        ));
    }
    if saved.as_ref() != Some(&ranges) {
        store.write(store::RANGES, &ranges.render())?;
    }
    Ok(ranges)
}

/// The public ranges to use now, fetched or else saved, and the saved ones. Saves nothing.
fn current_ranges(
    fetcher: &Fetcher,
    retry_delay: Duration,
    url: &str,
    store: &Store,
) -> Result<(Ranges, Option<Ranges>)> {
    let saved =
        store.read(store::RANGES)?.map(|text| Ranges::parse(&text)).transpose().context(store::RANGES)?;
    let fresh = fetch::retry(retry_delay, url, || {
        let mut json = String::new();
        fetcher.open(url)?.read_to_string(&mut json)?;
        Ranges::from_api(&json)
    });
    match (fresh, saved) {
        (Ok(fresh), saved) => Ok((fresh, saved)),
        (Err(e), Some(saved)) => {
            warn!("the public ranges could not be fetched, using the saved ones: {e:#}");
            Ok((saved.clone(), Some(saved)))
        }
        (Err(e), None) => Err(e.context("the public ranges could not be fetched and none are saved")),
    }
}

/// The saved groups, rebuilt from a new RIB snapshot when they are due. When no snapshot can be
/// had, the saved groups stay in use however old, with an alarm: stale groups do little harm,
/// not publishing does more.
fn load_groups(config: &Config, store: &Store, ranges: &Ranges, alarms: &mut Vec<String>) -> Result<Groups> {
    let saved =
        store.read(store::GROUPS)?.map(|text| Groups::parse(&text)).transpose().context(store::GROUPS)?;
    if let Some(groups) = saved.as_ref().filter(|groups| !groups.is_stale(config.now)) {
        return Ok(groups.clone());
    }
    match (fetch_groups(&config.net, config.now, ranges), saved) {
        (Ok(groups), _) => {
            store.write(store::GROUPS, &groups.render())?;
            Ok(groups)
        }
        (Err(e), Some(saved)) => {
            alarms.push(format!("no new RIB snapshot, the groups of {} stay in use: {e:#}", saved.snapshot));
            Ok(saved)
        }
        (Err(e), None) => Err(e.context("no RIB snapshot and no saved groups")),
    }
}

/// Groups from the newest RIB snapshot of the first collector that has one.
pub fn fetch_groups(net: &Net, now: Timestamp, ranges: &Ranges) -> Result<Groups> {
    let latest = fetch::latest_snapshot(now)?;
    let mut failure = anyhow!("no collector");
    for collector in COLLECTORS {
        let mut at = latest;
        for _ in 0..=SNAPSHOT_FALLBACKS {
            let url = fetch::rib_url(&net.archive, collector, at);
            let started = Instant::now();
            let parsed = fetch::retry(net.retry_delay, &url, || {
                let groups = Groups::new(at, collector, &rib::observe(net.fetcher.open(&url)?, ranges)?);
                ensure!(!groups.is_empty(), "the snapshot announces nothing inside the public ranges");
                Ok(groups)
            });
            match parsed {
                Ok(groups) => {
                    let secs = started.elapsed().as_secs();
                    info!(collector, snapshot = %at, prefixes = groups.len(), secs, "RIB parsed");
                    return Ok(groups);
                }
                Err(e) if fetch::is_not_found(&e) => {
                    warn!(collector, snapshot = %at, "no RIB, trying the one before");
                    at -= SNAPSHOT_INTERVAL;
                    failure = e;
                }
                Err(e) => {
                    warn!(collector, snapshot = %at, "giving up on the collector: {e:#}");
                    failure = e;
                    break;
                }
            }
        }
    }
    Err(failure)
}

/// What a run of [`egress()`] works with.
pub struct EgressConfig {
    /// The data directory, see [`store`].
    pub data: PathBuf,
    /// Receives the summary of the run, and the list when it is not published.
    pub report: PathBuf,
    /// The day the list is dated.
    pub today: Date,
    pub limits: EgressLimits,
    /// A person has seen that the list differs a lot from the previous one and wants it published.
    pub accept_change: bool,
    pub ranges_url: String,
    pub geo_url: String,
    pub colos_url: String,
    pub fetcher: Fetcher,
    pub retry_delay: Duration,
}

impl EgressConfig {
    /// For the real sources.
    pub fn public(data: PathBuf, report: PathBuf, today: Date, fetcher: Fetcher) -> Self {
        Self {
            data,
            report,
            today,
            limits: EgressLimits::default(),
            accept_change: false,
            ranges_url: RANGES_URL.to_owned(),
            geo_url: GEO_URL.to_owned(),
            colos_url: COLOS_URL.to_owned(),
            fetcher,
            retry_delay: RETRY_DELAY,
        }
    }
}

/// The name of the run's summary in the report directory.
pub const EGRESS_SUMMARY: &str = "egress.md";

/// Makes the day's egress list and publishes it if it passes its checks. `Err` means that it
/// was not published: the previous list stays. Either way the report directory gets a summary,
/// and the data directory at most a newer copy of the data centers.
pub fn egress(config: &EgressConfig) -> Result<()> {
    let report = Store::new(&config.report, Redactor::default());
    let mut summary = String::new();
    let outcome = make_egress(config, &report, &mut summary);
    if let Err(e) = &outcome {
        if summary.is_empty() {
            summary = format!("## Egress list of {}\n", config.today);
        }
        summary = format!("{summary}\n**Not published**, the previous list stays: {e:#}\n");
    }
    report.write(EGRESS_SUMMARY, &summary)?;
    outcome
}

fn make_egress(config: &EgressConfig, report: &Store, summary: &mut String) -> Result<()> {
    let store = Store::new(&config.data, Redactor::default());
    let mut notes = Vec::new();

    // The same ranges as the table's. Saving them and telling that they changed is the table's
    // business: doing it here would hide the change from its next run.
    let (ranges, _) = current_ranges(&config.fetcher, config.retry_delay, &config.ranges_url, &store)?;
    let colos = load_colos(config, &store, &mut notes)?;
    let aliases = store
        .read(store::ALIASES)?
        .map_or_else(|| Ok(Aliases::default()), |tsv| Aliases::parse(&tsv).context(store::ALIASES))?;
    let previous =
        store.read(store::EGRESS)?.map(|json| Egress::parse(&json)).transpose().context(store::EGRESS)?;
    if let Some(previous) = previous.as_ref().filter(|previous| previous.date > config.today) {
        bail!("the list of {} is newer than today, {}", previous.date, config.today);
    }
    let feed = fetch::retry(config.retry_delay, &config.geo_url, || config.fetcher.text(&config.geo_url))
        .context("the geolocation feed could not be fetched")?;

    let directory = colos.directory();
    if !directory.unknown_countries().is_empty() {
        let names: Vec<&str> = directory.unknown_countries().iter().map(String::as_str).collect();
        notes.push(format!("countries of the status page without a code here: {}", names.join(", ")));
    }
    let built = egress::build(config.today, &feed, &ranges, &directory, &aliases);
    if config.accept_change {
        notes.push("a change from the previous list was accepted by hand".to_owned());
    }
    *summary = egress::summary(&built, &notes);
    for city in &built.unmatched {
        warn!(country = %city.country, city = %city.city, slash24s = city.slash24s, "no data center for the city");
    }

    let problems = egress::check(&built, previous.as_ref(), &config.limits, config.accept_change);
    if !problems.is_empty() {
        report.write(store::EGRESS, &built.egress.render())?;
        bail!("the egress list fails its checks:\n- {}", problems.join("\n- "));
    }
    store.write(store::EGRESS, &built.egress.render())?;
    info!(
        colos = built.egress.colos.len(),
        slash24s = built.egress.slash24s(),
        cities = built.cities,
        unmatched = built.unmatched.len(),
        date = %built.egress.date,
        "egress list published"
    );
    Ok(())
}

/// The data centers of the status page, or the copy saved by an earlier run when the page
/// cannot be fetched.
fn load_colos(config: &EgressConfig, store: &Store, notes: &mut Vec<String>) -> Result<Colos> {
    let saved = match store.read(store::COLOS)?.map(|json| Colos::parse(&json)) {
        Some(Err(e)) => {
            warn!("the saved data centers cannot be read: {e:#}");
            None
        }
        Some(Ok(saved)) => Some(saved),
        None => None,
    };
    let url = &config.colos_url;
    let fetched = fetch::retry(config.retry_delay, url, || Colos::from_status(&config.fetcher.text(url)?));
    match (fetched, saved) {
        (Ok(fresh), saved) => {
            if saved.as_ref() != Some(&fresh) {
                store.write(store::COLOS, &fresh.render()?)?;
            }
            Ok(fresh)
        }
        (Err(e), Some(saved)) => {
            warn!("the status page could not be fetched, using the saved data centers: {e:#}");
            notes.push("the status page could not be fetched, the saved data centers were used".to_owned());
            Ok(saved)
        }
        (Err(e), None) => {
            Err(e.context("the status page could not be fetched and no data centers are saved"))
        }
    }
}
