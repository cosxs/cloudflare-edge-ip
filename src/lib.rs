//! A daily table of the Cloudflare IPv4 /24s that serve a zone, grouped by BGP prefix.
//!
//! Every /24 of Cloudflare's public ranges is probed with a domain of the zone (the probe
//! domain, 拨测域名): a /24 is usable when its addresses answer for that domain. The pipeline is
//! `ranges → domain check → groups → plan → probe → guard → data directory`. Only [`fetch`] and
//! [`probe`] touch the network, and only [`store`] writes the data directory.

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

use crate::fetch::Fetcher;
use crate::groups::Groups;
use crate::guard::{Day, Decision};
use crate::params::{
    COLLECTORS, CONCURRENCY, DOMAIN_CHECK_DELAY, Limits, PROBE_DEADLINE, RANGES_URL, RETRY_DELAY,
    ROUTEVIEWS_ARCHIVE, SNAPSHOT_FALLBACKS, SNAPSHOT_INTERVAL, STEP_TIMEOUT,
};
use crate::probe::{Dial, Prober};
use crate::ranges::Ranges;
use crate::record::Record;
use crate::secret::BoceDomain;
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
    let saved =
        store.read(store::RANGES)?.map(|text| Ranges::parse(&text)).transpose().context(store::RANGES)?;
    let fetched = fetch::retry(net.retry_delay, &net.ranges_url, || {
        let mut json = String::new();
        net.fetcher.open(&net.ranges_url)?.read_to_string(&mut json)?;
        Ranges::from_api(&json)
    });
    match (fetched, saved) {
        (Ok(fresh), saved) => {
            if let Some(saved) = saved.as_ref().filter(|saved| **saved != fresh) {
                let only_in = |a: &Ranges, b: &Ranges| {
                    let nets: Vec<String> = a
                        .nets()
                        .iter()
                        .filter(|net| !b.nets().contains(net))
                        .map(ToString::to_string)
                        .collect();
                    if nets.is_empty() { "nothing".to_owned() } else { nets.join(", ") }
                };
                alarms.push(format!(
                    "the public ranges changed: added {}, removed {}",
                    only_in(&fresh, saved),
                    only_in(saved, &fresh)
                ));
            }
            if saved.as_ref() != Some(&fresh) {
                store.write(store::RANGES, &fresh.render())?;
            }
            Ok(fresh)
        }
        (Err(e), Some(saved)) => {
            warn!("the public ranges could not be fetched, using the saved ones: {e:#}");
            Ok(saved)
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
