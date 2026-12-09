//! Runs one day and leaves the result in `data/` (to be committed) and `report/` (the day's
//! record, kept as a CI artifact). Exits with a failure when the day was not published or when
//! something needs a look; `data/` is to be committed either way.
//!
//! With the argument `egress`, makes the day's egress list instead: `data/egress.json`, and a
//! summary in `report/egress.md`. Exits with a failure when the list was not published. This
//! mode does not read the probe domain.
//!
//! Environment variables:
//! - `CF_BOCE_DOMAIN`: the probe domain (拨测域名), a host name in the zone to test. Required
//!   for the table, and never printed;
//! - `EDGE_IP_DATE=2026-12-09` files the record or dates the list under that day instead of
//!   today (UTC);
//! - `EDGE_IP_CACHE=.cache` keeps downloads on disk between runs, for development;
//! - `EDGE_IP_EGRESS_ACCEPT=true` publishes an egress list although it differs a lot from the
//!   previous one, once a person has looked at the change.

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use cloudflare_edge_ip::fetch::Fetcher;
use cloudflare_edge_ip::params::Limits;
use cloudflare_edge_ip::secret::{self, BoceDomain, RedactingWriter, Redactor};
use cloudflare_edge_ip::{Config, EgressConfig, Net};
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use tracing::error;
use tracing_subscriber::EnvFilter;

const DATA: &str = "data";
const REPORT: &str = "report";

fn main() -> ExitCode {
    secret::install_panic_hook();
    match env::args().nth(1).as_deref() {
        None => table(),
        Some("egress") => egress(),
        Some(_) => {
            eprintln!("usage: cloudflare-edge-ip [egress]");
            ExitCode::FAILURE
        }
    }
}

/// Every log line passes the redactor, whatever a dependency decides to log.
fn log_through(redactor: Redactor) {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_ansi(false)
        .with_writer(move || RedactingWriter::new(redactor.clone(), io::stderr()))
        .init();
}

fn table() -> ExitCode {
    let domain = BoceDomain::from_env();
    log_through(domain.as_ref().map(BoceDomain::redactor).unwrap_or_default());
    match domain.and_then(config).and_then(|config| cloudflare_edge_ip::run(&config)) {
        Ok(alarms) if alarms.is_empty() => ExitCode::SUCCESS,
        Ok(alarms) => {
            error!("the run finished, but needs a look:\n- {}", alarms.join("\n- "));
            ExitCode::FAILURE
        }
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn egress() -> ExitCode {
    log_through(Redactor::default());
    match egress_config().and_then(|config| cloudflare_edge_ip::egress(&config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn today(now: Timestamp) -> Result<Date> {
    match env::var("EDGE_IP_DATE") {
        Ok(date) => date.parse().context("EDGE_IP_DATE"),
        Err(_) => Ok(now.to_zoned(TimeZone::UTC).date()),
    }
}

fn fetcher() -> Fetcher {
    Fetcher::new(env::var_os("EDGE_IP_CACHE").map(PathBuf::from))
}

fn config(domain: BoceDomain) -> Result<Config> {
    let now = Timestamp::now();
    Ok(Config {
        data: PathBuf::from(DATA),
        report: PathBuf::from(REPORT),
        domain,
        now,
        today: today(now)?,
        limits: Limits::default(),
        net: Net::public(fetcher())?,
        seed: None,
    })
}

fn egress_config() -> Result<EgressConfig> {
    let accept_change = match env::var("EDGE_IP_EGRESS_ACCEPT").as_deref() {
        Ok("true") => true,
        Ok("false" | "") | Err(_) => false,
        Ok(_) => bail!("EDGE_IP_EGRESS_ACCEPT is neither true nor false"),
    };
    let today = today(Timestamp::now())?;
    Ok(EgressConfig {
        accept_change,
        ..EgressConfig::public(PathBuf::from(DATA), PathBuf::from(REPORT), today, fetcher())
    })
}
