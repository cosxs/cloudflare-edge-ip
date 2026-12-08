//! Runs one day and leaves the result in `data/` (to be committed) and `report/` (the day's
//! record, kept as a CI artifact). Exits with a failure when the day was not published or when
//! something needs a look; `data/` is to be committed either way.
//!
//! Environment variables:
//! - `CF_BOCE_DOMAIN`: the probe domain (拨测域名), a host name in the zone to test. Required,
//!   and never printed;
//! - `EDGE_IP_DATE=2026-12-09` files the record under that day instead of today (UTC);
//! - `EDGE_IP_CACHE=.cache` keeps downloads on disk between runs, for development.

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use cloudflare_edge_ip::fetch::Fetcher;
use cloudflare_edge_ip::params::Limits;
use cloudflare_edge_ip::secret::{self, BoceDomain, RedactingWriter};
use cloudflare_edge_ip::{Config, Net};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use tracing::error;
use tracing_subscriber::EnvFilter;

const DATA: &str = "data";
const REPORT: &str = "report";

fn main() -> ExitCode {
    secret::install_panic_hook();
    let domain = BoceDomain::from_env();
    // Every log line passes the redactor, whatever a dependency decides to log.
    let redactor = domain.as_ref().map(BoceDomain::redactor).unwrap_or_default();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_ansi(false)
        .with_writer(move || RedactingWriter::new(redactor.clone(), io::stderr()))
        .init();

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

fn config(domain: BoceDomain) -> Result<Config> {
    let now = Timestamp::now();
    let today = match env::var("EDGE_IP_DATE") {
        Ok(date) => date.parse().context("EDGE_IP_DATE")?,
        Err(_) => now.to_zoned(TimeZone::UTC).date(),
    };
    Ok(Config {
        data: PathBuf::from(DATA),
        report: PathBuf::from(REPORT),
        domain,
        now,
        today,
        limits: Limits::default(),
        net: Net::public(Fetcher::new(env::var_os("EDGE_IP_CACHE").map(PathBuf::from)))?,
        seed: None,
    })
}
