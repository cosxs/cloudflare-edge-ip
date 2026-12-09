//! Downloads of public data: Cloudflare's ranges, RIB snapshots, and the sources of the egress
//! list. The probes are in `probe`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use oneio::{OneIo, OneIoError};
use reqwest::header::HeaderValue;

use crate::params::{DOWNLOAD_ATTEMPTS, MAX_TEXT, SNAPSHOT_DELAY, SNAPSHOT_INTERVAL, USER_AGENT};

/// Opens URLs, decompressing by file extension.
#[derive(Debug, Default)]
pub struct Fetcher {
    cache: Option<PathBuf>,
}

impl Fetcher {
    /// With a cache directory, every file is downloaded once and read locally afterwards.
    pub fn new(cache: Option<PathBuf>) -> Self {
        Self { cache }
    }

    pub fn open(&self, url: &str) -> Result<Box<dyn Read + Send>> {
        let Some(dir) = &self.cache else {
            // Resumes with range requests when a long download drops.
            return Ok(oneio::get_resumable_http_reader(url)?);
        };
        let name = cache_name(url);
        let path = dir.join(&name);
        if !path.exists() {
            fs::create_dir_all(dir)?;
            let partial = dir.join(format!("{name}.part"));
            oneio::download(url, utf8(&partial)?)?;
            fs::rename(&partial, &path)?;
        }
        Ok(oneio::get_reader(utf8(&path)?)?)
    }

    /// The text at `url`, asked for with a common client's `User-Agent`: some of Cloudflare's
    /// hosts turn away requests that do not name a client they know.
    pub fn text(&self, url: &str) -> Result<String> {
        let client = OneIo::builder().user_agent(HeaderValue::from_static(USER_AGENT)).build()?;
        let reader: Box<dyn Read> = match &self.cache {
            None => Box::new(client.get_http_reader_raw(url)?),
            Some(dir) => {
                let path = dir.join(cache_name(url));
                if !path.exists() {
                    fs::create_dir_all(dir)?;
                    let partial = dir.join(format!("{}.part", cache_name(url)));
                    client.download(url, utf8(&partial)?)?;
                    fs::rename(&partial, &path)?;
                }
                Box::new(fs::File::open(&path)?)
            }
        };
        let mut text = String::new();
        let read = reader.take(MAX_TEXT + 1).read_to_string(&mut text)?;
        anyhow::ensure!(read as u64 <= MAX_TEXT, "more than {MAX_TEXT} bytes");
        Ok(text)
    }
}

fn cache_name(url: &str) -> String {
    url.split_once("://").map_or(url, |(_, rest)| rest).replace('/', "_")
}

/// Runs `read` until it succeeds or the file turns out to be missing, at most `DOWNLOAD_ATTEMPTS`
/// times, waiting `delay` times the attempt number in between. `read` must open `url` itself,
/// so that a stream that broke half way is downloaded again from the start.
pub fn retry<T>(delay: Duration, url: &str, mut read: impl FnMut() -> Result<T>) -> Result<T> {
    for attempt in 1.. {
        match read() {
            Err(e) if attempt < DOWNLOAD_ATTEMPTS && !is_not_found(&e) => {
                tracing::warn!(url, attempt, "retrying: {e:#}");
                thread::sleep(delay * attempt);
            }
            result => return result.with_context(|| format!("{url} (attempt {attempt})")),
        }
    }
    unreachable!("the last attempt returns")
}

/// Whether `error` comes from a 404: the archive has not published the file, and asking again
/// will not help.
pub fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let Some(OneIoError::Network(source) | OneIoError::NetworkWithContext { source, .. }) =
            cause.downcast_ref::<OneIoError>()
        else {
            return false;
        };
        source.downcast_ref::<reqwest::Error>().and_then(reqwest::Error::status)
            == Some(reqwest::StatusCode::NOT_FOUND)
    })
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str().with_context(|| format!("non UTF-8 path {}", path.display()))
}

/// The newest snapshot that the archives have had time to publish.
pub fn latest_snapshot(now: Timestamp) -> Result<Timestamp> {
    let ready = (now - SNAPSHOT_DELAY).as_second();
    Ok(Timestamp::from_second(ready - ready.rem_euclid(SNAPSHOT_INTERVAL.as_secs()))?)
}

/// Where a RouteViews collector publishes its RIB snapshot taken at `at`.
pub fn rib_url(archive: &str, collector: &str, at: Timestamp) -> String {
    let (month, stamp) = (at.strftime("%Y.%m"), at.strftime("%Y%m%d.%H%M"));
    format!("{archive}/{collector}/bgpdata/{month}/RIBS/rib.{stamp}.bz2")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::params::{COLLECTORS, ROUTEVIEWS_ARCHIVE};

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn snapshots_follow_the_grid() {
        assert_eq!(latest_snapshot(at("2026-12-08T10:00Z")).unwrap(), at("2026-12-08T08:00Z"));
        assert_eq!(latest_snapshot(at("2026-12-08T09:59Z")).unwrap(), at("2026-12-08T00:00Z"));
    }

    #[test]
    fn retry_until_success_or_the_last_attempt() {
        let mut calls = 0;
        assert_eq!(
            retry(Duration::ZERO, "u", || {
                calls += 1;
                if calls < 2 {
                    anyhow::bail!("drop")
                }
                Ok(calls)
            })
            .unwrap(),
            2
        );
        calls = 0;
        assert!(
            retry::<()>(Duration::ZERO, "u", || {
                calls += 1;
                anyhow::bail!("down")
            })
            .is_err()
        );
        assert_eq!(calls, DOWNLOAD_ATTEMPTS);
    }

    /// Serves one HTTP response with `status` on localhost and returns its URL.
    fn serve_once(status: &'static str) -> String {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/rib.bz2", listener.local_addr().unwrap());
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            let response = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            reader.get_mut().write_all(response.as_bytes()).unwrap();
        });
        url
    }

    #[test]
    fn missing_files_are_told_apart_from_other_failures() {
        let open = |url: String| Fetcher::default().open(&url).map(drop).unwrap_err();
        assert!(is_not_found(&open(serve_once("404 Not Found")).context("collector decix.fra")));
        assert!(!is_not_found(&open(serve_once("503 Service Unavailable"))));
        assert!(!is_not_found(&anyhow::anyhow!("connection reset")));
    }

    #[test]
    fn archive_urls() {
        let snapshot = at("2026-12-08T08:00Z");
        let urls: Vec<String> = COLLECTORS.iter().map(|c| rib_url(ROUTEVIEWS_ARCHIVE, c, snapshot)).collect();
        assert_eq!(
            urls[0],
            "https://archive.routeviews.org/route-views.eqix/bgpdata/2026.12/RIBS/rib.20261208.0800.bz2"
        );
        assert_eq!(
            urls[1],
            "https://archive.routeviews.org/decix.fra/bgpdata/2026.12/RIBS/rib.20261208.0800.bz2"
        );
    }
}
