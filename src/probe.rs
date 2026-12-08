//! Asks addresses for the trace page of the probe domain, over TLS, straight to the address.
//!
//! Nothing here may put the probe domain into an output. Requests, responses and error values all
//! carry it or may quote it, so none of them leaves this module: a probe comes back as a
//! [`Verdict`], a failed domain check as one of a few fixed sentences.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::params::{DOMAIN_CHECK_ATTEMPTS, MAX_RESPONSE, PROBE_PATH, PROBE_PORT, USER_AGENT};
use crate::record::{Colo, Reason, Row, Verdict};
use crate::secret::BoceDomain;

/// Where to connect for an address. Always the address itself outside tests.
pub type Dial = Arc<dyn Fn(Ipv4Addr) -> SocketAddr + Send + Sync>;

pub fn dial_direct() -> Dial {
    Arc::new(|ip| SocketAddr::from((ip, PROBE_PORT)))
}

/// The certificate authorities that browsers trust.
pub fn public_roots() -> RootCertStore {
    webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()
}

/// Certificates are verified: an address that answers with another service's certificate is not
/// usable. Sessions are not resumed, so that every probe is a full handshake of its own.
pub fn tls_config(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

pub struct Prober {
    domain: BoceDomain,
    server_name: ServerName<'static>,
    request: Vec<u8>,
    tls: TlsConnector,
    dial: Dial,
    /// For each step on its own: connecting, the handshake, the HTTP exchange.
    step_timeout: Duration,
}

/// The rows of the addresses that were probed, and why the others could not be.
#[derive(Debug, Default)]
pub struct Probed {
    pub rows: Vec<Row>,
    /// Failures on our side by kind, such as running out of local ports. These addresses have
    /// no row: they count against completeness instead of passing for unusable.
    pub failures: BTreeMap<String, usize>,
}

impl Prober {
    pub fn new(
        domain: &BoceDomain,
        tls: Arc<ClientConfig>,
        dial: Dial,
        step_timeout: Duration,
    ) -> Result<Self> {
        let host = domain.expose();
        // The error would quote the name.
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| anyhow!("the probe domain is not a TLS server name"))?;
        let request = format!(
            "GET {PROBE_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        Ok(Self {
            domain: domain.clone(),
            server_name,
            request: request.into_bytes(),
            tls: TlsConnector::from(tls),
            dial,
            step_timeout,
        })
    }

    /// Probes one address. `Err` is a failure on our side, named by its kind.
    pub async fn probe(&self, ip: Ipv4Addr) -> Result<Verdict, io::ErrorKind> {
        self.probe_at((self.dial)(ip)).await
    }

    async fn probe_at(&self, addr: SocketAddr) -> Result<Verdict, io::ErrorKind> {
        use io::ErrorKind as Kind;
        let unusable = |reason| Ok(Verdict::Unusable(reason));

        let tcp = match timeout(self.step_timeout, TcpStream::connect(addr)).await {
            Err(_) => return unusable(Reason::Timeout),
            Ok(Err(e)) => {
                return match e.kind() {
                    Kind::ConnectionRefused => unusable(Reason::Refused),
                    Kind::ConnectionReset | Kind::ConnectionAborted => unusable(Reason::Reset),
                    Kind::TimedOut => unusable(Reason::Timeout),
                    Kind::HostUnreachable | Kind::NetworkUnreachable => unusable(Reason::Error),
                    kind => Err(kind),
                };
            }
            Ok(Ok(tcp)) => tcp,
        };
        let mut tls = match timeout(self.step_timeout, self.tls.connect(self.server_name.clone(), tcp)).await
        {
            Err(_) => return unusable(Reason::Timeout),
            Ok(Err(e)) => {
                return unusable(match e.kind() {
                    Kind::ConnectionReset | Kind::ConnectionAborted | Kind::BrokenPipe => Reason::Reset,
                    Kind::TimedOut => Reason::Timeout,
                    // A TLS alert, a certificate that does not verify, or the end of the stream.
                    _ => Reason::Tls,
                });
            }
            Ok(Ok(tls)) => tls,
        };
        match timeout(self.step_timeout, exchange(&mut tls, &self.request)).await {
            Err(_) => unusable(Reason::Timeout),
            Ok(Err(e)) => unusable(if e.kind() == Kind::TimedOut { Reason::Timeout } else { Reason::Reset }),
            Ok(Ok(response)) => Ok(judge(&response)),
        }
    }

    /// Probes every address, at most `concurrency` at a time and in a random order, so that the
    /// addresses of one /24 are not all asked in the same instant. Stops at `deadline`.
    pub async fn probe_all(
        self: Arc<Self>,
        mut ips: Vec<Ipv4Addr>,
        concurrency: usize,
        deadline: Duration,
        rng: &mut fastrand::Rng,
    ) -> Probed {
        rng.shuffle(&mut ips);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut tasks = JoinSet::new();
        for ip in ips {
            let (prober, semaphore) = (Arc::clone(&self), Arc::clone(&semaphore));
            tasks.spawn(async move {
                // The semaphore is never closed.
                let _permit = semaphore.acquire_owned().await.map_err(|_| io::ErrorKind::Other)?;
                prober.probe(ip).await.map(|verdict| Row { ip, verdict })
            });
        }
        let mut probed = Probed::default();
        let collect = async {
            while let Some(joined) = tasks.join_next().await {
                match joined {
                    Ok(Ok(row)) => probed.rows.push(row),
                    Ok(Err(kind)) => *probed.failures.entry(format!("{kind:?}")).or_default() += 1,
                    Err(_) => *probed.failures.entry("Panic".to_owned()).or_default() += 1,
                }
            }
        };
        if timeout(deadline, collect).await.is_err() {
            *probed.failures.entry("Deadline".to_owned()).or_default() += tasks.len();
            tasks.abort_all();
        }
        probed
    }

    /// The check before probing: the probe domain, resolved the usual way, serves the trace page.
    /// When it does not, the domain or its zone is misconfigured and probing would only record
    /// that. `addrs` replaces the name resolution, for tests.
    pub async fn check_domain(
        &self,
        addrs: Option<&[SocketAddr]>,
        retry_delay: Duration,
    ) -> Result<(), String> {
        let mut failure = String::new();
        for attempt in 1..=DOMAIN_CHECK_ATTEMPTS {
            match self.check_domain_once(addrs).await {
                Ok(()) => return Ok(()),
                Err(why) => failure = why,
            }
            if attempt < DOMAIN_CHECK_ATTEMPTS {
                sleep(retry_delay).await;
            }
        }
        Err(failure)
    }

    async fn check_domain_once(&self, addrs: Option<&[SocketAddr]>) -> Result<(), String> {
        let resolved: Vec<SocketAddr> = if let Some(addrs) = addrs {
            addrs.to_vec()
        } else {
            let lookup = tokio::net::lookup_host((self.domain.expose(), PROBE_PORT));
            match timeout(self.step_timeout, lookup).await {
                Ok(Ok(found)) => found.filter(SocketAddr::is_ipv4).collect(),
                // The error may quote the name.
                Ok(Err(_)) => return Err("it does not resolve".to_owned()),
                Err(_) => return Err("resolving it timed out".to_owned()),
            }
        };
        let mut failure = "it has no IPv4 address".to_owned();
        for addr in resolved.into_iter().take(3) {
            match self.probe_at(addr).await {
                Ok(Verdict::Usable(_)) => return Ok(()),
                Ok(verdict) => failure = format!("the answer was `{}`", verdict.label()),
                Err(kind) => failure = format!("connecting failed on our side ({kind:?})"),
            }
        }
        Err(failure)
    }
}

/// Sends the request and reads the response, up to its end or `MAX_RESPONSE`.
async fn exchange(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), request: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut response = Vec::new();
    let mut chunk = [0; 4096];
    while response.len() < MAX_RESPONSE && !Response::parse(&response).is_some_and(|r| r.complete) {
        match stream.read(&mut chunk).await {
            // Closed without a word: as good as a reset.
            Ok(0) if response.is_empty() => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
            // Servers often close without the TLS goodbye: what arrived is the response.
            Err(_) if Response::parse(&response).is_some() => break,
            Err(e) => return Err(e),
        }
    }
    Ok(response)
}

struct Response {
    status: u16,
    body: Vec<u8>,
    /// Whether the whole body has arrived, as far as the headers tell.
    complete: bool,
}

impl Response {
    /// `None` until the headers are complete, and for anything that is not HTTP.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let end = find(bytes, b"\r\n\r\n")?;
        let head = std::str::from_utf8(&bytes[..end]).ok()?;
        let rest = &bytes[end + 4..];
        let mut lines = head.split("\r\n");
        let mut status_line = lines.next()?.split(' ');
        if !status_line.next()?.starts_with("HTTP/1.") {
            return None;
        }
        let status: u16 = status_line.next()?.parse().ok()?;
        let header = |name: &str| {
            head.split("\r\n")
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim())
        };
        if header("transfer-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("chunked")) {
            let (body, complete) = dechunk(rest);
            return Some(Self { status, body, complete });
        }
        Some(match header("content-length").and_then(|value| value.parse::<usize>().ok()) {
            Some(length) => {
                Self { status, body: rest[..length.min(rest.len())].to_vec(), complete: rest.len() >= length }
            }
            // The body ends with the connection.
            None => Self { status, body: rest.to_vec(), complete: false },
        })
    }
}

/// The body of a chunked response as far as it arrived, and whether that is all of it.
fn dechunk(mut rest: &[u8]) -> (Vec<u8>, bool) {
    let mut body = Vec::new();
    loop {
        let size = find(rest, b"\r\n").and_then(|end| {
            let line = std::str::from_utf8(&rest[..end]).ok()?;
            let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
            Some((end + 2, size))
        });
        let Some((start, size)) = size else { return (body, false) };
        if size == 0 {
            return (body, true);
        }
        let Some(chunk) = rest.get(start..start + size) else {
            body.extend_from_slice(rest.get(start..).unwrap_or_default());
            return (body, false);
        };
        body.extend_from_slice(chunk);
        // The chunk is followed by a line break.
        rest = rest.get(start + size + 2..).unwrap_or_default();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Usable is a 200 whose body is the trace page. Only the data centre code is taken from the
/// page: it also names the host it was asked for.
fn judge(response: &[u8]) -> Verdict {
    let Some(Response { status, body, .. }) = Response::parse(response) else {
        return Verdict::Unusable(Reason::Error);
    };
    let body = String::from_utf8_lossy(&body);
    if status == 200 && body.contains("colo=") {
        let colo = body.lines().find_map(|line| line.strip_prefix("colo=")).and_then(Colo::parse);
        return Verdict::Usable(colo);
    }
    // Plain text for a client like ours, a page for a browser.
    if body.contains("error code: 1034") || body.contains("Error 1034") {
        return Verdict::Unusable(Reason::E1034);
    }
    Verdict::Unusable(Reason::Http(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: &str = "fl=123f45\nh=edge-check.zone-name.example\nip=192.0.2.7\nts=1.5\ncolo=LAX\nloc=US\n";

    fn response(head: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {head}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn a_200_with_the_trace_page_is_usable() {
        let usable = Verdict::Usable(Colo::parse("LAX"));
        assert_eq!(judge(&response("200 OK\r\nContent-Type: text/plain", TRACE)), usable);
        assert_eq!(judge(&response(&format!("200 OK\r\ncontent-length: {}", TRACE.len()), TRACE)), usable);
        let chunked = format!(
            "{:x}\r\n{}\r\n{:x};ext\r\n{}\r\n0\r\n\r\n",
            30,
            &TRACE[..30],
            TRACE.len() - 30,
            &TRACE[30..]
        );
        assert_eq!(judge(&response("200 OK\r\nTransfer-Encoding: chunked", &chunked)), usable);
        // The page without a recognisable code is still the page.
        assert_eq!(judge(&response("200 OK", "colo=\n")), Verdict::Usable(None));
    }

    #[test]
    fn anything_else_is_not() {
        let reason = |head: &str, body: &str| match judge(&response(head, body)) {
            Verdict::Unusable(reason) => reason.to_string(),
            Verdict::Usable(_) => "ok".to_owned(),
        };
        assert_eq!(reason("403 Forbidden", "error code: 1034"), "1034");
        assert_eq!(reason("403 Forbidden", "<title>Error 1034</title>"), "1034");
        assert_eq!(reason("403 Forbidden", "error code: 1003"), "http_403");
        assert_eq!(reason("200 OK", "<html>hello</html>"), "http_200");
        assert_eq!(reason("404 Not Found\r\nContent-Length: 0", ""), "http_404");
        assert_eq!(reason("503 Service Unavailable", TRACE), "http_503");
        assert_eq!(judge(b"SSH-2.0-OpenSSH_9.6\r\n\r\n"), Verdict::Unusable(Reason::Error));
        assert_eq!(judge(b""), Verdict::Unusable(Reason::Error));
        assert_eq!(judge(b"HTTP/1.1 200 OK\r\ncontent-le"), Verdict::Unusable(Reason::Error));
    }

    #[test]
    fn a_response_is_complete_when_its_headers_say_so() {
        let complete = |bytes: Vec<u8>| Response::parse(&bytes).map(|r| r.complete);
        assert_eq!(complete(b"HTTP/1.1 200 OK\r\n".to_vec()), None);
        assert_eq!(complete(response("200 OK\r\nContent-Length: 5", "colo")), Some(false));
        assert_eq!(complete(response("200 OK\r\nContent-Length: 5", "colo=")), Some(true));
        assert_eq!(complete(response("200 OK\r\nTransfer-Encoding: chunked", "5\r\ncolo=\r\n")), Some(false));
        assert_eq!(
            complete(response("200 OK\r\nTransfer-Encoding: chunked", "5\r\ncolo=\r\n0\r\n\r\n")),
            Some(true)
        );
        assert_eq!(complete(response("200 OK", TRACE)), Some(false), "ends with the connection");
    }

    #[test]
    fn the_request_names_a_common_client() {
        let domain = BoceDomain::parse("edge-check.zone-name.example").unwrap();
        let prober =
            Prober::new(&domain, tls_config(RootCertStore::empty()).unwrap(), dial_direct(), Duration::ZERO)
                .unwrap();
        let request = String::from_utf8(prober.request.clone()).unwrap();
        assert_eq!(
            request,
            "GET /cdn-cgi/trace HTTP/1.1\r\nHost: edge-check.zone-name.example\r\nUser-Agent: curl/8.14.1\r\n\
             Accept: */*\r\nConnection: close\r\n\r\n"
        );
    }
}
