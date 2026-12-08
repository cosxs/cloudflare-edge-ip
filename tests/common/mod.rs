//! A stand-in for Cloudflare's edge on localhost: one TLS server per way an address can behave.
//! No test connects to a real edge.

#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(dead_code, clippy::unused_self)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloudflare_edge_ip::probe::{self, Dial};
use cloudflare_edge_ip::secret::BoceDomain;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio_rustls::TlsAcceptor;

/// The probe domain of the tests. Its spelling must never show up in any output.
pub const DOMAIN: &str = "edge-check.zone-name.example";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Behavior {
    /// Serves the trace page: a usable address.
    Trace,
    /// Cloudflare error 1034.
    Restricted,
    /// Cloudflare error 1003.
    Forbidden,
    /// Presents the certificate of another service.
    OtherCertificate,
    /// Completes the handshake and answers with something that is not HTTP.
    Garbage,
    /// Completes the handshake and closes.
    Hangup,
    /// Completes the handshake and never answers.
    Mute,
    /// Accepts the connection and never answers.
    Silent,
    /// Resets the connection as soon as it is accepted.
    Reset,
    /// Nothing listens.
    Refused,
}

const ALL: [Behavior; 10] = [
    Behavior::Trace,
    Behavior::Restricted,
    Behavior::Forbidden,
    Behavior::OtherCertificate,
    Behavior::Garbage,
    Behavior::Hangup,
    Behavior::Mute,
    Behavior::Silent,
    Behavior::Reset,
    Behavior::Refused,
];

/// What a server saw of one request.
#[derive(Clone, Debug)]
pub struct Seen {
    pub sni: Option<String>,
    pub request: String,
}

pub struct Edge {
    runtime: Runtime,
    ports: HashMap<Behavior, u16>,
    roots: RootCertStore,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Edge {
    pub fn start() -> Self {
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (own, own_certificate) = server_config(DOMAIN);
        let (other, _) = server_config("another-service.example");
        let mut roots = RootCertStore::empty();
        roots.add(own_certificate).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ports = HashMap::new();
        for behavior in ALL {
            let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
            ports.insert(behavior, listener.local_addr().unwrap().port());
            if behavior == Behavior::Refused {
                continue;
            }
            let tls = if behavior == Behavior::OtherCertificate { other.clone() } else { own.clone() };
            runtime.spawn(serve(listener, behavior, TlsAcceptor::from(tls), Arc::clone(&seen)));
        }
        Self { runtime, ports, roots, seen }
    }

    pub fn domain(&self) -> BoceDomain {
        BoceDomain::parse(DOMAIN).unwrap()
    }

    /// Trusts the test certificate only.
    pub fn tls(&self) -> Arc<ClientConfig> {
        probe::tls_config(self.roots.clone()).unwrap()
    }

    pub fn addr(&self, behavior: Behavior) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.ports[&behavior]))
    }

    /// Sends every address to the server that behaves the way `behavior` says.
    pub fn dial(&self, behavior: impl Fn(Ipv4Addr) -> Behavior + Send + Sync + 'static) -> Dial {
        let ports = self.ports.clone();
        Arc::new(move |ip| SocketAddr::from((Ipv4Addr::LOCALHOST, ports[&behavior(ip)])))
    }

    pub fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }

    /// The requests that reached a server so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn server_config(name: &str) -> (Arc<ServerConfig>, CertificateDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    (Arc::new(config), certificate)
}

async fn serve(listener: TcpListener, behavior: Behavior, tls: TlsAcceptor, seen: Arc<Mutex<Vec<Seen>>>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { return };
        tokio::spawn(answer(stream, behavior, tls.clone(), Arc::clone(&seen)));
    }
}

async fn answer(stream: TcpStream, behavior: Behavior, tls: TlsAcceptor, seen: Arc<Mutex<Vec<Seen>>>) {
    match behavior {
        Behavior::Reset => {
            #[allow(deprecated)] // Blocking for no time at all is fine in a test.
            stream.set_linger(Some(Duration::ZERO)).unwrap();
            return;
        }
        Behavior::Silent => return tokio::time::sleep(Duration::from_secs(30)).await,
        _ => {}
    }
    let Ok(mut stream) = tls.accept(stream).await else { return };
    let sni = stream.get_ref().1.server_name().map(str::to_owned);
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(read) if read > 0 => request.extend_from_slice(&chunk[..read]),
            _ => return,
        }
    }
    let request = String::from_utf8(request).unwrap();
    let host = request.lines().find_map(|line| line.strip_prefix("Host: ")).unwrap_or_default().to_owned();
    seen.lock().unwrap().push(Seen { sni, request });
    let response = match behavior {
        // Like the real page, this one names the host it was asked for.
        Behavior::Trace => http(
            "200 OK",
            &format!(
                "fl=123f45\nh={host}\nip=192.0.2.7\nts=1765238400.123\nvisit_scheme=https\ncolo=LAX\nloc=US\n"
            ),
        ),
        Behavior::Restricted => http("403 Forbidden", "error code: 1034"),
        Behavior::Forbidden => http("403 Forbidden", "error code: 1003"),
        Behavior::Garbage => "220 mail.example ESMTP ready\r\n".to_owned(),
        Behavior::Hangup => String::new(),
        Behavior::Mute => return tokio::time::sleep(Duration::from_secs(30)).await,
        _ => unreachable!("handled above"),
    };
    // The client may already be gone.
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Every spelling of the probe domain and of its zone that an output must not contain.
pub fn assert_no_domain(what: &str, output: &str) {
    let redactor = BoceDomain::parse(DOMAIN).unwrap().redactor();
    assert!(!redactor.leaks(output.as_bytes()), "{what} contains the probe domain:\n{output}");
    // Spelled out, in case the redactor itself is wrong.
    let lower = output.to_lowercase();
    for needle in [DOMAIN, "zone-name.example", "zone-name%2eexample", "edge-check%2e", "%65%64%67%65"] {
        assert!(!lower.contains(needle), "{what} contains {needle:?}:\n{output}");
    }
}
