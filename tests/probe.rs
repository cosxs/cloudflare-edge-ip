//! The prober against local servers that behave the ways Cloudflare addresses do.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cloudflare_edge_ip::probe::{self, Prober};
use common::{Behavior, DOMAIN, Edge, assert_no_domain};

const TIMEOUT: Duration = Duration::from_millis(300);

/// The last octet of an address picks the behaviour of the server it is sent to.
const BEHAVIORS: [Behavior; 10] = [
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

fn ip(behavior: Behavior) -> Ipv4Addr {
    let index = BEHAVIORS.iter().position(|&b| b == behavior).unwrap();
    Ipv4Addr::new(104, 16, 0, u8::try_from(index).unwrap() + 1)
}

fn prober(edge: &Edge) -> Arc<Prober> {
    let dial = edge.dial(|ip| BEHAVIORS[usize::from(ip.octets()[3] - 1) % BEHAVIORS.len()]);
    Arc::new(Prober::new(&edge.domain(), edge.tls(), dial, TIMEOUT).unwrap())
}

fn label(edge: &Edge, prober: &Prober, behavior: Behavior) -> String {
    edge.block_on(prober.probe(ip(behavior))).unwrap().label()
}

#[test]
fn every_answer_gets_its_word() {
    let edge = Edge::start();
    let prober = prober(&edge);
    for (behavior, expected) in [
        (Behavior::Trace, "ok"),
        (Behavior::Restricted, "1034"),
        (Behavior::Forbidden, "http_403"),
        (Behavior::OtherCertificate, "tls"),
        (Behavior::Garbage, "error"),
        (Behavior::Hangup, "reset"),
        (Behavior::Mute, "timeout"),
        (Behavior::Silent, "timeout"),
        (Behavior::Reset, "reset"),
        (Behavior::Refused, "refused"),
    ] {
        assert_eq!(label(&edge, &prober, behavior), expected, "{behavior:?}");
    }
}

#[test]
fn a_usable_address_reports_the_colo_and_nothing_else_of_the_page() {
    let edge = Edge::start();
    let verdict = edge.block_on(prober(&edge).probe(ip(Behavior::Trace))).unwrap();
    // The page names the probe domain (`h=`): only the data centre code may come out of it.
    assert_eq!(format!("{verdict:?}"), r#"Usable(Some(Colo("LAX")))"#);
}

#[test]
fn requests_carry_the_probe_domain_and_a_common_user_agent() {
    let edge = Edge::start();
    let prober = prober(&edge);
    for behavior in [Behavior::Trace, Behavior::Restricted] {
        label(&edge, &prober, behavior);
    }
    // The check before probing sends the same request.
    edge.block_on(prober.check_domain(Some(&[edge.addr(Behavior::Trace)]), Duration::ZERO)).unwrap();

    let seen = edge.seen();
    assert_eq!(seen.len(), 3);
    for request in seen {
        assert_eq!(request.sni.as_deref(), Some(DOMAIN), "SNI");
        let mut lines = request.request.split("\r\n");
        assert_eq!(lines.next(), Some("GET /cdn-cgi/trace HTTP/1.1"));
        let headers: Vec<&str> = lines.take_while(|line| !line.is_empty()).collect();
        assert!(headers.contains(&format!("Host: {DOMAIN}").as_str()), "{headers:?}");
        let agent = headers.iter().find_map(|line| line.strip_prefix("User-Agent: ")).expect("a User-Agent");
        assert!(agent.starts_with("curl/") && agent.len() > "curl/".len(), "{agent}");
    }
}

#[test]
fn each_step_has_its_own_timeout() {
    let edge = Edge::start();
    let prober = prober(&edge);
    for behavior in [Behavior::Silent, Behavior::Mute] {
        let started = Instant::now();
        assert_eq!(label(&edge, &prober, behavior), "timeout");
        let took = started.elapsed();
        assert!(took >= TIMEOUT && took < TIMEOUT * 3, "{behavior:?} took {took:?}");
    }
}

#[test]
fn probing_many_addresses_keeps_every_answer() {
    let edge = Edge::start();
    let ips: Vec<Ipv4Addr> = (0..400u32).map(|n| Ipv4Addr::from(0x6810_0000 + n * 7)).collect();
    let dial = edge.dial(|ip| if ip.octets()[3] % 2 == 0 { Behavior::Trace } else { Behavior::Restricted });
    let prober = Arc::new(Prober::new(&edge.domain(), edge.tls(), dial, Duration::from_secs(5)).unwrap());
    let mut rng = fastrand::Rng::with_seed(1);
    let outcome = edge.block_on(prober.probe_all(ips.clone(), 64, Duration::from_secs(60), &mut rng));
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    assert_eq!(outcome.rows.len(), ips.len());
    for row in &outcome.rows {
        let expected = if row.ip.octets()[3] % 2 == 0 { "ok" } else { "1034" };
        assert_eq!(row.verdict.label(), expected, "{}", row.ip);
    }
    let mut answered: Vec<Ipv4Addr> = outcome.rows.iter().map(|row| row.ip).collect();
    answered.sort_unstable();
    assert_eq!(answered, ips);
}

#[test]
fn addresses_not_probed_by_the_deadline_have_no_row() {
    let edge = Edge::start();
    let ips: Vec<Ipv4Addr> = (1..=40).map(|host| Ipv4Addr::new(104, 16, 0, host)).collect();
    let dial = edge.dial(|_| Behavior::Silent);
    let prober = Arc::new(Prober::new(&edge.domain(), edge.tls(), dial, Duration::from_secs(5)).unwrap());
    let mut rng = fastrand::Rng::with_seed(1);
    let outcome = edge.block_on(prober.probe_all(ips, 8, Duration::from_millis(200), &mut rng));
    // Not "timeout" rows: the run was cut short, which the completeness check must see.
    assert!(outcome.rows.is_empty());
    assert_eq!(outcome.failures.get("Deadline"), Some(&40));
}

#[test]
fn the_domain_check_passes_on_a_working_domain_only() {
    let edge = Edge::start();
    let prober = prober(&edge);
    let check = |behaviors: &[Behavior]| {
        let addrs: Vec<SocketAddr> = behaviors.iter().map(|&behavior| edge.addr(behavior)).collect();
        edge.block_on(prober.check_domain(Some(&addrs), Duration::ZERO))
    };
    assert_eq!(check(&[Behavior::Trace]), Ok(()));
    // Like any client, it goes on to the next address.
    assert_eq!(check(&[Behavior::Refused, Behavior::Trace]), Ok(()));
    for (behavior, why) in [
        (Behavior::Restricted, "the answer was `1034`"),
        (Behavior::Forbidden, "the answer was `http_403`"),
        (Behavior::OtherCertificate, "the answer was `tls`"),
        (Behavior::Refused, "the answer was `refused`"),
    ] {
        let failure = check(&[behavior]).unwrap_err();
        assert_eq!(failure, why);
        assert_no_domain("the failure", &failure);
    }
    assert_eq!(check(&[]).unwrap_err(), "it has no IPv4 address");
}

#[test]
fn a_domain_that_does_not_resolve_fails_the_check_without_being_named() {
    let domain = cloudflare_edge_ip::secret::BoceDomain::parse("edge-check.zone-name.invalid").unwrap();
    let tls = probe::tls_config(rustls::RootCertStore::empty()).unwrap();
    let prober = Prober::new(&domain, tls, probe::dial_direct(), Duration::from_secs(5)).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let failure = runtime.block_on(prober.check_domain(None, Duration::ZERO)).unwrap_err();
    assert!(!failure.contains("zone-name") && !failure.contains("edge-check"), "{failure}");
}
