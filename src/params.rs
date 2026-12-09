//! Built-in parameters. Changing any of them changes the published table; git history is the
//! change log.

use std::time::Duration;

use jiff::SignedDuration;

/// The environment variable that holds the probe domain (拨测域名). It is a secret: see `secret`.
pub const DOMAIN_ENV: &str = "CF_BOCE_DOMAIN";

/// Cloudflare's public address ranges, no login needed.
pub const RANGES_URL: &str = "https://api.cloudflare.com/client/v4/ips";
/// A response that lists more /24s than this is taken for a broken one: the table probes every
/// /24 it is given. Cloudflare published 5,956 on 2026-12-08.
pub const MAX_SLASH24S: usize = 20_000;

/// The route collectors whose RIB snapshot gives the groups, in order of preference. One is
/// enough: on 2026-12-08 either one alone grouped every /24 the way all 79 collectors did.
pub const COLLECTORS: [&str; 2] = ["route-views.eqix", "decix.fra"];
pub const ROUTEVIEWS_ARCHIVE: &str = "https://archive.routeviews.org";
/// Snapshots are taken on this grid (00:00, 08:00, 16:00 UTC), which every archive follows.
pub const SNAPSHOT_INTERVAL: SignedDuration = SignedDuration::from_hours(8);
/// Time for a snapshot to be completely published.
pub const SNAPSHOT_DELAY: SignedDuration = SignedDuration::from_hours(2);
/// A collector occasionally never publishes a dump: each one is asked for the latest snapshot
/// and then for this many before it.
pub const SNAPSHOT_FALLBACKS: usize = 3;
/// Groups are rebuilt once their snapshot is this old; routing changes slowly.
pub const GROUPS_MAX_AGE: SignedDuration = SignedDuration::from_hours(7 * 24);
/// An announcement counts only when this many distinct peer ASNs see it, so that a more specific
/// prefix leaked to a single network does not split a group.
pub const MIN_PEER_ASNS: usize = 2;
/// More specific prefixes do not take part in grouping.
pub const MAX_PREFIX_LEN: u8 = 24;

/// Cloudflare's geolocation feed: `prefix,country,region,city,postal`, one prefix per line. The
/// entries inside the public ranges are the addresses its data centers connect out from.
pub const GEO_URL: &str = "https://api.cloudflare.com/local-ip-ranges.csv";
/// Cloudflare's status page lists every data center as a component named like
/// `Frankfurt, Germany - (FRA)`, with the city spelled as in the geolocation feed.
pub const COLOS_URL: &str = "https://www.cloudflarestatus.com/api/v2/components.json";
/// A status page that lists fewer data centers than this is taken for a broken one, and the
/// saved copy is used instead. It listed 346 on 2026-12-09.
pub const MIN_LISTED_COLOS: usize = 200;
/// The geolocation feed and the status page are read up to this size; the feed is about 6 MB.
pub const MAX_TEXT: u64 = 64 * 1024 * 1024;

/// Downloads are tried this many times, waiting `RETRY_DELAY` times the attempt number in between.
pub const DOWNLOAD_ATTEMPTS: u32 = 3;
pub const RETRY_DELAY: Duration = Duration::from_secs(30);

pub const PROBE_PORT: u16 = 443;
pub const PROBE_PATH: &str = "/cdn-cgi/trace";
/// A common client's: a zone may run Browser Integrity Check, which blocks requests without one.
pub const USER_AGENT: &str = "curl/8.14.1";
/// Applies to each step on its own: connecting, the TLS handshake, the HTTP exchange.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(3);
pub const CONCURRENCY: usize = 256;
/// The whole probe normally takes minutes. Addresses not probed by then count as not completed.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(30 * 60);
/// A response is read up to this size; the page asked for is a few hundred bytes.
pub const MAX_RESPONSE: usize = 64 * 1024;
/// The domain check before probing is tried this many times, `DOMAIN_CHECK_DELAY` apart.
pub const DOMAIN_CHECK_ATTEMPTS: u32 = 3;
pub const DOMAIN_CHECK_DELAY: Duration = Duration::from_secs(5);

/// Host numbers are split into these inclusive ranges, and a /24 is probed at one random address
/// in each. `.0` and `.255` are left out: they work, but some systems treat them specially.
pub const SEGMENTS: [(u8, u8); 4] = [(1, 63), (64, 127), (128, 191), (192, 254)];
/// A /24 probed at every segment is usable that day when at least this many addresses are.
pub const MIN_USABLE_PROBES: usize = 3;
/// The state of a /24 is the majority of its results in this many valid records, which is also
/// how many records are kept.
pub const HISTORY: usize = 7;
/// Records held back by a failed check, kept to tell a real change from a problem on our side.
pub const MAX_PENDING: usize = 3;

/// Pre-publish limits, see `guard`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Percent of the planned addresses that must have been probed.
    pub min_completed: usize,
    /// Percent of the previously usable /24s that must be usable in the day's record.
    pub min_stable: usize,
    /// Percent by which the number of usable /24s may fall from the previous table.
    pub max_drop: usize,
    /// Fewer usable /24s than this are never published. There were about 2,000 on 2026-12-08.
    pub min_usable: usize,
    /// After `MAX_PENDING` failed days in a row, the /24s lost on all of them must be at least
    /// this percent of the /24s lost on each day for the change to be accepted as real.
    pub same_batch: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { min_completed: 99, min_stable: 95, max_drop: 20, min_usable: 500, same_batch: 90 }
    }
}

/// Pre-publish limits of the egress list, see `egress`.
#[derive(Clone, Copy, Debug)]
pub struct EgressLimits {
    /// A list with fewer data centers than this is never published. There were 313 on 2026-12-09.
    pub min_colos: usize,
    /// Nor one with fewer /24s. There were 1,762 on 2026-12-09.
    pub min_slash24s: usize,
    /// Percent of the cities that may be left without a data center.
    pub max_unmatched: usize,
    /// Percent by which the number of data centers may fall from the previous list.
    pub max_colo_drop: usize,
    /// Percent by which the number of /24s may differ from the previous list, either way.
    pub max_slash24_change: usize,
}

impl Default for EgressLimits {
    fn default() -> Self {
        Self {
            min_colos: 200,
            min_slash24s: 1000,
            max_unmatched: 10,
            max_colo_drop: 10,
            max_slash24_change: 20,
        }
    }
}

/// Egress /24s whose data center was confirmed on 2026-12-09 from the `CF-Ray` of real requests.
/// A list that places one of them elsewhere, or lacks it, is not published.
pub const KNOWN_EGRESS: [(&str, &str); 10] = [
    ("162.158.108.0/24", "SIN"),
    ("172.70.188.0/24", "SIN"),
    ("172.70.142.0/24", "SIN"),
    ("162.159.108.0/24", "NRT"),
    ("172.70.49.0/24", "NRT"),
    ("104.22.193.0/24", "LAX"),
    ("162.158.110.0/24", "FRA"),
    ("104.23.166.0/24", "AMS"),
    ("162.158.193.0/24", "HKG"),
    ("162.159.98.0/24", "HKG"),
];
