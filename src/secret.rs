//! The probe domain (拨测域名) is a secret, and CI only masks its exact spelling in logs. So it
//! must never reach any output, in any form.
//!
//! Three things keep it in: [`BoceDomain`] cannot be formatted and hands out its value to the
//! prober only; the prober reports fixed words, never an error message or a response body; and
//! every log line and written file goes through a [`Redactor`] in case something slipped through.

use std::fmt;
use std::io::{self, Write};
use std::panic;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};

use crate::params::DOMAIN_ENV;

/// A validated host name that prints as a placeholder.
#[derive(Clone, PartialEq, Eq)]
pub struct BoceDomain(Arc<str>);

impl BoceDomain {
    pub fn from_env() -> Result<Self> {
        // `VarError` would quote a value that is not Unicode. CI passes a secret that does not
        // exist as an empty value.
        match std::env::var_os(DOMAIN_ENV) {
            Some(value) if !value.is_empty() => {
                Self::parse(value.to_str().with_context(|| format!("{DOMAIN_ENV} is not a host name"))?)
            }
            _ => bail!("{DOMAIN_ENV} is not set"),
        }
    }

    /// The error never repeats the input.
    pub fn parse(input: &str) -> Result<Self> {
        let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
        let label = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        ensure!(
            name.len() <= 253
                && name.split('.').count() >= 2
                && name.split('.').all(label)
                && name.rsplit('.').next().is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit())),
            "{DOMAIN_ENV} is not a host name"
        );
        Ok(Self(name.into()))
    }

    /// For the prober only: whatever is built from this must stay out of every output.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    pub fn redactor(&self) -> Redactor {
        // The parent domains too: they name the zone, and a certificate error would quote them.
        let name = self.expose();
        let dots = name.match_indices('.').map(|(at, _)| at + 1);
        let starts: Vec<usize> = std::iter::once(0).chain(dots).collect();
        let needles = starts[..starts.len() - 1].iter().map(|&at| name[at..].to_owned()).collect();
        Redactor { needles }
    }
}

impl fmt::Debug for BoceDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoceDomain(<redacted>)")
    }
}

/// Recognises the probe domain and its parent domains in text, whatever the letter case and
/// however much of it is percent-encoded.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    needles: Vec<String>,
}

impl Redactor {
    pub fn leaks(&self, text: &[u8]) -> bool {
        if self.needles.is_empty() {
            return false;
        }
        // Decoded twice, for text that was encoded twice.
        let plain = text.to_ascii_lowercase();
        let once = percent_decode(&plain);
        let twice = percent_decode(&once);
        [plain, once, twice]
            .iter()
            .any(|form| self.needles.iter().any(|needle| contains(form, needle.as_bytes())))
    }

    /// Fails instead of letting `content` be written to `what`.
    pub fn check(&self, what: &str, content: &[u8]) -> Result<()> {
        ensure!(!self.leaks(content), "refusing to write {what}: it contains the probe domain");
        Ok(())
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn percent_decode(text: &[u8]) -> Vec<u8> {
    let hex = |b: u8| char::from(b).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [first, tail @ ..] = rest {
        if let (b'%', [high, low, after @ ..]) = (first, tail)
            && let (Some(high), Some(low)) = (hex(*high), hex(*low))
        {
            out.push((high * 16 + low).to_ascii_lowercase());
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// Collects one log event and passes it on, unless it would leak the probe domain.
pub struct RedactingWriter<W: Write> {
    redactor: Redactor,
    line: Vec<u8>,
    sink: W,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(redactor: Redactor, sink: W) -> Self {
        Self { redactor, line: Vec::new(), sink }
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.line.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let line = std::mem::take(&mut self.line);
        if self.redactor.leaks(&line) {
            self.sink.write_all(b"(a log line was withheld: it contained the probe domain)\n")?;
        } else {
            self.sink.write_all(&line)?;
        }
        self.sink.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        // Nowhere to report a failed log write.
        let _ = self.flush();
    }
}

/// Panics report where they happened and nothing else: a message may quote anything.
pub fn install_panic_hook() {
    panic::set_hook(Box::new(|info| {
        let location = info.location().map_or_else(|| "an unknown location".to_owned(), ToString::to_string);
        // Nowhere to report a failed write to stderr.
        let _ = writeln!(io::stderr(), "panicked at {location} (message withheld)");
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "edge-check.zone-name.example";

    fn domain() -> BoceDomain {
        BoceDomain::parse(NAME).unwrap()
    }

    #[test]
    fn accepts_host_names_only() {
        assert_eq!(BoceDomain::parse(" Edge-Check.Zone-Name.Example.\n").unwrap(), domain());
        for bad in
            ["", "localhost", "a b.example", "https://a.example", "a.example/x", "-a.example", "1.2.3.4"]
        {
            assert!(BoceDomain::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_domain_cannot_be_formatted_and_errors_do_not_quote_it() {
        assert!(!format!("{:?}", domain()).contains("zone"));
        let error = BoceDomain::parse("zone-name.example/secret path").unwrap_err();
        assert!(!format!("{error:#} {error:?}").contains("zone"));
    }

    #[test]
    fn recognises_the_domain_in_any_spelling() {
        let redactor = domain().redactor();
        let all_encoded = NAME.bytes().map(|b| format!("%{b:02X}")).collect::<Vec<_>>().concat();
        let twice = all_encoded.replace('%', "%25");
        for leak in [
            NAME.to_owned(),
            NAME.to_uppercase(),
            format!("h={NAME}\ncolo=LAX"),
            format!("https://{NAME}/cdn-cgi/trace"),
            NAME.replace('.', "%2E"),
            NAME.replace('.', "%2e").replace('-', "%2D"),
            all_encoded,
            twice,
            // The zone the domain is in.
            "certificate is valid for *.zone-name.example".to_owned(),
            "ZONE-NAME%2Eexample".to_owned(),
        ] {
            assert!(redactor.leaks(leak.as_bytes()), "{leak}");
            assert!(redactor.check("a file", leak.as_bytes()).is_err());
        }
        for fine in
            ["104.16.0.0/24\t104.16.0.9\tok\tLAX", "edge-check", "zone-name", "example", "100%", "%zz%2"]
        {
            assert!(!redactor.leaks(fine.as_bytes()), "{fine}");
        }
        assert!(!Redactor::default().leaks(NAME.as_bytes()));
    }

    #[test]
    fn log_lines_with_the_domain_are_withheld() {
        let mut out = Vec::new();
        for line in
            ["probing 5956 /24s\n", "no session for DnsName(\"EDGE-check.zone-name.example\")\n", "done\n"]
        {
            let mut writer = RedactingWriter::new(domain().redactor(), &mut out);
            // An event may arrive in pieces.
            let (head, tail) = line.split_at(line.len() / 2);
            writer.write_all(head.as_bytes()).unwrap();
            writer.write_all(tail.as_bytes()).unwrap();
        }
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            "probing 5956 /24s\n(a log line was withheld: it contained the probe domain)\ndone\n"
        );
    }
}
