//! The data directory, the only state a run keeps:
//!
//! - `usable.json`: the published table, and the "previous table" of the next run;
//! - `ranges.txt`: the public ranges as last fetched, used when they cannot be fetched;
//! - `groups.tsv`: the announced prefixes of the last RIB snapshot;
//! - `raw/<date>.tsv`: the last `HISTORY` valid records;
//! - `pending/<date>.tsv`: the records held back by a failed check;
//! - `egress.json`: the published egress list, and the "previous list" of the next run;
//! - `colos.json`: the data centers as last fetched, used when they cannot be fetched;
//! - `colo-aliases.tsv`: kept by hand, never written here.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::civil::Date;

use crate::record::Record;
use crate::secret::Redactor;

pub const TABLE: &str = "usable.json";
pub const RANGES: &str = "ranges.txt";
pub const GROUPS: &str = "groups.tsv";
pub const RAW: &str = "raw";
pub const PENDING: &str = "pending";
pub const EGRESS: &str = "egress.json";
pub const COLOS: &str = "colos.json";
pub const ALIASES: &str = "colo-aliases.tsv";

pub struct Store {
    root: PathBuf,
    redactor: Redactor,
}

impl Store {
    /// Nothing that `redactor` recognises is ever written.
    pub fn new(root: &Path, redactor: Redactor) -> Self {
        Self { root: root.to_owned(), redactor }
    }

    pub fn read(&self, name: &str) -> Result<Option<String>> {
        let path = self.root.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Writes the file next to its destination first and renames it into place.
    pub fn write(&self, name: &str, content: &str) -> Result<()> {
        self.redactor.check(name, content.as_bytes())?;
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap_or(&self.root))?;
        let mut partial = path.clone().into_os_string();
        partial.push(".tmp");
        fs::write(&partial, content)?;
        fs::rename(&partial, &path).with_context(|| format!("writing {}", path.display()))
    }

    /// The records in `dir`, oldest first.
    pub fn records(&self, dir: &str) -> Result<Vec<Record>> {
        let mut records = Vec::new();
        for path in self.record_files(dir)? {
            let read = || {
                let date: Date =
                    path.file_stem().and_then(|stem| stem.to_str()).context("no date")?.parse()?;
                Record::parse(date, &fs::read_to_string(&path)?)
            };
            records.push(read().with_context(|| format!("reading {}", path.display()))?);
        }
        records.sort_by_key(|record| record.date);
        Ok(records)
    }

    /// Makes `dir` hold exactly `records`.
    pub fn set_records(&self, dir: &str, records: &[Record]) -> Result<()> {
        for record in records {
            self.write(&format!("{dir}/{}", record.file_name()), &record.render())?;
        }
        for path in self.record_files(dir)? {
            let kept = |record: &Record| path.file_name().is_some_and(|name| *name == *record.file_name());
            if !records.iter().any(kept) {
                fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            }
        }
        Ok(())
    }

    fn record_files(&self, dir: &str) -> Result<Vec<PathBuf>> {
        let dir = self.root.join(dir);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
        };
        let mut files = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "tsv") {
                files.push(path);
            }
        }
        Ok(files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::record;
    use crate::secret::BoceDomain;

    fn store(root: &Path) -> Store {
        Store::new(root, BoceDomain::parse("edge-check.zone-name.example").unwrap().redactor())
    }

    #[test]
    fn records_come_back_in_date_order_and_extra_files_go() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        assert!(store.records(RAW).unwrap().is_empty());
        assert_eq!(store.read(TABLE).unwrap(), None);

        let days =
            ["2026-12-10", "2026-11-30", "2026-12-09"].map(|day| record(day, &["104.16.0 ok ok ok ok"]));
        store.set_records(RAW, &days).unwrap();
        let dates: Vec<String> = store.records(RAW).unwrap().iter().map(|r| r.date.to_string()).collect();
        assert_eq!(dates, ["2026-11-30", "2026-12-09", "2026-12-10"]);

        store.set_records(RAW, &days[..1]).unwrap();
        assert_eq!(store.records(RAW).unwrap(), days[..1]);
        store.set_records(RAW, &[]).unwrap();
        assert!(store.records(RAW).unwrap().is_empty());
        assert!(store.records(PENDING).unwrap().is_empty());
    }

    #[test]
    fn a_file_with_the_probe_domain_is_not_written() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let error = store.write(TABLE, "{ \"note\": \"h=Edge-Check.zone-name%2Eexample\" }").unwrap_err();
        assert_eq!(error.to_string(), "refusing to write usable.json: it contains the probe domain");
        assert_eq!(store.read(TABLE).unwrap(), None);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        store.write(TABLE, "{}").unwrap();
        assert_eq!(store.read(TABLE).unwrap().as_deref(), Some("{}"));
    }
}
