use crate::scanner::{PortResult, PortState, ScanSnapshot};
use crate::service::ServiceIdentity;
use std::fs::{OpenOptions, create_dir_all};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SnapshotStore {
    path: PathBuf,
}
impl SnapshotStore {
    /// Opens or creates a local Noxmap state directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, String> {
        create_dir_all(directory.as_ref())
            .map_err(|error| format!("could not create state directory: {error}"))?;
        Ok(Self {
            path: directory.as_ref().join("snapshots.noxlog"),
        })
    }
    /// Appends a scan snapshot to the durable local journal.
    ///
    /// # Errors
    ///
    /// Returns an error if the journal cannot be opened or written.
    pub fn append(&self, snapshot: &ScanSnapshot) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| format!("could not open snapshot store: {error}"))?;
        writeln!(file, "{}", encode(snapshot))
            .map_err(|error| format!("could not save snapshot: {error}"))
    }
    /// Reads the latest stored snapshot for one exact target.
    ///
    /// # Errors
    ///
    /// Returns an error if an existing journal cannot be read or decoded.
    pub fn latest(&self, target: &str) -> Result<Option<ScanSnapshot>, String> {
        Ok(self.history(target)?.pop())
    }
    /// Reads all stored snapshots for one exact target in chronological order.
    ///
    /// # Errors
    ///
    /// Returns an error if an existing journal cannot be read or decoded.
    pub fn history(&self, target: &str) -> Result<Vec<ScanSnapshot>, String> {
        let file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("could not read snapshot store: {error}")),
        };
        let mut found = Vec::new();
        for line in BufReader::new(file).lines() {
            let snapshot = decode(&line.map_err(|error| error.to_string())?)?;
            if snapshot.target == target {
                found.push(snapshot);
            }
        }
        Ok(found)
    }
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}
fn encode(snapshot: &ScanSnapshot) -> String {
    let ports = snapshot
        .ports
        .iter()
        .map(|port| {
            format!(
                "{}:{}:{}:{}",
                port.port,
                state_code(&port.state),
                port.latency_ms.unwrap_or(0),
                port.service
                    .as_ref()
                    .map_or_else(String::new, |service| service.name.replace(':', ""))
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let address = snapshot
        .resolved_address
        .map_or_else(String::new, |item| item.to_string());
    format!(
        "{}|{}|{}|{}",
        snapshot.target.replace('|', ""),
        snapshot.scanned_at_unix_ms,
        address,
        ports
    )
}
fn decode(line: &str) -> Result<ScanSnapshot, String> {
    let mut chunks = line.splitn(4, '|');
    let target = chunks.next().ok_or("invalid state record")?.into();
    let scanned_at_unix_ms = chunks
        .next()
        .ok_or("invalid state record")?
        .parse()
        .map_err(|_| "invalid timestamp")?;
    let address_or_ports = chunks.next().unwrap_or_default();
    // The first journal format had no address column. Preserve those existing
    // local records while writing an address-aware format for new snapshots.
    let (resolved_address, port_records) = match chunks.next() {
        Some(port_records) => (
            (!address_or_ports.is_empty())
                .then(|| address_or_ports.parse::<SocketAddr>())
                .transpose()
                .map_err(|_| "invalid stored address")?,
            port_records,
        ),
        None => (None, address_or_ports),
    };
    let ports = port_records
        .split(',')
        .filter(|item| !item.is_empty())
        .map(decode_port)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ScanSnapshot {
        target,
        resolved_address,
        scanned_at_unix_ms,
        ports,
    })
}
fn decode_port(value: &str) -> Result<PortResult, String> {
    let mut items = value.splitn(4, ':');
    let port = items
        .next()
        .ok_or("invalid port record")?
        .parse()
        .map_err(|_| "invalid port")?;
    let state = match items.next().ok_or("missing state")? {
        "o" => PortState::Open,
        "c" => PortState::Closed,
        "f" => PortState::Filtered,
        "r" => PortState::Unreachable,
        _ => PortState::Unresolved,
    };
    let latency = items.next().unwrap_or("0").parse::<u128>().unwrap_or(0);
    let service = items
        .next()
        .filter(|name| !name.is_empty())
        .map(|name| ServiceIdentity {
            name: name.into(),
            evidence: "stored result".into(),
            product: None,
            version: None,
        });
    Ok(PortResult {
        port,
        state,
        latency_ms: (latency != 0).then_some(latency),
        service,
    })
}
fn state_code(state: &PortState) -> &'static str {
    match state {
        PortState::Open => "o",
        PortState::Closed => "c",
        PortState::Filtered => "f",
        PortState::Unreachable => "r",
        PortState::Unresolved => "u",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(target: &str, timestamp: u128) -> ScanSnapshot {
        ScanSnapshot {
            target: target.into(),
            resolved_address: Some("127.0.0.1:0".parse().expect("fixture address should parse")),
            scanned_at_unix_ms: timestamp,
            ports: vec![PortResult {
                port: 443,
                state: PortState::Open,
                latency_ms: Some(5),
                service: Some(ServiceIdentity {
                    name: "https".into(),
                    evidence: "test fixture".into(),
                    product: None,
                    version: None,
                }),
            }],
        }
    }

    #[test]
    fn appends_and_filters_a_durable_target_history() {
        let directory = std::env::temp_dir().join(format!(
            "noxmap-storage-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after Unix epoch")
                .as_nanos()
        ));
        let store = SnapshotStore::open(&directory).expect("test store should open");
        store
            .append(&snapshot("loopback", 1))
            .expect("first snapshot should save");
        store
            .append(&snapshot("other", 2))
            .expect("other target should save");
        store
            .append(&snapshot("loopback", 3))
            .expect("latest snapshot should save");

        let history = store.history("loopback").expect("history should load");
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].scanned_at_unix_ms, 1);
        assert_eq!(
            history[1]
                .resolved_address
                .map(|item| item.ip().to_string()),
            Some("127.0.0.1".into())
        );
        assert_eq!(
            history[1].ports[0]
                .service
                .as_ref()
                .map(|item| item.name.as_str()),
            Some("https")
        );
        assert_eq!(
            store
                .latest("loopback")
                .expect("latest should load")
                .expect("latest snapshot should exist")
                .scanned_at_unix_ms,
            3
        );
        std::fs::remove_dir_all(&directory).expect("test directory should clean up");
    }

    #[test]
    fn reads_legacy_records_without_an_address_column() {
        let snapshot = decode("loopback|1|443:o:0:https").expect("legacy record should decode");
        assert!(snapshot.resolved_address.is_none());
        assert_eq!(snapshot.ports.len(), 1);
    }
}

