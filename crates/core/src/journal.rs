use crate::error::{Error, ErrorKind, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const EVENT_SCHEMA_VERSION: &str = "ctf-resolver.event/2";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: String,
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub run_id: Uuid,
    pub kind: EventKind,
    pub data: Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    RunStarted,
    ArtifactIngested,
    SandboxVerified,
    WorkerStarted,
    WorkerCompleted,
    AnalysisCompleted,
    FindingCreated,
    ActionFailed,
    PolicyDenied,
    RunCompleted,
}

impl Event {
    #[must_use]
    pub fn new(run_id: Uuid, kind: EventKind, data: Value) -> Self {
        Self {
            schema_version: EVENT_SCHEMA_VERSION.to_owned(),
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            run_id,
            kind,
            data,
        }
    }
}

pub struct Journal {
    path: PathBuf,
    file: File,
}

impl Journal {
    /// Creates a new append-only journal without replacing an existing file.
    ///
    /// # Errors
    ///
    /// Returns an error when the journal cannot be created.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .map_err(|source| {
                Error::with_source(
                    ErrorKind::Internal,
                    format!("could not create event journal at {}", path.display()),
                    source,
                )
            })?;
        Ok(Self { path, file })
    }

    /// Appends and synchronizes exactly one JSON Lines event.
    ///
    /// # Errors
    ///
    /// Returns an error when serialization, writing, or synchronization fails.
    pub fn append(&mut self, event: &Event) -> Result<()> {
        let mut encoded = serde_json::to_vec(event).map_err(|source| {
            Error::with_source(ErrorKind::Internal, "could not serialize event", source)
        })?;
        encoded.push(b'\n');
        self.file.write_all(&encoded).map_err(|source| {
            Error::with_source(ErrorKind::Internal, "could not append event", source)
        })?;
        self.file.sync_data().map_err(|source| {
            Error::with_source(ErrorKind::Internal, "could not sync event journal", source)
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Reads and validates every complete event in a journal.
///
/// # Errors
///
/// Returns an interrupted error for malformed, empty, or unsupported lines,
/// and an internal error when the journal cannot be opened.
pub fn read_events(path: impl AsRef<Path>) -> Result<Vec<Event>> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            format!("could not read event journal at {}", path.display()),
            source,
        )
    })?;
    let mut events = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|source| {
            Error::with_source(
                ErrorKind::Interrupted,
                format!("event journal is interrupted at line {}", index + 1),
                source,
            )
        })?;
        if line.trim().is_empty() {
            return Err(Error::new(
                ErrorKind::Interrupted,
                format!("event journal contains an empty line at {}", index + 1),
            ));
        }
        let event: Event = serde_json::from_str(&line).map_err(|source| {
            Error::with_source(
                ErrorKind::Interrupted,
                format!("event journal is malformed at line {}", index + 1),
                source,
            )
        })?;
        if event.schema_version != EVENT_SCHEMA_VERSION {
            return Err(Error::new(
                ErrorKind::Interrupted,
                format!("unsupported event schema at line {}", index + 1),
            ));
        }
        events.push(event);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::{read_events, Event, EventKind, Journal};
    use crate::ErrorKind;
    use serde_json::json;
    use std::fs::OpenOptions;
    use std::io::Write;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn round_trips_events() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let event = Event::new(Uuid::new_v4(), EventKind::RunStarted, json!({}));
        let mut journal = Journal::create(&path).unwrap();
        journal.append(&event).unwrap();
        let events = read_events(&path).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, event.id);
    }

    #[test]
    fn rejects_interrupted_last_write() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.write_all(br#"{"schema_version":"ctf-resolver.event/2""#)
            .unwrap();
        file.sync_all().unwrap();
        let error = read_events(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Interrupted);
    }
}
