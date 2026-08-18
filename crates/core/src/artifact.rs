use crate::error::{Error, ErrorKind, Result};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const COPY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct IngestLimits {
    pub max_artifact_bytes: u64,
}

impl Default for IngestLimits {
    fn default() -> Self {
        Self {
            max_artifact_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug)]
pub struct IngestedArtifact {
    pub sha256: String,
    pub size: u64,
    pub stored_path: PathBuf,
}

struct PartialFile {
    path: PathBuf,
    committed: bool,
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Creates a generated run directory under an explicit, validated root.
///
/// # Errors
///
/// Returns an error when the root is a symlink or non-directory, or when the
/// generated directory cannot be created.
pub fn prepare_run_directory(runs_root: impl AsRef<Path>) -> Result<(Uuid, PathBuf)> {
    let root = runs_root.as_ref();
    reject_symlink_if_present(root, "runs destination")?;
    fs::create_dir_all(root).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            format!("could not create runs destination {}", root.display()),
            source,
        )
    })?;
    let canonical_root = fs::canonicalize(root).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            format!("could not resolve runs destination {}", root.display()),
            source,
        )
    })?;
    let run_id = Uuid::new_v4();
    let run_dir = canonical_root.join(run_id.to_string());
    fs::create_dir(&run_dir).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            format!("could not create run directory {}", run_dir.display()),
            source,
        )
    })?;
    fs::create_dir(run_dir.join("artifacts")).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not create artifact directory",
            source,
        )
    })?;
    Ok((run_id, run_dir))
}

/// Streams a regular input file into its generated SHA-256 destination.
///
/// # Errors
///
/// Returns an invalid-artifact error for symlinks, non-files, interrupted
/// reads, or quota violations, and an internal error if durable storage fails.
#[allow(clippy::too_many_lines)]
pub fn ingest(
    source_path: impl AsRef<Path>,
    run_dir: impl AsRef<Path>,
    limits: IngestLimits,
) -> Result<IngestedArtifact> {
    let source_path = source_path.as_ref();
    let metadata = fs::symlink_metadata(source_path).map_err(|source| {
        Error::with_source(
            ErrorKind::InvalidArtifact,
            "artifact does not exist or cannot be inspected",
            source,
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(Error::new(
            ErrorKind::InvalidArtifact,
            "symbolic-link artifacts are not accepted; provide a regular file",
        ));
    }
    if !metadata.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidArtifact,
            "artifact must be a regular file; directories and special files are unsupported",
        ));
    }
    if metadata.len() > limits.max_artifact_bytes {
        return Err(Error::new(
            ErrorKind::InvalidArtifact,
            format!(
                "artifact exceeds the configured {} byte limit",
                limits.max_artifact_bytes
            ),
        ));
    }

    let source = File::open(source_path).map_err(|source| {
        Error::with_source(
            ErrorKind::InvalidArtifact,
            "artifact could not be opened for read-only ingestion",
            source,
        )
    })?;
    let artifact_dir = run_dir.as_ref().join("artifacts").join("sha256");
    fs::create_dir(&artifact_dir).or_else(|source| {
        if source.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(source)
        }
    })?;
    reject_symlink_if_present(&artifact_dir, "artifact destination")?;

    let partial_path = artifact_dir.join(format!(".{}.partial", Uuid::new_v4()));
    let mut partial = PartialFile {
        path: partial_path.clone(),
        committed: false,
    };
    let mut destination = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&partial_path)
        .map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not create temporary artifact file",
                source,
            )
        })?;
    let mut reader = BufReader::with_capacity(COPY_BUFFER_BYTES, source);
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    loop {
        let read = reader.read(&mut buffer).map_err(|source| {
            Error::with_source(
                ErrorKind::InvalidArtifact,
                "artifact read was interrupted",
                source,
            )
        })?;
        if read == 0 {
            break;
        }
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidArtifact, "artifact size overflow"))?;
        if size > limits.max_artifact_bytes {
            return Err(Error::new(
                ErrorKind::InvalidArtifact,
                format!(
                    "artifact grew beyond the configured {} byte limit during ingestion",
                    limits.max_artifact_bytes
                ),
            ));
        }
        hasher.update(&buffer[..read]);
        destination.write_all(&buffer[..read]).map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not preserve artifact bytes",
                source,
            )
        })?;
    }
    destination.sync_all().map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not sync preserved artifact",
            source,
        )
    })?;
    drop(destination);

    let sha256 = format!("{:x}", hasher.finalize());
    let stored_path = artifact_dir.join(&sha256);
    if stored_path.exists() {
        return Err(Error::new(
            ErrorKind::Internal,
            "generated artifact destination unexpectedly already exists",
        ));
    }
    fs::rename(&partial_path, &stored_path).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not atomically commit preserved artifact",
            source,
        )
    })?;
    partial.committed = true;

    let mut permissions = fs::metadata(&stored_path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&stored_path, permissions).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not mark preserved artifact read-only",
            source,
        )
    })?;

    Ok(IngestedArtifact {
        sha256,
        size,
        stored_path,
    })
}

fn reject_symlink_if_present(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("{label} must not be a symbolic link"),
        )),
        Ok(metadata) if !metadata.is_dir() => Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("{label} must be a directory"),
        )),
        Ok(_) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::with_source(
            ErrorKind::Internal,
            format!("could not validate {label}"),
            source,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{ingest, prepare_run_directory, IngestLimits};
    use crate::ErrorKind;
    use sha2::{Digest, Sha256};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn ignores_hostile_filename_for_internal_path() {
        let directory = tempdir().unwrap();
        let input = directory.path().join("..evil..artifact");
        fs::write(&input, b"safe bytes").unwrap();
        let (_, run_dir) = prepare_run_directory(directory.path().join("runs")).unwrap();
        let artifact = ingest(&input, &run_dir, IngestLimits::default()).unwrap();
        assert!(!artifact.stored_path.to_string_lossy().contains("evil"));
        assert_eq!(
            artifact.stored_path.file_name().unwrap().to_string_lossy(),
            format!("{:x}", Sha256::digest(b"safe bytes"))
        );
        assert!(fs::metadata(&artifact.stored_path)
            .unwrap()
            .permissions()
            .readonly());
    }

    #[test]
    fn rejects_oversized_input_and_cleans_partial_file() {
        let directory = tempdir().unwrap();
        let input = directory.path().join("large.bin");
        fs::write(&input, b"12345").unwrap();
        let (_, run_dir) = prepare_run_directory(directory.path().join("runs")).unwrap();
        let error = ingest(
            &input,
            &run_dir,
            IngestLimits {
                max_artifact_bytes: 4,
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArtifact);
        assert!(fs::read_dir(run_dir.join("artifacts"))
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn rejects_directory_input() {
        let directory = tempdir().unwrap();
        let (_, run_dir) = prepare_run_directory(directory.path().join("runs")).unwrap();
        let error = ingest(directory.path(), &run_dir, IngestLimits::default()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArtifact);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_link_input() {
        use std::os::unix::fs::symlink;

        let directory = tempdir().unwrap();
        let target = directory.path().join("target");
        let link = directory.path().join("link");
        fs::write(&target, b"artifact").unwrap();
        symlink(&target, &link).unwrap();
        let (_, run_dir) = prepare_run_directory(directory.path().join("runs")).unwrap();
        let error = ingest(&link, &run_dir, IngestLimits::default()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArtifact);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_symbolic_link_input_when_supported_by_host() {
        use std::os::windows::fs::symlink_file;

        let directory = tempdir().unwrap();
        let target = directory.path().join("target");
        let link = directory.path().join("link");
        fs::write(&target, b"artifact").unwrap();
        if symlink_file(&target, &link).is_err() {
            return;
        }
        let (_, run_dir) = prepare_run_directory(directory.path().join("runs")).unwrap();
        let error = ingest(&link, &run_dir, IngestLimits::default()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArtifact);
    }
}
