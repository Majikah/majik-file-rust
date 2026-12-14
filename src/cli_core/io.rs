//! Filesystem access and transactional output helpers for the native CLI.
//!
//! Reads reject final-component symlinks and non-regular files. Writes use a
//! sibling temporary file and publish only after the caller has completed its
//! cryptographic operation successfully.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use tempfile::{Builder, NamedTempFile};

use crate::core::error::{MajikFileError, Result as FileResult};
use crate::protocol::migration::MigrationSink;
use crate::protocol::v4::MjkbV4StagingSink;

use super::errors::{CliError, CliOutcome};

/// Maximum accepted size of an appended signature trailer when inspecting CLI input.
pub const MAX_SIGNATURE_TRAILER_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum in-memory buffer size used by legacy V1/V2 CLI compatibility decryption.
pub const MAX_LEGACY_BUFFER_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum legacy JSON metadata payload length accepted by CLI parsing.
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;

/// Resolve a CLI path relative to the current working directory.
pub fn resolve_cli_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    }
}

/// Open a regular file without following its final-component symlink.
pub fn open_readonly(path: &Path) -> CliOutcome<File> {
    let display = path.display().to_string();
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| CliError::operation(format!("{display}: {error}")))?;
    if metadata.file_type().is_symlink() {
        return Err(CliError::operation(format!(
            "Refusing to read symlink input: \"{display}\"."
        )));
    }
    if !metadata.is_file() {
        return Err(CliError::operation(format!(
            "Expected a regular file: \"{display}\"."
        )));
    }

    #[cfg(unix)]
    {
        use rustix::fs::{open, Mode, OFlags};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| CliError::operation(format!("{display}: {error}")))?;
        let file = File::from(fd);
        let opened = file.metadata()?;
        if !opened.is_file() {
            return Err(CliError::operation(format!(
                "Input \"{display}\" changed or is not a regular file."
            )));
        }
        Ok(file)
    }

    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path)
            .map_err(|error| CliError::operation(format!("{display}: {error}")))?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(CliError::operation(format!(
                "Refusing to read a Windows reparse point: \"{display}\"."
            )));
        }
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        File::open(path).map_err(CliError::from)
    }
}

/// Read a regular file with a strict byte ceiling and fallible allocation.
pub fn read_file_limited(path: &Path, max_bytes: u64) -> CliOutcome<Vec<u8>> {
    let mut file = open_readonly(path)?;
    let length = file.metadata()?.len();
    if length > max_bytes {
        return Err(CliError::operation(format!(
            "Input \"{}\" exceeds the configured limit of {max_bytes} bytes.",
            path.display()
        )));
    }
    let probe_limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| CliError::usage("Configured read limit is out of range."))?;
    let mut reader = (&mut file).take(probe_limit);
    let mut output = Vec::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let next_len = output
            .len()
            .checked_add(read)
            .ok_or_else(|| CliError::operation("Input size overflow."))?;
        if next_len as u64 > max_bytes {
            output.fill(0);
            return Err(CliError::operation(format!(
                "Input \"{}\" exceeds the configured limit of {max_bytes} bytes.",
                path.display()
            )));
        }
        output.try_reserve(read).map_err(|error| {
            CliError::operation(format!("Unable to allocate input buffer: {error}"))
        })?;
        output.extend_from_slice(&chunk[..read]);
    }
    Ok(output)
}

/// Read the size of an input file after applying the CLI's safe-open policy.
pub fn file_len(path: &Path) -> CliOutcome<u64> {
    let file = open_readonly(path)?;
    Ok(file.metadata()?.len())
}

/// Read exactly count bytes at an absolute file offset, without reading the body.
pub fn read_prefix_at(file: &mut File, offset: u64, count: usize) -> CliOutcome<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; count];
    file.read_exact(&mut bytes)
        .map_err(|error| CliError::operation(format!("Truncated container metadata: {error}")))?;
    Ok(bytes)
}

/// Locate and bound an optional MJKS trailer. Returns (container body bytes, attached).
pub fn mjkb_body_len(file: &mut File) -> CliOutcome<(u64, bool)> {
    let total = file.metadata()?.len();
    if total < 8 {
        return Ok((total, false));
    }
    let footer = read_prefix_at(file, total - 8, 8)?;
    if &footer[4..8] != b"MJKS" {
        return Ok((total, false));
    }
    let signature_len = u32::from_be_bytes(footer[0..4].try_into().unwrap()) as u64;
    if signature_len == 0 || signature_len > MAX_SIGNATURE_TRAILER_BYTES {
        return Err(CliError::operation(
            "Malformed MJKS trailer: invalid signature length.",
        ));
    }
    let trailer_len = signature_len
        .checked_add(8)
        .ok_or_else(|| CliError::operation("Malformed MJKS trailer: length overflow."))?;
    let body_len = total
        .checked_sub(trailer_len)
        .filter(|length| *length >= 21)
        .ok_or_else(|| {
            CliError::operation("Malformed MJKS trailer: signature extends past the file.")
        })?;
    Ok((body_len, true))
}

/// A sibling temporary output. The commit operation is the only operation that publishes it.
pub struct AtomicOutput {
    target: PathBuf,
    temp: Option<NamedTempFile>,
    overwrite: bool,
}

impl AtomicOutput {
    /// Create an atomic output transaction for the target path and overwrite policy.
    pub fn new(target: &Path, overwrite: bool) -> CliOutcome<Self> {
        let target = resolve_cli_path(target);
        let parent = target
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        if target.exists() && !overwrite {
            return Err(CliError::operation(format!(
                "Output already exists: \"{}\" (use --overwrite to replace it).",
                target.display()
            )));
        }
        let temp = Builder::new()
            .prefix(".mjkb-")
            .suffix(".partial")
            .tempfile_in(parent)
            .map_err(|error| {
                CliError::operation(format!("Unable to create temporary output: {error}"))
            })?;
        Ok(Self {
            target,
            temp: Some(temp),
            overwrite,
        })
    }

    /// Return the final target path associated with this output transaction.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// Flush, sync and atomically publish the staged file.
    pub fn commit(&mut self) -> io::Result<()> {
        let temp = self
            .temp
            .take()
            .ok_or_else(|| io::Error::other("temporary output is already closed"))?;
        temp.as_file().sync_all()?;
        let persisted = if self.overwrite {
            temp.persist(&self.target)
        } else {
            temp.persist_noclobber(&self.target)
        };
        persisted.map(|_| ()).map_err(|error| error.error)
    }

    /// Abort the output transaction and remove any staged destination.
    pub fn abort(&mut self) {
        self.temp.take();
    }
}

impl Write for AtomicOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.temp
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "output is already closed"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.temp
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "output is already closed"))?
            .flush()
    }
}

impl MjkbV4StagingSink for AtomicOutput {
    fn write(&mut self, bytes: &[u8]) -> FileResult<()> {
        self.write_all(bytes).map_err(|error| {
            MajikFileError::decryption_failed(
                "Unable to stage authenticated plaintext output",
                Some(Box::new(error)),
            )
        })
    }

    fn commit(&mut self) -> FileResult<()> {
        AtomicOutput::commit(self).map_err(|error| {
            MajikFileError::decryption_failed(
                "Unable to atomically publish decrypted plaintext",
                Some(Box::new(error)),
            )
        })
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        AtomicOutput::abort(self);
    }
}

impl MigrationSink for AtomicOutput {
    fn commit(&mut self) -> FileResult<()> {
        AtomicOutput::commit(self)
            .map_err(|error| MajikFileError::legacy_migration_failed(Some(Box::new(error))))
    }

    fn abort(&mut self) {
        AtomicOutput::abort(self);
    }
}
