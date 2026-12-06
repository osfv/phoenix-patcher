use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::download::Platform;
use crate::error::{PatcherError, Result};
use crate::experiments::{ExperimentsPatchReport, patch_experiment_settings};
use crate::native::host::{Arch, PatchReport, patch_phoenix_host};

#[derive(Debug, Clone)]
pub struct DesktopPatchOptions {
    pub experiments: bool,
    pub compress_zip: bool,
}

impl Default for DesktopPatchOptions {
    fn default() -> Self {
        Self {
            experiments: true,
            compress_zip: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArchivePatchSummary {
    pub executable_name: String,
    pub host_patch: PatchReport,
    pub experiments_patch: Option<ExperimentsPatchReport>,
    pub files_processed: usize,
}

pub trait ProgressObserver {
    fn on_status(&mut self, message: &str, completed: u64, total: u64);
    fn on_warning(&mut self, message: &str);
}

pub struct NoopObserver;
impl ProgressObserver for NoopObserver {
    fn on_status(&mut self, _: &str, _: u64, _: u64) {}
    fn on_warning(&mut self, _: &str) {}
}

fn tar_string(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn tar_octal(field: &[u8]) -> Result<u64> {
    let raw = tar_string(field);
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(PatcherError::Archive(format!(
            "Invalid octal field in tar header: `{trimmed}`."
        )));
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|e| PatcherError::Archive(format!("Invalid octal value in tar header: {e}")))
}

fn validate_entry_path(name: &str) -> Result<Vec<&str>> {
    if name.is_empty() || name.contains(['\\', ':', '\0']) {
        return Err(PatcherError::Archive(format!(
            "Invalid desktop file path: {name}"
        )));
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts
        .iter()
        .any(|&p| p.is_empty() || p == "." || p == "..")
    {
        return Err(PatcherError::Archive(format!(
            "Unsafe desktop file path: {name}"
        )));
    }
    if cfg!(windows) && parts.iter().any(|p| p.ends_with(' ') || p.ends_with('.')) {
        return Err(PatcherError::Archive(format!(
            "Invalid Windows file path: {name}"
        )));
    }
    Ok(parts)
}

fn skip_exact<R: Read>(reader: &mut R, mut count: u64) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    while count > 0 {
        let to_read = (count as usize).min(buf.len());
        reader.read_exact(&mut buf[..to_read])?;
        count -= to_read as u64;
    }
    Ok(())
}

fn copy_exact<R: Read + ?Sized, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    mut on_chunk: impl FnMut(u64),
) -> io::Result<()> {
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        reader.read_exact(&mut buf[..to_read])?;
        writer.write_all(&buf[..to_read])?;
        remaining -= to_read as u64;
        copied += to_read as u64;
        on_chunk(copied);
    }
    Ok(())
}

fn process_tar<F>(
    tar_path: &Path,
    platform: Platform,
    arch: Arch,
    options: &DesktopPatchOptions,
    observer: &mut dyn ProgressObserver,
    mut handle_entry: F,
) -> Result<ArchivePatchSummary>
where
    F: FnMut(
        &str,
        &[&str],
        u32,
        u64,
        u64,
        u64,
        &mut dyn Read,
        &mut dyn ProgressObserver,
    ) -> Result<()>,
{
    let total = fs::metadata(tar_path)?.len();
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(tar_path)?);
    let executable_paths = platform.executable_paths();
    let mut seen_names = HashSet::new();
    let mut long_name: Option<String> = None;
    let mut offset = 0u64;
    let mut header = [0u8; 512];
    let mut host_patch: Option<(String, PatchReport)> = None;
    let mut experiments_patch: Option<ExperimentsPatchReport> = None;
    let mut files_processed = 0usize;

    loop {
        reader.read_exact(&mut header).map_err(|e| {
            PatcherError::Archive(format!("Incomplete desktop tar archive: {e}"))
        })?;
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let expected_checksum = tar_octal(&header[148..156])?;
        let mut checksum_buf = header;
        checksum_buf[148..156].fill(b' ');
        let actual_checksum: u64 = checksum_buf.iter().map(|&b| b as u64).sum();
        if actual_checksum != expected_checksum {
            return Err(PatcherError::Archive(
                "Invalid desktop tar header checksum.".into(),
            ));
        }

        let size = tar_octal(&header[124..136])?;
        let padding = (512 - (size % 512)) % 512;
        let entry_start = offset + 512;
        offset = entry_start + size + padding;
        let typeflag = header[156];

        if typeflag == b'L' {
            let mut name_bytes = vec![0u8; size as usize];
            reader.read_exact(&mut name_bytes)?;
            long_name = Some(tar_string(&name_bytes));
            skip_exact(&mut reader, padding)?;
            continue;
        }

        let path = long_name.take().unwrap_or_else(|| tar_string(&header[0..100]));
        if path == "delta_manifest.json" {
            skip_exact(&mut reader, size + padding)?;
            continue;
        }

        let Some(name) = path.strip_prefix("files/") else {
            return Err(PatcherError::Archive(format!(
                "Unexpected desktop tar entry: {path}"
            )));
        };
        if typeflag != 0 && typeflag != b'0' {
            return Err(PatcherError::Archive(format!(
                "Unexpected desktop tar entry type 0x{typeflag:02x}: {path}"
            )));
        }

        let parts = validate_entry_path(name)?;
        if !seen_names.insert(name.to_string()) {
            return Err(PatcherError::Archive(format!(
                "Duplicate desktop file in archive: {name}"
            )));
        }

        let permissions = (tar_octal(&header[100..108])? & 0o777) as u32;

        if executable_paths.contains(&name) {
            observer.on_status(&format!("Patching {name}"), entry_start, total);
            let mut exe_bytes = vec![0u8; size as usize];
            reader.read_exact(&mut exe_bytes)?;

            let report = patch_phoenix_host(&mut exe_bytes, Some(arch))?;
            host_patch = Some((name.to_string(), report));

            if options.experiments {
                observer.on_status("Patching Experiments settings...", entry_start, total);
                match patch_experiment_settings(&mut exe_bytes) {
                    Ok(exp_report) => experiments_patch = Some(exp_report),
                    Err(err) => {
                        observer.on_warning(&format!(
                            "Could not enable Experiments in {name}: {err}"
                        ));
                    }
                }
            }

            let mut cursor = io::Cursor::new(&exe_bytes);
            handle_entry(
                name,
                &parts,
                permissions,
                exe_bytes.len() as u64,
                entry_start,
                total,
                &mut cursor,
                observer,
            )?;
        } else {
            let mut limited = (&mut reader).take(size);
            handle_entry(
                name,
                &parts,
                permissions,
                size,
                entry_start,
                total,
                &mut limited,
                observer,
            )?;
            let leftover = limited.limit();
            if leftover > 0 {
                skip_exact(&mut reader, leftover)?;
            }
        }

        skip_exact(&mut reader, padding)?;
        files_processed += 1;
    }

    let (executable_name, host_patch) = host_patch.ok_or_else(|| {
        PatcherError::Archive(format!(
            "Archive is missing expected executable ({}).",
            executable_paths.join(" or ")
        ))
    })?;

    Ok(ArchivePatchSummary {
        executable_name,
        host_patch,
        experiments_patch,
        files_processed,
    })
}

pub fn check_output_destination(destination: &Path, force: bool, expect_dir: bool) -> Result<bool> {
    match fs::symlink_metadata(destination) {
        Ok(meta) => {
            if !force {
                return Err(PatcherError::OutputExists(
                    destination.display().to_string(),
                ));
            }
            if expect_dir && !meta.is_dir() {
                return Err(PatcherError::Archive(format!(
                    "Refusing to replace non-directory `{}` with a directory.",
                    destination.display()
                )));
            }
            if !expect_dir && !meta.is_file() {
                return Err(PatcherError::Archive(format!(
                    "Refusing to replace non-file `{}` with a ZIP file.",
                    destination.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub fn extract_and_patch_directory(
    tar_path: &Path,
    platform: Platform,
    arch: Arch,
    destination: &Path,
    force: bool,
    options: &DesktopPatchOptions,
    observer: &mut dyn ProgressObserver,
) -> Result<ArchivePatchSummary> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let staging_root = tempfile::Builder::new()
        .prefix(".discord-phoenix-")
        .tempdir_in(parent)?;
    let staging_app = staging_root.path().join("app");
    fs::create_dir_all(&staging_app)?;

    let summary = process_tar(
        tar_path,
        platform,
        arch,
        options,
        observer,
        |name, parts, permissions, size, entry_start, total, stream, obs| {
            let mut dest_file = staging_app.clone();
            for part in parts {
                dest_file.push(part);
            }
            if let Some(dir) = dest_file.parent() {
                fs::create_dir_all(dir)?;
            }
            let status = format!("Extracting {name}");
            let mut writer = BufWriter::with_capacity(256 * 1024, File::create(&dest_file)?);
            copy_exact(stream, &mut writer, size, |_| {})?;
            writer.flush()?;
            drop(writer);
            set_unix_permissions(&dest_file, permissions)?;
            obs.on_status(&status, entry_start + size, total);
            Ok(())
        },
    )?;

    let replacing = check_output_destination(destination, force, true)?;
    let backup = staging_root.path().join("previous");
    if replacing {
        fs::rename(destination, &backup)?;
    }

    if let Err(err) = fs::rename(&staging_app, destination) {
        if replacing && let Err(restore_err) = fs::rename(&backup, destination) {
            let kept: PathBuf = staging_root.keep();
            return Err(PatcherError::Archive(format!(
                "Could not replace or restore `{}` ({err}; restore failed: {restore_err}). Previous output kept in `{}`.",
                destination.display(),
                kept.display()
            )));
        }
        return Err(err.into());
    }

    Ok(summary)
}

pub fn pack_and_patch_zip(
    tar_path: &Path,
    platform: Platform,
    arch: Arch,
    destination: &Path,
    force: bool,
    options: &DesktopPatchOptions,
    observer: &mut dyn ProgressObserver,
) -> Result<ArchivePatchSummary> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let staging = tempfile::Builder::new()
        .prefix(".discord-phoenix-zip-")
        .suffix(".tmp")
        .tempfile_in(parent)?;

    let file = staging.as_file().try_clone()?;
    let mut zip_writer = ZipWriter::new(BufWriter::with_capacity(256 * 1024, file));
    let method = if options.compress_zip {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };

    let summary = process_tar(
        tar_path,
        platform,
        arch,
        options,
        observer,
        |name, _parts, permissions, size, entry_start, total, stream, obs| {
            let status = if options.compress_zip {
                format!("Compressing {name}")
            } else {
                format!("Storing {name}")
            };
            let entry_opts = SimpleFileOptions::default()
                .compression_method(method)
                .unix_permissions(0o100000 | permissions);
            zip_writer.start_file(name, entry_opts)?;
            copy_exact(stream, &mut zip_writer, size, |_| {})?;
            obs.on_status(&status, entry_start + size, total);
            Ok(())
        },
    )?;

    zip_writer.finish()?;
    let replacing = check_output_destination(destination, force, false)?;
    if replacing {
        fs::remove_file(destination)?;
    }
    staging
        .persist(destination)
        .map_err(|e| PatcherError::Io(e.error))?;

    Ok(summary)
}

#[cfg(unix)]
fn set_unix_permissions(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_unix_permissions(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}
