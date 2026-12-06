use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};

use phoenix_patcher::archive::{
    DesktopPatchOptions, ProgressObserver, check_output_destination, extract_and_patch_directory,
    pack_and_patch_zip,
};
use phoenix_patcher::download::{
    Platform, decompress_distro_to_tar, download_and_unpack, fetch_desktop_package, parse_sha256,
};
use phoenix_patcher::error::{PatcherError, Result};
use phoenix_patcher::experiments::patch_experiment_settings;
use phoenix_patcher::native::host::{Arch, patch_phoenix_host};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPlatform {
    Win,
    Osx,
    Linux,
}

impl From<CliPlatform> for Platform {
    fn from(value: CliPlatform) -> Self {
        match value {
            CliPlatform::Win => Platform::Win,
            CliPlatform::Osx => Platform::Osx,
            CliPlatform::Linux => Platform::Linux,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliArch {
    X64,
    Arm64,
}

impl From<CliArch> for Arch {
    fn from(value: CliArch) -> Self {
        match value {
            CliArch::X64 => Arch::X64,
            CliArch::Arm64 => Arch::Arm64,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "phoenix-patcher",
    version,
    about = "Downloads and patches official Discord Phoenix desktop builds (Windows, macOS, Linux)."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    build: BuildArgs,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Download (or read a local .distro) and build a patched Discord Phoenix desktop app
    Build(BuildArgs),

    /// Show the latest official Discord Phoenix desktop build metadata without downloading
    Info {
        #[arg(long, value_enum)]
        platform: Option<CliPlatform>,

        #[arg(long, alias = "architecture", value_enum)]
        arch: Option<CliArch>,
    },

    /// Patch an existing local Discord Phoenix executable in place (with .bak backup)
    PatchFile {
        /// Path to DiscordDevelopment.exe, DiscordDevelopment, or Discord Development binary
        executable: PathBuf,

        /// Skip enabling the Experiments panel in Settings
        #[arg(long)]
        no_experiments: bool,

        /// Do not create a .bak backup of the original executable
        #[arg(long)]
        no_backup: bool,
    },

    /// Restore an executable from its .bak backup created by patch-file
    Restore {
        /// Path to the patched executable
        executable: PathBuf,
    },
}

#[derive(Debug, Args)]
struct BuildArgs {
    /// Target desktop platform (defaults to current OS)
    #[arg(long, value_enum)]
    platform: Option<CliPlatform>,

    /// Target CPU architecture (defaults to current CPU)
    #[arg(long, alias = "architecture", value_enum)]
    arch: Option<CliArch>,

    /// Patch an already-downloaded full.distro archive offline
    #[arg(long, value_name = "FILE.distro")]
    input: Option<PathBuf>,

    /// Expected SHA-256 digest (hex or sha256-<base64> SRI) for --input
    #[arg(long, requires = "input")]
    sha256: Option<String>,

    /// Output directory, or a .zip path to write a ZIP archive
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Replace existing output directory or ZIP file
    #[arg(short, long)]
    force: bool,

    /// Skip enabling the Experiments panel in Settings
    #[arg(long)]
    no_experiments: bool,

    /// Store ZIP entries without deflate compression (faster ZIP output)
    #[arg(long)]
    no_compress: bool,

    /// Skip automatic ad-hoc codesign when extracting a macOS app on macOS
    #[arg(long)]
    no_codesign: bool,
}

struct BarObserver {
    bar: ProgressBar,
}

impl BarObserver {
    fn new(total: u64) -> Self {
        let bar = ProgressBar::new(total);
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} [{bar:32.cyan/blue}] {bytes}/{total_bytes} {msg}",
            )
            .unwrap()
            .progress_chars("=> "),
        );
        Self { bar }
    }
}

impl ProgressObserver for BarObserver {
    fn on_status(&mut self, message: &str, completed: u64, total: u64) {
        if total > 0 && self.bar.length() != Some(total) {
            self.bar.set_length(total);
        }
        self.bar.set_position(completed.min(total));
        self.bar.set_message(message.to_string());
    }

    fn on_warning(&mut self, message: &str) {
        self.bar.println(format!("warning: {message}"));
    }
}

fn resolve_target(
    platform: Option<CliPlatform>,
    arch: Option<CliArch>,
) -> Result<(Platform, Arch)> {
    let platform = platform
        .map(Platform::from)
        .or_else(Platform::host_default)
        .ok_or_else(|| {
            PatcherError::Manifest("Unable to detect host platform; pass --platform.".into())
        })?;
    let arch = arch
        .map(Arch::from)
        .or_else(Arch::host_default)
        .ok_or_else(|| {
            PatcherError::Manifest("Unable to detect host architecture; pass --arch.".into())
        })?;
    Ok((platform, arch))
}

fn format_mib(bytes: u64) -> String {
    format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn run_info(platform: Option<CliPlatform>, arch: Option<CliArch>) -> Result<()> {
    let (platform, arch) = resolve_target(platform, arch)?;
    let pkg = fetch_desktop_package(platform, arch)?;
    println!("Platform: {} ({})", pkg.platform.display_name(), pkg.platform.as_str());
    println!("Arch:     {}", pkg.arch.as_str());
    println!("Version:  {}", pkg.version);
    println!("Size:     {} ({} bytes)", format_mib(pkg.size), pkg.size);
    println!("SHA-256:  {}", pkg.sha256);
    println!("URL:      {}", pkg.url);
    Ok(())
}

fn run_build(args: BuildArgs) -> Result<()> {
    let (platform, arch) = resolve_target(args.platform, args.arch)?;
    let expected_sha256 = match &args.sha256 {
        Some(raw) => Some(parse_sha256(raw)?),
        None => None,
    };

    let mut fetched_pkg = None;
    let output_path = match args.output {
        Some(path) => path,
        None => {
            if args.input.is_some() {
                PathBuf::from(format!(
                    "discord-phoenix-{}-{}",
                    platform.as_str(),
                    arch.as_str()
                ))
            } else {
                println!(
                    "Fetching latest Discord Phoenix manifest for {} ({})...",
                    platform.display_name(),
                    arch.as_str()
                );
                let pkg = fetch_desktop_package(platform, arch)?;
                let default_name = pkg.default_output_dir();
                fetched_pkg = Some(pkg);
                PathBuf::from(default_name)
            }
        }
    };

    let is_zip = output_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    check_output_destination(&output_path, args.force, !is_zip)?;

    let temp_dir = tempfile::Builder::new()
        .prefix("discord-phoenix-")
        .tempdir()?;
    let tar_path = temp_dir.path().join("full.tar");

    if let Some(input_path) = &args.input {
        let meta = fs::metadata(input_path).map_err(|_| {
            PatcherError::Archive(format!("Input archive not found: {}", input_path.display()))
        })?;
        if !meta.is_file() {
            return Err(PatcherError::Archive(format!(
                "Input path is not a file: {}",
                input_path.display()
            )));
        }
        let bar = ProgressBar::new(meta.len());
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}) {msg}",
            )
            .unwrap()
            .progress_chars("=> "),
        );
        bar.set_message("Unpacking local .distro...");
        let file = BufReader::with_capacity(256 * 1024, File::open(input_path)?);
        let digest = decompress_distro_to_tar(
            file,
            expected_sha256.as_deref(),
            &tar_path,
            |read| bar.set_position(read),
        )?;
        bar.finish_with_message(format!("Unpacked (SHA-256: {}...)", &digest[..12]));
    } else {
        let pkg = match fetched_pkg {
            Some(p) => p,
            None => fetch_desktop_package(platform, arch)?,
        };
        println!(
            "Downloading Discord Phoenix {} for {} {} ({})...",
            pkg.version,
            pkg.platform.display_name(),
            pkg.arch.as_str(),
            format_mib(pkg.size)
        );
        let bar = ProgressBar::new(pkg.size);
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
            )
            .unwrap()
            .progress_chars("=> "),
        );
        bar.set_message("Downloading & decompressing...");
        download_and_unpack(&pkg, &tar_path, |read| bar.set_position(read))?;
        bar.finish_with_message("Downloaded and verified SHA-256");
    }

    let tar_size = fs::metadata(&tar_path)?.len();
    let mut observer = BarObserver::new(tar_size);
    let options = DesktopPatchOptions {
        experiments: !args.no_experiments,
        compress_zip: !args.no_compress,
    };

    let summary = if is_zip {
        pack_and_patch_zip(
            &tar_path,
            platform,
            arch,
            &output_path,
            args.force,
            &options,
            &mut observer,
        )?
    } else {
        extract_and_patch_directory(
            &tar_path,
            platform,
            arch,
            &output_path,
            args.force,
            &options,
            &mut observer,
        )?
    };
    observer
        .bar
        .finish_with_message("Desktop patch complete");

    println!();
    println!(
        "Patched {} ({}, {}) at file offset 0x{:x} ({} bytes)",
        summary.executable_name,
        summary.host_patch.format,
        summary.host_patch.arch.as_str(),
        summary.host_patch.file_offset,
        summary.host_patch.length
    );
    if let Some(exp) = summary.experiments_patch {
        println!(
            "Enabled Experiments in Settings at file offset 0x{:x} ({} bytes)",
            exp.file_offset, exp.entry_size
        );
    }
    println!(
        "Wrote {} files to {}",
        summary.files_processed,
        output_path.display()
    );

    if platform == Platform::Osx {
        handle_macos_codesign(&output_path, is_zip, args.no_codesign);
    }

    Ok(())
}

fn handle_macos_codesign(output_path: &Path, is_zip: bool, no_codesign: bool) {
    if cfg!(target_os = "macos") && !is_zip && !no_codesign {
        for bundle_name in Platform::Osx.app_bundle_names() {
            let bundle = output_path.join(bundle_name);
            if bundle.exists() {
                println!("Applying ad-hoc code signature to {}...", bundle.display());
                match Command::new("codesign")
                    .args(["--force", "--deep", "--sign", "-"])
                    .arg(&bundle)
                    .status()
                {
                    Ok(status) if status.success() => {
                        println!("Ad-hoc code signature applied.");
                    }
                    Ok(status) => {
                        eprintln!(
                            "warning: codesign exited with {status}. You may need to run: codesign --force --deep --sign - \"{}\"",
                            bundle.display()
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "warning: could not run codesign ({err}). Run manually: codesign --force --deep --sign - \"{}\"",
                            bundle.display()
                        );
                    }
                }
                return;
            }
        }
    } else {
        eprintln!(
            "note: patching invalidates Discord's macOS code signature. On macOS, run `codesign --force --deep --sign - \"<App>.app\"` before launching."
        );
    }
}

fn backup_path_for(executable: &Path) -> PathBuf {
    let mut os = executable.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn run_patch_file(executable: &Path, no_experiments: bool, no_backup: bool) -> Result<()> {
    let mut bytes = fs::read(executable)?;
    let original_sha256 = sha256_hex(&bytes);
    let backup_path = backup_path_for(executable);

    if !no_backup && !backup_path.exists() {
        fs::write(&backup_path, &bytes)?;
        let verify_bytes = fs::read(&backup_path)?;
        if sha256_hex(&verify_bytes) != original_sha256 {
            let _ = fs::remove_file(&backup_path);
            return Err(PatcherError::Archive(
                "Backup verification failed (SHA-256 mismatch); aborting patch.".into(),
            ));
        }
        println!(
            "Created verified backup at {} (SHA-256: {}...)",
            backup_path.display(),
            &original_sha256[..16]
        );
    }

    let report = patch_phoenix_host(&mut bytes, None)?;
    if report.already_patched {
        println!(
            "{} is already access-gate patched ({}, {}, offset 0x{:x}).",
            executable.display(),
            report.format,
            report.arch.as_str(),
            report.file_offset
        );
    } else {
        println!(
            "Patched access gate in {} ({}, {}) at file offset 0x{:x} ({} bytes).",
            executable.display(),
            report.format,
            report.arch.as_str(),
            report.file_offset,
            report.length
        );
    }

    let mut exp_patched = false;
    if !no_experiments {
        match patch_experiment_settings(&mut bytes) {
            Ok(exp) => {
                exp_patched = !exp.already_patched;
                if exp.already_patched {
                    println!(
                        "Experiments in Settings already patched (offset 0x{:x}).",
                        exp.file_offset
                    );
                } else {
                    println!(
                        "Enabled Experiments in Settings at file offset 0x{:x} ({} bytes).",
                        exp.file_offset, exp.entry_size
                    );
                }
            }
            Err(err) => {
                eprintln!("warning: could not enable Experiments in Settings: {err}");
            }
        }
    }

    if !report.already_patched || exp_patched {
        let parent = executable
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".phoenix-patch-")
            .tempfile_in(parent)?;
        std::io::Write::write_all(&mut tmp, &bytes)?;
        std::io::Write::flush(&mut tmp)?;
        let perms = fs::metadata(executable)?.permissions();
        tmp.as_file().set_permissions(perms)?;
        tmp.persist(executable)
            .map_err(|e| PatcherError::Io(e.error))?;
        println!(
            "Saved patched executable (SHA-256: {}...).",
            &sha256_hex(&bytes)[..16]
        );
    }

    Ok(())
}

fn run_restore(executable: &Path) -> Result<()> {
    let backup_path = backup_path_for(executable);
    if !backup_path.is_file() {
        return Err(PatcherError::Archive(format!(
            "Backup file not found: {}",
            backup_path.display()
        )));
    }
    let backup_bytes = fs::read(&backup_path)?;
    let expected_sha = sha256_hex(&backup_bytes);
    fs::write(executable, &backup_bytes)?;
    let restored_bytes = fs::read(executable)?;
    if sha256_hex(&restored_bytes) != expected_sha {
        return Err(PatcherError::Archive(
            "Restored file SHA-256 verification failed.".into(),
        ));
    }
    fs::remove_file(&backup_path)?;
    println!(
        "Restored {} from backup (SHA-256: {}...).",
        executable.display(),
        &expected_sha[..16]
    );
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Commands::Build(args)) => run_build(args),
        Some(Commands::Info { platform, arch }) => run_info(platform, arch),
        Some(Commands::PatchFile {
            executable,
            no_experiments,
            no_backup,
        }) => run_patch_file(&executable, no_experiments, no_backup),
        Some(Commands::Restore { executable }) => run_restore(&executable),
        None => run_build(cli.build),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
