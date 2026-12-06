use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{PatcherError, Result};
use crate::native::host::Arch;

const MANIFEST_URL: &str = "https://updates.discord.com/distributions/phoenix/manifests/latest";
const EXPECTED_CDN_PREFIX: &str = "https://development.dl2.discordapp.net";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Osx,
    Win,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::Osx => "osx",
            Platform::Win => "win",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Platform::Linux => "Linux",
            Platform::Osx => "macOS",
            Platform::Win => "Windows",
        }
    }

    pub fn executable_paths(&self) -> &'static [&'static str] {
        match self {
            Platform::Linux => &["bin/DiscordDevelopment", "bin/discord-phoenix"],
            Platform::Osx => &[
                "Discord Development.app/Contents/MacOS/Discord Development",
                "Discord Phoenix.app/Contents/MacOS/Discord",
            ],
            Platform::Win => &["DiscordDevelopment.exe", "Discord.exe"],
        }
    }

    pub fn app_bundle_names(&self) -> &'static [&'static str] {
        match self {
            Platform::Osx => &["Discord Development.app", "Discord Phoenix.app"],
            Platform::Linux | Platform::Win => &[],
        }
    }

    pub fn host_default() -> Option<Self> {
        if cfg!(target_os = "windows") {
            Some(Platform::Win)
        } else if cfg!(target_os = "macos") {
            Some(Platform::Osx)
        } else if cfg!(target_os = "linux") {
            Some(Platform::Linux)
        } else {
            None
        }
    }
}

impl Arch {
    pub fn host_default() -> Option<Self> {
        if cfg!(target_arch = "x86_64") {
            Some(Arch::X64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Arch::Arm64)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct DesktopPackage {
    pub platform: Platform,
    pub arch: Arch,
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

impl DesktopPackage {
    pub fn default_output_dir(&self) -> String {
        format!(
            "discord-phoenix-{}-{}-{}",
            self.version,
            self.platform.as_str(),
            self.arch.as_str()
        )
    }
}

#[derive(Debug, Deserialize)]
struct ManifestResponse {
    full: Option<ManifestFull>,
}

#[derive(Debug, Deserialize)]
struct ManifestFull {
    host_version: Vec<u64>,
    package_sha256: String,
    package_size: u64,
    url: String,
}

pub fn fetch_desktop_package(platform: Platform, arch: Arch) -> Result<DesktopPackage> {
    let url = format!(
        "{MANIFEST_URL}?platform={}&arch={}&channel=development",
        platform.as_str(),
        arch.as_str()
    );
    let response = ureq::get(&url)
        .call()
        .map_err(|e| PatcherError::Http(format!("Discord manifest request failed: {e}")))?;

    let manifest: ManifestResponse = response
        .into_json()
        .map_err(|e| PatcherError::Manifest(format!("Could not parse manifest JSON: {e}")))?;

    let full = manifest
        .full
        .ok_or_else(|| PatcherError::Manifest("Missing `full` package in manifest.".into()))?;

    if full.host_version.is_empty()
        || full.package_size == 0
        || full.package_sha256.len() != 64
        || !full
            .package_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PatcherError::Manifest(
            "Invalid version, size, or SHA-256 in Discord manifest.".into(),
        ));
    }

    let version = full
        .host_version
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");

    let expected_url = format!(
        "{EXPECTED_CDN_PREFIX}/distro/phoenix/development/{}/{}/{}/full.distro",
        platform.as_str(),
        arch.as_str(),
        version
    );
    if full.url != expected_url {
        return Err(PatcherError::Manifest(format!(
            "Unexpected package URL in Discord manifest: {}",
            full.url
        )));
    }

    Ok(DesktopPackage {
        platform,
        arch,
        version,
        url: full.url,
        sha256: full.package_sha256,
        size: full.package_size,
    })
}

/// Parses either a 64-char hex SHA-256 digest or an SRI hash (`sha256-<base64>`).
pub fn parse_sha256(value: &str) -> Result<String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(value.to_ascii_lowercase());
    }
    if let Some(b64) = value.strip_prefix("sha256-") {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| {
                PatcherError::InvalidSha256(
                    "--sha256 must be a 64-character hex digest or a sha256-<base64> SRI hash."
                        .into(),
                )
            })?;
        if decoded.len() == 32 {
            return Ok(hex::encode(decoded));
        }
    }
    Err(PatcherError::InvalidSha256(
        "--sha256 must be a 64-character hex digest or a sha256-<base64> SRI hash.".into(),
    ))
}

struct HashingProgressReader<R, F> {
    inner: R,
    hasher: Sha256,
    total_read: u64,
    on_bytes: F,
}

impl<R: Read, F: FnMut(u64)> HashingProgressReader<R, F> {
    fn new(inner: R, on_bytes: F) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            total_read: 0,
            on_bytes,
        }
    }

    fn drain_and_finish(mut self) -> io::Result<String> {
        let mut sink = [0u8; 16 * 1024];
        loop {
            let n = self.inner.read(&mut sink)?;
            if n == 0 {
                break;
            }
            self.hasher.update(&sink[..n]);
            self.total_read += n as u64;
            (self.on_bytes)(self.total_read);
        }
        Ok(hex::encode(self.hasher.finalize()))
    }
}

impl<R: Read, F: FnMut(u64)> Read for HashingProgressReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.total_read += n as u64;
            (self.on_bytes)(self.total_read);
        }
        Ok(n)
    }
}

/// Streams a Brotli-compressed `.distro` stream into a `.tar` file while verifying SHA-256.
pub fn decompress_distro_to_tar<R: Read>(
    reader: R,
    expected_sha256: Option<&str>,
    tar_path: &Path,
    on_bytes: impl FnMut(u64),
) -> Result<String> {
    let hashing = HashingProgressReader::new(reader, on_bytes);
    let mut decoder = brotli::Decompressor::new(hashing, 64 * 1024);
    let mut out = BufWriter::with_capacity(256 * 1024, File::create(tar_path)?);
    io::copy(&mut decoder, &mut out)?;
    out.flush()?;
    drop(out);

    let actual = decoder.into_inner().drain_and_finish()?;
    if let Some(expected) = expected_sha256
        && actual != expected
    {
        return Err(PatcherError::Sha256Mismatch {
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(actual)
}

pub fn download_and_unpack(
    pkg: &DesktopPackage,
    tar_path: &Path,
    on_bytes: impl FnMut(u64),
) -> Result<String> {
    let agent = ureq::AgentBuilder::new().redirects(0).build();
    let response = agent
        .get(&pkg.url)
        .call()
        .map_err(|e| PatcherError::Http(format!("Failed to download desktop package: {e}")))?;

    if response.status() != 200 {
        return Err(PatcherError::Http(format!(
            "Discord desktop package returned HTTP {}.",
            response.status()
        )));
    }
    if let Some(len_str) = response.header("content-length")
        && let Ok(len) = len_str.parse::<u64>()
        && len != pkg.size
    {
        return Err(PatcherError::Http(format!(
            "Desktop package Content-Length ({len}) differs from manifest size ({}).",
            pkg.size
        )));
    }

    decompress_distro_to_tar(
        response.into_reader(),
        Some(&pkg.sha256),
        tar_path,
        on_bytes,
    )
}
