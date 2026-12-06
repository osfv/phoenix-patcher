# PhoenixPatcher

A native Rust CLI that downloads official Discord Phoenix desktop builds directly from Discord's CDN, verifies SHA-256 checksums, and applies the client-side access-gate patch (plus optional Experiments settings unlock) for **Windows**, **macOS**, and **Linux** (`x64` and `arm64`).

## Features

- **Cross-platform binary patching**: Parses 64-bit PE (Windows), Mach-O (macOS, including dyld chained fixups and `LC_FUNCTION_STARTS`), and ELF (Linux, including RELA/packed relocations and `.eh_frame_hdr`/`.eh_frame`) on both `x64` and `arm64`.
- **Verified downloads**: Fetches the latest manifest from Discord's distribution server, streams Brotli decompression while computing SHA-256, and verifies the digest before extracting.
- **Experiments unlock**: Optionally enables the Experiments panel in Settings (disable with `--no-experiments`).
- **Directory or ZIP output**: Extracts atomically to a directory (with safe staging/rollback) or packages straight into a `.zip` file.
- **Offline & in-place support**: Patch an already-downloaded `full.distro` offline (`--input`), or patch/restore a local Phoenix executable in place (`patch-file` / `restore`).
- **macOS ad-hoc signing**: Automatically re-signs patched `.app` bundles with `codesign --force --deep --sign -` when extracting on macOS.

## Download

Grab a prebuilt binary from the [latest release](https://github.com/osfv/phoenix-patcher/releases/latest) — no Rust or Node.js required:

- **Windows (x64):** `phoenix-patcher-windows-x64.exe`
- **macOS (Apple Silicon):** `phoenix-patcher-macos-arm64.tar.gz`
- **macOS (Intel):** `phoenix-patcher-macos-x64.tar.gz`
- **Linux (x64):** `phoenix-patcher-linux-x64.tar.gz`

## Build from source

Requires Rust 1.85+ (edition 2024):

```sh
cargo build --release
```

The standalone binary is written to `target/release/phoenix-patcher` (`phoenix-patcher.exe` on Windows).

## Usage

### Download & patch the latest build for this machine

```sh
phoenix-patcher
```

### Cross-platform / ZIP output

```sh
# Download and patch macOS ARM64 build into a ZIP archive
phoenix-patcher --platform osx --arch arm64 --output phoenix-macos-arm64.zip

# Download and patch Linux x64 build into a custom directory (replacing existing)
phoenix-patcher --platform linux --arch x64 --output ./discord-phoenix --force
```

### Inspect the latest build without downloading

```sh
phoenix-patcher info --platform win --arch x64
```

### Patch an already-downloaded `full.distro` offline

```sh
phoenix-patcher --input full.distro --sha256 <hex-or-sri> --output ./discord-phoenix
```

### Patch or restore a local Phoenix executable

```sh
phoenix-patcher patch-file path/to/DiscordDevelopment.exe
phoenix-patcher restore path/to/DiscordDevelopment.exe
```
