# WireGuard Rust Client

[![Release](https://img.shields.io/github/v/release/anyany09/wireguard-client?color=22c55e&label=release)](https://github.com/anyany09/wireguard-client/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-informational)

A clean, lightweight desktop WireGuard client written in Rust (`eframe` + `egui` + `rfd` + `tray-icon`).

![WireGuard Rust Client screenshot](assets/screenshot.png)

## Why This App?

On macOS, the official WireGuard GUI is only distributed through the **Mac App Store**.  
**WireGuard Rust Client** is made for users who:

- Are on an **older or unsupported macOS version** where the App Store app won't install or update
- **Don't want to use the Mac App Store** or sign in with an Apple ID
- Want a simple, fast, open-source GUI wrapper around `wireguard-tools` (`wg-quick`)

It works completely standalone — just download the release, install `wireguard-tools` via Homebrew, import your `.conf` file, and toggle your tunnel with one click.

## Features

- Import and manage WireGuard `.conf` tunnels
- One-click **Activate / Deactivate** with live connection status
- Native **menu bar / system tray** icon with quick tunnel toggle
- **Background mode:** closing the window (`×`) hides it to the menu bar (`Quit` from tray exits cleanly)
- Optional **one-click passwordless toggle** on macOS (creates a scoped `/etc/sudoers.d/wg-client` rule for `wg-quick up/down` only)
- One-click copy for `Public key`, `Peer Public key`, and `Endpoint`
- Live external IP readout

## Security

- Private keys and preshared keys are **never** displayed, logged, or passed on the command line
- Imported configs are created atomically with `0600` permissions on Unix
- Blocks `wg-quick` shell hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`) to prevent arbitrary root command execution from untrusted configs
- Rejects symlinks, non-regular files, path traversal outside the managed `tunnels/` directory, and files larger than 64 KiB
- Validates public IP responses as strict IPv4 addresses

## Platforms

| Platform | Status | Requirements |
| --- | --- | --- |
| **macOS** (`x86_64` & `arm64`) | Supported | `brew install wireguard-tools` (no App Store required) |
| **Linux** (`x86_64`) | Supported | `wireguard-tools` and `polkit` (`pkexec`) |
| **Windows** (`x86_64`) | Supported | WireGuard for Windows (`wireguard.exe`) |
| **Android / iPhone (iOS)** | Not included | Mobile VPN apps require native `VpnService` (Android) or `NEPacketTunnelProvider` + Apple Developer account (iOS). Use the official WireGuard mobile app with the same `.conf` / QR code. |

## Quick Start (macOS)

1. Install WireGuard CLI tools (no App Store needed):
   ```bash
   brew install wireguard-tools
   ```
2. Download `wg-client-macos-x86_64.zip` (Intel) or `wg-client-macos-arm64.zip` (Apple Silicon) from the **Releases** page.
3. Unzip and move **`WireGuard Rust Client.app`** to `/Applications/`.
4. Open the app, click **`+ Import Tunnel`**, select your `.conf` file, and click **`Activate`**.
5. *(Optional)* Click **`Enable 1-Click Toggle`** in the bottom bar once so you aren't prompted for your password on every toggle.

## Build from Source

```bash
cargo build --release
```

## Releases

Push a version tag to trigger automated GitHub Actions builds for macOS (`x86_64` & `arm64`), Linux (`x86_64`), and Windows (`x86_64`):

```bash
git tag v0.1.0
git push origin v0.1.0
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
