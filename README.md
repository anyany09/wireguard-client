# WireGuard Rust Client

A sleek, lightweight desktop WireGuard client written in Rust (`eframe` + `egui` + `rfd` + `tray-icon`).

## Features

- Import and manage WireGuard `.conf` tunnels
- One-click **Activate / Deactivate** with live status indicator
- Native **menu bar / system tray** icon with quick tunnel toggle
- **Hide to tray** when closing the window (`Quit` from tray exits cleanly)
- Optional **one-click passwordless toggle** on macOS (scoped `sudoers` rule for `wg-quick up/down` only)
- Copyable `Public key`, `Peer Public key`, and `Endpoint`
- Live external IP readout

## Security

- Private keys and preshared keys are **never** displayed, logged, or passed on the command line
- Imported configs are stored with `0600` permissions (created atomically on Unix)
- Blocks dangerous `wg-quick` shell hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`)
- Rejects symlinks, non-regular files, path traversal outside the managed `tunnels/` directory, and files > 64 KiB
- Validates public IP responses as strict IPv4 addresses

## Platforms

| Platform | Status | Notes |
| --- | --- | --- |
| **macOS** (`x86_64` & `arm64`) | Supported | Uses `wireguard-tools` (`wg-quick`). Install via `brew install wireguard-tools`. |
| **Linux** (`x86_64`) | Supported | Uses `wg-quick` via `pkexec`. Requires `wireguard-tools` and `polkit`. |
| **Windows** (`x86_64`) | Supported | Uses `wireguard.exe /installtunnelservice` & `/uninstalltunnelservice`. Requires WireGuard for Windows. |
| **Android / iPhone (iOS)** | Not built by this crate | Mobile VPN apps require native `VpnService` (Android) or `NEPacketTunnelProvider` + Apple Developer account (iOS). Use the official WireGuard mobile app with the same `.conf` / QR code. |

## Build from source

```bash
cargo build --release
```

## Releases

Push a version tag to trigger automated GitHub Actions builds for macOS (`x86_64` & `arm64`), Linux (`x86_64`), and Windows (`x86_64`):

```bash
git tag v0.1.0
git push origin v0.1.0
```
