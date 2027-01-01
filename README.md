# WinfoomRust

> **Project status: stable release**

HTTP(S) facade proxy in Rust for working with HTTP, SOCKS, and PAC proxies, with a desktop GUI.

Current version: **1.4.1**

**This project is open source and developed with AI assistance.**

![WinfoomRust main window, with the proxy running](WinfoomRust.png)

---

## Table of Contents

- [Overview](#overview)
- [What's New in 1.4.1](#whats-new-in-141)
- [Features](#features)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Logs](#logs)
- [Troubleshooting](#troubleshooting)
- [Architecture](#architecture)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Overview

WinfoomRust is a reimplementation of [Winfoom](https://github.com/ecovaci/winfoom) in Rust.  
The application exposes a local proxy (default `127.0.0.1:3129`) and relays requests to an upstream proxy, handling authentication and connectivity scenarios.

## What's New in 1.4.1

- **PAC errors:** when the PAC script fails for an address, or gives no proxy the application knows, the request now gets a 502 error with the cause. It was sent directly before, without the proxy.
- **PAC and HTTPS proxies:** an `HTTPS proxy:port` answer now uses this proxy, with TLS.
- **Sign-in:** `None` no longer becomes `Windows session (NTLM)` after a restart. If that already happened, select `None` once.
- **Quit:** the application no longer ends with an internal error.

## Features

- Upstream proxy types:
  - `HTTP`
  - `SOCKS4` / `SOCKS5`, with an optional sign-in
  - `PAC` (built-in evaluation via JavaScript engine)
  - `DIRECT`
- Built-in PAC evaluation:
  - Embedded JavaScript engine (`boa_engine`) — **no native dependencies required**
  - Support for local PAC files (`C:\...\proxy.pac`, `file:///...`) and remote ones (`http://...`)
  - Support for standard PAC helpers including temporal ranges (`weekdayRange`, `dateRange`, `timeRange`)
  - Cache with configurable TTL and stale-while-revalidate mechanism
  - When a file gives several proxies, one that cannot be reached is tried last for a while
  - File read again every hour (configurable), and retried when the network is not ready at launch
- List of addresses reached without the proxy (HTTP and SOCKS modes)
- HTTP Auth:
  - Manual `BASIC`: supported
  - `NTLM` / `KERBEROS` + `use_current_credentials = true` (Windows): supported for forwarded HTTP requests and HTTPS `CONNECT` tunnels
  - `NTLM` / `KERBEROS` with manual credentials: not supported
- Streamed uploads and downloads, `docker push` included
- WSL support: optional listener on the WSL network, with ready-to-paste commands for the terminal and Docker
- Password saved with Windows encryption (DPAPI)
- `egui` graphical interface
- Start with Windows (off by default), and a single instance at a time
- Windows notification area (tray):
  - Left click: restore window
  - Right click: `Open` / `Quit` menu
- Daily log rotation + retention
- Windows packaging:
  - Embedded EXE icon (Windows resource)
  - Tray icon embedded in the binary

## Quick Start

### Download (Windows)

Download `winfoomrust.exe` from the [latest release](https://github.com/KilianMahe/WinfoomRust/releases/latest) and run it. There is nothing to install.

To build it yourself, follow the next steps.

### Prerequisites

- Rust `1.95+`
- Windows, Linux, or macOS
- No other dependency on Windows. On Linux, `pkg-config` and the OpenSSL headers (`libssl-dev` on Debian and Ubuntu)

### Build

```bash
cargo build --release
```

Generated binary:

- Windows: `target/release/winfoomrust.exe`
- Linux/macOS: `target/release/winfoomrust`

On Windows, the icon is automatically embedded in the executable.

### Run

```bash
# via cargo
cargo run --release

# or run directly
./target/release/winfoomrust      # Linux/macOS
.\target\release\winfoomrust.exe # Windows
```

## Installation

### Rust

If Rust is not installed:

- Windows:

```powershell
winget install Rustlang.Rustup
```

- Linux/macOS:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### Dependencies

All dependencies are Rust crates managed automatically by Cargo during compilation.

## Usage

1. Launch the application.
2. In **Company proxy**, select the type: `HTTP`, `PAC file`, `SOCKS5`, `SOCKS4` or `None (direct)`.
3. Enter the address and port of the proxy, or the PAC file.
4. For an HTTP proxy or a PAC file, choose the **Sign-in**: `None`, `Windows session (NTLM)`, `Windows session (Kerberos)` or `Password (BASIC)`.
5. Click **Start**. The settings can be changed again after **Stop**.
6. Click **Test** in **Check the connection**.
7. Configure client applications to use `127.0.0.1:3129`.

### PAC Mode

In `PAC` mode, the application directly evaluates the configured PAC file:
- **Remote URL:** `http://proxy.company.com/proxy.pac` or `https://...`
- **Local file:** `C:\Users\...\proxy.pac` or `file:///C:/Users/.../proxy.pac`

Evaluation uses a built-in JavaScript engine (`boa_engine`) that implements all standard PAC functions. The PAC file configured in the application is used directly, independently of system proxy settings, and is downloaded without going through a proxy.

- `HTTPS proxy:port` answers reach the proxy with TLS.
- If the script fails, or gives no proxy the application knows, the request gets an error and is not sent directly.
- The file is read again every hour (`pac_refresh_seconds`, `0` to read it only once). If that fails, the previous one stays in use.
- If the file cannot be loaded when the proxy starts, for example because the network or the VPN is not ready, the application tries again every 10 seconds. Until then, requests get an error and are not sent directly.

### Addresses reached without the proxy

In `HTTP` and `SOCKS` modes, **Without proxy** (`proxy_bypass`) lists the addresses to reach directly, separated by commas. In `PAC` mode, the PAC file decides.

| Entry | Matches |
|-------|---------|
| `company.local` | This name and its subdomains |
| `*.company.local` | Its subdomains only |
| `<local>` | Names without a dot, such as `intranet` |
| `192.168.1.5`, `10.0.0.0/8` | Requests made to this IP address or network |
| `registry.company.local:5000` | This port only |

A name is not resolved to check whether it belongs to a network: list the name too.

### Use from WSL

- If WSL uses the `mirrored` network mode, `127.0.0.1:3129` works from WSL as it is.
- With the default NAT network, tick **Also listen on the WSL network** (`listen_wsl = true`). The proxy then also listens on the Windows address of the WSL network, and not on the local network. Windows may ask to allow it in the firewall.
- **Copy for the terminal** and **Copy for Docker** give the commands to paste in WSL.

### Start with Windows

Tick **Start with Windows** in **File** → **Configuration**, with **Start the proxy when the application opens** and **Open the application minimized** if needed. Opening the application a second time shows the window that is already running.

### Windows Tray

- Closing with `X` minimizes the app to the tray.
- Left click on the tray icon: restores the window.
- Right click: `Open` / `Quit` menu.

## Configuration

The configuration file is saved automatically:

- Windows: `%APPDATA%\winfoom-rust\config.toml`
- Linux/macOS: `~/.config/winfoom-rust/config.toml`

If this file cannot be read, the application says so, copies it to `config.invalid.toml` and starts with the default values.

On Windows, the password is saved encrypted in `proxy_password_protected`: only your Windows account on this computer can read it. A password in plain text in `proxy_password`, from an older version or typed by hand, still works and is encrypted at the next launch. After going back to version 1.2.0 or older, it must be typed again.

On Linux and macOS, the password is saved in plain text.

Example:

```toml
proxy_type = "HTTP"
proxy_host = "proxy.company.com"
proxy_port = 8080
proxy_bypass = "<local>, company.local, 10.0.0.0/8"
local_port = 3129
listen_wsl = false

http_auth_enabled = true
use_current_credentials = true
proxy_username = ""
proxy_password = ""
http_auth_protocol = "NTLM"
allow_insecure_basic = false

proxy_pac_file_location = ""
pac_cache_ttl_seconds = 300
pac_stale_ttl_seconds = 900
pac_refresh_seconds = 3600

socket_timeout = 60
connect_timeout = 20
# Time during which a proxy that cannot be reached is tried after the others, 0 to disable
blacklist_timeout = 200

autostart = false
start_minimized = false
autodetect = false

api_port = 3128
log_level = "info"
```

## Logs

- Quick access: **Help** menu → **Open logs folder**
- Config location: **Help** menu → **Open config folder**
- Rotation: daily
- Default retention: 14 files
- Levels: `trace`, `debug`, `info`, `warn`, `error`

Debug mode:

```bash
RUST_LOG=debug cargo run --release
```

## Troubleshooting

### The local proxy won't start

- Check that the local port is not already in use
- Check the logs

### PAC mode is not working

- Verify that the PAC file URL or path is correct
- Verify that the PAC file is accessible (network or disk)
- Check the logs for JavaScript evaluation errors
- Verify the PAC file syntax (`FindProxyForURL` function expected)

### Authentication errors

- Check the protocol (`BASIC`, `NTLM`, `KERBEROS`)
- Check the credentials mode (`use_current_credentials`)
- `BASIC` is blocked over unencrypted proxies unless `allow_insecure_basic = true`
- Reminder: manual NTLM/Kerberos is not supported

### `docker push` fails

- The Docker daemon sends the images, not your shell: `http_proxy` in a terminal is not enough, the daemon needs its own [proxy configuration](https://docs.docker.com/engine/daemon/proxy/).
- Layers are streamed without a size limit. An upload is only dropped after 10 minutes without any data.

### Compilation errors

- Make sure you have the latest version of Rust: `rustup update`
- Clean and rebuild: `cargo clean` then `cargo build --release`

## Architecture

```text
src/
├── main.rs      # App entry point + window options
├── gui.rs       # Graphical interface (egui/eframe)
├── tray.rs      # Native Windows tray
├── proxy.rs     # Local proxy server + upstream routing
├── relay.rs     # HTTP/1 relaying (streamed bodies)
├── auth.rs      # HTTP Auth / SSPI
├── wsl.rs       # WSL network detection + commands to copy
├── bypass.rs    # Addresses reached without the proxy
├── secret.rs    # Saved password encryption (DPAPI)
├── startup.rs   # Start with Windows + single instance
├── pac.rs       # Built-in PAC evaluator (boa_engine) + cache
└── config.rs    # Config loading/saving
```

### Core Technologies

| Component | Crate | Role |
|-----------|-------|------|
| GUI | `egui` / `eframe` 0.38 | Desktop graphical interface |
| Proxy server | `tokio` 1 | Asynchronous networking, HTTP/1 relaying in `relay.rs` |
| HTTP client | `reqwest` 0.13 | PAC download and connection test |
| PAC evaluation | `boa_engine` 0.22 | Pure Rust JavaScript engine |
| Windows Auth | `windows-sys` 0.101 | SSPI (NTLM/Kerberos), DPAPI |

## Roadmap

- Harden compatibility across multi-proxy environments
- Extend test coverage
- Improve binary distribution (packaging)

## Contributing

Contributions are welcome via issues and pull requests on GitHub.

If you encounter issues, feedback and bug reports are appreciated.

## License

Apache-2.0 (see [LICENSE](LICENSE)).

## Acknowledgments

- This project is inspired by [Winfoom](https://github.com/ecovaci/winfoom).
- **This project was developed with AI assistance.**

---

Inspired by [Winfoom](https://github.com/ecovaci/winfoom).
