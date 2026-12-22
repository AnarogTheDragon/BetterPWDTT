# BetterPWDTT

Windows 10 / 11 desktop client and VPS deployment suite for the **qWDTT** protocol ecosystem, built with **Wails v3.1.0**, **Go**, and **React 19**.

BetterPWDTT pairs the desktop ergonomics of [**PWDTT**](https://github.com/luminescq/PWDTT) (Power Orb UX, system-tray minimization, clean Windows integration) with the protocol engine, authentication flows, diagnostics, SSH deployment, and Linux VPS daemon (`wdtt-server`) from [**qWDTT (`SpaceNeuroX/proxy-turn-vk-android`)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android).

Desktop **BetterPWDTT** and Android **qWDTT** clients are fully protocol-compatible and can manage and connect to the exact same VPS servers.

> **Download:** Grab the latest Windows builds from [**GitHub Releases**](https://github.com/AnarogTheDragon/BetterPWDTT/releases):
> - **`BetterPWDTT.exe`** - Main Windows Desktop Client (`requireAdministrator`)
> - **`cmd_betterpwdtt.exe`** - Optional headless SOCKS5 CLI binary for command-line testing and automation

---

## Table of Contents

1. [General Description & Features](#1-general-description--features)
2. [For End Users (Requirements, Setup & Troubleshooting)](#2-for-end-users-requirements-setup--troubleshooting)
3. [Server Deployment (`wdtt-server` & VPS Setup)](#3-server-deployment-wdtt-server--vps-setup)
4. [For Developers & Contributors](#4-for-developers--contributors)
5. [Miscellaneous & Notes](#5-miscellaneous--notes)

---

## 1. General Description & Features

### Connect Dashboard, Transports & Reliability
- **Three Tunnel Modes:**
  - **WireGuard (`vpn`):** System-wide Windows VPN via embedded `wintun.dll` and `wireguard-go` (`0.0.0.0/1` + `128.0.0.0/1` split default).
  - **Raw-IP TUN (`rawtun`):** Low-overhead Raw-IP Wintun packet bridge bypassing WireGuard framing.
  - **SOCKS5 Proxy (`socks`):** Userspace WireGuard `netstack` proxy (`127.0.0.1:1080` default) with optional automatic Windows WinINet system proxy switching (`SetWindowsSystemProxy`).
- **RTP Obfuscation & TURN Relay Controls:** Choose **`Audio` (OPUS)**, **`Video` (VP8)**, or **`Mixed` (`unified`)** obfuscation, **Direct No-DTLS** AEAD, and **TURN `TCP` (default) / `UDP`** radio switching directly on the **Connect** tab.
- **Immutable Active Session & Unlocked Settings:** The running tunnel operates on a frozen snapshot of its profile and settings. Non-tunnel preferences (theme, language, logs, tray, auto-start, subscription schedule) apply **immediately** while connected; tunnel, DNS, routing, and server changes save **instantly** without interrupting your connection and show a one-click **Reconnect Now** banner when ready to apply.
- **Adaptive Power / Threads Stepped Slider:**
  - **VK Teams / VK Links:** `9-54` threads (step `9`, default `18`) with live call / worker-group calculation (**Recommended:** `18-36` threads).
  - **VK Account:** `1-9` threads per call (**max `9`**, **recommended `8`** with a safety margin under VK's slot limit), verified VK account name display, automatic startup session check, inline **Sign in to VK** / **Check Session** / **Generate VK Call Link** / **Clear VK Session** controls, and burner-account freeze warning.
- **Connect Watchdog (15s Timeout):** Enabled by default (`ConnectTimeoutEnabled`), automatically disconnecting and reporting an error if a server stalls in `Connecting...` for more than 15 seconds (e.g., selecting `WireGuard + No-DTLS` against a server that does not expose a Direct No-DTLS listener).
- **Dead-Tunnel Auto-Recovery:** Enabled by default (`AutoRecoverDeadTunnel`). If an established tunnel drops to `0` active workers for 45 seconds (or `NetDiag` confirms a dead server/port/password; OS sleep/hibernate clock jumps are ignored), BetterPWDTT closes the dead tunnel first to unlock normal internet, refreshes its subscription, and reconnects to the updated server or fails over to the next server in the same subscription (hard cap of 2 attempts).
- **Profile Overrides & Inline Controls:** Edit server ports (`Ports`) and VK call hashes (`VK Hashes`) directly on Connect; profile-specific overrides (`modeOverride`, `obfsOverride`, `noDtlsOverride`) are highlighted with a `Server override` badge so server instructions stay intact.

### Split Routing & Russia Mode
- **One-Click Russia Mode (Offline RU GeoIP):** Keeps Russian services (banks, Gosuslugi, Yandex, VK, Ozon, Wildberries, Avito) on your direct ISP connection while routing YouTube, Facebook, Instagram, X, Bluesky, Discord, and all foreign traffic through VPN. Powered by an embedded offline **RIPE NCC** Russian IPv4 dataset (`8,707` CIDRs, zero external downloads) applied via native Windows IP Helper APIs (`CreateIpForwardEntry2` / `DeleteIpForwardEntry2`).
- **Separate Bypass & Whitelist Lists (Up to 10,000 Rules):** Direct-bypass rules (`bypassRules`) and VPN-only rules (`whitelistRules`) are stored separately so switching between **All Traffic via VPN**, **Russia Mode / Bypass**, and **Only Blocked Sites via VPN (Whitelist)** never mixes lists up. Supports IPv4, CIDR, wildcard IPv4, and domain rules (up to `10,000` rules / `25,000` resolved IPv4 CIDRs / `512 KB` per list) with instant auto-save (no Save button) and a safe read-only **Test & Resolve Rules** dry-run preview.

### DNS & Leak Prevention (qWDTT Parity + ISP Interception Guard)
- **Go Internal DNS / DoH Chain** for VK discovery (`login.vk.ru`, `api.vk.me`):
  - **UDP (`:53`):** System / Operator DNS, Yandex DNS, Cloudflare, Google DNS, AdGuard DNS, Quad9, or `custom:IP[:port]`.
  - **DoH (`HTTPS`):** Yandex DoH, Cloudflare DoH, Google DoH, AdGuard DoH, Quad9 DoH, `doh:https://...`, or direct `https://...` URLs.
- **Dynamic Windows WFP DNS Leak Guard (`BlockOutsideDNS`):** Optional Windows Filtering Platform rule active while connected that blocks plaintext IPv4/IPv6 port 53 outside Wintun, neutralizing ISP UDP/53 DNS hijacking (such as NSDI redirection returning fake `NXDOMAIN` answers) and Windows SMHNR leaks, with automatic cleanup on disconnect or crash.
- Auto-discovers physical Windows adapter DNS servers (`DiscoverWindowsDNSAndGateway`) into `DNSFallback`, binds internal GoDNS sockets via Windows `IP_UNICAST_IF` (`core.DialDNSContext`), and uses encrypted DoH fallback when resolving blocked whitelist domains.

### VK Authentication & Captcha Pipeline
- **VK Teams** (autonomous default: requires neither call links nor VK login).
- **VK Account (`account`)** with full qWDTT compatibility: persistent WebView2 sign-in (`%APPDATA%\BetterPWDTT\webview2`), automatic background session verification on startup and mode switch, verified VK account name/ID display (`users.get`), DPAPI-encrypted token cache (`vk_account_session.json`) with silent background token refresh, 3-step VK/OK call token exchange, built-in **Generate VK Call Link (`calls.start`)**, automatic connect-timeout pause during active VK challenges, and full WebView2 cookie sign-out.
- **VK Links (`anonymous`)** preserved as a fallback option (`vkcalls` / `legacy` + Go v2 PoW/slider solver + native WebView2 challenge fallback, with a UI notice if VK blocks anonymous calls).

### Profiles, Subscriptions & Diagnostics
- **Import, Sync & Server Slots:** Import `qwdtt://`, `wdtt://`, Base64, `.conf` JSON, and subscription URLs (`Profile-Title`, `Subscription-Userinfo`, `Profile-Update-Interval`, `trafficUsedMb`/`trafficLimitMb`, `hashes`/`vkHashes`), showing expiration dates, data usage bars, **`Server Slots`** (`Slots: X of Y`), and one-click **Self-Unbind**. Subscription refreshes automatically prune removed servers and update rotated passwords/ports.
- **Race-Safe Subscription Auto-Update (Works Offline & While Connected):** Configurable interval (**Every 3 hours** default, `6h`, `12h`, or `Off`) plus **Update on startup** (enabled by default), deduplicated so launch + elapsed interval never double-fetch. Runs seamlessly both offline and **while VPN is connected** (pausing only briefly during `connecting`), automatically retries subscriptions that were blocked without VPN once connected, and freezes the **Active Profile** dropdown while open so background updates never jump options under your cursor.
- **qWDTT-Style Step-by-Step Server Check & Silent Background Ping All:** Checking a single server (via **Connect -> Check / Ping**, a profile's Check icon / Ping badge, or **Diagnostics**) opens a live step-by-step analyzer (`VK TURN server`, `Server reply via VK`, `Password and device`, `Large packets`, `Other server ports`, `Standard connection`, `VK internet egress`, `Alternate VK TURN server`) with a verdict card, summary facts, one-click quick-fix actions, and **Copy Report**. Clicking **Ping All** runs the same multi-path probe silently in the background and shows latency (`ms`) or an `error` badge with a hover explanation per server. Also includes **VK Hash Checker** (handles account-only hashes) and **Go DNS / DoH Probe**.
- **Bilingual UI, Accessible Tooltips & RAM-First Logging (`EN` / `RU`):** Full English (default) and Russian translations with hover/keyboard-accessible tooltips across action buttons. Logs remain strictly in RAM unless **Debug** mode is toggled ON (flushing a timestamped `.log` file to disk cleanly on exit to protect SSDs).

---

## 2. For End Users (Requirements, Setup & Troubleshooting)

### Windows System Requirements (`BetterPWDTT.exe`)

| Component | Requirement |
| :--- | :--- |
| **Operating System** | **Windows 10 (64-bit / `x64`, Version 1709+; Version 1809 / LTSC 2019+ or 21H2 / 22H2 recommended)** or **Windows 11 (64-bit / `x64`)**. |
| **Processor** | 64-bit `x86-64` (`amd64`). |
| **Memory (RAM)** | **~150-400 MB RAM** while running.<br>Minimum system RAM: **2 GB** (**4 GB+** recommended). |
| **Disk Space** | **~35 MB** for `BetterPWDTT.exe`, plus **~50-250 MB** under `%APPDATA%\BetterPWDTT` for config, WebView2 profile data, and optional Debug log files. |
| **Privileges** | **Administrator (`UAC` elevation)** - required for creating the Wintun virtual adapter, native IP Helper routes, and optional WFP DNS leak guard (`requireAdministrator`). |
| **WebView2 Runtime** | [**Microsoft Edge WebView2 Runtime**](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) - pre-installed on Windows 11 and most updated Windows 10 systems.<br>If missing on stripped, LTSC, or older Windows 10 builds, download and install the **Evergreen Runtime** from Microsoft's WebView2 download page. |
| **Display / Graphics** | Standard Windows display adapter (WebView2 uses Direct3D 11 via Chromium ANGLE with automatic WARP/SwiftShader software fallback in VMs or RDP sessions). |

> **Optional Headless CLI (`cmd_betterpwdtt.exe` or `BetterPWDTT.exe --cmd`):**
> Console SOCKS5 proxy mode (`127.0.0.1:1080` default) for testing and scripting. Run `cmd_betterpwdtt.exe --cmd-help` to see all options (`--profile`, `--server`, `--listen`, `--turn-transport`, `--no-dtls`, `--debug`, `--duration`, etc.).

### Quick Start for Users
1. Download **`BetterPWDTT.exe`** from [**GitHub Releases**](https://github.com/AnarogTheDragon/BetterPWDTT/releases).
2. Place it in a writable or dedicated folder (all user data is stored cleanly under `%APPDATA%\BetterPWDTT`) and launch it (accept the Administrator UAC prompt, or enable **Settings -> Auto-start with Windows** for UAC-free logon startup via Task Scheduler).
3. On the **Connect** or **Profiles** tab, click **Import Link / JSON** (or paste `qwdtt://` / `wdtt://` / subscription URLs), or deploy your own VPS on **Servers & Deploy**.
4. *(Optional for users in Russia)* Open **Split Routing** (or toggle **Russia Mode (RU direct)** at the bottom of **Connect**) so Russian sites connect directly while foreign/blocked sites route through VPN.
5. Click the **Power Orb** to connect.

### Troubleshooting (Users)

- **Blank window or "WebView2 Runtime missing" error on Windows 10:**
  Install the official [**Microsoft Edge WebView2 Evergreen Runtime**](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) (Evergreen Bootstrapper or Standalone x64 Installer) and relaunch `BetterPWDTT.exe`.
- **Stuck on `Connecting...` (for example with `WireGuard + No-DTLS` or `Raw-IP`):**
  Leave **Settings -> Auto-disconnect on connect timeout (15s)** enabled (on by default). If it times out after 15 seconds:
  - Check whether the server has `Direct No-DTLS` (`56002/udp`) or `Raw-IP` (`56003/udp`) enabled on its firewall/service, or switch **Direct No-DTLS** / **Mode** back to standard **DTLS (`56000/udp`)**.
  - On **Connect**, **TURN Relay Transport** defaults to **`TCP`** for reliability; try **`UDP`** if your network allows unrestricted UDP and you want slightly lower ping.
- **Subscription URL blocked without VPN (Russia) or server died mid-session:**
  You can click **Update Subscriptions** while already connected to VPN (and background auto-updates also run while connected and automatically retry offline-failed subscriptions once VPN connects). If a connected server stops responding completely, **Auto-recover dead tunnel** (enabled by default in **Settings**) automatically closes the dead tunnel after 45s to unlock internet, refreshes the subscription, and reconnects.
- **YouTube / WhatsApp fail to open or return `NXDOMAIN` due to ISP DNS hijacking:**
  In **Settings**, switch **DNS for VK** to an encrypted DoH provider (**Quad9 DoH** or **Yandex DoH**) and enable **Windows DNS Leak Protection (block outside port 53)** so Windows cannot leak plain port-53 DNS requests to your ISP.
- **`Device limit reached` or migrating from an old PC:**
  Click the quota icon next to **Active Profile** on **Connect** (or **Server Slots** / unbind button in **Profiles**) to inspect and unbind this PC from a server slot. BetterPWDTT persists a stable `%APPDATA%\BetterPWDTT\device_id` so settings resets never consume extra device slots.
- **Other VPNs lose internet after a power loss or forced `Taskkill`:**
  Relaunch `BetterPWDTT.exe` once: on startup (and before connecting), `CleanupDirtySession` detects the incomplete previous session via `session_active.json` and automatically removes leftover `BetterPWDTT` Wintun routes/adapters, WFP filters, and WinINet proxy flags.
- **Saving logs for bug reports:**
  Logs stay in RAM by default. To export detailed logs on disk: enable **Debug** in **Logs** or **Settings** *before* reproducing the issue, then either click **Logs -> Save Bug Report (redacted)** immediately or exit BetterPWDTT cleanly to flush the full timestamped log file (**Open log folder**).

---

## 3. Server Deployment (`wdtt-server` & VPS Setup)

BetterPWDTT embeds prebuilt Linux `wdtt-server` binaries (`linux/amd64`, `linux/arm64`) and bilingual setup scripts ([`deploy_en.sh`](deploy/deploy_en.sh) / [`deploy_ru.sh`](deploy/deploy_ru.sh)), enabling direct SSH/SFTP VPS deployment from the app without external dependencies.

### VPS Requirements
- **Supported Linux Distributions (`systemd` + `iptables` + kernel TUN `/dev/net/tun`):**
  - Debian (`11+`), Ubuntu (`20.04+`), Linux Mint, Pop!_OS (`apt`)
  - CentOS, RHEL, Rocky Linux, AlmaLinux, Oracle Linux, Fedora (`dnf` / `yum`)
  - Arch Linux, Manjaro, EndeavourOS (`pacman`)
- **CPU / Architecture:** `x86_64` (`amd64`) or `ARM64` (`arm64` / `aarch64`).
- **RAM / CPU:** Any entry-level VPS (**512 MB-1 GB+ RAM**, **1+ vCPU**) is sufficient for personal and multi-user deployments.
- **Access:** Root SSH access (or sudo-capable user) for initial setup.

### Method A: One-Click Deploy Inside BetterPWDTT (Recommended)
1. Open the **Servers & Deploy** tab and click **Add VPS**. Enter your VPS public IPv4 address (recommended over a domain to avoid ISP DNS interception), SSH port (`22`), SSH credentials, owner password, and optional listener/Telegram settings. Click **Check Host** to run a DNS + SSH preflight check (detects DNS interception or blocked IPs with 1-click **Use IP**).
2. Click **Deploy**: BetterPWDTT automatically uploads the embedded `wdtt-server` binary for your VPS architecture and runs **`deploy_en.sh`** or **`deploy_ru.sh`** depending on your app language (falling back to English if undetected).
3. Once finished, BetterPWDTT stores the generated **`sha256/...` Admin TLS pin** and **Admin API token**, allowing you to create/edit/revoke client password slots, set device quotas and expiration days, view per-user traffic stats, unbind devices, and generate `qwdtt://` / `wdtt://` / `.conf` / QR links directly from the UI.

### Ports & Script Configuration (`deploy_en.sh` / `deploy_ru.sh`)

| Env Variable | Default | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| `WDTT_DTLS_PORT` | `56000` | `UDP` | Primary DTLS tunnel listener (`mode=vpn`, `noDtls=false`) |
| `WDTT_WG_PORT` | `56001` | `UDP` (internal) | Local WireGuard interface `wdtt0` (`MASQUERADE` NAT on `10.66.0.0/16`) |
| `WDTT_ADMIN_PORT` | `56002` | `TCP` | Self-signed TLS-pinned HTTPS Admin & `/api/profile/status` API |
| `WDTT_DIRECT_PORT` | *(disabled unless set)* | `UDP` | Direct No-DTLS RTP-obfs AEAD listener (`-listen-direct`, client default `56002`) |
| `WDTT_RAW_PORT` | *(disabled unless set)* | `UDP` | Raw-IP TUN listener without WireGuard (`-listen-raw`, client default `56003`) |
| `WDTT_DNS_SERVERS` | `1.1.1.1,1.0.0.1` | - | Upstream DNS pushed to connected VPN clients |
| `WDTT_SSH_PORT` | `22` | `TCP` | Existing SSH port preserved during firewall setup |
| `WDTT_ADMIN_ID` | *(optional)* | - | Telegram admin user ID (when bot token is supplied) |

> **Manual VPS Setup (if deploying without the GUI):**
> Build `server/` for Linux (`.\scripts\build-server-assets.ps1` on Windows or `go build` inside `server/`), copy `wdtt-server` to `/tmp/wdtt-server`, prepare secrets (`/tmp/wdtt-admin.token`, `/tmp/wdtt-main.password`, optional `/tmp/wdtt-bot.token`), and execute `bash deploy/deploy_en.sh` as `root` with the desired environment variables above.

---

## 4. For Developers & Contributors

### Build & Development Prerequisites
- **Windows 10 / 11 (`x64`)** (for building the Windows desktop client; `server/` tests run on any OS)
- [**Go 1.26+**](https://go.dev/dl/)
- [**Node.js 20+ & npm**](https://nodejs.org/en/download)
- [**Wails CLI v3.1.0**](https://github.com/wailsapp/wails/releases):
  ```powershell
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  ```

### Repository Structure

| Path | Description |
| :--- | :--- |
| `main_windows.go`, `main_windows_test.go` | Wails v3.1.0 GUI entrypoint, tray menu (`Open BetterPWDTT` / `Exit`), deep-link (`qwdtt://`/`wdtt://`) & single-instance handler |
| `cmd/betterpwdtt-cmd/` | Minimal entrypoint for standalone headless SOCKS5 CLI binary (`cmd_betterpwdtt.exe`) |
| `core/` | qWDTT Go client engine (`Core`, workers, DTLS/Direct/Raw/SOCKS5, VK auth, Go DNS/DoH + `IP_UNICAST_IF` dialer, bilingual `log_i18n.go`, Ping/NetDiag) |
| `backend/` | Windows Wintun manager, native IP Helper routes (`windows_routes.go`), dynamic WFP DNS leak guard (`windows_wfp.go`), offline RU GeoIP (`geoip_ru.go`), split routing (`bypass.go`), VK Account API & WebView2 auth (`service_auth.go`, `vk_api_account.go`), race-safe subscription auto-update (`service_profiles_autoupdate.go`), dead-tunnel recovery (`tunnel_recovery.go`), DPAPI secrets, SSH deploy + preflight, Admin/Profile APIs, Settings integrity/recovery, Wails services, headless CLI |
| `backend/deployassets/` | Embedded `deploy_en.sh`, `deploy_ru.sh`, and prebuilt compressed `wdtt-server-linux-amd64.gz` / `arm64.gz` |
| `backend/geoipassets/` | Embedded offline RIPE NCC Russian IPv4 CIDR dataset (`ru_ipv4.txt.gz`, 8,707 prefixes) |
| `server/` | Standalone `wdtt-server` Go module (`qWDTT`-compatible VPS daemon, Admin HTTPS API, Profile status API, Telegram bot) |
| `deploy/` | Bilingual server deployment bash scripts (`deploy_en.sh`, `deploy_ru.sh`) |
| `scripts/` | Build, verification, and release automation (`verify.ps1`, `release.ps1`, `build-server-assets.ps1`) |
| `frontend/` | React 19 + TypeScript + Vite UI, interactive `ServerCheckModal`, Vitest tests (`App.test.tsx`), accessible `ActionTip` tooltips, and auto-generated Wails v3 TypeScript bindings (`frontend/bindings/`) |
| `build/` | Wails v3 `config.yml`, `Taskfile.yml`, icons, Windows version metadata, and `BetterPWDTT.exe.manifest` |
| `LICENSE`, `THIRD_PARTY_NOTICES.md` | GNU GPLv3 license and full attribution/license notices for upstream projects, embedded binaries, fonts, and dependencies |
| `old_plan.md` | **Outdated archive** - initial pre-`v2.0.0` design plan preserved only for historical reference |

### Building & Testing Commands

```powershell
# Run full verification suite (server, backend, root app, core, frontend lint/test/build) + build bin\BetterPWDTT.exe
.\scripts\verify.ps1 -Core -Build
```

Or run individual build/test steps manually:

```powershell
# Client core, Windows backend, and root lifecycle tests
go test ./core/...
go test -v ./backend/...
go test -v .

# Server tests (separate Go module in server/)
Set-Location server; go test -v ./...

# Regenerate Wails v3 TypeScript bindings after changing backend service signatures/models
wails3 generate bindings -clean=true -ts -i

# Frontend lint, Vitest unit tests, and TypeScript/Vite production build
Set-Location frontend; npm ci; npm run lint; npm test; npm run build

# Build desktop binary cleanly (CGO_ENABLED=0 via build/windows/Taskfile.yml) -> bin\BetterPWDTT.exe
wails3 build

# Build optional headless SOCKS5 CLI testing binary -> bin\cmd_betterpwdtt.exe
go build -o bin\cmd_betterpwdtt.exe .\cmd\betterpwdtt-cmd

# Rebuild embedded Linux VPS binaries (linux/amd64 & linux/arm64) after editing server/
.\scripts\build-server-assets.ps1
```

> **Release Asset Naming Note:** GitHub Releases sorts uploaded release assets strictly case-insensitively alphabetically by filename rather than upload order (because `-` sorts before `.`, a file named `betterpwdtt-cmd.exe` sorts *above* `BetterPWDTT.exe`). Always name the headless CLI testing upload `cmd_betterpwdtt.exe` so `BetterPWDTT.exe` stays first in the release asset list.

---

## 5. Miscellaneous & Notes

- **Local Storage & Security (`%APPDATA%\BetterPWDTT`):**
  - `device_id`: Generated once and never altered or deleted across settings resets or corrupted-settings recovery so server device slots remain tied to the same PC.
  - `settings.json` / `settings.json.bak` / `settings.json.sha256`: Instant auto-save settings are schema-validated before saving and verified via SHA-256 + backup recovery on load, guarded against crash loops when `Auto-connect` is enabled.
  - **Secrets:** Sensitive fields (`socksPass`, SSH credentials, admin API tokens, and cached VK account tokens in `vk_account_session.json`) are encrypted using Windows DPAPI.
  - **Disk-Friendly Logging:** Runtime logs are buffered strictly in RAM (`maxUILogEntries` ring + RAM debug buffer). Log files (`logs\betterpwdtt-*.log`) are only flushed to disk on exit when **Debug** mode is toggled ON.
  - **GitHub Update Checker:** Startup checks are **disabled by default** (`updateCheckEnabled: false`). The repository slug (`AnarogTheDragon/BetterPWDTT`) is hardcoded against accidental or external tampering; manual **Check Now** queries GitHub Releases for newer versions.
- **Historical Plan Archive:** See [`old_plan.md`](old_plan.md) for the outdated initial v2.0.0 architecture notes (not maintained for current releases).

### License & Third-Party Attribution
- **License:** BetterPWDTT is free and open-source software licensed under the **GNU General Public License v3.0 (`GPL-3.0`)** - see [`LICENSE`](LICENSE). Anyone is free to copy, edit, modify, and redistribute BetterPWDTT under the terms of the GPL-3.0, provided derivative works keep the same license and preserve attribution notices.
- **Third-Party Ownership & Notices:** All upstream projects, third-party libraries, embedded binaries (`wintun.dll`), fonts, and datasets used by BetterPWDTT remain the property of their respective copyright holders and are governed by their own licenses. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for the full attribution and license list.
- **Upstream Projects:**
  - Desktop UI concept, Power Orb aesthetic, and Windows Wails inspiration: [**luminescq/PWDTT**](https://github.com/luminescq/PWDTT) (`GPL-3.0`)
  - Core protocol engine, TURN/DTLS/Direct/Raw transports, VK auth & captcha solvers, diagnostics, deploy pipeline, and `wdtt-server`: [**SpaceNeuroX/proxy-turn-vk-android (qWDTT)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android) (`GPL-3.0`)
  - Networking & UI stack: **Wails v3**, **WireGuard-Go**, **Wintun**, **gVisor netstack**, **pion/dtls & pion/turn**, **React 19**.
