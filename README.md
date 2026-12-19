# BetterPWDTT

Windows 10 / 11 desktop client and VPS deployment suite for the **qWDTT** protocol ecosystem, built with **Wails v3.1.0**, **Go**, and **React 19**.

BetterPWDTT pairs the desktop ergonomics of [**PWDTT**](https://github.com/luminescq/PWDTT) (Power Orb UX, system-tray minimization, clean Windows integration) with the protocol engine, authentication flows, diagnostics, SSH deployment, and Linux VPS daemon (`wdtt-server`) from [**qWDTT (`SpaceNeuroX/proxy-turn-vk-android`)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android).

Desktop **BetterPWDTT** and Android **qWDTT** clients are fully protocol-compatible and can manage and connect to the exact same VPS servers.

> **Download:** Grab the latest Windows builds from [**GitHub Releases**](https://github.com/AnarogTheDragon/BetterPWDTT/releases):
> - **`BetterPWDTT.exe`** — Main Windows Desktop Client (`requireAdministrator`)
> - **`cmd_betterpwdtt.exe`** — Optional headless SOCKS5 CLI binary for command-line testing and automation

---

## Table of Contents

1. [General Description & Features](#1-general-description--features)
2. [For End Users (Requirements, Setup & Troubleshooting)](#2-for-end-users-requirements-setup--troubleshooting)
3. [Server Deployment (`wdtt-server` & VPS Setup)](#3-server-deployment-wdtt-server--vps-setup)
4. [For Developers & Contributors](#4-for-developers--contributors)
5. [Miscellaneous & Notes](#5-miscellaneous--notes)

---

## 1. General Description & Features

### Connect Dashboard & Transports
- **Three Tunnel Modes:**
  - **WireGuard (`vpn`):** System-wide Windows VPN via embedded `wintun.dll` and `wireguard-go` (`0.0.0.0/1` + `128.0.0.0/1` split default).
  - **Raw-IP TUN (`rawtun`):** Low-overhead Raw-IP Wintun packet bridge bypassing WireGuard framing.
  - **SOCKS5 Proxy (`socks`):** Userspace WireGuard `netstack` proxy (`127.0.0.1:1080` default) with optional automatic Windows WinINet system proxy switching (`SetWindowsSystemProxy`).
- **RTP Obfuscation & Relay Controls:** Choose **`Audio` (OPUS)**, **`Video` (VP8)**, or **`Mixed` (`unified`)** obfuscation, **Direct No-DTLS** AEAD, and **TURN `UDP` / `TCP`** radio switching directly on the **Connect** tab (automatically locked while a tunnel is active so live connections cannot be broken mid-session).
- **Adaptive Power / Threads Stepped Slider:**
  - **VK Teams / VK Links:** `9–54` threads (step `9`, default `18`) with live call / worker-group calculation (**Recommended:** `18–36` threads).
  - **VK Account:** `1–9` threads per call (**max `9`**, **recommended `8`** with a safety margin under VK's slot limit), live VK account sign-in status, inline **Sign in to VK** / **Clear VK Session** controls, and burner-account freeze warning.
- **One-Click Subscription Refresh on Connect:** Includes an **Update Subscriptions** button directly in the **Connect** header so server feeds, expiry dates, and data caps update without switching tabs.
- **Connect Watchdog (15s Timeout):** Enabled by default (`ConnectTimeoutEnabled`), automatically disconnecting and reporting an error if a server stalls in `Connecting...` for more than 15 seconds (e.g., selecting `WireGuard + No-DTLS` against a server that does not expose a Direct No-DTLS listener).
- **Profile Overrides & Inline VK Hashes:** Edit hashes directly via `# VK Hashes`, while profile-specific overrides (`modeOverride`, `obfsOverride`, `noDtlsOverride`) are highlighted with a `Server override` badge so server instructions stay intact.

### DNS & Leak Prevention (qWDTT Parity)
- **Go Internal DNS / DoH Chain** for VK discovery (`login.vk.ru`, `api.vk.me`):
  - **UDP (`:53`):** System / Operator DNS, Yandex DNS, Cloudflare, Google DNS, AdGuard DNS, Quad9, or `custom:IP[:port]`.
  - **DoH (`HTTPS`):** Yandex DoH, Cloudflare DoH, Google DoH, AdGuard DoH, Quad9 DoH, `doh:https://...`, or direct `https://...` URLs.
- Auto-discovers physical Windows adapter DNS servers (`DiscoverWindowsDNSAndGateway`) into `DNSFallback`.
- Binds BetterPWDTT's internal GoDNS and bypass-domain sockets directly to the physical IPv4 interface via Windows `IP_UNICAST_IF` (`core.DialDNSContext`) instead of creating system-wide DNS bypass routes—preventing browser/OS tunnel DNS leaks while applying optional **`CustomDNS`** overrides inside Wintun and SOCKS5 `netstack`.

### VK Authentication & Captcha Pipeline
- **VK Teams** (autonomous default—requires neither call links nor VK login).
- **VK Account (`account`)** via persistent WebView2 session storage (`%APPDATA%\BetterPWDTT\webview2`) and origin-validated `RawMessageHandler`.
- **VK Links (`anonymous`)** preserved as a fallback option (`vkcalls` / `legacy` + Go v2 PoW/slider solver + native WebView2 challenge fallback, with a UI notice if VK blocks anonymous calls).

### Profiles, Subscriptions & Diagnostics
- **Import & Quotas:** Import `qwdtt://`, `wdtt://`, Base64, `.conf` JSON, and subscription URLs (`Profile-Title`, `Subscription-Userinfo`, `Profile-Update-Interval`, `trafficUsedMb`/`trafficLimitMb`, `hashes`/`vkHashes`), showing expiration timers, data usage bars, **`Devices: X of Y`** server slot status, and one-click **Self-Unbind**.
- **Diagnostics & Protocol-Aware Latency Checks:** Multi-step **NetDiag** analyzer, **VK Hash Checker** (automatically handles account-only hashes), **Go DNS / DoH Probe**, and **Ping / Ping All** (`DTLS`, `Direct No-DTLS`, and `Raw-IP` probes with multi-relay rotation and clean teardown).
- **Split Routing (IP/CIDR/Domain Only):** `exclude` (Bypass) and `whitelist` modes supporting IPv4, CIDR, wildcard IPv4, and domain-resolved routes refreshed every 20 minutes (no fragile per-`.exe` hooks).
- **Bilingual UI & Full Bilingual Logging (`EN` / `RU`):** All core tunnel, `[STATS]` traffic, DNS, worker, auth, server/SSH deploy, settings load/save, and GUI logs follow the active app language (`English` default or `Russian`). Logs remain strictly in RAM unless **Debug** mode is toggled ON (flushing a timestamped `.log` file to disk cleanly on exit—protecting SSDs during normal use).

---

## 2. For End Users (Requirements, Setup & Troubleshooting)

End users running prebuilt releases (`BetterPWDTT.exe`) **do not** need Go, Node.js, Wails, compilers, or VPS tools installed.

### Windows System Requirements (`BetterPWDTT.exe`)

| Component | Requirement / Details |
| :--- | :--- |
| **Operating System** | **Windows 10 (64-bit / `x64`)** or **Windows 11 (64-bit / `x64`)**.<br>**Minimum Windows 10 version:** **Version 1709+** (**Version 1809 / LTSC 2019** or **21H2 / 22H2** recommended for out-of-the-box WebView2 compatibility). Older Windows 7/8/8.1 releases are not supported. |
| **CPU Architecture** | **64-bit `x86-64` (`amd64`)** processor. |
| **Memory (RAM)** | **~150–400 MB RAM** while running (Edge WebView2 renderer + Go/WireGuard workers).<br>Minimum system RAM: **2 GB** (**4 GB+** recommended). |
| **Disk Space** | **~35 MB** for portable `BetterPWDTT.exe`, plus **~50–250 MB** under `%APPDATA%\BetterPWDTT` for config, WebView2 browser profile/cookies, and optional exit debug log dumps. |
| **Privileges** | **Administrator privileges (`UAC` elevation)** — required for creating the Wintun virtual network adapter and configuring Windows IP routes (`requireAdministrator` manifest embedded). |
| **WebView2 Runtime** | **Microsoft Edge WebView2 Evergreen Runtime** required for the desktop UI.<br>• Pre-installed on Windows 11 and most updated Windows 10 machines.<br>• On stripped, LTSC, or un-updated Windows 10 builds where WebView2 is absent, download and install Microsoft's official WebView2 Runtime (~100–150 MB). |
| **Visual C++ Redistributable** | **Not required.** `BetterPWDTT.exe` is compiled as a standalone static `CGO_ENABLED=0` Go executable with no `VCRUNTIME`/`MSVCP` DLL dependencies; WebView2 relies only on standard Windows 10/11 system components bundled with Windows / WebView2 itself. |
| **Wintun / WireGuard Drivers** | **No separate installation needed.** `wintun.dll` is embedded inside `BetterPWDTT.exe` and managed automatically. |
| **Graphics / ANGLE / Drivers** | Edge WebView2 uses Chromium's bundled **ANGLE** layer internally (Direct3D 11 by default) with automatic **WARP / SwiftShader software fallback** on VMs, RDP sessions, or systems without 3D GPU acceleration. No manual ANGLE, Vulkan, or DirectX SDK installation is required beyond a standard Windows display adapter. |

> **Optional Headless CLI (`cmd_betterpwdtt.exe` or `BetterPWDTT.exe --cmd`):**
> Pure console SOCKS5 proxy (`127.0.0.1:1080` default). When using `cmd_betterpwdtt.exe` for SOCKS5-only testing or automation, **neither Edge WebView2 nor Wintun/Administrator drivers** are used. Run `cmd_betterpwdtt.exe --cmd-help` for flags (`--profile`, `--server`, `--listen`, `--no-dtls`, `--debug`, `--duration`, etc.).

### Quick Start for Users
1. Download **`BetterPWDTT.exe`** from [**GitHub Releases**](https://github.com/AnarogTheDragon/BetterPWDTT/releases).
2. Place it in a writable or dedicated folder (it stores all user data cleanly under `%APPDATA%\BetterPWDTT`) and launch it (accept the Administrator UAC prompt, or enable **Settings → Auto-start with Windows** for UAC-free logon startup via Task Scheduler).
3. On the **Connect** or **Profiles** tab, click **Import Link / JSON** (or paste `qwdtt://` / `wdtt://` / subscription URLs), or deploy your own VPS on **Servers & Deploy**.
4. Click the **Power Orb** to connect.

### Troubleshooting (Users)

- **Blank window or "WebView2 Runtime missing" error on Windows 10:**
  Install the official [**Microsoft Edge WebView2 Evergreen Runtime**](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) (Evergreen Bootstrapper or Standalone x64 Installer) and relaunch `BetterPWDTT.exe`.
- **Stuck on `Connecting...` (for example with `WireGuard + No-DTLS` or `Raw-IP`):**
  Leave **Settings → Auto-disconnect on connect timeout (15s)** enabled (on by default). If it times out after 15 seconds:
  - Check whether the server has `Direct No-DTLS` (`56002/udp`) or `Raw-IP` (`56003/udp`) enabled on its firewall/service, or switch **Direct No-DTLS** / **Mode** back to standard **DTLS (`56000/udp`)**.
  - On **Connect**, try switching **TURN Relay Transport** from **`UDP`** to **`TCP`** if your ISP or corporate network blocks external UDP.
- **Cannot resolve VK / `lookup failed` / `VK auth` errors:**
  In **Settings**, change **Go Internal DNS / DoH** (try `Cloudflare DoH`, `Yandex DoH`, or `AdGuard DoH`). If your chosen profile uses **Account** or **Links** mode without any hashes configured, add VK call hashes via `# VK Hashes` or switch to **VK Teams** (note: VK periodically disables anonymous call links on their side, in which case **VK Teams** or **VK Account** must be used).
- **`Device limit reached` or migrating from an old PC:**
  Click the quota icon on the **Connect** card (or **Check Quota** / **Unbind** in **Profiles**) to free an old device slot, or ask your server admin to unbind/expand the limit. BetterPWDTT persists a stable `%APPDATA%\BetterPWDTT\device_id` on your PC so settings resets never consume extra device slots.
- **Other VPNs lose internet after a power loss or forced `Taskkill`:**
  Relaunch `BetterPWDTT.exe` once—on startup (and before connecting), `CleanupDirtySession` detects the incomplete previous session via `session_active.json` and automatically removes leftover `BetterPWDTT` Wintun routes/adapters and WinINet proxy flags.
- **Saving logs for bug reports:**
  Logs stay in RAM by default. To export detailed logs on disk: enable **Debug mode** in **Logs** or **Settings** *before* reproducing the issue, then either click **Logs → Save Bug Report (redacted)** immediately or exit BetterPWDTT cleanly to flush the full timestamped log file (`Open Log Folder`).

---

## 3. Server Deployment (`wdtt-server` & VPS Setup)

You do **not** need external `qWDTT` repositories or GitHub connectivity on either the Windows client or target Linux VPS to deploy servers: `BetterPWDTT.exe` embeds both compressed Linux `wdtt-server` binaries (`linux/amd64`, `linux/arm64`) and bilingual setup scripts ([`deploy_en.sh`](deploy/deploy_en.sh) / [`deploy_ru.sh`](deploy/deploy_ru.sh)).

### VPS Requirements
- **Supported Linux Distributions (`systemd` + `iptables` + kernel TUN `/dev/net/tun`):**
  - Debian (`11+`), Ubuntu (`20.04+`), Linux Mint, Pop!_OS (`apt`)
  - CentOS, RHEL, Rocky Linux, AlmaLinux, Oracle Linux, Fedora (`dnf` / `yum`)
  - Arch Linux, Manjaro, EndeavourOS (`pacman`)
- **CPU / Architecture:** `x86_64` (`amd64`) or `ARM64` (`arm64` / `aarch64`).
- **RAM / CPU:** Any entry-level VPS (**512 MB–1 GB+ RAM**, **1+ vCPU**) is sufficient for personal and multi-user deployments.
- **Access:** Root SSH access (or sudo-capable root user) for initial setup.

### Method A: One-Click Deploy Inside BetterPWDTT (Recommended)
1. Open the **Servers & Deploy** tab and add your VPS IP, SSH port (`22`), SSH credentials, owner password, and optional listener/Telegram settings.
2. Click **Deploy** — BetterPWDTT automatically uploads the embedded `wdtt-server` binary for your VPS architecture and runs **`deploy_en.sh`** or **`deploy_ru.sh`** depending on your app language (falling back to English if undetected).
3. Once finished, BetterPWDTT stores the generated **`sha256/...` Admin TLS pin** and **Admin API token**, allowing you to create/edit/revoke client password slots, set device quotas and expiration days, view per-user traffic stats, unbind devices, and generate `qwdtt://` / `wdtt://` / `.conf` / QR links directly from the UI.

### Ports & Script Configuration (`deploy_en.sh` / `deploy_ru.sh`)

| Env Variable | Default | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| `WDTT_DTLS_PORT` | `56000` | `UDP` | Primary DTLS tunnel listener (`mode=vpn`, `noDtls=false`) |
| `WDTT_WG_PORT` | `56001` | `UDP` (internal) | Local WireGuard interface `wdtt0` (`MASQUERADE` NAT on `10.66.0.0/16`) |
| `WDTT_ADMIN_PORT` | `56002` | `TCP` | Self-signed TLS-pinned HTTPS Admin & `/api/profile/status` API |
| `WDTT_DIRECT_PORT` | *(disabled unless set)* | `UDP` | Direct No-DTLS RTP-obfs AEAD listener (`-listen-direct`, client default `56002`) |
| `WDTT_RAW_PORT` | *(disabled unless set)* | `UDP` | Raw-IP TUN listener without WireGuard (`-listen-raw`, client default `56003`) |
| `WDTT_DNS_SERVERS` | `1.1.1.1,1.0.0.1` | — | Upstream DNS pushed to connected VPN clients |
| `WDTT_SSH_PORT` | `22` | `TCP` | Existing SSH port preserved during firewall setup |
| `WDTT_ADMIN_ID` | *(optional)* | — | Telegram admin user ID (when bot token is supplied) |

> **Manual VPS Setup (if deploying without the GUI):**
> Build `server/` for Linux (`.\scripts\build-server-assets.ps1` on Windows or `go build` inside `server/`), copy `wdtt-server` to `/tmp/wdtt-server`, prepare secrets (`/tmp/wdtt-admin.token`, `/tmp/wdtt-main.password`, optional `/tmp/wdtt-bot.token`), and execute `bash deploy/deploy_en.sh` as `root` with the desired environment variables above.

---

## 4. For Developers & Contributors

These tools are **only required if you want to modify source code, run tests, or compile BetterPWDTT yourself**.

### Build & Development Prerequisites
- **Windows 10 / 11 (`x64`)** (for building/testing the Windows desktop client and Wintun backend; `server/` tests run on any OS)
- **Go 1.26+**
- **Node.js 20+** & **npm**
- **Wails CLI v3.1.0:**
  ```powershell
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  ```

### Repository Structure

| Path | Description |
| :--- | :--- |
| `main_windows.go`, `main_windows_test.go` | Wails v3.1.0 GUI entrypoint, tray menu (`Open BetterPWDTT` / `Exit`), deep-link (`qwdtt://`/`wdtt://`) & single-instance handler |
| `cmd/betterpwdtt-cmd/` | Minimal entrypoint for standalone headless SOCKS5 CLI binary (`cmd_betterpwdtt.exe`) |
| `core/` | qWDTT Go client engine (`Core`, workers, DTLS/Direct/Raw/SOCKS5, VK auth, Go DNS/DoH + `IP_UNICAST_IF` dialer, bilingual `log_i18n.go`, Ping/NetDiag) |
| `backend/` | Windows Wintun manager, IP/CIDR/domain split routing, DPAPI secrets, SSH deploy, Admin/Profile APIs, Settings integrity/recovery, Wails services, headless CLI implementation |
| `backend/deployassets/` | Embedded `deploy_en.sh`, `deploy_ru.sh`, and prebuilt compressed `wdtt-server-linux-amd64.gz` / `arm64.gz` |
| `server/` | Standalone `wdtt-server` Go module (`qWDTT`-compatible VPS daemon, Admin HTTPS API, Profile status API, Telegram bot) |
| `deploy/` | Bilingual server deployment bash scripts (`deploy_en.sh`, `deploy_ru.sh`) |
| `scripts/` | Build, verification, and release automation (`verify.ps1`, `release.ps1`, `build-server-assets.ps1`) |
| `frontend/` | React 19 + TypeScript + Vite UI, Vitest tests (`App.test.tsx`), and auto-generated Wails v3 TypeScript bindings (`frontend/bindings/`) |
| `build/` | Wails v3 `config.yml`, `Taskfile.yml`, icons, Windows version metadata, and `BetterPWDTT.exe.manifest` |
| `old_plan.md` | **Outdated archive** — initial pre-`v2.0.0` design plan preserved only for historical reference |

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
wails3 generate bindings -ts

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
  - **Secrets:** Sensitive fields (`socksPass`, SSH credentials, admin API tokens) are encrypted using Windows DPAPI.
  - **Disk-Friendly Logging:** Runtime logs are buffered strictly in RAM (`maxUILogEntries` ring + RAM debug buffer). Log files (`logs\betterpwdtt-*.log`) are only flushed to disk on exit when **Debug** mode is toggled ON.
  - **GitHub Update Checker:** Startup checks are **disabled by default** (`updateCheckEnabled: false`). The repository slug (`AnarogTheDragon/BetterPWDTT`) is hardcoded against accidental or external tampering; manual **Check Now** queries GitHub Releases for newer versions.
- **Historical Plan Archive:** See [`old_plan.md`](old_plan.md) for the outdated initial v2.0.0 architecture notes (not maintained for current releases).

### Acknowledgements
- Desktop UI concept, Power Orb aesthetic, and Windows Wails inspiration: [**luminescq/PWDTT**](https://github.com/luminescq/PWDTT)
- Core protocol engine, TURN/DTLS/Direct/Raw transports, VK auth & captcha solvers, diagnostics, deploy pipeline, and `wdtt-server`: [**SpaceNeuroX/proxy-turn-vk-android (qWDTT)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android)
- Networking & UI stack: **Wails v3**, **WireGuard-Go**, **Wintun**, **gVisor netstack**, **pion/dtls & pion/turn**, **React 19**.
