# BetterPWDTT

Windows 10 / 11 desktop client for the **qWDTT** protocol ecosystem, built with **Wails v3.1.0**, **Go**, and **React 19**.

BetterPWDTT combines the Windows desktop workflow and visual identity of [**PWDTT**](https://github.com/luminescq/PWDTT) (Power Orb UX, tray integration, server flags) with the upgraded multi-worker protocol core, authentication pipeline, diagnostics, SSH deployment, and Linux VPS server (`wdtt-server`) from [**qWDTT** (`SpaceNeuroX/proxy-turn-vk-android`)](https://github.com/SpaceNeuroX/proxy-turn-vk-android).

Because both client and server match the **qWDTT** wire protocol and admin/self-service APIs, desktop BetterPWDTT and Android qWDTT clients can connect to and manage the exact same VPS servers.

---

## Features

- **Tunnel Modes:**
  - **VPN (WireGuard)** via embedded `wintun.dll` and `wireguard-go`
  - **Raw-IP TUN (`rawtun`)** low-overhead packet bridge
  - **Direct No-DTLS** AEAD transport (reduced handshake latency)
  - **SOCKS5 Proxy** with optional automatic Windows WinINet system proxy toggle
- **Transport, Obfuscation & DNS:**
  - RTP traffic obfuscation (`audio`, `video`, `unified`) and TURN `UDP` / `TCP`
  - Built-in **Go DNS / DoH** chain (`yandex`, `cloudflare`, `google`, `adguard`, `quad9`, custom DoH/UDP)
- **VK Authentication & Captcha Pipeline:**
  - **VK Teams** (autonomous default)
  - **VK Links (Anonymous)** (`vkcalls` / `legacy` + Go v2 solver + native Wails WebView2 fallback)
  - **VK Account** via persistent WebView2 storage (`%APPDATA%\BetterPWDTT\webview2`) and origin-validated `RawMessageHandler`
- **VPS Deployment & Management:**
  - One-click and multi-server **SSH / SFTP** deployment using embedded compressed Linux binaries (`amd64` / `arm64`) and `deploy/deploy.sh`
  - Remote health check (`systemctl`, binary, `wdtt0` TUN interface, TLS pin sync) and clean uninstall
  - **TLS-pinned (`sha256/...`) HTTPS Admin API** panel: password CRUD, device quotas & unbinding, per-user traffic stats, `qwdtt://` / `wdtt://` / `.conf` / QR generation
  - Client self-service `/api/profile/*` status & device unbind
- **Diagnostics & Routing:**
  - Multi-step **NetDiag** connection analyzer, latency ping (`Ping` / `PingAll`), **VK Hash Checker**, and **Go DoH / DNS Probe**
  - **Split Tunneling (IP / CIDR / Wildcard IPv4 / Domain):** `exclude` (bypass) and `whitelist` modes with automatic 20-minute domain IP refresh (no per-`.exe` hooks)
- **Windows Integration & Security:**
  - Elevated manifest (`requireAdministrator`) + optional UAC-free autostart via Windows Task Scheduler (`/rl HIGHEST`)
  - `qwdtt://` and `wdtt://` Windows URI protocol handler registration + single-instance deep-link handling
  - Passwords, SSH keys, and tokens protected at rest using Windows **DPAPI** under `%APPDATA%\BetterPWDTT`
  - Disabled-by-default GitHub update checker (`updateCheckEnabled: false`, empty repo slug until configured)

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `main_windows.go` | Wails v3.1.0 application entrypoint, tray menu, deep-link & single-instance handler |
| `core/` | qWDTT Go client engine (`Core`, workers, DTLS/Direct/Raw/SOCKS5, VK auth, Go DNS, NetDiag) |
| `backend/` | Windows Wintun manager, IP/CIDR/domain split routing, DPAPI, SSH deploy, Admin/Profile APIs, Wails services |
| `backend/deployassets/` | Embedded `deploy.sh` + prebuilt compressed `wdtt-server-linux-amd64.gz` / `arm64.gz` |
| `server/` | Standalone `wdtt-server` module (`qwdtt` compatible VPS daemon, Admin HTTPS API, Profile API, Telegram bot) |
| `deploy/` | Server deployment bash script (`deploy.sh`) |
| `scripts/` | Helper scripts (e.g., `build-server-assets.ps1` to rebuild compressed Linux server binaries) |
| `frontend/` | React 19 + TypeScript + Vite UI & auto-generated Wails v3 TypeScript bindings |
| `build/` | Wails v3 Taskfiles, app icons, Windows version info, and `BetterPWDTT.exe.manifest` |

---

## Building from Source (Windows)

### Prerequisites
- **Windows 10 / 11** (`x64`)
- **Go 1.26+**
- **Node.js 20+** & **npm**
- **Wails CLI v3.1.0**:
  ```powershell
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  ```

### Build Desktop App
Prebuilt `wdtt-server-linux-amd64.gz` and `wdtt-server-linux-arm64.gz` plus `assets/wintun.dll` are already included in the repository:

```powershell
wails3 build
```

Output executable: `bin\BetterPWDTT.exe`.

*(Optional)* To rebuild the embedded Linux VPS server binaries from `server/`:

```powershell
.\scripts\build-server-assets.ps1
```

### Running Tests

```powershell
# Client core & Windows backend tests
go test ./core/...
go test -v ./backend/...

# Server tests
Set-Location server; go test -v ./...

# Frontend lint, tests & production build
Set-Location frontend; npm ci; npm run lint; npm test; npm run build
```

Or run the bundled helper scripts from the repo root:

```powershell
# Run server, backend, frontend checks and build bin\BetterPWDTT.exe (-Core also runs full VK/TURN core suite)
.\scripts\verify.ps1 -Build

# Bump version across project manifests, verify+build, commit, tag, push & publish a GitHub Release
.\scripts\release.ps1 -Version 2.0.1
```

---

## Acknowledgements

- Desktop UI concept, orb aesthetic, and Windows Wails inspiration: [**luminescq/PWDTT**](https://github.com/luminescq/PWDTT)
- Core protocol engine, TURN/DTLS/Direct/Raw transports, VK auth & captcha solvers, diagnostics, deploy script, and VPS server: [**SpaceNeuroX/proxy-turn-vk-android (qWDTT)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android)
