# BetterPWDTT

Windows 10 / 11 desktop client and VPS deployment suite for the **qWDTT** protocol ecosystem, built with **Wails v3.1.0**, **Go**, and **React 19**.

BetterPWDTT pairs the desktop ergonomics of [**PWDTT**](https://github.com/luminescq/PWDTT) (Power Orb UX, tray minimization, clean Windows integration) with the protocol engine, authentication flows, diagnostics, SSH deployment, and Linux VPS daemon (`wdtt-server`) from [**qWDTT** (`SpaceNeuroX/proxy-turn-vk-android`)](https://github.com/SpaceNeuroX/proxy-turn-vk-android).

Desktop BetterPWDTT and Android qWDTT clients share full protocol compatibility and can manage and connect to the exact same VPS servers.

> **Download:** Grab the latest portable signed-manifest Windows executable (`BetterPWDTT.exe`) from [**GitHub Releases**](https://github.com/AnarogTheDragon/BetterPWDTT/releases).

---

## Features

- **Connect Dashboard & Adaptive Controls:**
  - **Tunnel Modes:**
    - **WireGuard (`vpn`)** via embedded `wintun.dll` and `wireguard-go` (`0.0.0.0/1` + `128.0.0.0/1` split default)
    - **Raw-IP TUN (`rawtun`)** low-overhead packet bridge
    - **SOCKS5 Proxy (`socks`)** userspace WireGuard `netstack` with optional automatic Windows WinINet system proxy toggle (`SetWindowsSystemProxy`)
  - **RTP Obfuscation & Transport:** Switch between **`Audio` (OPUS)**, **`Video` (VP8)**, and **`Mixed` (`unified`)** obfuscation, **Direct No-DTLS** AEAD, and **TURN `UDP` / `TCP`** right from Connect.
  - **Adaptive Power / Threads Stepped Slider:**
    - **VK Teams / VK Links:** `9–54` threads (step `9`, default `18`) with live call / worker-group calculation (`Recommended: 18–36 threads`).
    - **VK Account:** `1–9` threads per call (**max `9`**, **recommended `8`** with safety reserve), live VK account sign-in status, inline **`Sign in to VK`** / **`Clear VK Session`** controls, and burner-account freeze warning.
  - **Inline VK Hashes Editor & Profile Overrides:** Edit call links/hashes directly from Connect via `# VK Hashes (N)`, while server/subscription overrides (`modeOverride`, `obfsOverride`, `noDtlsOverride`) are enforced and badged clearly (`Server override`) so server instructions are preserved.

- **DNS & Leak Prevention (qWDTT Parity):**
  - **Go Internal DNS / DoH Chain** for VK endpoint discovery (`login.vk.ru`, `api.vk.me`):
    - **UDP (`:53`):** System / Operator DNS, Yandex DNS, Cloudflare, Google DNS, AdGuard DNS, Quad9, custom `custom:IP[:port]`
    - **DoH (`HTTPS`):** Yandex DoH, Cloudflare DoH, Google DoH, AdGuard DoH, Quad9 DoH, `doh:https://...`, or bare `https://...` URLs
  - Auto-discovers physical Windows adapter DNS servers (`DiscoverWindowsDNSAndGateway`) into `DNSFallback` so System / fallback resolution uses your real ISP/router DNS.
  - Binds BetterPWDTT's own internal GoDNS and bypass-domain sockets directly to the physical IPv4 interface via Windows `IP_UNICAST_IF` (`core.DialDNSContext`) instead of system-wide DNS exclude routes—preventing browser/OS tunnel DNS leaks while keeping optional **`CustomDNS`** overrides applied to both Wintun (`ApplyWG` / `ApplyRaw`) and SOCKS5 `netstack`.

- **VK Authentication & Captcha Pipeline:**
  - **VK Teams** (autonomous default, no call links or VK login needed)
  - **VK Links (`anonymous`)** (`vkcalls` / `legacy` + Go v2 PoW/slider solver + native Wails WebView2 fallback)
  - **VK Account (`account`)** via persistent WebView2 profile storage (`%APPDATA%\BetterPWDTT\webview2`) and origin-validated `RawMessageHandler`

- **Profiles, Subscriptions & Device Quotas:**
  - Import `qwdtt://`, `wdtt://`, Base64, `.conf` JSON, and subscription URLs (with `Profile-Title`, `Subscription-Userinfo`, `Profile-Update-Interval`, `trafficUsedMb`/`trafficLimitMb`, `hashes`/`vkHashes` support).
  - Displays subscription expiration, traffic usage progress bars, and concurrent per-profile **`Devices: X of Y`** server slot status with one-click **Self-Unbind**.

- **VPS Deployment & Management (`server/` + `deploy/deploy.sh`):**
  - Self-contained offline **SSH / SFTP** deployment, health checking (`systemctl`, binary, `wdtt0`, TLS pin sync), and clean uninstall using embedded compressed Linux binaries (`linux/amd64` and `linux/arm64`) and `deploy/deploy.sh`.
  - **TLS-pinned (`sha256/...`) HTTPS Admin API** panel: user/password CRUD, device quotas & unbinding, per-user traffic stats, and `qwdtt://` / `wdtt://` / `.conf` / QR sharing.

- **Diagnostics, Split Routing & Logs:**
  - **Diagnostics:** Multi-step **NetDiag** analyzer, latency ping (`Ping` / `PingAll`), **VK Hash Checker**, and **Go DNS / DoH Probe**.
  - **Split Routing:** IP, CIDR, wildcard IPv4, and domain-resolved **`exclude` (Bypass)** and **`whitelist`** modes with automatic 20-minute domain IP refresh (no fragile per-`.exe` hooks).
  - **Opt-In Verbose Debug Logging & Persisted Preferences:** Off by default (`VerboseLogs = false`) to avoid log spam; when enabled, captures detailed failures across DNS, HTTP, ports/sockets, OS/Wintun processes, and worker deaths/restarts directly under **`ERROR`**, **`WARN`**, and **`DEBUG`** filters. Both `VerboseLogs` and Logs **`Auto-scroll`** (`LogsAutoScroll`) persist across restarts.

- **Settings, Windows Integration & Security:**
  - **Instant Auto-Save Settings:** Dropdowns, checkboxes, and validated inputs save automatically with crash/corruption protection (SHA-256 checksum verification + `.bak` backup recovery + startup crash-loop guard).
  - **English-by-default UI** with full **Russian (`ru`)** localization.
  - **Immutable Device Identity:** `%APPDATA%\BetterPWDTT\device_id` is preserved across settings resets and recovery so server slot bindings remain consistent.
  - Elevated manifest (`requireAdministrator`), optional UAC-free logon Task Scheduler autostart (`/rl HIGHEST`), `qwdtt://` / `wdtt://` Windows URI protocol handlers, single-instance tray restore, DPAPI-encrypted secrets under `%APPDATA%\BetterPWDTT`, and disabled-by-default startup checks pointing to the official hardcoded `AnarogTheDragon/BetterPWDTT` repository.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `main_windows.go`, `main_windows_test.go` | Wails v3.1.0 application entrypoint, tray menu (`Open BetterPWDTT` / `Exit`), deep-link & single-instance handler |
| `core/` | qWDTT Go client engine (`Core`, workers, DTLS/Direct/Raw/SOCKS5, VK auth, Go DNS/DoH + `IP_UNICAST_IF` dialer, verbose diagnostics, NetDiag) |
| `backend/` | Windows Wintun manager, IP/CIDR/domain split routing, DPAPI, SSH deploy, Admin/Profile APIs, Settings integrity/recovery, Wails services |
| `backend/deployassets/` | Embedded `deploy.sh` + prebuilt compressed `wdtt-server-linux-amd64.gz` / `arm64.gz` |
| `server/` | Standalone `wdtt-server` Go module (`qWDTT`-compatible VPS daemon, Admin HTTPS API, Profile API, Telegram bot) |
| `deploy/` | Server deployment bash script (`deploy.sh`) |
| `scripts/` | Build, verification, and release automation (`verify.ps1`, `release.ps1`, `build-server-assets.ps1`) |
| `frontend/` | React 19 + TypeScript + Vite UI, Vitest tests, and auto-generated Wails v3 TypeScript bindings (`frontend/bindings/`) |
| `build/` | Wails v3 `config.yml`, `Taskfile.yml`, icons, Windows version info, and `BetterPWDTT.exe.manifest` |
| `old_plan.md` | **Outdated archive** — initial pre-`v2.0.0` design plan kept only for historical context |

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
Prebuilt `wdtt-server-linux-amd64.gz`, `wdtt-server-linux-arm64.gz`, and `assets/wintun.dll` assets are included in the repository:

```powershell
wails3 build
```

Output executable: `bin\BetterPWDTT.exe`.

*(Optional)* Rebuild the embedded Linux VPS server binaries from `server/`:

```powershell
.\scripts\build-server-assets.ps1
```

### Verification & Tests

```powershell
# Run full verification suite (server, backend, root app, core, frontend lint/test/build) + build bin\BetterPWDTT.exe
.\scripts\verify.ps1 -Core -Build
```

Or run individual suites manually:

```powershell
# Client core, Windows backend, and root tests
go test ./core/...
go test -v ./backend/...
go test -v .

# Server tests
Set-Location server; go test -v ./...

# Regenerate Wails v3 TypeScript bindings after modifying backend service signatures
wails3 generate bindings -ts

# Frontend lint, tests & production build
Set-Location frontend; npm ci; npm run lint; npm test; npm run build
```

---

## Acknowledgements

- Desktop UI concept, orb aesthetic, and Windows Wails inspiration: [**luminescq/PWDTT**](https://github.com/luminescq/PWDTT)
- Core protocol engine, TURN/DTLS/Direct/Raw transports, VK auth & captcha solvers, diagnostics, deploy script, and VPS server: [**SpaceNeuroX/proxy-turn-vk-android (qWDTT)**](https://github.com/SpaceNeuroX/proxy-turn-vk-android)
