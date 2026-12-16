# [OUTDATED] BetterPWDTT Initial Implementation Plan (`v2.0.0` Archive)

> [!WARNING]
> **OUTDATED — Historical Reference Only (Initial First Release `v2.0.0`)**
>
> This document is the original bootstrap planning document from before BetterPWDTT's first release (`v2.0.0`) and is **intentionally archived here as outdated**. Do not spend time maintaining or treating this file as current specification — subsequent releases (`v2.0.1`–`v2.0.8+`) changed build configuration (`build/config.yml` + `Taskfile.yml` instead of `wails.yaml`), Go DNS / DoH presets & physical-NIC binding, Connect sliders & instant auto-save Settings, subscription quotas/device counters, tray behavior, immutable `device_id` protections, hardcoded GitHub release checks, and verbose debug logging.
>
> For current documentation, features, architecture, and build instructions, see **[README.md](./README.md)**.

---

# BetterPWDTT Implementation Plan

## Goal Description

Build **BetterPWDTT** in `E:\BetterPWDTT` as a next-generation Windows 10/11 desktop VPN client and VPS management suite that combines the clean desktop UX of [luminescq/PWDTT](https://github.com/luminescq/PWDTT) with the modern protocol, transport modes, authentication chains, diagnostics, server administration, and SSH deployment capabilities of [SpaceNeuroX/proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android) (`qWDTT`).

Key upgrades over `PWDTT`:
1. **Wails v3.1.0 (`github.com/wailsapp/wails/v3`)**: Migrate from Wails v2 (`v2.14.0`) to Wails **v3.1.0** using Wake (`wails.yaml`), modular Go `Service` bindings (`app.RegisterService`), native `SystemTray`, native `SingleInstance`, and multi-window `WebviewWindow` support (used for VK Account login and fallback Captcha WebView).
2. **Full qWDTT Server Compatibility (`server/` + `deploy/deploy.sh`)**: Include the complete qWDTT v2 server (`wdtt-server`) supporting DTLS (`:56000`), Direct no-DTLS (`-listen-direct`), Raw-IP TUN/NAT (`-listen-raw`), HTTPS Admin API (`-admin-listen :56002` with SHA-256 cert pinning + Bearer auth), Profile Self-Service HTTP API (`/api/profile/*`), server-side `netdiag` probes, multi-user `passwords.json` with device limits and traffic tracking, and optional Telegram bot.
3. **Full qWDTT Client Engine (`core/`)**: Port `qWDTT/go_client` as an embeddable Go library (`package core`) supporting **VPN (Wintun WireGuard)**, **Raw-IP TUN (`rawtun`)**, and **SOCKS5 (`socks` via userspace `netstack`)**, plus **Direct No-DTLS (`-notls`)**, **`unified` dual audio+video RTP obfuscation**, **VK Teams** autonomous TURN auth (zero links/login required), **VK Links** (`vkcalls`/`legacy` + Go v2 PoW/slider + WebView fallback), **VK Account** WebView auth, **Go DNS / DoH chains**, **Ping**, **Hash Checking**, and **Multi-Step Diagnostics (`-diag`)**.
4. **Windows 10/11 Server Management & SSH Deploy**: Integrated **Managed Servers** store (secrets encrypted with Windows DPAPI), 1-click **SSH/SFTP remote deploy/update/uninstall** with embedded cross-compiled `linux/amd64` and `linux/arm64` `wdtt-server` binaries, **Server Health Checking**, and a full **Admin Panel** (create/edit/extend/activate/deactivate/delete accesses, unbind devices, inspect traffic, export `qwdtt://` / `wdtt://` / `.conf` / QR).

---

## Toolchain & Environment Status

> **Note:** **No Go update is needed.** Checked locally:
> - **Installed Go:** `go1.27.4 windows/amd64` (Wails v3.1.0 requires `go 1.26.0`, so local Go already exceeds the requirement).
> - **Installed Tools:** `node v25.8.2`, `npm`, `git 2.44.0`, MinGW `gcc` (`E:\Programki\mingw64\bin\gcc.exe`), Windows OpenSSH `ssh.exe`.
> - **Missing Wails v3 CLI:** `C:\Users\anarogpc\go\bin\wails.exe` is `v2.12.0`. Upon plan approval, `wails3` v3.1.0 will be installed via:
>   ```powershell
>   go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
>   ```

---

## Confirmed Design Decisions

1. **Windows UAC / Privilege Model:** Use `requestedExecutionLevel level="requireAdministrator"` in the Windows manifest (matching `PWDTT`), paired with Task Scheduler autostart (`/rl HIGHEST`) so autostart skips UAC prompts and Wintun TUN (`VPN` and `Raw-IP TUN` modes) works out of the box in one binary.
2. **Split Tunneling Scope:** Support **IP / CIDR / wildcard / domain-resolved bypass routing** only (matching `qWDTT`'s `BypassRoutes.kt`). Do **not** include per-`.exe` split tunneling.
3. **Config & URI Protocol Handlers:** Store all configs, logs, and DPAPI-encrypted secrets cleanly under `%APPDATA%\BetterPWDTT` (no migration from `%APPDATA%\pwdtt`), and register `qwdtt://` and `wdtt://` URI scheme handlers in Windows Registry (`HKCU\Software\Classes`).
4. **Update Checker:** Include the GitHub update checker UI & backend flow, **disabled by default**, with configurable repository slug (empty by default so checks return `"no connection to GitHub"` / unavailable until a release repository is configured).
5. **Embedded Linux Server Binaries for SSH Deploy:** Cross-compile `./server` (`CGO_ENABLED=0`) for `linux/amd64` and `linux/arm64`, gzip-compress, and embed in `BetterPWDTT.exe` for offline 1-click SSH/SFTP deployment.
6. **Desktop UI Layout:** Responsive Wails v3.1.0 desktop app (`1020×680`, min `860×580`) with left navigation rail, keeping `PWDTT`'s animated Power Orb and Geist typography on the **Connect** view while providing full views for **Profiles & Subscriptions**, **Servers (SSH Deploy & Admin)**, **Diagnostics**, **Bypass**, **Logs**, and **Settings**.

---

## Architecture Overview

```mermaid
flowchart LR
  subgraph UI["Frontend (React 19 + TS + Vite 8 + @wailsio/runtime)"]
    Connect["Connect & Status"]
    Profiles["Profiles, Groups & Subscriptions"]
    Servers["Servers, SSH Deploy & Admin"]
    Diag["Diagnostics & Hash Check"]
    Bypass["Bypass Routes"]
    Logs["Logs & Bug Report"]
    Settings["Settings"]
  end

  subgraph Wails["Wails v3.1.0 Desktop Host (Windows 10/11)"]
    App["application.New + Wake (wails.yaml)"]
    Tray["Native SystemTray & SingleInstance"]
    AuthWin["Secondary WebviewWindow (VK Auth & Captcha)"]
    Services["Go Services (Tunnel, Profile, ServerAdmin, Diagnostics, Auth, Settings)"]
  end

  subgraph Engine["Embedded Tunnel & Network Stack"]
    Core["core/ (qWDTT go_client engine)"]
    WG["Wintun + wireguard-go (VPN Mode)"]
    Raw["Wintun Direct Packet Bridge (Raw-IP Mode)"]
    Socks["netstack WG + SOCKS5 Server (SOCKS Mode)"]
    WinRoute["Windows Route Manager (0.0.0.0/1 + 128.0.0.0/1 + Bypass)"]
  end

  subgraph Remote["Remote Infrastructure"]
    VK["VK Teams / VK Calls / VK Account + TURN Relays"]
    VPS["Linux VPS: wdtt-server (DTLS, Direct, Raw, Admin HTTPS, Profile HTTP, NetDiag)"]
  end

  UI <--> Services
  Services --> AuthWin
  Services --> Core
  Core --> WG --> WinRoute
  Core --> Raw --> WinRoute
  Core --> Socks
  Services <-->|"SSH/SFTP Deploy & Check"| VPS
  Services <-->|"TLS-Pinned HTTPS Admin & Profile APIs"| VPS
  Core <-->|"TURN UDP/TCP + RTP-obfs AEAD"| VK
  VK <-->|"UDP Relay"| VPS
```

---

## Proposed Changes

### 1. Project Bootstrap & Wails v3.1.0 Configuration

Set up a clean Wails v3.1.0 workspace in `E:\BetterPWDTT` using Wake (`wails.yaml`) and modular Go packages.

#### [NEW] `wails.yaml`
- Configure Wails v3.1.0 Wake manifest (`version: 3`):
  - `project`: `name: betterpwdtt`, `product_name: BetterPWDTT`, `identifier: dev.betterpwdtt.client`, `binary_name: BetterPWDTT`, `icon: build/appicon.png`.
  - `frontend`: `directory: frontend`, `install: [npm, install]`, `build: [npm, run, build]`, `dev: [npm, run, dev]`, `output: frontend/dist`.
  - `targets.windows/amd64` and packaging configuration (`nsis` / portable exe).

#### [NEW] `go.mod`
- Module `betterpwdtt`, `go 1.26.0` (compatible with installed `go1.27.4`).
- Key dependencies:
  - `github.com/wailsapp/wails/v3 v3.1.0`
  - `golang.zx2c4.com/wireguard` & `golang.zx2c4.com/wintun`
  - `github.com/pion/dtls/v3`, `github.com/pion/turn/v5`, `github.com/pion/transport/v4`, `github.com/pion/logging`
  - `github.com/bogdanfinn/tls-client` & `github.com/bogdanfinn/fhttp`
  - `github.com/armon/go-socks5`
  - `golang.org/x/crypto` (SSH, ChaCha20-Poly1305, HKDF, Curve25519)
  - `github.com/pkg/sftp` (SFTP upload during remote deploy)
  - `golang.org/x/sys` (Windows DPAPI, IP Helper API, process flags)

#### [NEW] `build/windows/BetterPWDTT.exe.manifest`
- PerMonitorV2 DPI awareness + Common Controls v6 + `requireAdministrator` (per Decision #1).

#### [NEW] `scripts/build-server-assets.ps1`
- Cross-compiles `./server` with `CGO_ENABLED=0` for `linux/amd64` and `linux/arm64`, verifies no legacy `wg0`/`/etc/wireguard` tokens, gzip-compresses them into `backend/deployassets/wdtt-server-linux-amd64.gz` and `wdtt-server-linux-arm64.gz` alongside `deploy.sh` for `embed.FS`.

---

### 2. Server Side — Synced with qWDTT (`server/` & `deploy/`)

Maintain 100% wire, API, database, and deployment compatibility with `SpaceNeuroX/proxy-turn-vk-android` so both **BetterPWDTT** and **Android qWDTT** can use and manage the exact same VPS.

#### [NEW] `server/` (independent `server/go.mod`, pure Go `CGO_ENABLED=0`)
Port all server components from `SpaceNeuroX/proxy-turn-vk-android/server`:
- `main.go`, `core.go`, `keys.go`, `buffers.go`, `utilities.go`, `optimization.go` (BBR + sysctl tuning)
- `connections.go`: `DTLS` listener (`-listen`, default `0.0.0.0:56000`), `Direct` no-DTLS listener (`-listen-direct`), `GETCONF:` / `AUTH:` / `READY` / `READY_OK` / variable-length `0xFF` keepalive pong.
- `raw.go`: `Raw-IP` TUN router (`wdttraw0`, `10.70.66.1/16`, `rawMTU=1280`), `GETCONF_RAW:` / `RAWCONF:` / `DISCONNECT_RAW:`, downlink session round-robin & idle eviction (`90s`).
- `obfs.go` & `rtp_streams.go`: RTP-obfs ChaCha20-Poly1305 AEAD, HKDF password wrap keys, dual audio/video SSRC stream shaping, replay protection window.
- `wireguard.go` & `nat.go`: Userspace WireGuard (`wdtt0`, `10.66.66.1/16`, `loopbackOnlyBind`), iptables/nftables `MASQUERADE`, `FORWARD`, and `TCPMSS --clamp-mss-to-pmtu`.
- `admin_api.go`: HTTPS Admin API (`-admin-listen`) with TLS v1.2+, constant-time SHA-256 Bearer token auth + IP brute-force lockout, endpoints:
  - `GET /admin/passwords`
  - `POST /admin/passwords`
  - `POST /admin/passwords/update`
  - `POST /admin/passwords/deactivate`
  - `POST /admin/passwords/activate`
  - `POST /admin/passwords/unbind-device`
  - `POST /admin/passwords/delete`
- `profile_api.go`: HTTP endpoints on `-listen` TCP (`:56000`):
  - `GET /api/profile/challenge`
  - `POST /api/profile/status`
  - `POST /api/profile/unbind`
- `netdiag.go`: Encrypted diagnostic probe responder (`QWDTT-DIAG/1` -> `QWDTT-DIAG-OK/1`) supporting password key & `diag.key` (`dk=`), rate-limiting, clock-skew + nonce replay guard, and status reporting (`ok`, `unknown`, `expired`, `deactivated`, `device_limit`, `no_password`).
- `database_bot.go`, `bot_links.go`, `statistics.go`: `passwords.json` persistence, device binding limits, traffic accounting, `qwdtt://config?...` and `.conf` link builders, and optional Telegram bot.

#### [NEW] `deploy/deploy.sh`
- Sync with `qWDTT` `deploy.sh` v3.2:
  - Supports Debian/Ubuntu (`apt`), RHEL/Alma/Rocky/Fedora (`dnf`/`yum`), Arch (`pacman`).
  - Accepts `WDTT_DTLS_PORT`, `WDTT_WG_PORT`, `WDTT_SSH_PORT`, `WDTT_ADMIN_PORT`, `WDTT_DIRECT_PORT`, `WDTT_RAW_PORT`, `WDTT_ADMIN_ID`, `WDTT_DNS_SERVERS`.
  - Preserves `/etc/wdtt/passwords.json`, configures `admin.token`, `main.password`, optional `bot.token`, generates self-signed `admin.crt`/`admin.key` and prints `WDTT_ADMIN_PIN|sha256/<base64>`.
  - Configures systemd unit `wdtt.service`, iptables/nftables NAT & MSS clamping, and supports `install`, `status`, and `uninstall`.

---

### 3. Client Core Engine (`core/`) — Ported from `qWDTT/go_client`

Replace `PWDTT/core` entirely with an upgraded, library-first version of `qWDTT/go_client` (zero `os.Exit` / `log.Fatal` inside library code; clean `context.Context` cancellation and structured `chan Event`).

#### [NEW] `core/` Modules
- **`core.go` & `events.go`**:
  - `CoreConfig`: `PeerAddr`, `Password`, `Hashes`, `DeviceID`, `Workers`, `AccountPerHash`, `Mode` (`"vpn"` | `"rawtun"` | `"socks"`), `NoDTLS`, `ObfsMode` (`"audio"` | `"video"` | `"unified"`), `TurnTransport` (`"udp"` | `"tcp"`), `TurnHosts`, `VkAuthMode` (`"teams"` | `"anonymous"` | `"account"`), `VkAnonPath` (`"vkcalls"` | `"legacy"`), `CaptchaMode` (`"auto"` | `"rjs"` | `"wv"`), `GoDNS`, `DNSFallback`, `TeamsCachePath`, `ProfileDir`, `DiagKey`, `DiagPorts`, `DiagAuto`, `SocksAddr`, `SocksAuth`, `SocksUser`, `SocksPass`, `SocksSystemProxy`, `BypassRules`.
  - Structured events emitted to `Bridge`/`TunnelService`: `state_changed`, `log`, `stats` (active workers, uplink/downlink bytes), `wg_config`, `raw_config`, `socks_ready`, `captcha_required` (request ID + `redirect_uri` + `session_token` + mode), `account_auth_required` (for VK Account WebView), `vk_anon_disabled`, `diag_event`, `error`, `ready`.
- **Credential & Auth Pipelines**:
  - `creds_teams.go` & `creds_teams_store.go`: Default autonomous VK Teams guest registration -> OK Calls conversation -> 8-hour cached credentials (`teams_creds.json`, `Pending` tracking, rate-limit backoff & budget protection).
  - `creds.go`, `creds_vkcalls.go`, `namegen.go`, `profiles.go`, `vk_anon_disabled.go`: `vkcalls` (`api.vk.me`) + `legacy` fallback chain, `vk_profile.json` stored safely inside `CoreConfig.ProfileDir` (`%APPDATA%\BetterPWDTT\`) rather than current working directory.
  - `captcha_v2.go` & `captcha_v2_slider.go`: Go v2 PoW + slider solver with fallback signaling to Wails v3 `AuthWindowService` WebView (`CaptchaResultChan`).
  - `vk_account.go`: Cookie/file/live-injected TURN credentials (`InjectTurnCreds`) + silent/interactive trigger when using `account` mode.
- **Transport, Obfuscation & Multiplexing**:
  - `obfs.go`, `rtp_streams.go`, `wrap.go`: RTP-obfs AEAD, `audio`/`video`/`unified` dual-SSRC shaping, extension headers, replay window.
  - `session.go`, `group.go`, `liveness.go`, `turn_endpoint.go`, `protocol.go`, `errhint.go`:
    - DTLS (`pion/dtls/v3`) and Direct No-DTLS (`obfsDirectConn`) transports.
    - TURN UDP & TCP (`turn.NewSTUNConn`).
    - `GETCONF:` / `AUTH:` / `GETCONF_RAW:` / `DISCONNECT_RAW:` protocol handlers.
    - Adaptive `sessionLiveness` + OPUS-sized keepalives (`25–44` bytes) + pong detection.
  - `dispatcher.go`, `flow_pin.go`, `stats.go`:
    - Priority channel (`PrioCh`) for small ACK packets, chunk-affinity worker scheduling with dwell limit (`maxDwellMS`), UDP/game/DNS flow pinning (`flow_pin.go`).
    - Unified `PacketIO` interface in `Dispatcher` so `vpn` mode uses local UDP (`127.0.0.1:9000` <-> WireGuard) AND `rawtun` mode uses Windows **Wintun** directly without needing Android's Unix `SCM_RIGHTS` `tun_fd`.
- **SOCKS5 Mode (`socks5.go`, `socks_wg.go`)**:
  - Userspace `netstack.CreateNetTUN` + `go-socks5` listener with optional username/password auth and IPv4 enforcement.
- **DNS & Diagnostics (`dns_chain.go`, `doh.go`, `netdiag.go`, `ping.go`, `hashcheck.go`)**:
  - `setupGlobalResolver` (scoped cleanly for Go HTTP/TURN/VK requests using UDP DNS / DoH presets + Windows adapter fallback).
  - `RunPing(ctx, cfg)`: Measures real TURN -> Server handshake RTT in ms.
  - `CheckHashes(ctx, cfg)`: Checks each VK hash and reports `ok` / `dead` / `captcha` / `auth` / `limited` / `network`.
  - `RunDiagnostics(ctx, cfg)`: Runs full qWDTT 6-step diagnostic pipeline (`dns`, `vk_auth`, `turn_relay`, `server_probe`, `mtu_large`, `stun_control`) emitting structured `DiagEvent` updates and final actionable `DiagVerdict` (plus automatic `diagWatchdog` if tunnel fails to bring up traffic).

---

### 4. Windows 10/11 Platform Layer & Wails v3.1.0 Services (`backend/` & `main_windows.go`)

#### [NEW] `main_windows.go`
- Initialize embedded `assets/wintun.dll` near executable / verified temp path.
- Create Wails v3 application via `application.New(application.Options{...})`:
  - `Name: "BetterPWDTT"`, `Assets: application.AssetOptions{Handler: application.BundledAssetFileServer(assets)}`.
  - `Windows: application.WindowsOptions{WebviewUserDataPath: filepath.Join(configDir(), "webview2"), DisableQuitOnLastWindowClosed: true}`.
  - `SingleInstance`: `UniqueID: "dev.betterpwdtt.client"` — forwards `qwdtt://` / `wdtt://` deep-link CLI arguments to the active instance and brings window to front.
  - `RawMessageHandler`: Securely handles `window.chrome.webview.postMessage(...)` messages ONLY from `AuthWindowService` windows and verified VK origins (`vk.ru`, `vk.com`, `id.vk.com`, `vk.me`, `calls.okcdn.ru`).
  - `Services`: Registers `TunnelService`, `ProfileService`, `ServerAdminService`, `DiagnosticsService`, `AuthWindowService`, `SettingsService`.
- Create main `WebviewWindow` (`1020×680`, `MinWidth: 860`, `MinHeight: 580`, Windows 11 Mica/dark theme sync, minimize/close-to-tray support).
- Create native Wails v3 `SystemTray` (`app.SystemTray.New()`) with icon, live tooltip (`BetterPWDTT — Connected / Idle`), menu (`Show BetterPWDTT`, `Connect / Disconnect`, `Exit`).

#### [NEW] `backend/windows_tun.go`
- **Unified Windows TUN & Route Manager** for both `VPN (WireGuard)` and `Raw-IP TUN` modes:
  - Static Wintun GUID (`{59B518DA-F85C-4DF7-BEE7-4B29E3063C43}`) so Windows never spawns duplicate `BetterPWDTT 2`, `BetterPWDTT 3` adapters.
  - **`WintunRawBridge`**: Implements `core.PacketIO` over `tun.Device` (`Read(bufs, sizes, offset)` / `Write(bufs, offset)` with proper 16-byte Wintun headroom offset) for `rawtun` mode.
  - **Crash-Safe Routing**:
    - Configures the Wintun interface IP, DNS (`netsh interface ip set dnsservers`), and MTU (`1280`), sets interface metric `5`, and installs split-default routes **`0.0.0.0/1`** and **`128.0.0.0/1`** via the TUN interface.
    - Installs `/32` & CIDR bypass routes via the active physical gateway: server peer IP, resolved TURN relay IPs, configured Go DNS / DoH server IPs, VK / VK Teams / OK API CIDRs, RFC1918 LAN (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), plus user-configured **Bypass Routes** (IP, CIDR, wildcard, and resolved domains).
    - Persists active exclude routes in `state_routes.json` so on startup after an unexpected crash or power loss, `CleanupStaleRoutes()` cleanly deletes leftover bypass/split routes.
  - **Windows Adapter DNS Discovery**: Enumerates active non-TUN interface DNS servers to pass `-dns-fallback` to `core`, matching qWDTT's `NetworkDns`.
  - **Windows System Proxy Helper (optional for SOCKS5 mode)**: Sets/restores `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`ProxyEnable`, `ProxyServer` = `socks=127.0.0.1:<port>`) cleanly on start/stop/crash recovery.

#### [NEW] `backend/dpapi_windows.go`
- Encrypts sensitive fields at rest (SSH passwords, SSH private keys, SSH key passphrases, admin API tokens, server passwords, profile passwords) using Windows **DPAPI** (`CryptProtectData` / `CryptUnprotectData` via `golang.org/x/sys/windows`).

#### [NEW] `backend/service_tunnel.go`
- Coordinates `core.Core`, `WindowsTunManager`, SOCKS5 system proxy, live throughput/stats calculation (bytes/sec + total MB), session log file persistence (`%APPDATA%\BetterPWDTT\logs\`), bypass auto-refresh ticker (`20m` domain re-resolution while connected), and emits Wails v3 events (`tunnel:state`, `tunnel:stats`, `tunnel:log`, `tunnel:diag`, `tunnel:error`).

#### [NEW] `backend/service_profiles.go`
- Storage under `%APPDATA%\BetterPWDTT\`:
  - Profiles (`id`, `name`, `peer`, `password`, `hashes`, `workers`, `listenPort`, `deviceId`, `groupId`, `useGlobalHashes`, `diagKey`, `trafficMb`, `lastPingMs`, `icon`).
  - Groups (`id`, `name`) and Subscriptions (`id`, `name`, `url`, `description`, `groupId`, `trafficLimitMb`, `remoteTrafficUsedMb`, `remoteUpdatedAt`, `lastSyncAt`, `lastSyncError`).
  - Parsers/serializers: `qwdtt://config?...`, `wdtt://...`, `.conf` JSON (`qwdttConfFile`), Base64/JSON subscription payloads (`SubscriptionImport`), QR generator.
  - Self-service Profile API client: `CheckProfileAccess(profileId)` & `UnbindProfileDevice(profileId)` calling server `GET /api/profile/challenge` + HMAC-SHA256 `POST /api/profile/status` / `POST /api/profile/unbind`.
  - Clean `%APPDATA%\BetterPWDTT\` storage with no legacy migration.

#### [NEW] `backend/service_servers.go`
- **Managed Servers Store**: `id`, `name`, `ip`, `sshLogin`, `sshPassword` (DPAPI), `sshUseKey`, `sshPrivateKey` (DPAPI), `sshKeyPassphrase` (DPAPI), `sshPort`, `dns1`, `dns2`, `adminPassword` (DPAPI), `adminApiToken` (DPAPI), `adminCertPin`, `dtlsPort`, `wgPort`, `directPort`, `rawPort`, `manualPortsEnabled`.
- **SSH/SFTP Remote Deployer (`golang.org/x/crypto/ssh` + `github.com/pkg/sftp`)**:
  - Authenticates via SSH password/keyboard-interactive or PEM/OpenSSH private key (with optional passphrase).
  - Detects remote CPU architecture (`uname -m` -> `x86_64` -> `amd64`, `aarch64`/`arm64` -> `arm64`) and OS compatibility.
  - Decompresses embedded `wdtt-server` + `deploy.sh` + secret temp files (`admin.token`, `main.password`, optional `bot.token`), uploads to `/tmp/` over SFTP.
  - Executes `deploy.sh` (with `sudo -S` support if non-root), streams `WDTT_PROGRESS|<float>|<step>` and cleaned stdout/stderr events (`deploy:progress`, `deploy:log`) to the UI, parses `WDTT_ADMIN_PIN|sha256/...` and `WDTT_DEPLOY_OK`, saves token & cert pin to the server record.
  - Supports **Multi-Server Batch Deploy/Update**, **Remote Uninstall**, and **Check Server Status via SSH** (checks `systemctl is-active wdtt`, binary presence, `wdtt0`/`wdttraw0` interfaces, listening ports, recent `journalctl -u wdtt -n 30`).
- **TLS-Pinned HTTPS Admin API Client**:
  - Custom `http.Client` verifying peer certificate DER SHA-256 against `adminCertPin`.
  - Full Admin operations: `ListPasswords`, `CreatePassword`, `UpdatePassword`, `ActivatePassword`, `DeactivatePassword`, `UnbindDevice`, `DeletePassword`, and `GenerateAccessLinks` (`qwdtt://`, `wdtt://`, `.conf`, QR).

#### [NEW] `backend/service_diagnostics.go`
- Exposes:
  - `PingProfile(profileId)` & `PingAllProfiles()` using `core.RunPing`.
  - `CheckHashes(hashes)` using `core.CheckHashes` (or silent VK Account join if VK Account mode + active session cookies).
  - `CheckGoDNS(preset, custom, dohCustom)` probing UDP `:53` and HTTP/2 DoH endpoints against `login.vk.ru` (plus Windows adapter DNS discovery).
  - `RunDiagnostics(profileId)` streaming step updates (`diag:event`) and verdict.
  - `CheckServerHealth(serverId)` checking TCP port reachability (SSH, Admin HTTPS `:56002`, Profile HTTP `:56000`), Admin API `/admin/passwords` auth verification + TLS pin match, and optional SSH systemd check.

#### [NEW] `backend/service_auth.go`
- **VK Account & Captcha WebView Controller** built on Wails v3 `app.Window.NewWithOptions(...)`:
  - **VK Account Login (`OpenVkLogin`)**: Opens a native WebView2 window to `https://id.vk.com/` (persistent `WebviewUserDataPath` so cookies persist across launches). Users can log out (`ClearVkSession`), inspect login status, and test silent join.
  - **Silent / Interactive VK Call Join (`JoinCallViaWebView(hash, allowInteractive)`)**: Loads `https://vk.ru/call/join/<hash>` (or `m.vk.ru` fallback) in a hidden (or shown if auth/captcha prompt appears) WebView window with `VkAuthJoinScripts.INTERCEPTOR` injected via `JS`/`ExecJS`, capturing `turn_server` JSON via `window.chrome.webview.postMessage(...)` and returning `VkTurnCreds` directly to `core`.
  - **Fallback Smart Captcha WebView (`SolveCaptchaInWebView(mode, redirectURI, sessionToken)`)**: When `core`'s pure-Go v2 solver hits a hard challenge or `captchaMode == "wv"`, opens a secondary WebView window (hidden auto-click first in `auto` mode, visible manual window if needed or in `manual` mode), injects `CaptchaWebViewManager` JS interceptor (`captchaNotRobot.check`), and forwards `success_token` back to `core`.

#### [NEW] `backend/service_settings.go`
- Persists `AppSettings` in `%APPDATA%\BetterPWDTT\config.json` (connection mode, SOCKS settings, `noDtls`, `obfsMode`, `turnTransport`, `turnHosts`, `vkAuthMode`, `vkAnonPath`, `captchaMode`, `goDnsPreset`, `goDnsCustom`, `goDnsDohCustom`, `bypassRules`, `bypassWhitelist`, `autoStart`, `minimizeToTray`, `theme`, `globalVkHashes`, `subAutoRefreshHours`).
- Windows Task Scheduler autostart (`/tn BetterPWDTT_AutoStart /rl HIGHEST`), URI scheme registration (`HKCU\Software\Classes\qwdtt` & `wdtt`), `GenerateBugReport` (Windows version, adapter info, sanitized settings, latest full log), and release update check.

---

### 5. Frontend (`frontend/` — React 19 + TypeScript + Vite 8 + `@wailsio/runtime`)

Before writing frontend code, follow the `modern-web-guidance` skill for modern CSS (`color-scheme`, focus rings, accessible dialogs/popovers, semantic controls, fluid spacing, tabular numerals).

#### Structure under `frontend/src/`:
- **Navigation & Shell (`App.tsx`, `components/Sidebar.tsx`, `components/Titlebar.tsx`)**:
  - Left sidebar rail with routes: **Connect**, **Profiles**, **Servers**, **Diagnostics**, **Bypass**, **Logs**, **Settings**.
  - Global `Ctrl+V` clipboard listener for `qwdtt://` and `wdtt://` links, plus deep-link event handling from Wails v3 `SingleInstance`.
  - Toast notification stack and dark/light/system theme switcher matching Windows 10/11.
- **Pages & Modals**:
  1. `pages/Connect.tsx`: Preserves `PWDTT`'s animated Power Orb & Geist visual identity, adds mode/auth status pills (`Raw-IP` / `VPN` / `SOCKS5` · `VK Teams` / `Links` / `Account`), live uplink/downlink speeds (`tabular-nums`), active workers badge, quick profile/group selector, and quick access-expiry/device-slots status check.
  2. `pages/Profiles.tsx` + modals (`ProfileModal`, `SubscriptionModal`, `ExportModal`, `HashesModal`): Groups/folders, Subscriptions with traffic quota bars & refresh, Profile CRUD, Import/Export (`qwdtt://`, `wdtt://`, `.conf`, QR code), Per-profile Ping & Diagnostics, Self-service Status & Unbind Device, VK Hash Tester (`OK` / `Dead` / `Captcha` / `Auth`).
  3. `pages/Servers.tsx` + views (`ServerDeployModal`, `ServerAdminView`, `PasswordFormModal`, `PasswordShareModal`): Managed VPS cards with status check badges (SSH / Admin HTTPS / Service), single & batch **SSH Deploy / Update / Uninstall** dialog with real-time progress bar and live remote console log, and full **Admin Panel** (access list, search, create/edit/extend, active device count, traffic stats, unbind device, copy `qwdtt://` / `wdtt://` / `.conf` / QR).
  4. `pages/Diagnostics.tsx`: Live step-by-step connection diagnostics timeline (DNS -> VK Creds -> TURN -> Server Probe -> Large MTU -> STUN), actionable fix recommendations, DNS/DoH Reachability & Latency Tester.
  5. `pages/Bypass.tsx`: Bypass routes editor (IPs, CIDRs, wildcards, domains) with live DNS resolution preview, quick RFC1918 LAN preset, and whitelist/blacklist mode toggle.
  6. `pages/Logs.tsx`: Live log viewer with source filter (`All` / `Tunnel` / `Deploy` / `Diag`), level filter, search, clear, and 1-click Bug Report copy.
  7. `pages/Settings.tsx`: Clean grouped settings for Tunnel Mode & Ports (`DTLS`, `Direct`, `Raw`, `SOCKS5` + System Proxy), VK Auth (`VK Teams` / `VK Links` / `VK Account` login UI), Captcha Mode, Go DNS / DoH presets, Obfuscation (`Audio` / `Video` / `Unified`), TURN Transport (`UDP` / `TCP` + custom TURN IPs), Windows integration (Autostart, Tray, Protocol handler registration, Theme, Import from old PWDTT).

---

## Verification Plan

### 1. Toolchain & Build Verification
- Install Wails v3.1.0 CLI and validate manifest:
  ```powershell
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  wails3 version
  wails3 config check
  ```
- Cross-compile server binaries and verify pure-Go build & binary sanity checks:
  ```powershell
  .\scripts\build-server-assets.ps1
  cd server; go test ./...
  ```
- Generate Wails v3 bindings, build frontend, and build Windows desktop binary:
  ```powershell
  wails3 generate bindings
  cd frontend; npm run lint; npm run build; npm test
  cd ..; wails3 build
  ```

### 2. Automated Unit & Integration Tests
- **`server/` tests**: `obfs_test.go`, `netdiag_test.go`, plus tests for `admin_api` auth/CRUD and `profile_api` challenge-response.
- **`core/` tests**: `obfs_test.go`, `creds_teams_test.go`, `creds_cache_test.go`, `liveness_test.go`, `flow_pin_test.go`, `turn_endpoint_test.go`, `dns_chain_test.go`, `netdiag_test.go`, `vk_anon_disabled_test.go`, `account_workers_test.go` (run via `go test ./core/...`).
- **`backend/` tests**:
  - `qwdtt://` & `wdtt://` link parsing and subscription JSON/Base64 parsing.
  - CIDR subtraction / bypass route planner and Windows route cleanup persistence.
  - DPAPI roundtrip encryption/decryption test on Windows.
  - Admin API client tests against `httptest.NewTLSServer` with SHA-256 cert pin verification.
  - SSH deploy argument quoting and script output (`WDTT_ADMIN_PIN` / `WDTT_DEPLOY_OK`) parser tests.
- **`frontend/` tests**: Vitest store & link parser & component tests (`npm test`).

### 3. End-to-End Manual Verification (Windows 10/11 + Linux VPS)
1. **SSH Remote Deploy & Server Check**: Add a test Ubuntu/Debian VPS (using password or SSH key), run Deploy, verify `WDTT_DEPLOY_OK` and `WDTT_ADMIN_PIN` capture, verify Server Check reports active `wdtt.service`, ports `56000/56002/56003`, and HTTPS Admin API access.
2. **Cross-Compatibility Check**: Create an access password in BetterPWDTT's Admin Panel, import its `qwdtt://` link into both BetterPWDTT and Android qWDTT, and confirm both connect to the same VPS and appear in Active Devices.
3. **Tunnel Modes on Windows 10/11**:
   - Connect in **VPN (WireGuard)** mode -> verify Wintun adapter, IP/DNS routing, internet access, and clean route restoration on disconnect.
   - Connect in **Raw-IP TUN (`rawtun`)** mode -> verify traffic flows through `:56003` without WireGuard encapsulation.
   - Connect in **SOCKS5** mode -> verify local SOCKS5 proxy (with auth + optional Windows system proxy) routes traffic through the tunnel.
   - Toggle **Direct No-DTLS (`-notls`)** and **`Unified` obfs** -> verify successful connection and throughput.
4. **VK Auth & Diagnostics**:
   - Test **VK Teams** (no hashes/login) connection & cached reconnect.
   - Test **VK Account** login in secondary WebviewWindow and call join credential extraction.
   - Run **Diagnostics**, **Ping**, **Hash Check**, and **DNS/DoH Probe** and verify live step updates and verdicts.
5. **Windows Lifecycle**: Test minimize/close to System Tray, SingleInstance refocus & `qwdtt://` link handoff, and Task Scheduler autostart toggle.
