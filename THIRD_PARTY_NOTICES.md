# Third-Party Notices & Attribution

BetterPWDTT is licensed under the **GNU General Public License v3.0 (GPL-3.0)** (see [`LICENSE`](LICENSE)). Anyone is free to copy, study, modify, and redistribute BetterPWDTT under the terms of the GPL-3.0.

All third-party upstream projects, libraries, prebuilt binaries, fonts, and datasets included in or used by BetterPWDTT remain the property of their respective copyright holders and are governed by their own licenses listed below.

---

## Upstream Projects

| Project | Authors / Maintainers | License | Source |
| :--- | :--- | :--- | :--- |
| **qWDTT (`proxy-turn-vk-android`)** | SpaceNeuroX and contributors | GNU GPLv3 (`GPL-3.0`) | https://github.com/SpaceNeuroX/proxy-turn-vk-android |
| **PWDTT** | luminescq and contributors | GNU GPLv3 (`GPL-3.0`) | https://github.com/luminescq/PWDTT |

BetterPWDTT adapts the core networking engine (`core/`), VPS daemon (`server/`), protocol, VK authentication, diagnostics, and deployment concepts from **qWDTT**, and draws desktop UX and Power Orb design inspiration from **PWDTT**.

---

## Embedded Binaries, Fonts & Datasets

| Component | Owner / Source | License | Notes |
| :--- | :--- | :--- | :--- |
| **Wintun (`assets/wintun.dll`)** | WireGuard LLC / Jason A. Donenfeld | **Wintun Prebuilt Binaries License** (source: `GPL-2.0`) | Official unmodified signed binary redistributed per the Wintun Prebuilt Binaries License (`https://www.wintun.net/`). Must not be modified or reverse engineered. |
| **Geist Font (`Geist-*.woff2`)** | Vercel Inc. | SIL Open Font License 1.1 (`OFL-1.1`) | https://github.com/vercel/geist-font |
| **Russian IPv4 CIDR List (`ru_ipv4.txt.gz`)** | RIPE NCC (delegated extended stats) | RIPE Database / Public Allocation Records | https://www.ripe.net/ |

---

## Direct Go Dependencies (`go.mod` & `server/go.mod`)

| Module | License | Repository |
| :--- | :--- | :--- |
| `github.com/wailsapp/wails/v3` | MIT | https://github.com/wailsapp/wails |
| `golang.zx2c4.com/wireguard` (WireGuard-Go) | MIT | https://git.zx2c4.com/wireguard-go |
| `golang.zx2c4.com/wintun` | MIT | https://git.zx2c4.com/wintun |
| `gvisor.dev/gvisor` (netstack) | Apache-2.0 | https://github.com/google/gvisor |
| `github.com/pion/dtls/v3` | MIT | https://github.com/pion/dtls |
| `github.com/pion/turn/v5` | MIT | https://github.com/pion/turn |
| `github.com/pion/transport/v4` | MIT | https://github.com/pion/transport |
| `github.com/pion/logging` | MIT | https://github.com/pion/logging |
| `github.com/bogdanfinn/tls-client` | BSD-3-Clause | https://github.com/bogdanfinn/tls-client |
| `github.com/bogdanfinn/fhttp` | BSD-3-Clause | https://github.com/bogdanfinn/fhttp |
| `github.com/armon/go-socks5` | MIT | https://github.com/armon/go-socks5 |
| `github.com/cbeuw/connutil` | Apache-2.0 | https://github.com/cbeuw/connutil |
| `github.com/pkg/sftp` | BSD-2-Clause | https://github.com/pkg/sftp |
| `github.com/google/uuid` | BSD-3-Clause | https://github.com/google/uuid |
| `golang.org/x/crypto`, `golang.org/x/net`, `golang.org/x/sys` | BSD-3-Clause | https://cs.opensource.google/go/x |

---

## Direct Frontend Dependencies (`frontend/package.json`)

| Package | License | Repository |
| :--- | :--- | :--- |
| `react`, `react-dom` | MIT | https://github.com/facebook/react |
| `@wailsio/runtime` | MIT | https://github.com/wailsapp/wails |
| `@tabler/icons-react` | MIT | https://github.com/tabler/tabler-icons |
| `qrcode` | MIT | https://github.com/soldair/node-qrcode |
| `vite`, `vitest`, `typescript`, `eslint` (build/test tooling) | MIT / Apache-2.0 | Respective upstream repositories |

---

## Notice for Redistributions

When copying, modifying, or redistributing BetterPWDTT or derivative works:
1. Keep the full [`LICENSE`](LICENSE) (GNU GPLv3) and this [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) intact.
2. Preserve all copyright notices, attribution links, and upstream license terms of every component used.
3. Comply with the Wintun Prebuilt Binaries License if distributing the official signed `wintun.dll`.
