import { useCallback } from "react";

export type Lang = "en" | "ru";

const en = {
  appName: "BetterPWDTT",
  sidebarAria: "Sidebar navigation",
  sectionsAria: "Sections",
  navConnect: "Connect",
  navProfiles: "Profiles",
  navServers: "Servers & Deploy",
  navDiagnostics: "Diagnostics",
  navBypass: "Split Routing",
  navLogs: "Logs",
  navSettings: "Settings",

  statusDisconnected: "Disconnected",
  statusConnecting: "Connecting...",
  statusConnected: "Connected",
  statusError: "Error",

  connectBtn: "Connect",
  disconnectBtn: "Disconnect",
  cancelBtn: "Cancel",
  saveBtn: "Save",
  deleteBtn: "Delete",
  closeBtn: "Close",
  copyBtn: "Copy",
  copied: "Copied",
  retryBtn: "Retry",
  clearBtn: "Clear",
  createBtn: "Create",
  editBtn: "Edit",
  dismissBtn: "Dismiss",
  notificationsRegionLabel: "Notifications",

  // App banners & common
  importLink: "Import Link / JSON",
  pasteHint: "Ctrl+V to quick-import qwdtt:// or wdtt://",
  vkAnonDisabledMsg:
    "VK disabled anonymous call join — switch to VK Teams or VK Account auth.",
  recoveryBannerPrefix: "Settings safety check:",

  // Connect page
  pingLatency: "Ping",
  pingActiveTooltip:
    "Measures real handshake response time to the active server without starting the VPN.",
  pingFailed: "Ping failed",
  updateSubsBtn: "Update Subscriptions",
  updatingSubsBtn: "Updating...",
  updateSubsTooltip:
    "Fetch fresh servers, quotas, and expiration dates from all saved subscription links.",
  noSubscriptionsToast:
    "No saved subscriptions found. Import a subscription link in Profiles first.",
  subsUpdatedPrefix: "Subscriptions updated:",
  activeProfile: "Active Profile",
  noProfileSelected: "No profile selected",
  checkQuotaTooltip:
    "Check how many device slots are used on this server for your password, expiry date, and unbind this PC if needed.",
  profileOverrideBadge: "Server override",
  profileOverrideHint:
    "Tunnel mode/obfuscation/No-DTLS below follows the active profile instructions so this server connects properly; threads and calls remain adjustable before connecting.",
  editHashesBtn: "VK Hashes",
  editHashesTooltip:
    "Edit VK call links/hashes saved in this profile (only needed for Account or VK Links auth modes).",
  editHashesTitle: "Edit VK Call Hashes",
  editHashesHint:
    "Enter one VK call link or hash per line (or comma-separated). Required when using Links or Account mode.",
  hashesSavedToast: "VK hashes saved",
  noHashesWarning:
    "Active profile has 0 VK hashes — add at least one VK call link/hash before connecting in Links or Account mode.",
  powerLabel: "Power (Threads)",
  threadsPerCallLabel: "Threads (1 call)",
  teamsCallsHintPrefix: "Calls to be created:",
  teamsCallsRecHint: "Recommended: 18–36 threads (9 workers per call).",
  linksGroupsHintPrefix: "Worker groups:",
  linksGroupsRecHint: "Recommended: 18–36 threads (9 threads per group).",
  accountThreadsHint:
    "Recommended: 8 threads (max 9 for 1 call; keeps a 2-slot safety margin under VK's limit).",
  accountThreadsMaxWarn:
    "9 threads (1 call) leaves no safety reserve under VK's 10-slot limit — 8 recommended.",
  accountMultiHashNote: "Total across links:",
  obfsAudioShort: "Audio",
  obfsVideoShort: "Video",
  obfsUnifiedShort: "Mixed",
  obfsDescAudio: "Traffic looks like a VK voice call (OPUS).",
  obfsDescVideo: "Traffic looks like a VK video call stream (VP8).",
  obfsDescUnified: "Combined audio + video RTP masking streams.",
  vkTeamsModeDesc: "No setup needed: no call links and no VK sign-in required.",
  vkLinksModeDesc:
    "Backup method: uses your own VK call links anonymously without a VK account.",
  vkLinksOutdatedWarn:
    "Warning: VK Links without an account may not work right now while VK blocks anonymous calls (errors 960/9005). Keep it for if VK re-enables guest access, or switch to VK Teams or Account.",
  vkAccountBurnerWarn:
    "Uses your own VK call links with a signed-in VK account. Use a separate burner VK account, never your main account: we are not responsible for VK restrictions such as account freezes.",
  vkAuthSincePrefix: "Signed in:",
  vkNeedsAuthDesc: "Sign in via WebView2 before connecting in Account mode.",
  tunnelModeLegend: "Tunnel Mode",
  tunnelModeVpn: "WireGuard",
  tunnelModeRaw: "Raw-IP",
  tunnelModeSocks: "SOCKS5",
  vkAuthLegend: "VK Auth Method",
  authTeamsShort: "VK Teams",
  authAnonShort: "VK Links",
  authAccountShort: "Account",
  directNoDtlsLabel: "Direct No-DTLS (skip DTLS handshake to VPS)",
  directNoDtlsHint:
    "Works inside the tunnel between VK TURN and your VPS (applies cleanly with both UDP and TCP TURN transport). OFF: runs a DTLS handshake + double encryption on DTLS port (default 56000). ON: sends RTP-AEAD directly to the server's Direct port (default 56002, requires -listen-direct) for faster connect and lower overhead; forced ON in Raw-IP mode (default port 56003, requires -listen-raw).",
  editPortsBtn: "Ports",
  editPortsTooltip:
    "View or override DTLS, Direct No-DTLS, and Raw-IP ports for the active server.",
  editPortsTitle: "Server Ports",
  editPortsHint:
    "Subscription/profile custom ports override Settings defaults. Set Direct or Raw-IP port to 0 to automatically use the Settings defaults (standard qWDTT server ports: DTLS 56000, Direct 56002 UDP, Raw-IP 56003 UDP).",
  dtlsPortLabel: "DTLS Port (WireGuard / SOCKS5)",
  profileDirectPortLabel: "Direct No-DTLS Port (0 = auto)",
  profileRawPortLabel: "Raw-IP Port (0 = auto)",
  portsSavedToast: "Server ports updated",
  errInvalidPortsRange: "Use 1-65535 for DTLS port and 0-65535 for Direct/Raw ports.",
  turnTransportShort: "TURN",
  settingsLockedBanner:
    "Tunnel is active - disconnect to change settings, routing, or server profile.",
  settingsLockedBadge: "Locked (tunnel active)",
  pendingReconnectBanner:
    "Tunnel or routing settings changed. Your active connection keeps running undisturbed; reconnect to apply the new settings.",
  reconnectNowBtn: "Reconnect Now",
  reconnectingBtn: "Reconnecting...",
  connectRunningServerHint: "Currently connected to:",
  connectRunningRemovedNote: "(removed by subscription update - reconnect to switch)",
  settingsNextReconnectNote:
    "Tunnel is active: appearance, language, logs, and subscription settings apply immediately; tunnel, DNS, and routing changes save now and apply on next reconnect.",
  speedDown: "Download",
  speedUp: "Upload",
  workers: "Workers",
  workersActiveSuffix: "active",
  uptime: "Uptime",
  obfsShort: "Obfuscation",
  dnsShort: "DNS",
  routesShort: "Routing",
  routeAllShort: "All traffic",
  routeExcludeShort: "Exclude (Bypass)",
  routeRuModeShort: "Russia Mode (RU direct)",
  routeWhitelistShort: "Whitelist",
  connectRuQuickToggle: "Russia Mode (RU direct)",
  connectRuQuickTooltip:
    "Send Russian services (banks, Gosuslugi, Yandex, Ozon, WB, VK) directly outside VPN, while YouTube, Facebook, X, Bluesky and other foreign sites go through VPN.",
  connectDnsGuardBadge: "DNS Guard",
  connectConfigureRoutingBtn: "Configure",
  connectConfigureRoutingTooltip:
    "Open the Split Routing tab to switch presets or edit custom Bypass/Whitelist rules.",
  profileRemovedDuringPickToast:
    "That server was just removed by a subscription update. Switched to:",
  profileRemovedDuringPickEmptyToast:
    "That server was just removed by a subscription update.",
  captchaAlertText:
    "VK captcha verification required — you can open the window manually.",
  joinAlertText: "Waiting for confirmation inside the VK call window.",
  openChallenge: "Open VK / Captcha window",
  quotaTitlePrefix: "Access Quota",
  quotaLoading: "Querying server...",
  quotaDevices: "Bound Devices",
  quotaOnline: "Currently Online",
  quotaExpires: "Expires At",
  quotaBound: "This device is bound",
  quotaUnbound: "This device is not bound",
  quotaUnbindBtn: "Unbind This Device",
  quotaUnboundToast: "This device has been unbound from the server",

  // Qr modal
  qrAlt: "qwdtt:// configuration QR code",
  shareQwdttLabel: "qwdtt:// URI",
  shareWdttLabel: "Compatible wdtt:// URI",
  shareJsonLabel: "JSON Config (.conf)",
  copyJsonBtn: "Copy JSON",

  // Profiles page
  profilesSubtitle: "Profiles, groups, qwdtt://, wdtt://, Base64 and .conf JSON imports",
  defaultGroupName: "Default",
  groupBtn: "New Group",
  groupBtnTooltip:
    "Create a custom folder to group and organize your server profiles.",
  importLinkTooltip:
    "Import a subscription link, qwdtt:// or wdtt:// URI, Base64 payload, or .conf JSON file.",
  pingAllBtn: "Ping All",
  pingAllTooltip:
    "Tests real handshake latency to every saved server so you can pick the fastest one. Requires VPN to be disconnected.",
  pingingLabel: "Pinging...",
  pingAllDone: "Latency check completed",
  newProfileBtn: "New Profile",
  newProfileTooltip:
    "Manually add a single VPN server by entering its IP, port, and password.",
  allGroupFilter: "All",
  searchProfileAria: "Search profile",
  searchProfilePlaceholder: "Search by name or IP...",
  subscriptionsTitle: "Subscriptions",
  refreshSubTooltip: "Refresh subscription",
  deleteSubTooltip: "Delete subscription",
  subExpiresPrefix: "Valid until",
  subTrafficLabel: "Traffic:",
  subOfLabel: "of",
  subUpdatedPrefix: "Updated:",
  subProfilesSuffix: "profiles",
  devicesCountLabel: "Slots:",
  devicesOfLabel: "of",
  devicesThisPcBound: "This PC is bound",
  unbindDeviceTooltip: "Unbind this PC from server slot",
  refreshDevicesBtn: "Server Slots",
  refreshDevicesTooltip:
    "Checks each VPN server to show how many device slots are used by your subscription password (for example, 3 of 10). Does not scan your PC or home network.",
  profilesEmpty:
    "No profiles found. Click Import Link / JSON or create a profile manually.",
  colProfile: "Profile",
  colServer: "Server",
  colPortsWorkers: "Ports / Workers",
  colPing: "Ping",
  colActions: "Actions",
  badgeConnected: "Connected",
  badgeActive: "Active",
  hashesCountSuffix: "VK hash(es)",
  teamsNoHashHint: "VK Teams / No hash",
  workerUnit: "worker(s)",
  pingErrBadge: "error",
  quickConnectBtn: "Connect",
  quickSwitchBtn: "Switch",
  shareQrTooltip: "Share / QR",
  moveUpTooltip: "Move up",
  moveDownTooltip: "Move down",
  profileSavedToast: "Profile saved",
  profileDeletedToast: "Deleted profile",
  modalEditProfileTitle: "Edit Profile",
  modalNewProfileTitle: "New Profile",
  profNameLabel: "Profile Name",
  profGroupLabel: "Group",
  profAddrLabel: "Server Address (IP:DTLS Port)",
  profPassLabel: "Connection Password",
  showPassAria: "Toggle password visibility",
  profHashesLabel: "VK Call Hashes (comma or newline separated)",
  profHashesPlaceholder: "Optional when using VK Teams",
  profWorkersLabel: "Workers",
  profDirectLabel: "Direct Port (0 = auto)",
  profRawLabel: "Raw-IP Port (0 = auto)",
  profPortsAutoHint: "0 = use Settings default",
  profDiagKeyLabel: "Diagnostics Key (dk=)",
  profModeOvrLabel: "Profile Mode Override",
  profModeGlobal: "Use global setting",
  savingLabel: "Saving...",
  importModalTitle: "Import qwdtt:// / wdtt:// / Subscriptions",
  importTextLabel: "Paste qwdtt://, wdtt://, JSON, or Base64 payload",
  importSubSectionTitle: "Or HTTP/HTTPS Subscription URL",
  importSubUrlLabel: "Subscription URL",
  importSubNameLabel: "Subscription Group Name",
  importSubNamePlaceholder: "My Subscription",
  importingLabel: "Importing...",
  importBtn: "Import",
  newGroupModalTitle: "New Profile Group",
  newGroupNameLabel: "Group Name",
  exportPrefix: "Export",

  // Servers & Deploy page
  serversSubtitle:
    "SSH/SFTP qWDTT wdtt-server deployment to Linux VPS and TLS-pinned HTTPS Admin Panel",
  deploySelectedBtn: "Deploy Selected",
  addVpsBtn: "Add VPS",
  addVpsTooltip:
    "Add a Linux VPS with SSH access to deploy and manage your own qWDTT server.",
  deployTitlePrefix: "Deploy",
  deployProgressAria: "Deployment progress",
  deployPrepStep: "Preparing deployment...",
  deployOneDone: "Deployment completed",
  deployMultiDone: "Multi-server deployment completed",
  uninstallDone: "WDTT uninstalled from server",
  serverSavedToast: "Server saved",
  hostKeyResetToast: "SSH host fingerprint cleared",
  serversEmpty:
    "Add your VPS to automatically install the qWDTT server (Ubuntu, Debian, CentOS, AlmaLinux, Rocky, Fedora; amd64 / arm64) or manage an existing node.",
  selectServerAria: "Select server",
  colSshPorts: "SSH / Ports",
  colAdminPin: "Admin API / Pin",
  colStatus: "Status",
  pinActivePrefix: "TLS Pinned",
  pinNotConfigured: "Not configured",
  statusUnchecked: "not checked",
  deployBtn: "Deploy",
  deployBtnTooltip:
    "Connects to your Linux VPS over SSH and automatically installs or updates wdtt-server.",
  adminPanelBtn: "Admin Panel",
  adminPanelTooltip:
    "Opens the server's HTTPS Admin API to create, view, disable, or unbind VPN access passwords.",
  checkSshTooltip: "Check via SSH",
  uninstallTooltip: "Uninstall WDTT from VPS",
  deleteFromListTooltip: "Remove from list",
  vpsEditTitle: "VPS Settings",
  vpsNewTitle: "New VPS Server",
  vpsNameLabel: "Display Name",
  vpsIpLabel: "VPS IP Address or Hostname",
  vpsIpHint: "Recommended: enter your server's public IPv4 address directly (domains require working PC DNS).",
  vpsDomainWarn:
    "You entered a domain name. Russian ISPs frequently intercept plain UDP/53 DNS and return NXDOMAIN for foreign domains. Using your VPS public IPv4 address directly is much more reliable.",
  vpsCheckHostBtn: "Check Host",
  vpsCheckHostTooltip:
    "Tests System DNS vs encrypted DoH and checks if the SSH port is reachable before deploying.",
  vpsCheckingHostLabel: "Checking...",
  vpsUseIpBtn: "Use IP",
  vpsSwitchIpRetryBtn: "Switch to IP and Retry",
  vpsPreflightOk: "Host and SSH port are reachable",
  vpsPreflightDnsBlocked: "DNS interception detected",
  vpsPreflightDnsNotFound: "Domain not found",
  vpsPreflightIpBlocked: "IP or SSH port unreachable / blocked",
  vpsPreflightPortRefused: "SSH port refused connection",
  vpsPreflightReset: "Connection reset by network/firewall",
  vpsPreflightSysDns: "System DNS",
  vpsPreflightDohDns: "Encrypted DoH",
  vpsPreflightTcp: "SSH TCP",
  vpsPreflightFailed: "failed",
  vpsPreflightReachable: "reachable",
  vpsSshLoginLabel: "SSH Username",
  vpsSshPortLabel: "SSH Port",
  vpsSshUseKeyLabel: "Authenticate with SSH key",
  vpsSshKeyLabel: "Private SSH Key (OpenSSH / PEM)",
  vpsSshKeyPassLabel: "Key Passphrase / sudo password",
  vpsSshPassLabel: "SSH Password (also used for sudo if non-root)",
  vpsMainPassLabel: "Main Tunnel Password (leave blank to auto-generate)",
  vpsBotTokLabel: "Telegram Bot Token (optional)",
  vpsDtlsPortLabel: "DTLS Port",
  vpsWgPortLabel: "WireGuard Port",
  vpsAdminPortLabel: "Admin HTTPS Port",
  vpsDirectPortLabel: "Direct No-DTLS Port (0 = auto)",
  vpsRawPortLabel: "Raw-IP Port (0 = auto)",
  vpsDnsLabel: "VPS DNS Server",
  vpsDnsHint: "Comma-separated IPv4 resolvers pushed to VPN clients (e.g. 1.1.1.1, 1.0.0.1).",
  vpsResetHostKeyBtn: "Reset SSH Fingerprint",
  healthModalTitle: "VPS Status",
  healthChecking: "Checking over SSH...",
  healthServiceLabel: "wdtt Service",
  healthActive: "ACTIVE",
  healthInactive: "INACTIVE",
  healthArchTunLabel: "Architecture / TUN",
  healthPortsLabel: "Listening wdtt-server Ports",
  healthNoData: "no data",
  healthPinLabel: "Admin Panel TLS Pin",
  adminModalTitle: "VPS Admin Panel",
  adminCreateTitle: "Issue New Access Password",
  adminRefreshTooltip: "Refresh list",
  adminLabelField: "Label / User",
  adminLabelPlaceholder: "Alice / Laptop",
  adminDaysField: "Validity (days)",
  adminMaxDevField: "Max Devices",
  adminHashField: "Client VK Hashes (optional)",
  adminCreateBtn: "Create Password",
  adminPassCreatedToast: "Access password created",
  adminLoading: "Loading access credentials...",
  colUser: "User",
  colDevices: "Devices",
  colTraffic: "Traffic",
  colExpires: "Expires",
  accessDefaultLabel: "Access",
  badgeDisabled: "Disabled",
  onlineCountPrefix: "online:",
  addLocalProfileTooltip: "Import as local profile",
  addedProfileToast: "Added profile",
  enableShortBtn: "Enable",
  disableShortBtn: "Disable",
  unbindAllDevicesBtn: "Unbind Devices",
  unbindAllTooltip: "Disconnect & unbind all devices",
  deletePassTooltip: "Delete password",

  // Diagnostics page
  diagSubtitle:
    "Step-by-step qWDTT channel checks, VK call hash verification, and Go DoH/DNS probing",
  diagTablistAria: "Diagnostic tools",
  runDiag: "Full NetDiag",
  stopDiag: "Stop",
  checkHashes: "Check VK Hashes",
  dnsProbe: "DNS / DoH Probe",
  diagProfileLabel: "Target Profile",
  diagStartBtn: "Start NetDiag",
  diagStartTooltip:
    "Runs a safe step-by-step check of DNS, VK TURN, server ports, and password without connecting VPN.",
  diagPickProfileToast: "Select a profile to diagnose",
  diagEmptyHint:
    "Click Start NetDiag to test DNS, VK TURN, DTLS/Direct/Raw ports, and server authentication.",
  colStep: "Step",
  colDetails: "Details",
  diagLockedBanner:
    "Tunnel is active — disconnect before running diagnostics, hash checks, DNS probes, or pings.",
  hashCheckModeLegend: "Verification method",
  hashCheckAccountModeOpt: "VK Account (requires sign-in)",
  hashCheckAnonModeOpt: "VK Links (Anonymous)",
  hashCheckAutoAccountNote:
    "Signed in to VK: BetterPWDTT verifies whether each call hash actually opens via your VK account session.",
  hashCheckAnonNote:
    "Tests the anonymous VK call endpoint directly. Note: VK currently returns 'auth' (errors 960/9005) while anonymous calls are disabled unless checked via a signed-in VK Account.",
  hashCheckNeedAuthBanner:
    "VK rejected anonymous hash verification because guest calls are disabled (960/9005). Sign in via VK Account to verify/use call links, or use VK Teams without hashes.",
  hashesInputLabel: "VK call links or hashes (one per line or comma-separated)",
  checkingHashesLabel: "Checking...",
  hashesBtn: "Verify Hashes",
  hashesVerifyTooltip:
    "Checks whether each pasted VK call link or hash is valid and accepted by VK.",
  colHash: "Hash",
  colMessage: "Message",
  dnsPresetLabel: "DNS / DoH preset or URL (tests login.vk.ru resolution)",
  probingDnsLabel: "Probing...",
  probeDnsBtn: "Test DNS",
  probeDnsTooltip:
    "Tests whether the selected DNS/DoH server resolves login.vk.ru and shows its response latency.",
  noDnsRecords: "No DNS records returned",

  // Bypass page
  bypassSubtitle:
    "Choose what goes directly through your ISP and what goes through the VPN tunnel (IP, CIDR, offline Russia GeoIP, and encrypted DoH domain rules)",
  bypassQuickPresetsTitle: "Quick Setup Presets",
  bypassPresetAllTitle: "All Traffic via VPN",
  bypassPresetAllBadge: "Default",
  bypassPresetAllDesc:
    "Every website and app goes through the VPN tunnel. Best for full privacy outside Russia.",
  bypassPresetRuTitle: "Russia Mode (RU Direct, Abroad via VPN)",
  bypassPresetRuBadge: "Recommended for Russia",
  bypassPresetRuDesc:
    "All Russian services (Gosuslugi, Sber, T-Bank, Yandex, VK, Ozon, Wildberries, Avito) work directly without VPN. YouTube, Facebook, Instagram, X, Bluesky, Discord and all other foreign sites automatically go through VPN.",
  bypassPresetWhitelistTitle: "Only Blocked Sites via VPN",
  bypassPresetWhitelistBadge: "Whitelist",
  bypassPresetWhitelistDesc:
    "Everything goes directly via your ISP except domains/IPs you list below. Best if you only want a few sites tunneled.",
  bypassPresetAppliedToast: "Routing preset applied",
  bypassRuGeoIpLabel: "Bypass all Russian IPv4 addresses directly (offline RIPE NCC GeoIP list)",
  bypassRuGeoIpMetaPrefix: "Offline database:",
  bypassRuGeoIpMetaSuffix: "Russian IPv4 subnets (no internet or GitHub needed)",
  bypassRuGeoIpHint:
    "Automatically routes all Russian networks outside the VPN tunnel via native Windows routing. Works offline and stays clean on disconnect.",
  bypassLoadBlockedPresetBtn: "Load blocked sites starter list (YouTube, Facebook, X, Bluesky, Discord)",
  bypassLoadBlockedTooltip:
    "Fills ONLY the Whitelist box below with ready-made domains (YouTube, Facebook, Instagram, X, Bluesky, Discord). Never affects Russia Mode or Bypass rules.",
  bypassBlockedPresetLoadedToast: "Loaded starter list into Whitelist rules (auto-saved)",
  bypassWhitelistCdnNote:
    "Tip: Large platforms like YouTube, Instagram, and X constantly rotate CDN IPs. If a site partially fails to load in Whitelist mode, switch to Russia Mode above so all non-Russian CDNs automatically go through VPN.",
  bypassGuideSummary: "How Split Routing & DNS Work (Beginner Guide)",
  bypassGuideStep1Title: "1. Best choice for users in Russia: Russia Mode",
  bypassGuideStep1Body:
    "Click the 'Russia Mode' card above while disconnected, then connect as usual. Russian banks, Gosuslugi, marketplaces, and local services stay fast and direct on your Russian IP, while blocked and foreign sites (YouTube, Facebook, X, Bluesky, Instagram, Discord) open automatically through your VPN.",
  bypassGuideStep2Title: "2. Why DNS matters in Russia (8.8.8.8 / 1.1.1.1 interception)",
  bypassGuideStep2Body:
    "Many Russian ISPs intercept plain UDP port 53 requests to 8.8.8.8 and 1.1.1.1 and return fake 'domain not found' (NXDOMAIN) answers for YouTube and WhatsApp. BetterPWDTT automatically uses encrypted DNS-over-HTTPS (DoH) when resolving Whitelist domains, and you can enable 'Windows DNS Leak Protection' in Settings to block Windows/IPv6 DNS leaks outside the tunnel.",
  bypassGuideStep3Title: "3. Separate lists for Bypass vs Whitelist",
  bypassGuideStep3Body:
    "Bypass rules and Whitelist rules are stored separately so switching between Russia Mode, All Traffic, and Whitelist never mixes them up. You can add up to 10,000 rules (IPs, CIDR subnets, wildcards, or domains) and click 'Test & Resolve Rules' to preview resolved IPs safely before connecting.",
  bypassModeLegend: "Traffic Routing Mode",
  bypassModeAll: "Route all traffic through VPN",
  bypassModeAllDesc:
    "Program completely ignores everything written in the rules list below and sends 100% of your traffic through the VPN.",
  bypassModeExclude: "Bypass listed rules & Russia GeoIP (Direct / Split Exclude)",
  bypassModeExcludeDesc:
    "Everything written in the list below connects directly through your ISP and ignores the VPN. All other traffic goes through the VPN.",
  bypassModeWhitelist: "Route ONLY listed rules through VPN (Whitelist)",
  bypassModeWhitelistDesc:
    "ONLY the websites and IPs written in the list below go through the VPN. Everything else connects directly through your ISP without VPN.",
  bypassAllIgnoredBanner:
    "All Traffic via VPN is active: the program completely ignores custom rules in this mode. Your saved Bypass and Whitelist lists stay safely preserved separately if you switch modes later.",
  bypassRulesLabel:
    "Rules (one per line; # for comments; max 10,000 rules / 25,000 IPv4 routes) - direct outside VPN",
  bypassWhitelistRulesLabel:
    "Rules (one per line; # for comments; max 10,000 rules / 25,000 IPv4 routes) - ONLY these go via VPN",
  bypassRulesPlaceholder:
    "# Hosts or IPs that bypass VPN and connect directly via your ISP\n192.168.*.*\n77.88.0.0/18\nmy-bank.ru\n*.local-service.ru",
  bypassWhitelistPlaceholder:
    "# ONLY sites or IPs listed here go through VPN (everything else connects directly)\nyoutube.com\n*.googlevideo.com\nx.com\ndiscord.com",
  bypassSeparateListsNote:
    "Bypass rules and Whitelist rules are kept in two separate lists so switching modes never mixes them up.",
  bypassRefreshHint:
    "Domain rules resolve using encrypted DoH fallback when the tunnel starts and refresh every 20 minutes while connected.",
  bypassTestBtn: "Test & Resolve Rules",
  bypassTestTooltip:
    "Safe dry-run check: verifies rule syntax and previews which IPv4 addresses your domains/IPs resolve to right now. Does not connect VPN or modify Windows routing.",
  bypassTestInlineHint:
    "Test & Resolve Rules safely previews resolved IPv4 addresses without connecting VPN or changing Windows routes.",
  bypassTestingLabel: "Resolving...",
  bypassSaveBtn: "Save Routing Rules",
  bypassSaveTooltip:
    "Saves the selected routing mode and custom rule lists. Applied the next time you connect.",
  bypassSavedToast: "Split routing rules saved",
  bypassRulesTooLargeErr:
    "Rules list exceeds 512 KB or contains invalid control characters.",
  bypassPreviewTitle: "Resolved Routes Preview",
  bypassPreviewRuIncluded: "Offline Russia GeoIP active:",
  bypassTruncatedBadge: "Capped at 25,000 CIDRs",
  bypassPreviewShowAllBtn: "Show all",
  bypassPreviewMoreSuffix: "more hidden for speed",
  bypassUnresolvedPrefix: "Could not resolve:",
  bypassNoActiveRules: "No active static or resolved custom rules",

  // Logs page
  logsSubtitleCount: "entries",
  logsSubtitlePrefix: "Core engine and Windows tunnel journal",
  copyLogsDone: "Logs copied to clipboard",
  copyLogsTooltip: "Copy all currently visible log lines to your clipboard.",
  clipboardUnavailable: "Clipboard unavailable",
  bugReportSaved: "Bug report saved to",
  bugReportBtn: "Save Bug Report (redacted)",
  bugReportTooltip:
    "Saves a text file with recent logs and settings for troubleshooting. Passwords, tokens, and hashes are automatically masked.",
  openLogsFolderBtn: "Open log folder",
  openLogsFolderTooltip:
    "Open the folder where Debug mode writes timestamped log files when the app exits.",
  clearLogsTooltip:
    "Clears the live in-memory log viewer (does not delete saved log files on disk).",
  autoScrollLabel: "Auto-scroll",
  verboseLogsShortLabel: "Debug",
  logsFilterAria: "Filter logs",
  logsFilterPlaceholder: "Filter messages...",
  logsEmpty: "No matching log entries.",

  // Settings page & detailed technical descriptions + validation errors
  settingsSubtitle:
    "Protocol tuning, VK authentication, DNS, Windows OS integration, and safety defaults",
  settingsSavedToast: "Settings saved",
  settingsAutoSavedBadge: "Auto-saved",
  settingsAutoSavingBadge: "Saving...",
  settingsInvalidBadge: "Invalid fields not saved",
  settingsResetBtn: "Reset Defaults",
  settingsResetTooltip:
    "Restores all settings to safe defaults without removing your profiles, subscriptions, or Device ID.",
  settingsResetDoneToast: "Settings reset to safe defaults",
  fixValidationBanner: "Please correct the highlighted fields before saving.",

  secAppearanceTitle: "Appearance & Language",
  themeLabel: "Color Theme",
  themeHint: "Controls dark/light surface palette or follows the Windows theme setting.",
  themeDark: "Dark",
  themeLight: "Light",
  themeSystem: "Follow Windows",
  languageLabel: "Interface Language",
  languageHint: "Applies to the desktop UI and system tray menu immediately upon saving.",

  secVkAuthTitle: "VK Authentication & Captcha",
  vkSignIn: "Sign in to VK",
  vkSignedIn: "VK account connected",
  vkNotSignedIn: "Not signed in",
  vkClearSession: "Clear VK Session",
  vkClearedToast: "VK session cookies cleared",
  vkAuthModeLabel: "VK Auth Mode",
  vkAuthModeHint:
    "VK Teams (default) creates temporary calls automatically with zero setup. Account uses your call links via WebView2 login. VK Links runs without an account (may fail while VK blocks anonymous calls).",
  vkAuthTeamsOpt: "VK Teams (recommended default)",
  vkAuthAnonOpt: "VK Links (Anonymous · may fail if VK blocks guests)",
  vkAuthAccountOpt: "VK Account (Call links + WebView2 login)",
  vkAnonPathLabel: "Anonymous Endpoint Path",
  vkAnonPathHint:
    "vkcalls mimics modern browser call join; switch to legacy if anonymous calls fail with API errors.",
  captchaModeLabel: "Captcha Solver Strategy",
  captchaModeHint:
    "Auto runs the fast Go v2 solver first and falls back to WebView2 if slider/interactive captcha appears. Select WV if Go v2 is consistently rate-limited.",
  captchaAutoOpt: "Auto (Go v2 -> WebView2)",
  captchaRjsOpt: "Go v2 first + WebView2 fallback",
  captchaWvOpt: "WebView2 directly",
  accountPerHashLabel: "Account Threads per Call",
  accountPerHashHint:
    "Concurrent TURN sessions per call when using VK Account mode (1-16; max 9 recommended on 1 call, 8 recommended to keep a safety margin).",

  secTransportTitle: "Tunnel Protocol, Obfuscation & DNS",
  modeVpn: "VPN (WireGuard)",
  modeRaw: "Raw-IP TUN",
  modeSocks: "SOCKS5 Proxy",
  defaultModeLabel: "Default Tunnel Mode",
  defaultModeHint:
    "WireGuard (VPN) gives full compatibility via Wintun; Raw-IP bypasses WireGuard overhead for maximum speed if supported by server raw port; SOCKS5 exposes a local proxy without system-wide TUN routes.",
  obfsLabel: "RTP Obfuscation Profile",
  obfsHint:
    "Disguises VPN packets as WebRTC media frames. Audio works reliably everywhere; try Video or Unified if packet inspection throttles sustained throughput.",
  obfsAudioOpt: "Audio (Opus RTP)",
  obfsVideoOpt: "Video (VP8 RTP)",
  obfsUnifiedOpt: "Unified",
  turnTransportLabel: "TURN Relay Transport",
  turnTransportHint:
    "TCP is the default and works most reliably when ISPs throttle or block UDP traffic. Switch to UDP for slightly lower latency if your network allows unrestricted UDP.",
  goDnsLabel: "DNS for VK (Resolver / DoH)",
  goDnsHint:
    "Resolves login.vk.ru and api.vk.me on connection. If the selected DNS does not respond, your network / fallback DNS is used.",
  dnsGroupUdp: "UDP · port 53",
  dnsGroupDoh: "DoH · HTTPS",
  dnsCustomUdpLabel: "Custom UDP DNS Server(s)",
  dnsCustomDohLabel: "Custom DoH Endpoint URL(s)",
  dnsCheckBtn: "Check DNS",
  dnsCheckTooltip:
    "Tests right now whether this DNS/DoH provider can resolve login.vk.ru.",
  dnsReachablePrefix: "Reachable:",
  dnsFallbackLabel: "Fallback DNS Servers (comma-separated)",
  dnsFallbackHint:
    "Plain IP / host:port resolvers used if the primary Go DoH endpoint times out (e.g. 77.88.8.8, 1.1.1.1).",
  workersLabel: "Minimum Workers",
  workersHint:
    "Parallel TURN streams (1-64). Higher values boost throughput on congested paths, but setting too high on weak links or strict rate limits may cause reconnect churn.",
  turnHostsLabel: "Custom TURN Hosts (optional)",
  turnHostsHint:
    "Override/append TURN server IPs or hostnames separated by commas/spaces. Leave empty for automatic VK TURN discovery.",
  turnPortLabel: "Custom TURN Port (optional)",
  turnPortHint: "Leave empty for standard TURN port (3478), or specify 1-65535.",
  customDnsLabel: "Wintun Adapter IPv4 DNS (optional)",
  customDnsHint:
    "Overrides DNS assigned to the virtual VPN adapter (comma-separated IPv4, e.g. 1.1.1.1, 8.8.8.8). Leave blank to use server-pushed DNS.",
  goDnsUdpInterceptWarn:
    "Warning: Russian ISPs widely intercept plain UDP/53 queries to Google (8.8.8.8), Cloudflare (1.1.1.1), and OpenDNS, returning fake NXDOMAIN errors. Switch to encrypted DoH or Quad9 (9.9.9.9) for reliable lookups.",
  switchToDohBtn: "Switch to Quad9 DoH",
  switchToYandexDohBtn: "Switch to Yandex DoH",
  blockOutsideDnsLabel: "Windows DNS Leak Protection (block outside port 53)",
  blockOutsideDnsHint:
    "Blocks plaintext outbound DNS (UDP/TCP port 53 on IPv4 & IPv6) outside the VPN adapter using a dynamic Windows WFP session while connected. Prevents Windows SMHNR router leaks and IPv6 DNS hijacking by Russian ISPs, and removes itself automatically on disconnect or crash without affecting other VPNs.",
  directPortLabel: "Default Direct No-DTLS Port",
  directPortHint:
    "Default server UDP port for Direct AEAD mode without DTLS when omitted by subscription/profile (1-65535, must differ from Raw port; qWDTT default: 56002 UDP — does not conflict with Admin HTTPS TCP 56002).",
  rawPortLabel: "Default Raw-IP Port",
  rawPortHint:
    "Default server UDP port for Raw-IP TUN mode and VPS deploy when omitted by subscription/profile (1-65535; qWDTT default: 56003 UDP).",
  diagAutoLabel: "Run automatic NetDiag when tunnel stalls",
  diagAutoHint:
    "Probes server, TURN reachability, and auth keys automatically if no downlink arrives shortly after connecting.",
  noDtlsDefaultLabel: "Prefer Direct No-DTLS (skip DTLS handshake to VPS)",
  noDtlsDefaultHint:
    "Works between VK TURN and your VPS regardless of whether TURN Transport is UDP or TCP. OFF uses DTLS + double encryption on DTLS port (default 56000). ON sends RTP-AEAD straight to the VPS Direct port (default 56002 UDP, requires -listen-direct); Raw-IP always disables DTLS and targets the Raw port (default 56003 UDP, requires -listen-raw).",

  secSocksTitle: "Local SOCKS5 Proxy Settings",
  socksAddrLabel: "SOCKS5 Listen Address",
  socksAddrHint:
    "Local bind host:port for SOCKS5 mode (default 127.0.0.1:1080). Do not bind 0.0.0.0 unless LAN devices need access and auth is enabled.",
  socksAuthLabel: "Require SOCKS5 username & password",
  socksAuthHint:
    "Protects local SOCKS5 port with credentials. Both username and password are required when enabled.",
  socksUserLabel: "SOCKS5 Username",
  socksPassLabel: "SOCKS5 Password",
  setSystemProxyLabel: "Set Windows System Proxy automatically in SOCKS5 mode",
  setSystemProxyHint:
    "Updates Windows WinINet proxy settings while SOCKS5 is running and automatically restores them on disconnect.",

  secWindowsTitle: "Windows OS Integration",
  adminElevated: "Administrator",
  adminLimited: "Standard User",
  autoStartLabel: "Auto-start with Windows (UAC-free Task Scheduler)",
  autoStartHint:
    "Creates an elevated scheduled logon task so BetterPWDTT starts with Wintun permissions without a UAC prompt.",
  minimizeToTrayLabel: "Minimize to system tray on window close",
  minimizeToTrayHint:
    "Keeps VPN active in the background when you click the X close button.",
  startMinimizedLabel: "Start minimized to tray",
  startMinimizedHint: "Launches straight to the system tray without opening the main window.",
  autoConnectLabel: "Auto-connect active profile on launch",
  autoConnectHint:
    "Protected by startup crash-loop guard: automatically pauses if two consecutive startups terminate abnormally.",
  connectTimeoutEnabledLabel: "Auto-disconnect on connect timeout (15s)",
  connectTimeoutEnabledHint:
    "Enabled by default. Automatically disconnects and reports an error if a connection stays stuck in 'Connecting' for more than 15 seconds without establishing a tunnel (for example, WireGuard + No-DTLS on an unsupported server).",
  autoRecoverDeadTunnelLabel: "Auto-recover dead tunnel & refresh subscription",
  autoRecoverDeadTunnelHint:
    "Enabled by default. If a working tunnel loses all server workers for 45 seconds (or NetDiag confirms the server/port/password stopped responding), BetterPWDTT closes the dead tunnel to restore internet, refreshes its subscription, and automatically reconnects to the updated or next available server (max 2 attempts).",
  verboseLogsLabel: "Debug mode (write RAM logs to disk on exit)",
  verboseLogsHint:
    "Off by default. Logs stay only in RAM while running. When ON, detailed logs are captured in RAM and written to a timestamped log file on exit; when OFF, nothing is written to disk (SSD-safe).",
  autoScrollSettingLabel: "Remember auto-scroll in Logs",
  autoScrollSettingHint:
    "Automatically scrolls the Logs view to the newest entries and remembers your choice across restarts.",
  registerUriBtn: "Register qwdtt:// & wdtt:// Handlers",
  registerUriTooltip:
    "Registers Windows link handlers so clicking qwdtt:// or wdtt:// links opens them in BetterPWDTT.",
  uriActiveSuffix: "(registered)",
  uriRegisteredToast: "qwdtt:// and wdtt:// URI handlers registered in Windows",
  openConfigFolderBtn: "Open Config Folder (%APPDATA%\\BetterPWDTT)",
  openConfigFolderTooltip:
    "Opens %APPDATA%\\BetterPWDTT in Explorer where settings, profiles, and device_id are stored.",

  secSubAutoUpdateTitle: "Subscriptions Auto-Update",
  subAutoUpdateIntervalLegend: "Background Update Interval",
  subAutoUpdateOff: "Off (manual only)",
  subAutoUpdate3h: "Every 3 hours",
  subAutoUpdate6h: "Every 6 hours",
  subAutoUpdate12h: "Every 12 hours",
  subAutoUpdateIntervalHint:
    "Checks saved subscription URLs in the background when their update interval has elapsed. Works both offline and while VPN is connected (only pauses briefly while connecting), and automatically retries blocked subscriptions once VPN connects.",
  subAutoUpdateStartupLabel: "Update subscriptions on app startup",
  subAutoUpdateStartupHint:
    "Enabled by default. Refreshes subscriptions once when BetterPWDTT launches (before Auto-Connect if enabled). Deduplicated with the periodic interval so both never run twice at once.",
  subAutoUpdateBadgePrefix: "Auto-update:",
  subAutoUpdateBadgeOff: "Off",
  subAutoUpdateBadgeStartup: "startup",

  secUpdatesTitle: "GitHub Releases Checker",
  updatesEnabledBadge: "Enabled",
  updatesDisabledBadge: "Disabled by default",
  updateEnableLabel: "Check for updates automatically on startup",
  updateEnableHint:
    "Disabled by default so BetterPWDTT never contacts GitHub automatically. Clicking Check Now always queries the built-in official repository.",
  updateRepoLabel: "Official GitHub Repository",
  updateRepoLockedHint:
    "Hardcoded to the official BetterPWDTT repository and protected against external or accidental edits.",
  currentVersionLabel: "Current version:",
  latestVersionLabel: "Latest version on GitHub:",
  updateNotChecked: "Not checked yet",
  updateCheckBtn: "Check Now",
  updateCheckTooltip:
    "Queries GitHub Releases once to check if a newer BetterPWDTT version is available.",
  openGitHubBtn: "Open GitHub Page",
  openReleaseBtn: "Open Release",
  checkingLabel: "Checking...",
  updateNoConn: "No connection to GitHub",
  updateAvailablePrefix: "New version available",
  updateUpToDate: "You are on the latest version",

  // Client validation messages
  errWorkersRange: "Workers must be an integer between 1 and 64.",
  errAccountPerHashRange: "Account connections per hash must be between 1 and 16.",
  errDirectPortRange: "Direct port must be between 1 and 65535.",
  errRawPortRange: "Raw port must be between 1 and 65535.",
  errPortsSame: "Direct port and Raw port cannot be the same.",
  errSocksAddr: "Enter a valid host:port address (e.g. 127.0.0.1:1080).",
  errSocksCreds: "Username and password are required when SOCKS5 auth is enabled.",
  errGoDns: "Select a DNS preset or enter a valid custom IP / host:port / https:// DoH URL.",
  errCustomDns: "Custom DNS must contain comma-separated IPv4 addresses (e.g. 1.1.1.1, 8.8.8.8).",
  errTurnPort: "TURN port must be empty or between 1 and 65535.",
} as const;

const ru: Record<keyof typeof en, string> = {
  appName: "BetterPWDTT",
  sidebarAria: "Боковая навигация",
  sectionsAria: "Разделы",
  navConnect: "Подключение",
  navProfiles: "Профили",
  navServers: "Серверы и Деплой",
  navDiagnostics: "Диагностика",
  navBypass: "Маршрутизация",
  navLogs: "Логи",
  navSettings: "Настройки",

  statusDisconnected: "Отключено",
  statusConnecting: "Подключение...",
  statusConnected: "Подключено",
  statusError: "Ошибка",

  connectBtn: "Подключить",
  disconnectBtn: "Отключить",
  cancelBtn: "Отмена",
  saveBtn: "Сохранить",
  deleteBtn: "Удалить",
  closeBtn: "Закрыть",
  copyBtn: "Копировать",
  copied: "Скопировано",
  retryBtn: "Повторить",
  clearBtn: "Очистить",
  createBtn: "Создать",
  editBtn: "Редактировать",
  dismissBtn: "Скрыть",
  notificationsRegionLabel: "Уведомления",

  importLink: "Импорт ссылки / JSON",
  pasteHint: "Ctrl+V для быстрого импорта qwdtt:// или wdtt://",
  vkAnonDisabledMsg:
    "VK отключил анонимный вход — переключитесь на VK Teams или Аккаунт VK.",
  recoveryBannerPrefix: "Проверка настроек:",

  pingLatency: "Пинг",
  pingActiveTooltip:
    "Измеряет реальную задержку отклика до выбранного сервера без запуска VPN.",
  pingFailed: "Пинг не прошёл",
  updateSubsBtn: "Обновить подписки",
  updatingSubsBtn: "Обновление...",
  updateSubsTooltip:
    "Загрузить актуальные серверы, лимиты и сроки действия изо всех сохранённых подписок.",
  noSubscriptionsToast:
    "Сохранённых подписок пока нет. Сначала добавьте ссылку подписки во вкладке «Профили».",
  subsUpdatedPrefix: "Подписки обновлены:",
  activeProfile: "Активный профиль",
  noProfileSelected: "Профиль не выбран",
  checkQuotaTooltip:
    "Проверить, сколько слотов устройств занято по вашему паролю на этом сервере, срок действия и при необходимости открепить этот ПК.",
  profileOverrideBadge: "Задано профилем",
  profileOverrideHint:
    "Параметры режима/обфускации/No-DTLS ниже заданы инструкцией выбранного профиля или сервера, чтобы он работал корректно; число потоков и звонков можно менять перед подключением.",
  editHashesBtn: "VK Хеши",
  editHashesTooltip:
    "Редактировать ссылки/хеши звонков VK для этого профиля (нужно только для режимов «Аккаунт» и «Ссылки VK»).",
  editHashesTitle: "Редактирование VK хешей",
  editHashesHint:
    "Введите по одной ссылке или хешу звонка VK в строке (или через запятую). Нужно для режимов Ссылки и Аккаунт.",
  hashesSavedToast: "VK хеши сохранены",
  noHashesWarning:
    "У активного профиля 0 VK хешей — добавьте хотя бы один хеш звонка для подключения в режиме Ссылки или Аккаунт.",
  powerLabel: "Мощность (потоки)",
  threadsPerCallLabel: "Потоков (1 звонок)",
  teamsCallsHintPrefix: "Звонков будет создано:",
  teamsCallsRecHint: "Рекомендуем 18–36 потоков (по 9 воркеров на звонок).",
  linksGroupsHintPrefix: "Групп воркеров:",
  linksGroupsRecHint: "Рекомендуем 18–36 потоков (по 9 на группу).",
  accountThreadsHint:
    "Рекомендуем 8 потоков (макс. 9 для 1 звонка; остаётся запас от лимита VK в 10 слотов).",
  accountThreadsMaxWarn:
    "Всего 9 на 1 звонок · без запаса под лимит VK (10), рекомендуем 8.",
  accountMultiHashNote: "Всего по хешам:",
  obfsAudioShort: "Аудио",
  obfsVideoShort: "Видео",
  obfsUnifiedShort: "Микс",
  obfsDescAudio: "Трафик выглядит как голосовой звонок VK (OPUS).",
  obfsDescVideo: "Трафик маскируется под видеозвонок VK (VP8).",
  obfsDescUnified: "Комбинированный поток аудио + видео RTP.",
  vkTeamsModeDesc: "Ничего настраивать не нужно: ни ссылок на звонки, ни входа в VK.",
  vkLinksModeDesc:
    "Запасной способ: используются ваши ссылки на звонки VK без входа в аккаунт.",
  vkLinksOutdatedWarn:
    "Внимание: «Ссылки VK» без аккаунта могут не работать, пока VK блокирует анонимный вход (ошибки 960/9005). Опция оставлена на случай возврата гостевого входа; иначе используйте VK Teams или Аккаунт.",
  vkAccountBurnerWarn:
    "Использует ваши ссылки на звонки с входом через аккаунт VK. Лучше отдельный аккаунт, не основной: за ограничения VK, например заморозку, мы не отвечаем.",
  vkAuthSincePrefix: "Вход выполнен:",
  vkNeedsAuthDesc: "Перед подключением в режиме Аккаунт войдите в VK через встроенное окно.",
  tunnelModeLegend: "Режим туннеля",
  tunnelModeVpn: "WireGuard",
  tunnelModeRaw: "Raw-IP",
  tunnelModeSocks: "SOCKS5",
  vkAuthLegend: "Способ / Авторизация VK",
  authTeamsShort: "VK Teams",
  authAnonShort: "Ссылки VK",
  authAccountShort: "Аккаунт",
  directNoDtlsLabel: "Direct No-DTLS (без DTLS-рукопожатия до VPS)",
  directNoDtlsHint:
    "Работает внутри туннеля между VK TURN и вашим VPS (действует и при UDP, и при TCP TURN-транспорте). ВЫКЛ: DTLS-рукопожатие + двойное шифрование на DTLS-порт (по умолчанию 56000). ВКЛ: RTP-AEAD напрямую на Direct-порт сервера (по умолчанию 56002, нужен -listen-direct) для быстрого старта и меньшей задержки; в Raw-IP всегда ВКЛ (по умолчанию порт 56003, нужен -listen-raw).",
  editPortsBtn: "Порты",
  editPortsTooltip:
    "Посмотреть или изменить порты DTLS, Direct No-DTLS и Raw-IP для выбранного сервера.",
  editPortsTitle: "Порты сервера",
  editPortsHint:
    "Порты из подписки или профиля имеют приоритет над глобальными. Укажите 0 для Direct или Raw-IP, чтобы автоматически брать порт по умолчанию из Настроек (стандартные порты qWDTT: DTLS 56000, Direct 56002 UDP, Raw-IP 56003 UDP).",
  dtlsPortLabel: "DTLS-порт (WireGuard / SOCKS5)",
  profileDirectPortLabel: "Direct No-DTLS порт (0 = авто)",
  profileRawPortLabel: "Raw-IP порт (0 = авто)",
  portsSavedToast: "Порты сервера обновлены",
  errInvalidPortsRange: "Укажите 1-65535 для DTLS-порта и 0-65535 для Direct/Raw портов.",
  turnTransportShort: "TURN",
  settingsLockedBanner:
    "Туннель активен - отключитесь, чтобы изменить настройки, маршруты или профиль сервера.",
  settingsLockedBadge: "Заблокировано (туннель активен)",
  pendingReconnectBanner:
    "Настройки туннеля или маршрутизации изменены. Текущее подключение продолжает работать стабильно; переподключитесь, чтобы применить изменения.",
  reconnectNowBtn: "Переподключить",
  reconnectingBtn: "Переподключение...",
  connectRunningServerHint: "Сейчас подключено к:",
  connectRunningRemovedNote: "(удалён обновлением подписки - переподключитесь для смены)",
  settingsNextReconnectNote:
    "Туннель активен: тема, язык, логи и автообновление подписок применяются сразу; параметры туннеля, DNS и маршрутов сохраняются сейчас и вступят в силу при следующем переподключении.",
  speedDown: "Загрузка",
  speedUp: "Отдача",
  workers: "Потоки",
  workersActiveSuffix: "актив.",
  uptime: "Время",
  obfsShort: "Обфускация",
  dnsShort: "DNS",
  routesShort: "Маршруты",
  routeAllShort: "Весь трафик",
  routeExcludeShort: "Исключения (Bypass)",
  routeRuModeShort: "Режим РФ (РФ напрямую)",
  routeWhitelistShort: "Белый список",
  connectRuQuickToggle: "Режим РФ (РФ напрямую)",
  connectRuQuickTooltip:
    "Российские сервисы (банки, Госуслуги, Яндекс, Ozon, WB, VK) идут напрямую без VPN, а YouTube, Facebook, X, Bluesky и зарубежные сайты открываются через VPN.",
  connectDnsGuardBadge: "Защита DNS",
  connectConfigureRoutingBtn: "Настроить",
  connectConfigureRoutingTooltip:
    "Открыть вкладку «Маршрутизация» для смены пресета и редактирования списков обхода/Белого списка.",
  profileRemovedDuringPickToast:
    "Этот сервер был удалён при обновлении подписки. Выбран:",
  profileRemovedDuringPickEmptyToast:
    "Этот сервер был удалён при обновлении подписки.",
  captchaAlertText:
    "Требуется проверка капчи VK — окно можно открыть вручную.",
  joinAlertText: "Ожидание подтверждения входа/звонка в окне VK.",
  openChallenge: "Открыть окно VK / Капчи",
  quotaTitlePrefix: "Статус доступа",
  quotaLoading: "Запрос к серверу...",
  quotaDevices: "Устройства",
  quotaOnline: "Сейчас онлайн",
  quotaExpires: "Срок действия",
  quotaBound: "Это устройство привязано",
  quotaUnbound: "Это устройство не привязано",
  quotaUnbindBtn: "Открепить это устройство",
  quotaUnboundToast: "Текущее устройство откреплено на сервере",

  qrAlt: "QR-код конфигурации qwdtt://",
  shareQwdttLabel: "Ссылка qwdtt://",
  shareWdttLabel: "Совместимая ссылка wdtt://",
  shareJsonLabel: "Конфигурация JSON (.conf)",
  copyJsonBtn: "Копировать JSON",

  profilesSubtitle: "Профили, группы, подписки qwdtt://, wdtt://, Base64 и .conf JSON",
  defaultGroupName: "Основные",
  groupBtn: "Новая группа",
  groupBtnTooltip:
    "Создать папку для удобной группировки и сортировки профилей серверов.",
  importLinkTooltip:
    "Импортировать ссылку подписки, URI qwdtt:// или wdtt://, Base64 или JSON-файл (.conf).",
  pingAllBtn: "Пинг всех",
  pingAllTooltip:
    "Измеряет реальную задержку отклика до каждого сервера, чтобы выбрать самый быстрый. Работает только при отключённом VPN.",
  pingingLabel: "Пинг...",
  pingAllDone: "Замер задержек завершён",
  newProfileBtn: "Новый профиль",
  newProfileTooltip:
    "Создать один профиль сервера вручную, указав IP, порт и пароль.",
  allGroupFilter: "Все",
  searchProfileAria: "Поиск профиля",
  searchProfilePlaceholder: "Поиск по названию или IP...",
  subscriptionsTitle: "Подписки",
  refreshSubTooltip: "Обновить подписку",
  deleteSubTooltip: "Удалить подписку",
  subExpiresPrefix: "Подписка до",
  subTrafficLabel: "Трафик:",
  subOfLabel: "из",
  subUpdatedPrefix: "Обновлено:",
  subProfilesSuffix: "профилей",
  devicesCountLabel: "Слоты:",
  devicesOfLabel: "из",
  devicesThisPcBound: "Этот ПК привязан",
  unbindDeviceTooltip: "Открепить этот ПК от слота на сервере",
  refreshDevicesBtn: "Слоты на серверах",
  refreshDevicesTooltip:
    "Запрашивает у каждого VPN-сервера, сколько слотов устройств занято по вашему паролю (например, 3 из 10). Не сканирует ваш ПК и домашнюю сеть.",
  profilesEmpty:
    "Профили не найдены. Нажмите Импорт ссылки / JSON или создайте профиль вручную.",
  colProfile: "Профиль",
  colServer: "Сервер",
  colPortsWorkers: "Порты / Потоки",
  colPing: "Пинг",
  colActions: "Действия",
  badgeConnected: "Подключён",
  badgeActive: "Активный",
  hashesCountSuffix: "VK хеш(ей)",
  teamsNoHashHint: "VK Teams / Без хеша",
  workerUnit: "поток(а)",
  pingErrBadge: "ошибка",
  quickConnectBtn: "Подкл.",
  quickSwitchBtn: "Перекл.",
  shareQrTooltip: "Поделиться / QR",
  moveUpTooltip: "Выше",
  moveDownTooltip: "Ниже",
  profileSavedToast: "Профиль сохранён",
  profileDeletedToast: "Удалён профиль",
  modalEditProfileTitle: "Редактировать",
  modalNewProfileTitle: "Новый профиль",
  profNameLabel: "Название",
  profGroupLabel: "Группа",
  profAddrLabel: "Адрес сервера (IP:порт DTLS)",
  profPassLabel: "Пароль подключения",
  showPassAria: "Показать пароль",
  profHashesLabel: "VK хеши звонков (через запятую или с новой строки)",
  profHashesPlaceholder: "Для VK Teams можно оставить пустым",
  profWorkersLabel: "Потоков",
  profDirectLabel: "Direct порт (0 = авто)",
  profRawLabel: "Raw-IP порт (0 = авто)",
  profPortsAutoHint: "0 = брать из Настроек по умолчанию",
  profDiagKeyLabel: "Ключ диагностики (dk=)",
  profModeOvrLabel: "Режим профиля",
  profModeGlobal: "Из глобальных настроек",
  savingLabel: "Сохранение...",
  importModalTitle: "Импорт ссылок qwdtt:// / wdtt:// / Подписки",
  importTextLabel: "Вставьте ссылку qwdtt://, wdtt://, JSON или Base64",
  importSubSectionTitle: "Или URL подписки HTTP/HTTPS",
  importSubUrlLabel: "URL подписки",
  importSubNameLabel: "Имя группы подписки",
  importSubNamePlaceholder: "Моя подписка",
  importingLabel: "Импорт...",
  importBtn: "Импортировать",
  newGroupModalTitle: "Новая группа профилей",
  newGroupNameLabel: "Название группы",
  exportPrefix: "Экспорт",

  serversSubtitle:
    "SSH/SFTP установка qWDTT wdtt-server на VPS и защищённая TLS-pinned админ-панель",
  deploySelectedBtn: "Деплой на выбранные",
  addVpsBtn: "Добавить VPS",
  addVpsTooltip:
    "Добавить Linux VPS с SSH-доступом для установки и управления собственным сервером qWDTT.",
  deployTitlePrefix: "Деплой",
  deployProgressAria: "Прогресс деплоя",
  deployPrepStep: "Подготовка деплоя...",
  deployOneDone: "Деплой завершён",
  deployMultiDone: "Мульти-деплой завершён",
  uninstallDone: "WDTT удалён с сервера",
  serverSavedToast: "Сервер сохранён",
  hostKeyResetToast: "Отпечаток SSH хоста сброшен",
  serversEmpty:
    "Добавьте свой VPS для автоматической установки qWDTT сервера (Ubuntu, Debian, CentOS, AlmaLinux, Rocky, Fedora; amd64 / arm64) или управления существующим.",
  selectServerAria: "Выбрать сервер",
  colSshPorts: "SSH / Порты",
  colAdminPin: "Админ API / Pin",
  colStatus: "Статус",
  pinActivePrefix: "TLS Pinned",
  pinNotConfigured: "Не настроен",
  statusUnchecked: "не проверен",
  deployBtn: "Деплой",
  deployBtnTooltip:
    "Подключается к вашему Linux VPS по SSH и автоматически устанавливает или обновляет wdtt-server.",
  adminPanelBtn: "Админ-панель",
  adminPanelTooltip:
    "Открывает HTTPS админ-панель сервера для создания, просмотра, отключения и сброса устройств по паролям доступа.",
  checkSshTooltip: "Проверить по SSH",
  uninstallTooltip: "Удалить WDTT с VPS",
  deleteFromListTooltip: "Удалить из списка",
  vpsEditTitle: "Настройки VPS",
  vpsNewTitle: "Новый VPS сервер",
  vpsNameLabel: "Название",
  vpsIpLabel: "IP адрес или домен VPS",
  vpsIpHint: "Рекомендуется указывать публичный IPv4-адрес VPS напрямую (домен требует рабочего DNS на этом ПК).",
  vpsDomainWarn:
    "Указано доменное имя. Российские провайдеры часто перехватывают обычный UDP/53 DNS и возвращают NXDOMAIN для зарубежных доменов. Гораздо надёжнее указать публичный IPv4-адрес VPS напрямую.",
  vpsCheckHostBtn: "Проверить хост",
  vpsCheckHostTooltip:
    "Проверяет системный DNS против зашифрованного DoH и доступность SSH-порта перед деплоем.",
  vpsCheckingHostLabel: "Проверка...",
  vpsUseIpBtn: "Использовать IP",
  vpsSwitchIpRetryBtn: "Заменить на IP и повторить",
  vpsPreflightOk: "Хост и SSH-порт доступны",
  vpsPreflightDnsBlocked: "Обнаружен перехват DNS",
  vpsPreflightDnsNotFound: "Домен не найден",
  vpsPreflightIpBlocked: "IP или SSH-порт недоступен / заблокирован",
  vpsPreflightPortRefused: "SSH-порт отклонил подключение",
  vpsPreflightReset: "Соединение сброшено сетью/файрволом",
  vpsPreflightSysDns: "Системный DNS",
  vpsPreflightDohDns: "Зашифрованный DoH",
  vpsPreflightTcp: "SSH TCP",
  vpsPreflightFailed: "ошибка",
  vpsPreflightReachable: "доступен",
  vpsSshLoginLabel: "SSH логин",
  vpsSshPortLabel: "SSH порт",
  vpsSshUseKeyLabel: "Использовать SSH ключ",
  vpsSshKeyLabel: "Приватный SSH ключ (OpenSSH/PEM)",
  vpsSshKeyPassLabel: "Passphrase ключа / sudo пароль",
  vpsSshPassLabel: "SSH пароль (и для sudo при не-root логине)",
  vpsMainPassLabel: "Главный пароль туннеля (пусто = автогенерация)",
  vpsBotTokLabel: "Telegram Bot Token (необязательно)",
  vpsDtlsPortLabel: "DTLS порт",
  vpsWgPortLabel: "WireGuard порт",
  vpsAdminPortLabel: "Admin HTTPS порт",
  vpsDirectPortLabel: "Direct No-DTLS порт (0 = авто)",
  vpsRawPortLabel: "Raw-IP порт (0 = авто)",
  vpsDnsLabel: "DNS на VPS",
  vpsDnsHint: "IPv4-серверы DNS через запятую для клиентов VPN (например, 1.1.1.1, 1.0.0.1).",
  vpsResetHostKeyBtn: "Сбросить отпечаток SSH",
  healthModalTitle: "Состояние VPS",
  healthChecking: "Проверка по SSH...",
  healthServiceLabel: "Сервис wdtt",
  healthActive: "АКТИВЕН",
  healthInactive: "НЕ АКТИВЕН",
  healthArchTunLabel: "Архитектура / TUN",
  healthPortsLabel: "Слушающие порты wdtt-server",
  healthNoData: "нет данных",
  healthPinLabel: "TLS-пин админ-панели",
  adminModalTitle: "Админ-панель VPS",
  adminCreateTitle: "Выдать новый пароль доступа",
  adminRefreshTooltip: "Обновить список",
  adminLabelField: "Метка / Имя",
  adminLabelPlaceholder: "Иван / Телефон",
  adminDaysField: "Срок (дней)",
  adminMaxDevField: "Макс. устройств",
  adminHashField: "VK хеши для клиента (опционально)",
  adminCreateBtn: "Создать пароль",
  adminPassCreatedToast: "Пароль доступа создан",
  adminLoading: "Загрузка доступов...",
  colUser: "Пользователь",
  colDevices: "Устройства",
  colTraffic: "Трафик",
  colExpires: "Истекает",
  accessDefaultLabel: "Доступ",
  badgeDisabled: "Отключён",
  onlineCountPrefix: "онлайн:",
  addLocalProfileTooltip: "Добавить как локальный профиль",
  addedProfileToast: "Добавлен профиль",
  enableShortBtn: "Вкл.",
  disableShortBtn: "Выкл.",
  unbindAllDevicesBtn: "Сброс устр.",
  unbindAllTooltip: "Открепить все устройства",
  deletePassTooltip: "Удалить пароль",

  diagSubtitle:
    "Пошаговая проверка канала qWDTT, проверка VK хешей звонков и Go DoH / DNS резолвера",
  diagTablistAria: "Инструменты диагностики",
  runDiag: "Полная диагностика (NetDiag)",
  stopDiag: "Остановить",
  checkHashes: "Проверка хешей",
  dnsProbe: "Проверка DNS / DoH",
  diagProfileLabel: "Целевой профиль",
  diagStartBtn: "Запустить NetDiag",
  diagStartTooltip:
    "Запускает безопасную пошаговую проверку DNS, VK TURN, портов сервера и пароля без включения VPN.",
  diagPickProfileToast: "Выберите профиль для диагностики",
  diagEmptyHint:
    "Нажмите «Запустить NetDiag» для проверки DNS, VK TURN, DTLS/Direct/Raw портов и аутентификации сервера.",
  colStep: "Шаг",
  colDetails: "Детали",
  diagLockedBanner:
    "Туннель активен — отключитесь перед запуском диагностики, проверки хешей, DNS-теста или пинга.",
  hashCheckModeLegend: "Способ проверки",
  hashCheckAccountModeOpt: "Аккаунт VK (через вход)",
  hashCheckAnonModeOpt: "Ссылки VK (Анонимный)",
  hashCheckAutoAccountNote:
    "Выполнен вход в VK: BetterPWDTT проверяет каждую ссылку напрямую через сессию аккаунта VK.",
  hashCheckAnonNote:
    "Проверяет анонимный вход по ссылкам. Сейчас VK отвечает «auth» (960/9005), пока анонимные звонки отключены; для точной проверки войдите в аккаунт VK.",
  hashCheckNeedAuthBanner:
    "VK отклонил анонимную проверку (гостевой вход отключён: 960/9005). Войдите в аккаунт VK для проверки/работы по ссылкам или используйте VK Teams без хешей.",
  hashesInputLabel: "VK ссылки или хеши (по одному в строке или через запятую)",
  checkingHashesLabel: "Проверка...",
  hashesBtn: "Проверить хеши",
  hashesVerifyTooltip:
    "Проверяет, действительна ли каждая указанная ссылка или хеш звонка VK.",
  colHash: "Хеш",
  colMessage: "Сообщение",
  dnsPresetLabel: "DNS / DoH пресет или URL (тест резолва login.vk.ru)",
  probingDnsLabel: "Проверка...",
  probeDnsBtn: "Тест DNS",
  probeDnsTooltip:
    "Проверяет, отвечает ли выбранный DNS/DoH-сервер на запрос login.vk.ru и его задержку.",
  noDnsRecords: "Нет DNS записей",

  bypassSubtitle:
    "Настройте, что работает напрямую через провайдера, а что идёт через VPN (IP, CIDR, офлайн-база GeoIP РФ и домены через DoH)",
  bypassQuickPresetsTitle: "Быстрые профили маршрутизации",
  bypassPresetAllTitle: "Весь трафик через VPN",
  bypassPresetAllBadge: "По умолчанию",
  bypassPresetAllDesc:
    "Все сайты и приложения идут через VPN-туннель. Максимальная приватность.",
  bypassPresetRuTitle: "Режим РФ (РФ напрямую, мир через VPN)",
  bypassPresetRuBadge: "Рекомендуем для РФ",
  bypassPresetRuDesc:
    "Все российские сервисы (Госуслуги, Сбер, Т-Банк, Яндекс, VK, Ozon, Wildberries, Авито) работают напрямую без VPN. YouTube, Facebook, Instagram, X, Bluesky, Discord и зарубежные сайты автоматически идут через VPN.",
  bypassPresetWhitelistTitle: "Только заблокированные через VPN",
  bypassPresetWhitelistBadge: "Белый список",
  bypassPresetWhitelistDesc:
    "Весь трафик идёт напрямую через провайдера, а через VPN открываются только указанные ниже сайты и IP.",
  bypassPresetAppliedToast: "Профиль маршрутизации применён",
  bypassRuGeoIpLabel: "Пускать все российские IPv4-адреса напрямую (офлайн-база RIPE NCC GeoIP)",
  bypassRuGeoIpMetaPrefix: "Офлайн-база:",
  bypassRuGeoIpMetaSuffix: "российских подсетей IPv4 (работает без интернета и GitHub)",
  bypassRuGeoIpHint:
    "Автоматически направляет все российские подсети мимо VPN через нативные маршруты Windows. Работает офлайн и полностью очищается при отключении.",
  bypassLoadBlockedPresetBtn: "Загрузить стартовый список (YouTube, Facebook, X, Bluesky, Discord)",
  bypassLoadBlockedTooltip:
    "Заполняет ТОЛЬКО поле Белого списка готовыми доменами (YouTube, Facebook, Instagram, X, Bluesky, Discord). Не затрагивает Режим РФ и список исключений.",
  bypassBlockedPresetLoadedToast: "Стартовый список загружен в Белый список (сохранено автоматически)",
  bypassWhitelistCdnNote:
    "Совет: крупные площадки (YouTube, Instagram, X) постоянно меняют IP своих CDN. Если часть медиа не загружается в Белом списке, включите Режим РФ выше: тогда все зарубежные CDN гарантированно пойдут через VPN.",
  bypassGuideSummary: "Как работает маршрутизация и защита DNS (понятная инструкция)",
  bypassGuideStep1Title: "1. Самый удобный вариант для России: Режим РФ",
  bypassGuideStep1Body:
    "Отключите туннель, нажмите на карточку «Режим РФ» выше и подключитесь как обычно. Российские банки, Госуслуги, маркетплейсы и локальные сервисы будут открываться напрямую на полной скорости, а заблокированные и зарубежные сайты (YouTube, Facebook, X, Bluesky, Instagram, Discord) автоматически пойдут через VPN.",
  bypassGuideStep2Title: "2. Зачем нужна защита DNS в РФ (перехват 8.8.8.8 / 1.1.1.1)",
  bypassGuideStep2Body:
    "Многие провайдеры в РФ перехватывают обычные UDP/53 DNS-запросы к 8.8.8.8 и 1.1.1.1 и подменяют ответ на NXDOMAIN (домен не существует) для YouTube и WhatsApp. BetterPWDTT автоматически использует зашифрованный DoH при резолве доменов Белого списка, а в Настройках можно включить «Защиту от утечек DNS Windows», чтобы заблокировать утечки через роутер и IPv6 мимо туннеля.",
  bypassGuideStep3Title: "3. Отдельные списки для обхода и Белого списка",
  bypassGuideStep3Body:
    "Списки для обхода (Режим РФ / Исключения) и Белого списка хранятся отдельно, поэтому переключение между режимами никогда их не смешает. Поддерживается до 10 000 правил (IP, подсети CIDR, маски или домены). Нажмите «Проверить и резолвить», чтобы безопасно увидеть итоговые IP до подключения.",
  bypassModeLegend: "Режим маршрутизации трафика",
  bypassModeAll: "Весь трафик через VPN",
  bypassModeAllDesc:
    "Программа полностью игнорирует всё, что написано в списке ниже, и отправляет 100% трафика через VPN.",
  bypassModeExclude: "Обходить указанные адреса и GeoIP РФ (Bypass / Напрямую)",
  bypassModeExcludeDesc:
    "Всё, что вы укажете в списке ниже, пойдёт напрямую через провайдера мимо VPN. Весь остальной трафик пойдёт через VPN.",
  bypassModeWhitelist: "Пускать через VPN ТОЛЬКО указанные (Белый список)",
  bypassModeWhitelistDesc:
    "Через VPN пойдут ТОЛЬКО сайты и IP из списка ниже. Всё остальное будет работать напрямую через провайдера без VPN.",
  bypassAllIgnoredBanner:
    "Активен режим «Весь трафик через VPN»: программа полностью игнорирует пользовательские правила. Ваши отдельные списки обхода и Белого списка надёжно сохранены, если вы переключите режим позже.",
  bypassRulesLabel:
    "Свои правила обхода (по одному на строке; # для комментариев; макс. 10 000 правил / 25 000 IPv4 маршрутов) - напрямую мимо VPN",
  bypassWhitelistRulesLabel:
    "Свои правила Белого списка (по одному на строке; # для комментариев; макс. 10 000 правил / 25 000 IPv4 маршрутов) - ТОЛЬКО они через VPN",
  bypassRulesPlaceholder:
    "# Сайты или IP, которые должны идти напрямую мимо VPN\n192.168.*.*\n77.88.0.0/18\nmy-bank.ru\n*.local-service.ru",
  bypassWhitelistPlaceholder:
    "# ТОЛЬКО сайты или IP из этого списка пойдут через VPN (остальное напрямую)\nyoutube.com\n*.googlevideo.com\nx.com\ndiscord.com",
  bypassSeparateListsNote:
    "Списки обхода и Белого списка хранятся отдельно, поэтому переключение между режимами никогда их не смешает.",
  bypassRefreshHint:
    "Домены резолвятся с резервным зашифрованным DoH при старте туннеля и обновляются каждые 20 минут.",
  bypassTestBtn: "Проверить и резолвить",
  bypassTestTooltip:
    "Безопасная проверка без подключения: проверяет синтаксис и показывает, в какие IPv4-адреса сейчас определяются ваши домены и IP. Не включает VPN и не меняет маршруты Windows.",
  bypassTestInlineHint:
    "«Проверить и резолвить» только безопасно показывает итоговые IPv4-адреса без включения VPN и изменения маршрутов Windows.",
  bypassTestingLabel: "Резолв...",
  bypassSaveBtn: "Сохранить правила",
  bypassSaveTooltip:
    "Сохраняет выбранный режим маршрутизации и списки правил. Применится при следующем подключении.",
  bypassSavedToast: "Правила маршрутизации сохранены",
  bypassRulesTooLargeErr:
    "Список правил превышает 512 КБ или содержит недопустимые управляющие символы.",
  bypassPreviewTitle: "Предпросмотр маршрутов",
  bypassPreviewRuIncluded: "Офлайн GeoIP РФ активен:",
  bypassTruncatedBadge: "Ограничено 25 000 CIDR",
  bypassPreviewShowAllBtn: "Показать все",
  bypassPreviewMoreSuffix: "скрыто для скорости",
  bypassUnresolvedPrefix: "Не удалось резолвить:",
  bypassNoActiveRules: "Нет активных пользовательских правил",

  logsSubtitleCount: "записей",
  logsSubtitlePrefix: "Журнал ядра и туннеля",
  copyLogsDone: "Логи скопированы",
  copyLogsTooltip: "Скопировать все отображаемые строки логов в буфер обмена.",
  clipboardUnavailable: "Буфер обмена недоступен",
  bugReportSaved: "Отчёт сохранён:",
  bugReportBtn: "Баг-репорт (без секретов)",
  bugReportTooltip:
    "Сохраняет текстовый отчёт с последними логами и настройками для диагностики. Пароли, токены и хеши автоматически скрываются.",
  openLogsFolderBtn: "Открыть папку логов",
  openLogsFolderTooltip:
    "Открыть папку, куда режим Debug сохраняет файлы логов с датой и временем при выходе.",
  clearLogsTooltip:
    "Очищает текущее окно логов в памяти (не удаляет ранее сохранённые файлы на диске).",
  autoScrollLabel: "Автопрокрутка",
  verboseLogsShortLabel: "Debug",
  logsFilterAria: "Фильтр логов",
  logsFilterPlaceholder: "Фильтр по тексту...",
  logsEmpty: "Логи отсутствуют.",

  settingsSubtitle:
    "Параметры протокола qWDTT, VK авторизации, DNS, Windows интеграции и защиты конфигурации",
  settingsSavedToast: "Настройки сохранены",
  settingsAutoSavedBadge: "Автосохранение",
  settingsAutoSavingBadge: "Сохранение...",
  settingsInvalidBadge: "Есть ошибки в полях",
  settingsResetBtn: "Сброс по умолчанию",
  settingsResetTooltip:
    "Сбрасывает настройки на безопасные значения по умолчанию. Не удаляет профили, подписки и Device ID.",
  settingsResetDoneToast: "Настройки сброшены на безопасные значения по умолчанию",
  fixValidationBanner: "Исправьте выделенные поля перед сохранением.",

  secAppearanceTitle: "Интерфейс и язык",
  themeLabel: "Тема оформления",
  themeHint: "Выбор светлой, тёмной палитры или следование теме Windows.",
  themeDark: "Тёмная",
  themeLight: "Светлая",
  themeSystem: "Системная",
  languageLabel: "Язык интерфейса",
  languageHint: "Переключает язык программы и контекстного меню в системном трее.",

  secVkAuthTitle: "VK Авторизация и Капча",
  vkSignIn: "Войти в VK",
  vkSignedIn: "Аккаунт VK привязан",
  vkNotSignedIn: "Не авторизован",
  vkClearSession: "Выйти из VK",
  vkClearedToast: "Сессия VK очищена",
  vkAuthModeLabel: "Режим входа VK",
  vkAuthModeHint:
    "VK Teams (по умолчанию) работает автономно без аккаунта и ссылок. Аккаунт использует ваши хеши звонков через вход WebView2. Ссылки VK работают без аккаунта (могут не работать, пока VK блокирует гостевой вход).",
  vkAuthTeamsOpt: "VK Teams (рекомендуется)",
  vkAuthAnonOpt: "Ссылки VK (Анонимный · может не работать)",
  vkAuthAccountOpt: "VK Аккаунт (ссылки + вход WebView2)",
  vkAnonPathLabel: "Анонимный маршрут",
  vkAnonPathHint:
    "vkcalls эмулирует современный вход в звонок; используйте legacy, если анонимный API отвечает ошибкой.",
  captchaModeLabel: "Решатель капчи",
  captchaModeHint:
    "Auto запускает быстрый Go v2 и открывает WebView2 только при слайдере/сбое. Выберите WebView2 напрямую, если Go v2 упирается в лимиты.",
  captchaAutoOpt: "Auto (Go v2 -> WebView2)",
  captchaRjsOpt: "Go v2 + fallback WebView2",
  captchaWvOpt: "Сразу WebView2",
  accountPerHashLabel: "Потоков аккаунта на звонок",
  accountPerHashHint:
    "Число потоков на звонок в режиме Аккаунт VK (1-16; макс. 9 для 1 звонка, рекомендуем 8 для запаса).",

  secTransportTitle: "Транспорт, обфускация и DNS",
  modeVpn: "VPN (WireGuard)",
  modeRaw: "Raw-IP TUN",
  modeSocks: "SOCKS5 Прокси",
  defaultModeLabel: "Режим туннеля по умолчанию",
  defaultModeHint:
    "WireGuard (VPN) обеспечивает полную совместимость через Wintun; Raw-IP убирает оверхед WG при наличии raw-порта на сервере; SOCKS5 поднимает локальный прокси без маршрутов всей системы.",
  obfsLabel: "Профиль RTP-обфускации",
  obfsHint:
    "Маскирует трафик под WebRTC-медиапоток. Audio стабилен везде; попробуйте Video или Unified при ограничении скорости со стороны провайдера.",
  obfsAudioOpt: "Audio (Opus RTP)",
  obfsVideoOpt: "Video (VP8 RTP)",
  obfsUnifiedOpt: "Unified",
  turnTransportLabel: "Транспорт TURN-релея",
  turnTransportHint:
    "TCP используется по умолчанию и работает стабильнее, когда провайдеры режут или блокируют UDP. Переключите на UDP для меньшего пинга, если ваша сеть не ограничивает UDP.",
  goDnsLabel: "DNS для VK (провайдер / DoH)",
  goDnsHint:
    "Резолв login.vk.ru и api.vk.me при подключении. Если выбранный DNS не отвечает, используется DNS вашей сети / резервный.",
  dnsGroupUdp: "UDP · порт 53",
  dnsGroupDoh: "DoH · HTTPS",
  dnsCustomUdpLabel: "Свой UDP DNS (IP или host:port)",
  dnsCustomDohLabel: "Свой DoH URL (https://...)",
  dnsCheckBtn: "Проверить DNS",
  dnsCheckTooltip:
    "Прямо сейчас проверяет, может ли этот DNS/DoH-провайдер резолвить login.vk.ru.",
  dnsReachablePrefix: "Доступен:",
  dnsFallbackLabel: "Резервные DNS (через запятую)",
  dnsFallbackHint:
    "Обычные IP / host:port резолверы на случай таймаута основного DoH (например: 77.88.8.8, 1.1.1.1).",
  workersLabel: "Минимум потоков",
  workersHint:
    "Параллельные TURN-каналы (1-64). Больше потоков ускоряют загрузку, но избыточные значения на слабой сети могут вызывать переподключения.",
  turnHostsLabel: "Свои TURN-хосты (опционально)",
  turnHostsHint:
    "Задаёт свои IP/домены TURN-серверов через запятую или пробел. Оставьте пустым для автоматического получения от VK.",
  turnPortLabel: "Свой TURN-порт (опционально)",
  turnPortHint: "Пусто = стандартный порт TURN (3478), либо введите порт 1-65535.",
  customDnsLabel: "IPv4 DNS для адаптера Wintun (опционально)",
  customDnsHint:
    "Переопределяет DNS виртуального адаптера (IPv4 через запятую, напр. 1.1.1.1, 8.8.8.8). Пусто = DNS от сервера.",
  goDnsUdpInterceptWarn:
    "Внимание: провайдеры в РФ массово перехватывают обычный UDP/53 DNS к Google (8.8.8.8), Cloudflare (1.1.1.1) и OpenDNS, подменяя ответы на NXDOMAIN. Переключитесь на зашифрованный DoH или Quad9 (9.9.9.9).",
  switchToDohBtn: "Переключить на Quad9 DoH",
  switchToYandexDohBtn: "Переключить на Яндекс DoH",
  blockOutsideDnsLabel: "Защита от утечек DNS Windows (блокировать внешний порт 53)",
  blockOutsideDnsHint:
    "Блокирует открытые исходящие DNS-запросы (UDP/TCP порт 53 по IPv4 и IPv6) вне VPN-адаптера через динамическую сессию Windows WFP на время подключения. Устраняет утечки Windows SMHNR на роутер и перехват IPv6 DNS провайдером, автоматически снимается при отключении или сбое и не мешает другим VPN.",
  directPortLabel: "Порт Direct No-DTLS по умолчанию",
  directPortHint:
    "UDP-порт сервера для Direct AEAD без DTLS, если он не задан в подписке/профиле (1-65535, не должен совпадать с Raw; стандарт qWDTT: 56002 UDP — не конфликтует с Admin HTTPS TCP 56002).",
  rawPortLabel: "Порт Raw-IP по умолчанию",
  rawPortHint:
    "UDP-порт сервера для Raw-IP TUN и деплоя, если он не задан в подписке/профиле (1-65535; стандарт qWDTT: 56003 UDP).",
  diagAutoLabel: "Автодиагностика при сбоях канала",
  diagAutoHint:
    "Автоматически запускает проверку доступности TURN и ключей сервера при отсутствии входящего трафика.",
  noDtlsDefaultLabel: "Direct No-DTLS по умолчанию (без DTLS-рукопожатия до VPS)",
  noDtlsDefaultHint:
    "Работает на участке между VK TURN и вашим VPS как при UDP, так и при TCP TURN-транспорте. ВЫКЛ — DTLS + двойное шифрование на DTLS-порт (по умолчанию 56000). ВКЛ — RTP-AEAD напрямую на Direct-порт (по умолчанию 56002 UDP, нужен -listen-direct); в Raw-IP DTLS всегда выкл., используется Raw-порт (по умолчанию 56003 UDP, нужен -listen-raw).",

  secSocksTitle: "Настройки локального SOCKS5",
  socksAddrLabel: "Локальный адрес SOCKS5",
  socksAddrHint:
    "Локальный host:port (по умолчанию 127.0.0.1:1080). Не используйте 0.0.0.0 без включённой авторизации.",
  socksAuthLabel: "Требовать логин/пароль для SOCKS5",
  socksAuthHint:
    "Включает авторизацию на локальном SOCKS5 порту. При включении обязательны непустые логин и пароль.",
  socksUserLabel: "Логин SOCKS5",
  socksPassLabel: "Пароль SOCKS5",
  setSystemProxyLabel: "Назначать системный прокси Windows в режиме SOCKS5",
  setSystemProxyHint:
    "Автоматически прописывает адрес SOCKS5 в WinINet и отключает его при остановке туннеля.",

  secWindowsTitle: "Интеграция с Windows",
  adminElevated: "Администратор",
  adminLimited: "Ограниченные права",
  autoStartLabel: "Автозапуск без UAC (Task Scheduler)",
  autoStartHint:
    "Создаёт задачу планировщика с повышенными правами для запуска при входе в систему без запроса UAC.",
  minimizeToTrayLabel: "Сворачивать в трей при закрытии окна",
  minimizeToTrayHint: "Туннель продолжает работу в фоне при нажатии на крестик.",
  startMinimizedLabel: "Запуск свёрнутым в трей",
  startMinimizedHint: "Запускает программу сразу в системный трей без показа главного окна.",
  autoConnectLabel: "Автоподключение активного профиля при старте",
  autoConnectHint:
    "Защищено от цикла крашей: если два запуска подряд завершились аварийно, автоподключение отключится автоматически.",
  connectTimeoutEnabledLabel: "Автоотключение при таймауте подключения (15 с)",
  connectTimeoutEnabledHint:
    "Включено по умолчанию. Автоматически отключается и показывает ошибку, если туннель зависает в состоянии «Подключение» дольше 15 секунд (например, при выборе WireGuard + No-DTLS на сервере без поддержки этого режима).",
  autoRecoverDeadTunnelLabel: "Автовосстановление зависшего туннеля и обновление подписки",
  autoRecoverDeadTunnelHint:
    "Включено по умолчанию. Если работавший туннель потерял все воркеры на 45 секунд (или диагностика подтвердила, что сервер/порт/пароль перестали отвечать), программа закрывает мёртвый туннель для возврата интернета, обновляет подписку и автоматически переподключается к обновлённому или следующему серверу (макс. 2 попытки).",
  verboseLogsLabel: "Режим Debug (запись логов из ОЗУ на диск при выходе)",
  verboseLogsHint:
    "По умолчанию выключено. Логи всегда хранятся только в оперативной памяти (ОЗУ). Когда Debug включён, все события сохраняются в файл с датой и временем только при закрытии программы; когда выключен — на диск ничего не пишется (берегите SSD).",
  autoScrollSettingLabel: "Автопрокрутка в журнале логов",
  autoScrollSettingHint:
    "Автоматически прокручивает экран логов к новым записям и сохраняет состояние между перезапусками.",
  registerUriBtn: "Зарегистрировать qwdtt:// и wdtt://",
  registerUriTooltip:
    "Регистрирует обработчики ссылок в Windows, чтобы ссылки qwdtt:// и wdtt:// открывались прямо в BetterPWDTT.",
  uriActiveSuffix: "(активно)",
  uriRegisteredToast: "Обработчики qwdtt:// и wdtt:// зарегистрированы в Windows",
  openConfigFolderBtn: "Открыть папку конфигов (%APPDATA%\\BetterPWDTT)",
  openConfigFolderTooltip:
    "Открывает %APPDATA%\\BetterPWDTT в Проводнике, где хранятся настройки, профили и device_id.",

  secSubAutoUpdateTitle: "Автообновление подписок",
  subAutoUpdateIntervalLegend: "Интервал фонового обновления",
  subAutoUpdateOff: "Отключено (только вручную)",
  subAutoUpdate3h: "Каждые 3 часа",
  subAutoUpdate6h: "Каждые 6 часов",
  subAutoUpdate12h: "Каждые 12 часов",
  subAutoUpdateIntervalHint:
    "Автоматически обновляет сохранённые подписки в фоне по истечении интервала. Работает и без VPN, и при активном подключении (приостанавливается только на момент установления соединения), а при ошибке без VPN автоматически повторяет попытку после подключения.",
  subAutoUpdateStartupLabel: "Обновлять подписки при каждом запуске",
  subAutoUpdateStartupHint:
    "Включено по умолчанию. Обновляет подписки один раз при запуске программы (до автоподключения, если оно включено). Согласовано с интервалом: даже если 3 часа уже прошли при старте, обновление выполнится ровно один раз.",
  subAutoUpdateBadgePrefix: "Автообновление:",
  subAutoUpdateBadgeOff: "выкл.",
  subAutoUpdateBadgeStartup: "старт",

  secUpdatesTitle: "Проверка релизов GitHub",
  updatesEnabledBadge: "Включено",
  updatesDisabledBadge: "Отключено по умолчанию",
  updateEnableLabel: "Проверять обновления на GitHub при запуске",
  updateEnableHint:
    "По умолчанию отключено: программа не обращается к GitHub автоматически. Кнопка ручной проверки всегда использует встроенный официальный репозиторий.",
  updateRepoLabel: "Официальный репозиторий GitHub",
  updateRepoLockedHint:
    "Жёстко задано в программе и защищено от случайных или внешних изменений конфигурации.",
  currentVersionLabel: "Текущая версия:",
  latestVersionLabel: "Последняя версия на GitHub:",
  updateNotChecked: "Ещё не проверялось",
  updateCheckBtn: "Проверить",
  updateCheckTooltip:
    "Выполняет разовый запрос к GitHub Releases для проверки выхода новой версии BetterPWDTT.",
  openGitHubBtn: "Открыть страницу GitHub",
  openReleaseBtn: "Открыть релиз",
  checkingLabel: "Проверка...",
  updateNoConn: "Нет соединения с GitHub",
  updateAvailablePrefix: "Доступна новая версия",
  updateUpToDate: "Установлена актуальная версия",

  errWorkersRange: "Количество потоков должно быть от 1 до 64.",
  errAccountPerHashRange: "Потоки аккаунта на хеш должны быть от 1 до 16.",
  errDirectPortRange: "Direct порт должен быть от 1 до 65535.",
  errRawPortRange: "Raw порт должен быть от 1 до 65535.",
  errPortsSame: "Direct порт и Raw порт не могут совпадать.",
  errSocksAddr: "Укажите корректный адрес host:port (например, 127.0.0.1:1080).",
  errSocksCreds: "Для авторизации SOCKS5 укажите логин и пароль.",
  errGoDns: "Выберите провайдер DNS или укажите корректный IP / host:port / https:// URL.",
  errCustomDns: "Укажите IPv4-адреса через запятую (например, 1.1.1.1, 8.8.8.8).",
  errTurnPort: "Порт TURN должен быть пустым или в диапазоне 1..65535.",
};

const messages: Record<Lang, Record<keyof typeof en, string>> = {
  en,
  ru,
};

export type TranslationKey = keyof typeof en;

export function translate(lang: Lang, key: TranslationKey): string {
  return messages[lang]?.[key] ?? messages.en[key];
}

export function useT(lang: Lang) {
  return useCallback((key: TranslationKey) => translate(lang, key), [lang]);
}
