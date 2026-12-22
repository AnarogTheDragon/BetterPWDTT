import { useCallback, useEffect, useState } from "react";
import {
  IconActivity,
  IconAlertTriangle,
  IconBolt,
  IconListDetails,
  IconRefresh,
  IconRoute,
  IconServer,
  IconSettings,
  IconTerminal2,
  IconX,
} from "@tabler/icons-react";
import {
  api,
  AppInfo,
  LogEntry,
  ManagedServer,
  onEvent,
  Profile,
  ProfileGroup,
  Settings,
  Subscription,
  TunnelStatus,
  UpdateCheckResult,
  VKAuthState,
} from "./lib/api";
import { Lang, useT } from "./lib/i18n";
import { ConnectPage } from "./pages/ConnectPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { ServersPage } from "./pages/ServersPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { BypassPage } from "./pages/BypassPage";
import { LogsPage } from "./pages/LogsPage";
import { SettingsPage } from "./pages/SettingsPage";

type PageKey =
  | "connect"
  | "profiles"
  | "servers"
  | "diagnostics"
  | "bypass"
  | "logs"
  | "settings";

const fallbackSettings: Settings = {
  theme: "dark",
  language: "en",
  minimizeToTray: true,
  startMinimized: false,
  autoStart: false,
  autoConnect: false,
  verboseLogs: false,
  logsAutoScroll: true,
  activeProfileId: "",
  activeGroupId: "default",
  mode: "vpn",
  noDtls: false,
  obfsMode: "audio",
  turnTransport: "tcp",
  turnHosts: "",
  turnPort: "",
  vkAuthMode: "teams",
  vkAnonPath: "vkcalls",
  captchaMode: "auto",
  workers: 18,
  accountPerHash: 8,
  goDns: "yandex",
  dnsFallback: ["77.88.8.8", "1.1.1.1"],
  customDns: "",
  blockOutsideDns: false,
  socksAddr: "127.0.0.1:1080",
  socksAuth: false,
  socksUser: "",
  socksPass: "",
  setSystemProxy: false,
  diagAuto: true,
  defaultDirectPort: 56002,
  defaultRawPort: 56003,
  connectTimeoutEnabled: true,
  autoRecoverDeadTunnel: true,
  bypassMode: "all",
  bypassRules: "",
  whitelistRules: "",
  bypassRuGeoIp: false,
  subAutoUpdateIntervalHours: 3,
  subAutoUpdateOnStartup: true,
  updateCheckEnabled: false,
  updateRepo: "AnarogTheDragon/BetterPWDTT",
  lastUpdateCheckAt: 0,
};

const fallbackTunnel: TunnelStatus = {
  state: "disconnected",
  profileId: "",
  profileName: "",
  serverAddr: "",
  mode: "vpn",
  vkAuthMode: "teams",
  activeWorkers: 0,
  bytesUp: 0,
  bytesDown: 0,
  upBps: 0,
  downBps: 0,
  connectedSince: 0,
  pendingReconnect: false,
};

const fallbackVkAuth: VKAuthState = {
  loggedIn: false,
  lastLoginAt: 0,
  accountId: 0,
  accountName: "",
  captchaPending: false,
  captchaMode: "",
  accountJoinPending: false,
  accountJoinLink: "",
};

export function App() {
  const [page, setPage] = useState<PageKey>("connect");
  const [settings, setSettings] = useState<Settings>(fallbackSettings);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [groups, setGroups] = useState<ProfileGroup[]>([]);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [servers, setServers] = useState<ManagedServer[]>([]);
  const [tunnel, setTunnel] = useState<TunnelStatus>(fallbackTunnel);
  const [vkAuth, setVkAuth] = useState<VKAuthState>(fallbackVkAuth);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [recoveryWarning, setRecoveryWarning] = useState("");
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);

  const [importOpen, setImportOpen] = useState(false);
  const [initialImportText, setInitialImportText] = useState("");
  const [toasts, setToasts] = useState<Array<{ id: number; text: string }>>([]);

  const lang: Lang = settings.language === "ru" ? "ru" : "en";
  const t = useT(lang);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback(
    (text: string) => {
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setToasts((prev) => [...prev.slice(-3), { id, text }]);
      setTimeout(() => {
        dismissToast(id);
      }, 4500);
    },
    [dismissToast],
  );

  // Apply color-scheme attribute cleanly for light-dark() CSS tokens
  useEffect(() => {
    const theme = settings.theme || "dark";
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.lang = lang;
  }, [settings.theme, lang]);

  const loadProfilesAndSubs = useCallback(async () => {
    const [p, g, sub] = await Promise.all([
      api.profiles.ListProfiles(),
      api.profiles.ListGroups(),
      api.profiles.ListSubscriptions(),
    ]);
    setProfiles(p ?? []);
    setGroups(g ?? []);
    setSubscriptions(sub ?? []);
  }, []);

  const loadServers = useCallback(async () => {
    const list = await api.servers.ListServers();
    setServers(list ?? []);
  }, []);

  const refreshAppInfo = useCallback(async () => {
    const info = await api.settings.GetAppInfo();
    setAppInfo(info);
  }, []);

  // Initial hydration
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [st, info, tun, vk, logHist, pendingDeepLink, recWarn] = await Promise.all([
          api.settings.GetSettings(),
          api.settings.GetAppInfo(),
          api.tunnel.GetStatus(),
          api.auth.GetVKAuthState(),
          api.tunnel.GetLogs(),
          api.profiles.ConsumePendingDeepLink(),
          api.settings.ConsumeRecoveryWarning(),
        ]);
        if (!active) return;
        if (st) setSettings(st);
        if (info) setAppInfo(info);
        if (tun) setTunnel(tun);
        if (vk) setVkAuth(vk);
        if (logHist) setLogs(logHist);
        if (recWarn) setRecoveryWarning(recWarn);
        await Promise.all([loadProfilesAndSubs(), loadServers()]);
        if (st?.updateCheckEnabled) {
          api.settings
            .CheckForUpdatesIfEnabled()
            .then((res) => {
              if (!active || !res) return;
              setUpdateResult(res);
              if (res.available) {
                const prefix =
                  st.language === "ru" ? "Доступна новая версия" : "New version available";
                pushToast(`${prefix}: v${res.latestVersion}`);
              }
            })
            .catch(() => {});
        }
        if (pendingDeepLink) {
          setInitialImportText(pendingDeepLink);
          setImportOpen(true);
          setPage("profiles");
        }
      } catch {
        // Allows pure frontend tests without Wails runtime
      }
    })();
    return () => {
      active = false;
    };
  }, [loadProfilesAndSubs, loadServers, pushToast]);

  // Live backend event subscriptions
  useEffect(() => {
    const offs = [
      onEvent<Settings>("settings:changed", (s) => s && setSettings(s)),
      onEvent<Profile[]>("profiles:changed", (p) => p && setProfiles(p)),
      onEvent<ProfileGroup[]>("groups:changed", (g) => g && setGroups(g)),
      onEvent<Subscription[]>("subscriptions:changed", (sub) => sub && setSubscriptions(sub)),
      onEvent<ManagedServer[]>("servers:changed", (s) => s && setServers(s)),
      onEvent<TunnelStatus>("tunnel:state", (st) => st && setTunnel(st)),
      onEvent<TunnelStatus>("tunnel:stats", (st) => st && setTunnel(st)),
      onEvent<VKAuthState>("vk:auth_state", (v) => v && setVkAuth(v)),
      onEvent<LogEntry>("tunnel:log", (entry) => {
        if (!entry) return;
        setLogs((prev) => [...prev.slice(-1999), entry]);
      }),
      onEvent<boolean>("tunnel:logs_cleared", () => setLogs([])),
      onEvent<{ message?: string }>("tunnel:notice", (ev) => {
        if (ev?.message) pushToast(ev.message);
      }),
      onEvent<{ message?: string }>("vk:anon_disabled", (ev) => {
        pushToast(ev?.message || t("vkAnonDisabledMsg"));
      }),
      onEvent<string>("app:deeplink", (uri) => {
        if (!uri) return;
        setInitialImportText(uri);
        setImportOpen(true);
        setPage("profiles");
      }),
    ];
    return () => {
      offs.forEach((off) => off());
    };
  }, [pushToast, t]);

  // Global paste shortcut for qwdtt:// / wdtt:// outside text inputs
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return;
      }
      const txt = e.clipboardData?.getData("text")?.trim() ?? "";
      if (/^(qwdtt|wdtt):\/\//i.test(txt)) {
        e.preventDefault();
        setInitialImportText(txt);
        setImportOpen(true);
        setPage("profiles");
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, []);

  const [reconnecting, setReconnecting] = useState(false);

  const handleUpdateSettings = async (next: Settings) => {
    const prev = settings;
    setSettings(next);
    try {
      const saved = await api.settings.SaveSettings(next);
      if (saved) setSettings(saved);
    } catch (err) {
      if (
        window.location.protocol === "wails:" ||
        window.location.hostname === "wails.localhost"
      ) {
        setSettings(prev);
        throw err;
      }
    }
  };

  const handleResetSettings = async () => {
    const reset = await api.settings.ResetSettings();
    setSettings(reset);
  };

  const handleUpdateLogPrefs = async (verboseLogs: boolean, logsAutoScroll: boolean) => {
    setSettings((prev) => ({ ...prev, verboseLogs, logsAutoScroll }));
    try {
      const saved = await api.settings.SetLogPreferences(verboseLogs, logsAutoScroll);
      if (saved) setSettings(saved);
    } catch {
      // Allows pure frontend tests without Wails runtime while keeping live state
    }
  };

  const handleReconnect = async () => {
    if (reconnecting) return;
    setReconnecting(true);
    try {
      await api.tunnel.Reconnect();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : String(err));
    } finally {
      setReconnecting(false);
    }
  };

  const navItems: Array<{ key: PageKey; label: string; icon: React.ReactNode }> = [
    { key: "connect", label: t("navConnect"), icon: <IconBolt size={18} /> },
    { key: "profiles", label: t("navProfiles"), icon: <IconListDetails size={18} /> },
    { key: "servers", label: t("navServers"), icon: <IconServer size={18} /> },
    { key: "diagnostics", label: t("navDiagnostics"), icon: <IconActivity size={18} /> },
    { key: "bypass", label: t("navBypass"), icon: <IconRoute size={18} /> },
    { key: "logs", label: t("navLogs"), icon: <IconTerminal2 size={18} /> },
    { key: "settings", label: t("navSettings"), icon: <IconSettings size={18} /> },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label={t("sidebarAria")}>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            BP
          </div>
          <div className="brand-meta">
            <div className="brand-title">{t("appName")}</div>
            <div className="brand-sub">qWDTT · Wails v3</div>
          </div>
        </div>

        <nav className="nav-list" aria-label={t("sectionsAria")}>
          {navItems.map((item) => (
            <button
              key={item.key}
              type="button"
              className="nav-btn"
              aria-current={page === item.key ? "page" : undefined}
              onClick={() => setPage(item.key)}
            >
              {item.icon}
              <span className="nav-label">{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className="status-pill">
            <span className={`status-dot ${tunnel.state}`} />
            <span className="sidebar-footer-text">
              {tunnel.state === "connected"
                ? tunnel.profileName || t("statusConnected")
                : tunnel.state === "connecting"
                  ? t("statusConnecting")
                  : t("statusDisconnected")}
            </span>
          </span>
          <span className="sidebar-footer-text mono" style={{ paddingInline: 4 }}>
            v{appInfo?.version ?? "2.0.0"}
          </span>
        </div>
      </aside>

      <main className="main-area">
        {recoveryWarning && (
          <div className="alert warn" role="alert">
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <IconAlertTriangle size={18} style={{ flexShrink: 0 }} />
              <span>
                <strong>{t("recoveryBannerPrefix")}</strong> {recoveryWarning}
              </span>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => setRecoveryWarning("")}
            >
              {t("dismissBtn")}
            </button>
          </div>
        )}

        {(tunnel.state === "connected" || tunnel.state === "connecting") &&
          tunnel.pendingReconnect && (
            <div className="alert warn" role="status">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <IconRefresh size={17} style={{ flexShrink: 0 }} aria-hidden="true" />
                <span>{t("pendingReconnectBanner")}</span>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={reconnecting}
                onClick={() => void handleReconnect()}
              >
                <IconRefresh
                  size={14}
                  className={reconnecting ? "spin" : undefined}
                  aria-hidden="true"
                />
                {reconnecting ? t("reconnectingBtn") : t("reconnectNowBtn")}
              </button>
            </div>
          )}

        {page === "connect" && (
          <ConnectPage
            lang={lang}
            settings={settings}
            profiles={profiles}
            subscriptionsCount={subscriptions.length}
            tunnel={tunnel}
            vkAuth={vkAuth}
            onUpdateSettings={handleUpdateSettings}
            onRefreshProfiles={loadProfilesAndSubs}
            onOpenImport={() => {
              setImportOpen(true);
              setPage("profiles");
            }}
            onOpenBypass={() => setPage("bypass")}
            onToast={pushToast}
          />
        )}

        {page === "profiles" && (
          <ProfilesPage
            lang={lang}
            settings={settings}
            profiles={profiles}
            groups={groups}
            subscriptions={subscriptions}
            tunnel={tunnel}
            onRefresh={loadProfilesAndSubs}
            onUpdateSettings={handleUpdateSettings}
            onToast={pushToast}
            importOpen={importOpen}
            setImportOpen={setImportOpen}
            initialImportText={initialImportText}
          />
        )}

        {page === "servers" && (
          <ServersPage
            lang={lang}
            servers={servers}
            onRefresh={loadServers}
            onToast={pushToast}
          />
        )}

        {page === "diagnostics" && (
          <DiagnosticsPage
            lang={lang}
            settings={settings}
            profiles={profiles}
            tunnel={tunnel}
            vkAuth={vkAuth}
            onUpdateSettings={handleUpdateSettings}
            onToast={pushToast}
          />
        )}

        {page === "bypass" && (
          <BypassPage
            lang={lang}
            settings={settings}
            tunnel={tunnel}
            onUpdateSettings={handleUpdateSettings}
            onToast={pushToast}
          />
        )}

        {page === "logs" && (
          <LogsPage
            lang={lang}
            logs={logs}
            verboseLogs={settings.verboseLogs}
            autoScroll={settings.logsAutoScroll}
            onUpdateLogPrefs={handleUpdateLogPrefs}
            onClearLogs={async () => {
              await api.tunnel.ClearLogs();
            }}
            onToast={pushToast}
          />
        )}

        {page === "settings" && (
          <SettingsPage
            lang={lang}
            settings={settings}
            tunnel={tunnel}
            appInfo={appInfo}
            vkAuth={vkAuth}
            updateResult={updateResult}
            onUpdateResult={setUpdateResult}
            onUpdateSettings={handleUpdateSettings}
            onResetSettings={handleResetSettings}
            onRefreshAppInfo={refreshAppInfo}
            onToast={pushToast}
          />
        )}
      </main>

      {toasts.length > 0 && (
        <div
          className="toast-rack"
          role="region"
          aria-label={t("notificationsRegionLabel")}
          aria-live="polite"
        >
          {toasts.map((item) => (
            <div key={item.id} className="toast">
              <span className="toast-message">{item.text}</span>
              <button
                type="button"
                className="toast-close"
                aria-label={t("closeBtn")}
                onClick={() => dismissToast(item.id)}
              >
                <IconX size={14} aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default App;
