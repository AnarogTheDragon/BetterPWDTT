import { useEffect, useState } from "react";
import {
  IconActivity,
  IconAlertTriangle,
  IconBolt,
  IconCheck,
  IconClipboardPlus,
  IconDevices,
  IconExternalLink,
  IconRefresh,
  IconShieldCheck,
} from "@tabler/icons-react";
import {
  api,
  Profile,
  ProfileSelfStatus,
  Settings,
  TunnelStatus,
  VKAuthState,
} from "../lib/api";
import { formatBytes, formatDuration, formatSpeed, formatTimestamp } from "../lib/format";
import { Lang, useT } from "../lib/i18n";
import { ModalDialog } from "../components/ModalDialog";
import { PowerOrb } from "../components/PowerOrb";
import { ServerFlag } from "../components/ServerFlag";

interface ConnectPageProps {
  lang: Lang;
  settings: Settings;
  profiles: Profile[];
  tunnel: TunnelStatus;
  vkAuth: VKAuthState;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onOpenImport: () => void;
  onToast: (msg: string) => void;
}

export function ConnectPage({
  lang,
  settings,
  profiles,
  tunnel,
  vkAuth,
  onUpdateSettings,
  onOpenImport,
  onToast,
}: ConnectPageProps) {
  const t = useT(lang);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [pinging, setPinging] = useState(false);
  const [busyToggle, setBusyToggle] = useState(false);

  const [quotaOpen, setQuotaOpen] = useState(false);
  const [quotaLoading, setQuotaLoading] = useState(false);
  const [quotaData, setQuotaData] = useState<ProfileSelfStatus | null>(null);
  const [quotaErr, setQuotaErr] = useState("");

  useEffect(() => {
    if (tunnel.state !== "connected") return;
    const id = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, [tunnel.state]);

  const activeProfile =
    profiles.find((p) => p.id === settings.activeProfileId) ?? profiles[0] ?? null;

  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";

  const handleToggleTunnel = async () => {
    if (busyToggle) return;
    setBusyToggle(true);
    try {
      if (isBusy) {
        await api.tunnel.Disconnect();
      } else if (activeProfile) {
        await api.tunnel.Connect(activeProfile.id);
      } else {
        onOpenImport();
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyToggle(false);
    }
  };

  const handleSelectProfile = async (id: string) => {
    try {
      await api.profiles.SetActiveProfile(id);
      await onUpdateSettings({ ...settings, activeProfileId: id });
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePingActive = async () => {
    if (!activeProfile || pinging) return;
    setPinging(true);
    try {
      const res = await api.diagnostics.PingProfile(activeProfile.id);
      if (res.latencyMs >= 0) {
        onToast(`${activeProfile.name}: ${res.latencyMs} ms`);
      } else {
        onToast(res.error || t("pingFailed"));
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setPinging(false);
    }
  };

  const handleLoadQuota = async () => {
    if (!activeProfile) return;
    setQuotaOpen(true);
    setQuotaLoading(true);
    setQuotaErr("");
    try {
      const res = await api.profiles.FetchProfileSelfStatus(activeProfile.id);
      setQuotaData(res);
    } catch (err) {
      setQuotaErr(err instanceof Error ? err.message : String(err));
    } finally {
      setQuotaLoading(false);
    }
  };

  const handleSelfUnbind = async () => {
    if (!activeProfile) return;
    setQuotaLoading(true);
    setQuotaErr("");
    try {
      const res = await api.profiles.UnbindProfileSelfDevice(activeProfile.id);
      setQuotaData(res);
      onToast(t("quotaUnboundToast"));
    } catch (err) {
      setQuotaErr(err instanceof Error ? err.message : String(err));
    } finally {
      setQuotaLoading(false);
    }
  };

  const stateText =
    tunnel.state === "connected"
      ? t("statusConnected")
      : tunnel.state === "connecting"
        ? t("statusConnecting")
        : tunnel.state === "error"
          ? t("statusError")
          : t("statusDisconnected");

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navConnect")}</h1>
          <p className="page-subtitle">{t("pasteHint")}</p>
        </div>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onOpenImport}>
            <IconClipboardPlus size={16} />
            {t("importLink")}
          </button>
          {activeProfile && (
            <button
              type="button"
              className="btn"
              disabled={pinging}
              onClick={handlePingActive}
            >
              <IconActivity size={16} />
              {pinging ? t("checkingLabel") : t("pingLatency")}
            </button>
          )}
        </div>
      </div>

      {(vkAuth.captchaPending || vkAuth.accountJoinPending) && (
        <div className="alert warn" role="status">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <IconAlertTriangle size={18} />
            <span>
              {vkAuth.captchaPending ? t("captchaAlertText") : t("joinAlertText")}
            </span>
          </div>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => api.auth.ShowPendingChallengeWindow()}
            >
              <IconExternalLink size={15} />
              {t("openChallenge")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => api.auth.CancelPendingChallenges()}
            >
              {t("cancelBtn")}
            </button>
          </div>
        </div>
      )}

      {tunnel.error && tunnel.state !== "connected" && (
        <div className="alert err" role="alert">
          <span>{tunnel.error}</span>
        </div>
      )}

      <div className="card">
        <div className="connect-hero">
          <div className="orb-wrap">
            <PowerOrb
              state={tunnel.state}
              disabled={busyToggle}
              theme={settings.theme}
              label={isBusy ? t("disconnectBtn") : t("connectBtn")}
              onToggle={handleToggleTunnel}
            />
            <span className="status-pill">
              <span className={`status-dot ${tunnel.state}`} />
              <span>{stateText}</span>
            </span>
          </div>

          <div className="form-stack">
            <div className="field">
              <label htmlFor="connect-profile-select">{t("activeProfile")}</label>
              <div className="input-with-toggle">
                {activeProfile && <ServerFlag name={activeProfile.name} size={22} />}
                <select
                  id="connect-profile-select"
                  className="select"
                  disabled={isBusy}
                  value={activeProfile?.id ?? ""}
                  onChange={(e) => handleSelectProfile(e.target.value)}
                >
                  {profiles.length === 0 ? (
                    <option value="">{t("noProfileSelected")}</option>
                  ) : (
                    profiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} — {p.serverAddr}
                        {p.lastLatencyMs > 0 ? ` (${p.lastLatencyMs} ms)` : ""}
                      </option>
                    ))
                  )}
                </select>
                {activeProfile && (
                  <button
                    type="button"
                    className="btn"
                    title={t("checkQuotaTooltip")}
                    onClick={handleLoadQuota}
                  >
                    <IconDevices size={16} />
                  </button>
                )}
              </div>
            </div>

            <div className="grid-2">
              <fieldset className="radio-group" disabled={isBusy}>
                <legend>{t("tunnelModeLegend")}</legend>
                {[
                  { val: "vpn", label: t("tunnelModeVpn") },
                  { val: "rawtun", label: t("tunnelModeRaw") },
                  { val: "socks", label: t("tunnelModeSocks") },
                ].map((m) => (
                  <label key={m.val} className="radio-chip">
                    <input
                      type="radio"
                      name="quick-mode"
                      value={m.val}
                      checked={settings.mode === m.val}
                      onChange={() => onUpdateSettings({ ...settings, mode: m.val })}
                    />
                    {m.label}
                  </label>
                ))}
              </fieldset>

              <fieldset className="radio-group" disabled={isBusy}>
                <legend>{t("vkAuthLegend")}</legend>
                {[
                  { val: "teams", label: t("authTeamsShort") },
                  { val: "anonymous", label: t("authAnonShort") },
                  { val: "account", label: t("authAccountShort") },
                ].map((a) => (
                  <label key={a.val} className="radio-chip">
                    <input
                      type="radio"
                      name="quick-vkauth"
                      value={a.val}
                      checked={settings.vkAuthMode === a.val}
                      onChange={() => onUpdateSettings({ ...settings, vkAuthMode: a.val })}
                    />
                    {a.label}
                  </label>
                ))}
              </fieldset>
            </div>

            <div className="row-actions">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  disabled={isBusy || settings.mode === "rawtun"}
                  checked={settings.noDtls || settings.mode === "rawtun"}
                  onChange={(e) =>
                    onUpdateSettings({ ...settings, noDtls: e.target.checked })
                  }
                />
                <span>{t("directNoDtlsLabel")}</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  disabled={isBusy}
                  checked={settings.turnTransport === "tcp"}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      turnTransport: e.target.checked ? "tcp" : "udp",
                    })
                  }
                />
                <span>{t("turnTcpLabel")}</span>
              </label>
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="grid-3">
          <div className="stat-tile">
            <div className="stat-label">{t("speedDown")}</div>
            <div className="stat-value">
              {formatSpeed(tunnel.downBps, lang)}{" "}
              <span className="field-hint">({formatBytes(tunnel.bytesDown, lang)})</span>
            </div>
          </div>
          <div className="stat-tile">
            <div className="stat-label">{t("speedUp")}</div>
            <div className="stat-value">
              {formatSpeed(tunnel.upBps, lang)}{" "}
              <span className="field-hint">({formatBytes(tunnel.bytesUp, lang)})</span>
            </div>
          </div>
          <div className="stat-tile">
            <div className="stat-label">{t("workers")}</div>
            <div className="stat-value">
              {tunnel.activeWorkers}{" "}
              <span className="field-hint">{t("workersActiveSuffix")}</span>
            </div>
          </div>
          <div className="stat-tile">
            <div className="stat-label">{t("uptime")}</div>
            <div className="stat-value">
              {tunnel.state === "connected"
                ? formatDuration(tunnel.connectedSince, nowSec)
                : "00:00:00"}
            </div>
          </div>
        </div>

        {activeProfile && (
          <div
            className="row-actions"
            style={{ marginBlockStart: 12, color: "var(--text-muted)", fontSize: 12.5 }}
          >
            <IconShieldCheck size={15} />
            <span>
              {t("obfsShort")}: <b>{settings.obfsMode.toUpperCase()}</b> · {t("dnsShort")}:{" "}
              <b>{settings.goDns}</b> · {t("routesShort")}:{" "}
              <b>
                {settings.bypassMode === "all"
                  ? t("routeAllShort")
                  : settings.bypassMode === "exclude"
                    ? t("routeExcludeShort")
                    : t("routeWhitelistShort")}
              </b>
            </span>
            {settings.mode === "socks" && (
              <span className="badge accent">
                <IconBolt size={12} /> SOCKS5 {settings.socksAddr}
              </span>
            )}
          </div>
        )}
      </div>

      <ModalDialog
        open={quotaOpen}
        onClose={() => setQuotaOpen(false)}
        closeLabel={t("closeBtn")}
        title={`${t("quotaTitlePrefix")} · ${activeProfile?.name ?? ""}`}
      >
        {quotaLoading ? (
          <p>{t("quotaLoading")}</p>
        ) : quotaErr ? (
          <div className="form-stack">
            <div className="alert err">{quotaErr}</div>
            <button type="button" className="btn" onClick={handleLoadQuota}>
              <IconRefresh size={15} /> {t("retryBtn")}
            </button>
          </div>
        ) : quotaData ? (
          <div className="form-stack">
            <div className="grid-2">
              <div className="stat-tile">
                <div className="stat-label">{t("quotaDevices")}</div>
                <div className="stat-value">
                  {quotaData.boundDevices} / {quotaData.maxDevices}
                </div>
              </div>
              <div className="stat-tile">
                <div className="stat-label">{t("quotaOnline")}</div>
                <div className="stat-value">{quotaData.activeDevices}</div>
              </div>
            </div>
            <div className="stat-tile">
              <div className="stat-label">{t("quotaExpires")}</div>
              <div className="stat-value" style={{ fontSize: 14 }}>
                {formatTimestamp(quotaData.expiresAt, lang)}
              </div>
            </div>
            <div className="row-actions" style={{ justifyContent: "space-between" }}>
              <span className={`badge ${quotaData.isCurrentBound ? "ok" : ""}`}>
                <IconCheck size={13} />
                {quotaData.isCurrentBound ? t("quotaBound") : t("quotaUnbound")}
              </span>
              {quotaData.isCurrentBound && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={handleSelfUnbind}
                >
                  {t("quotaUnbindBtn")}
                </button>
              )}
            </div>
          </div>
        ) : null}
      </ModalDialog>
    </div>
  );
}
