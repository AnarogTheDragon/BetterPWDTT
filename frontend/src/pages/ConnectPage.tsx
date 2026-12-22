import { useEffect, useState } from "react";
import {
  IconActivity,
  IconAlertTriangle,
  IconBolt,
  IconCheck,
  IconClipboardPlus,
  IconDevices,
  IconEdit,
  IconExternalLink,
  IconHash,
  IconLock,
  IconLogin,
  IconLogout,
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
import {
  DEFAULT_DIRECT_PORT,
  DEFAULT_RAW_PORT,
  formatHostPort,
  isValidPort,
  isValidPortOrZero,
  resolveEffectiveEndpoint,
} from "../lib/ports";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";
import { ModalDialog } from "../components/ModalDialog";
import { PowerOrb } from "../components/PowerOrb";
import { ServerCheckModal } from "../components/ServerCheckModal";
import { ServerFlag } from "../components/ServerFlag";

interface ConnectPageProps {
  lang: Lang;
  settings: Settings;
  profiles: Profile[];
  subscriptionsCount?: number;
  tunnel: TunnelStatus;
  vkAuth: VKAuthState;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onRefreshProfiles?: () => Promise<void>;
  onOpenImport: () => void;
  onOpenBypass?: () => void;
  onToast: (msg: string) => void;
}

const TEAM_SLIDER_TICKS = [9, 18, 27, 36, 45, 54];
const ACCOUNT_SLIDER_TICKS = [1, 2, 3, 4, 5, 6, 7, 8, 9];

function snapGroupWorkers(raw: number): number {
  const safe = Number.isFinite(raw) && raw > 0 ? raw : 18;
  const snapped = Math.round(safe / 9) * 9;
  return Math.min(54, Math.max(9, snapped));
}

function clampAccountThreads(raw: number): number {
  const safe = Number.isFinite(raw) && raw > 0 ? Math.round(raw) : 8;
  return Math.min(9, Math.max(1, safe));
}

export function ConnectPage({
  lang,
  settings,
  profiles,
  subscriptionsCount,
  tunnel,
  vkAuth,
  onUpdateSettings,
  onRefreshProfiles,
  onOpenImport,
  onOpenBypass,
  onToast,
}: ConnectPageProps) {
  const t = useT(lang);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [checkModalOpen, setCheckModalOpen] = useState(false);
  const [refreshingSubs, setRefreshingSubs] = useState(false);
  const [busyToggle, setBusyToggle] = useState(false);
  const [frozenProfiles, setFrozenProfiles] = useState<Profile[] | null>(null);

  const [quotaOpen, setQuotaOpen] = useState(false);
  const [quotaLoading, setQuotaLoading] = useState(false);
  const [quotaData, setQuotaData] = useState<ProfileSelfStatus | null>(null);
  const [quotaErr, setQuotaErr] = useState("");

  const [hashesOpen, setHashesOpen] = useState(false);
  const [hashesText, setHashesText] = useState("");
  const [savingHashes, setSavingHashes] = useState(false);
  const [generatingHash, setGeneratingHash] = useState(false);
  const [verifyingVk, setVerifyingVk] = useState(false);

  const [portsOpen, setPortsOpen] = useState(false);
  const [dtlsPortDraft, setDtlsPortDraft] = useState(56000);
  const [directPortDraft, setDirectPortDraft] = useState(0);
  const [rawPortDraft, setRawPortDraft] = useState(0);
  const [savingPorts, setSavingPorts] = useState(false);

  useEffect(() => {
    if (tunnel.state !== "connected") return;
    const id = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, [tunnel.state]);

  const activeProfile =
    profiles.find((p) => p.id === settings.activeProfileId) ?? profiles[0] ?? null;

  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";
  const runningRemoved =
    isBusy &&
    Boolean(tunnel.profileId) &&
    !profiles.some((p) => p.id === tunnel.profileId);
  const runningDiffersFromSelected =
    isBusy &&
    Boolean(tunnel.profileName) &&
    (!activeProfile || activeProfile.id !== tunnel.profileId || runningRemoved);

  // Resolve effective protocol parameters including server/subscription profile overrides.
  const modeLocked = Boolean(activeProfile?.modeOverride);
  const obfsLocked = Boolean(activeProfile?.obfsOverride);
  const effectiveMode = activeProfile?.modeOverride || settings.mode;
  const effectiveObfs = activeProfile?.obfsOverride || settings.obfsMode;
  const noDtlsLocked =
    Boolean(activeProfile?.noDtlsOverride) || effectiveMode === "rawtun";
  const effectiveNoDtls =
    activeProfile?.noDtlsOverride === "true"
      ? true
      : activeProfile?.noDtlsOverride === "false"
        ? false
        : settings.noDtls || effectiveMode === "rawtun";
  const hasAnyOverride =
    modeLocked || obfsLocked || Boolean(activeProfile?.noDtlsOverride);
  const effectiveTurnTransport = settings.turnTransport === "udp" ? "udp" : "tcp";
  const resolvedEndpoint = resolveEffectiveEndpoint(
    activeProfile,
    settings,
    effectiveMode,
    effectiveNoDtls,
  );

  const authMode = settings.vkAuthMode;
  const profileHashesCount = activeProfile?.hashes?.length ?? 0;
  const needsHashes = authMode === "anonymous" || authMode === "account";
  const missingHashes = needsHashes && Boolean(activeProfile) && profileHashesCount === 0;

  const accountPerCall = clampAccountThreads(settings.accountPerHash);
  const teamWorkers = snapGroupWorkers(settings.workers);
  const teamCallsCount = Math.max(1, Math.round(teamWorkers / 9));

  const obfsDescription =
    effectiveObfs === "video"
      ? t("obfsDescVideo")
      : effectiveObfs === "unified"
        ? t("obfsDescUnified")
        : t("obfsDescAudio");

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
    setFrozenProfiles(null);
    if (!profiles.some((p) => p.id === id)) {
      const fallback =
        profiles.find((p) => p.id === settings.activeProfileId) ?? profiles[0] ?? null;
      if (fallback) {
        onToast(`${t("profileRemovedDuringPickToast")} ${fallback.name}`);
      } else {
        onToast(t("profileRemovedDuringPickEmptyToast"));
      }
      return;
    }
    try {
      await api.profiles.SetActiveProfile(id);
      await onUpdateSettings({ ...settings, activeProfileId: id });
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const dropdownProfiles = frozenProfiles ?? profiles;
  const selectValue = dropdownProfiles.some((p) => p.id === activeProfile?.id)
    ? (activeProfile?.id ?? "")
    : (dropdownProfiles[0]?.id ?? "");

  const handleRefreshAllSubs = async () => {
    if (refreshingSubs) return;
    if (subscriptionsCount === 0) {
      onToast(t("noSubscriptionsToast"));
      return;
    }
    setRefreshingSubs(true);
    try {
      const res = await api.profiles.RefreshAllSubscriptions();
      const added = res?.added ?? 0;
      const updated = res?.updated ?? 0;
      const removed = res?.removed ?? 0;
      const count = res?.profiles?.length ?? 0;
      if (added === 0 && updated === 0 && count === 0) {
        onToast(t("noSubscriptionsToast"));
      } else {
        onToast(`${t("subsUpdatedPrefix")} +${added} / ${updated}${removed ? ` / -${removed}` : ""}`);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      await onRefreshProfiles?.();
      setRefreshingSubs(false);
    }
  };

  const handlePingActive = () => {
    if (!activeProfile || isBusy) return;
    setCheckModalOpen(true);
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

  const handleOpenHashesModal = () => {
    if (!activeProfile) return;
    setHashesText((activeProfile.hashes ?? []).join("\n"));
    setHashesOpen(true);
  };

  const handleVerifyVKSession = async () => {
    if (verifyingVk) return;
    setVerifyingVk(true);
    try {
      const state = await api.auth.VerifyVKSession();
      if (state?.loggedIn) {
        const who = state.accountName || (state.accountId ? `ID ${state.accountId}` : t("vkSignedIn"));
        onToast(`${t("vkVerifyOkToast")} ${who}`);
      } else {
        onToast(t("vkVerifyFailToast"));
      }
    } catch {
      onToast(t("vkVerifyFailToast"));
    } finally {
      setVerifyingVk(false);
    }
  };

  const handleGenerateVKHash = async () => {
    if (generatingHash) return;
    setGeneratingHash(true);
    try {
      const fresh = await api.auth.GenerateVKCallHash();
      if (fresh) {
        setHashesText((prev) => {
          const existing = prev
            .split(/[\r\n,;\s]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          if (existing.includes(fresh)) return prev;
          return [...existing, fresh].join("\n");
        });
        onToast(t("vkHashGeneratedToast"));
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setGeneratingHash(false);
    }
  };

  const handleSaveHashes = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProfile || savingHashes) return;
    setSavingHashes(true);
    try {
      const parsed = hashesText
        .split(/[\r\n,;\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.profiles.SaveProfile({
        ...activeProfile,
        hashes: parsed,
      });
      await onRefreshProfiles?.();
      setHashesOpen(false);
      onToast(t("hashesSavedToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingHashes(false);
    }
  };

  const handleOpenPortsModal = () => {
    if (!activeProfile) return;
    setDtlsPortDraft(resolvedEndpoint.dtlsPort);
    setDirectPortDraft(activeProfile.directPort);
    setRawPortDraft(activeProfile.rawPort);
    setPortsOpen(true);
  };

  const handleSavePorts = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProfile || savingPorts) return;
    const dtlsNum = Number(dtlsPortDraft);
    const directNum = Number(directPortDraft);
    const rawNum = Number(rawPortDraft);
    if (
      !isValidPort(dtlsNum) ||
      !isValidPortOrZero(directNum) ||
      !isValidPortOrZero(rawNum)
    ) {
      onToast(t("errInvalidPortsRange"));
      return;
    }
    setSavingPorts(true);
    try {
      const nextServerAddr = formatHostPort(resolvedEndpoint.host, dtlsNum) || activeProfile.serverAddr;
      await api.profiles.SaveProfile({
        ...activeProfile,
        serverAddr: nextServerAddr,
        directPort: directNum,
        rawPort: rawNum,
      });
      await onRefreshProfiles?.();
      setPortsOpen(false);
      onToast(t("portsSavedToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingPorts(false);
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
          <ActionTip tip={t("importLinkTooltip")} align="center">
            <button type="button" className="btn" onClick={onOpenImport}>
              <IconClipboardPlus size={16} />
              {t("importLink")}
            </button>
          </ActionTip>
          <ActionTip tip={t("updateSubsTooltip")} align="end">
            <button
              type="button"
              className="btn"
              disabled={refreshingSubs}
              onClick={handleRefreshAllSubs}
            >
              <IconRefresh size={16} className={refreshingSubs ? "spin" : undefined} />
              {refreshingSubs ? t("updatingSubsBtn") : t("updateSubsBtn")}
            </button>
          </ActionTip>
          {activeProfile && (
            <ActionTip tip={t("pingActiveTooltip")} align="end">
              <button
                type="button"
                className="btn"
                disabled={isBusy}
                onClick={handlePingActive}
              >
                <IconActivity size={16} />
                {t("pingLatency")}
              </button>
            </ActionTip>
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
                  value={selectValue}
                  onMouseDown={() => {
                    if (!frozenProfiles) {
                      setFrozenProfiles(profiles);
                    }
                  }}
                  onFocus={() => {
                    if (!frozenProfiles) {
                      setFrozenProfiles(profiles);
                    }
                  }}
                  onBlur={() => setFrozenProfiles(null)}
                  onChange={(e) => handleSelectProfile(e.target.value)}
                >
                  {dropdownProfiles.length === 0 ? (
                    <option value="">{t("noProfileSelected")}</option>
                  ) : (
                    dropdownProfiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} - {p.serverAddr}
                        {p.lastLatencyMs > 0 ? ` (${p.lastLatencyMs} ms)` : ""}
                      </option>
                    ))
                  )}
                </select>
                {activeProfile && (
                  <ActionTip tip={t("checkQuotaTooltip")} align="end">
                    <button
                      type="button"
                      className="btn"
                      aria-label={t("checkQuotaTooltip")}
                      onClick={handleLoadQuota}
                    >
                      <IconDevices size={16} />
                    </button>
                  </ActionTip>
                )}
              </div>
              {runningDiffersFromSelected && (
                <span className="field-hint">
                  {t("connectRunningServerHint")}{" "}
                  <strong>{tunnel.profileName}</strong>
                  {tunnel.serverAddr ? ` (${tunnel.serverAddr})` : ""}
                  {runningRemoved ? ` ${t("connectRunningRemovedNote")}` : ""}
                </span>
              )}
            </div>

            {activeProfile && (
              <div className="connect-server-strip">
                <div className="row-actions" style={{ gap: 8 }}>
                  <span className="mono" style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                    {resolvedEndpoint.targetAddr}
                  </span>
                  <span className="badge">
                    {resolvedEndpoint.listener === "raw"
                      ? `Raw-IP :${resolvedEndpoint.rawPort}`
                      : resolvedEndpoint.listener === "direct"
                        ? `Direct :${resolvedEndpoint.directPort}`
                        : `DTLS :${resolvedEndpoint.dtlsPort}`}
                  </span>
                </div>
                <div className="row-actions">
                  {hasAnyOverride && (
                    <span className="badge accent" title={t("profileOverrideHint")}>
                      <IconLock size={12} /> {t("profileOverrideBadge")}
                    </span>
                  )}
                  <ActionTip tip={t("editPortsTooltip")} align="end">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={handleOpenPortsModal}
                    >
                      <IconEdit size={14} />
                      {t("editPortsBtn")}
                    </button>
                  </ActionTip>
                  {needsHashes && (
                    <ActionTip tip={t("editHashesTooltip")} align="end">
                      <button
                        type="button"
                        className={`btn btn-sm ${missingHashes ? "btn-primary" : ""}`}
                        onClick={handleOpenHashesModal}
                      >
                        <IconHash size={14} />
                        {t("editHashesBtn")} ({profileHashesCount})
                      </button>
                    </ActionTip>
                  )}
                </div>
              </div>
            )}

            {hasAnyOverride && (
              <span className="field-hint">{t("profileOverrideHint")}</span>
            )}

            <div className="grid-2">
              <div className="field">
                <fieldset className="radio-group" disabled={modeLocked}>
                  <legend>
                    {t("tunnelModeLegend")}
                    {modeLocked ? ` · ${t("profileOverrideBadge")}` : ""}
                  </legend>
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
                        checked={effectiveMode === m.val}
                        onChange={() => onUpdateSettings({ ...settings, mode: m.val })}
                      />
                      {m.label}
                    </label>
                  ))}
                </fieldset>
              </div>

              <div className="field">
                <fieldset className="radio-group" disabled={obfsLocked}>
                  <legend>
                    {t("obfsShort")}
                    {obfsLocked ? ` · ${t("profileOverrideBadge")}` : ""}
                  </legend>
                  {[
                    { val: "audio", label: t("obfsAudioShort") },
                    { val: "video", label: t("obfsVideoShort") },
                    { val: "unified", label: t("obfsUnifiedShort") },
                  ].map((o) => (
                    <label key={o.val} className="radio-chip">
                      <input
                        type="radio"
                        name="quick-obfs"
                        value={o.val}
                        checked={effectiveObfs === o.val}
                        onChange={() =>
                          onUpdateSettings({ ...settings, obfsMode: o.val })
                        }
                      />
                      {o.label}
                    </label>
                  ))}
                </fieldset>
                <span className="field-hint">{obfsDescription}</span>
              </div>
            </div>

            {/* Adaptive Power / Threads Stepped Slider */}
            <div className="connect-panel-box">
              {authMode === "account" ? (
                <>
                  <div className="slider-header">
                    <label htmlFor="connect-account-threads" style={{ fontWeight: 600 }}>
                      {t("threadsPerCallLabel")}
                    </label>
                    <span className="slider-value-pill">{accountPerCall} / 9</span>
                  </div>
                  <input
                    id="connect-account-threads"
                    type="range"
                    className="stepped-range"
                    min={1}
                    max={9}
                    step={1}
                    value={accountPerCall}
                    onChange={(e) => {
                      void onUpdateSettings({
                        ...settings,
                        accountPerHash: clampAccountThreads(Number(e.target.value)),
                      });
                    }}
                  />
                  <div className="slider-ticks" aria-hidden="true">
                    {ACCOUNT_SLIDER_TICKS.map((tick) => (
                      <span
                        key={tick}
                        className={tick === accountPerCall ? "slider-tick-active" : undefined}
                      >
                        {tick}
                      </span>
                    ))}
                  </div>
                  <span
                    className="field-hint"
                    style={accountPerCall === 9 ? { color: "var(--warn)" } : undefined}
                  >
                    {accountPerCall === 9
                      ? t("accountThreadsMaxWarn")
                      : t("accountThreadsHint")}
                    {profileHashesCount > 1
                      ? ` (${t("accountMultiHashNote")} ${accountPerCall * profileHashesCount})`
                      : ""}
                  </span>
                </>
              ) : (
                <>
                  <div className="slider-header">
                    <label htmlFor="connect-team-workers" style={{ fontWeight: 600 }}>
                      {t("powerLabel")}
                    </label>
                    <span className="slider-value-pill">{teamWorkers}</span>
                  </div>
                  <input
                    id="connect-team-workers"
                    type="range"
                    className="stepped-range"
                    min={9}
                    max={54}
                    step={9}
                    value={teamWorkers}
                    onChange={(e) => {
                      void onUpdateSettings({
                        ...settings,
                        workers: snapGroupWorkers(Number(e.target.value)),
                      });
                    }}
                  />
                  <div className="slider-ticks" aria-hidden="true">
                    {TEAM_SLIDER_TICKS.map((tick) => (
                      <span
                        key={tick}
                        className={tick === teamWorkers ? "slider-tick-active" : undefined}
                      >
                        {tick}
                      </span>
                    ))}
                  </div>
                  <span className="field-hint">
                    {authMode === "teams"
                      ? `${t("teamsCallsHintPrefix")} ${teamCallsCount}. ${t("teamsCallsRecHint")}`
                      : `${t("linksGroupsHintPrefix")} ${teamCallsCount}. ${t("linksGroupsRecHint")}`}
                  </span>
                </>
              )}
            </div>

            {/* VK Auth Method + Mode-specific status / warnings */}
            <div className="connect-panel-box">
              <fieldset className="radio-group">
                <legend>{t("vkAuthLegend")}</legend>
                {[
                  { val: "teams", label: t("authTeamsShort") },
                  { val: "account", label: t("authAccountShort") },
                  { val: "anonymous", label: t("authAnonShort") },
                ].map((a) => (
                  <label key={a.val} className="radio-chip">
                    <input
                      type="radio"
                      name="quick-vkauth"
                      value={a.val}
                      checked={settings.vkAuthMode === a.val}
                      onChange={() => {
                        void onUpdateSettings({ ...settings, vkAuthMode: a.val });
                        if (a.val === "account" && !vkAuth.loggedIn) {
                          void api.auth.VerifyVKSession().catch(() => {});
                        }
                      }}
                    />
                    {a.label}
                  </label>
                ))}
              </fieldset>

              {authMode === "teams" && (
                <span className="field-hint">{t("vkTeamsModeDesc")}</span>
              )}

              {authMode === "anonymous" && (
                <div className="form-stack" style={{ gap: 8 }}>
                  <span className="field-hint">{t("vkLinksModeDesc")}</span>
                  <div className="alert warn" role="note" style={{ margin: 0, padding: "8px 12px" }}>
                    <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                      <IconAlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                      <span style={{ fontSize: 12.5 }}>{t("vkLinksOutdatedWarn")}</span>
                    </div>
                  </div>
                </div>
              )}

              {authMode === "account" && (
                <div className="form-stack" style={{ gap: 8 }}>
                  <div className="alert warn" role="note" style={{ margin: 0, padding: "8px 12px" }}>
                    <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                      <IconAlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                      <span style={{ fontSize: 12.5 }}>{t("vkAccountBurnerWarn")}</span>
                    </div>
                  </div>
                  <div
                    className="row-actions"
                    style={{ justifyContent: "space-between", alignItems: "center" }}
                  >
                    <div className="row-actions">
                      <span className={`badge ${vkAuth.loggedIn ? "ok" : "warn"}`}>
                        {vkAuth.loggedIn
                          ? vkAuth.accountName
                            ? `${t("vkSignedIn")}: ${vkAuth.accountName}`
                            : t("vkSignedIn")
                          : t("vkNotSignedIn")}
                      </span>
                      <span className="field-hint">
                        {vkAuth.loggedIn && vkAuth.lastLoginAt > 0
                          ? `${t("vkAuthSincePrefix")} ${formatTimestamp(vkAuth.lastLoginAt, lang)}`
                          : !vkAuth.loggedIn
                            ? t("vkNeedsAuthDesc")
                            : ""}
                      </span>
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className={`btn btn-sm ${vkAuth.loggedIn ? "" : "btn-primary"}`}
                        onClick={() => api.auth.OpenVKLogin()}
                      >
                        <IconLogin size={14} /> {vkAuth.loggedIn ? t("vkSignInSwitch") : t("vkSignIn")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={verifyingVk}
                        onClick={handleVerifyVKSession}
                      >
                        <IconRefresh size={14} className={verifyingVk ? "spin" : undefined} />
                        {verifyingVk ? t("vkVerifyingBtn") : t("vkVerifyBtn")}
                      </button>
                      {vkAuth.loggedIn && (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={async () => {
                            await api.auth.ClearVKSessionData();
                            onToast(t("vkClearedToast"));
                          }}
                        >
                          <IconLogout size={14} /> {t("vkClearSession")}
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {missingHashes && (
                <div className="alert warn" role="alert" style={{ margin: 0, padding: "8px 12px" }}>
                  <span>{t("noHashesWarning")}</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={handleOpenHashesModal}
                  >
                    <IconHash size={14} /> {t("editHashesBtn")}
                  </button>
                </div>
              )}
            </div>

            <div className="connect-panel-box">
              <div className="field">
                <fieldset className="radio-group">
                  <legend>{t("turnTransportLabel")}</legend>
                  {[
                    { val: "tcp", label: "TCP" },
                    { val: "udp", label: "UDP" },
                  ].map((tr) => (
                    <label key={tr.val} className="radio-chip">
                      <input
                        type="radio"
                        name="quick-turn-transport"
                        value={tr.val}
                        checked={effectiveTurnTransport === tr.val}
                        onChange={() =>
                          onUpdateSettings({ ...settings, turnTransport: tr.val })
                        }
                      />
                      {tr.label}
                    </label>
                  ))}
                </fieldset>
                <span className="field-hint">{t("turnTransportHint")}</span>
              </div>

              <div className="field">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    disabled={noDtlsLocked}
                    checked={effectiveNoDtls}
                    aria-describedby="connect-nodtls-hint"
                    onChange={(e) =>
                      onUpdateSettings({ ...settings, noDtls: e.target.checked })
                    }
                  />
                  <span>
                    {t("directNoDtlsLabel")}
                    {activeProfile?.noDtlsOverride
                      ? ` (${t("profileOverrideBadge")})`
                      : ""}
                  </span>
                </label>
                <span id="connect-nodtls-hint" className="field-hint">
                  {t("directNoDtlsHint")}
                </span>
              </div>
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
            style={{
              marginBlockStart: 12,
              justifyContent: "space-between",
              color: "var(--text-muted)",
              fontSize: 12.5,
            }}
          >
            <div className="row-actions" style={{ gap: 8 }}>
              <IconShieldCheck size={15} />
              <span>
                {t("obfsShort")}: <b>{effectiveObfs.toUpperCase()}</b> ·{" "}
                {t("turnTransportShort")}:{" "}
                <b>{effectiveTurnTransport.toUpperCase()}</b> · {t("dnsShort")}:{" "}
                <b>{settings.goDns}</b> · {t("routesShort")}:{" "}
                <b>
                  {settings.bypassMode === "all"
                    ? t("routeAllShort")
                    : settings.bypassMode === "exclude" && settings.bypassRuGeoIp
                      ? t("routeRuModeShort")
                      : settings.bypassMode === "exclude"
                        ? t("routeExcludeShort")
                        : t("routeWhitelistShort")}
                </b>
              </span>
              {settings.blockOutsideDns && (
                <span className="badge ok">{t("connectDnsGuardBadge")}</span>
              )}
              {effectiveMode === "socks" && (
                <span className="badge accent">
                  <IconBolt size={12} /> SOCKS5 {settings.socksAddr}
                </span>
              )}
            </div>
            <div className="row-actions" style={{ gap: 6 }}>
              <label
                className={`quick-ru-toggle ${settings.bypassMode === "exclude" && settings.bypassRuGeoIp ? "active" : ""}`}
                title={t("connectRuQuickTooltip")}
              >
                <input
                  type="checkbox"
                  checked={settings.bypassMode === "exclude" && Boolean(settings.bypassRuGeoIp)}
                  onChange={(e) => {
                    const enableRu = e.target.checked;
                    void onUpdateSettings({
                      ...settings,
                      bypassMode: enableRu
                        ? "exclude"
                        : settings.bypassRules.trim()
                          ? "exclude"
                          : "all",
                      bypassRuGeoIp: enableRu,
                    });
                  }}
                />
                <span>{t("connectRuQuickToggle")}</span>
              </label>
              {onOpenBypass && (
                <ActionTip tip={t("connectConfigureRoutingTooltip")} align="end" placement="top">
                  <button type="button" className="btn btn-sm" onClick={onOpenBypass}>
                    {t("connectConfigureRoutingBtn")}
                  </button>
                </ActionTip>
              )}
            </div>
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

      <ModalDialog
        open={hashesOpen}
        onClose={() => setHashesOpen(false)}
        closeLabel={t("closeBtn")}
        title={`${t("editHashesTitle")} · ${activeProfile?.name ?? ""}`}
      >
        <form className="form-stack" onSubmit={handleSaveHashes}>
          <div className="field">
            <label htmlFor="connect-hashes-textarea">{t("editHashesBtn")}</label>
            <textarea
              id="connect-hashes-textarea"
              className="textarea mono"
              rows={5}
              value={hashesText}
              onChange={(e) => setHashesText(e.target.value)}
            />
            <span className="field-hint">{t("editHashesHint")}</span>
          </div>
          <div className="row-actions" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              {vkAuth.loggedIn && (
                <ActionTip tip={t("vkGenerateHashTooltip")} align="start">
                  <button
                    type="button"
                    className="btn"
                    disabled={generatingHash}
                    onClick={handleGenerateVKHash}
                  >
                    <IconHash size={15} />
                    {generatingHash ? t("vkGeneratingHashBtn") : t("vkGenerateHashBtn")}
                  </button>
                </ActionTip>
              )}
            </div>
            <div className="row-actions">
              <button
                type="button"
                className="btn"
                onClick={() => setHashesOpen(false)}
              >
                {t("cancelBtn")}
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={savingHashes}
              >
                <IconCheck size={15} /> {savingHashes ? t("savingLabel") : t("saveBtn")}
              </button>
            </div>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={portsOpen}
        onClose={() => setPortsOpen(false)}
        closeLabel={t("closeBtn")}
        title={`${t("editPortsTitle")} · ${activeProfile?.name ?? ""}`}
      >
        <form className="form-stack" onSubmit={handleSavePorts}>
          <p className="field-hint">{t("editPortsHint")}</p>
          <div className="grid-3">
            <div className="field">
              <label htmlFor="connect-dtls-port">{t("dtlsPortLabel")}</label>
              <input
                id="connect-dtls-port"
                type="number"
                min={1}
                max={65535}
                className="input mono"
                value={dtlsPortDraft}
                onChange={(e) => setDtlsPortDraft(Number(e.target.value))}
              />
            </div>
            <div className="field">
              <label htmlFor="connect-direct-port">{t("profileDirectPortLabel")}</label>
              <input
                id="connect-direct-port"
                type="number"
                min={0}
                max={65535}
                className="input mono"
                value={directPortDraft}
                onChange={(e) => setDirectPortDraft(Number(e.target.value) || 0)}
              />
              <span className="field-hint">
                {t("profPortsAutoHint")}: {settings.defaultDirectPort || DEFAULT_DIRECT_PORT}
              </span>
            </div>
            <div className="field">
              <label htmlFor="connect-raw-port">{t("profileRawPortLabel")}</label>
              <input
                id="connect-raw-port"
                type="number"
                min={0}
                max={65535}
                className="input mono"
                value={rawPortDraft}
                onChange={(e) => setRawPortDraft(Number(e.target.value) || 0)}
              />
              <span className="field-hint">
                {t("profPortsAutoHint")}: {settings.defaultRawPort || DEFAULT_RAW_PORT}
              </span>
            </div>
          </div>
          <div className="row-actions" style={{ justifyContent: "flex-end" }}>
            <button
              type="button"
              className="btn"
              onClick={() => setPortsOpen(false)}
            >
              {t("cancelBtn")}
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={savingPorts}
            >
              <IconCheck size={15} /> {savingPorts ? t("savingLabel") : t("saveBtn")}
            </button>
          </div>
        </form>
      </ModalDialog>
      <ServerCheckModal
        open={checkModalOpen}
        profile={activeProfile}
        lang={lang}
        settings={settings}
        onClose={() => {
          setCheckModalOpen(false);
          void onRefreshProfiles?.();
        }}
        onUpdateSettings={onUpdateSettings}
        onToast={onToast}
      />
    </div>
  );
}
