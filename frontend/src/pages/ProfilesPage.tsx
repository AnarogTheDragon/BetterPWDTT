import { useCallback, useEffect, useMemo, useState } from "react";
import {
  IconActivity,
  IconArrowDown,
  IconArrowUp,
  IconCheck,
  IconClipboardPlus,
  IconDevices,
  IconEdit,
  IconEye,
  IconEyeOff,
  IconFolderPlus,
  IconLink,
  IconLinkOff,
  IconPlus,
  IconQrcode,
  IconRefresh,
  IconSearch,
  IconTrash,
} from "@tabler/icons-react";
import {
  api,
  onEvent,
  PingResult,
  Profile,
  ProfileGroup,
  ProfileSelfStatus,
  Settings,
  ShareLinksResult,
  Subscription,
  TunnelStatus,
} from "../lib/api";
import { formatDateOnly, formatGiB, formatTimestamp } from "../lib/format";
import { DEFAULT_DIRECT_PORT, DEFAULT_RAW_PORT } from "../lib/ports";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";
import { ModalDialog } from "../components/ModalDialog";
import { QrPreviewModal } from "../components/QrPreviewModal";
import { ServerCheckModal } from "../components/ServerCheckModal";
import { ServerFlag } from "../components/ServerFlag";

interface ProfilesPageProps {
  lang: Lang;
  settings: Settings;
  profiles: Profile[];
  groups: ProfileGroup[];
  subscriptions: Subscription[];
  tunnel: TunnelStatus;
  onRefresh: () => Promise<void>;
  onUpdateSettings?: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
  importOpen: boolean;
  setImportOpen: (v: boolean) => void;
  initialImportText: string;
}

const emptyProfile = (): Profile => ({
  id: "",
  name: "",
  groupId: "default",
  serverAddr: "",
  password: "",
  hashes: [],
  workers: 1,
  rawPort: 0,
  directPort: 0,
  diagKey: "",
  adminPort: 56002,
  adminPin: "",
  modeOverride: "",
  obfsOverride: "",
  noDtlsOverride: "",
  subscriptionId: "",
  sortOrder: 0,
  lastLatencyMs: 0,
  createdAt: 0,
  updatedAt: 0,
});

export function ProfilesPage({
  lang,
  settings,
  profiles,
  groups,
  subscriptions,
  tunnel,
  onRefresh,
  onUpdateSettings,
  onToast,
  importOpen,
  setImportOpen,
  initialImportText,
}: ProfilesPageProps) {
  const t = useT(lang);
  const [query, setQuery] = useState("");
  const [selectedGroup, setSelectedGroup] = useState("all");
  const [pingingAll, setPingingAll] = useState(false);
  const [pingResults, setPingResults] = useState<Record<string, PingResult>>({});
  const [checkProfile, setCheckProfile] = useState<Profile | null>(null);

  // Add/Edit Profile Modal
  const [editOpen, setEditOpen] = useState(false);
  const [draft, setDraft] = useState<Profile>(emptyProfile);
  const [hashesText, setHashesText] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [saving, setSaving] = useState(false);

  // Import URI / Subscription Modal
  const [importPayload, setImportPayload] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subName, setSubName] = useState("");
  const [importing, setImporting] = useState(false);

  // Group Modal
  const [groupOpen, setGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");

  // Share / QR Modal
  const [shareLinks, setShareLinks] = useState<ShareLinksResult | null>(null);
  const [shareTitle, setShareTitle] = useState("");

  // Per-server device quota & self-service unbind state
  const [deviceStatuses, setDeviceStatuses] = useState<
    Record<string, ProfileSelfStatus | undefined>
  >({});
  const [checkingDevices, setCheckingDevices] = useState(false);
  const [unbindingId, setUnbindingId] = useState<string | null>(null);

  const profileIdsKey = profiles.map((p) => p.id).join("|");

  const refreshDeviceStatuses = useCallback(async (ids: string[]) => {
    if (ids.length === 0) {
      setDeviceStatuses({});
      return;
    }
    setCheckingDevices(true);
    try {
      const map = await api.profiles.FetchProfileStatuses(ids);
      setDeviceStatuses(map ?? {});
    } catch {
      // Offline / non-status endpoints fail silently
    } finally {
      setCheckingDevices(false);
    }
  }, []);

  useEffect(() => {
    const ids = profileIdsKey ? profileIdsKey.split("|") : [];
    void refreshDeviceStatuses(ids);
  }, [profileIdsKey, refreshDeviceStatuses]);

  useEffect(() => {
    const off = onEvent<PingResult>("ping:progress", (res) => {
      if (!res?.profileId) return;
      setPingResults((prev) => ({ ...prev, [res.profileId]: res }));
    });
    return () => off();
  }, []);

  const handleUnbindProfile = async (profileId: string) => {
    setUnbindingId(profileId);
    try {
      const updated = await api.profiles.UnbindProfileSelfDevice(profileId);
      setDeviceStatuses((prev) => ({ ...prev, [profileId]: updated }));
      onToast(t("quotaUnboundToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setUnbindingId(null);
    }
  };

  const displayGroupName = (g: ProfileGroup) =>
    g.id === "default" ? t("defaultGroupName") : g.name;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return profiles.filter((p) => {
      if (selectedGroup !== "all" && p.groupId !== selectedGroup) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.serverAddr.toLowerCase().includes(q)
      );
    });
  }, [profiles, query, selectedGroup]);

  const openEditModal = (p?: Profile) => {
    const item = p
      ? { ...p }
      : {
          ...emptyProfile(),
          groupId: selectedGroup !== "all" ? selectedGroup : "default",
        };
    setDraft(item);
    setHashesText((item.hashes ?? []).join("\n"));
    setShowPass(false);
    setEditOpen(true);
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const hashes = hashesText
        .split(/[\n,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.profiles.SaveProfile({ ...draft, hashes });
      setEditOpen(false);
      await onRefresh();
      onToast(t("profileSavedToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteProfile = async (p: Profile) => {
    try {
      await api.profiles.DeleteProfile(p.id);
      await onRefresh();
      onToast(`${t("profileDeletedToast")}: ${p.name}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleMove = async (id: string, dir: -1 | 1) => {
    const idx = profiles.findIndex((p) => p.id === id);
    if (idx < 0 || idx + dir < 0 || idx + dir >= profiles.length) return;
    const next = [...profiles];
    const [item] = next.splice(idx, 1);
    next.splice(idx + dir, 0, item);
    await api.profiles.ReorderProfiles(next.map((p) => p.id));
    await onRefresh();
  };

  const handlePingAll = async () => {
    if (pingingAll) return;
    setPingingAll(true);
    setPingResults({});
    try {
      const results = await api.diagnostics.PingAllProfiles();
      if (Array.isArray(results)) {
        const next: Record<string, PingResult> = {};
        for (const r of results) {
          if (r?.profileId) next[r.profileId] = r;
        }
        setPingResults(next);
      }
      await onRefresh();
      onToast(t("pingAllDone"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setPingingAll(false);
    }
  };

  const handleShareProfile = async (p: Profile) => {
    try {
      const [qwdttUri, wdttUri, confJson] = await Promise.all([
        api.profiles.ExportProfileQWDTT(p.id),
        api.profiles.ExportProfileWDTT(p.id, 56001, 1080),
        api.profiles.ExportProfileConfJSON(p.id),
      ]);
      setShareTitle(`${t("exportPrefix")} · ${p.name}`);
      setShareLinks({ qwdttUri, wdttUri, confJson });
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = (importPayload || initialImportText).trim();
    const sub = subUrl.trim();
    if (!raw && !sub) return;
    setImporting(true);
    try {
      if (sub) {
        const res = await api.profiles.ImportSubscription(sub, subName.trim());
        onToast(`${t("subscriptionsTitle")}: +${res.added} / ${res.updated}${res.removed ? ` / -${res.removed}` : ""}`);
      } else {
        const gid = selectedGroup !== "all" ? selectedGroup : "default";
        const res = await api.profiles.ParseAndImportURI(raw, gid);
        onToast(`+${res.added} / ${res.updated}`);
      }
      setImportPayload("");
      setSubUrl("");
      setSubName("");
      setImportOpen(false);
      await onRefresh();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setImporting(false);
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newGroupName.trim()) return;
    try {
      await api.profiles.SaveGroup({
        id: "",
        name: newGroupName.trim(),
        subscriptionId: "",
        subscriptionUrl: "",
        collapsed: false,
        sortOrder: groups.length,
      });
      setNewGroupName("");
      setGroupOpen(false);
      await onRefresh();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";
  const isConnecting = tunnel.state === "connecting";

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navProfiles")}</h1>
          <p className="page-subtitle">{t("profilesSubtitle")}</p>
        </div>
        <div className="row-actions">
          <ActionTip tip={t("groupBtnTooltip")} align="center">
            <button type="button" className="btn" onClick={() => setGroupOpen(true)}>
              <IconFolderPlus size={16} /> {t("groupBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("importLinkTooltip")} align="center">
            <button type="button" className="btn" onClick={() => setImportOpen(true)}>
              <IconClipboardPlus size={16} /> {t("importLink")}
            </button>
          </ActionTip>
          <ActionTip tip={t("pingAllTooltip")} align="center">
            <button
              type="button"
              className="btn"
              disabled={pingingAll || profiles.length === 0 || isBusy}
              onClick={handlePingAll}
            >
              <IconActivity size={16} />
              {pingingAll ? t("pingingLabel") : t("pingAllBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("refreshDevicesTooltip")} align="end">
            <button
              type="button"
              className="btn"
              disabled={checkingDevices || profiles.length === 0}
              onClick={() => refreshDeviceStatuses(profiles.map((p) => p.id))}
            >
              <IconDevices size={16} />
              {checkingDevices ? t("checkingLabel") : t("refreshDevicesBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("newProfileTooltip")} align="end">
            <button type="button" className="btn btn-primary" onClick={() => openEditModal()}>
              <IconPlus size={16} /> {t("newProfileBtn")}
            </button>
          </ActionTip>
        </div>
      </div>

      <div className="card">
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 10,
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div className="row-actions">
            <button
              type="button"
              className={`btn ${selectedGroup === "all" ? "btn-primary" : ""}`}
              onClick={() => setSelectedGroup("all")}
            >
              {t("allGroupFilter")} ({profiles.length})
            </button>
            {groups.map((g) => (
              <button
                key={g.id}
                type="button"
                className={`btn ${selectedGroup === g.id ? "btn-primary" : ""}`}
                onClick={() => setSelectedGroup(g.id)}
              >
                {displayGroupName(g)}
              </button>
            ))}
          </div>

          <search style={{ inlineSize: "min(280px, 100%)" }}>
            <div className="input-with-toggle">
              <IconSearch size={16} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
              <input
                type="search"
                className="input"
                aria-label={t("searchProfileAria")}
                placeholder={t("searchProfilePlaceholder")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
          </search>
        </div>
      </div>

      {subscriptions.length > 0 && (
        <div className="card">
          <div className="card-title">
            <span>
              {t("subscriptionsTitle")} ({subscriptions.length})
            </span>
            <span
              className={`badge ${
                settings.subAutoUpdateIntervalHours > 0 || settings.subAutoUpdateOnStartup
                  ? "ok"
                  : ""
              }`}
            >
              {t("subAutoUpdateBadgePrefix")}{" "}
              {settings.subAutoUpdateIntervalHours > 0 || settings.subAutoUpdateOnStartup
                ? [
                    settings.subAutoUpdateIntervalHours > 0
                      ? `${settings.subAutoUpdateIntervalHours}${lang === "ru" ? "ч" : "h"}`
                      : "",
                    settings.subAutoUpdateOnStartup ? t("subAutoUpdateBadgeStartup") : "",
                  ]
                    .filter(Boolean)
                    .join(" + ")
                : t("subAutoUpdateBadgeOff")}
            </span>
          </div>
          <div className="form-stack">
            {subscriptions.map((sub) => {
              const usedBytes = (sub.uploadBytes || 0) + (sub.downloadBytes || 0);
              const totalBytes = sub.totalBytes || 0;
              const expireAt = sub.expireAt || 0;
              const pct =
                totalBytes > 0
                  ? Math.min(100, Math.round((usedBytes / totalBytes) * 1000) / 10)
                  : 0;
              const fillColor =
                pct >= 95
                  ? "var(--err)"
                  : pct >= 80
                    ? "var(--warn)"
                    : "var(--accent)";
              const quotaText =
                totalBytes > 0
                  ? `${formatGiB(usedBytes, lang)} ${t("subOfLabel")} ${formatGiB(totalBytes, lang)}`
                  : usedBytes > 0
                    ? formatGiB(usedBytes, lang)
                    : "";
              const expireLine = [
                expireAt > 0
                  ? `${t("subExpiresPrefix")} ${formatDateOnly(expireAt, lang)}`
                  : "",
                quotaText,
              ]
                .filter(Boolean)
                .join(" · ");

              return (
                <div key={sub.id} className="stat-tile" style={{ display: "grid", gap: 8 }}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "flex-start",
                      gap: 10,
                    }}
                  >
                    <div style={{ minInlineSize: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: 15 }}>{sub.name}</div>
                      {(expireLine || sub.description) && (
                        <div className="field-hint" style={{ marginBlockStart: 2 }}>
                          {expireLine || sub.description}
                        </div>
                      )}
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-icon"
                        title={t("refreshSubTooltip")}
                        onClick={async () => {
                          try {
                            const r = await api.profiles.RefreshSubscription(sub.id);
                            await onRefresh();
                            void refreshDeviceStatuses(
                              (r.profiles ?? []).map((p) => p.id),
                            );
                            onToast(`+${r.added} / ${r.updated}${r.removed ? ` / -${r.removed}` : ""}`);
                          } catch (err) {
                            onToast(err instanceof Error ? err.message : String(err));
                          }
                        }}
                      >
                        <IconRefresh size={15} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-icon btn-danger"
                        title={t("deleteSubTooltip")}
                        onClick={async () => {
                          await api.profiles.DeleteSubscription(sub.id);
                          await onRefresh();
                        }}
                      >
                        <IconTrash size={15} />
                      </button>
                    </div>
                  </div>

                  {totalBytes > 0 && (
                    <div>
                      <div className="field-hint">
                        {t("subTrafficLabel")} {formatGiB(usedBytes, lang)}{" "}
                        {t("subOfLabel")} {formatGiB(totalBytes, lang)} ({pct}%)
                      </div>
                      <div className="progress-track" style={{ marginBlockStart: 6 }}>
                        <div
                          className="progress-fill"
                          style={{
                            inlineSize: `${pct}%`,
                            background: fillColor,
                          }}
                        />
                      </div>
                    </div>
                  )}

                  <div
                    className="field-hint mono"
                    style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                  >
                    {t("subUpdatedPrefix")} {formatTimestamp(sub.updatedAt, lang)} ·{" "}
                    {sub.profileCount} {t("subProfilesSuffix")} · {sub.url}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="card">
        {filtered.length === 0 ? (
          <p style={{ color: "var(--text-muted)", margin: 0 }}>{t("profilesEmpty")}</p>
        ) : (
          <div className="table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("colProfile")}</th>
                  <th>{t("colServer")}</th>
                  <th>{t("colPortsWorkers")}</th>
                  <th>{t("colPing")}</th>
                  <th>{t("colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((p) => {
                  const isActive = p.id === settings.activeProfileId;
                  const isConnectedProfile =
                    tunnel.state === "connected" && tunnel.profileId === p.id;
                  const devStatus = deviceStatuses[p.id];
                  return (
                    <tr key={p.id}>
                      <th>
                        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                          <ServerFlag name={p.name} />
                          <div>
                            <div style={{ fontWeight: 600 }}>
                              {p.name}{" "}
                              {isConnectedProfile ? (
                                <span className="badge ok">{t("badgeConnected")}</span>
                              ) : isActive ? (
                                <span className="badge accent">{t("badgeActive")}</span>
                              ) : null}
                            </div>
                            <div className="field-hint">
                              {(p.hashes ?? []).length > 0
                                ? `${(p.hashes ?? []).length} ${t("hashesCountSuffix")}`
                                : t("teamsNoHashHint")}
                            </div>
                          </div>
                        </div>
                      </th>
                      <td data-label={t("colServer")}>
                        <div className="mono">{p.serverAddr}</div>
                        {devStatus?.active && devStatus.maxDevices > 0 && (
                          <div
                            className="row-actions"
                            style={{ marginBlockStart: 5, gap: 6, flexWrap: "wrap" }}
                          >
                            <span
                              className={`badge ${
                                devStatus.boundDevices >= devStatus.maxDevices
                                  ? "warn"
                                  : devStatus.isCurrentBound
                                    ? "ok"
                                    : ""
                              }`}
                              title={
                                devStatus.isCurrentBound
                                  ? t("devicesThisPcBound")
                                  : undefined
                              }
                            >
                              <IconDevices size={13} />
                              {t("devicesCountLabel")} {devStatus.boundDevices}{" "}
                              {t("devicesOfLabel")} {devStatus.maxDevices}
                            </span>
                            {devStatus.isCurrentBound && (
                              <button
                                type="button"
                                className="btn btn-icon btn-danger"
                                style={{ blockSize: 24, inlineSize: 24, padding: 0 }}
                                disabled={unbindingId === p.id}
                                title={t("unbindDeviceTooltip")}
                                aria-label={t("unbindDeviceTooltip")}
                                onClick={() => handleUnbindProfile(p.id)}
                              >
                                <IconLinkOff size={13} />
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                      <td data-label={t("colPortsWorkers")}>
                        <span className="badge">
                          {p.workers} {t("workerUnit")}
                        </span>{" "}
                        {p.directPort > 0 && (
                          <span className="badge">Direct:{p.directPort}</span>
                        )}{" "}
                        {p.rawPort > 0 && <span className="badge">Raw:{p.rawPort}</span>}
                      </td>
                      <td data-label={t("colPing")}>
                        {(() => {
                          const live = pingResults[p.id];
                          const ms = live ? live.latencyMs : p.lastLatencyMs;
                          const errTip = live?.error || "";
                          const badge =
                            ms > 0 ? (
                              <span className="badge ok">{ms} ms</span>
                            ) : ms < 0 ? (
                              <span className="badge err">{t("pingErrBadge")}</span>
                            ) : (
                              <span className="badge">-</span>
                            );
                          const btn = (
                            <button
                              type="button"
                              className="ping-badge-btn"
                              disabled={isBusy}
                              aria-label={`${t("diagSingleCheckTooltip")} ${p.name}`}
                              onClick={() => setCheckProfile(p)}
                            >
                              {badge}
                            </button>
                          );
                          return errTip ? (
                            <ActionTip tip={errTip} align="center">
                              {btn}
                            </ActionTip>
                          ) : (
                            btn
                          );
                        })()}
                      </td>
                      <td data-label={t("colActions")}>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={isConnecting || isConnectedProfile}
                            onClick={async () => {
                              try {
                                await api.profiles.SetActiveProfile(p.id);
                                await api.tunnel.Connect(p.id);
                              } catch (err) {
                                onToast(err instanceof Error ? err.message : String(err));
                              }
                            }}
                          >
                            <IconCheck size={15} />{" "}
                            {isBusy && !isConnectedProfile
                              ? t("quickSwitchBtn")
                              : t("quickConnectBtn")}
                          </button>
                          <ActionTip tip={t("diagSingleCheckTooltip")} align="end">
                            <button
                              type="button"
                              className="btn btn-icon"
                              disabled={isBusy}
                              aria-label={`${t("diagSingleCheckTooltip")} (${p.name})`}
                              onClick={() => setCheckProfile(p)}
                            >
                              <IconActivity size={15} />
                            </button>
                          </ActionTip>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("shareQrTooltip")}
                            onClick={() => handleShareProfile(p)}
                          >
                            <IconQrcode size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("editBtn")}
                            onClick={() => openEditModal(p)}
                          >
                            <IconEdit size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("moveUpTooltip")}
                            onClick={() => handleMove(p.id, -1)}
                          >
                            <IconArrowUp size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("moveDownTooltip")}
                            onClick={() => handleMove(p.id, 1)}
                          >
                            <IconArrowDown size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon btn-danger"
                            title={t("deleteBtn")}
                            onClick={() => handleDeleteProfile(p)}
                          >
                            <IconTrash size={15} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add / Edit Profile Modal */}
      <ModalDialog
        open={editOpen}
        onClose={() => setEditOpen(false)}
        closeLabel={t("closeBtn")}
        title={
          draft.id
            ? `${t("modalEditProfileTitle")} · ${draft.name}`
            : t("modalNewProfileTitle")
        }
      >
        <form className="form-stack" onSubmit={handleSaveProfile}>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="prof-name">{t("profNameLabel")}</label>
              <input
                id="prof-name"
                className="input"
                placeholder="Frankfurt #1"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="prof-group">{t("profGroupLabel")}</label>
              <select
                id="prof-group"
                className="select"
                value={draft.groupId}
                onChange={(e) => setDraft({ ...draft, groupId: e.target.value })}
              >
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {displayGroupName(g)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="field">
            <label htmlFor="prof-addr">{t("profAddrLabel")}</label>
            <input
              id="prof-addr"
              className="input mono"
              required
              autoCapitalize="none"
              spellCheck={false}
              placeholder="203.0.113.10:56000"
              value={draft.serverAddr}
              onChange={(e) => setDraft({ ...draft, serverAddr: e.target.value })}
            />
          </div>

          <div className="field">
            <label htmlFor="prof-pass">{t("profPassLabel")}</label>
            <div className="input-with-toggle">
              <input
                id="prof-pass"
                className="input mono"
                required
                type={showPass ? "text" : "password"}
                value={draft.password}
                onChange={(e) => setDraft({ ...draft, password: e.target.value })}
              />
              <button
                type="button"
                className="btn btn-icon"
                aria-pressed={showPass}
                aria-label={t("showPassAria")}
                onClick={() => setShowPass(!showPass)}
              >
                {showPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="prof-hashes">{t("profHashesLabel")}</label>
            <textarea
              id="prof-hashes"
              className="textarea"
              placeholder={t("profHashesPlaceholder")}
              spellCheck={false}
              value={hashesText}
              onChange={(e) => setHashesText(e.target.value)}
            />
          </div>

          <div className="grid-3">
            <div className="field">
              <label htmlFor="prof-workers">{t("profWorkersLabel")}</label>
              <input
                id="prof-workers"
                type="number"
                min={1}
                max={64}
                className="input"
                value={draft.workers}
                onChange={(e) =>
                  setDraft({ ...draft, workers: Number(e.target.value) || 1 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="prof-direct">{t("profDirectLabel")}</label>
              <input
                id="prof-direct"
                type="number"
                min={0}
                max={65535}
                className="input mono"
                value={draft.directPort}
                onChange={(e) =>
                  setDraft({ ...draft, directPort: Number(e.target.value) || 0 })
                }
              />
              <span className="field-hint">
                {t("profPortsAutoHint")}: {settings.defaultDirectPort || DEFAULT_DIRECT_PORT}
              </span>
            </div>
            <div className="field">
              <label htmlFor="prof-raw">{t("profRawLabel")}</label>
              <input
                id="prof-raw"
                type="number"
                min={0}
                max={65535}
                className="input mono"
                value={draft.rawPort}
                onChange={(e) =>
                  setDraft({ ...draft, rawPort: Number(e.target.value) || 0 })
                }
              />
              <span className="field-hint">
                {t("profPortsAutoHint")}: {settings.defaultRawPort || DEFAULT_RAW_PORT}
              </span>
            </div>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="prof-dk">{t("profDiagKeyLabel")}</label>
              <input
                id="prof-dk"
                className="input mono"
                spellCheck={false}
                value={draft.diagKey}
                onChange={(e) => setDraft({ ...draft, diagKey: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="prof-mode-ovr">{t("profModeOvrLabel")}</label>
              <select
                id="prof-mode-ovr"
                className="select"
                value={draft.modeOverride}
                onChange={(e) =>
                  setDraft({ ...draft, modeOverride: e.target.value })
                }
              >
                <option value="">{t("profModeGlobal")}</option>
                <option value="vpn">{t("modeVpn")}</option>
                <option value="rawtun">{t("modeRaw")}</option>
                <option value="socks">{t("modeSocks")}</option>
              </select>
            </div>
          </div>

          <div className="row-actions" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={() => setEditOpen(false)}>
              {t("cancelBtn")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? t("savingLabel") : t("saveBtn")}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Import URI / Subscription Modal */}
      <ModalDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        closeLabel={t("closeBtn")}
        title={t("importModalTitle")}
      >
        <form className="form-stack" onSubmit={handleImportSubmit}>
          <div className="field">
            <label htmlFor="imp-text">{t("importTextLabel")}</label>
            <textarea
              id="imp-text"
              className="textarea"
              spellCheck={false}
              placeholder="qwdtt://config?name=...&peer=...&pass=..."
              value={importPayload || initialImportText}
              onChange={(e) => setImportPayload(e.target.value)}
            />
          </div>

          <div className="card" style={{ padding: 12 }}>
            <div className="card-title" style={{ marginBottom: 8 }}>
              <span>
                <IconLink size={15} /> {t("importSubSectionTitle")}
              </span>
            </div>
            <div className="grid-2">
              <div className="field">
                <label htmlFor="imp-sub-url">{t("importSubUrlLabel")}</label>
                <input
                  id="imp-sub-url"
                  className="input mono"
                  type="url"
                  placeholder="https://example.com/sub"
                  value={subUrl}
                  onChange={(e) => setSubUrl(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="imp-sub-name">{t("importSubNameLabel")}</label>
                <input
                  id="imp-sub-name"
                  className="input"
                  placeholder={t("importSubNamePlaceholder")}
                  value={subName}
                  onChange={(e) => setSubName(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="row-actions" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={() => setImportOpen(false)}>
              {t("cancelBtn")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={importing}>
              {importing ? t("importingLabel") : t("importBtn")}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* New Group Modal */}
      <ModalDialog
        open={groupOpen}
        onClose={() => setGroupOpen(false)}
        closeLabel={t("closeBtn")}
        title={t("newGroupModalTitle")}
      >
        <form className="form-stack" onSubmit={handleCreateGroup}>
          <div className="field">
            <label htmlFor="grp-name">{t("newGroupNameLabel")}</label>
            <input
              id="grp-name"
              className="input"
              required
              autoFocus
              value={newGroupName}
              onChange={(e) => setNewGroupName(e.target.value)}
            />
          </div>
          <div className="row-actions" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={() => setGroupOpen(false)}>
              {t("cancelBtn")}
            </button>
            <button type="submit" className="btn btn-primary">
              {t("createBtn")}
            </button>
          </div>
        </form>
      </ModalDialog>

      <QrPreviewModal
        open={Boolean(shareLinks)}
        onClose={() => setShareLinks(null)}
        title={shareTitle}
        links={shareLinks}
        lang={lang}
      />

      <ServerCheckModal
        open={Boolean(checkProfile)}
        profile={checkProfile}
        lang={lang}
        settings={settings}
        onClose={() => {
          setCheckProfile(null);
          void onRefresh();
        }}
        onUpdateSettings={onUpdateSettings}
        onToast={onToast}
      />
    </div>
  );
}
