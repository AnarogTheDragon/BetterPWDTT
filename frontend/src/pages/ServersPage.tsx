import { useEffect, useState } from "react";
import {
  IconAlertTriangle,
  IconCheck,
  IconCloudUpload,
  IconCopy,
  IconEdit,
  IconEye,
  IconEyeOff,
  IconKey,
  IconPlus,
  IconQrcode,
  IconRefresh,
  IconServerCog,
  IconShieldCheck,
  IconTrash,
  IconUserPlus,
  IconWorldSearch,
} from "@tabler/icons-react";
import {
  AdminPasswordRecord,
  api,
  DeployProgressEvent,
  ManagedServer,
  onEvent,
  ServerPreflightResult,
  ServerSSHStatus,
  ShareLinksResult,
} from "../lib/api";
import { IPV4_RE } from "../lib/dnsPresets";
import { formatBytes, formatTimestamp } from "../lib/format";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";
import { ModalDialog } from "../components/ModalDialog";
import { QrPreviewModal } from "../components/QrPreviewModal";
import { ServerFlag } from "../components/ServerFlag";

interface ServersPageProps {
  lang: Lang;
  servers: ManagedServer[];
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

const emptyServer = (): ManagedServer => ({
  id: "",
  name: "",
  ip: "",
  sshPort: "22",
  sshLogin: "root",
  sshUseKey: false,
  sshPassword: "",
  sshPrivateKey: "",
  sshKeyPassphrase: "",
  knownHostKeyFp: "",
  adminPassword: "",
  adminApiToken: "",
  adminCertPin: "",
  adminPort: 56002,
  adminId: "",
  botToken: "",
  manualPortsEnabled: false,
  dtlsPort: 56000,
  wgPort: 56001,
  directPort: 56002,
  rawPort: 56003,
  dns1: "1.1.1.1",
  dns2: "1.0.0.1",
  workers: 4,
  hashList: "",
  lastDeployStatus: "",
  lastDeployAt: 0,
  updatedAt: 0,
});

export function ServersPage({ lang, servers, onRefresh, onToast }: ServersPageProps) {
  const t = useT(lang);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [deployState, setDeployState] = useState<DeployProgressEvent | null>(null);
  const [deployLogs, setDeployLogs] = useState<string[]>([]);

  // Add/Edit VPS modal
  const [editOpen, setEditOpen] = useState(false);
  const [draft, setDraft] = useState<ManagedServer>(emptyServer);
  const [showSshPass, setShowSshPass] = useState(false);
  const [showAdminPass, setShowAdminPass] = useState(false);
  const [preflight, setPreflight] = useState<ServerPreflightResult | null>(null);
  const [checkingHost, setCheckingHost] = useState(false);

  // Health Check modal
  const [healthOpen, setHealthOpen] = useState(false);
  const [healthServer, setHealthServer] = useState<ManagedServer | null>(null);
  const [healthData, setHealthData] = useState<ServerSSHStatus | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);

  // Admin API Panel modal
  const [adminOpen, setAdminOpen] = useState(false);
  const [adminServer, setAdminServer] = useState<ManagedServer | null>(null);
  const [passwords, setPasswords] = useState<AdminPasswordRecord[]>([]);
  const [adminLoading, setAdminLoading] = useState(false);
  const [adminErr, setAdminErr] = useState("");
  const [newLabel, setNewLabel] = useState("");
  const [newDays, setNewDays] = useState(30);
  const [newMaxDev, setNewMaxDev] = useState(2);
  const [newHash, setNewHash] = useState("");
  const [shareLinks, setShareLinks] = useState<ShareLinksResult | null>(null);
  const [shareTitle, setShareTitle] = useState("");

  useEffect(() => {
    const offProg = onEvent<DeployProgressEvent>("deploy:progress", (ev) => {
      setDeployState(ev);
      if (ev.status === "success" || ev.status === "error") {
        void onRefresh();
      }
    });
    const offLog = onEvent<{ serverId: string; line: string }>("deploy:log", (ev) => {
      if (!ev?.line) return;
      setDeployLogs((prev) => [...prev.slice(-149), ev.line]);
    });
    return () => {
      offProg();
      offLog();
    };
  }, [onRefresh]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const openServerModal = (srv?: ManagedServer) => {
    setDraft(srv ? { ...srv } : emptyServer());
    setShowSshPass(false);
    setShowAdminPass(false);
    setPreflight(null);
    setEditOpen(true);
  };

  const handlePreflightHost = async () => {
    const host = draft.ip.trim();
    if (!host || checkingHost) return;
    setCheckingHost(true);
    setPreflight(null);
    try {
      const res = await api.servers.PreflightServerHost(host, draft.sshPort || "22");
      setPreflight(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingHost(false);
    }
  };

  const handleSwitchDeployHostAndRetry = async (serverId: string, suggestedIp: string) => {
    const target = servers.find((x) => x.id === serverId);
    if (!target || !suggestedIp) return;
    try {
      const updated = await api.servers.SaveServer({ ...target, ip: suggestedIp });
      await onRefresh();
      await handleDeployOne(updated ?? { ...target, ip: suggestedIp });
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.servers.SaveServer(draft);
      setEditOpen(false);
      await onRefresh();
      onToast(t("serverSavedToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeployOne = async (srv: ManagedServer) => {
    setDeployLogs([]);
    setDeployState({
      serverId: srv.id,
      progress: 0.01,
      step: t("deployPrepStep"),
      status: "running",
    });
    try {
      await api.servers.DeployServer(srv.id);
      onToast(`${t("deployOneDone")}: ${srv.name}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDeployState((prev) =>
        prev && prev.serverId === srv.id && prev.status === "running"
          ? { ...prev, progress: 0, status: "error", step: "Error", error: msg }
          : prev,
      );
      onToast(msg);
    }
  };

  const handleMultiDeploy = async () => {
    if (selectedIds.length === 0) return;
    setDeployLogs([]);
    try {
      await api.servers.DeployMultipleServers(selectedIds);
      onToast(t("deployMultiDone"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCheckSSH = async (srv: ManagedServer) => {
    setHealthServer(srv);
    setHealthData(null);
    setHealthLoading(true);
    setHealthOpen(true);
    try {
      const res = await api.servers.CheckServerSSH(srv.id);
      setHealthData(res);
      await onRefresh();
    } catch (err) {
      setHealthData({
        reachable: false,
        arch: "",
        serviceActive: false,
        serviceStatus: "",
        binaryInstalled: false,
        tunInterfaceUp: false,
        adminPin: "",
        passwordCount: 0,
        listeningSummary: "",
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setHealthLoading(false);
    }
  };

  const handleUninstall = async (srv: ManagedServer) => {
    setDeployLogs([]);
    try {
      await api.servers.UninstallServer(srv.id);
      await onRefresh();
      onToast(`${t("uninstallDone")}: ${srv.name}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const loadAdminPasswords = async (srv: ManagedServer) => {
    setAdminLoading(true);
    setAdminErr("");
    try {
      const list = await api.servers.AdminListPasswords(srv.id);
      setPasswords(list ?? []);
    } catch (err) {
      setAdminErr(err instanceof Error ? err.message : String(err));
    } finally {
      setAdminLoading(false);
    }
  };

  const openAdminModal = (srv: ManagedServer) => {
    setAdminServer(srv);
    setPasswords([]);
    setAdminOpen(true);
    void loadAdminPasswords(srv);
  };

  const handleCreatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminServer) return;
    setAdminLoading(true);
    setAdminErr("");
    try {
      await api.servers.AdminCreatePassword(
        adminServer.id,
        newHash.trim(),
        newDays,
        newMaxDev,
        newLabel.trim(),
      );
      setNewLabel("");
      await loadAdminPasswords(adminServer);
      onToast(t("adminPassCreatedToast"));
    } catch (err) {
      setAdminErr(err instanceof Error ? err.message : String(err));
      setAdminLoading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navServers")}</h1>
          <p className="page-subtitle">{t("serversSubtitle")}</p>
        </div>
        <div className="row-actions">
          {selectedIds.length > 0 && (
            <button
              type="button"
              className="btn"
              disabled={deployState?.status === "running"}
              onClick={handleMultiDeploy}
            >
              <IconCloudUpload size={16} /> {t("deploySelectedBtn")} ({selectedIds.length})
            </button>
          )}
          <ActionTip tip={t("addVpsTooltip")} align="end">
            <button type="button" className="btn btn-primary" onClick={() => openServerModal()}>
              <IconPlus size={16} /> {t("addVpsBtn")}
            </button>
          </ActionTip>
        </div>
      </div>

      {deployState && (
        <div className="card">
          <div className="card-title">
            <span>
              {t("deployTitlePrefix")} ·{" "}
              {servers.find((x) => x.id === deployState.serverId)?.name ?? deployState.serverId}
            </span>
            <div className="row-actions">
              <span
                className={`badge ${
                  deployState.status === "success"
                    ? "ok"
                    : deployState.status === "error"
                      ? "err"
                      : "warn"
                }`}
              >
                {deployState.step}
              </span>
              {deployLogs.length > 0 && (
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(deployLogs.join("\n"));
                      onToast(t("copyLogsDone"));
                    } catch {
                      onToast(deployLogs.join("\n"));
                    }
                  }}
                >
                  <IconCopy size={15} /> {t("copyBtn")}
                </button>
              )}
              {deployState.status === "running" && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => api.servers.CancelDeploy()}
                >
                  {t("cancelBtn")}
                </button>
              )}
            </div>
          </div>
          <div className="progress-track" aria-label={t("deployProgressAria")}>
            <div
              className="progress-fill"
              style={{
                inlineSize: `${Math.round(Math.min(1, Math.max(0, deployState.progress)) * 100)}%`,
              }}
            />
          </div>
          {deployState.error && (
            <div
              className="alert err"
              style={{
                marginTop: 10,
                marginBottom: 0,
                flexDirection: "column",
                alignItems: "flex-start",
              }}
            >
              <span>{deployState.error}</span>
              {deployState.suggestedIp && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() =>
                    void handleSwitchDeployHostAndRetry(
                      deployState.serverId,
                      deployState.suggestedIp!,
                    )
                  }
                >
                  {t("vpsSwitchIpRetryBtn")} ({deployState.suggestedIp})
                </button>
              )}
            </div>
          )}
          {deployLogs.length > 0 && (
            <pre
              className="log-console"
              style={{ blockSize: 160, marginTop: 10, marginBottom: 0, whiteSpace: "pre-wrap" }}
            >
              {deployLogs.join("\n")}
            </pre>
          )}
        </div>
      )}

      <div className="card">
        {servers.length === 0 ? (
          <p style={{ margin: 0, color: "var(--text-muted)" }}>{t("serversEmpty")}</p>
        ) : (
          <div className="table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ inlineSize: 34 }}></th>
                  <th>{t("colServer")}</th>
                  <th>{t("colSshPorts")}</th>
                  <th>{t("colAdminPin")}</th>
                  <th>{t("colStatus")}</th>
                  <th>{t("colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {servers.map((srv) => (
                  <tr key={srv.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`${t("selectServerAria")} ${srv.name}`}
                        checked={selectedIds.includes(srv.id)}
                        onChange={() => toggleSelect(srv.id)}
                      />
                    </td>
                    <th>
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <ServerFlag name={srv.name} />
                        <div>
                          <div style={{ fontWeight: 600 }}>{srv.name}</div>
                          <div className="field-hint mono">{srv.ip}</div>
                        </div>
                      </div>
                    </th>
                    <td data-label={t("colSshPorts")} className="mono">
                      {srv.sshLogin}@{srv.ip}:{srv.sshPort} · DTLS {srv.dtlsPort} / WG{" "}
                      {srv.wgPort}
                    </td>
                    <td data-label={t("colAdminPin")}>
                      <span className={`badge ${srv.adminCertPin ? "ok" : ""}`}>
                        <IconShieldCheck size={13} />
                        {srv.adminCertPin
                          ? `${t("pinActivePrefix")} :${srv.adminPort}`
                          : t("pinNotConfigured")}
                      </span>
                    </td>
                    <td data-label={t("colStatus")}>
                      <span
                        className={`badge ${
                          srv.lastDeployStatus === "active"
                            ? "ok"
                            : srv.lastDeployStatus?.startsWith("error")
                              ? "err"
                              : ""
                        }`}
                      >
                        {srv.lastDeployStatus || t("statusUnchecked")}
                      </span>
                    </td>
                    <td data-label={t("colActions")}>
                      <div className="row-actions">
                        <ActionTip tip={t("deployBtnTooltip")} align="center" placement="top">
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={deployState?.status === "running"}
                            onClick={() => handleDeployOne(srv)}
                          >
                            <IconCloudUpload size={15} /> {t("deployBtn")}
                          </button>
                        </ActionTip>
                        <ActionTip tip={t("adminPanelTooltip")} align="center" placement="top">
                          <button
                            type="button"
                            className="btn"
                            onClick={() => openAdminModal(srv)}
                          >
                            <IconKey size={15} /> {t("adminPanelBtn")}
                          </button>
                        </ActionTip>
                        <button
                          type="button"
                          className="btn btn-icon"
                          title={t("checkSshTooltip")}
                          onClick={() => handleCheckSSH(srv)}
                        >
                          <IconServerCog size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon"
                          title={t("editBtn")}
                          onClick={() => openServerModal(srv)}
                        >
                          <IconEdit size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon btn-danger"
                          title={t("uninstallTooltip")}
                          onClick={() => handleUninstall(srv)}
                        >
                          <IconRefresh size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon btn-danger"
                          title={t("deleteFromListTooltip")}
                          onClick={async () => {
                            await api.servers.DeleteServer(srv.id);
                            await onRefresh();
                          }}
                        >
                          <IconTrash size={15} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add / Edit VPS Modal */}
      <ModalDialog
        open={editOpen}
        onClose={() => setEditOpen(false)}
        wide
        closeLabel={t("closeBtn")}
        title={draft.id ? `${t("vpsEditTitle")} · ${draft.name}` : t("vpsNewTitle")}
      >
        <form className="form-stack" onSubmit={handleSaveServer}>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="srv-name">{t("vpsNameLabel")}</label>
              <input
                id="srv-name"
                className="input"
                placeholder="Amsterdam VPS"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="srv-ip">{t("vpsIpLabel")}</label>
              <div className="input-with-toggle">
                <input
                  id="srv-ip"
                  className="input mono"
                  required
                  spellCheck={false}
                  placeholder="203.0.113.10"
                  value={draft.ip}
                  onChange={(e) => {
                    setDraft({ ...draft, ip: e.target.value });
                    setPreflight(null);
                  }}
                />
                <ActionTip tip={t("vpsCheckHostTooltip")} align="end">
                  <button
                    type="button"
                    className="btn"
                    disabled={!draft.ip.trim() || checkingHost}
                    onClick={() => void handlePreflightHost()}
                  >
                    <IconWorldSearch size={15} aria-hidden="true" />
                    {checkingHost ? t("vpsCheckingHostLabel") : t("vpsCheckHostBtn")}
                  </button>
                </ActionTip>
              </div>
              <span className="field-hint">{t("vpsIpHint")}</span>
            </div>
          </div>

          {draft.ip.trim() !== "" && !IPV4_RE.test(draft.ip.trim()) && (
            <div className="alert warn" role="note" style={{ margin: 0 }}>
              <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                <IconAlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <span style={{ fontSize: 12.5 }}>{t("vpsDomainWarn")}</span>
              </div>
            </div>
          )}

          {preflight && (
            <div
              className={`preflight-box ${
                preflight.diagnosis === "ok"
                  ? "ok"
                  : preflight.diagnosis === "dns_blocked" || preflight.diagnosis === "port_refused"
                    ? "warn"
                    : "err"
              }`}
              role="status"
            >
              <div className="row-actions" style={{ justifyContent: "space-between" }}>
                <strong>
                  {preflight.diagnosis === "ok"
                    ? t("vpsPreflightOk")
                    : preflight.diagnosis === "dns_blocked"
                      ? t("vpsPreflightDnsBlocked")
                      : preflight.diagnosis === "dns_not_found"
                        ? t("vpsPreflightDnsNotFound")
                        : preflight.diagnosis === "port_refused"
                          ? t("vpsPreflightPortRefused")
                          : preflight.diagnosis === "connection_reset"
                            ? t("vpsPreflightReset")
                            : t("vpsPreflightIpBlocked")}
                </strong>
                {preflight.suggestedIp && draft.ip.trim() !== preflight.suggestedIp && (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => {
                      setDraft((prev) => ({ ...prev, ip: preflight.suggestedIp! }));
                    }}
                  >
                    {t("vpsUseIpBtn")} {preflight.suggestedIp}
                  </button>
                )}
              </div>
              <div className="preflight-meta mono">
                {!preflight.isIp && (
                  <>
                    <span>
                      {t("vpsPreflightSysDns")}:{" "}
                      {(preflight.systemIps ?? []).length > 0
                        ? (preflight.systemIps ?? []).join(", ")
                        : t("vpsPreflightFailed")}
                    </span>
                    <span>
                      {t("vpsPreflightDohDns")}:{" "}
                      {(preflight.dohIps ?? []).length > 0
                        ? `${(preflight.dohIps ?? []).join(", ")} (${preflight.dohProvider || "DoH"})`
                        : t("vpsPreflightFailed")}
                    </span>
                  </>
                )}
                <span>
                  {t("vpsPreflightTcp")} :{preflight.port}:{" "}
                  {preflight.tcpReachable
                    ? `${t("vpsPreflightReachable")} (${preflight.tcpLatencyMs} ms)`
                    : t("vpsPreflightFailed")}
                </span>
              </div>
              {preflight.warning && <span>{preflight.warning}</span>}
            </div>
          )}

          <div className="grid-3">
            <div className="field">
              <label htmlFor="srv-ssh-login">{t("vpsSshLoginLabel")}</label>
              <input
                id="srv-ssh-login"
                className="input mono"
                value={draft.sshLogin}
                onChange={(e) => setDraft({ ...draft, sshLogin: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="srv-ssh-port">{t("vpsSshPortLabel")}</label>
              <input
                id="srv-ssh-port"
                className="input mono"
                value={draft.sshPort}
                onChange={(e) => setDraft({ ...draft, sshPort: e.target.value })}
              />
            </div>
            <div className="field" style={{ justifyContent: "flex-end" }}>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={draft.sshUseKey}
                  onChange={(e) => setDraft({ ...draft, sshUseKey: e.target.checked })}
                />
                <span>{t("vpsSshUseKeyLabel")}</span>
              </label>
            </div>
          </div>

          {draft.sshUseKey ? (
            <div className="grid-2">
              <div className="field">
                <label htmlFor="srv-ssh-key">{t("vpsSshKeyLabel")}</label>
                <textarea
                  id="srv-ssh-key"
                  className="textarea"
                  spellCheck={false}
                  value={draft.sshPrivateKey}
                  onChange={(e) =>
                    setDraft({ ...draft, sshPrivateKey: e.target.value })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="srv-key-pass">{t("vpsSshKeyPassLabel")}</label>
                <input
                  id="srv-key-pass"
                  type="password"
                  className="input mono"
                  value={draft.sshKeyPassphrase}
                  onChange={(e) =>
                    setDraft({ ...draft, sshKeyPassphrase: e.target.value })
                  }
                />
              </div>
            </div>
          ) : (
            <div className="field">
              <label htmlFor="srv-ssh-pass">{t("vpsSshPassLabel")}</label>
              <div className="input-with-toggle">
                <input
                  id="srv-ssh-pass"
                  type={showSshPass ? "text" : "password"}
                  className="input mono"
                  value={draft.sshPassword}
                  onChange={(e) => setDraft({ ...draft, sshPassword: e.target.value })}
                />
                <button
                  type="button"
                  className="btn btn-icon"
                  aria-pressed={showSshPass}
                  aria-label={t("showPassAria")}
                  onClick={() => setShowSshPass(!showSshPass)}
                >
                  {showSshPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                </button>
              </div>
            </div>
          )}

          <div className="grid-2">
            <div className="field">
              <label htmlFor="srv-main-pass">{t("vpsMainPassLabel")}</label>
              <div className="input-with-toggle">
                <input
                  id="srv-main-pass"
                  type={showAdminPass ? "text" : "password"}
                  className="input mono"
                  value={draft.adminPassword}
                  onChange={(e) =>
                    setDraft({ ...draft, adminPassword: e.target.value })
                  }
                />
                <button
                  type="button"
                  className="btn btn-icon"
                  aria-pressed={showAdminPass}
                  aria-label={t("showPassAria")}
                  onClick={() => setShowAdminPass(!showAdminPass)}
                >
                  {showAdminPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                </button>
              </div>
            </div>
            <div className="field">
              <label htmlFor="srv-bot-tok">{t("vpsBotTokLabel")}</label>
              <input
                id="srv-bot-tok"
                className="input mono"
                spellCheck={false}
                value={draft.botToken}
                onChange={(e) => setDraft({ ...draft, botToken: e.target.value })}
              />
            </div>
          </div>

          <div className="grid-3">
            <div className="field">
              <label htmlFor="srv-dtls">{t("vpsDtlsPortLabel")}</label>
              <input
                id="srv-dtls"
                type="number"
                className="input"
                value={draft.dtlsPort}
                onChange={(e) =>
                  setDraft({ ...draft, dtlsPort: Number(e.target.value) || 56000 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="srv-wg">{t("vpsWgPortLabel")}</label>
              <input
                id="srv-wg"
                type="number"
                className="input"
                value={draft.wgPort}
                onChange={(e) =>
                  setDraft({ ...draft, wgPort: Number(e.target.value) || 56001 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="srv-admin-port">{t("vpsAdminPortLabel")}</label>
              <input
                id="srv-admin-port"
                type="number"
                className="input"
                value={draft.adminPort}
                onChange={(e) =>
                  setDraft({ ...draft, adminPort: Number(e.target.value) || 56002 })
                }
              />
            </div>
          </div>

          <div className="grid-3">
            <div className="field">
              <label htmlFor="srv-direct">{t("vpsDirectPortLabel")}</label>
              <input
                id="srv-direct"
                type="number"
                className="input"
                value={draft.directPort}
                onChange={(e) =>
                  setDraft({ ...draft, directPort: Number(e.target.value) || 0 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="srv-raw">{t("vpsRawPortLabel")}</label>
              <input
                id="srv-raw"
                type="number"
                className="input"
                value={draft.rawPort}
                onChange={(e) =>
                  setDraft({ ...draft, rawPort: Number(e.target.value) || 0 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="srv-dns1">{t("vpsDnsLabel")}</label>
              <input
                id="srv-dns1"
                className="input mono"
                value={draft.dns1}
                onChange={(e) => setDraft({ ...draft, dns1: e.target.value })}
              />
              <span className="field-hint">{t("vpsDnsHint")}</span>
            </div>
          </div>

          {draft.knownHostKeyFp && (
            <div className="row-actions" style={{ justifyContent: "space-between" }}>
              <span className="field-hint mono">
                SSH Host Key: {draft.knownHostKeyFp}
              </span>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  await api.servers.ResetHostKeyFingerprint(draft.id);
                  setDraft({ ...draft, knownHostKeyFp: "" });
                  onToast(t("hostKeyResetToast"));
                }}
              >
                {t("vpsResetHostKeyBtn")}
              </button>
            </div>
          )}

          <div className="row-actions" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={() => setEditOpen(false)}>
              {t("cancelBtn")}
            </button>
            <button type="submit" className="btn btn-primary">
              {t("saveBtn")}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* SSH Health Check Modal */}
      <ModalDialog
        open={healthOpen}
        onClose={() => setHealthOpen(false)}
        closeLabel={t("closeBtn")}
        title={`${t("healthModalTitle")} · ${healthServer?.name ?? ""}`}
      >
        {healthLoading ? (
          <p>{t("healthChecking")}</p>
        ) : healthData ? (
          <div className="form-stack">
            {healthData.error && <div className="alert err">{healthData.error}</div>}
            <div className="grid-2">
              <div className="stat-tile">
                <div className="stat-label">{t("healthServiceLabel")}</div>
                <div className="stat-value">
                  {healthData.serviceActive
                    ? t("healthActive")
                    : healthData.serviceStatus || t("healthInactive")}
                </div>
              </div>
              <div className="stat-tile">
                <div className="stat-label">{t("healthArchTunLabel")}</div>
                <div className="stat-value">
                  {healthData.arch || "—"} ·{" "}
                  {healthData.tunInterfaceUp ? "wdtt0 UP" : "wdtt0 DOWN"}
                </div>
              </div>
            </div>
            <div className="field">
              <label htmlFor="health-ports">{t("healthPortsLabel")}</label>
              <input
                id="health-ports"
                className="input mono"
                readOnly
                value={healthData.listeningSummary || t("healthNoData")}
              />
            </div>
            {healthData.adminPin && (
              <div className="field">
                <label htmlFor="health-pin">{t("healthPinLabel")}</label>
                <input
                  id="health-pin"
                  className="input mono"
                  readOnly
                  value={healthData.adminPin}
                />
              </div>
            )}
          </div>
        ) : null}
      </ModalDialog>

      {/* TLS-Pinned Admin API Passwords Panel */}
      <ModalDialog
        open={adminOpen}
        onClose={() => setAdminOpen(false)}
        wide
        closeLabel={t("closeBtn")}
        title={`${t("adminModalTitle")} · ${adminServer?.name ?? ""}`}
      >
        <div className="form-stack">
          {adminErr && <div className="alert err">{adminErr}</div>}

          <form className="card" style={{ padding: 12 }} onSubmit={handleCreatePassword}>
            <div className="card-title">
              <span>{t("adminCreateTitle")}</span>
              <button
                type="button"
                className="btn btn-icon"
                title={t("adminRefreshTooltip")}
                disabled={adminLoading || !adminServer}
                onClick={() => adminServer && void loadAdminPasswords(adminServer)}
              >
                <IconRefresh size={15} />
              </button>
            </div>
            <div className="grid-3">
              <div className="field">
                <label htmlFor="adm-lbl">{t("adminLabelField")}</label>
                <input
                  id="adm-lbl"
                  className="input"
                  placeholder={t("adminLabelPlaceholder")}
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="adm-days">{t("adminDaysField")}</label>
                <input
                  id="adm-days"
                  type="number"
                  min={1}
                  max={365}
                  className="input"
                  value={newDays}
                  onChange={(e) => setNewDays(Number(e.target.value) || 30)}
                />
              </div>
              <div className="field">
                <label htmlFor="adm-dev">{t("adminMaxDevField")}</label>
                <input
                  id="adm-dev"
                  type="number"
                  min={1}
                  max={50}
                  className="input"
                  value={newMaxDev}
                  onChange={(e) => setNewMaxDev(Number(e.target.value) || 1)}
                />
              </div>
            </div>
            <div className="grid-2" style={{ marginTop: 10 }}>
              <div className="field">
                <label htmlFor="adm-hash">{t("adminHashField")}</label>
                <input
                  id="adm-hash"
                  className="input mono"
                  spellCheck={false}
                  value={newHash}
                  onChange={(e) => setNewHash(e.target.value)}
                />
              </div>
              <div className="field" style={{ justifyContent: "flex-end" }}>
                <button type="submit" className="btn btn-primary" disabled={adminLoading}>
                  <IconUserPlus size={15} /> {t("adminCreateBtn")}
                </button>
              </div>
            </div>
          </form>

          {adminLoading && passwords.length === 0 ? (
            <p>{t("adminLoading")}</p>
          ) : (
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t("colUser")}</th>
                    <th>{t("colDevices")}</th>
                    <th>{t("colTraffic")}</th>
                    <th>{t("colExpires")}</th>
                    <th>{t("colActions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {passwords.map((rec) => (
                    <tr key={rec.password}>
                      <th>
                        <div style={{ fontWeight: 600 }}>
                          {rec.label || t("accessDefaultLabel")}{" "}
                          <span className={`badge ${rec.isDeactivated ? "err" : "ok"}`}>
                            {rec.isDeactivated ? t("badgeDisabled") : t("badgeActive")}
                          </span>
                        </div>
                        <div className="field-hint mono">{rec.password}</div>
                      </th>
                      <td data-label={t("colDevices")}>
                        {(rec.deviceIds ?? []).length} / {rec.maxDevices}{" "}
                        <span className="field-hint">
                          ({t("onlineCountPrefix")} {rec.activeDevices})
                        </span>
                      </td>
                      <td data-label={t("colTraffic")}>
                        ↓ {formatBytes(rec.downBytes, lang)} · ↑ {formatBytes(rec.upBytes, lang)}
                      </td>
                      <td data-label={t("colExpires")}>
                        {formatTimestamp(rec.expiresAt, lang)}
                      </td>
                      <td data-label={t("colActions")}>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("addLocalProfileTooltip")}
                            onClick={async () => {
                              if (!adminServer) return;
                              await api.servers.ImportAdminPasswordAsProfile(
                                adminServer.id,
                                rec,
                              );
                              onToast(
                                `${t("addedProfileToast")}: ${rec.label || rec.password}`,
                              );
                            }}
                          >
                            <IconCheck size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title={t("shareQrTooltip")}
                            onClick={async () => {
                              if (!adminServer) return;
                              const res = await api.servers.AdminBuildShareLinks(
                                adminServer.id,
                                rec,
                              );
                              setShareTitle(
                                `${t("accessDefaultLabel")} · ${rec.label || rec.password}`,
                              );
                              setShareLinks(res);
                            }}
                          >
                            <IconQrcode size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn"
                            onClick={async () => {
                              if (!adminServer) return;
                              if (rec.isDeactivated) {
                                await api.servers.AdminActivatePassword(
                                  adminServer.id,
                                  rec.password,
                                );
                              } else {
                                await api.servers.AdminDeactivatePassword(
                                  adminServer.id,
                                  rec.password,
                                );
                              }
                              await loadAdminPasswords(adminServer);
                            }}
                          >
                            {rec.isDeactivated
                              ? t("enableShortBtn")
                              : t("disableShortBtn")}
                          </button>
                          {(rec.deviceIds ?? []).length > 0 && (
                            <button
                              type="button"
                              className="btn"
                              title={t("unbindAllTooltip")}
                              onClick={async () => {
                                if (!adminServer) return;
                                await api.servers.AdminUnbindDevice(
                                  adminServer.id,
                                  rec.password,
                                  "",
                                );
                                await loadAdminPasswords(adminServer);
                              }}
                            >
                              {t("unbindAllDevicesBtn")}
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-icon btn-danger"
                            title={t("deletePassTooltip")}
                            onClick={async () => {
                              if (!adminServer) return;
                              await api.servers.AdminDeletePassword(
                                adminServer.id,
                                rec.password,
                              );
                              await loadAdminPasswords(adminServer);
                            }}
                          >
                            <IconTrash size={15} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </ModalDialog>

      <QrPreviewModal
        open={Boolean(shareLinks)}
        onClose={() => setShareLinks(null)}
        title={shareTitle}
        links={shareLinks}
        lang={lang}
      />
    </div>
  );
}
