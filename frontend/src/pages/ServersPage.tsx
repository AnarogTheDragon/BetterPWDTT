import { useEffect, useState } from "react";
import {
  IconCheck,
  IconCloudUpload,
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
} from "@tabler/icons-react";
import {
  AdminPasswordRecord,
  api,
  DeployProgressEvent,
  ManagedServer,
  onEvent,
  ServerSSHStatus,
  ShareLinksResult,
} from "../lib/api";
import { formatBytes, formatTimestamp } from "../lib/format";
import { Lang, useT } from "../lib/i18n";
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
  directPort: 56003,
  rawPort: 56004,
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
    setEditOpen(true);
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.servers.SaveServer(draft);
      setEditOpen(false);
      await onRefresh();
      onToast("Сервер сохранён");
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeployOne = async (srv: ManagedServer) => {
    setDeployLogs([]);
    setDeployState({
      serverId: srv.id,
      progress: 0.01,
      step: "Подготовка деплоя...",
      status: "running",
    });
    try {
      await api.servers.DeployServer(srv.id);
      onToast(`Деплой на ${srv.name} завершён`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleMultiDeploy = async () => {
    if (selectedIds.length === 0) return;
    setDeployLogs([]);
    try {
      await api.servers.DeployMultipleServers(selectedIds);
      onToast("Мульти-деплой завершён");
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
      onToast(`WDTT удалён с ${srv.name}`);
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
      onToast("Пароль доступа создан");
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
          <p className="page-subtitle">
            SSH/SFTP установка qWDTT wdtt-server на VPS и защищённая TLS-pinned админ-панель
          </p>
        </div>
        <div className="row-actions">
          {selectedIds.length > 0 && (
            <button
              type="button"
              className="btn"
              disabled={deployState?.status === "running"}
              onClick={handleMultiDeploy}
            >
              <IconCloudUpload size={16} /> Деплой на выбранные ({selectedIds.length})
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={() => openServerModal()}>
            <IconPlus size={16} /> Добавить VPS
          </button>
        </div>
      </div>

      {deployState && (
        <div className="card">
          <div className="card-title">
            <span>
              Деплой ·{" "}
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
              {deployState.status === "running" && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => api.servers.CancelDeploy()}
                >
                  Отменить
                </button>
              )}
            </div>
          </div>
          <div className="progress-track" aria-label="Прогресс деплоя">
            <div
              className="progress-fill"
              style={{ inlineSize: `${Math.round(Math.min(1, Math.max(0, deployState.progress)) * 100)}%` }}
            />
          </div>
          {deployState.error && (
            <div className="alert err" style={{ marginTop: 10, marginBottom: 0 }}>
              {deployState.error}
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
          <p style={{ margin: 0, color: "var(--text-muted)" }}>
            Добавьте свой VPS для автоматической установки qWDTT сервера (Ubuntu, Debian, CentOS, AlmaLinux, Rocky, Fedora; amd64 / arm64) или управления существующим.
          </p>
        ) : (
          <div className="table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ inlineSize: 34 }}></th>
                  <th>Сервер</th>
                  <th>SSH / Порты</th>
                  <th>Админ API / Pin</th>
                  <th>Статус</th>
                  <th>Действия</th>
                </tr>
              </thead>
              <tbody>
                {servers.map((srv) => (
                  <tr key={srv.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Выбрать ${srv.name}`}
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
                    <td data-label="SSH / Порты" className="mono">
                      {srv.sshLogin}@{srv.ip}:{srv.sshPort} · DTLS {srv.dtlsPort} / WG{" "}
                      {srv.wgPort}
                    </td>
                    <td data-label="Админ API">
                      <span className={`badge ${srv.adminCertPin ? "ok" : ""}`}>
                        <IconShieldCheck size={13} />
                        {srv.adminCertPin ? `TLS Pinned :${srv.adminPort}` : "Не настроен"}
                      </span>
                    </td>
                    <td data-label="Статус">
                      <span
                        className={`badge ${
                          srv.lastDeployStatus === "active"
                            ? "ok"
                            : srv.lastDeployStatus?.startsWith("error")
                              ? "err"
                              : ""
                        }`}
                      >
                        {srv.lastDeployStatus || "не проверен"}
                      </span>
                    </td>
                    <td data-label="Действия">
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={deployState?.status === "running"}
                          onClick={() => handleDeployOne(srv)}
                        >
                          <IconCloudUpload size={15} /> Деплой
                        </button>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => openAdminModal(srv)}
                        >
                          <IconKey size={15} /> Админ-панель
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon"
                          title="Проверить по SSH"
                          onClick={() => handleCheckSSH(srv)}
                        >
                          <IconServerCog size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon"
                          title="Редактировать"
                          onClick={() => openServerModal(srv)}
                        >
                          <IconEdit size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon btn-danger"
                          title="Удалить WDTT с VPS"
                          onClick={() => handleUninstall(srv)}
                        >
                          <IconRefresh size={15} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon btn-danger"
                          title="Удалить из списка"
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
        title={draft.id ? `Настройки VPS · ${draft.name}` : "Новый VPS сервер"}
      >
        <form className="form-stack" onSubmit={handleSaveServer}>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="srv-name">Название</label>
              <input
                id="srv-name"
                className="input"
                placeholder="Amsterdam VPS"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="srv-ip">IP адрес или домен VPS</label>
              <input
                id="srv-ip"
                className="input mono"
                required
                spellCheck={false}
                placeholder="203.0.113.10"
                value={draft.ip}
                onChange={(e) => setDraft({ ...draft, ip: e.target.value })}
              />
            </div>
          </div>

          <div className="grid-3">
            <div className="field">
              <label htmlFor="srv-ssh-login">SSH логин</label>
              <input
                id="srv-ssh-login"
                className="input mono"
                value={draft.sshLogin}
                onChange={(e) => setDraft({ ...draft, sshLogin: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="srv-ssh-port">SSH порт</label>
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
                <span>Использовать SSH ключ</span>
              </label>
            </div>
          </div>

          {draft.sshUseKey ? (
            <div className="grid-2">
              <div className="field">
                <label htmlFor="srv-ssh-key">Приватный SSH ключ (OpenSSH/PEM)</label>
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
                <label htmlFor="srv-key-pass">Passphrase ключа / sudo пароль</label>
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
              <label htmlFor="srv-ssh-pass">SSH пароль (и для sudo при не-root логине)</label>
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
                  onClick={() => setShowSshPass(!showSshPass)}
                >
                  {showSshPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                </button>
              </div>
            </div>
          )}

          <div className="grid-2">
            <div className="field">
              <label htmlFor="srv-main-pass">Главный пароль туннеля (оставьте пустым для авто)</label>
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
                  onClick={() => setShowAdminPass(!showAdminPass)}
                >
                  {showAdminPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                </button>
              </div>
            </div>
            <div className="field">
              <label htmlFor="srv-bot-tok">Telegram Bot Token (необязательно)</label>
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
              <label htmlFor="srv-dtls">DTLS порт</label>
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
              <label htmlFor="srv-wg">WireGuard порт</label>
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
              <label htmlFor="srv-admin-port">Admin HTTPS порт</label>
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
              <label htmlFor="srv-direct">Direct No-DTLS порт (0 = авто)</label>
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
              <label htmlFor="srv-raw">Raw-IP порт (0 = авто)</label>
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
              <label htmlFor="srv-dns1">DNS на VPS</label>
              <input
                id="srv-dns1"
                className="input mono"
                value={draft.dns1}
                onChange={(e) => setDraft({ ...draft, dns1: e.target.value })}
              />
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
                  onToast("Отпечаток SSH хоста сброшен");
                }}
              >
                Сбросить отпечаток SSH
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
        title={`Состояние VPS · ${healthServer?.name ?? ""}`}
      >
        {healthLoading ? (
          <p>Проверка по SSH...</p>
        ) : healthData ? (
          <div className="form-stack">
            {healthData.error && <div className="alert err">{healthData.error}</div>}
            <div className="grid-2">
              <div className="stat-tile">
                <div className="stat-label">Сервис wdtt</div>
                <div className="stat-value">
                  {healthData.serviceActive ? "АКТИВЕН" : healthData.serviceStatus || "НЕ АКТИВЕН"}
                </div>
              </div>
              <div className="stat-tile">
                <div className="stat-label">Архитектура / TUN</div>
                <div className="stat-value">
                  {healthData.arch || "—"} · {healthData.tunInterfaceUp ? "wdtt0 UP" : "wdtt0 DOWN"}
                </div>
              </div>
            </div>
            <div className="field">
              <label>Слушающие порты wdtt-server</label>
              <input
                className="input mono"
                readOnly
                value={healthData.listeningSummary || "нет данных"}
              />
            </div>
            {healthData.adminPin && (
              <div className="field">
                <label>TLS-пин админ-панели</label>
                <input className="input mono" readOnly value={healthData.adminPin} />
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
        title={`Админ-панель VPS · ${adminServer?.name ?? ""}`}
      >
        <div className="form-stack">
          {adminErr && <div className="alert err">{adminErr}</div>}

          <form className="card" style={{ padding: 12 }} onSubmit={handleCreatePassword}>
            <div className="card-title">
              <span>Выдать новый пароль доступа</span>
              <button
                type="button"
                className="btn btn-icon"
                title="Обновить список"
                disabled={adminLoading || !adminServer}
                onClick={() => adminServer && void loadAdminPasswords(adminServer)}
              >
                <IconRefresh size={15} />
              </button>
            </div>
            <div className="grid-3">
              <div className="field">
                <label htmlFor="adm-lbl">Метка / Имя</label>
                <input
                  id="adm-lbl"
                  className="input"
                  placeholder="Иван / Телефон"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="adm-days">Срок (дней)</label>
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
                <label htmlFor="adm-dev">Макс. устройств</label>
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
                <label htmlFor="adm-hash">VK хеши для клиента (опционально)</label>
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
                  <IconUserPlus size={15} /> Создать пароль
                </button>
              </div>
            </div>
          </form>

          {adminLoading && passwords.length === 0 ? (
            <p>Загрузка доступов...</p>
          ) : (
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Пользователь</th>
                    <th>Устройства</th>
                    <th>Трафик</th>
                    <th>Истекает</th>
                    <th>Действия</th>
                  </tr>
                </thead>
                <tbody>
                  {passwords.map((rec) => (
                    <tr key={rec.password}>
                      <th>
                        <div style={{ fontWeight: 600 }}>
                          {rec.label || "Доступ"}{" "}
                          <span className={`badge ${rec.isDeactivated ? "err" : "ok"}`}>
                            {rec.isDeactivated ? "Отключён" : "Активен"}
                          </span>
                        </div>
                        <div className="field-hint mono">{rec.password}</div>
                      </th>
                      <td data-label="Устройства">
                        {(rec.deviceIds ?? []).length} / {rec.maxDevices}{" "}
                        <span className="field-hint">(онлайн: {rec.activeDevices})</span>
                      </td>
                      <td data-label="Трафик">
                        ↓ {formatBytes(rec.downBytes)} · ↑ {formatBytes(rec.upBytes)}
                      </td>
                      <td data-label="Истекает">{formatTimestamp(rec.expiresAt)}</td>
                      <td data-label="Действия">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-icon"
                            title="Добавить как локальный профиль"
                            onClick={async () => {
                              if (!adminServer) return;
                              await api.servers.ImportAdminPasswordAsProfile(adminServer.id, rec);
                              onToast(`Добавлен профиль: ${rec.label || rec.password}`);
                            }}
                          >
                            <IconCheck size={15} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-icon"
                            title="Ссылки / QR"
                            onClick={async () => {
                              if (!adminServer) return;
                              const res = await api.servers.AdminBuildShareLinks(adminServer.id, rec);
                              setShareTitle(`Доступ · ${rec.label || rec.password}`);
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
                                await api.servers.AdminActivatePassword(adminServer.id, rec.password);
                              } else {
                                await api.servers.AdminDeactivatePassword(adminServer.id, rec.password);
                              }
                              await loadAdminPasswords(adminServer);
                            }}
                          >
                            {rec.isDeactivated ? "Вкл." : "Выкл."}
                          </button>
                          {(rec.deviceIds ?? []).length > 0 && (
                            <button
                              type="button"
                              className="btn"
                              title="Открепить все устройства"
                              onClick={async () => {
                                if (!adminServer) return;
                                await api.servers.AdminUnbindDevice(adminServer.id, rec.password, "");
                                await loadAdminPasswords(adminServer);
                              }}
                            >
                              Сброс устр.
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-icon btn-danger"
                            title="Удалить пароль"
                            onClick={async () => {
                              if (!adminServer) return;
                              await api.servers.AdminDeletePassword(adminServer.id, rec.password);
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
      />
    </div>
  );
}
