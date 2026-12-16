import { useState } from "react";
import {
  IconCheck,
  IconFolderOpen,
  IconLink,
  IconLogin,
  IconLogout,
  IconRefresh,
  IconShieldCheck,
} from "@tabler/icons-react";
import {
  api,
  AppInfo,
  Settings,
  UpdateCheckResult,
  VKAuthState,
} from "../lib/api";
import { Lang, useT } from "../lib/i18n";

interface SettingsPageProps {
  lang: Lang;
  settings: Settings;
  appInfo: AppInfo | null;
  vkAuth: VKAuthState;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onRefreshAppInfo: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function SettingsPage({
  lang,
  settings,
  appInfo,
  vkAuth,
  onUpdateSettings,
  onRefreshAppInfo,
  onToast,
}: SettingsPageProps) {
  const t = useT(lang);
  const [draft, setDraft] = useState<Settings>(settings);
  const [saving, setSaving] = useState(false);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onUpdateSettings(draft);
      await onRefreshAppInfo();
      onToast("Настройки сохранены");
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    try {
      const res = await api.settings.CheckForUpdates();
      setUpdateResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  return (
    <form onSubmit={handleSave}>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navSettings")}</h1>
          <p className="page-subtitle">
            Параметры протокола qWDTT, VK авторизации, Windows интеграции и обновлений
          </p>
        </div>
        <div className="row-actions">
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <IconCheck size={16} />
            {saving ? "Сохранение..." : t("saveBtn")}
          </button>
        </div>
      </div>

      {/* Appearance & Language */}
      <div className="card form-stack">
        <div className="card-title">Интерфейс</div>
        <div className="grid-2">
          <div className="field">
            <label htmlFor="set-theme">Тема оформления</label>
            <select
              id="set-theme"
              className="select"
              value={draft.theme}
              onChange={(e) => setDraft({ ...draft, theme: e.target.value })}
            >
              <option value="dark">Тёмная</option>
              <option value="light">Светлая</option>
              <option value="system">Системная</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="set-lang">Язык</label>
            <select
              id="set-lang"
              className="select"
              value={draft.language}
              onChange={(e) => setDraft({ ...draft, language: e.target.value })}
            >
              <option value="ru">Русский</option>
              <option value="en">English</option>
            </select>
          </div>
        </div>
      </div>

      {/* VK Auth & Captcha */}
      <div className="card form-stack">
        <div className="card-title">
          <span>VK Авторизация и Капча</span>
          <span className={`badge ${vkAuth.loggedIn ? "ok" : ""}`}>
            {vkAuth.loggedIn ? t("vkSignedIn") : "Не авторизован"}
          </span>
        </div>

        <div className="grid-3">
          <div className="field">
            <label htmlFor="set-vk-auth">Режим входа VK</label>
            <select
              id="set-vk-auth"
              className="select"
              value={draft.vkAuthMode}
              onChange={(e) => setDraft({ ...draft, vkAuthMode: e.target.value })}
            >
              <option value="teams">VK Teams (по умолчанию)</option>
              <option value="anonymous">VK Ссылки (Анонимный)</option>
              <option value="account">VK Аккаунт (WebView)</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="set-anon-path">Анонимный маршрут</label>
            <select
              id="set-anon-path"
              className="select"
              value={draft.vkAnonPath}
              onChange={(e) => setDraft({ ...draft, vkAnonPath: e.target.value })}
            >
              <option value="vkcalls">vkcalls</option>
              <option value="legacy">legacy</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="set-cap-mode">Решатель капчи</label>
            <select
              id="set-cap-mode"
              className="select"
              value={draft.captchaMode}
              onChange={(e) => setDraft({ ...draft, captchaMode: e.target.value })}
            >
              <option value="auto">Auto (Go v2 → WebView)</option>
              <option value="rjs">RJS (только Go v2 + fallback)</option>
              <option value="wv">WV (сразу WebView)</option>
            </select>
          </div>
        </div>

        <div className="row-actions">
          <button
            type="button"
            className="btn"
            onClick={() => api.auth.OpenVKLogin()}
          >
            <IconLogin size={16} /> {t("vkSignIn")}
          </button>
          <button
            type="button"
            className="btn btn-danger"
            onClick={async () => {
              await api.auth.ClearVKSessionData();
              onToast("Сессия VK очищена");
            }}
          >
            <IconLogout size={16} /> {t("vkClearSession")}
          </button>
        </div>
      </div>

      {/* Protocol & Transport */}
      <div className="card form-stack">
        <div className="card-title">Транспорт и DNS</div>
        <div className="grid-3">
          <div className="field">
            <label htmlFor="set-obfs">RTP Обфускация</label>
            <select
              id="set-obfs"
              className="select"
              value={draft.obfsMode}
              onChange={(e) => setDraft({ ...draft, obfsMode: e.target.value })}
            >
              <option value="audio">Audio (Opus RTP)</option>
              <option value="video">Video (VP8 RTP)</option>
              <option value="unified">Unified</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="set-godns">Go DNS / DoH резолвер</label>
            <input
              id="set-godns"
              className="input mono"
              list="settings-dns-presets"
              value={draft.goDns}
              onChange={(e) => setDraft({ ...draft, goDns: e.target.value })}
            />
            <datalist id="settings-dns-presets">
              <option value="yandex" />
              <option value="cloudflare" />
              <option value="google" />
              <option value="adguard" />
              <option value="quad9" />
              <option value="system" />
            </datalist>
          </div>
          <div className="field">
            <label htmlFor="set-workers">Минимум потоков (0/1 = из профиля)</label>
            <input
              id="set-workers"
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
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor="set-turn-hosts">Кастомные TURN хосты (опционально)</label>
            <input
              id="set-turn-hosts"
              className="input mono"
              placeholder="через запятую или пробел"
              value={draft.turnHosts}
              onChange={(e) => setDraft({ ...draft, turnHosts: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="set-custom-dns">DNS на адаптере Wintun (опционально)</label>
            <input
              id="set-custom-dns"
              className="input mono"
              placeholder="напр. 1.1.1.1, 1.0.0.1"
              value={draft.customDns}
              onChange={(e) => setDraft({ ...draft, customDns: e.target.value })}
            />
          </div>
        </div>

        <div className="row-actions">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.diagAuto}
              onChange={(e) => setDraft({ ...draft, diagAuto: e.target.checked })}
            />
            <span>Автодиагностика при сбоях канала</span>
          </label>
        </div>
      </div>

      {/* SOCKS5 Proxy */}
      <div className="card form-stack">
        <div className="card-title">Режим SOCKS5</div>
        <div className="grid-3">
          <div className="field">
            <label htmlFor="set-socks-addr">Локальный адрес SOCKS5</label>
            <input
              id="set-socks-addr"
              className="input mono"
              value={draft.socksAddr}
              onChange={(e) => setDraft({ ...draft, socksAddr: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="set-socks-user">Логин SOCKS5 (если нужна авто.)</label>
            <input
              id="set-socks-user"
              className="input"
              value={draft.socksUser}
              onChange={(e) => setDraft({ ...draft, socksUser: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="set-socks-pass">Пароль SOCKS5</label>
            <input
              id="set-socks-pass"
              type="password"
              className="input"
              value={draft.socksPass}
              onChange={(e) => setDraft({ ...draft, socksPass: e.target.value })}
            />
          </div>
        </div>
        <div className="row-actions">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.socksAuth}
              onChange={(e) => setDraft({ ...draft, socksAuth: e.target.checked })}
            />
            <span>Требовать логин/пароль для SOCKS5</span>
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.setSystemProxy}
              onChange={(e) =>
                setDraft({ ...draft, setSystemProxy: e.target.checked })
              }
            />
            <span>Назначать системный прокси Windows в режиме SOCKS5</span>
          </label>
        </div>
      </div>

      {/* Windows OS Integration */}
      <div className="card form-stack">
        <div className="card-title">
          <span>Интеграция с Windows</span>
          <span className={`badge ${appInfo?.isAdmin ? "ok" : "warn"}`}>
            <IconShieldCheck size={13} />
            {appInfo?.isAdmin ? "Администратор" : "Ограниченные права"}
          </span>
        </div>

        <div className="row-actions">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.autoStart}
              onChange={(e) => setDraft({ ...draft, autoStart: e.target.checked })}
            />
            <span>Автозапуск без UAC (Task Scheduler)</span>
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.minimizeToTray}
              onChange={(e) =>
                setDraft({ ...draft, minimizeToTray: e.target.checked })
              }
            />
            <span>Сворачивать в трей при закрытии</span>
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.startMinimized}
              onChange={(e) =>
                setDraft({ ...draft, startMinimized: e.target.checked })
              }
            />
            <span>Запуск свёрнутым в трей</span>
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.autoConnect}
              onChange={(e) => setDraft({ ...draft, autoConnect: e.target.checked })}
            />
            <span>Автоподключение при старте</span>
          </label>
        </div>

        <div className="row-actions">
          <button
            type="button"
            className="btn"
            onClick={async () => {
              try {
                await api.settings.RegisterURIHandlers();
                await onRefreshAppInfo();
                onToast("Обработчики qwdtt:// и wdtt:// зарегистрированы в Windows");
              } catch (err) {
                onToast(err instanceof Error ? err.message : String(err));
              }
            }}
          >
            <IconLink size={16} />
            Зарегистрировать qwdtt:// и wdtt://
            {appInfo?.uriRegistered ? " (активно)" : ""}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => api.settings.OpenConfigFolder()}
          >
            <IconFolderOpen size={16} /> Открыть папку конфигов (%APPDATA%\BetterPWDTT)
          </button>
        </div>

        {appInfo && (
          <div className="field-hint mono">
            Версия: {appInfo.version} · Device ID: {appInfo.deviceId} · Папка:{" "}
            {appInfo.configDir}
          </div>
        )}
      </div>

      {/* GitHub Update Checker (Disabled by default) */}
      <div className="card form-stack">
        <div className="card-title">
          <span>Обновления GitHub</span>
          <span className="badge">
            {draft.updateCheckEnabled && draft.updateRepo
              ? "Включено"
              : "Отключено по умолчанию"}
          </span>
        </div>

        <div className="grid-2">
          <div className="field" style={{ justifyContent: "center" }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.updateCheckEnabled}
                onChange={(e) =>
                  setDraft({ ...draft, updateCheckEnabled: e.target.checked })
                }
              />
              <span>Включить проверку релизов на GitHub</span>
            </label>
            <span className="field-hint">
              По умолчанию отключено; пока репозиторий пуст, проверка возвращает отсутствие соединения.
            </span>
          </div>

          <div className="field">
            <label htmlFor="set-gh-repo">Репозиторий GitHub (owner/repo)</label>
            <div className="input-with-toggle">
              <input
                id="set-gh-repo"
                className="input mono"
                placeholder="не задано"
                value={draft.updateRepo}
                onChange={(e) => setDraft({ ...draft, updateRepo: e.target.value })}
              />
              <button
                type="button"
                className="btn"
                disabled={checkingUpdate}
                onClick={handleCheckUpdates}
              >
                <IconRefresh size={16} />
                {checkingUpdate ? "..." : "Проверить"}
              </button>
            </div>
          </div>
        </div>

        {updateResult && (
          <div className={`alert ${updateResult.error ? "warn" : updateResult.available ? "ok" : ""}`}>
            <div>
              {updateResult.error
                ? `${t("updateNoConn")} (${updateResult.error})`
                : updateResult.available
                  ? `Доступна новая версия ${updateResult.latestVersion}: ${updateResult.releaseUrl}`
                  : `Установлена актуальная версия (${updateResult.currentVersion})`}
            </div>
          </div>
        )}
      </div>
    </form>
  );
}
