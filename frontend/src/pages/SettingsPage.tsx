import { useCallback, useEffect, useRef, useState } from "react";
import {
  IconAlertCircle,
  IconCheck,
  IconExternalLink,
  IconFolderOpen,
  IconInfoCircle,
  IconLink,
  IconLock,
  IconLogin,
  IconLogout,
  IconRefresh,
  IconRestore,
  IconShieldCheck,
  IconWorldSearch,
} from "@tabler/icons-react";
import {
  api,
  AppInfo,
  DNSProbeResult,
  Settings,
  TunnelStatus,
  UpdateCheckResult,
  VKAuthState,
} from "../lib/api";
import {
  DNS_PROVIDER_OPTIONS,
  DnsProviderMode,
  formatDnsProviderOption,
  getDnsProviderOption,
  IPV4_RE,
  isValidGoDnsStr,
  isValidHostPortStr,
  joinGoDnsValue,
  splitGoDnsValue,
} from "../lib/dnsPresets";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";

interface SettingsPageProps {
  lang: Lang;
  settings: Settings;
  tunnel: TunnelStatus;
  appInfo: AppInfo | null;
  vkAuth: VKAuthState;
  updateResult: UpdateCheckResult | null;
  onUpdateResult: (res: UpdateCheckResult | null) => void;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onResetSettings: () => Promise<void>;
  onRefreshAppInfo: () => Promise<void>;
  onToast: (msg: string) => void;
}

type FieldErrors = Partial<
  Record<
    | "workers"
    | "accountPerHash"
    | "defaultDirectPort"
    | "defaultRawPort"
    | "socksAddr"
    | "socksAuth"
    | "goDns"
    | "customDns"
    | "turnPort",
    string
  >
>;

const OFFICIAL_GITHUB_REPO = "AnarogTheDragon/BetterPWDTT";

export function SettingsPage({
  lang,
  settings,
  tunnel,
  appInfo,
  vkAuth,
  updateResult,
  onUpdateResult,
  onUpdateSettings,
  onResetSettings,
  onRefreshAppInfo,
  onToast,
}: SettingsPageProps) {
  const t = useT(lang);
  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";
  const [draft, setDraft] = useState<Settings>(settings);
  const [fallbackDnsText, setFallbackDnsText] = useState(() =>
    (settings.dnsFallback ?? []).join(", "),
  );
  const [errors, setErrors] = useState<FieldErrors>({});
  const [saving, setSaving] = useState(false);
  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [dnsProbeResult, setDnsProbeResult] = useState<DNSProbeResult | null>(null);
  const [probingDns, setProbingDns] = useState(false);
  const [verifyingVk, setVerifyingVk] = useState(false);

  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSaveRef = useRef<{ candidate: Settings; refreshAppInfo: boolean } | null>(null);
  const lastCommittedJsonRef = useRef<string>(JSON.stringify(settings));
  const draftRef = useRef<Settings>(settings);
  const fallbackTextRef = useRef<string>((settings.dnsFallback ?? []).join(", "));
  draftRef.current = draft;
  fallbackTextRef.current = fallbackDnsText;

  const parseFallbackList = (raw: string): string[] =>
    raw
      .split(/[,\s;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  useEffect(() => {
    const incomingJson = JSON.stringify(settings);
    if (incomingJson !== lastCommittedJsonRef.current && debounceRef.current === null) {
      lastCommittedJsonRef.current = incomingJson;
      setDraft(settings);
      setFallbackDnsText((settings.dnsFallback ?? []).join(", "));
      setErrors({});
    }
  }, [settings]);

  const validateAll = useCallback(
    (candidate: Settings): FieldErrors => {
      const errs: FieldErrors = {};
      if (!Number.isInteger(candidate.workers) || candidate.workers < 1 || candidate.workers > 64) {
        errs.workers = t("errWorkersRange");
      }
      if (
        !Number.isInteger(candidate.accountPerHash) ||
        candidate.accountPerHash < 1 ||
        candidate.accountPerHash > 16
      ) {
        errs.accountPerHash = t("errAccountPerHashRange");
      }
      if (
        !Number.isInteger(candidate.defaultDirectPort) ||
        candidate.defaultDirectPort < 1 ||
        candidate.defaultDirectPort > 65535
      ) {
        errs.defaultDirectPort = t("errDirectPortRange");
      }
      if (
        !Number.isInteger(candidate.defaultRawPort) ||
        candidate.defaultRawPort < 1 ||
        candidate.defaultRawPort > 65535
      ) {
        errs.defaultRawPort = t("errRawPortRange");
      } else if (candidate.defaultRawPort === candidate.defaultDirectPort) {
        errs.defaultRawPort = t("errPortsSame");
      }
      if (!isValidHostPortStr(candidate.socksAddr)) {
        errs.socksAddr = t("errSocksAddr");
      }
      if (
        candidate.socksAuth &&
        (!candidate.socksUser.trim() || !candidate.socksPass.trim())
      ) {
        errs.socksAuth = t("errSocksCreds");
      }
      if (!isValidGoDnsStr(candidate.goDns)) {
        errs.goDns = t("errGoDns");
      }
      if (candidate.customDns.trim()) {
        const tokens = candidate.customDns
          .split(/[,\s;]+/)
          .map((x) => x.trim())
          .filter(Boolean);
        if (tokens.some((tok) => !IPV4_RE.test(tok))) {
          errs.customDns = t("errCustomDns");
        }
      }
      if (candidate.turnPort.trim()) {
        const tp = Number(candidate.turnPort.trim());
        if (!Number.isInteger(tp) || tp < 1 || tp > 65535) {
          errs.turnPort = t("errTurnPort");
        }
      }
      return errs;
    },
    [t],
  );

  const commitCandidate = useCallback(
    async (candidate: Settings, refreshAppInfo = false) => {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
      }
      pendingSaveRef.current = null;

      const validationErrs = validateAll(candidate);
      setErrors(validationErrs);
      if (Object.keys(validationErrs).length > 0) {
        setSaveStatus("error");
        return;
      }

      lastCommittedJsonRef.current = JSON.stringify(candidate);
      setSaving(true);
      setSaveStatus("saving");
      try {
        await onUpdateSettings(candidate);
        if (refreshAppInfo) {
          await onRefreshAppInfo();
        }
        setSaveStatus("saved");
      } catch (err) {
        lastCommittedJsonRef.current = "";
        setSaveStatus("error");
        onToast(err instanceof Error ? err.message : String(err));
      } finally {
        setSaving(false);
      }
    },
    [onRefreshAppInfo, onToast, onUpdateSettings, validateAll],
  );

  const commitRef = useRef(commitCandidate);
  commitRef.current = commitCandidate;

  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
        if (pendingSaveRef.current) {
          const { candidate, refreshAppInfo } = pendingSaveRef.current;
          pendingSaveRef.current = null;
          void commitRef.current(candidate, refreshAppInfo);
        }
      }
    };
  }, []);

  const applyImmediate = (nextDraft: Settings, opts?: { refreshAppInfo?: boolean }) => {
    setDraft(nextDraft);
    const candidate: Settings = {
      ...nextDraft,
      dnsFallback: parseFallbackList(fallbackTextRef.current),
    };
    void commitCandidate(candidate, opts?.refreshAppInfo ?? false);
  };

  const applyTextChange = (
    nextDraft: Settings,
    nextFallbackText = fallbackTextRef.current,
    clearKey?: keyof FieldErrors,
  ) => {
    setDraft(nextDraft);
    if (nextFallbackText !== fallbackTextRef.current) {
      setFallbackDnsText(nextFallbackText);
    }
    const candidate: Settings = {
      ...nextDraft,
      dnsFallback: parseFallbackList(nextFallbackText),
    };
    const allErrs = validateAll(candidate);
    if (clearKey && !allErrs[clearKey] && errors[clearKey]) {
      setErrors((prev) => ({ ...prev, [clearKey]: undefined }));
    }
    if (Object.keys(allErrs).length > 0) {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
      }
      pendingSaveRef.current = null;
      if (clearKey && allErrs[clearKey]) {
        setErrors((prev) => ({ ...prev, [clearKey]: allErrs[clearKey] }));
      }
      setSaveStatus("error");
      return;
    }
    setErrors({});
    pendingSaveRef.current = { candidate, refreshAppInfo: false };
    if (debounceRef.current !== null) {
      clearTimeout(debounceRef.current);
    }
    debounceRef.current = setTimeout(() => {
      debounceRef.current = null;
      const pending = pendingSaveRef.current;
      pendingSaveRef.current = null;
      if (pending) {
        void commitCandidate(pending.candidate, pending.refreshAppInfo);
      }
    }, 260);
  };

  const flushOnBlur = (...keys: Array<keyof FieldErrors>) => {
    const candidate: Settings = {
      ...draftRef.current,
      dnsFallback: parseFallbackList(fallbackTextRef.current),
    };
    const allErrs = validateAll(candidate);
    if (keys.length > 0) {
      setErrors((prev) => {
        const next = { ...prev };
        for (const k of keys) {
          next[k] = allErrs[k];
        }
        return next;
      });
    } else {
      setErrors(allErrs);
    }
    if (Object.keys(allErrs).length === 0) {
      void commitCandidate(candidate, false);
    } else {
      setSaveStatus("error");
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    try {
      const res = await api.settings.CheckForUpdates();
      onUpdateResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleOpenGitHub = async (targetUrl = "") => {
    try {
      await api.settings.OpenGitHubPage(targetUrl);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleVerifyVK = async () => {
    if (verifyingVk) return;
    setVerifyingVk(true);
    try {
      const st = await api.auth.VerifyVKSession();
      if (st?.loggedIn) {
        const who = st.accountName || (st.accountId ? `ID ${st.accountId}` : t("vkSignedIn"));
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

  const handleCheckDns = async () => {
    if (!isValidGoDnsStr(draft.goDns)) {
      flushOnBlur("goDns");
      return;
    }
    setProbingDns(true);
    try {
      const fallbackList = fallbackDnsText
        .split(/[,\s;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.diagnostics.ProbeDNS(draft.goDns, fallbackList);
      setDnsProbeResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingDns(false);
    }
  };

  const dnsParts = splitGoDnsValue(draft.goDns);
  const dnsOption = getDnsProviderOption(dnsParts.mode);
  const dnsOptionFmt = formatDnsProviderOption(dnsOption, lang);
  const udpOptions = DNS_PROVIDER_OPTIONS.filter((o) => o.group === "udp");
  const dohOptions = DNS_PROVIDER_OPTIONS.filter((o) => o.group === "doh");
  const isPlainUdpInterceptRisk =
    dnsParts.mode === "google" ||
    dnsParts.mode === "cloudflare" ||
    (dnsParts.mode === "custom" &&
      /(?:^|[\s,;])(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|208\.67\.222\.222|208\.67\.220\.220)(?::\d+)?(?:$|[\s,;])/.test(
        dnsParts.customValue,
      ));

  const currentVersion = appInfo?.version || updateResult?.currentVersion || "";
  const hardcodedRepo = appInfo?.githubRepo || updateResult?.repo || OFFICIAL_GITHUB_REPO;

  return (
    <div className="form-stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navSettings")}</h1>
          <p className="page-subtitle">{t("settingsSubtitle")}</p>
        </div>
        <div className="row-actions">
          <span
            className={`badge ${
              saveStatus === "error"
                ? "warn"
                : saveStatus === "saved"
                  ? "ok"
                  : ""
            }`}
          >
            <IconCheck size={13} />
            {saveStatus === "saving"
              ? t("settingsAutoSavingBadge")
              : saveStatus === "error"
                ? t("settingsInvalidBadge")
                : t("settingsAutoSavedBadge")}
          </span>
          <ActionTip tip={t("settingsResetTooltip")} align="end">
            <button
              type="button"
              className="btn"
              disabled={saving}
              onClick={async () => {
                if (debounceRef.current !== null) {
                  clearTimeout(debounceRef.current);
                  debounceRef.current = null;
                }
                pendingSaveRef.current = null;
                lastCommittedJsonRef.current = "";
                try {
                  await onResetSettings();
                  setSaveStatus("saved");
                  onToast(t("settingsResetDoneToast"));
                } catch (err) {
                  onToast(err instanceof Error ? err.message : String(err));
                }
              }}
            >
              <IconRestore size={16} />
              {t("settingsResetBtn")}
            </button>
          </ActionTip>
        </div>
      </div>

      {isBusy && (
        <div className="alert" role="note">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <IconInfoCircle size={16} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span style={{ fontSize: 12.5 }}>{t("settingsNextReconnectNote")}</span>
          </div>
        </div>
      )}

      {/* Appearance & Language */}
      <div className="card form-stack">
        <div className="card-title">{t("secAppearanceTitle")}</div>
        <fieldset className="settings-lock-fieldset">
          <legend className="visually-hidden">{t("secAppearanceTitle")}</legend>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="set-theme">{t("themeLabel")}</label>
              <select
                id="set-theme"
                className="select"
                value={draft.theme}
                onChange={(e) => applyImmediate({ ...draft, theme: e.target.value })}
              >
                <option value="dark">{t("themeDark")}</option>
                <option value="light">{t("themeLight")}</option>
                <option value="system">{t("themeSystem")}</option>
              </select>
              <span className="field-hint">{t("themeHint")}</span>
            </div>
            <div className="field">
              <label htmlFor="set-lang">{t("languageLabel")}</label>
              <select
                id="set-lang"
                className="select"
                value={draft.language}
                onChange={(e) => applyImmediate({ ...draft, language: e.target.value })}
              >
                <option value="en">English</option>
                <option value="ru">Русский</option>
              </select>
              <span className="field-hint">{t("languageHint")}</span>
            </div>
          </div>
        </fieldset>
      </div>

      {/* VK Auth & Captcha */}
      <div className="card form-stack">
        <div className="card-title">
          <span>{t("secVkAuthTitle")}</span>
          <span className={`badge ${vkAuth.loggedIn ? "ok" : ""}`}>
            {vkAuth.loggedIn
              ? vkAuth.accountName
                ? `${t("vkSignedIn")}: ${vkAuth.accountName}`
                : t("vkSignedIn")
              : t("vkNotSignedIn")}
          </span>
        </div>

        <fieldset className="settings-lock-fieldset form-stack">
          <legend className="visually-hidden">{t("secVkAuthTitle")}</legend>
          <div className="grid-2">
          <div className="field">
            <label htmlFor="set-vk-auth">{t("vkAuthModeLabel")}</label>
            <select
              id="set-vk-auth"
              className="select"
              value={draft.vkAuthMode}
              onChange={(e) => {
                const nextMode = e.target.value;
                applyImmediate({ ...draft, vkAuthMode: nextMode });
                if (nextMode === "account" && !vkAuth.loggedIn) {
                  void api.auth.VerifyVKSession().catch(() => {});
                }
              }}
            >
              <option value="teams">{t("vkAuthTeamsOpt")}</option>
              <option value="account">{t("vkAuthAccountOpt")}</option>
              <option value="anonymous">{t("vkAuthAnonOpt")}</option>
            </select>
            <span className="field-hint">{t("vkAuthModeHint")}</span>
            {draft.vkAuthMode === "anonymous" && (
              <div className="alert warn" role="note" style={{ margin: "4px 0 0", padding: "8px 12px" }}>
                <span style={{ fontSize: 12.5 }}>{t("vkLinksOutdatedWarn")}</span>
              </div>
            )}
          </div>

          <div className="field">
            <label htmlFor="set-anon-path">{t("vkAnonPathLabel")}</label>
            <select
              id="set-anon-path"
              className="select"
              value={draft.vkAnonPath}
              onChange={(e) =>
                applyImmediate({ ...draft, vkAnonPath: e.target.value })
              }
            >
              <option value="vkcalls">vkcalls</option>
              <option value="legacy">legacy</option>
            </select>
            <span className="field-hint">{t("vkAnonPathHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-cap-mode">{t("captchaModeLabel")}</label>
            <select
              id="set-cap-mode"
              className="select"
              value={draft.captchaMode}
              onChange={(e) =>
                applyImmediate({ ...draft, captchaMode: e.target.value })
              }
            >
              <option value="auto">{t("captchaAutoOpt")}</option>
              <option value="rjs">{t("captchaRjsOpt")}</option>
              <option value="wv">{t("captchaWvOpt")}</option>
            </select>
            <span className="field-hint">{t("captchaModeHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-acc-hash">{t("accountPerHashLabel")}</label>
            <input
              id="set-acc-hash"
              type="number"
              min={1}
              max={16}
              className="input"
              aria-invalid={errors.accountPerHash ? "true" : "false"}
              aria-describedby={
                errors.accountPerHash ? "err-acc-hash" : "hint-acc-hash"
              }
              value={draft.accountPerHash}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, accountPerHash: Number(e.target.value) },
                  fallbackTextRef.current,
                  "accountPerHash",
                )
              }
              onBlur={() => flushOnBlur("accountPerHash")}
            />
            {errors.accountPerHash ? (
              <span id="err-acc-hash" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.accountPerHash}
              </span>
            ) : (
              <span id="hint-acc-hash" className="field-hint">
                {t("accountPerHashHint")}
              </span>
            )}
          </div>
        </div>

        <div className="row-actions">
          <button
            type="button"
            className="btn"
            onClick={() => api.auth.OpenVKLogin()}
          >
            <IconLogin size={16} /> {vkAuth.loggedIn ? t("vkSignInSwitch") : t("vkSignIn")}
          </button>
          <button
            type="button"
            className="btn"
            disabled={verifyingVk}
            onClick={handleVerifyVK}
          >
            <IconRefresh size={16} className={verifyingVk ? "spin" : undefined} />
            {verifyingVk ? t("vkVerifyingBtn") : t("vkVerifyBtn")}
          </button>
          <button
            type="button"
            className="btn btn-danger"
            onClick={async () => {
              await api.auth.ClearVKSessionData();
              onToast(t("vkClearedToast"));
            }}
          >
            <IconLogout size={16} /> {t("vkClearSession")}
          </button>
        </div>
        </fieldset>
      </div>

      {/* Protocol, Obfuscation & DNS */}
      <div className="card form-stack">
        <div className="card-title">{t("secTransportTitle")}</div>
        <fieldset className="settings-lock-fieldset form-stack">
          <legend className="visually-hidden">{t("secTransportTitle")}</legend>
          <div className="grid-2">
          <div className="field">
            <label htmlFor="set-mode">{t("defaultModeLabel")}</label>
            <select
              id="set-mode"
              className="select"
              value={draft.mode}
              onChange={(e) => applyImmediate({ ...draft, mode: e.target.value })}
            >
              <option value="vpn">{t("modeVpn")}</option>
              <option value="rawtun">{t("modeRaw")}</option>
              <option value="socks">{t("modeSocks")}</option>
            </select>
            <span className="field-hint">{t("defaultModeHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-obfs">{t("obfsLabel")}</label>
            <select
              id="set-obfs"
              className="select"
              value={draft.obfsMode}
              onChange={(e) => applyImmediate({ ...draft, obfsMode: e.target.value })}
            >
              <option value="audio">{t("obfsAudioOpt")}</option>
              <option value="video">{t("obfsVideoOpt")}</option>
              <option value="unified">{t("obfsUnifiedOpt")}</option>
            </select>
            <span className="field-hint">{t("obfsHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-turn-tr">{t("turnTransportLabel")}</label>
            <select
              id="set-turn-tr"
              className="select"
              value={draft.turnTransport}
              onChange={(e) =>
                applyImmediate({ ...draft, turnTransport: e.target.value })
              }
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <span className="field-hint">{t("turnTransportHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-workers">{t("workersLabel")}</label>
            <input
              id="set-workers"
              type="number"
              min={1}
              max={64}
              className="input"
              aria-invalid={errors.workers ? "true" : "false"}
              aria-describedby={errors.workers ? "err-workers" : "hint-workers"}
              value={draft.workers}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, workers: Number(e.target.value) },
                  fallbackTextRef.current,
                  "workers",
                )
              }
              onBlur={() => flushOnBlur("workers")}
            />
            {errors.workers ? (
              <span id="err-workers" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.workers}
              </span>
            ) : (
              <span id="hint-workers" className="field-hint">
                {t("workersHint")}
              </span>
            )}
          </div>

          <div className="field">
            <label htmlFor="set-godns">{t("goDnsLabel")}</label>
            <div className="input-with-toggle">
              <select
                id="set-godns"
                className="select"
                aria-describedby="hint-godns"
                value={dnsParts.mode}
                onChange={(e) => {
                  const nextMode = e.target.value as DnsProviderMode;
                  setDnsProbeResult(null);
                  const nextVal =
                    nextMode === "custom"
                      ? joinGoDnsValue(
                          "custom",
                          dnsParts.mode === "custom" ? dnsParts.customValue : "",
                        )
                      : nextMode === "doh"
                        ? joinGoDnsValue(
                            "doh",
                            dnsParts.mode === "doh" ? dnsParts.customValue : "",
                          )
                        : nextMode;
                  if (nextMode === "custom" || nextMode === "doh") {
                    applyTextChange(
                      { ...draft, goDns: nextVal },
                      fallbackTextRef.current,
                      "goDns",
                    );
                  } else {
                    applyImmediate({ ...draft, goDns: nextVal });
                  }
                }}
              >
                <optgroup label={t("dnsGroupUdp")}>
                  {udpOptions.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {formatDnsProviderOption(opt, lang).label}
                    </option>
                  ))}
                </optgroup>
                <optgroup label={t("dnsGroupDoh")}>
                  {dohOptions.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {formatDnsProviderOption(opt, lang).label}
                    </option>
                  ))}
                </optgroup>
              </select>
              <ActionTip tip={t("dnsCheckTooltip")} align="end">
                <button
                  type="button"
                  className="btn"
                  disabled={probingDns}
                  onClick={handleCheckDns}
                >
                  <IconWorldSearch size={16} />
                  {probingDns ? t("checkingLabel") : t("dnsCheckBtn")}
                </button>
              </ActionTip>
            </div>
            <span id="hint-godns" className="field-hint">
              <span className="mono">{dnsOptionFmt.detail}</span> - {t("goDnsHint")}
            </span>

            {isPlainUdpInterceptRisk && (
              <div
                className="alert warn"
                role="note"
                style={{ marginBlockStart: 6, flexDirection: "column", alignItems: "flex-start" }}
              >
                <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                  <IconAlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                  <span style={{ fontSize: 12.5 }}>{t("goDnsUdpInterceptWarn")}</span>
                </div>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => {
                      setDnsProbeResult(null);
                      applyImmediate({ ...draft, goDns: "doh-quad9" });
                    }}
                  >
                    {t("switchToDohBtn")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setDnsProbeResult(null);
                      applyImmediate({ ...draft, goDns: "doh-yandex" });
                    }}
                  >
                    {t("switchToYandexDohBtn")}
                  </button>
                </div>
              </div>
            )}

            {(dnsParts.mode === "custom" || dnsParts.mode === "doh") && (
              <div className="field" style={{ marginBlockStart: 8 }}>
                <label htmlFor="set-godns-custom">
                  {dnsParts.mode === "doh"
                    ? t("dnsCustomDohLabel")
                    : t("dnsCustomUdpLabel")}
                </label>
                <input
                  id="set-godns-custom"
                  className="input mono"
                  spellCheck={false}
                  placeholder={
                    dnsParts.mode === "doh"
                      ? "https://dns.google/dns-query"
                      : "9.9.9.9, 1.1.1.1"
                  }
                  aria-invalid={errors.goDns ? "true" : "false"}
                  aria-describedby={errors.goDns ? "err-godns" : undefined}
                  value={dnsParts.customValue}
                  onChange={(e) => {
                    setDnsProbeResult(null);
                    applyTextChange(
                      {
                        ...draft,
                        goDns: joinGoDnsValue(dnsParts.mode, e.target.value),
                      },
                      fallbackTextRef.current,
                      "goDns",
                    );
                  }}
                  onBlur={() => flushOnBlur("goDns")}
                />
              </div>
            )}

            {errors.goDns && (
              <span id="err-godns" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.goDns}
              </span>
            )}

            {dnsProbeResult && (
              <div
                className={`alert ${dnsProbeResult.error ? "warn" : "ok"}`}
                style={{ marginBlockStart: 6, padding: "8px 12px" }}
              >
                <div style={{ fontSize: 12.5 }}>
                  {dnsProbeResult.error ? (
                    <span>
                      {dnsProbeResult.label || dnsProbeResult.goDns}: {dnsProbeResult.error}
                    </span>
                  ) : (
                    <span>
                      {t("dnsReachablePrefix")}{" "}
                      <strong>{dnsProbeResult.label || dnsProbeResult.goDns}</strong>{" "}
                      {(dnsProbeResult.upstreams ?? []).length > 0 && (
                        <span className="mono">
                          [OK: {(dnsProbeResult.upstreams ?? []).join(", ")}]
                        </span>
                      )}{" "}
                      - {dnsProbeResult.target} (
                      {(dnsProbeResult.addrs ?? []).join(", ")},{" "}
                      {dnsProbeResult.durationMs} ms)
                    </span>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="field">
            <label htmlFor="set-fallback-dns">{t("dnsFallbackLabel")}</label>
            <input
              id="set-fallback-dns"
              className="input mono"
              spellCheck={false}
              value={fallbackDnsText}
              onChange={(e) => applyTextChange(draft, e.target.value)}
              onBlur={() => flushOnBlur()}
            />
            <span className="field-hint">{t("dnsFallbackHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-turn-hosts">{t("turnHostsLabel")}</label>
            <input
              id="set-turn-hosts"
              className="input mono"
              spellCheck={false}
              value={draft.turnHosts}
              onChange={(e) =>
                applyTextChange({ ...draft, turnHosts: e.target.value })
              }
              onBlur={() => flushOnBlur()}
            />
            <span className="field-hint">{t("turnHostsHint")}</span>
          </div>

          <div className="field">
            <label htmlFor="set-turn-port">{t("turnPortLabel")}</label>
            <input
              id="set-turn-port"
              className="input mono"
              inputMode="numeric"
              spellCheck={false}
              aria-invalid={errors.turnPort ? "true" : "false"}
              aria-describedby={errors.turnPort ? "err-turn-port" : "hint-turn-port"}
              value={draft.turnPort}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, turnPort: e.target.value },
                  fallbackTextRef.current,
                  "turnPort",
                )
              }
              onBlur={() => flushOnBlur("turnPort")}
            />
            {errors.turnPort ? (
              <span id="err-turn-port" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.turnPort}
              </span>
            ) : (
              <span id="hint-turn-port" className="field-hint">
                {t("turnPortHint")}
              </span>
            )}
          </div>

          <div className="field">
            <label htmlFor="set-custom-dns">{t("customDnsLabel")}</label>
            <input
              id="set-custom-dns"
              className="input mono"
              spellCheck={false}
              placeholder="1.1.1.1, 1.0.0.1"
              aria-invalid={errors.customDns ? "true" : "false"}
              aria-describedby={errors.customDns ? "err-custom-dns" : "hint-custom-dns"}
              value={draft.customDns}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, customDns: e.target.value },
                  fallbackTextRef.current,
                  "customDns",
                )
              }
              onBlur={() => flushOnBlur("customDns")}
            />
            {errors.customDns ? (
              <span id="err-custom-dns" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.customDns}
              </span>
            ) : (
              <span id="hint-custom-dns" className="field-hint">
                {t("customDnsHint")}
              </span>
            )}
          </div>

          <div className="field" style={{ justifyContent: "center" }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={Boolean(draft.blockOutsideDns)}
                aria-describedby="hint-block-outside-dns"
                onChange={(e) =>
                  applyImmediate({ ...draft, blockOutsideDns: e.target.checked })
                }
              />
              <span>{t("blockOutsideDnsLabel")}</span>
            </label>
            <span id="hint-block-outside-dns" className="field-hint">
              {t("blockOutsideDnsHint")}
            </span>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="set-direct-port">{t("directPortLabel")}</label>
              <input
                id="set-direct-port"
                type="number"
                min={1}
                max={65535}
                className="input mono"
                aria-invalid={errors.defaultDirectPort ? "true" : "false"}
                aria-describedby={
                  errors.defaultDirectPort ? "err-direct-port" : "hint-direct-port"
                }
                value={draft.defaultDirectPort}
                onChange={(e) =>
                  applyTextChange(
                    { ...draft, defaultDirectPort: Number(e.target.value) },
                    fallbackTextRef.current,
                    "defaultDirectPort",
                  )
                }
                onBlur={() => flushOnBlur("defaultDirectPort", "defaultRawPort")}
              />
              {errors.defaultDirectPort ? (
                <span id="err-direct-port" className="error-msg">
                  <IconAlertCircle size={14} aria-hidden="true" />
                  {errors.defaultDirectPort}
                </span>
              ) : (
                <span id="hint-direct-port" className="field-hint">
                  {t("directPortHint")}
                </span>
              )}
            </div>

            <div className="field">
              <label htmlFor="set-raw-port">{t("rawPortLabel")}</label>
              <input
                id="set-raw-port"
                type="number"
                min={1}
                max={65535}
                className="input mono"
                aria-invalid={errors.defaultRawPort ? "true" : "false"}
                aria-describedby={
                  errors.defaultRawPort ? "err-raw-port" : "hint-raw-port"
                }
                value={draft.defaultRawPort}
                onChange={(e) =>
                  applyTextChange(
                    { ...draft, defaultRawPort: Number(e.target.value) },
                    fallbackTextRef.current,
                    "defaultRawPort",
                  )
                }
                onBlur={() => flushOnBlur("defaultRawPort", "defaultDirectPort")}
              />
              {errors.defaultRawPort ? (
                <span id="err-raw-port" className="error-msg">
                  <IconAlertCircle size={14} aria-hidden="true" />
                  {errors.defaultRawPort}
                </span>
              ) : (
                <span id="hint-raw-port" className="field-hint">
                  {t("rawPortHint")}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="form-stack">
          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.noDtls}
                aria-describedby="hint-nodtls-default"
                onChange={(e) =>
                  applyImmediate({ ...draft, noDtls: e.target.checked })
                }
              />
              <span>{t("noDtlsDefaultLabel")}</span>
            </label>
            <span id="hint-nodtls-default" className="field-hint">
              {t("noDtlsDefaultHint")}
            </span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.diagAuto}
                onChange={(e) =>
                  applyImmediate({ ...draft, diagAuto: e.target.checked })
                }
              />
              <span>{t("diagAutoLabel")}</span>
            </label>
            <span className="field-hint">{t("diagAutoHint")}</span>
          </div>
        </div>
        </fieldset>
      </div>

      {/* SOCKS5 Proxy */}
      <div className="card form-stack">
        <div className="card-title">{t("secSocksTitle")}</div>
        <fieldset className="settings-lock-fieldset form-stack">
          <legend className="visually-hidden">{t("secSocksTitle")}</legend>
          <div className="grid-3">
          <div className="field">
            <label htmlFor="set-socks-addr">{t("socksAddrLabel")}</label>
            <input
              id="set-socks-addr"
              className="input mono"
              spellCheck={false}
              aria-invalid={errors.socksAddr ? "true" : "false"}
              aria-describedby={errors.socksAddr ? "err-socks-addr" : "hint-socks-addr"}
              value={draft.socksAddr}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, socksAddr: e.target.value },
                  fallbackTextRef.current,
                  "socksAddr",
                )
              }
              onBlur={() => flushOnBlur("socksAddr")}
            />
            {errors.socksAddr ? (
              <span id="err-socks-addr" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {errors.socksAddr}
              </span>
            ) : (
              <span id="hint-socks-addr" className="field-hint">
                {t("socksAddrHint")}
              </span>
            )}
          </div>

          <div className="field">
            <label htmlFor="set-socks-user">{t("socksUserLabel")}</label>
            <input
              id="set-socks-user"
              className="input"
              aria-invalid={errors.socksAuth ? "true" : "false"}
              value={draft.socksUser}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, socksUser: e.target.value },
                  fallbackTextRef.current,
                  "socksAuth",
                )
              }
              onBlur={() => flushOnBlur("socksAuth")}
            />
          </div>

          <div className="field">
            <label htmlFor="set-socks-pass">{t("socksPassLabel")}</label>
            <input
              id="set-socks-pass"
              type="password"
              className="input"
              aria-invalid={errors.socksAuth ? "true" : "false"}
              value={draft.socksPass}
              onChange={(e) =>
                applyTextChange(
                  { ...draft, socksPass: e.target.value },
                  fallbackTextRef.current,
                  "socksAuth",
                )
              }
              onBlur={() => flushOnBlur("socksAuth")}
            />
          </div>
        </div>

        {errors.socksAuth && (
          <span className="error-msg">
            <IconAlertCircle size={14} aria-hidden="true" />
            {errors.socksAuth}
          </span>
        )}

        <div className="form-stack">
          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.socksAuth}
                onChange={(e) => {
                  const next = { ...draft, socksAuth: e.target.checked };
                  applyImmediate(next);
                }}
              />
              <span>{t("socksAuthLabel")}</span>
            </label>
            <span className="field-hint">{t("socksAuthHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.setSystemProxy}
                onChange={(e) =>
                  applyImmediate({ ...draft, setSystemProxy: e.target.checked })
                }
              />
              <span>{t("setSystemProxyLabel")}</span>
            </label>
            <span className="field-hint">{t("setSystemProxyHint")}</span>
          </div>
        </div>
        </fieldset>
      </div>

      {/* Windows OS Integration */}
      <div className="card form-stack">
        <div className="card-title">
          <span>{t("secWindowsTitle")}</span>
          <span className={`badge ${appInfo?.isAdmin ? "ok" : "warn"}`}>
            <IconShieldCheck size={13} />
            {appInfo?.isAdmin ? t("adminElevated") : t("adminLimited")}
          </span>
        </div>

        <fieldset className="settings-lock-fieldset form-stack">
          <legend className="visually-hidden">{t("secWindowsTitle")}</legend>
          <div className="grid-2">
          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.autoStart}
                onChange={(e) =>
                  applyImmediate(
                    { ...draft, autoStart: e.target.checked },
                    { refreshAppInfo: true },
                  )
                }
              />
              <span>{t("autoStartLabel")}</span>
            </label>
            <span className="field-hint">{t("autoStartHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.minimizeToTray}
                onChange={(e) =>
                  applyImmediate({ ...draft, minimizeToTray: e.target.checked })
                }
              />
              <span>{t("minimizeToTrayLabel")}</span>
            </label>
            <span className="field-hint">{t("minimizeToTrayHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.startMinimized}
                onChange={(e) =>
                  applyImmediate({ ...draft, startMinimized: e.target.checked })
                }
              />
              <span>{t("startMinimizedLabel")}</span>
            </label>
            <span className="field-hint">{t("startMinimizedHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.autoConnect}
                onChange={(e) =>
                  applyImmediate({ ...draft, autoConnect: e.target.checked })
                }
              />
              <span>{t("autoConnectLabel")}</span>
            </label>
            <span className="field-hint">{t("autoConnectHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={draft.connectTimeoutEnabled}
                onChange={(e) =>
                  applyImmediate({
                    ...draft,
                    connectTimeoutEnabled: e.target.checked,
                  })
                }
              />
              <span>{t("connectTimeoutEnabledLabel")}</span>
            </label>
            <span className="field-hint">{t("connectTimeoutEnabledHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row" htmlFor="set-auto-recover-dead-tunnel">
              <input
                id="set-auto-recover-dead-tunnel"
                type="checkbox"
                checked={Boolean(draft.autoRecoverDeadTunnel)}
                aria-describedby="hint-auto-recover-dead-tunnel"
                onChange={(e) =>
                  applyImmediate({
                    ...draft,
                    autoRecoverDeadTunnel: e.target.checked,
                  })
                }
              />
              <span>{t("autoRecoverDeadTunnelLabel")}</span>
            </label>
            <span id="hint-auto-recover-dead-tunnel" className="field-hint">
              {t("autoRecoverDeadTunnelHint")}
            </span>
          </div>

          <div className="field">
            <label className="checkbox-row" htmlFor="set-verbose-logs">
              <input
                id="set-verbose-logs"
                type="checkbox"
                checked={draft.verboseLogs}
                onChange={(e) =>
                  applyImmediate({ ...draft, verboseLogs: e.target.checked })
                }
              />
              <span>{t("verboseLogsLabel")}</span>
            </label>
            <span className="field-hint">{t("verboseLogsHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row" htmlFor="set-logs-autoscroll">
              <input
                id="set-logs-autoscroll"
                type="checkbox"
                checked={draft.logsAutoScroll}
                onChange={(e) =>
                  applyImmediate({ ...draft, logsAutoScroll: e.target.checked })
                }
              />
              <span>{t("autoScrollSettingLabel")}</span>
            </label>
            <span className="field-hint">{t("autoScrollSettingHint")}</span>
          </div>
        </div>
        </fieldset>

        <div className="row-actions">
          <ActionTip tip={t("registerUriTooltip")} align="start" placement="top">
            <button
              type="button"
              className="btn"
              onClick={async () => {
                try {
                  await api.settings.RegisterURIHandlers();
                  await onRefreshAppInfo();
                  onToast(t("uriRegisteredToast"));
                } catch (err) {
                  onToast(err instanceof Error ? err.message : String(err));
                }
              }}
            >
              <IconLink size={16} />
              {t("registerUriBtn")}
              {appInfo?.uriRegistered ? ` ${t("uriActiveSuffix")}` : ""}
            </button>
          </ActionTip>
          <ActionTip tip={t("openConfigFolderTooltip")} align="center" placement="top">
            <button
              type="button"
              className="btn"
              onClick={() => api.settings.OpenConfigFolder()}
            >
              <IconFolderOpen size={16} /> {t("openConfigFolderBtn")}
            </button>
          </ActionTip>
        </div>

        {appInfo && (
          <div className="field-hint mono">
            Version: {appInfo.version} · Device ID: {appInfo.deviceId} · Config:{" "}
            {appInfo.configDir}
          </div>
        )}
      </div>

      {/* Subscriptions Auto-Update */}
      <div className="card form-stack">
        <div className="card-title">
          <span>{t("secSubAutoUpdateTitle")}</span>
          <span
            className={`badge ${
              draft.subAutoUpdateIntervalHours > 0 || draft.subAutoUpdateOnStartup ? "ok" : ""
            }`}
          >
            {draft.subAutoUpdateIntervalHours > 0 || draft.subAutoUpdateOnStartup
              ? [
                  draft.subAutoUpdateIntervalHours > 0
                    ? `${draft.subAutoUpdateIntervalHours}${lang === "ru" ? "ч" : "h"}`
                    : "",
                  draft.subAutoUpdateOnStartup ? t("subAutoUpdateBadgeStartup") : "",
                ]
                  .filter(Boolean)
                  .join(" + ")
              : t("subAutoUpdateBadgeOff")}
          </span>
        </div>

        <fieldset className="settings-lock-fieldset form-stack">
          <legend className="visually-hidden">{t("secSubAutoUpdateTitle")}</legend>
          <div className="field">
            <fieldset className="radio-group">
              <legend>{t("subAutoUpdateIntervalLegend")}</legend>
              {[
                { val: 0, label: t("subAutoUpdateOff") },
                { val: 3, label: t("subAutoUpdate3h") },
                { val: 6, label: t("subAutoUpdate6h") },
                { val: 12, label: t("subAutoUpdate12h") },
              ].map((opt) => (
                <label key={opt.val} className="radio-chip">
                  <input
                    type="radio"
                    name="sub-auto-update-interval"
                    value={opt.val}
                    checked={draft.subAutoUpdateIntervalHours === opt.val}
                    onChange={() =>
                      applyImmediate({ ...draft, subAutoUpdateIntervalHours: opt.val })
                    }
                  />
                  {opt.label}
                </label>
              ))}
            </fieldset>
            <span className="field-hint">{t("subAutoUpdateIntervalHint")}</span>
          </div>

          <div className="field">
            <label className="checkbox-row" htmlFor="set-sub-autoupdate-startup">
              <input
                id="set-sub-autoupdate-startup"
                type="checkbox"
                checked={Boolean(draft.subAutoUpdateOnStartup)}
                aria-describedby="hint-sub-autoupdate-startup"
                onChange={(e) =>
                  applyImmediate({ ...draft, subAutoUpdateOnStartup: e.target.checked })
                }
              />
              <span>{t("subAutoUpdateStartupLabel")}</span>
            </label>
            <span id="hint-sub-autoupdate-startup" className="field-hint">
              {t("subAutoUpdateStartupHint")}
            </span>
          </div>
        </fieldset>
      </div>

      {/* GitHub Update Checker (Official repo hardcoded; auto-check disabled by default) */}
      <div className="card form-stack">
        <div className="card-title">
          <span>{t("secUpdatesTitle")}</span>
          <span className={`badge ${draft.updateCheckEnabled ? "ok" : ""}`}>
            {draft.updateCheckEnabled
              ? t("updatesEnabledBadge")
              : t("updatesDisabledBadge")}
          </span>
        </div>

        <div className="grid-2">
          <div className="field">
            <label>{t("updateRepoLabel")}</label>
            <div
              className="input mono"
              aria-readonly="true"
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                userSelect: "text",
                opacity: 0.92,
              }}
            >
              <IconLock size={15} aria-hidden="true" />
              <span>{hardcodedRepo}</span>
            </div>
            <span className="field-hint">{t("updateRepoLockedHint")}</span>

            <fieldset className="settings-lock-fieldset">
              <legend className="visually-hidden">{t("updateEnableLabel")}</legend>
              <label className="checkbox-row" style={{ marginTop: "8px" }}>
                <input
                  type="checkbox"
                  checked={draft.updateCheckEnabled}
                  onChange={(e) =>
                    applyImmediate({ ...draft, updateCheckEnabled: e.target.checked })
                  }
                />
                <span>{t("updateEnableLabel")}</span>
              </label>
            </fieldset>
            <span className="field-hint">{t("updateEnableHint")}</span>
          </div>

          <div className="field" style={{ justifyContent: "space-between" }}>
            <div className="card-subtitle" style={{ display: "grid", gap: "6px" }}>
              <div>
                <span>{t("currentVersionLabel")} </span>
                <strong className="mono">
                  {currentVersion ? `v${currentVersion}` : "-"}
                </strong>
              </div>
              <div>
                <span>{t("latestVersionLabel")} </span>
                <strong className="mono">
                  {checkingUpdate
                    ? t("checkingLabel")
                    : updateResult?.error
                      ? t("updateNoConn")
                      : updateResult?.latestVersion
                        ? `v${updateResult.latestVersion}`
                        : t("updateNotChecked")}
                </strong>
              </div>
            </div>

            <div className="row-actions" style={{ marginTop: "10px" }}>
              <ActionTip tip={t("updateCheckTooltip")} align="center" placement="top">
                <button
                  type="button"
                  className="btn"
                  disabled={checkingUpdate}
                  onClick={handleCheckUpdates}
                >
                  <IconRefresh size={16} />
                  {checkingUpdate ? t("checkingLabel") : t("updateCheckBtn")}
                </button>
              </ActionTip>
              <button
                type="button"
                className="btn"
                onClick={() => handleOpenGitHub("")}
              >
                <IconExternalLink size={16} />
                {t("openGitHubBtn")}
              </button>
            </div>
          </div>
        </div>

        {updateResult && (
          <div
            className={`alert ${updateResult.error ? "warn" : updateResult.available ? "ok" : ""}`}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
                flexWrap: "wrap",
              }}
            >
              <span>
                {updateResult.error
                  ? t("updateNoConn")
                  : updateResult.available
                    ? `${t("updateAvailablePrefix")}: v${updateResult.latestVersion} (${t("currentVersionLabel")} v${updateResult.currentVersion})`
                    : `${t("updateUpToDate")} (v${updateResult.currentVersion})`}
              </span>
              {updateResult.available && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    handleOpenGitHub(updateResult.releaseUrl || "releases")
                  }
                >
                  <IconExternalLink size={14} />
                  {t("openReleaseBtn")}
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
