import { useCallback, useEffect, useRef, useState } from "react";
import {
  IconAlertCircle,
  IconCheck,
  IconFilter,
  IconGlobe,
  IconInfoCircle,
  IconRoute,
  IconShieldCheck,
  IconSparkles,
  IconTestPipe,
} from "@tabler/icons-react";
import { api, BypassBuildResult, GeoIPRUInfo, Settings, TunnelStatus } from "../lib/api";
import { ActionTip } from "../components/ActionTip";
import { Lang, useT } from "../lib/i18n";

interface BypassPageProps {
  lang: Lang;
  settings: Settings;
  tunnel: TunnelStatus;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
}

const FALLBACK_GEOIP_RU: GeoIPRUInfo = {
  country: "RU",
  prefixCount: 8707,
  source: "RIPE NCC (offline)",
  updatedAt: "2026-12-21",
};

const PREVIEW_CIDR_LIMIT = 200;
const MAX_RULES_BYTES = 512 * 1024;

function hasInvalidControlChars(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function utf8ByteLength(s: string): number {
  return new TextEncoder().encode(s).length;
}

interface RoutingDraft {
  bypassMode: string;
  bypassRules: string;
  whitelistRules: string;
  bypassRuGeoIp: boolean;
}

export function BypassPage({
  lang,
  settings,
  tunnel,
  onUpdateSettings,
  onToast,
}: BypassPageProps) {
  const t = useT(lang);
  const isConnected = tunnel.state === "connected" || tunnel.state === "connecting";
  const [bypassMode, setBypassMode] = useState(settings.bypassMode);
  const [bypassRules, setBypassRules] = useState(settings.bypassRules);
  const [whitelistRules, setWhitelistRules] = useState(settings.whitelistRules ?? "");
  const [bypassRuGeoIp, setBypassRuGeoIp] = useState(Boolean(settings.bypassRuGeoIp));
  const [geoInfo, setGeoInfo] = useState<GeoIPRUInfo>(FALLBACK_GEOIP_RU);
  const [preview, setPreview] = useState<BypassBuildResult | null>(null);
  const [showAllPreview, setShowAllPreview] = useState(false);
  const [testing, setTesting] = useState(false);
  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [rulesError, setRulesError] = useState("");

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const draftRef = useRef<RoutingDraft>({
    bypassMode: settings.bypassMode,
    bypassRules: settings.bypassRules,
    whitelistRules: settings.whitelistRules ?? "",
    bypassRuGeoIp: Boolean(settings.bypassRuGeoIp),
  });
  draftRef.current = { bypassMode, bypassRules, whitelistRules, bypassRuGeoIp };

  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingDraftRef = useRef<RoutingDraft | null>(null);
  const lastCommittedKeyRef = useRef<string>(
    JSON.stringify({
      bypassMode: settings.bypassMode,
      bypassRules: settings.bypassRules,
      whitelistRules: settings.whitelistRules ?? "",
      bypassRuGeoIp: Boolean(settings.bypassRuGeoIp),
    }),
  );

  useEffect(() => {
    const incomingKey = JSON.stringify({
      bypassMode: settings.bypassMode,
      bypassRules: settings.bypassRules,
      whitelistRules: settings.whitelistRules ?? "",
      bypassRuGeoIp: Boolean(settings.bypassRuGeoIp),
    });
    if (incomingKey !== lastCommittedKeyRef.current && debounceRef.current === null) {
      lastCommittedKeyRef.current = incomingKey;
      setBypassMode(settings.bypassMode);
      setBypassRules(settings.bypassRules);
      setWhitelistRules(settings.whitelistRules ?? "");
      setBypassRuGeoIp(Boolean(settings.bypassRuGeoIp));
      setRulesError("");
    }
  }, [
    settings.bypassMode,
    settings.bypassRules,
    settings.whitelistRules,
    settings.bypassRuGeoIp,
  ]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        if (typeof api.diagnostics.GetGeoIPRUInfo === "function") {
          const info = await api.diagnostics.GetGeoIPRUInfo();
          if (active && info && info.prefixCount > 0) {
            setGeoInfo(info);
          }
        }
      } catch {
        // Keep static fallback metadata in pure frontend tests
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const validateRulesText = useCallback(
    (bypassText: string, whitelistText: string): string => {
      if (
        utf8ByteLength(bypassText) > MAX_RULES_BYTES ||
        hasInvalidControlChars(bypassText) ||
        utf8ByteLength(whitelistText) > MAX_RULES_BYTES ||
        hasInvalidControlChars(whitelistText)
      ) {
        return t("bypassRulesTooLargeErr");
      }
      return "";
    },
    [t],
  );

  const commitRouting = useCallback(
    async (next: RoutingDraft, toastMsg?: string) => {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
      }
      pendingDraftRef.current = null;

      const normalized: RoutingDraft = {
        bypassMode: next.bypassMode,
        bypassRules: next.bypassRules,
        whitelistRules: next.whitelistRules,
        bypassRuGeoIp: next.bypassMode === "exclude" ? next.bypassRuGeoIp : false,
      };
      const errMsg = validateRulesText(normalized.bypassRules, normalized.whitelistRules);
      setRulesError(errMsg);
      if (errMsg) {
        setSaveStatus("error");
        return;
      }

      const key = JSON.stringify(normalized);
      lastCommittedKeyRef.current = key;
      setSaveStatus("saving");
      try {
        await onUpdateSettings({
          ...settingsRef.current,
          bypassMode: normalized.bypassMode,
          bypassRules: normalized.bypassRules,
          whitelistRules: normalized.whitelistRules,
          bypassRuGeoIp: normalized.bypassRuGeoIp,
        });
        setSaveStatus("saved");
        if (toastMsg) {
          onToast(toastMsg);
        }
      } catch (err) {
        lastCommittedKeyRef.current = "";
        setSaveStatus("error");
        onToast(err instanceof Error ? err.message : String(err));
      }
    },
    [onToast, onUpdateSettings, validateRulesText],
  );

  const commitRef = useRef(commitRouting);
  commitRef.current = commitRouting;

  // Flush any pending debounced text edits on unmount (e.g., switching tabs).
  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
        if (pendingDraftRef.current) {
          const pending = pendingDraftRef.current;
          pendingDraftRef.current = null;
          void commitRef.current(pending);
        }
      }
    };
  }, []);

  const applyImmediate = (
    next: RoutingDraft,
    opts?: { clearPreview?: boolean; toastMsg?: string },
  ) => {
    const normalized: RoutingDraft = {
      bypassMode: next.bypassMode,
      bypassRules: next.bypassRules,
      whitelistRules: next.whitelistRules,
      bypassRuGeoIp: next.bypassMode === "exclude" ? next.bypassRuGeoIp : false,
    };
    setBypassMode(normalized.bypassMode);
    setBypassRules(normalized.bypassRules);
    setWhitelistRules(normalized.whitelistRules);
    setBypassRuGeoIp(normalized.bypassRuGeoIp);
    if (opts?.clearPreview) {
      setPreview(null);
      setShowAllPreview(false);
    }
    void commitRouting(normalized, opts?.toastMsg);
  };

  const handleApplyAllPreset = () => {
    applyImmediate(
      { bypassMode: "all", bypassRules, whitelistRules, bypassRuGeoIp: false },
      { clearPreview: true, toastMsg: t("bypassPresetAppliedToast") },
    );
  };

  const handleApplyRussiaPreset = () => {
    applyImmediate(
      { bypassMode: "exclude", bypassRules, whitelistRules, bypassRuGeoIp: true },
      { clearPreview: true, toastMsg: t("bypassPresetAppliedToast") },
    );
  };

  const handleApplyWhitelistPreset = async () => {
    let nextWhitelist = whitelistRules;
    if (!nextWhitelist.trim()) {
      try {
        if (typeof api.diagnostics.GetBlockedSitesPreset === "function") {
          const starter = await api.diagnostics.GetBlockedSitesPreset();
          if (starter) nextWhitelist = starter;
        }
      } catch {
        // Ignore in pure frontend test environment
      }
    }
    applyImmediate(
      {
        bypassMode: "whitelist",
        bypassRules,
        whitelistRules: nextWhitelist,
        bypassRuGeoIp: false,
      },
      { clearPreview: true, toastMsg: t("bypassPresetAppliedToast") },
    );
  };

  const handleLoadBlockedPreset = async () => {
    try {
      const starter =
        typeof api.diagnostics.GetBlockedSitesPreset === "function"
          ? await api.diagnostics.GetBlockedSitesPreset()
          : "";
      if (starter) {
        applyImmediate(
          {
            bypassMode: "whitelist",
            bypassRules,
            whitelistRules: starter,
            bypassRuGeoIp: false,
          },
          { clearPreview: true, toastMsg: t("bypassBlockedPresetLoadedToast") },
        );
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const activeRulesValue = bypassMode === "whitelist" ? whitelistRules : bypassRules;

  const handleRulesTextChange = (nextVal: string) => {
    const nextDraft: RoutingDraft =
      bypassMode === "whitelist"
        ? { bypassMode, bypassRules, whitelistRules: nextVal, bypassRuGeoIp }
        : { bypassMode, bypassRules: nextVal, whitelistRules, bypassRuGeoIp };
    if (bypassMode === "whitelist") {
      setWhitelistRules(nextVal);
    } else {
      setBypassRules(nextVal);
    }

    const errMsg = validateRulesText(nextDraft.bypassRules, nextDraft.whitelistRules);
    setRulesError(errMsg);
    if (errMsg) {
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
        debounceRef.current = null;
      }
      pendingDraftRef.current = null;
      setSaveStatus("error");
      return;
    }

    pendingDraftRef.current = nextDraft;
    setSaveStatus("saving");
    if (debounceRef.current !== null) {
      clearTimeout(debounceRef.current);
    }
    debounceRef.current = setTimeout(() => {
      debounceRef.current = null;
      const pending = pendingDraftRef.current;
      pendingDraftRef.current = null;
      if (pending) {
        void commitRouting(pending);
      }
    }, 350);
  };

  const handleRulesBlur = () => {
    if (debounceRef.current !== null || pendingDraftRef.current !== null) {
      void commitRouting(draftRef.current);
    }
  };

  const handleTest = async () => {
    if (bypassMode === "all") return;
    setTesting(true);
    setShowAllPreview(false);
    try {
      const res =
        typeof api.diagnostics.TestBypassRulesForMode === "function"
          ? await api.diagnostics.TestBypassRulesForMode(activeRulesValue, bypassMode)
          : await api.diagnostics.TestBypassRules(activeRulesValue);
      setPreview(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting(false);
    }
  };

  const activePreset =
    bypassMode === "all"
      ? "all"
      : bypassMode === "exclude" && bypassRuGeoIp
        ? "russia"
        : bypassMode === "whitelist"
          ? "whitelist"
          : "custom-exclude";

  const previewCidrs = preview?.cidrs ?? [];
  const visiblePreviewCidrs = showAllPreview
    ? previewCidrs
    : previewCidrs.slice(0, PREVIEW_CIDR_LIMIT);
  const hiddenPreviewCount = Math.max(0, previewCidrs.length - visiblePreviewCidrs.length);

  return (
    <div className="form-stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navBypass")}</h1>
          <p className="page-subtitle">{t("bypassSubtitle")}</p>
        </div>
        <span
          className={`badge ${
            saveStatus === "error" ? "warn" : saveStatus === "saved" ? "ok" : ""
          }`}
        >
          <IconCheck size={13} aria-hidden="true" />
          {saveStatus === "saving"
            ? t("settingsAutoSavingBadge")
            : saveStatus === "error"
              ? t("settingsInvalidBadge")
              : t("settingsAutoSavedBadge")}
        </span>
      </div>

      {isConnected && (
        <div className="alert" role="note" style={{ margin: 0 }}>
          <IconInfoCircle size={16} style={{ flexShrink: 0 }} aria-hidden="true" />
          <span style={{ fontSize: 12.5 }}>{t("settingsNextReconnectNote")}</span>
        </div>
      )}

      {/* Quick Setup Presets */}
      <div className="card form-stack">
        <div className="card-title">
          <span>{t("bypassQuickPresetsTitle")}</span>
          {bypassMode === "exclude" && bypassRuGeoIp && (
            <span className="badge ok">
              <IconShieldCheck size={13} aria-hidden="true" />
              {t("routeRuModeShort")}
            </span>
          )}
        </div>

        <div className="preset-grid">
          <button
            type="button"
            className={`preset-card ${activePreset === "all" ? "active" : ""}`}
            aria-pressed={activePreset === "all"}
            onClick={handleApplyAllPreset}
          >
            <div className="preset-card-head">
              <span className="preset-card-title">
                <IconGlobe size={16} aria-hidden="true" />
                {t("bypassPresetAllTitle")}
              </span>
              <span className="badge">{t("bypassPresetAllBadge")}</span>
            </div>
            <p className="preset-card-desc">{t("bypassPresetAllDesc")}</p>
          </button>

          <button
            type="button"
            className={`preset-card ${activePreset === "russia" ? "active" : ""}`}
            aria-pressed={activePreset === "russia"}
            onClick={handleApplyRussiaPreset}
          >
            <div className="preset-card-head">
              <span className="preset-card-title">
                <IconSparkles size={16} aria-hidden="true" />
                {t("bypassPresetRuTitle")}
              </span>
              <span className="badge ok">{t("bypassPresetRuBadge")}</span>
            </div>
            <p className="preset-card-desc">{t("bypassPresetRuDesc")}</p>
          </button>

          <button
            type="button"
            className={`preset-card ${activePreset === "whitelist" ? "active" : ""}`}
            aria-pressed={activePreset === "whitelist"}
            onClick={() => void handleApplyWhitelistPreset()}
          >
            <div className="preset-card-head">
              <span className="preset-card-title">
                <IconFilter size={16} aria-hidden="true" />
                {t("bypassPresetWhitelistTitle")}
              </span>
              <span className="badge accent">{t("bypassPresetWhitelistBadge")}</span>
            </div>
            <p className="preset-card-desc">{t("bypassPresetWhitelistDesc")}</p>
          </button>
        </div>

        <details className="guide-accordion">
          <summary>{t("bypassGuideSummary")}</summary>
          <div className="guide-body">
            <div>
              <p className="guide-item-title">{t("bypassGuideStep1Title")}</p>
              <p className="guide-item-text">{t("bypassGuideStep1Body")}</p>
            </div>
            <div>
              <p className="guide-item-title">{t("bypassGuideStep2Title")}</p>
              <p className="guide-item-text">{t("bypassGuideStep2Body")}</p>
            </div>
            <div>
              <p className="guide-item-title">{t("bypassGuideStep3Title")}</p>
              <p className="guide-item-text">{t("bypassGuideStep3Body")}</p>
            </div>
          </div>
        </details>
      </div>

      {/* Detailed Mode & Custom Rules (instant auto-save) */}
      <div className="card form-stack">
        <fieldset className="radio-group" style={{ flexDirection: "column", alignItems: "stretch" }}>
          <legend>{t("bypassModeLegend")}</legend>
          <div className="routing-mode-list">
            {[
              { val: "all", label: t("bypassModeAll"), desc: t("bypassModeAllDesc") },
              { val: "exclude", label: t("bypassModeExclude"), desc: t("bypassModeExcludeDesc") },
              {
                val: "whitelist",
                label: t("bypassModeWhitelist"),
                desc: t("bypassModeWhitelistDesc"),
              },
            ].map((opt) => (
              <label
                key={opt.val}
                className={`routing-mode-option ${bypassMode === opt.val ? "is-active" : ""}`}
              >
                <input
                  type="radio"
                  name="bypass-mode"
                  value={opt.val}
                  checked={bypassMode === opt.val}
                  onChange={() => {
                    applyImmediate(
                      {
                        bypassMode: opt.val,
                        bypassRules,
                        whitelistRules,
                        bypassRuGeoIp: opt.val === "exclude" ? bypassRuGeoIp : false,
                      },
                      { clearPreview: true },
                    );
                  }}
                />
                <span className="routing-mode-copy">
                  <span className="routing-mode-title">{opt.label}</span>
                  <span className="routing-mode-desc">{opt.desc}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        {bypassMode === "all" && (
          <div className="alert" role="note" style={{ margin: 0 }}>
            <IconInfoCircle size={16} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span style={{ fontSize: 12.5 }}>{t("bypassAllIgnoredBanner")}</span>
          </div>
        )}

        {bypassMode === "exclude" && (
          <div className="connect-panel-box">
            <div className="field">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={bypassRuGeoIp}
                  aria-describedby="hint-ru-geoip"
                  onChange={(e) => {
                    applyImmediate({
                      bypassMode,
                      bypassRules,
                      whitelistRules,
                      bypassRuGeoIp: e.target.checked,
                    });
                  }}
                />
                <span>{t("bypassRuGeoIpLabel")}</span>
              </label>
              <span id="hint-ru-geoip" className="field-hint">
                {t("bypassRuGeoIpHint")} ({t("bypassRuGeoIpMetaPrefix")}{" "}
                <strong className="mono">{geoInfo.prefixCount.toLocaleString()}</strong>{" "}
                {t("bypassRuGeoIpMetaSuffix")} · {geoInfo.updatedAt})
              </span>
            </div>
          </div>
        )}

        {bypassMode === "whitelist" && (
          <div
            className="alert warn"
            role="note"
            style={{ margin: 0, flexDirection: "column", alignItems: "flex-start" }}
          >
            <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
              <IconInfoCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span style={{ fontSize: 12.5 }}>{t("bypassWhitelistCdnNote")}</span>
            </div>
            <ActionTip tip={t("bypassLoadBlockedTooltip")} align="start">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void handleLoadBlockedPreset()}
              >
                <IconSparkles size={14} aria-hidden="true" />
                {t("bypassLoadBlockedPresetBtn")}
              </button>
            </ActionTip>
          </div>
        )}

        {bypassMode !== "all" && (
          <div className="field">
            <label htmlFor="bypass-rules-box">
              {bypassMode === "whitelist"
                ? t("bypassWhitelistRulesLabel")
                : t("bypassRulesLabel")}
            </label>
            <textarea
              id="bypass-rules-box"
              className="textarea"
              style={{ minBlockSize: 200 }}
              spellCheck={false}
              aria-invalid={rulesError ? "true" : "false"}
              aria-describedby={rulesError ? "err-bypass-rules" : "hint-bypass-rules"}
              placeholder={
                bypassMode === "whitelist"
                  ? t("bypassWhitelistPlaceholder")
                  : t("bypassRulesPlaceholder")
              }
              value={activeRulesValue}
              onChange={(e) => handleRulesTextChange(e.target.value)}
              onBlur={handleRulesBlur}
            />
            {rulesError ? (
              <span id="err-bypass-rules" className="error-msg">
                <IconAlertCircle size={14} aria-hidden="true" />
                {rulesError}
              </span>
            ) : (
              <span id="hint-bypass-rules" className="field-hint">
                <IconRoute size={13} aria-hidden="true" /> {t("bypassSeparateListsNote")}{" "}
                {t("bypassRefreshHint")}
              </span>
            )}
          </div>
        )}

        <div className="row-actions" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
          <ActionTip tip={t("bypassTestTooltip")} align="start">
            <button
              type="button"
              className="btn"
              disabled={testing || bypassMode === "all"}
              onClick={handleTest}
            >
              <IconTestPipe size={16} aria-hidden="true" />
              {testing ? t("bypassTestingLabel") : t("bypassTestBtn")}
            </button>
          </ActionTip>
          {bypassMode !== "all" && (
            <span className="field-hint">{t("bypassTestInlineHint")}</span>
          )}
        </div>
      </div>

      {preview && (
        <div className="card">
          <div className="card-title">
            <span>
              {t("bypassPreviewTitle")} ({previewCidrs.length})
            </span>
            <div className="row-actions">
              {preview.truncated && (
                <span className="badge warn">{t("bypassTruncatedBadge")}</span>
              )}
              {hiddenPreviewCount > 0 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowAllPreview(true)}
                >
                  {t("bypassPreviewShowAllBtn")} ({previewCidrs.length})
                </button>
              )}
            </div>
          </div>
          {bypassMode === "exclude" && bypassRuGeoIp && (
            <div className="alert ok" style={{ marginBottom: 10 }}>
              <span>
                {t("bypassPreviewRuIncluded")}{" "}
                <strong className="mono">{geoInfo.prefixCount.toLocaleString()}</strong>{" "}
                IPv4 CIDR ({geoInfo.source})
              </span>
            </div>
          )}
          {preview.unresolved && preview.unresolved.length > 0 && (
            <div className="alert warn">
              {t("bypassUnresolvedPrefix")} {preview.unresolved.join(", ")}
            </div>
          )}
          <div
            className="mono"
            style={{ fontSize: 12.5, lineHeight: 1.6, wordBreak: "break-all" }}
          >
            {visiblePreviewCidrs.join(", ") || t("bypassNoActiveRules")}
            {hiddenPreviewCount > 0 &&
              ` ... (+${hiddenPreviewCount} ${t("bypassPreviewMoreSuffix")})`}
          </div>
        </div>
      )}
    </div>
  );
}
