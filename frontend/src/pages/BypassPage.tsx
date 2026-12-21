import { useEffect, useState } from "react";
import {
  IconCheck,
  IconFilter,
  IconGlobe,
  IconInfoCircle,
  IconLock,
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

export function BypassPage({
  lang,
  settings,
  tunnel,
  onUpdateSettings,
  onToast,
}: BypassPageProps) {
  const t = useT(lang);
  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";
  const [bypassMode, setBypassMode] = useState(settings.bypassMode);
  const [bypassRules, setBypassRules] = useState(settings.bypassRules);
  const [whitelistRules, setWhitelistRules] = useState(settings.whitelistRules ?? "");
  const [bypassRuGeoIp, setBypassRuGeoIp] = useState(Boolean(settings.bypassRuGeoIp));
  const [geoInfo, setGeoInfo] = useState<GeoIPRUInfo>(FALLBACK_GEOIP_RU);
  const [preview, setPreview] = useState<BypassBuildResult | null>(null);
  const [showAllPreview, setShowAllPreview] = useState(false);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    setBypassMode(settings.bypassMode);
    setBypassRules(settings.bypassRules);
    setWhitelistRules(settings.whitelistRules ?? "");
    setBypassRuGeoIp(Boolean(settings.bypassRuGeoIp));
  }, [
    settings.bypassMode,
    settings.bypassRules,
    settings.whitelistRules,
    settings.bypassRuGeoIp,
    isBusy,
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

  const persistRouting = async (
    nextMode: string,
    nextBypassRules: string,
    nextWhitelistRules: string,
    nextRuGeoIp: boolean,
    toastMsg: string,
  ) => {
    if (isBusy) return;
    const normalizedRu = nextMode === "exclude" ? nextRuGeoIp : false;
    setBypassMode(nextMode);
    setBypassRules(nextBypassRules);
    setWhitelistRules(nextWhitelistRules);
    setBypassRuGeoIp(normalizedRu);
    setPreview(null);
    setShowAllPreview(false);
    try {
      await onUpdateSettings({
        ...settings,
        bypassMode: nextMode,
        bypassRules: nextBypassRules,
        whitelistRules: nextWhitelistRules,
        bypassRuGeoIp: normalizedRu,
      });
      onToast(toastMsg);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleApplyAllPreset = () => {
    void persistRouting("all", bypassRules, whitelistRules, false, t("bypassPresetAppliedToast"));
  };

  const handleApplyRussiaPreset = () => {
    void persistRouting(
      "exclude",
      bypassRules,
      whitelistRules,
      true,
      t("bypassPresetAppliedToast"),
    );
  };

  const handleApplyWhitelistPreset = async () => {
    if (isBusy) return;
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
    await persistRouting(
      "whitelist",
      bypassRules,
      nextWhitelist,
      false,
      t("bypassPresetAppliedToast"),
    );
  };

  const handleLoadBlockedPreset = async () => {
    if (isBusy) return;
    try {
      const starter =
        typeof api.diagnostics.GetBlockedSitesPreset === "function"
          ? await api.diagnostics.GetBlockedSitesPreset()
          : "";
      if (starter) {
        setWhitelistRules(starter);
        setBypassMode("whitelist");
        setBypassRuGeoIp(false);
        setPreview(null);
        setShowAllPreview(false);
        onToast(t("bypassBlockedPresetLoadedToast"));
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const activeRulesValue = bypassMode === "whitelist" ? whitelistRules : bypassRules;
  const setActiveRulesValue = (nextVal: string) => {
    if (bypassMode === "whitelist") {
      setWhitelistRules(nextVal);
    } else {
      setBypassRules(nextVal);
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

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await persistRouting(
      bypassMode,
      bypassRules,
      whitelistRules,
      bypassRuGeoIp,
      t("bypassSavedToast"),
    );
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
        {isBusy && (
          <span className="badge warn">
            <IconLock size={13} aria-hidden="true" />
            {t("settingsLockedBadge")}
          </span>
        )}
      </div>

      {isBusy && (
        <div className="alert warn" role="status">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <IconLock size={16} style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>{t("settingsLockedBanner")}</span>
          </div>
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
            disabled={isBusy}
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
            disabled={isBusy}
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
            disabled={isBusy}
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

      {/* Detailed Mode & Custom Rules */}
      <form className="card form-stack" onSubmit={handleSave}>
        <fieldset className="settings-lock-fieldset form-stack" disabled={isBusy}>
          <legend className="visually-hidden">{t("navBypass")}</legend>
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
                      setBypassMode(opt.val);
                      setPreview(null);
                      setShowAllPreview(false);
                      if (opt.val !== "exclude") {
                        setBypassRuGeoIp(false);
                      }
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
                    onChange={(e) => setBypassRuGeoIp(e.target.checked)}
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
                  disabled={isBusy}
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
                placeholder={
                  bypassMode === "whitelist"
                    ? t("bypassWhitelistPlaceholder")
                    : t("bypassRulesPlaceholder")
                }
                value={activeRulesValue}
                onChange={(e) => setActiveRulesValue(e.target.value)}
              />
              <span className="field-hint">
                <IconRoute size={13} aria-hidden="true" /> {t("bypassSeparateListsNote")}{" "}
                {t("bypassRefreshHint")}
              </span>
            </div>
          )}
        </fieldset>

        <div className="row-actions" style={{ justifyContent: "space-between" }}>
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
          <ActionTip tip={t("bypassSaveTooltip")} align="end">
            <button type="submit" className="btn btn-primary" disabled={isBusy}>
              <IconCheck size={16} aria-hidden="true" /> {t("bypassSaveBtn")}
            </button>
          </ActionTip>
        </div>
        {bypassMode !== "all" && (
          <span className="field-hint">{t("bypassTestInlineHint")}</span>
        )}
      </form>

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
