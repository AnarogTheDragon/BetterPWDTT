import { useEffect, useState } from "react";
import { IconCheck, IconLock, IconRoute, IconTestPipe } from "@tabler/icons-react";
import { api, BypassBuildResult, Settings, TunnelStatus } from "../lib/api";
import { Lang, useT } from "../lib/i18n";

interface BypassPageProps {
  lang: Lang;
  settings: Settings;
  tunnel: TunnelStatus;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
}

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
  const [preview, setPreview] = useState<BypassBuildResult | null>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    setBypassMode(settings.bypassMode);
    setBypassRules(settings.bypassRules);
  }, [settings.bypassMode, settings.bypassRules, isBusy]);

  const handleTest = async () => {
    setTesting(true);
    try {
      const res = await api.diagnostics.TestBypassRules(bypassRules);
      setPreview(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    try {
      await onUpdateSettings({ ...settings, bypassMode, bypassRules });
      onToast(t("bypassSavedToast"));
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div>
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

      <form className="card form-stack" onSubmit={handleSave}>
        <fieldset className="settings-lock-fieldset form-stack" disabled={isBusy}>
          <legend className="visually-hidden">{t("navBypass")}</legend>
          <fieldset className="radio-group">
            <legend>{t("bypassModeLegend")}</legend>
            {[
              { val: "all", label: t("bypassModeAll") },
              { val: "exclude", label: t("bypassModeExclude") },
              { val: "whitelist", label: t("bypassModeWhitelist") },
            ].map((opt) => (
              <label key={opt.val} className="radio-chip">
                <input
                  type="radio"
                  name="bypass-mode"
                  value={opt.val}
                  checked={bypassMode === opt.val}
                  onChange={() => setBypassMode(opt.val)}
                />
                {opt.label}
              </label>
            ))}
          </fieldset>

          <div className="field">
            <label htmlFor="bypass-rules-box">{t("bypassRulesLabel")}</label>
            <textarea
              id="bypass-rules-box"
              className="textarea"
              style={{ minBlockSize: 210 }}
              spellCheck={false}
              placeholder={t("bypassRulesPlaceholder")}
              value={bypassRules}
              onChange={(e) => setBypassRules(e.target.value)}
            />
            <span className="field-hint">
              <IconRoute size={13} /> {t("bypassRefreshHint")}
            </span>
          </div>
        </fieldset>

        <div className="row-actions" style={{ justifyContent: "space-between" }}>
          <button type="button" className="btn" disabled={testing} onClick={handleTest}>
            <IconTestPipe size={16} />
            {testing ? t("bypassTestingLabel") : t("bypassTestBtn")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={isBusy}>
            <IconCheck size={16} /> {t("bypassSaveBtn")}
          </button>
        </div>
      </form>

      {preview && (
        <div className="card">
          <div className="card-title">
            <span>
              {t("bypassPreviewTitle")} ({(preview.cidrs ?? []).length})
            </span>
            {preview.truncated && (
              <span className="badge warn">{t("bypassTruncatedBadge")}</span>
            )}
          </div>
          {preview.unresolved && preview.unresolved.length > 0 && (
            <div className="alert warn">
              {t("bypassUnresolvedPrefix")} {preview.unresolved.join(", ")}
            </div>
          )}
          <div
            className="mono"
            style={{ fontSize: 12.5, lineHeight: 1.6, wordBreak: "break-all" }}
          >
            {(preview.cidrs ?? []).join(", ") || t("bypassNoActiveRules")}
          </div>
        </div>
      )}
    </div>
  );
}
