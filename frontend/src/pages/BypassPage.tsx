import { useEffect, useState } from "react";
import { IconCheck, IconRoute, IconTestPipe } from "@tabler/icons-react";
import { api, BypassBuildResult, Settings } from "../lib/api";
import { Lang, useT } from "../lib/i18n";

interface BypassPageProps {
  lang: Lang;
  settings: Settings;
  onUpdateSettings: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
}

export function BypassPage({
  lang,
  settings,
  onUpdateSettings,
  onToast,
}: BypassPageProps) {
  const t = useT(lang);
  const [bypassMode, setBypassMode] = useState(settings.bypassMode);
  const [bypassRules, setBypassRules] = useState(settings.bypassRules);
  const [preview, setPreview] = useState<BypassBuildResult | null>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    setBypassMode(settings.bypassMode);
    setBypassRules(settings.bypassRules);
  }, [settings.bypassMode, settings.bypassRules]);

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
      </div>

      <form className="card form-stack" onSubmit={handleSave}>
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

        <div className="row-actions" style={{ justifyContent: "space-between" }}>
          <button type="button" className="btn" disabled={testing} onClick={handleTest}>
            <IconTestPipe size={16} />
            {testing ? t("bypassTestingLabel") : t("bypassTestBtn")}
          </button>
          <button type="submit" className="btn btn-primary">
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
