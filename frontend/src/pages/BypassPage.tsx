import { useState } from "react";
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
      onToast("Правила маршрутизации сохранены");
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navBypass")}</h1>
          <p className="page-subtitle">
            Раздельное туннелирование по IP, CIDR, IPv4-шаблонам и доменам (без .exe перехвата)
          </p>
        </div>
      </div>

      <form className="card form-stack" onSubmit={handleSave}>
        <fieldset className="radio-group">
          <legend>Режим маршрутизации трафика</legend>
          {[
            { val: "all", label: "Весь трафик через VPN" },
            { val: "exclude", label: "Обходить указанные адреса (Bypass / Напрямую)" },
            { val: "whitelist", label: "Пускать через VPN только указанные (Whitelist)" },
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
          <label htmlFor="bypass-rules-box">
            Правила (по одному на строке; # для комментариев; макс. 100 правил / 400 IPv4 маршрутов)
          </label>
          <textarea
            id="bypass-rules-box"
            className="textarea"
            style={{ minBlockSize: 210 }}
            spellCheck={false}
            placeholder={"# Локальные сети и сервисы\n192.168.*.*\n77.88.0.0/18\ngosuslugi.ru\n*.yandex.ru"}
            value={bypassRules}
            onChange={(e) => setBypassRules(e.target.value)}
          />
          <span className="field-hint">
            <IconRoute size={13} /> Домены резолвятся при старте туннеля и автоматически обновляются каждые 20 минут.
          </span>
        </div>

        <div className="row-actions" style={{ justifyContent: "space-between" }}>
          <button type="button" className="btn" disabled={testing} onClick={handleTest}>
            <IconTestPipe size={16} />
            {testing ? "Резолв..." : "Проверить и резолвить"}
          </button>
          <button type="submit" className="btn btn-primary">
            <IconCheck size={16} /> Сохранить правила
          </button>
        </div>
      </form>

      {preview && (
        <div className="card">
          <div className="card-title">
            <span>Предпросмотр маршрутов ({(preview.cidrs ?? []).length})</span>
            {preview.truncated && <span className="badge warn">Ограничено 400 CIDR</span>}
          </div>
          {preview.unresolved && preview.unresolved.length > 0 && (
            <div className="alert warn">
              Не удалось резолвить: {preview.unresolved.join(", ")}
            </div>
          )}
          <div className="mono" style={{ fontSize: 12.5, lineHeight: 1.6, wordBreak: "break-all" }}>
            {(preview.cidrs ?? []).join(", ") || "Нет активных правил"}
          </div>
        </div>
      )}
    </div>
  );
}
