import { useEffect, useMemo, useRef, useState } from "react";
import {
  IconCopy,
  IconFileDownload,
  IconFolderOpen,
  IconSearch,
  IconTrash,
} from "@tabler/icons-react";
import { api, LogEntry } from "../lib/api";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";

interface LogsPageProps {
  lang: Lang;
  logs: LogEntry[];
  verboseLogs: boolean;
  autoScroll: boolean;
  locked?: boolean;
  onUpdateLogPrefs: (verboseLogs: boolean, autoScroll: boolean) => Promise<void>;
  onClearLogs: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function LogsPage({
  lang,
  logs,
  verboseLogs,
  autoScroll,
  locked = false,
  onUpdateLogPrefs,
  onClearLogs,
  onToast,
}: LogsPageProps) {
  const t = useT(lang);
  const [filterText, setFilterText] = useState("");
  const [levelFilter, setLevelFilter] = useState("ALL");
  const boxRef = useRef<HTMLDivElement>(null);

  const visibleLogs = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return logs.filter((entry) => {
      if (levelFilter !== "ALL" && entry.level !== levelFilter) return false;
      if (!q) return true;
      return (
        entry.message.toLowerCase().includes(q) ||
        entry.level.toLowerCase().includes(q)
      );
    });
  }, [logs, filterText, levelFilter]);

  useEffect(() => {
    if (autoScroll && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [visibleLogs.length, autoScroll]);

  const handleCopy = async () => {
    const text = visibleLogs.map((l) => `[${l.time}] [${l.level}] ${l.message}`).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      onToast(t("copyLogsDone"));
    } catch {
      onToast(t("clipboardUnavailable"));
    }
  };

  const handleSaveBugReport = async () => {
    try {
      const lines = logs.slice(-250).map((l) => `[${l.time}] [${l.level}] ${l.message}`);
      const path = await api.settings.SaveBugReport(lines);
      onToast(`${t("bugReportSaved")} ${path}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleOpenLogsFolder = async () => {
    try {
      await api.settings.OpenLogsFolder();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="logs-page">
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navLogs")}</h1>
          <p className="page-subtitle">
            {t("logsSubtitlePrefix")} ({visibleLogs.length} {t("logsSubtitleCount")})
          </p>
        </div>
        <div className="row-actions">
          <ActionTip tip={t("copyLogsTooltip")} align="center">
            <button type="button" className="btn" onClick={handleCopy}>
              <IconCopy size={16} /> {t("copyBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("openLogsFolderTooltip")} align="center">
            <button type="button" className="btn" onClick={handleOpenLogsFolder}>
              <IconFolderOpen size={16} /> {t("openLogsFolderBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("bugReportTooltip")} align="end">
            <button type="button" className="btn" onClick={handleSaveBugReport}>
              <IconFileDownload size={16} /> {t("bugReportBtn")}
            </button>
          </ActionTip>
          <ActionTip tip={t("clearLogsTooltip")} align="end">
            <button type="button" className="btn btn-danger" onClick={onClearLogs}>
              <IconTrash size={16} /> {t("clearBtn")}
            </button>
          </ActionTip>
        </div>
      </div>

      <div className="card logs-card">
        <div className="logs-toolbar">
          <div className="row-actions">
            {["ALL", "INFO", "WARNING", "ERROR"].map((lvl) => (
              <button
                key={lvl}
                type="button"
                className={`btn ${levelFilter === lvl ? "btn-primary" : ""}`}
                onClick={() => setLevelFilter(lvl)}
              >
                {lvl}
              </button>
            ))}
            <label
              className="checkbox-row"
              style={{ marginInlineStart: 6 }}
              title={locked ? t("settingsLockedBanner") : undefined}
            >
              <input
                type="checkbox"
                disabled={locked}
                checked={autoScroll}
                onChange={(e) => {
                  void onUpdateLogPrefs(verboseLogs, e.target.checked);
                }}
              />
              <span>{t("autoScrollLabel")}</span>
            </label>
            <label
              className="checkbox-row"
              style={{ marginInlineStart: 6 }}
              title={locked ? t("settingsLockedBanner") : t("verboseLogsHint")}
            >
              <input
                type="checkbox"
                disabled={locked}
                checked={verboseLogs}
                onChange={(e) => {
                  void onUpdateLogPrefs(e.target.checked, autoScroll);
                }}
              />
              <span>{t("verboseLogsShortLabel")}</span>
            </label>
          </div>

          <search style={{ inlineSize: "min(280px, 100%)" }}>
            <div className="input-with-toggle">
              <IconSearch size={16} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
              <input
                type="search"
                className="input"
                aria-label={t("logsFilterAria")}
                placeholder={t("logsFilterPlaceholder")}
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
              />
            </div>
          </search>
        </div>

        <div ref={boxRef} className="log-console" role="log" aria-live="off">
          {visibleLogs.length === 0 ? (
            <div style={{ color: "var(--text-subtle)" }}>{t("logsEmpty")}</div>
          ) : (
            visibleLogs.map((entry, idx) => (
              <div key={`${entry.time}-${idx}`} className="log-line">
                <span className="log-time">{entry.time}</span>
                <span className={`log-lvl-${entry.level}`}>{entry.level}</span>
                <span className="log-msg">{entry.message}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
