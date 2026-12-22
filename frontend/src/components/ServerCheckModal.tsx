import { useCallback, useEffect, useRef, useState } from "react";
import {
  IconAlertTriangle,
  IconCheck,
  IconCopy,
  IconLoader2,
  IconMinus,
  IconPlayerStop,
  IconRefresh,
  IconX,
} from "@tabler/icons-react";
import { api, DiagEvent, onEvent, Profile, Settings } from "../lib/api";
import { Lang, useT } from "../lib/i18n";
import { resolveEffectiveEndpoint } from "../lib/ports";
import { ModalDialog } from "./ModalDialog";
import { ServerFlag } from "./ServerFlag";

export interface ServerCheckViewProps {
  lang: Lang;
  profile: Profile | null;
  settings: Settings;
  running: boolean;
  steps: DiagEvent[];
  verdict: DiagEvent | null;
  checkedAt: Date | null;
  onRunAgain: () => void;
  onStop: () => void;
  onApplyAction?: (action: string) => Promise<void>;
}

function formatModeLabel(modeFact: string | undefined, fallbackListener: string): string {
  const m = (modeFact || fallbackListener || "dtls").toLowerCase();
  if (m === "raw") return "Raw";
  if (m === "direct") return "Direct";
  return "WG (DTLS)";
}

function formatClockTime(d: Date, lang: Lang): string {
  try {
    return d.toLocaleTimeString(lang === "ru" ? "ru-RU" : "en-US", {
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return "";
  }
}

function buildPlainTextReport(
  profile: Profile | null,
  modeLabel: string,
  steps: DiagEvent[],
  verdict: DiagEvent | null,
  checkedAt: Date | null,
  lang: Lang,
): string {
  const lines: string[] = [];
  const name = profile?.name || "Server";
  const when = checkedAt ? checkedAt.toLocaleString(lang === "ru" ? "ru-RU" : "en-US") : "";
  lines.push(`BetterPWDTT Server Check: ${name}${when ? ` (${when})` : ""}`);
  if (verdict) {
    lines.push(`Verdict [${verdict.sev || verdict.code}]: ${verdict.title}`);
    if (verdict.text) lines.push(verdict.text);
  }
  if (steps.length > 0) {
    lines.push("");
    lines.push("Steps:");
    for (const s of steps) {
      const mark =
        s.state === "ok"
          ? "[OK]"
          : s.state === "fail" || s.state === "error"
            ? "[FAIL]"
            : s.state === "warn"
              ? "[WARN]"
              : s.state === "skip"
                ? "[SKIP]"
                : "[...]";
      lines.push(`  ${mark} ${s.title || s.step}: ${s.text || ""}`);
    }
  }
  const facts = verdict?.facts ?? {};
  lines.push("");
  lines.push(`Server: ${facts.server || profile?.serverAddr || "-"}`);
  lines.push(`Mode: ${modeLabel}`);
  if (facts.turn) {
    const tr = facts.transport ? ` (${facts.transport.toUpperCase()})` : "";
    lines.push(`VK TURN: ${facts.turn}${tr}`);
  }
  if (facts.rtt_ms) {
    lines.push(`Latency: ${facts.rtt_ms} ms`);
  }
  if (facts.dk) {
    lines.push(`Server diag key: ${facts.dk}`);
  }
  return lines.join("\n");
}

async function copyTextSafe(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to execCommand below
  }
  const prev = document.activeElement as HTMLElement | null;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.append(ta);
  ta.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    ta.remove();
    prev?.focus?.({ preventScroll: true });
  }
}

export function ServerCheckView({
  lang,
  profile,
  settings,
  running,
  steps,
  verdict,
  checkedAt,
  onRunAgain,
  onStop,
  onApplyAction,
}: ServerCheckViewProps) {
  const t = useT(lang);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [copyAnnouncement, setCopyAnnouncement] = useState("");
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastAnnRef = useRef("");

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const effectiveMode = profile?.modeOverride || settings.mode;
  const effectiveNoDtls =
    profile?.noDtlsOverride === "true"
      ? true
      : profile?.noDtlsOverride === "false"
        ? false
        : settings.noDtls || effectiveMode === "rawtun";
  const resolved = resolveEffectiveEndpoint(profile, settings, effectiveMode, effectiveNoDtls);

  const facts = verdict?.facts ?? {};
  const modeLabel = formatModeLabel(facts.mode, resolved.listener);
  const activeStep = [...steps].reverse().find((s) => s.state === "run") ?? steps[steps.length - 1];
  const hasDiagKey =
    facts.dk === "true" || (facts.dk === undefined && Boolean(profile?.diagKey));
  const turnFact = facts.turn
    ? `${facts.turn}${facts.transport ? ` · ${facts.transport.toUpperCase()}` : ""}`
    : "";

  const handleCopyReport = async () => {
    const report = buildPlainTextReport(profile, modeLabel, steps, verdict, checkedAt, lang);
    const ok = await copyTextSafe(report);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    setCopyState(ok ? "copied" : "failed");
    let msg = ok ? t("diagReportCopied") : t("diagReportCopyFailed");
    if (msg === lastAnnRef.current) msg += "\u00A0";
    lastAnnRef.current = msg;
    setCopyAnnouncement(msg);
    copyTimerRef.current = setTimeout(() => {
      setCopyState("idle");
      setCopyAnnouncement("");
    }, 2200);
  };

  const actionLabel = (act: string): string | null => {
    if (act === "switch_tcp") return t("diagActionSwitchTcp");
    if (act === "switch_udp") return t("diagActionSwitchUdp");
    if (act === "switch_raw") return t("diagActionSwitchRaw");
    if (act === "switch_wg") return t("diagActionSwitchWg");
    if (act.startsWith("use_turn:")) {
      return `${t("diagActionPinTurn")} ${act.slice("use_turn:".length)}`;
    }
    return null;
  };

  const quickActions = (verdict?.actions ?? []).filter((a) => actionLabel(a) !== null);

  return (
    <div className="form-stack">
      {/* Live progress / final verdict banner */}
      {running ? (
        <div className="diag-verdict running" role="status" aria-live="polite">
          <div className="diag-verdict-icon running" aria-hidden="true">
            <IconLoader2 size={20} className="spin" />
          </div>
          <div className="diag-verdict-copy">
            <div className="diag-verdict-title">{t("diagCheckingTitle")}</div>
            <div className="diag-verdict-text">
              {activeStep
                ? `${activeStep.title || activeStep.step}: ${activeStep.text || ""}`
                : t("diagStartingSubtitle")}
            </div>
          </div>
        </div>
      ) : verdict ? (
        <div
          className={`diag-verdict ${
            verdict.sev === "ok" ? "ok" : verdict.sev === "warn" ? "warn" : "err"
          }`}
          role="status"
          aria-live="polite"
        >
          <div
            className={`diag-verdict-icon ${
              verdict.sev === "ok" ? "ok" : verdict.sev === "warn" ? "warn" : "err"
            }`}
            aria-hidden="true"
          >
            {verdict.sev === "ok" ? (
              <IconCheck size={20} />
            ) : (
              <IconAlertTriangle size={20} />
            )}
          </div>
          <div className="diag-verdict-copy">
            <div className="diag-verdict-title">{verdict.title}</div>
            {verdict.text && <div className="diag-verdict-text">{verdict.text}</div>}
            {onApplyAction && quickActions.length > 0 && (
              <div className="row-actions" style={{ marginBlockStart: 8 }}>
                {quickActions.map((act) => (
                  <button
                    key={act}
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void onApplyAction(act)}
                  >
                    {actionLabel(act)}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* Vertical step-by-step timeline */}
      {steps.length > 0 && (
        <ol className="diag-timeline" aria-label={t("diagTimelineAria")}>
          {steps.map((st, idx) => {
            const stateCls =
              st.state === "ok"
                ? "ok"
                : st.state === "fail" || st.state === "error"
                  ? "err"
                  : st.state === "warn"
                    ? "warn"
                    : st.state === "skip"
                      ? "skip"
                      : "run";
            const isLast = idx === steps.length - 1;
            return (
              <li key={st.step || idx} className={`diag-step${isLast ? " is-last" : ""}`}>
                <span className={`diag-step-dot ${stateCls}`} aria-hidden="true">
                  {stateCls === "ok" ? (
                    <IconCheck size={14} />
                  ) : stateCls === "err" ? (
                    <IconX size={14} />
                  ) : stateCls === "warn" ? (
                    <IconAlertTriangle size={13} />
                  ) : stateCls === "skip" ? (
                    <IconMinus size={13} />
                  ) : (
                    <IconLoader2 size={14} className="spin" />
                  )}
                </span>
                <div className="diag-step-body">
                  <div className="diag-step-title">{st.title || st.step}</div>
                  {st.text && <div className="diag-step-detail">{st.text}</div>}
                </div>
              </li>
            );
          })}
        </ol>
      )}

      {/* Summary facts card */}
      {(profile || verdict) && (
        <dl className="diag-facts">
          <div className="diag-fact-row">
            <dt>{t("diagFactServer")}</dt>
            <dd className="mono">{facts.server || resolved.targetAddr || "-"}</dd>
          </div>
          <div className="diag-fact-row">
            <dt>{t("diagFactMode")}</dt>
            <dd>{modeLabel}</dd>
          </div>
          {turnFact && (
            <div className="diag-fact-row">
              <dt>{t("diagFactTurn")}</dt>
              <dd className="mono">{turnFact}</dd>
            </div>
          )}
          {facts.rtt_ms && (
            <div className="diag-fact-row">
              <dt>{t("diagFactLatency")}</dt>
              <dd className="mono">
                {facts.rtt_ms} {lang === "ru" ? "мс" : "ms"}
              </dd>
            </div>
          )}
          <div className="diag-fact-row">
            <dt>{t("diagFactServerKey")}</dt>
            <dd>{hasDiagKey ? t("diagFactPresent") : t("diagFactAbsent")}</dd>
          </div>
        </dl>
      )}

      {/* Footer actions */}
      <div className="diag-footer">
        <div className="diag-copy-wrap">
          <button
            type="button"
            className="btn"
            data-copied={copyState === "copied" ? "" : undefined}
            data-failed={copyState === "failed" ? "" : undefined}
            onClick={handleCopyReport}
          >
            {copyState === "copied" ? (
              <IconCheck size={15} aria-hidden="true" />
            ) : (
              <IconCopy size={15} aria-hidden="true" />
            )}
            {t("diagCopyReportBtn")}
          </button>
          <span
            className={`diag-copy-status${copyAnnouncement ? " is-visible" : ""}`}
            role="status"
          >
            {copyAnnouncement}
          </span>
        </div>

        {running ? (
          <button type="button" className="btn btn-danger" onClick={onStop}>
            <IconPlayerStop size={15} aria-hidden="true" />
            {t("stopDiag")}
          </button>
        ) : (
          <button type="button" className="btn btn-primary" onClick={onRunAgain}>
            <IconRefresh size={15} aria-hidden="true" />
            {t("diagCheckAgainBtn")}
          </button>
        )}
      </div>
    </div>
  );
}

export interface ServerCheckModalProps {
  open: boolean;
  profile: Profile | null;
  lang: Lang;
  settings: Settings;
  onClose: () => void;
  onUpdateSettings?: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
}

export function ServerCheckModal({
  open,
  profile,
  lang,
  settings,
  onClose,
  onUpdateSettings,
  onToast,
}: ServerCheckModalProps) {
  const t = useT(lang);
  const [running, setRunning] = useState(false);
  const [steps, setSteps] = useState<DiagEvent[]>([]);
  const [verdict, setVerdict] = useState<DiagEvent | null>(null);
  const [checkedAt, setCheckedAt] = useState<Date | null>(null);
  const activeProfileIdRef = useRef<string>("");

  const startRun = useCallback(
    async (profileId: string) => {
      if (!profileId) return;
      activeProfileIdRef.current = profileId;
      setSteps([]);
      setVerdict(null);
      setCheckedAt(null);
      setRunning(true);
      try {
        await api.diagnostics.StartDiagnostics(profileId);
      } catch (err) {
        setRunning(false);
        const msg = err instanceof Error ? err.message : String(err);
        setVerdict({
          ev: "verdict",
          run: 0,
          code: "error",
          sev: "error",
          title: t("pingFailed"),
          text: msg,
        });
        onToast(msg);
      }
    },
    [onToast, t],
  );

  // Subscribe to live diag:event updates while modal is open
  useEffect(() => {
    if (!open) return;
    const off = onEvent<DiagEvent>("diag:event", (ev) => {
      if (!ev) return;
      if (ev.ev === "start" || ev.ev === "run_start") {
        setSteps([]);
        setVerdict(null);
        setRunning(true);
      } else if (ev.ev === "step" && ev.step) {
        setSteps((prev) => {
          const idx = prev.findIndex((x) => x.step === ev.step);
          if (idx >= 0) {
            const next = [...prev];
            next[idx] = ev;
            return next;
          }
          return [...prev, ev];
        });
      } else if (ev.ev === "verdict") {
        setVerdict(ev);
        setCheckedAt(new Date());
        setRunning(false);
      } else if (ev.ev === "end") {
        setRunning(false);
      }
    });
    return () => {
      off();
    };
  }, [open]);

  // Automatically start checking when opened for a profile
  useEffect(() => {
    if (open && profile?.id) {
      void startRun(profile.id);
    }
  }, [open, profile?.id, startRun]);

  const handleClose = useCallback(() => {
    if (running) {
      void api.diagnostics.StopDiagnostics();
      setRunning(false);
    }
    onClose();
  }, [onClose, running]);

  const handleApplyAction = async (act: string) => {
    if (!onUpdateSettings) return;
    let next: Settings | null = null;
    if (act === "switch_tcp") {
      next = { ...settings, turnTransport: "tcp" };
    } else if (act === "switch_udp") {
      next = { ...settings, turnTransport: "udp" };
    } else if (act === "switch_raw") {
      next = { ...settings, mode: "rawtun", noDtls: true };
    } else if (act === "switch_wg") {
      next = { ...settings, mode: "vpn", noDtls: false };
    } else if (act.startsWith("use_turn:")) {
      const host = act.slice("use_turn:".length).trim();
      if (host) {
        next = { ...settings, turnHosts: host };
      }
    }
    if (!next) return;
    await onUpdateSettings(next);
    onToast(t("diagActionAppliedToast"));
    if (profile?.id) {
      void startRun(profile.id);
    }
  };

  const titleText = profile ? profile.name : t("runDiag");
  const subtitle = running
    ? t("diagInProgressSubtitle")
    : checkedAt
      ? `${t("diagOnDemandLabel")} · ${formatClockTime(checkedAt, lang)}`
      : "";

  return (
    <ModalDialog
      open={open}
      onClose={handleClose}
      closeLabel={t("closeBtn")}
      title={titleText}
    >
      <div className="form-stack">
        {profile && (
          <div className="diag-modal-subhead">
            <ServerFlag name={profile.name} size={20} />
            <span className="field-hint">{subtitle || profile.serverAddr}</span>
          </div>
        )}
        <ServerCheckView
          lang={lang}
          profile={profile}
          settings={settings}
          running={running}
          steps={steps}
          verdict={verdict}
          checkedAt={checkedAt}
          onRunAgain={() => {
            if (profile?.id) void startRun(profile.id);
          }}
          onStop={() => {
            void api.diagnostics.StopDiagnostics();
            setRunning(false);
          }}
          onApplyAction={onUpdateSettings ? handleApplyAction : undefined}
        />
      </div>
    </ModalDialog>
  );
}
