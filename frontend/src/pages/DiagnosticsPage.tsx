import { useEffect, useState } from "react";
import {
  IconAlertTriangle,
  IconBug,
  IconCheck,
  IconLock,
  IconLogin,
  IconPlayerPlay,
  IconPlayerStop,
  IconWorldSearch,
} from "@tabler/icons-react";
import {
  api,
  DiagEvent,
  DNSProbeResult,
  HashCheckResult,
  onEvent,
  Profile,
  Settings,
  TunnelStatus,
  VKAuthState,
} from "../lib/api";
import {
  DNS_PROVIDER_OPTIONS,
  formatDnsProviderOption,
} from "../lib/dnsPresets";
import { Lang, useT } from "../lib/i18n";
import { ActionTip } from "../components/ActionTip";
import { ServerCheckView } from "../components/ServerCheckModal";

interface DiagnosticsPageProps {
  lang: Lang;
  settings: Settings;
  profiles: Profile[];
  tunnel: TunnelStatus;
  vkAuth: VKAuthState;
  onUpdateSettings?: (next: Settings) => Promise<void>;
  onToast: (msg: string) => void;
}

type DiagTab = "netdiag" | "hashes" | "dns";

export function DiagnosticsPage({
  lang,
  settings,
  profiles,
  tunnel,
  vkAuth,
  onUpdateSettings,
  onToast,
}: DiagnosticsPageProps) {
  const t = useT(lang);
  const isBusy = tunnel.state === "connected" || tunnel.state === "connecting";
  const [tab, setTab] = useState<DiagTab>("netdiag");

  // Tab 1: NetDiag
  const [diagProfileId, setDiagProfileId] = useState(
    () => settings.activeProfileId || profiles[0]?.id || "",
  );
  const [diagRunning, setDiagRunning] = useState(false);
  const [steps, setSteps] = useState<DiagEvent[]>([]);
  const [verdict, setVerdict] = useState<DiagEvent | null>(null);
  const [diagCheckedAt, setDiagCheckedAt] = useState<Date | null>(null);

  // Tab 2: Hash Checker (never runs in "teams" mode; uses VK Account if signed in, or Anonymous check)
  const [hashesInput, setHashesInput] = useState(() => {
    const active = profiles.find((p) => p.id === settings.activeProfileId) ?? profiles[0];
    return (active?.hashes ?? []).join("\n");
  });
  const [hashCheckAuthMode, setHashCheckAuthMode] = useState<"account" | "anonymous">(() =>
    vkAuth.loggedIn || settings.vkAuthMode === "account" ? "account" : "anonymous",
  );
  const [hashResults, setHashResults] = useState<HashCheckResult[]>([]);
  const [checkingHashes, setCheckingHashes] = useState(false);

  // Tab 3: DNS / DoH Probe
  const [dnsTarget, setDnsTarget] = useState(settings.goDns || "yandex");
  const [dnsResult, setDnsResult] = useState<DNSProbeResult | null>(null);
  const [probingDns, setProbingDns] = useState(false);

  useEffect(() => {
    if (vkAuth.loggedIn) {
      setHashCheckAuthMode("account");
    }
  }, [vkAuth.loggedIn]);

  useEffect(() => {
    const offDiag = onEvent<DiagEvent>("diag:event", (ev) => {
      if (!ev) return;
      if (ev.ev === "step" && ev.step) {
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
        setDiagCheckedAt(new Date());
        setDiagRunning(false);
      } else if (ev.ev === "start" || ev.ev === "run_start") {
        setSteps([]);
        setVerdict(null);
        setDiagRunning(true);
      } else if (ev.ev === "end") {
        setDiagRunning(false);
      }
    });
    const offHash = onEvent<HashCheckResult>("hashcheck:progress", (res) => {
      if (!res) return;
      setHashResults((prev) => {
        const next = prev.filter((x) => x.index !== res.index);
        next.push(res);
        next.sort((a, b) => a.index - b.index);
        return next;
      });
    });
    return () => {
      offDiag();
      offHash();
    };
  }, []);

  const handleRunDiag = async () => {
    if (isBusy) return;
    const pid = diagProfileId || settings.activeProfileId || profiles[0]?.id;
    if (!pid) {
      onToast(t("diagPickProfileToast"));
      return;
    }
    setSteps([]);
    setVerdict(null);
    setDiagCheckedAt(null);
    setDiagRunning(true);
    try {
      await api.diagnostics.StartDiagnostics(pid);
    } catch (err) {
      setDiagRunning(false);
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleApplyDiagAction = async (act: string) => {
    if (!onUpdateSettings) return;
    let next: Settings | null = null;
    if (act === "switch_tcp") next = { ...settings, turnTransport: "tcp" };
    else if (act === "switch_udp") next = { ...settings, turnTransport: "udp" };
    else if (act === "switch_raw") next = { ...settings, mode: "rawtun", noDtls: true };
    else if (act === "switch_wg") next = { ...settings, mode: "vpn", noDtls: false };
    else if (act.startsWith("use_turn:")) {
      const host = act.slice("use_turn:".length).trim();
      if (host) next = { ...settings, turnHosts: host };
    }
    if (!next) return;
    await onUpdateSettings(next);
    onToast(t("diagActionAppliedToast"));
    void handleRunDiag();
  };

  const handleCheckHashes = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy || !hashesInput.trim()) return;
    setHashResults([]);
    setCheckingHashes(true);
    try {
      const res = await api.diagnostics.CheckHashes(
        hashesInput,
        hashCheckAuthMode,
        settings.vkAnonPath,
        settings.captchaMode,
      );
      setHashResults(res ?? []);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingHashes(false);
    }
  };

  const handleProbeDNS = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    setProbingDns(true);
    try {
      const res = await api.diagnostics.ProbeDNS(dnsTarget, settings.dnsFallback);
      setDnsResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingDns(false);
    }
  };

  const selectedDiagProfile =
    profiles.find((p) => p.id === diagProfileId) ??
    profiles.find((p) => p.id === settings.activeProfileId) ??
    profiles[0] ??
    null;
  const hasAnonAuthError = hashResults.some((r) => r.status === "auth");

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navDiagnostics")}</h1>
          <p className="page-subtitle">{t("diagSubtitle")}</p>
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
            <span>{t("diagLockedBanner")}</span>
          </div>
        </div>
      )}

      <div className="tablist" role="tablist" aria-label={t("diagTablistAria")}>
        <button
          type="button"
          role="tab"
          id="tab-netdiag"
          className="tab-btn"
          aria-selected={tab === "netdiag"}
          onClick={() => setTab("netdiag")}
        >
          {t("runDiag")}
        </button>
        <button
          type="button"
          role="tab"
          id="tab-hashes"
          className="tab-btn"
          aria-selected={tab === "hashes"}
          onClick={() => setTab("hashes")}
        >
          {t("checkHashes")}
        </button>
        <button
          type="button"
          role="tab"
          id="tab-dns"
          className="tab-btn"
          aria-selected={tab === "dns"}
          onClick={() => setTab("dns")}
        >
          {t("dnsProbe")}
        </button>
      </div>

      <div role="tabpanel" aria-labelledby="tab-netdiag" hidden={tab !== "netdiag"}>
        <div className="card">
          <div className="row-actions" style={{ justifyContent: "space-between" }}>
            <div className="field" style={{ flex: "1 1 260px" }}>
              <label htmlFor="diag-prof">{t("diagProfileLabel")}</label>
              <select
                id="diag-prof"
                className="select"
                disabled={isBusy}
                value={diagProfileId}
                onChange={(e) => setDiagProfileId(e.target.value)}
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.serverAddr})
                  </option>
                ))}
              </select>
            </div>
            <div className="row-actions" style={{ alignSelf: "flex-end" }}>
              {diagRunning ? (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    void api.diagnostics.StopDiagnostics();
                    setDiagRunning(false);
                  }}
                >
                  <IconPlayerStop size={16} /> {t("stopDiag")}
                </button>
              ) : (
                <ActionTip tip={t("diagStartTooltip")} align="end">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={isBusy}
                    onClick={handleRunDiag}
                  >
                    <IconPlayerPlay size={16} /> {t("diagStartBtn")}
                  </button>
                </ActionTip>
              )}
            </div>
          </div>
        </div>

        <div className="card">
          {steps.length === 0 && !verdict && !diagRunning ? (
            <p style={{ margin: 0, color: "var(--text-muted)" }}>{t("diagEmptyHint")}</p>
          ) : (
            <ServerCheckView
              lang={lang}
              profile={selectedDiagProfile}
              settings={settings}
              running={diagRunning}
              steps={steps}
              verdict={verdict}
              checkedAt={diagCheckedAt}
              onRunAgain={() => void handleRunDiag()}
              onStop={() => {
                void api.diagnostics.StopDiagnostics();
                setDiagRunning(false);
              }}
              onApplyAction={onUpdateSettings ? handleApplyDiagAction : undefined}
            />
          )}
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-hashes" hidden={tab !== "hashes"}>
        <form className="card form-stack" onSubmit={handleCheckHashes}>
          <fieldset className="settings-lock-fieldset form-stack" disabled={isBusy || checkingHashes}>
            <legend className="visually-hidden">{t("checkHashes")}</legend>

            <fieldset className="radio-group">
              <legend>{t("hashCheckModeLegend")}</legend>
              <label className="radio-chip">
                <input
                  type="radio"
                  name="hash-check-auth"
                  value="account"
                  checked={hashCheckAuthMode === "account"}
                  onChange={() => setHashCheckAuthMode("account")}
                />
                {t("hashCheckAccountModeOpt")}
              </label>
              <label className="radio-chip">
                <input
                  type="radio"
                  name="hash-check-auth"
                  value="anonymous"
                  checked={hashCheckAuthMode === "anonymous"}
                  onChange={() => setHashCheckAuthMode("anonymous")}
                />
                {t("hashCheckAnonModeOpt")}
              </label>
            </fieldset>

            <span className="field-hint">
              {vkAuth.loggedIn ? t("hashCheckAutoAccountNote") : t("hashCheckAnonNote")}
            </span>

            <div className="field">
              <label htmlFor="hash-input">{t("hashesInputLabel")}</label>
              <textarea
                id="hash-input"
                className="textarea"
                spellCheck={false}
                placeholder="https://vk.com/call/join/..."
                value={hashesInput}
                onChange={(e) => setHashesInput(e.target.value)}
              />
            </div>

            <div className="row-actions" style={{ justifyContent: "space-between" }}>
              <ActionTip tip={t("hashesVerifyTooltip")} align="start">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={isBusy || checkingHashes}
                >
                  <IconCheck size={16} />
                  {checkingHashes ? t("checkingHashesLabel") : t("hashesBtn")}
                </button>
              </ActionTip>
              {!vkAuth.loggedIn && (
                <button
                  type="button"
                  className="btn"
                  disabled={isBusy}
                  onClick={() => api.auth.OpenVKLogin()}
                >
                  <IconLogin size={15} /> {t("vkSignIn")}
                </button>
              )}
            </div>
          </fieldset>
        </form>

        {hasAnonAuthError && !vkAuth.loggedIn && (
          <div className="alert warn" role="note" style={{ marginBlockStart: 12 }}>
            <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
              <IconAlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{t("hashCheckNeedAuthBanner")}</span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={isBusy}
              onClick={() => api.auth.OpenVKLogin()}
            >
              <IconLogin size={14} /> {t("vkSignIn")}
            </button>
          </div>
        )}

        {hashResults.length > 0 && (
          <div className="card">
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>{t("colHash")}</th>
                    <th>{t("colStatus")}</th>
                    <th>{t("colMessage")}</th>
                  </tr>
                </thead>
                <tbody>
                  {hashResults.map((r) => (
                    <tr key={r.index}>
                      <th>{r.index + 1}</th>
                      <td data-label={t("colHash")} className="mono">
                        {r.hash}
                      </td>
                      <td data-label={t("colStatus")}>
                        <span
                          className={`badge ${
                            r.status === "ok"
                              ? "ok"
                              : r.status === "captcha" || r.status === "limited" || r.status === "auth"
                                ? "warn"
                                : "err"
                          }`}
                        >
                          {r.status}
                        </span>
                      </td>
                      <td data-label={t("colMessage")}>{r.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      <div role="tabpanel" aria-labelledby="tab-dns" hidden={tab !== "dns"}>
        <form className="card form-stack" onSubmit={handleProbeDNS}>
          <fieldset className="settings-lock-fieldset field" disabled={isBusy || probingDns}>
            <legend className="visually-hidden">{t("dnsProbe")}</legend>
            <label htmlFor="dns-preset">{t("dnsPresetLabel")}</label>
            <div className="input-with-toggle">
              <input
                id="dns-preset"
                className="input mono"
                list="dns-presets-list"
                spellCheck={false}
                value={dnsTarget}
                onChange={(e) => setDnsTarget(e.target.value)}
              />
              <datalist id="dns-presets-list">
                {DNS_PROVIDER_OPTIONS.filter(
                  (o) => o.value !== "custom" && o.value !== "doh",
                ).map((o) => {
                  const fmt = formatDnsProviderOption(o, lang);
                  return (
                    <option key={o.value} value={o.value}>
                      {fmt.label} ({fmt.detail})
                    </option>
                  );
                })}
              </datalist>
              <ActionTip tip={t("probeDnsTooltip")} align="end">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={isBusy || probingDns}
                >
                  <IconWorldSearch size={16} />
                  {probingDns ? t("probingDnsLabel") : t("probeDnsBtn")}
                </button>
              </ActionTip>
            </div>
          </fieldset>
          {dnsResult && (
            <div className={`alert ${dnsResult.error ? "err" : "ok"}`}>
              <div>
                <strong>
                  <IconBug size={15} /> {dnsResult.goDns} → {dnsResult.target} (
                  {dnsResult.durationMs} ms)
                </strong>
                <div className="mono" style={{ marginTop: 4 }}>
                  {dnsResult.error
                    ? dnsResult.error
                    : (dnsResult.addrs ?? []).join(", ") || t("noDnsRecords")}
                </div>
              </div>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
