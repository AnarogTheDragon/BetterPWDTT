import { useEffect, useState } from "react";
import {
  IconBug,
  IconCheck,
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
} from "../lib/api";
import { Lang, useT } from "../lib/i18n";

interface DiagnosticsPageProps {
  lang: Lang;
  settings: Settings;
  profiles: Profile[];
  onToast: (msg: string) => void;
}

type DiagTab = "netdiag" | "hashes" | "dns";

export function DiagnosticsPage({
  lang,
  settings,
  profiles,
  onToast,
}: DiagnosticsPageProps) {
  const t = useT(lang);
  const [tab, setTab] = useState<DiagTab>("netdiag");

  // Tab 1: NetDiag
  const [diagProfileId, setDiagProfileId] = useState(
    () => settings.activeProfileId || profiles[0]?.id || "",
  );
  const [diagRunning, setDiagRunning] = useState(false);
  const [steps, setSteps] = useState<Record<string, DiagEvent>>({});
  const [verdict, setVerdict] = useState<DiagEvent | null>(null);

  // Tab 2: Hash Checker
  const [hashesInput, setHashesInput] = useState(() => {
    const active = profiles.find((p) => p.id === settings.activeProfileId) ?? profiles[0];
    return (active?.hashes ?? []).join("\n");
  });
  const [hashResults, setHashResults] = useState<HashCheckResult[]>([]);
  const [checkingHashes, setCheckingHashes] = useState(false);

  // Tab 3: DNS / DoH Probe
  const [dnsTarget, setDnsTarget] = useState(settings.goDns || "yandex");
  const [dnsResult, setDnsResult] = useState<DNSProbeResult | null>(null);
  const [probingDns, setProbingDns] = useState(false);

  useEffect(() => {
    const offDiag = onEvent<DiagEvent>("diag:event", (ev) => {
      if (!ev) return;
      if (ev.ev === "step" && ev.step) {
        setSteps((prev) => ({ ...prev, [ev.step!]: ev }));
      } else if (ev.ev === "verdict") {
        setVerdict(ev);
        setDiagRunning(false);
      } else if (ev.ev === "run_start") {
        setSteps({});
        setVerdict(null);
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
    const pid = diagProfileId || settings.activeProfileId || profiles[0]?.id;
    if (!pid) {
      onToast("Выберите профиль для диагностики");
      return;
    }
    setSteps({});
    setVerdict(null);
    setDiagRunning(true);
    try {
      await api.diagnostics.StartDiagnostics(pid);
    } catch (err) {
      setDiagRunning(false);
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCheckHashes = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hashesInput.trim()) return;
    setHashResults([]);
    setCheckingHashes(true);
    try {
      const res = await api.diagnostics.CheckHashes(
        hashesInput,
        settings.vkAuthMode,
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

  const stepList = Object.values(steps);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("navDiagnostics")}</h1>
          <p className="page-subtitle">
            Пошаговая проверка канала qWDTT, проверка VK хешей звонков и Go DoH / DNS резолвера
          </p>
        </div>
      </div>

      <div className="tablist" role="tablist" aria-label="Инструменты диагностики">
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
              <label htmlFor="diag-prof">Целевой профиль</label>
              <select
                id="diag-prof"
                className="select"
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
                <button type="button" className="btn btn-primary" onClick={handleRunDiag}>
                  <IconPlayerPlay size={16} /> Запустить NetDiag
                </button>
              )}
            </div>
          </div>
        </div>

        {verdict && (
          <div
            className={`alert ${
              verdict.sev === "error" ? "err" : verdict.sev === "warn" ? "warn" : "ok"
            }`}
          >
            <div>
              <strong>{verdict.title}</strong>
              {verdict.text && <div style={{ marginTop: 4 }}>{verdict.text}</div>}
              {verdict.actions && verdict.actions.length > 0 && (
                <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                  {verdict.actions.map((a, idx) => (
                    <li key={idx}>{a}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}

        <div className="card">
          {stepList.length === 0 ? (
            <p style={{ margin: 0, color: "var(--text-muted)" }}>
              Нажмите «Запустить NetDiag» для проверки DNS, VK TURN, DTLS/Direct/Raw портов и аутентификации сервера.
            </p>
          ) : (
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Шаг</th>
                    <th>Статус</th>
                    <th>Детали</th>
                  </tr>
                </thead>
                <tbody>
                  {stepList.map((st) => (
                    <tr key={st.step}>
                      <th>{st.title || st.step}</th>
                      <td data-label="Статус">
                        <span
                          className={`badge ${
                            st.state === "ok"
                              ? "ok"
                              : st.state === "fail" || st.state === "error"
                                ? "err"
                                : "warn"
                          }`}
                        >
                          {st.state}
                        </span>
                      </td>
                      <td data-label="Детали">{st.text}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-hashes" hidden={tab !== "hashes"}>
        <form className="card form-stack" onSubmit={handleCheckHashes}>
          <div className="field">
            <label htmlFor="hash-input">VK ссылки или хеши (по одному в строке или через запятую)</label>
            <textarea
              id="hash-input"
              className="textarea"
              spellCheck={false}
              placeholder="https://vk.com/call/join/..."
              value={hashesInput}
              onChange={(e) => setHashesInput(e.target.value)}
            />
          </div>
          <div className="row-actions">
            <button type="submit" className="btn btn-primary" disabled={checkingHashes}>
              <IconCheck size={16} />
              {checkingHashes ? "Проверка..." : "Проверить хеши"}
            </button>
          </div>
        </form>

        {hashResults.length > 0 && (
          <div className="card">
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Хеш</th>
                    <th>Статус</th>
                    <th>Сообщение</th>
                  </tr>
                </thead>
                <tbody>
                  {hashResults.map((r) => (
                    <tr key={r.index}>
                      <th>{r.index + 1}</th>
                      <td data-label="Хеш" className="mono">{r.hash}</td>
                      <td data-label="Статус">
                        <span
                          className={`badge ${
                            r.status === "ok"
                              ? "ok"
                              : r.status === "captcha" || r.status === "limited"
                                ? "warn"
                                : "err"
                          }`}
                        >
                          {r.status}
                        </span>
                      </td>
                      <td data-label="Сообщение">{r.message}</td>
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
          <div className="field">
            <label htmlFor="dns-preset">DNS / DoH пресет или URL (тест резолва login.vk.ru)</label>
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
                <option value="yandex" />
                <option value="cloudflare" />
                <option value="google" />
                <option value="adguard" />
                <option value="quad9" />
                <option value="system" />
              </datalist>
              <button type="submit" className="btn btn-primary" disabled={probingDns}>
                <IconWorldSearch size={16} />
                {probingDns ? "Проверка..." : "Тест DNS"}
              </button>
            </div>
          </div>
          {dnsResult && (
            <div className={`alert ${dnsResult.error ? "err" : "ok"}`}>
              <div>
                <strong>
                  <IconBug size={15} /> {dnsResult.goDns} → {dnsResult.target} (
                  {dnsResult.durationMs} мс)
                </strong>
                <div className="mono" style={{ marginTop: 4 }}>
                  {dnsResult.error
                    ? dnsResult.error
                    : (dnsResult.addrs ?? []).join(", ") || "Нет записей"}
                </div>
              </div>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
